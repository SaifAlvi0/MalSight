"""
MalSight :: Component 4 - the Orchestrator Agent.

A stateful investigation loop, not a fixed pipeline.  The distinction is the
whole point of the architecture, and it shows up in three behaviours:

1. **The agent chooses its next tool from what is missing.**  Component 10
   names the gaps in the evidence record and which tool would close each one;
   the agent reads that and dispatches accordingly.  Two samples therefore get
   different tool sequences - a packed binary pulls in Ghidra and escalates to
   dynamic analysis, a clean signed library concludes after the baseline.

2. **It stops when it knows enough.**  The loop terminates on sufficiency, not
   on having run everything.  Running every tool on every sample would be a
   pipeline wearing an agent's clothes.

3. **Every decision is recorded with its reasoning.**  Each iteration writes
   ``AgentStep`` rows carrying the state the agent saw, the action it chose and
   why.  The dashboard renders those as the investigation timeline, and the
   report cites them.  An agent whose reasoning cannot be inspected is not
   auditable, and an unauditable verdict is not usable in a SOC.

The loop is deliberately bounded: ``AGENT_MAX_ITERATIONS`` caps the work, and
exceeding it concludes with reduced confidence rather than spinning.
"""
from __future__ import annotations

import time
import traceback
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from malsight.ai.investigator import InvestigationContext, get_investigator
from malsight.assessment.evaluator import AssessmentResult, assess
from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.db import repository as repo
from malsight.db.models import AnalysisRun, RunStatus, Sample, SampleStatus
from malsight.dynamic import llm_lab, sandbox
from malsight.features.engineering import FeatureInput, build_features
from malsight.features.schema import SCHEMA_VERSION
from malsight.intel import correlation as correlation_module
from malsight.intel import ioc as ioc_module
from malsight.ingest.magic import identify
from malsight.ml import explain as explain_module
from malsight.ml.classifier import get_classifier
from malsight.ml.ember2024 import EMBER2024_SCHEMA, ember_input_provenance
from malsight.ml.ember2024 import active_engine as active_ember2024
from malsight.core.commands import log_clearing, recovery_inhibition
from malsight.router import analysis_router
from malsight.tools import base as tool_base
from malsight.tools.api_intel import capability_api_names
from malsight.tools.pe_structure import PEStructure, parse_pe

log = get_logger("malsight.agent")


class Phase:
    PREPARE = "prepare"
    ROUTE = "route"
    COLLECT = "collect"
    ASSESS = "assess"
    ESCALATE = "escalate"
    DYNAMIC = "dynamic"
    CLASSIFY = "classify"
    EXPLAIN = "explain"
    CORRELATE = "correlate"
    INVESTIGATE = "investigate"
    CONCLUDE = "conclude"


@dataclass
class InvestigationState:
    """Everything the agent knows at a point in the loop."""

    sample_id: str
    run_id: str
    variant: str = "pe-exe"
    iteration: int = 0
    tools_run: set = field(default_factory=set)
    tools_failed: set = field(default_factory=set)
    evidence: list = field(default_factory=list)
    tool_summaries: dict = field(default_factory=dict)
    tool_implementations: dict = field(default_factory=dict)
    dynamic_done: bool = False
    dynamic_requested: bool = False
    dynamic_failed: bool = False
    stop_reason: str | None = None
    assessment: AssessmentResult | None = None

    def snapshot(self) -> dict:
        return {
            "iteration": self.iteration,
            "evidence_count": len(self.evidence),
            "tools_run": sorted(self.tools_run),
            "tools_failed": sorted(self.tools_failed),
            "dynamic_done": self.dynamic_done,
            "sufficiency": (round(self.assessment.sufficiency_score, 4)
                            if self.assessment else 0.0),
        }


class OrchestratorAgent:
    """Drives one sample from ingested bytes to a finished investigation."""

    def __init__(self, session: Session, *, approved_by: str | None = None) -> None:
        self.session = session
        self.approved_by = approved_by
        self._step_index = 0

    # ------------------------------------------------------------------
    def run(self, sample: Sample, run: AnalysisRun, data: bytes) -> AnalysisRun:
        started = time.perf_counter()
        repo.mark_run_started(self.session, run)
        repo.set_sample_status(self.session, sample, SampleStatus.ANALYZING)
        self.session.commit()

        try:
            self._execute(sample, run, data)
            repo.mark_run_finished(self.session, run, status=RunStatus.COMPLETED)
            repo.set_sample_status(self.session, sample, SampleStatus.COMPLETED)
        except Exception as exc:  # noqa: BLE001 - a failed run must be recorded, not lost
            log.exception("Investigation failed",
                          extra={"sample_id": sample.sample_id, "run_id": run.run_id})
            self.session.rollback()
            run = repo.get_run(self.session, run.run_id) or run
            for step in run.steps:
                if step.status == "running":
                    step.status, step.decision = "failed", "interrupted"
                    step.rationale += " Interrupted: the investigation failed."
            repo.mark_run_finished(
                self.session, run, status=RunStatus.FAILED,
                error="{0}: {1}\n{2}".format(
                    type(exc).__name__, exc, traceback.format_exc()[-2000:]),
            )
            failed_sample = repo.get_sample(self.session, sample.sample_id)
            if failed_sample:
                repo.set_sample_status(self.session, failed_sample, SampleStatus.FAILED)
        finally:
            self.session.commit()

        log.info("Investigation finished", extra={
            "run_id": run.run_id, "status": run.status, "verdict": run.verdict,
            "duration_ms": int((time.perf_counter() - started) * 1000),
        })
        return run

    # ------------------------------------------------------------------
    def _execute(self, sample: Sample, run: AnalysisRun, data: bytes) -> None:
        # ---- prepare -------------------------------------------------
        step_start = time.perf_counter()
        identification = identify(data, sample.extension)
        pe: PEStructure = parse_pe(data)
        self._step(run, Phase.PREPARE, "identify_and_parse",
                   rationale=(
                       "Identified the sample from its magic bytes as {0} and parsed "
                       "its PE structure: {1} section(s), {2} import(s), entry point "
                       "0x{3:08X} in '{4}'."
                   ).format(identification.label, len(pe.sections), pe.import_count,
                            pe.entry_point, pe.entry_point_section or "<none>")
                   if identification.is_pe else
                   "Identified the sample from its content as {0}.".format(
                       identification.label),
                   decision="parsed", duration_ms=_ms(step_start),
                   state_delta={"anomalies": len(pe.anomalies),
                                "parse_errors": len(pe.parse_errors)})

        # ---- route ---------------------------------------------------
        step_start = time.perf_counter()
        decision = analysis_router.route(identification)
        if not decision.accepted:
            self._step(run, Phase.ROUTE, "reject", rationale=decision.reason,
                       decision="rejected", status="failed", duration_ms=_ms(step_start))
            raise ValueError(decision.reason)

        run.pipeline = decision.pipeline.name if decision.pipeline else "pe"
        state = InvestigationState(sample_id=sample.sample_id, run_id=run.run_id,
                                   variant=decision.variant)
        self._step(run, Phase.ROUTE, "select_pipeline", target=decision.variant,
                   rationale="{0} Planned tool sequence: {1}. {2}".format(
                       decision.reason, ", ".join(decision.tool_plan),
                       " ".join(decision.notes)),
                   decision=decision.variant, duration_ms=_ms(step_start),
                   state_delta={"tool_plan": decision.tool_plan,
                                **_tool_plan(decision)})

        ctx = tool_base.ToolContext(
            sample_id=sample.sample_id, data=data, identification=identification,
            variant=decision.variant, run_id=run.run_id,
            session=self.session, sample_pk=sample.id,
            hashes={"sha256": sample.sha256, "tlsh": sample.tlsh, "ssdeep": sample.ssdeep,
                    "tlsh_impl": sample.tlsh_impl, "ssdeep_impl": sample.ssdeep_impl},
        )
        ctx.cache["pe_structure"] = pe

        # ---- baseline collection -------------------------------------
        label = decision.pipeline.label if decision.pipeline else "file"
        self._collect(run, sample, ctx, state, decision.tool_plan, baseline=True,
                      reasons={name: "Baseline tool of the {0} pipeline".format(label)
                               for name in decision.tool_plan})
        self.session.commit()

        # ---- the loop -------------------------------------------------
        while True:
            state.assessment = self._assess(run, state)
            recommendation = state.assessment.recommendation

            if recommendation in ("conclude", "conclude_on_budget"):
                state.stop_reason = recommendation
                break

            if state.iteration + 1 >= settings.AGENT_MAX_ITERATIONS:
                state.stop_reason = "iteration_budget_exhausted"
                self._step(run, Phase.ASSESS, "stop_on_budget",
                           rationale=("Reached the {0}-iteration budget with "
                                      "sufficiency {1:.2f}. Concluding with the "
                                      "evidence collected.").format(
                               settings.AGENT_MAX_ITERATIONS,
                               state.assessment.sufficiency_score),
                           decision="stop", iteration=state.iteration)
                break

            # The sandbox detonates Windows executables. Opening documents in
            # the analysis VM is not part of the dynamic pipeline yet, so a
            # document's investigation stays static.
            # Drivers need a kernel-debug VM; the router already says so.
            dynamic_applicable = (decision.pipeline is not None
                                  and decision.pipeline.name == "pe"
                                  and state.variant != "pe-driver")
            if recommendation == "request_dynamic" and dynamic_applicable:
                if self._maybe_dynamic(run, sample, ctx, state, pe):
                    state.iteration += 1
                    continue
                # Dynamic was declined or unavailable; fall through to tools.

            next_tools, reasons = self._choose_tools(run, state, decision)

            # Static collection is exhausted but the record is still thin. This
            # is the architecture's "insufficient / ambiguous" branch: the
            # remaining uncertainty is about behaviour, and no further static
            # tool can resolve it. Try dynamic analysis before giving up.
            if not next_tools and not state.dynamic_done and dynamic_applicable:
                self._step(run, Phase.ASSESS, "escalate_to_dynamic",
                           rationale=("Every applicable static tool has run and the "
                                      "evidence is still not enough to decide ({0}). "
                                      "The outstanding questions are behavioural, so "
                                      "escalating to dynamic analysis.").format(
                               "; ".join(state.assessment.shortfalls) or "evidence incomplete"),
                           decision="request_dynamic", iteration=state.iteration)
                if self._maybe_dynamic(run, sample, ctx, state, pe):
                    state.iteration += 1
                    continue

            if not next_tools:
                state.stop_reason = "no_further_tools"
                self._step(run, Phase.ASSESS, "stop_no_options",
                           rationale=("Not yet enough to decide ({0}), but every "
                                      "applicable tool has already run and dynamic "
                                      "analysis is not available. Concluding on an "
                                      "incomplete record and recording {1} "
                                      "gap(s).").format(
                               "; ".join(state.assessment.shortfalls) or "evidence incomplete",
                               len(state.assessment.missing)),
                           decision="stop", iteration=state.iteration)
                break

            state.iteration += 1
            self._collect(run, sample, ctx, state, next_tools, baseline=False,
                          reasons=reasons)
            self.session.commit()

        # An analyst who approved a detonation asked for it: run the sample in
        # the sandbox even when the static evidence alone was enough to decide.
        # The sandbox then confirms (or contradicts) the static verdict with
        # observed behaviour - file encryption, commands, persistence.
        if self.approved_by and state.variant == "pe-driver" and not state.dynamic_done:
            self._step(run, Phase.DYNAMIC, "dynamic_not_applicable",
                       rationale=("An analyst approved a live detonation ({0}), but this "
                                  "file is a kernel driver. Running a driver needs a "
                                  "kernel-debug-capable VM, which the analysis VM is not, "
                                  "so the investigation stays static.").format(
                           self.approved_by[:200]),
                       decision="not_applicable", iteration=state.iteration)
            run.dynamic_reason = "Not applicable: kernel driver"
        elif self.approved_by and not state.dynamic_done and not state.dynamic_failed \
                and decision.pipeline is not None and decision.pipeline.name == "pe":
            self._step(run, Phase.DYNAMIC, "analyst_requested_dynamic",
                       rationale=("The static evidence was sufficient, but an analyst "
                                  "approved a live detonation ({0}). Running the sample in "
                                  "the sandbox to observe its behaviour.").format(
                           self.approved_by[:200]),
                       decision="request_dynamic", iteration=state.iteration)
            if self._maybe_dynamic(run, sample, ctx, state, pe):
                state.iteration += 1
                # Re-weigh the record with the observed behaviour in it, so
                # the verdict and the sufficiency score reflect the VM run.
                state.assessment = self._assess(run, state)

        run.iterations = state.iteration + 1
        run.stop_reason = state.stop_reason
        run.sufficiency_score = state.assessment.sufficiency_score if state.assessment else 0.0

        # ---- synthesis ------------------------------------------------
        self._synthesise(run, sample, ctx, state, pe, data)

    # ------------------------------------------------------------------
    # Collection
    # ------------------------------------------------------------------
    def _collect(self, run, sample, ctx, state: InvestigationState,
                 tool_names: list, *, baseline: bool, reasons: dict | None = None) -> None:
        phase = Phase.COLLECT if baseline else Phase.ESCALATE
        for name in tool_names:
            if name in state.tools_run:
                continue
            tool = tool_base.get_tool(name)
            if tool is None:
                log.warning("Unknown tool requested", extra={"tool_name": name})
                continue

            # Record the step before the tool starts, so anyone watching the
            # investigation sees which tool is running and why, not only what
            # it found once it is done.
            why = (reasons or {}).get(name, "")
            expected = tool.implementation()
            live = self._step(
                run, phase, "run_tool", target=name, status="running",
                decision="running", iteration=state.iteration,
                rationale="Running {0} ({1}). {2}".format(name, expected, why).strip(),
                state_delta={"why": why, "purpose": tool.description,
                             "implementation": expected, "cost": tool.cost})
            self.session.commit()

            step_start = time.perf_counter()
            result = tool.run(ctx)
            state.tools_run.add(name)

            execution = repo.record_tool_execution(
                self.session, run, tool_name=name,
                implementation=result.implementation, component=result.component,
                status=result.status, returncode=result.returncode,
                duration_ms=result.duration_ms, argv=result.argv,
                summary=result.summary, tool_version=result.version,
                binary_path=result.binary_path, error=result.error,
            )
            if result.evidence:
                rows = repo.add_evidence(self.session, run, sample, result.evidence,
                                         tool_execution=execution)
                # Keep the in-memory view in sync with what was persisted so
                # the assessment reasons over exactly the records the report
                # shows - including the provenance the repository filled in for
                # tools that did not stamp it themselves.
                for item, row in zip(result.evidence, rows):
                    item["evidence_id"] = row.evidence_id
                    item["source_tool"] = row.source_tool
                    item["implementation"] = row.implementation
                    item["source_component"] = row.source_component
                state.evidence.extend(result.evidence)

            state.tool_summaries[name] = result.summary
            state.tool_implementations[name] = result.implementation
            if not result.ok:
                state.tools_failed.add(name)
            # Commit per tool, not per batch. Native capa/FLOSS/Ghidra run for
            # minutes; holding this tool's uncommitted rows across the next
            # one kept SQLite's write lock for the whole batch, so a dashboard
            # upload during an analysis failed with "database is locked". It
            # also lets the investigation page show each tool's findings as
            # soon as that tool finishes.
            live.rationale = (
                "{0} {1} using the {2} implementation, producing {3} evidence "
                "item(s) in {4} ms.{5}"
            ).format(
                "Ran baseline tool" if baseline else "Escalated to",
                name, result.implementation, len(result.evidence),
                result.duration_ms,
                " Error: {0}".format(result.error) if result.error else "",
            )
            live.decision = result.status
            live.duration_ms = _ms(step_start)
            live.status = "completed" if result.ok else "failed"
            live.state_delta = {
                **live.state_delta,
                "implementation": result.implementation,
                "evidence_added": len(result.evidence),
                "version": result.version,
                "command": _command_line(result),
                "execution_id": execution.id,
                "native_error": (result.summary or {}).get("native_error"),
                "error": result.error,
                "findings": _top_findings(result.evidence),
            }
            self.session.commit()

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------
    def _assess(self, run, state: InvestigationState) -> AssessmentResult:
        step_start = time.perf_counter()
        result = assess(
            state.evidence, iteration=state.iteration, variant=state.variant,
            tools_run=state.tools_run, dynamic_done=state.dynamic_done,
        )
        repo.save_assessment(self.session, run, result.to_payload())
        self._step(
            run, Phase.ASSESS, "evaluate_sufficiency",
            rationale=result.rationale, decision=result.recommendation,
            iteration=state.iteration, duration_ms=_ms(step_start),
            state_delta={
                "threshold": settings.AGENT_EVIDENCE_SUFFICIENCY,
                "items": len(state.evidence),
                "min_items": settings.AGENT_MIN_EVIDENCE_ITEMS,
                "shortfalls": result.shortfalls,
                "gaps": [m.description for m in result.missing],
                "sufficiency": result.sufficiency_score,
                "supporting": result.supporting_count,
                "contradictory": result.contradictory_count,
                "missing": [m.key for m in result.missing],
            },
        )
        return result

    def _select_tools(self, state: InvestigationState, decision) -> tuple:
        """Choose the next tools from the gaps the assessment named.

        This is the agent's actual decision. It does not walk a fixed list: it
        reads which tool would close each outstanding gap and picks the
        cheapest ones that have not been tried. Returns ``(chosen, considered)``;
        ``considered`` says, for every gap, which tool could close it and why
        that tool was or was not chosen.
        """
        available = tool_base.all_tools()
        # A gap can only be closed by a tool of the routed pipeline: capa or
        # Ghidra have nothing to say about a Word document.
        allowed = set(decision.pipeline.all_tools) if decision.pipeline is not None \
            else set(available)
        pipeline_label = decision.pipeline.label if decision.pipeline else "routed"

        considered: list[dict] = []
        wanted: list[str] = []
        for item in (state.assessment.missing if state.assessment else []):
            entry = {"gap": item.description, "why_it_matters": item.why_it_matters,
                     "tool": item.tool or None}
            name = item.tool
            if not name:
                entry.update(outcome="none", reason="No tool can close this gap")
            elif name == "dynamic":
                entry.update(outcome="dynamic",
                             reason="Needs runtime behaviour: decided by the dynamic-analysis step")
            elif name in state.tools_run:
                entry.update(outcome="skipped", reason="Already ran; it found nothing to close this gap")
            elif name not in available:
                entry.update(outcome="skipped", reason="Not installed in this build")
            elif name not in allowed:
                entry.update(outcome="skipped",
                             reason="Not part of the {0} pipeline".format(pipeline_label))
            elif name in wanted:
                entry.update(outcome="chosen", reason="Already chosen for another gap")
            else:
                wanted.append(name)
                entry.update(outcome="chosen", reason="Closes this gap")
            considered.append(entry)

        # Fall back to any unrun tool in the pipeline plan.
        if not wanted and decision.pipeline is not None:
            for name in decision.pipeline.all_tools:
                if name not in state.tools_run and name in available:
                    wanted.append(name)
                    considered.append({"gap": "No named gap left", "tool": name, "outcome": "chosen",
                                       "why_it_matters": "",
                                       "reason": "Remaining tool of the {0} pipeline".format(pipeline_label)})

        # Cheapest first: a cheap tool that closes a gap beats an expensive one.
        wanted.sort(key=lambda n: available[n].cost)
        chosen, deferred = wanted[:3], set(wanted[3:])
        for entry in considered:
            if entry["tool"] in deferred and entry["outcome"] == "chosen":
                entry.update(outcome="deferred",
                             reason="Round limit of 3 tools; cheaper tools go first")
            if entry["tool"] in available:
                entry["cost"] = available[entry["tool"]].cost
        return chosen, considered

    def _choose_tools(self, run, state: InvestigationState, decision) -> tuple:
        """Select the next tools and record the choice, including the tools
        that were not chosen and why."""
        step_start = time.perf_counter()
        chosen, considered = self._select_tools(state, decision)
        reasons: dict = {}
        for entry in considered:
            if entry["outcome"] == "chosen" and entry["tool"] in chosen:
                reasons.setdefault(entry["tool"], "Chosen to close: {0}".format(entry["gap"]))
        if chosen:
            rationale = "Chose {0}, cheapest first, for the gaps the assessment named.".format(
                ", ".join(chosen))
        else:
            rationale = "No static tool is left that could close the remaining gaps."
        self._step(run, Phase.ASSESS, "choose_tools", target=", ".join(chosen) or None,
                   rationale=rationale, decision="chosen" if chosen else "none",
                   iteration=state.iteration, duration_ms=_ms(step_start),
                   state_delta={"chosen": chosen, "considered": considered})
        return chosen, reasons

    # ------------------------------------------------------------------
    # Dynamic analysis
    # ------------------------------------------------------------------
    def _maybe_dynamic(self, run, sample, ctx, state: InvestigationState,
                       pe: PEStructure) -> bool:
        """Request dynamic analysis. Returns True when telemetry was obtained."""
        step_start = time.perf_counter()
        if state.dynamic_failed:
            return False
        state.dynamic_requested = True
        run.dynamic_requested = True

        if not settings.DYNAMIC_ENABLED:
            self._step(run, Phase.DYNAMIC, "decline_dynamic",
                       rationale="Static evidence is inconclusive and dynamic "
                                 "analysis would help, but it is disabled by "
                                 "configuration (MALSIGHT_DYNAMIC_ENABLED=0).",
                       decision="unavailable", iteration=state.iteration,
                       duration_ms=_ms(step_start))
            run.dynamic_reason = "Disabled by configuration"
            return False

        backend = sandbox.get_backend()
        available, reason = backend.available()
        if not available:
            self._step(run, Phase.DYNAMIC, "decline_dynamic", target=backend.name,
                       rationale="Dynamic analysis was indicated but the '{0}' "
                                 "backend is not usable: {1}".format(backend.name, reason),
                       decision="unavailable", iteration=state.iteration,
                       duration_ms=_ms(step_start))
            run.dynamic_reason = reason
            return False

        # Human-in-the-loop gate: a real detonation needs a recorded approval.
        if not backend.simulated and settings.DYNAMIC_REQUIRE_APPROVAL \
                and not self.approved_by:
            self._step(run, Phase.DYNAMIC, "await_approval", target=backend.name,
                       rationale=("Live detonation on the '{0}' backend requires "
                                  "explicit human approval, which has not been "
                                  "recorded for this sample. Continuing with static "
                                  "analysis only.").format(backend.name),
                       decision="approval_required", iteration=state.iteration,
                       duration_ms=_ms(step_start))
            run.dynamic_reason = "Awaiting human approval for live detonation"
            return False

        harvest = ctx.cache.get("string_harvest")
        string_values = harvest.values if harvest else []
        indicators = ioc_module.extract_from_strings(string_values)
        capabilities = [
            str(c.get("namespace", "")) + " " + str(c.get("name", ""))
            for c in (state.tool_summaries.get("capa", {}).get("capabilities", []) or [])
        ]

        detonation = sandbox.DetonationContext(
            sample_id=sample.sample_id, sha256=sample.sha256,
            filename=sample.safe_filename, file_format=sample.file_format,
            variant=state.variant, capabilities=capabilities,
            # The behavioural subset, not the raw import table: a forwarder DLL
            # re-exports the injection primitives it imports, and projecting
            # from those gave kernel32.dll a CreateRemoteThread timeline.
            api_names=capability_api_names(pe)[0][:400],
            strings=string_values[:1000],
            urls=[i.value for i in indicators if i.ioc_type == "url" and not i.known_benign],
            domains=[i.value for i in indicators
                     if i.ioc_type == "domain" and not i.known_benign],
            ips=[i.value for i in indicators if i.ioc_type == "ipv4" and not i.known_benign],
            registry_paths=[i.value for i in indicators if i.ioc_type == "registry"],
            file_paths=[i.value for i in indicators if i.ioc_type == "filepath"],
            mutexes=[i.value for i in indicators if i.ioc_type == "mutex"],
            is_packed=bool(pe.packer_indicators),
            is_api_provider=bool(capability_api_names(pe)[1]["is_api_provider"]),
            approved_by=self.approved_by,
            exports=list(getattr(pe, "exports", None) or [])[:200],
            ai_endpoints=llm_lab.endpoints(string_values, state.tool_summaries.get("ai_service")),
        )

        try:
            report = backend.detonate(detonation)
        except Exception as exc:  # noqa: BLE001
            # One live attempt per investigation: retrying a failed detonation
            # every round only repeats the revert-start-run cycle (minutes each).
            state.dynamic_failed = True
            self._step(run, Phase.DYNAMIC, "dynamic_failed", target=backend.name,
                       rationale="Dynamic analysis failed: {0}".format(exc),
                       decision="failed", status="failed",
                       iteration=state.iteration, duration_ms=_ms(step_start))
            run.dynamic_reason = str(exc)[:500]
            return False

        counts = report.counts()
        dynamic_run = repo.create_dynamic_run(
            self.session, run, backend=report.backend, simulated=report.simulated,
            status=report.status,
            approval_required=settings.DYNAMIC_REQUIRE_APPROVAL and not report.simulated,
            approved_by=self.approved_by, vm_name=report.vm_name,
            snapshot=report.snapshot, reverted=report.reverted,
            execution_seconds=report.execution_seconds,
            process_count=counts["process"], network_count=counts["network"],
            registry_count=counts["registry"], file_count=counts["file"],
            artifacts=report.artifacts, error=report.error,
        )
        repo.add_dynamic_events(self.session, dynamic_run, report.events)

        behavioural = _behavioural_evidence(report)
        if behavioural:
            rows = repo.add_evidence(self.session, run, sample, behavioural)
            for item, row in zip(behavioural, rows):
                item["evidence_id"] = row.evidence_id
            state.evidence.extend(behavioural)

        state.dynamic_done = True
        run.dynamic_performed = True
        run.dynamic_reason = (
            "Behavioural projection from static findings (nothing executed)" if report.simulated
            else "Detonated on the {0} backend".format(report.backend)
        )
        ctx.cache["dynamic_report"] = report

        self._step(
            run, Phase.DYNAMIC, "dynamic_analysis", target=backend.name,
            rationale=(
                "{0} produced {1} telemetry event(s) ({2} process, {3} network, "
                "{4} registry, {5} file). {6}"
            ).format(
                "Behavioural projection" if report.simulated else "Live detonation",
                len(report.events), counts["process"], counts["network"],
                counts["registry"], counts["file"],
                "Nothing was executed - each event is forecast from a named static "
                "finding and carries no evidential weight."
                if report.simulated else "Sample was executed in the isolated sandbox.",
            ),
            decision="completed", iteration=state.iteration,
            duration_ms=_ms(step_start),
            state_delta={"events": len(report.events), "simulated": report.simulated},
        )
        self.session.commit()
        self._relay_to_monitor(report, sample, run)
        return True

    def _relay_to_monitor(self, report, sample, run) -> None:
        """Show the VM run's file changes on the Monitor (sensor win10-sandbox).
        The analysis itself is already saved; a failure here only logs."""
        payload = getattr(report, "monitor_relay", None)
        if not payload or report.simulated or not settings.MONITOR_VM_RELAY:
            return
        try:
            from malsight.monitor.relay import relay_vm_run
            relay_vm_run(self.session, payload, sample_id=sample.sample_id, run_id=run.run_id)
        except Exception as exc:  # noqa: BLE001
            self.session.rollback()
            log.warning("VM run not relayed to the Monitor: %s", exc)

    # ------------------------------------------------------------------
    # Synthesis
    # ------------------------------------------------------------------
    def _synthesise(self, run, sample, ctx, state: InvestigationState,
                    pe: PEStructure, data: bytes) -> None:
        harvest = ctx.cache.get("string_harvest")
        string_values = harvest.values if harvest else []
        dynamic_report = ctx.cache.get("dynamic_report")
        dynamic_events = dynamic_report.events if dynamic_report else []

        if not ctx.identification.is_pe:
            # The feature schema and the EMBER model describe Windows
            # executables; a document's structure means nothing to them, and a
            # probability computed from it would be noise presented as signal.
            prediction = None
            used = list(state.tool_implementations.values())
            native_ratio = (sum(1 for i in used if i in ("native", "library")) / len(used)
                            if used else 0.0)
            self._step(run, Phase.CLASSIFY, "classify",
                       rationale=("Skipped: the classification model is trained on "
                                  "Windows executables, and this is {0}. The verdict "
                                  "rests on the evidence the tools found.").format(
                           ctx.identification.label),
                       decision="not applicable", iteration=state.iteration)
        else:
            prediction, native_ratio = self._classify(run, sample, ctx, state, pe,
                                                      string_values, data)

        # ---- correlation (Component 12) ------------------------------
        self._correlate_and_conclude(run, sample, ctx, state, prediction, native_ratio,
                                     string_values, dynamic_events, dynamic_report)

    def _classify(self, run, sample, ctx, state: InvestigationState, pe: PEStructure,
                  string_values: list, data: bytes = b"") -> tuple:
        """Components 7-9: feature vector, classification and attribution."""
        # ---- features (Component 7) ----------------------------------
        step_start = time.perf_counter()
        signature_valid = any(
            "valid" == str(item.get("value", "")).lower()
            for item in state.evidence
            if item.get("key") == "lief.authenticode"
        )
        feature_result = build_features(FeatureInput(
            size=sample.size, entropy=sample.entropy, chi_square=sample.chi_square,
            pe=pe, tool_summaries=state.tool_summaries,
            tool_implementations=state.tool_implementations,
            evidence_items=state.evidence, string_values=string_values,
            signature_valid=signature_valid,
        ))
        vector = repo.save_feature_vector(
            self.session, run, schema_version=SCHEMA_VERSION,
            names=list(feature_result.names), values=feature_result.values,
            groups=feature_result.groups,
        )
        native_ratio = feature_result.groups.get("_coverage", {}).get("native_ratio", 0.0)
        self._step(run, Phase.CLASSIFY, "build_feature_vector",
                   rationale=("Flattened the evidence into the {0} feature schema: "
                              "{1} features, {2} non-zero. {3:.0%} of contributing "
                              "tools ran natively.").format(
                       SCHEMA_VERSION, len(feature_result.values),
                       sum(1 for v in feature_result.values if v), native_ratio),
                   decision="built", iteration=state.iteration,
                   duration_ms=_ms(step_start))

        # ---- classification (Component 8) ----------------------------
        # The EMBER2024 model, when installed, reads its own 2,568 features
        # from the file's bytes; the EMBER 2018 model reads the v1 vector above.
        step_start = time.perf_counter()
        ember2024, ember_vector, fallback_note = active_ember2024(), None, ""
        prediction = None
        if ember2024 is not None and data:
            try:
                prediction, ember_vector = ember2024.predict(data)
            except Exception as exc:  # noqa: BLE001 - fall back, and say so
                fallback_note = (" The EMBER2024 model could not score this file "
                                 "({0}); the EMBER 2018 model was used.").format(
                    str(exc)[:120])
        classifier = get_classifier()
        if prediction is None:
            prediction = classifier.predict(feature_result.values)
        # The classification points at the input the model really read: the
        # EMBER2024 vector (2,568 values from the file's bytes) when that model
        # scored the file, else the v1 vector above. Both are kept.
        model_vector = vector
        if ember_vector is not None:
            model_vector = repo.save_feature_vector(
                self.session, run, schema_version=EMBER2024_SCHEMA,
                names=[n[0] for n in ember2024.names], values=[float(v) for v in ember_vector[0]],
                groups={"_provenance": ember_input_provenance(ember_vector, ember2024.model_key)},
            )
        classification = repo.save_classification(
            self.session, run, model_vector,
            model_name=prediction.model_name, label=prediction.label,
            probability=prediction.probability,
            calibrated=prediction.calibrated_probability,
            threshold=prediction.decision_threshold,
            confidence_band=prediction.confidence_band,
            calibration_method=prediction.calibration_method,
            model_version=prediction.model_version,
            model_source=prediction.model_source,
            training_metrics=prediction.training_metrics,
        )
        if ember_vector is not None:
            metrics = prediction.training_metrics
            rationale = ("The EMBER2024 {0} model read {1:,} features from the file's "
                         "bytes and scored it {2:.4f} against its threshold {3:.4f} "
                         "(1% false alarms on validation weeks): '{4}' ({5} "
                         "confidence). Trained on {6:,} PE files, ROC AUC {7} on "
                         "later test weeks.").format(
                ember2024.model_key, int(ember_vector.shape[1]),
                prediction.calibrated_probability, prediction.decision_threshold,
                prediction.label, prediction.confidence_band.replace("_", " "),
                metrics.get("training_rows", 0), metrics.get("roc_auc"))
        else:
            rationale = ("The {0} model ({1}) returned '{2}' with a calibrated "
                         "probability of {3:.3f} ({4} confidence).{5}").format(
                prediction.model_name, prediction.model_source,
                prediction.label, prediction.calibrated_probability,
                prediction.confidence_band.replace("_", " "), fallback_note)
        self._step(run, Phase.CLASSIFY, "classify", rationale=rationale,
                   decision=prediction.label, iteration=state.iteration,
                   duration_ms=_ms(step_start))

        # ---- explainability (Component 9) ----------------------------
        step_start = time.perf_counter()
        if ember_vector is not None:
            explanation = ember2024.explain(ember_vector, prediction)
        else:
            explanation = explain_module.explain(classifier, feature_result.values,
                                                 prediction)
        if explanation.entries:
            for entry in explanation.entries:
                entry["base_value"] = explanation.base_value
            repo.save_shap_values(self.session, classification, explanation.entries)

        # Record which explainer ran and what space its numbers live in. SHAP
        # over a boosted model returns log-odds, over a forest it returns
        # probabilities; a reader shown "+2.4" with no unit will misread it.
        # Reassigned rather than mutated so SQLAlchemy sees the JSON change.
        classification.training_metrics = {
            **(classification.training_metrics or {}),
            # Was a fallback used? (EMBER2024 requested or installed, but the
            # legacy model answered.) Shown in reports, never hidden.
            "ml_engine_setting": settings.ML_ENGINE,
            "fallback_used": bool(fallback_note) or (
                settings.ML_ENGINE.lower() == "ember2024" and ember_vector is None),
            "fallback_reason": fallback_note.strip() or (
                "MALSIGHT_ML_ENGINE=ember2024 but the EMBER2024 model did not load"
                if settings.ML_ENGINE.lower() == "ember2024" and ember_vector is None else ""),
            "shap_status": "computed" if explanation.entries else "unavailable",
            "shap_engine": explanation.engine,
            "shap_units": explanation.units,
            "shap_note": explanation.unit_note,
            "shap_base_value": round(explanation.base_value, 6),
        }
        self.session.flush()
        self._step(run, Phase.EXPLAIN, "explain_prediction",
                   rationale=("Computed feature attributions with the '{0}' engine. "
                              "Top driver: {1}").format(
                       explanation.engine,
                       explanation.entries[0]["label"] if explanation.entries else "none"),
                   decision=explanation.engine, iteration=state.iteration,
                   duration_ms=_ms(step_start))
        return prediction, native_ratio

    def _correlate_and_conclude(self, run, sample, ctx, state: InvestigationState,
                                prediction, native_ratio: float, string_values: list,
                                dynamic_events: list, dynamic_report) -> None:
        # ---- correlation (Component 12) ------------------------------
        step_start = time.perf_counter()
        correlated = correlation_module.correlate(
            evidence_items=state.evidence, string_values=string_values,
            dynamic_events=dynamic_events, classification=prediction,
            assessment=state.assessment, native_ratio=native_ratio,
            sha256=sample.sha256, file_type=sample.file_format,
        )
        repo.save_attack_mappings(self.session, run, correlated.attack_mappings)
        repo.save_malware_classification(self.session, run, correlated.classification)
        repo.save_iocs(self.session, run, sample,
                       [i.to_dict() for i in correlated.indicators])

        similarity = state.tool_summaries.get("similarity", {}).get("matches", [])
        if similarity:
            repo.save_similar_samples(self.session, run, sample, similarity)

        run.verdict = correlated.verdict
        run.confidence = correlated.confidence
        run.threat_score = correlated.threat_score
        run.severity = correlated.severity
        run.malware_family = correlated.malware_family

        self._step(run, Phase.CORRELATE, "correlate_evidence",
                   rationale=correlated.rationale, decision=correlated.verdict,
                   iteration=state.iteration, duration_ms=_ms(step_start),
                   state_delta={"threat_score": correlated.threat_score,
                                "severity": correlated.severity,
                                "techniques": len(correlated.attack_mappings),
                                "iocs": correlated.ioc_summary.get("actionable", 0)})
        classified = correlated.classification or {}
        if classified:
            self._step(run, Phase.CORRELATE, "classify_malware",
                       rationale=classified.get("classification_reason", ""),
                       decision=classified.get("display_label") or "not classified",
                       iteration=state.iteration,
                       state_delta={
                           "category": classified.get("malware_category"),
                           "category_confidence": classified.get("category_confidence"),
                           "family": classified.get("malware_family"),
                           "family_confidence": classified.get("family_confidence"),
                           "rules": [r["id"] for r in classified.get("matched_rules", [])[:5]],
                       })

        # ---- AI investigation (Component 13) -------------------------
        step_start = time.perf_counter()
        investigator = get_investigator()
        insights = investigator.investigate(InvestigationContext(
            sample_id=sample.sample_id, filename=sample.safe_filename,
            file_format=sample.file_format, variant=state.variant,
            size=sample.size, sha256=sample.sha256,
            evidence_items=state.evidence, assessment=state.assessment,
            classification=prediction, correlation=correlated,
            dynamic_report=dynamic_report,
            tool_implementations=state.tool_implementations,
            native_ratio=native_ratio, iterations=run.iterations,
        ))
        repo.save_insights(self.session, run, [i.to_dict() for i in insights])
        self._step(run, Phase.INVESTIGATE, "generate_narrative",
                   rationale="Produced {0} analyst-facing insight(s) with the '{1}' "
                             "backend.".format(len(insights), investigator.backend),
                   decision=investigator.backend, iteration=state.iteration,
                   duration_ms=_ms(step_start))

        # ---- conclude -------------------------------------------------
        self._step(run, Phase.CONCLUDE, "finalise",
                   rationale=("Investigation concluded after {0} iteration(s): {1}. "
                              "Verdict '{2}' at {3:.0%} confidence, threat score "
                              "{4:.0f}/100 ({5}).").format(
                       run.iterations, state.stop_reason, correlated.verdict,
                       correlated.confidence, correlated.threat_score,
                       correlated.severity),
                   decision=correlated.verdict, iteration=state.iteration)
        self.session.commit()

    # ------------------------------------------------------------------
    def _step(self, run, phase: str, action: str, *, rationale: str = "",
              target: str | None = None, decision: str | None = None,
              iteration: int = 0, duration_ms: int = 0,
              status: str = "completed", state_delta: dict | None = None):
        step = repo.add_agent_step(
            self.session, run, phase=phase, action=action, rationale=rationale,
            target=target, decision=decision, iteration=iteration,
            duration_ms=duration_ms, status=status, state_delta=state_delta or {},
        )
        self._step_index += 1
        return step


# --------------------------------------------------------------------------
# Transparency helpers: what the agent planned, which command ran, and what
# each tool contributed. All of it is stored on the step itself.
# --------------------------------------------------------------------------
def _tool_plan(decision) -> dict:
    """The tools the routed pipeline will use, and the ones it will not."""
    available = tool_base.all_tools()
    pipeline = decision.pipeline
    planned = list(decision.tool_plan)
    on_demand = [n for n in (pipeline.escalation_tools if pipeline else ()) if n not in planned]
    used = set(planned) | set(on_demand)

    def row(name, stage):
        tool = available.get(name)
        return {"tool": name, "stage": stage, "cost": tool.cost if tool else None,
                "purpose": tool.description if tool else ""}

    label = pipeline.label if pipeline else "this"
    return {
        "plan": [row(n, "baseline") for n in planned] + [row(n, "if needed") for n in on_demand],
        "not_used": [{"tool": name, "reason": "Not part of the {0} pipeline: nothing for it "
                                              "to read in this file type".format(label)}
                     for name in sorted(available) if name not in used],
    }


def _command_line(result) -> str:
    """What actually ran: the native command, or the library in this process."""
    argv = [str(a) for a in (result.argv or [])]
    if result.binary_path or argv:
        line = " ".join([str(result.binary_path or result.tool)] + argv)
        return line if len(line) <= 600 else line[:600] + " ..."
    if result.version:
        return "in-process: {0}".format(result.version)
    return "in-process: MalSight internal parser"


def _shorten(text: str, width: int = 220) -> str:
    """Cut at a word, never mid-word, and say that it was cut."""
    text = " ".join(text.split())
    return text if len(text) <= width else text[:width].rsplit(" ", 1)[0].rstrip(",;:.") + " ..."


def _top_findings(evidence: list, limit: int = 5) -> list:
    """The few strongest findings a tool produced, for the trace."""
    ranked = sorted(evidence, key=lambda e: float(e.get("weight", 1) or 0) *
                    float(e.get("confidence", 0.5) or 0), reverse=True)
    return [{"description": _shorten(str(e.get("description") or e.get("key"))),
             "direction": e.get("direction", "neutral"),
             "evidence_id": e.get("evidence_id")} for e in ranked[:limit]]


# --------------------------------------------------------------------------
def _behavioural_evidence(report) -> list:
    """Convert dynamic telemetry into evidence rows.

    The critical rule: **simulated events carry zero weight.**

    A simulated event is not an independent observation. It was projected from
    a static finding that has *already* been weighed - the "registry write"
    event exists only because the import table showed RegSetValueEx, and that
    import was scored when it was found. Counting the projection as well scores
    the same fact twice, and in testing that alone was enough to push an
    ordinary Windows system binary from "benign" to "suspicious" purely by
    running the simulator over it.

    So simulated events are recorded as neutral context: they populate the
    behavioural timeline an analyst reads and they feed IOC extraction, but
    they move no score and map no ATT&CK technique. Only genuinely *observed*
    behaviour from a real detonation adds evidential weight, because only that
    is new information.
    """
    from malsight.tools.base import Direction, evidence

    severity_weights = {"critical": 3.0, "high": 2.0, "medium": 1.2,
                        "low": 0.6, "informational": 0.0}
    items = []
    seen: set[tuple] = set()

    for event in report.events:
        severity = event.get("severity", "informational")
        key = (event.get("operation"), event.get("target"))
        if key in seen:
            continue
        seen.add(key)

        detail = event.get("detail") or {}
        simulated = bool(detail.get("simulated"))
        weight = 0.0 if simulated else severity_weights.get(severity, 0.0)
        if not simulated and weight <= 0:
            continue

        items.append(evidence(
            "behaviour", "dynamic.{0}".format(str(event.get("operation", "event")).lower()
                                              .replace(" ", "_")),
            str(event.get("target", ""))[:200],
            description="{0}: {1} -> {2}.{3}".format(
                event.get("source", "dynamic"), event.get("operation", ""),
                str(event.get("target", ""))[:160],
                " Projected from: {0}. Recorded as context only - a restatement "
                "of a static finding that was already weighed, not an "
                "independent observation.".format(detail["derived_from"])
                if simulated and detail.get("derived_from") else
                " Linked to the sample: {0}.".format(detail["linked_via"])
                if detail.get("linked_via") else ""),
            confidence=0.6 if simulated else 0.9,
            weight=weight,
            direction=Direction.NEUTRAL if simulated else Direction.SUPPORTING,
            severity="informational" if simulated else severity,
            attack_technique=None if simulated else _technique_for_event(event),
            context=dict(event),
            source_tool=str(event.get("source", "dynamic")),
            source_component="dynamic-simulated" if simulated else "dynamic",
            implementation="fallback" if simulated else "native",
        ))
    return items


def _technique_for_event(event: dict) -> str | None:
    # Engines that already know the technique (FIM location rules, the
    # ransomware engine) put it in the event's detail.
    named = (event.get("detail") or {}).get("attack_technique")
    if named:
        return str(named)
    operation = str(event.get("operation", "")).lower()
    target = str(event.get("target", "")).lower()
    if "remotethread" in operation:
        return "T1055.002"
    if "registryvalueset" in operation and "run" in target:
        return "T1547.001"
    if "serviceinstall" in operation:
        return "T1543.003"
    if "schtasks" in target:
        return "T1053.005"
    if recovery_inhibition(target) or "delete shadows" in target:
        return "T1490"
    if log_clearing(target):
        return "T1070.001"
    if "lsass" in target:
        return "T1003.001"
    if "login data" in target or "credential" in target:
        return "T1555.003"
    if operation.startswith("dns") or "http request" in operation:
        return "T1071.001"
    if "networkconnect" in operation:
        return "T1071"
    if "createmutant" in operation:
        return "T1480"
    return None


def _ms(start: float) -> int:
    return int((time.perf_counter() - start) * 1000)
