"""
MalSight :: repository layer.

Every database read/write in the application goes through a function here.
Keeping SQL out of the pipeline components means the agent, the tool wrappers
and the web layer never build a query from a user-supplied string - all
filtering is parameterised through the SQLAlchemy expression language.
"""
from __future__ import annotations

import datetime as dt
from typing import Any, Iterable, Sequence

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from malsight.core.ids import (
    generate_evidence_id,
    generate_report_id,
    generate_run_id,
    generate_sample_id,
    is_valid_sample_id,
)
from malsight.core.logging_conf import get_logger, safe_extra
from malsight.db.models import (
    AgentStep,
    AiInsight,
    AnalysisRun,
    AssessmentSnapshot,
    AttackMapping,
    AuditLog,
    Classification,
    DynamicEvent,
    DynamicRun,
    Evidence,
    FeatureVector,
    Ioc,
    Report,
    RunStatus,
    Sample,
    SampleStatus,
    ShapValue,
    SimilarSample,
    ToolExecution,
)

log = get_logger("malsight.repository")


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


# ==========================================================================
# Samples (Components 1-2)
# ==========================================================================
def allocate_sample_id(session: Session, *, attempts: int = 8) -> str:
    """Draw an unused ``MS-YYYY-XXXXX`` identifier."""
    for _ in range(attempts):
        candidate = generate_sample_id()
        exists = session.scalar(select(Sample.id).where(Sample.sample_id == candidate))
        if not exists:
            return candidate
    raise RuntimeError("Unable to allocate a unique sample id after {0} attempts".format(attempts))


def create_sample(session: Session, **fields: Any) -> Sample:
    sample = Sample(**fields)
    session.add(sample)
    session.flush()
    return sample


def get_sample(session: Session, sample_id: str) -> Sample | None:
    if not is_valid_sample_id(sample_id):
        return None
    return session.scalar(
        select(Sample)
        .where(Sample.sample_id == sample_id)
        .options(selectinload(Sample.runs))
    )


def get_sample_by_sha256(session: Session, sha256: str) -> Sample | None:
    if not sha256 or len(sha256) != 64:
        return None
    return session.scalar(select(Sample).where(Sample.sha256 == sha256.lower()))


def get_sample_by_pk(session: Session, pk: int) -> Sample | None:
    return session.get(Sample, pk)


def list_samples(
    session: Session,
    *,
    search: str = "",
    status: str = "",
    verdict: str = "",
    limit: int = 50,
    offset: int = 0,
) -> tuple[list[Sample], int]:
    """Searchable history log for the dashboard (Component 15).

    ``search`` matches the sample id, filename or any cryptographic hash. The
    term is bound as a parameter - never interpolated - so a filename
    containing SQL syntax is inert.
    """
    stmt = select(Sample)
    count_stmt = select(func.count(Sample.id))

    if search:
        term = "%{0}%".format(search.strip().lower())
        clause = or_(
            func.lower(Sample.sample_id).like(term),
            func.lower(Sample.original_filename).like(term),
            func.lower(Sample.md5).like(term),
            func.lower(Sample.sha1).like(term),
            func.lower(Sample.sha256).like(term),
        )
        stmt = stmt.where(clause)
        count_stmt = count_stmt.where(clause)

    if status and status in SampleStatus.ALL:
        stmt = stmt.where(Sample.status == status)
        count_stmt = count_stmt.where(Sample.status == status)

    if verdict:
        # A sample's verdict is the one from its latest run, the same rule the
        # dashboard counts by, so its figures and this filter always agree.
        sub = select(AnalysisRun.sample_pk).where(
            AnalysisRun.id.in_(_latest_run_ids()), AnalysisRun.verdict == verdict)
        stmt = stmt.where(Sample.id.in_(sub))
        count_stmt = count_stmt.where(Sample.id.in_(sub))

    total = session.scalar(count_stmt) or 0
    rows = session.scalars(
        stmt.order_by(Sample.id.desc())
        .limit(max(1, min(limit, 200)))
        .offset(max(0, offset))
        .options(selectinload(Sample.runs))
    ).all()
    return list(rows), total


def set_sample_status(session: Session, sample: Sample, status: str) -> None:
    sample.status = status
    session.flush()


def all_samples_with_fuzzy_hashes(session: Session, exclude_pk: int) -> Sequence[Sample]:
    """Candidate set for TLSH/ssdeep clustering (Component 12)."""
    return session.scalars(
        select(Sample).where(
            Sample.id != exclude_pk,
            or_(Sample.tlsh.is_not(None), Sample.ssdeep.is_not(None)),
        )
    ).all()


# ==========================================================================
# Analysis runs (Component 4)
# ==========================================================================
def create_run(session: Session, sample: Sample, *, pipeline: str = "pe",
               config_snapshot: dict | None = None) -> AnalysisRun:
    run = AnalysisRun(
        run_id=generate_run_id(),
        sample_pk=sample.id,
        pipeline=pipeline,
        status=RunStatus.QUEUED,
        config_snapshot=config_snapshot or {},
    )
    session.add(run)
    session.flush()
    return run


def get_run(session: Session, run_id: str) -> AnalysisRun | None:
    return session.scalar(select(AnalysisRun).where(AnalysisRun.run_id == run_id))


def get_run_full(session: Session, run_id: str) -> AnalysisRun | None:
    """Eager-load everything the investigation view and the report need."""
    return session.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.run_id == run_id)
        .options(
            selectinload(AnalysisRun.sample),
            selectinload(AnalysisRun.steps),
            selectinload(AnalysisRun.tool_executions),
            selectinload(AnalysisRun.evidence),
            selectinload(AnalysisRun.assessments),
            selectinload(AnalysisRun.feature_vectors),
            selectinload(AnalysisRun.classifications).selectinload(Classification.shap_values),
            selectinload(AnalysisRun.dynamic_runs).selectinload(DynamicRun.events),
            selectinload(AnalysisRun.attack_mappings),
            selectinload(AnalysisRun.iocs),
            selectinload(AnalysisRun.insights),
            selectinload(AnalysisRun.similar_samples).selectinload(SimilarSample.matched_sample),
            selectinload(AnalysisRun.reports),
        )
    )


def latest_run_for_sample(session: Session, sample: Sample) -> AnalysisRun | None:
    return session.scalar(
        select(AnalysisRun)
        .where(AnalysisRun.sample_pk == sample.id)
        .order_by(AnalysisRun.id.desc())
        .limit(1)
    )


def mark_run_started(session: Session, run: AnalysisRun) -> None:
    run.status = RunStatus.RUNNING
    run.started_at = _utcnow()
    session.flush()


def mark_run_finished(session: Session, run: AnalysisRun, *, status: str,
                      error: str | None = None) -> None:
    run.status = status
    run.completed_at = _utcnow()
    if run.started_at:
        delta = run.completed_at - run.started_at
        run.duration_ms = int(delta.total_seconds() * 1000)
    if error:
        run.error = error
    session.flush()


def list_runs(session: Session, *, limit: int = 25) -> list[AnalysisRun]:
    return list(session.scalars(
        select(AnalysisRun)
        .order_by(AnalysisRun.id.desc())
        .limit(limit)
        .options(selectinload(AnalysisRun.sample))
    ).all())


# ==========================================================================
# Agent steps (Component 4)
# ==========================================================================
def add_agent_step(session: Session, run: AnalysisRun, *, phase: str, action: str,
                   rationale: str = "", target: str | None = None,
                   decision: str | None = None, iteration: int = 0,
                   duration_ms: int = 0, status: str = "completed",
                   state_delta: dict | None = None) -> AgentStep:
    next_index = session.scalar(
        select(func.coalesce(func.max(AgentStep.step_index), -1)).where(AgentStep.run_pk == run.id)
    )
    step = AgentStep(
        run_pk=run.id,
        step_index=int(next_index) + 1,
        iteration=iteration,
        phase=phase,
        action=action,
        target=target,
        rationale=rationale,
        decision=decision,
        status=status,
        duration_ms=duration_ms,
        state_delta=state_delta or {},
    )
    session.add(step)
    session.flush()
    return step


# ==========================================================================
# Tool executions + evidence (Components 5, 6)
# ==========================================================================
def record_tool_execution(session: Session, run: AnalysisRun, *, tool_name: str,
                          implementation: str, component: str = "static",
                          status: str = "completed", returncode: int | None = None,
                          duration_ms: int = 0, argv: list | None = None,
                          summary: dict | None = None, tool_version: str | None = None,
                          binary_path: str | None = None,
                          raw_output_path: str | None = None,
                          error: str | None = None) -> ToolExecution:
    execution = ToolExecution(
        run_pk=run.id,
        tool_name=tool_name,
        component=component,
        implementation=implementation,
        tool_version=tool_version,
        binary_path=binary_path,
        status=status,
        returncode=returncode,
        duration_ms=duration_ms,
        argv=argv or [],
        summary=summary or {},
        raw_output_path=raw_output_path,
        error=error,
    )
    session.add(execution)
    session.flush()
    return execution


def add_evidence(session: Session, run: AnalysisRun, sample: Sample, items: Iterable[dict],
                 *, tool_execution: ToolExecution | None = None) -> list[Evidence]:
    """Bulk-insert normalised evidence rows, stamping provenance on each."""
    created: list[Evidence] = []
    for item in items:
        row = Evidence(
            evidence_id=generate_evidence_id(),
            run_pk=run.id,
            sample_pk=sample.id,
            tool_execution_pk=tool_execution.id if tool_execution else None,
            category=item.get("category", "observation"),
            key=str(item.get("key", ""))[:192],
            value=str(item.get("value", "")),
            description=str(item.get("description", "")),
            source_tool=item.get("source_tool", tool_execution.tool_name if tool_execution else "unknown"),
            source_component=item.get("source_component", "static"),
            implementation=item.get(
                "implementation",
                tool_execution.implementation if tool_execution else "fallback",
            ),
            confidence=float(item.get("confidence", 0.5)),
            weight=float(item.get("weight", 1.0)),
            direction=item.get("direction", "neutral"),
            severity=item.get("severity", "informational"),
            attack_technique=item.get("attack_technique"),
            context=item.get("context", {}),
        )
        session.add(row)
        created.append(row)

    if created and tool_execution is not None:
        tool_execution.evidence_count = (tool_execution.evidence_count or 0) + len(created)
    session.flush()
    return created


def get_evidence(session: Session, run: AnalysisRun, *, category: str = "",
                 direction: str = "") -> list[Evidence]:
    stmt = select(Evidence).where(Evidence.run_pk == run.id)
    if category:
        stmt = stmt.where(Evidence.category == category)
    if direction:
        stmt = stmt.where(Evidence.direction == direction)
    return list(session.scalars(stmt.order_by(Evidence.id)).all())


def evidence_category_counts(session: Session, run: AnalysisRun) -> dict:
    rows = session.execute(
        select(Evidence.category, func.count(Evidence.id))
        .where(Evidence.run_pk == run.id)
        .group_by(Evidence.category)
    ).all()
    return {category: count for category, count in rows}


# ==========================================================================
# Features, classification, explainability (Components 7-9)
# ==========================================================================
def save_feature_vector(session: Session, run: AnalysisRun, *, schema_version: str,
                        names: list[str], values: list[float],
                        groups: dict | None = None) -> FeatureVector:
    vector = FeatureVector(
        run_pk=run.id,
        schema_version=schema_version,
        feature_count=len(names),
        feature_names=names,
        values=values,
        groups=groups or {},
    )
    session.add(vector)
    session.flush()
    return vector


def save_classification(session: Session, run: AnalysisRun, vector: FeatureVector | None,
                        *, model_name: str, label: str, probability: float,
                        calibrated: float, threshold: float, confidence_band: str,
                        calibration_method: str = "none", model_version: str = "1.0.0",
                        model_source: str = "trained",
                        training_metrics: dict | None = None) -> Classification:
    classification = Classification(
        run_pk=run.id,
        feature_vector_pk=vector.id if vector else None,
        model_name=model_name,
        model_version=model_version,
        model_source=model_source,
        label=label,
        probability_malicious=probability,
        calibrated_probability=calibrated,
        calibration_method=calibration_method,
        decision_threshold=threshold,
        confidence_band=confidence_band,
        training_metrics=training_metrics or {},
    )
    session.add(classification)
    session.flush()
    return classification


def save_shap_values(session: Session, classification: Classification,
                     entries: Iterable[dict]) -> list[ShapValue]:
    rows = []
    for rank, entry in enumerate(entries, start=1):
        row = ShapValue(
            classification_pk=classification.id,
            rank=rank,
            feature_name=entry["feature"],
            feature_label=entry.get("label", entry["feature"]),
            feature_value=float(entry.get("value", 0.0)),
            shap_value=float(entry.get("shap_value", 0.0)),
            base_value=float(entry.get("base_value", 0.0)),
            direction=entry.get("direction", "neutral"),
            explanation=entry.get("explanation", ""),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


# ==========================================================================
# Assessment (Component 10)
# ==========================================================================
def save_assessment(session: Session, run: AnalysisRun, payload: dict) -> AssessmentSnapshot:
    snapshot = AssessmentSnapshot(
        run_pk=run.id,
        iteration=payload.get("iteration", 0),
        supporting_count=payload.get("supporting_count", 0),
        contradictory_count=payload.get("contradictory_count", 0),
        neutral_count=payload.get("neutral_count", 0),
        supporting_weight=payload.get("supporting_weight", 0.0),
        contradictory_weight=payload.get("contradictory_weight", 0.0),
        missing_evidence=payload.get("missing_evidence", []),
        coverage=payload.get("coverage", {}),
        sufficiency_score=payload.get("sufficiency_score", 0.0),
        is_sufficient=payload.get("is_sufficient", False),
        recommendation=payload.get("recommendation", "continue"),
        rationale=payload.get("rationale", ""),
    )
    session.add(snapshot)
    session.flush()
    return snapshot


# ==========================================================================
# Dynamic analysis (Component 11)
# ==========================================================================
def create_dynamic_run(session: Session, run: AnalysisRun, **fields: Any) -> DynamicRun:
    dynamic = DynamicRun(run_pk=run.id, **fields)
    session.add(dynamic)
    session.flush()
    return dynamic


def add_dynamic_events(session: Session, dynamic: DynamicRun,
                       events: Iterable[dict]) -> list[DynamicEvent]:
    rows = []
    for event in events:
        row = DynamicEvent(
            dynamic_run_pk=dynamic.id,
            source=event.get("source", "unknown"),
            event_code=event.get("event_code"),
            offset_ms=int(event.get("offset_ms", 0)),
            category=event.get("category", "other"),
            process_name=event.get("process"),
            process_id=event.get("pid"),
            operation=event.get("operation", ""),
            target=event.get("target", ""),
            result=event.get("result"),
            severity=event.get("severity", "informational"),
            detail=event.get("detail", {}),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


# ==========================================================================
# Correlation + intelligence (Component 12)
# ==========================================================================
def save_attack_mappings(session: Session, run: AnalysisRun,
                         mappings: Iterable[dict]) -> list[AttackMapping]:
    seen: set[tuple[str, str | None]] = set()
    existing = session.scalars(
        select(AttackMapping).where(AttackMapping.run_pk == run.id)
    ).all()
    for row in existing:
        seen.add((row.technique_id, row.subtechnique_id))

    rows = []
    for mapping in mappings:
        key = (mapping["technique_id"], mapping.get("subtechnique_id"))
        if key in seen:
            continue
        seen.add(key)
        row = AttackMapping(
            run_pk=run.id,
            tactic_id=mapping.get("tactic_id", ""),
            tactic_name=mapping.get("tactic_name", ""),
            technique_id=mapping["technique_id"],
            technique_name=mapping.get("technique_name", ""),
            subtechnique_id=mapping.get("subtechnique_id"),
            subtechnique_name=mapping.get("subtechnique_name"),
            confidence=float(mapping.get("confidence", 0.5)),
            evidence_count=int(mapping.get("evidence_count", 0)),
            rationale=mapping.get("rationale", ""),
            evidence_refs=mapping.get("evidence_refs", []),
            source=mapping.get("source", "static"),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def save_iocs(session: Session, run: AnalysisRun, sample: Sample,
              iocs: Iterable[dict]) -> list[Ioc]:
    seen: set[tuple[str, str]] = {
        (row.ioc_type, row.value)
        for row in session.scalars(select(Ioc).where(Ioc.run_pk == run.id)).all()
    }
    rows = []
    for entry in iocs:
        key = (entry["type"], entry["value"])
        if key in seen:
            continue
        seen.add(key)
        row = Ioc(
            run_pk=run.id,
            sample_pk=sample.id,
            ioc_type=entry["type"],
            value=entry["value"],
            defanged_value=entry.get("defanged", entry["value"]),
            context=entry.get("context", ""),
            source_tool=entry.get("source_tool", ""),
            source_component=entry.get("source_component", "static"),
            confidence=float(entry.get("confidence", 0.5)),
            is_benign_known=bool(entry.get("known_benign", False)),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def save_similar_samples(session: Session, run: AnalysisRun, sample: Sample,
                         matches: Iterable[dict]) -> list[SimilarSample]:
    rows = []
    for match in matches:
        row = SimilarSample(
            run_pk=run.id,
            sample_pk=sample.id,
            matched_sample_pk=match["matched_sample_pk"],
            method=match["method"],
            score=float(match.get("score", 0.0)),
            distance=match.get("distance"),
            implementation=match.get("implementation", "fallback"),
            note=match.get("note", ""),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


# ==========================================================================
# AI insights + reports (Components 13, 14)
# ==========================================================================
def save_insights(session: Session, run: AnalysisRun, insights: Iterable[dict]) -> list[AiInsight]:
    rows = []
    for index, insight in enumerate(insights):
        row = AiInsight(
            run_pk=run.id,
            kind=insight.get("kind", "summary"),
            order_index=insight.get("order", index),
            title=insight.get("title", ""),
            body=insight.get("body", ""),
            confidence=float(insight.get("confidence", 0.5)),
            backend=insight.get("backend", "local"),
            model=insight.get("model"),
            grounded_in=insight.get("grounded_in", []),
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def create_report(session: Session, run: AnalysisRun, sample: Sample, *, fmt: str,
                  path: str, title: str, size: int, sha256: str | None = None,
                  report_type: str = "full", generated_by: str = "malsight") -> Report:
    report = Report(
        report_id=generate_report_id(),
        run_pk=run.id,
        sample_pk=sample.id,
        report_type=report_type,
        fmt=fmt,
        title=title,
        path=path,
        size=size,
        sha256=sha256,
        generated_by=generated_by,
    )
    session.add(report)
    session.flush()
    return report


def get_report(session: Session, report_id: str) -> Report | None:
    return session.scalar(
        select(Report).where(Report.report_id == report_id).options(
            selectinload(Report.sample), selectinload(Report.run)
        )
    )


# ==========================================================================
# Audit trail
# ==========================================================================
def audit(session: Session, *, action: str, actor: str = "analyst",
          target_type: str = "", target_id: str = "", outcome: str = "success",
          source_ip: str | None = None, control: str | None = None,
          detail: dict | None = None) -> AuditLog:
    entry = AuditLog(
        actor=actor,
        action=action,
        target_type=target_type,
        target_id=target_id,
        outcome=outcome,
        source_ip=source_ip,
        control=control,
        detail=detail or {},
    )
    session.add(entry)
    session.flush()
    log.info("audit", extra=safe_extra(entry.to_dict()))
    return entry


def recent_audit(session: Session, limit: int = 50) -> list[AuditLog]:
    return list(session.scalars(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)
    ).all())


# ==========================================================================
# Dashboard aggregates (Component 15)
# ==========================================================================
def _latest_run_ids():
    """Subquery: the id of each sample's most recent run."""
    return select(func.max(AnalysisRun.id)).group_by(AnalysisRun.sample_pk)


def dashboard_stats(session: Session) -> dict:
    total_samples = session.scalar(select(func.count(Sample.id))) or 0
    total_runs = session.scalar(select(func.count(AnalysisRun.id))) or 0

    # Verdicts and severities are counted per sample, from its latest run.
    # Counting every run would count a re-analysed sample once per run, so the
    # verdict figures could add up to more than the number of samples.
    current = (AnalysisRun.id.in_(_latest_run_ids()),
               AnalysisRun.status == RunStatus.COMPLETED)
    verdict_rows = session.execute(
        select(AnalysisRun.verdict, func.count(AnalysisRun.id))
        .where(*current)
        .group_by(AnalysisRun.verdict)
    ).all()
    verdicts = {verdict: count for verdict, count in verdict_rows}

    severity_rows = session.execute(
        select(AnalysisRun.severity, func.count(AnalysisRun.id))
        .where(*current)
        .group_by(AnalysisRun.severity)
    ).all()

    top_techniques = session.execute(
        select(AttackMapping.technique_id, AttackMapping.technique_name,
               func.count(AttackMapping.id).label("hits"))
        .group_by(AttackMapping.technique_id, AttackMapping.technique_name)
        .order_by(func.count(AttackMapping.id).desc())
        .limit(8)
    ).all()

    avg_duration = session.scalar(
        select(func.avg(AnalysisRun.duration_ms))
        .where(AnalysisRun.status == RunStatus.COMPLETED)
    ) or 0

    return {
        "total_samples": total_samples,
        "total_runs": total_runs,
        "malicious": verdicts.get("malicious", 0),
        "suspicious": verdicts.get("suspicious", 0),
        "benign": verdicts.get("benign", 0),
        "unknown": verdicts.get("unknown", 0),
        "severity": {severity: count for severity, count in severity_rows},
        "top_techniques": [
            {"technique_id": tid, "technique": name, "hits": hits}
            for tid, name, hits in top_techniques
        ],
        "total_iocs": session.scalar(select(func.count(Ioc.id))) or 0,
        "total_evidence": session.scalar(select(func.count(Evidence.id))) or 0,
        "avg_duration_ms": int(avg_duration),
    }
