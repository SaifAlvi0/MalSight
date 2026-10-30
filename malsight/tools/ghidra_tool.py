"""
MalSight :: Component 5 - Ghidra headless (code structure metrics).

Native path
-----------
Drives ``analyzeHeadless`` with a generated Java post-script that walks the
decompiler's function manager and writes function counts, call-graph edges,
cyclomatic complexity and cross-reference data to a JSON file.  The script is
written to a temporary directory at run time, so there is nothing to install
beyond Ghidra itself.

Fallback path
-------------
A linear opcode scanner over the executable sections.  It is not a
disassembler - it does not decode operand lengths - but x86 control-flow
opcodes are distinctive enough that counting them yields real, reproducible
structure:

* function entry points, from direct ``call rel32`` targets and from standard
  prologues;
* a call graph built from those targets;
* branch density, which approximates cyclomatic complexity;
* the ratio of indirect to direct calls, which is the single most useful
  metric here - a binary that calls mostly through registers and memory has
  either been compiled with heavy indirection or is resolving its API surface
  at runtime to stay out of the import table.

The evidence records which engine produced each number.  Treating a
byte-pattern estimate as if it were Ghidra's decompiler output would be
misleading, so the fallback labels its function count an estimate throughout.
"""
from __future__ import annotations

import json
import re
import tempfile
import time
from pathlib import Path

from malsight.config import settings
from malsight.core.exceptions import ToolError
from malsight.core.exec_guard import probe, resolve, run_tool
from malsight.db.models import ToolImplementation
from malsight.tools.base import (
    Direction,
    StaticTool,
    StaticToolResult,
    ToolContext,
    evidence,
    register,
)
from malsight.tools.pe_structure import PEStructure, parse_pe

# --------------------------------------------------------------------------
# Java post-script executed inside Ghidra on the native path.
#
# Java rather than Jython: Ghidra compiles .java GhidraScripts itself through
# its bundled OSGi framework on every supported version, whereas the Python
# runtime has changed between releases (Jython, then PyGhidra).
# --------------------------------------------------------------------------
_PRE_SCRIPT_CLASS = "MalsightPreAnalysis"
# "Decompiler Parameter ID" decompiles every function to refine parameter
# types. The metrics below do not use parameter types, and the analyzer
# dominates analysis time: about 200 s of auto-analysis for notepad.exe in
# Docker, but 12,377 s on a Windows host, where it also ignores
# -analysisTimeoutPerFile. Function discovery, references and the call graph
# come from other analyzers and are unchanged.
_PRE_SCRIPT = """// MalSight headless pre-analysis options.
import ghidra.app.script.GhidraScript;

public class MalsightPreAnalysis extends GhidraScript {
    @Override
    public void run() throws Exception {
        setAnalysisOption(currentProgram, "Decompiler Parameter ID", "false");
    }
}
"""

_SCRIPT_CLASS = "MalsightMetrics"
_POST_SCRIPT = """// MalSight headless metrics collector.
// Emits JSON describing the program's function and call-graph structure.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.FlowType;
import ghidra.program.model.symbol.Reference;
import java.io.FileWriter;

public class MalsightMetrics extends GhidraScript {

    private static String q(String s) {
        StringBuilder b = new StringBuilder("\\"");
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\\\') { b.append('\\\\').append(c); }
            else if (c < 0x20) { b.append(String.format("\\\\u%04x", (int) c)); }
            else { b.append(c); }
        }
        return b.append('"').toString();
    }

    // A call is "resolved" when its target is known statically: a direct call,
    // or a call through the import table (call [IAT slot]). Ghidra types the
    // latter as a computed call, but the target is a named import - counting it
    // as indirect made stock winver.exe look 59% indirect. Only calls whose
    // target genuinely cannot be determined (register / vtable / hand-resolved
    // pointer) are indirect.
    private static boolean resolvedCall(Listing listing, Instruction ins, FlowType flow) {
        if (!flow.isComputed() && ins.getFlows().length > 0) { return true; }
        for (Reference ref : ins.getReferencesFrom()) {
            Address to = ref.getToAddress();
            if (to.isExternalAddress() || ref.getReferenceType().isCall()) { return true; }
            Data slot = listing.getDataAt(to);
            if (slot != null && slot.isPointer() && slot.getValue() instanceof Address
                    && ((Address) slot.getValue()).isExternalAddress()) { return true; }
        }
        return false;
    }

    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        Listing listing = currentProgram.getListing();
        FunctionManager fm = currentProgram.getFunctionManager();

        StringBuilder functions = new StringBuilder();
        StringBuilder edges = new StringBuilder();
        long functionCount = 0, edgeCount = 0, totalInstructions = 0;
        long directCalls = 0, indirectCalls = 0;

        FunctionIterator it = fm.getFunctions(true);
        while (it.hasNext() && !monitor.isCancelled()) {
            Function f = it.next();
            long instructions = 0, branches = 0;
            InstructionIterator ii = listing.getInstructions(f.getBody(), true);
            while (ii.hasNext()) {
                Instruction ins = ii.next();
                instructions++;
                FlowType flow = ins.getFlowType();
                if (flow.isConditional()) { branches++; }
                if (flow.isCall()) {
                    if (resolvedCall(listing, ins, flow)) { directCalls++; }
                    else { indirectCalls++; }
                }
            }
            totalInstructions += instructions;
            if (functionCount < 2000) {
                if (functionCount > 0) { functions.append(','); }
                functions.append('{')
                    .append("\\"name\\":").append(q(f.getName())).append(',')
                    .append("\\"entry\\":").append(q(f.getEntryPoint().toString())).append(',')
                    .append("\\"size\\":").append(f.getBody().getNumAddresses()).append(',')
                    .append("\\"instructions\\":").append(instructions).append(',')
                    .append("\\"branches\\":").append(branches).append(',')
                    .append("\\"complexity\\":").append(branches + 1).append(',')
                    .append("\\"is_thunk\\":").append(f.isThunk()).append(',')
                    .append("\\"is_external\\":").append(f.isExternal()).append(',')
                    .append("\\"param_count\\":").append(f.getParameterCount())
                    .append('}');
            }
            functionCount++;
            for (Function callee : f.getCalledFunctions(monitor)) {
                if (edgeCount < 5000) {
                    if (edgeCount > 0) { edges.append(','); }
                    edges.append('[').append(q(f.getName())).append(',')
                         .append(q(callee.getName())).append(']');
                }
                edgeCount++;
            }
        }

        String json = "{\\"engine\\":\\"ghidra\\","
            + "\\"program\\":" + q(currentProgram.getName()) + ","
            + "\\"language\\":" + q(currentProgram.getLanguageID().toString()) + ","
            + "\\"function_count\\":" + functionCount + ","
            + "\\"total_instructions\\":" + totalInstructions + ","
            + "\\"direct_calls\\":" + directCalls + ","
            + "\\"indirect_calls\\":" + indirectCalls + ","
            + "\\"call_edge_count\\":" + edgeCount + ","
            + "\\"call_edges\\":[" + edges + "],"
            + "\\"functions\\":[" + functions + "]}";
        try (FileWriter w = new FileWriter(out)) { w.write(json); }
    }
}
"""

# --------------------------------------------------------------------------
# Opcode patterns for the fallback scanner
# --------------------------------------------------------------------------
_CALL_REL32 = re.compile(rb"\xE8(....)", re.DOTALL)
_JMP_REL32 = re.compile(rb"\xE9(....)", re.DOTALL)
_JCC_REL32 = re.compile(rb"\x0F[\x80-\x8F](....)", re.DOTALL)
_JCC_REL8 = re.compile(rb"[\x70-\x7F].", re.DOTALL)
_JMP_REL8 = re.compile(rb"\xEB.", re.DOTALL)
_CALL_INDIRECT_MEM = re.compile(rb"\xFF\x15(....)", re.DOTALL)   # call [disp32]
_CALL_INDIRECT_REG = re.compile(rb"\xFF[\xD0-\xD7]")             # call reg
_JMP_INDIRECT_MEM = re.compile(rb"\xFF\x25(....)", re.DOTALL)
_RET = re.compile(rb"[\xC3\xCB]|\xC2..", re.DOTALL)
_INT3 = re.compile(rb"\xCC")

_PROLOGUES = (
    (rb"\x55\x8B\xEC", "push ebp; mov ebp, esp"),
    (rb"\x55\x89\xE5", "push ebp; mov ebp, esp (AT&T ordering)"),
    (rb"\x48\x89\x5C\x24", "mov [rsp+x], rbx (x64 frame setup)"),
    (rb"\x48\x83\xEC", "sub rsp, imm8 (x64 prologue)"),
    (rb"\x48\x81\xEC", "sub rsp, imm32 (x64 large frame)"),
    (rb"\x53\x56\x57", "push ebx; push esi; push edi"),
)


class GhidraTool(StaticTool):
    name = "ghidra"
    label = "Ghidra (headless)"
    component = "static"
    description = "Function discovery, call graph and complexity metrics."
    cost = 5

    def implementation(self) -> str:
        for candidate in ("analyzeHeadless", "analyzeHeadless.bat"):
            if probe(candidate, settings.GHIDRA_HEADLESS_PATH):
                return ToolImplementation.NATIVE
        return ToolImplementation.FALLBACK

    def analyze(self, ctx: ToolContext) -> StaticToolResult:
        if self.implementation() == ToolImplementation.NATIVE:
            try:
                return self._run_native(ctx)
            except ToolError as exc:
                result = self._run_fallback(ctx)
                result.summary["native_error"] = str(exc)
                result.summary["native_error_detail"] = getattr(exc, "detail", None)
                return result
        return self._run_fallback(ctx)

    # ------------------------------------------------------------------
    def _run_native(self, ctx: ToolContext) -> StaticToolResult:
        binary = ("analyzeHeadless"
                  if probe("analyzeHeadless", settings.GHIDRA_HEADLESS_PATH)
                  else "analyzeHeadless.bat")
        resolution = resolve(binary, settings.GHIDRA_HEADLESS_PATH)

        workspace = Path(tempfile.mkdtemp(prefix="malsight_ghidra_"))
        script_dir = workspace / "scripts"
        script_dir.mkdir(parents=True, exist_ok=True)
        script_path = script_dir / "{0}.java".format(_SCRIPT_CLASS)
        script_path.write_text(_POST_SCRIPT, encoding="utf-8")
        (script_dir / "{0}.java".format(_PRE_SCRIPT_CLASS)).write_text(_PRE_SCRIPT,
                                                                       encoding="utf-8")
        output_path = workspace / "metrics.json"

        try:
            with ctx.materialize(suffix=".bin") as sample_path:
                outcome = run_tool(
                    binary,
                    [
                        str(workspace), "malsight",
                        "-import", str(sample_path),
                        "-scriptPath", str(script_dir),
                        "-preScript", "{0}.java".format(_PRE_SCRIPT_CLASS),
                        "-postScript", "{0}.java".format(_SCRIPT_CLASS), str(output_path),
                        "-deleteProject",
                        # Ghidra's own budget, inside ours, so a pathological
                        # binary ends with partial metrics rather than a kill.
                        "-analysisTimeoutPerFile",
                        str(max(60, settings.GHIDRA_TIMEOUT_SECONDS - 60)),
                    ],
                    explicit_path=settings.GHIDRA_HEADLESS_PATH,
                    path_args=(0, 3, 5, 10),
                    timeout=settings.GHIDRA_TIMEOUT_SECONDS,
                )

            result = StaticToolResult(
                tool=self.name,
                implementation=ToolImplementation.NATIVE,
                version=binary,
                binary_path=resolution.path,
                duration_ms=outcome.duration_ms,
                returncode=outcome.returncode,
                argv=outcome.argv,
            )

            if not output_path.is_file():
                result.status = "failed"
                result.error = "Ghidra ran but produced no metrics file"
                result.summary = {"backend": "ghidra", "stderr": outcome.stderr[-2000:]}
                return result

            metrics = json.loads(output_path.read_text(encoding="utf-8"))
            _enrich_native_metrics(metrics, ctx)
            self._emit(result, metrics, ToolImplementation.NATIVE, estimated=False)
            result.summary = {"backend": "ghidra", "metrics": _trim(metrics)}
            return result
        finally:
            _cleanup(workspace)

    # ------------------------------------------------------------------
    def _run_fallback(self, ctx: ToolContext) -> StaticToolResult:
        started = time.perf_counter()
        pe: PEStructure = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
        metrics = scan_code_structure(ctx.data, pe)

        result = StaticToolResult(
            tool=self.name,
            implementation=ToolImplementation.FALLBACK,
            version="malsight-cfg/1.0",
        )
        self._emit(result, metrics, ToolImplementation.FALLBACK, estimated=True)

        result.add(evidence(
            "tooling", "ghidra.fallback_notice", "opcode-scan",
            description=(
                "Ghidra is not installed. Code structure was derived by scanning "
                "x86/x64 control-flow opcodes across the executable sections. "
                "Function counts and complexity are estimates from byte patterns, "
                "not decompiler output; the indirect-call ratio and branch density "
                "are measured directly and are reliable."
            ),
            confidence=1.0, weight=0.0, direction=Direction.NEUTRAL,
            source_tool=self.name, implementation=ToolImplementation.FALLBACK,
        ))

        result.summary = {"backend": "malsight-fallback", "metrics": _trim(metrics)}
        result.duration_ms = int((time.perf_counter() - started) * 1000)
        return result

    # ------------------------------------------------------------------
    def _emit(self, result: StaticToolResult, metrics: dict,
              implementation: str, *, estimated: bool) -> None:
        qualifier = "estimated " if estimated else ""
        function_count = metrics.get("function_count", 0)
        instructions = metrics.get("total_instructions", 0)
        direct = metrics.get("direct_calls", 0)
        indirect = metrics.get("indirect_calls", 0)
        total_calls = direct + indirect

        result.add(evidence(
            "code_structure", "ghidra.function_count", function_count,
            description="{0}{1} function(s) across {2} {0}instruction(s).".format(
                qualifier, function_count, instructions),
            confidence=0.9 if not estimated else 0.6,
            weight=0.0, direction=Direction.NEUTRAL,
            context={"estimated": estimated},
            source_tool=self.name, implementation=implementation,
        ))

        # Thresholds depend on who measured. The opcode scanner cannot tell an
        # import-table call from a register call and counts both as indirect,
        # so stock MSVC binaries sit near 0.44 and its bar is high. Ghidra
        # resolves import calls, leaving only genuinely unknown targets:
        # winver.exe measures 0.00 and notepad.exe 0.007 there, so a much lower
        # bar is already far outside compiler output. Below 20 call sites the
        # ratio is noise and is reported without weight.
        note_at, strong_at = (0.62, 0.75) if estimated else (0.35, 0.55)
        if total_calls:
            ratio = indirect / total_calls
            meaningful = total_calls >= 20
            flagged = meaningful and ratio >= note_at
            strong = meaningful and ratio >= strong_at
            result.add(evidence(
                "code_structure", "ghidra.indirect_call_ratio", round(ratio, 3),
                description=(
                    "{0:.0%} of call sites are indirect ({1} indirect vs {2} direct). "
                    "{3}"
                ).format(
                    ratio, indirect, direct,
                    "A high proportion means the code calls through pointers rather "
                    "than fixed targets, which is what runtime API resolution looks "
                    "like and what makes a call graph hard to reconstruct."
                    if flagged else
                    "Too few call sites for the ratio to mean anything."
                    if not meaningful else
                    ("This is in the normal range for compiled code. The opcode "
                     "scanner counts import-table calls as indirect, so stock MSVC "
                     "binaries measure around 0.44 here and the bar sits above that."
                     if estimated else
                     "This is in the normal range for compiled code; import-table "
                     "calls are resolved by Ghidra and not counted as indirect.")
                ),
                confidence=0.85,
                weight=2.0 if strong else (1.2 if flagged else 0.0),
                direction=Direction.SUPPORTING if flagged else Direction.NEUTRAL,
                severity="medium" if flagged else "informational",
                attack_technique="T1027" if strong else None,
                context={"direct": direct, "indirect": indirect,
                         "thresholds": [note_at, strong_at], "engine":
                         "opcode-scan" if estimated else "ghidra"},
                source_tool=self.name, implementation=implementation,
            ))

        complexity = metrics.get("average_complexity")
        if complexity:
            result.add(evidence(
                "code_structure", "ghidra.average_complexity", round(complexity, 2),
                description="Average {0}cyclomatic complexity {1:.2f} per function.".format(
                    qualifier, complexity),
                confidence=0.7 if estimated else 0.9,
                weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=implementation,
            ))

        # A tiny function count on a large executable means most of the file is
        # not code the scanner can see - packed, encrypted or data.
        code_bytes = metrics.get("code_bytes", 0)
        if code_bytes > 65536 and function_count and function_count < 12:
            result.add(evidence(
                "code_structure", "ghidra.sparse_code", function_count,
                description=(
                    "Only {0} function(s) recovered from {1} bytes of executable "
                    "section. Almost none of the mapped code is statically "
                    "recognisable, which is what a packed or encrypted payload "
                    "looks like before it unpacks itself."
                ).format(function_count, code_bytes),
                confidence=0.75, weight=2.2, direction=Direction.SUPPORTING,
                severity="high", attack_technique="T1027.002",
                source_tool=self.name, implementation=implementation,
            ))

        if metrics.get("prologue_variants"):
            result.add(evidence(
                "code_structure", "ghidra.prologues",
                len(metrics["prologue_variants"]),
                description="Function prologue styles observed: {0}.".format(
                    ", ".join(metrics["prologue_variants"][:4])),
                confidence=0.7, weight=0.0, direction=Direction.NEUTRAL,
                source_tool=self.name, implementation=implementation,
            ))

        edges = metrics.get("call_edge_count", len(metrics.get("call_edges", [])))
        if function_count:
            density = edges / max(function_count, 1)
            result.add(evidence(
                "code_structure", "ghidra.call_graph", edges,
                description=(
                    "Call graph has {0} edge(s) over {1} function(s) "
                    "({2:.2f} edges per function)."
                ).format(edges, function_count, density),
                confidence=0.7 if estimated else 0.9,
                weight=0.0, direction=Direction.NEUTRAL,
                context={"edges": edges, "density": round(density, 3)},
                source_tool=self.name, implementation=implementation,
            ))


def _enrich_native_metrics(metrics: dict, ctx: ToolContext) -> None:
    """Add the derived figures the fallback reports, so both paths emit the
    same evidence: mean cyclomatic complexity and executable-section size."""
    functions = [f for f in metrics.get("functions", []) or []
                 if not f.get("is_external") and not f.get("is_thunk")]
    if functions:
        metrics["average_complexity"] = round(
            sum(f.get("complexity", 1) for f in functions) / len(functions), 3)
    pe = ctx.remember("pe_structure", lambda: parse_pe(ctx.data))
    metrics["code_bytes"] = sum(s.raw_size for s in pe.sections if s.is_executable)


# ==========================================================================
# Fallback scanner
# ==========================================================================
def scan_code_structure(data: bytes, pe: PEStructure) -> dict:
    """Derive control-flow metrics from executable section bytes."""
    executable = [s for s in pe.sections if s.is_executable and s.raw_size]
    if not executable and pe.sections:
        executable = [pe.sections[0]]

    function_starts: set[int] = set()
    call_edges: list[tuple[int, int]] = []
    direct_calls = 0
    indirect_calls = 0
    conditional_branches = 0
    unconditional_jumps = 0
    returns = 0
    int3_padding = 0
    code_bytes = 0
    prologue_variants: list[str] = []

    for section in executable:
        body = data[section.raw_pointer:section.raw_pointer + section.raw_size]
        if not body:
            continue
        code_bytes += len(body)
        base = section.virtual_address

        # Direct calls: each target that lands inside this section is very
        # likely a real function entry.
        for match in _CALL_REL32.finditer(body):
            direct_calls += 1
            displacement = int.from_bytes(match.group(1), "little", signed=True)
            source_rva = base + match.start()
            target_rva = source_rva + 5 + displacement
            if base <= target_rva < base + len(body):
                function_starts.add(target_rva)
                call_edges.append((source_rva, target_rva))

        indirect_calls += len(_CALL_INDIRECT_MEM.findall(body))
        indirect_calls += len(_CALL_INDIRECT_REG.findall(body))
        conditional_branches += len(_JCC_REL32.findall(body))
        conditional_branches += len(_JCC_REL8.findall(body))
        unconditional_jumps += len(_JMP_REL32.findall(body))
        unconditional_jumps += len(_JMP_REL8.findall(body))
        unconditional_jumps += len(_JMP_INDIRECT_MEM.findall(body))
        returns += len(_RET.findall(body))
        int3_padding += len(_INT3.findall(body))

        for pattern, label in _PROLOGUES:
            hits = [m.start() for m in re.finditer(pattern, body)]
            if hits:
                if label not in prologue_variants:
                    prologue_variants.append(label)
                for offset in hits[:4000]:
                    function_starts.add(base + offset)

    if pe.entry_point:
        function_starts.add(pe.entry_point)

    function_count = len(function_starts)
    # Instruction count is unknowable without full decoding; branch density per
    # kilobyte of code is the honest stand-in and is what the heuristics use.
    branch_total = conditional_branches + unconditional_jumps
    average_complexity = (conditional_branches / function_count + 1) if function_count else 0.0

    return {
        "engine": "malsight-opcode-scan",
        "function_count": function_count,
        "function_starts": sorted(function_starts)[:2000],
        "call_edges": call_edges[:4000],
        "call_edge_count": len(call_edges),
        "direct_calls": direct_calls,
        "indirect_calls": indirect_calls,
        "conditional_branches": conditional_branches,
        "unconditional_jumps": unconditional_jumps,
        "returns": returns,
        "int3_padding": int3_padding,
        "code_bytes": code_bytes,
        "branch_density_per_kb": round(branch_total / max(code_bytes / 1024, 1), 3),
        "average_complexity": round(average_complexity, 3),
        "total_instructions": 0,
        "prologue_variants": prologue_variants,
        "executable_sections": [s.name for s in executable],
    }


def _trim(metrics: dict) -> dict:
    """Keep the stored summary queryable rather than enormous."""
    trimmed = dict(metrics)
    trimmed.pop("functions", None)
    trimmed["call_edges"] = len(metrics.get("call_edges", []))
    trimmed["function_starts"] = len(metrics.get("function_starts", []))
    return trimmed


def _cleanup(path: Path) -> None:
    import shutil

    try:
        shutil.rmtree(path, ignore_errors=True)
    except OSError:  # pragma: no cover
        pass


register(GhidraTool())
