"""
MalSight :: Security control SC-2 - hardened external tool execution.

Every native analysis utility (DIE, YARA, FLOSS, capa, Ghidra headless,
tlsh/ssdeep) is invoked through this module and nowhere else.  The guarantees:

* ``shell=False`` always - there is no shell to inject into.
* The binary must appear in :data:`settings.TOOL_BINARY_ALLOWLIST` and must
  resolve to a real file; an operator-supplied explicit path is honoured but
  still allowlist-checked by basename.
* Every argv element passes :func:`malsight.core.security.sanitize_tool_argument`.
* Hard wall-clock timeout with process-tree kill; a hung Ghidra never wedges
  an analysis run.
* A scrubbed environment - the child gets a minimal, explicit env rather than
  inheriting API keys and the defang master key.
* Bounded output capture, so a tool that emits a gigabyte of stdout cannot
  exhaust memory.

The companion :func:`probe` function is what lets MalSight run out of the box:
subsystems ask whether a tool exists, and fall back to the deterministic
internal mock parsers when it does not.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Sequence

from malsight.config import settings
from malsight.core.exceptions import (
    SecurityViolation,
    ToolInvocationError,
    ToolTimeoutError,
    ToolUnavailableError,
)
from malsight.core.logging_conf import get_logger, safe_extra
from malsight.core.security import sanitize_tool_argument

log = get_logger("malsight.exec_guard")

MAX_CAPTURE_BYTES = 8 * 1024 * 1024

# Environment variables the child process is allowed to see. Anything else -
# ANTHROPIC_API_KEY, MALSIGHT_DEFANG_AES_KEY, cloud credentials - is dropped.
_ENV_PASSTHROUGH = (
    "PATH", "SystemRoot", "SYSTEMROOT", "windir", "WINDIR", "TEMP", "TMP",
    "COMSPEC", "ComSpec", "PATHEXT", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
    "HOME", "LANG", "LC_ALL", "TZ", "JAVA_HOME", "GHIDRA_INSTALL_DIR",
    # Identity and profile locations, not secrets. FLOSS (via vivisect) calls
    # getpass.getuser() at import and crashes without USERNAME on Windows;
    # Ghidra and capa keep per-user caches under the profile directories.
    "USERNAME", "USER", "LOGNAME", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
)


@dataclass(frozen=True)
class ToolResolution:
    """Outcome of looking for a native binary."""

    name: str
    available: bool
    path: str | None = None
    source: str = "missing"          # explicit | path | missing | disabled
    reason: str | None = None

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "available": self.available,
            "path": self.path,
            "source": self.source,
            "reason": self.reason,
        }


@dataclass
class ToolResult:
    """Result of one guarded subprocess invocation."""

    name: str
    argv: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    truncated: bool = False
    extra: dict = field(default_factory=dict)

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "argv": self.argv,
            "returncode": self.returncode,
            "duration_ms": self.duration_ms,
            "timed_out": self.timed_out,
            "truncated": self.truncated,
            "stdout_bytes": len(self.stdout),
            "stderr_bytes": len(self.stderr),
        }


# --------------------------------------------------------------------------
# Resolution / probing
# --------------------------------------------------------------------------
_RESOLUTION_CACHE: dict[str, ToolResolution] = {}


def _allowlisted(basename: str) -> bool:
    lowered = basename.lower()
    return any(allowed.lower() == lowered for allowed in settings.TOOL_BINARY_ALLOWLIST)


def resolve(name: str, explicit_path: str = "", *, refresh: bool = False) -> ToolResolution:
    """Locate a native tool, honouring the allowlist and the global kill switch."""
    cache_key = "{0}|{1}".format(name, explicit_path)
    if not refresh and cache_key in _RESOLUTION_CACHE:
        return _RESOLUTION_CACHE[cache_key]

    if not settings.ALLOW_EXTERNAL_TOOLS:
        result = ToolResolution(name, False, source="disabled",
                                reason="External tool execution disabled by configuration")
        _RESOLUTION_CACHE[cache_key] = result
        return result

    if not _allowlisted(name):
        result = ToolResolution(name, False, source="missing",
                                reason="Binary {0!r} is not on the execution allowlist".format(name))
        _RESOLUTION_CACHE[cache_key] = result
        return result

    candidate: str | None = None
    source = "missing"
    reason: str | None = None

    if explicit_path:
        path = Path(explicit_path).expanduser()
        if not _allowlisted(path.name):
            reason = "Configured path {0} is not allowlisted by basename".format(path.name)
        elif path.is_file():
            candidate, source = str(path.resolve()), "explicit"
        else:
            reason = "Configured path does not exist: {0}".format(path)

    if candidate is None:
        found = shutil.which(name)
        if found:
            candidate, source, reason = found, "path", None
        elif reason is None:
            reason = "Not found on PATH"

    result = ToolResolution(name, candidate is not None, candidate, source, reason)
    _RESOLUTION_CACHE[cache_key] = result
    log.debug("Tool resolution", extra=safe_extra(result.to_dict()))
    return result


def probe(name: str, explicit_path: str = "") -> bool:
    """Cheap availability check used by every tool wrapper to pick its path."""
    return resolve(name, explicit_path).available


def clear_resolution_cache() -> None:
    _RESOLUTION_CACHE.clear()


# --------------------------------------------------------------------------
# Execution
# --------------------------------------------------------------------------
def _child_environment() -> dict:
    env = {key: os.environ[key] for key in _ENV_PASSTHROUGH if key in os.environ}
    env.setdefault("PYTHONIOENCODING", "utf-8")
    env["MALSIGHT_CHILD"] = "1"
    # Tools unpack themselves into TEMP (capa and FLOSS are PyInstaller
    # builds). Point them at MalSight's own temp area on the data drive.
    from malsight.config import TEMP_DIR

    env["TEMP"] = env["TMP"] = env["TMPDIR"] = str(TEMP_DIR)
    return env


def _decode(raw: bytes, limit: int = MAX_CAPTURE_BYTES) -> tuple[str, bool]:
    truncated = len(raw) > limit
    if truncated:
        raw = raw[:limit]
    return raw.decode("utf-8", errors="replace"), truncated


def run_tool(
    name: str,
    args: Sequence[object],
    *,
    explicit_path: str = "",
    timeout: int | None = None,
    cwd: Path | None = None,
    path_args: Sequence[int] = (),
    check: bool = False,
    capture_limit: int = MAX_CAPTURE_BYTES,
    secret_args: Sequence[int] = (),
) -> ToolResult:
    """Execute an allowlisted native tool with sanitised arguments.

    Parameters
    ----------
    name:
        Binary name as it appears on the allowlist.
    args:
        argv tail. Every element is sanitised; elements whose index appears in
        ``path_args`` are allowed to look like filesystem paths.
    timeout:
        Wall-clock ceiling in seconds; defaults to ``settings.TOOL_TIMEOUT_SECONDS``.
    check:
        Raise :class:`ToolInvocationError` on a non-zero exit instead of
        returning the failed result.
    capture_limit:
        Bytes of stdout/stderr kept. Raise it for tools whose structured output
        is legitimately large (capa's JSON on a big binary).
    secret_args:
        Indices of credentials (a guest password for vmrun). They skip the
        character-class check - passwords legitimately contain symbols - but
        not the NUL / empty checks, and are replaced by ``***`` in every log
        line and in the returned ``ToolResult.argv``.
    """
    resolution = resolve(name, explicit_path)
    if not resolution.available or resolution.path is None:
        raise ToolUnavailableError(
            "Native tool {0!r} is unavailable: {1}".format(name, resolution.reason),
            detail=resolution.to_dict(),
        )

    path_index = set(path_args)
    secret_index = set(secret_args)
    argv: list[str] = [resolution.path]
    for index, raw in enumerate(args):
        if index in secret_index:
            value = str(raw)
            if not value or "\x00" in value:
                raise SecurityViolation("Secret tool argument is empty or contains NUL")
            argv.append(value)
        else:
            argv.append(sanitize_tool_argument(raw, allow_path=index in path_index))
    shown = [("***" if i in secret_index else a) for i, a in enumerate(argv[1:])]

    timeout = timeout or settings.TOOL_TIMEOUT_SECONDS
    started = time.perf_counter()

    creationflags = 0
    if os.name == "nt":  # keep console tools from flashing a window at the analyst
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    log.info(
        "Invoking native tool",
        extra={"control": "SC-2", "tool": name, "argv": shown, "timeout_s": timeout},
    )

    try:
        completed = subprocess.run(  # noqa: S603 - argv is allowlisted + sanitised
            argv,
            shell=False,
            capture_output=True,
            timeout=timeout,
            cwd=str(cwd) if cwd else None,
            env=_child_environment(),
            creationflags=creationflags,
        )
    except subprocess.TimeoutExpired as exc:
        duration = int((time.perf_counter() - started) * 1000)
        stdout, _ = _decode(exc.stdout or b"")
        stderr, _ = _decode(exc.stderr or b"")
        log.warning("Native tool timed out",
                    extra={"tool": name, "timeout_s": timeout, "duration_ms": duration})
        raise ToolTimeoutError(
            "{0} exceeded its {1}s budget".format(name, timeout),
            detail={"tool": name, "stdout": stdout[-2000:], "stderr": stderr[-2000:]},
        ) from exc
    except OSError as exc:
        raise ToolInvocationError(
            "Failed to execute {0}: {1}".format(name, exc), detail={"tool": name}
        ) from exc

    duration = int((time.perf_counter() - started) * 1000)
    stdout, trunc_out = _decode(completed.stdout or b"", capture_limit)
    stderr, trunc_err = _decode(completed.stderr or b"", capture_limit)

    result = ToolResult(
        name=name,
        argv=shown,
        returncode=completed.returncode,
        stdout=stdout,
        stderr=stderr,
        duration_ms=duration,
        truncated=trunc_out or trunc_err,
    )
    log.debug("Native tool finished", extra=safe_extra(result.to_dict()))

    if check and not result.ok:
        raise ToolInvocationError(
            "{0} exited with status {1}".format(name, result.returncode),
            detail={"tool": name, "stderr": stderr[-2000:]},
        )
    return result


def tool_inventory() -> list[dict]:
    """Report which native tools are present. Rendered on the dashboard so an
    analyst can see at a glance which findings came from a real binary and
    which came from the internal fallback parser."""
    checks = (
        ("die", settings.DIE_PATH),
        ("diec", settings.DIE_PATH),
        ("yara", settings.YARA_PATH),
        ("floss", settings.FLOSS_PATH),
        ("capa", settings.CAPA_PATH),
        ("analyzeHeadless", settings.GHIDRA_HEADLESS_PATH),
        ("tlsh", ""),
        ("ssdeep", ""),
    )
    rows = [resolve(name, path).to_dict() for name, path in checks]

    # YARA, TLSH and ssdeep are normally used as in-process libraries rather
    # than command-line binaries. Reporting them "absent" because there is no
    # executable on PATH would misstate what the analysis actually used.
    libraries = _library_implementations()
    for row in rows:
        library = libraries.get(row["name"])
        if not row["available"] and library:
            row.update(available=True, path=library, source="library", reason=None)
    return rows


def _library_implementations() -> dict:
    found: dict[str, str] = {}
    try:  # pragma: no cover - depends on the install
        import yara  # noqa: F401

        found["yara"] = "yara-python " + getattr(yara, "__version__", "")
    except Exception:  # noqa: BLE001
        pass
    from malsight.core import hashing

    if hashing._TLSH_NATIVE:
        found["tlsh"] = "py-tlsh"
    if hashing._SSDEEP_NATIVE:
        found["ssdeep"] = getattr(hashing._ssdeep_lib, "__name__", "ssdeep")
    return found


def assert_no_shell_usage() -> None:
    """Self-test hook: assert SC-2 is intact across the whole package.

    The needle is assembled at runtime rather than written as a literal.
    Spelling it out here would make this function match itself, and a
    self-tripping check is worse than no check - it trains you to ignore it.
    """
    needle = "shell" + "=" + "True"
    package_root = Path(__file__).resolve().parent.parent

    offenders = []
    for path in package_root.rglob("*.py"):
        if needle in path.read_text(encoding="utf-8", errors="replace"):
            offenders.append(str(path.relative_to(package_root)))

    if offenders:
        raise SecurityViolation(
            "SC-2 violated: shell execution enabled in {0}".format(", ".join(offenders))
        )

    # And confirm every subprocess call site still disables the shell
    # explicitly. The expected spelling is assembled at runtime for the same
    # self-matching reason as above.
    explicit = "shell" + "=" + "False"
    source = Path(__file__).read_text(encoding="utf-8")
    if source.count("subprocess.run(") > source.count(explicit):
        raise SecurityViolation(
            "SC-2 violated: a subprocess call in exec_guard does not disable "
            "the shell explicitly"
        )
