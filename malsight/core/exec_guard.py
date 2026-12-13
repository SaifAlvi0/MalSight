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
import signal
import subprocess
import tempfile
import time
import uuid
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

# Where the MalSight image keeps the tools it can run for a host that cannot
# (see settings.TOOL_CONTAINER_IMAGE and the Dockerfile's "tools" stage).
_CONTAINER_TOOL_PATHS = {
    "capa": "/opt/tools/bin/capa",
    "floss": "/opt/tools/bin/floss",
    "upx": "/opt/tools/bin/upx",
    # Detect It Easy's Linux build needs Qt 5, which newer distributions
    # (Ubuntu 26.04) no longer ship; the image carries it with its database.
    "diec": "/usr/bin/diec",
}
# The Docker CLI reads its context (which engine to talk to) from these.
_DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "DOCKER_CERT_PATH",
               "DOCKER_TLS_VERIFY")
_CONTAINER_CHECK_TTL = 30.0
_container_state: dict = {"checked": None, "usable": False, "docker": None, "reason": ""}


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
    """Locate a native tool, honouring the allowlist and the global kill switch.

    A tool that is missing on the host but configured for containerised
    execution resolves to the container when Docker and the image are
    available. That answer is not cached here - Docker can be started or
    stopped while MalSight runs - and :func:`container_runtime` re-checks it
    at most every few seconds.
    """
    cache_key = "{0}|{1}".format(name, explicit_path)
    if not refresh and cache_key in _RESOLUTION_CACHE:
        return _RESOLUTION_CACHE[cache_key]
    host = _resolve_on_host(name, explicit_path)
    container_tool = _container_tool_name(name)
    if host.available or container_tool is None or host.source == "disabled":
        _RESOLUTION_CACHE[cache_key] = host
        return host

    usable, _, why = container_runtime()
    if usable:
        return ToolResolution(
            name, True,
            "{0}:{1}".format(settings.TOOL_CONTAINER_IMAGE, _CONTAINER_TOOL_PATHS[container_tool]),
            "container", None)
    return ToolResolution(name, False, None, host.source,
                          "{0}; container execution unavailable: {1}".format(host.reason, why))


def _resolve_on_host(name: str, explicit_path: str) -> ToolResolution:
    if not settings.ALLOW_EXTERNAL_TOOLS:
        return ToolResolution(name, False, source="disabled",
                              reason="External tool execution disabled by configuration")

    if not _allowlisted(name):
        return ToolResolution(name, False, source="missing",
                              reason="Binary {0!r} is not on the execution allowlist".format(name))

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
    log.debug("Tool resolution", extra=safe_extra(result.to_dict()))
    return result


def _container_tool_name(name: str) -> str | None:
    """The containerised tool ``name`` refers to, if it is configured as one."""
    base = name.lower().removesuffix(".exe")
    if base in _CONTAINER_TOOL_PATHS and base in settings.CONTAINER_TOOLS \
            and settings.TOOL_CONTAINER_IMAGE:
        return base
    return None


def container_runtime(*, refresh: bool = False) -> tuple[bool, str | None, str]:
    """``(usable, docker_cli_path, reason)`` for containerised execution.

    Usable means the Docker CLI exists, the engine answers, and the configured
    image is present locally - nothing is ever pulled. Cached for a few
    seconds so per-analysis availability checks stay cheap.
    """
    image = settings.TOOL_CONTAINER_IMAGE
    if not image:
        return False, None, "MALSIGHT_TOOL_CONTAINER_IMAGE is not set"
    checked = _container_state["checked"]
    if not refresh and checked is not None and time.monotonic() - checked < _CONTAINER_CHECK_TTL:
        return _container_state["usable"], _container_state["docker"], _container_state["reason"]

    docker = shutil.which("docker")
    usable, reason = False, ""
    if not docker:
        reason = "the Docker CLI is not installed"
    else:
        try:
            probe_run = subprocess.run(  # noqa: S603 - fixed argv, no user input
                [docker, "image", "inspect", "--format", "{{.Id}}", image],
                shell=False, capture_output=True, timeout=20, env=_docker_environment(),
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            )
            usable = probe_run.returncode == 0
            if not usable:
                reason = "Docker is not running, or image {0} is not present".format(image)
        except (OSError, subprocess.TimeoutExpired) as exc:
            reason = "Docker did not answer ({0})".format(type(exc).__name__)
    _container_state.update(checked=time.monotonic(), usable=usable, docker=docker, reason=reason)
    return usable, docker, reason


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

    if settings.JAVA_HOME:
        env["JAVA_HOME"] = settings.JAVA_HOME
        env["PATH"] = os.pathsep.join(
            p for p in (str(Path(settings.JAVA_HOME) / "bin"), env.get("PATH", "")) if p)
    if os.name == "nt":
        # Ghidra keeps its settings and cache under %APPDATA% / %LOCALAPPDATA%
        # unless the XDG locations are set; keep them on the data drive.
        profile = settings.DATA_DIR / "toolprofile"
        env["XDG_CONFIG_HOME"] = str(profile / "config")
        env["XDG_CACHE_HOME"] = str(profile / "cache")
    return env


def _docker_environment() -> dict:
    env = _child_environment()
    env.update({key: os.environ[key] for key in _DOCKER_ENV if key in os.environ})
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
    output_args: Sequence[int] = (),
    leaves_child_running: bool = False,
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
    leaves_child_running:
        The tool starts a long-lived process and exits (``vmrun start`` starts
        the VM). Output goes to temporary files instead of pipes and only the
        tool itself is waited for: the child inherits the output handles, so
        waiting for the pipes to close would last until the timeout.
    output_args:
        Indices of paths the tool writes (``upx -d -o OUT``). Checked like path
        arguments. In a container, only the parent directory of each one is
        mounted, and it is the only writable mount.
    """
    resolution = resolve(name, explicit_path)
    if not resolution.available or resolution.path is None:
        raise ToolUnavailableError(
            "Native tool {0!r} is unavailable: {1}".format(name, resolution.reason),
            detail=resolution.to_dict(),
        )

    output_index = set(output_args)
    path_index = set(path_args) | output_index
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
    env = _child_environment()
    container_name = None
    if resolution.source == "container":
        argv, shown, container_name = _container_argv(name, argv[1:], path_index - output_index,
                                                      output_index)
        env = _docker_environment()
    started = time.perf_counter()

    creationflags = 0
    if os.name == "nt":  # keep console tools from flashing a window at the analyst
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    elif container_name is None:
        argv = _memory_limited(name, argv)

    log.info(
        "Invoking native tool",
        extra={"control": "SC-2", "tool": name, "argv": shown, "timeout_s": timeout,
               "container": settings.TOOL_CONTAINER_IMAGE if container_name else None},
    )

    out_sink = err_sink = subprocess.PIPE
    if leaves_child_running:
        out_sink, err_sink = tempfile.TemporaryFile(), tempfile.TemporaryFile()
    try:
        process = subprocess.Popen(  # noqa: S603 - argv is allowlisted + sanitised
            argv,
            shell=False,
            stdin=subprocess.DEVNULL,   # a tool waiting for input (a batch `pause`) would hang
            stdout=out_sink,
            stderr=err_sink,
            cwd=str(cwd) if cwd else None,
            env=env,
            creationflags=creationflags,
            # Own process group, so a timeout can end the tool's children too.
            start_new_session=os.name != "nt",
        )
    except OSError as exc:
        raise ToolInvocationError(
            "Failed to execute {0}: {1}".format(name, exc), detail={"tool": name}
        ) from exc

    try:
        if leaves_child_running:
            process.wait(timeout=timeout)
            raw_out, raw_err = _read_sink(out_sink), _read_sink(err_sink)
        else:
            raw_out, raw_err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        # Kill the whole tree: analyzeHeadless.bat starts java.exe, and killing
        # only the direct child leaves Java running and holding the output
        # pipes, so the analysis would wait for it regardless of the budget.
        _kill_process_tree(process)
        if container_name:
            _remove_container(container_name)
        try:
            if leaves_child_running:
                process.wait(timeout=30)
                raw_out, raw_err = _read_sink(out_sink), _read_sink(err_sink)
            else:
                raw_out, raw_err = process.communicate(timeout=30)
        except subprocess.TimeoutExpired:
            raw_out, raw_err = b"", b""
        duration = int((time.perf_counter() - started) * 1000)
        stdout, _ = _decode(raw_out or b"")
        stderr, _ = _decode(raw_err or b"")
        log.warning("Native tool timed out",
                    extra={"tool": name, "timeout_s": timeout, "duration_ms": duration})
        raise ToolTimeoutError(
            "{0} exceeded its {1}s budget".format(name, timeout),
            detail={"tool": name, "stdout": stdout[-2000:], "stderr": stderr[-2000:]},
        ) from exc
    completed = subprocess.CompletedProcess(argv, process.returncode, raw_out, raw_err)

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
    if container_name:
        result.extra["container"] = settings.TOOL_CONTAINER_IMAGE
        if completed.returncode == 125:      # the engine refused or failed to start it
            raise ToolInvocationError(
                "Docker could not start the {0} container".format(name),
                detail={"tool": name, "stderr": stderr[-2000:]})
    log.debug("Native tool finished", extra=safe_extra(result.to_dict()))

    if check and not result.ok:
        raise ToolInvocationError(
            "{0} exited with status {1}".format(name, result.returncode),
            detail={"tool": name, "stderr": stderr[-2000:]},
        )
    return result


def _read_sink(sink) -> bytes:
    """Read and close a temporary output file used instead of a pipe."""
    try:
        sink.seek(0)
        return sink.read(MAX_CAPTURE_BYTES + 1)
    finally:
        sink.close()


def _kill_process_tree(process: subprocess.Popen) -> None:
    """End ``process`` and everything it started."""
    if os.name == "nt":
        taskkill = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run(  # noqa: S603 - fixed system binary, numeric pid
                [str(taskkill), "/F", "/T", "/PID", str(process.pid)],
                shell=False, capture_output=True, timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        process.kill()
    except OSError:
        pass


# Tools exempt from the address-space ceiling: the JVM behind Ghidra reserves
# far more virtual memory than it uses and limits its own heap; vmrun starts the
# VMware VM process, which maps the guest's whole RAM (4 GB+) and fails under the
# ceiling with "The operation was canceled". vmrun never parses the sample on the
# host: it only controls the isolated VM.
_NO_MEMORY_LIMIT = frozenset({"analyzeheadless", "vmrun"})


def _memory_limited(name: str, argv: list[str]) -> list[str]:
    """Prefix ``argv`` with ``prlimit --as`` so the tool cannot exhaust RAM.

    prlimit (util-linux) sets the limit and then execs the tool, so the tool
    keeps the process group used for timeouts. Thread-safe, unlike
    ``preexec_fn``. Without prlimit the tool runs unlimited, with a warning.
    """
    limit_mb = settings.TOOL_MEMORY_LIMIT_MB
    if limit_mb <= 0 or Path(name).name.lower() in _NO_MEMORY_LIMIT:
        return argv
    prlimit = shutil.which("prlimit")
    if not prlimit:
        log.warning("prlimit not found - native tool runs without a memory ceiling",
                    extra={"tool": name})
        return argv
    return [prlimit, "--as={0}".format(limit_mb * 1024 * 1024), "--", *argv]


def _container_argv(name: str, tool_args: list[str], path_index: set,
                    output_index: set = frozenset()) -> tuple[list[str], list[str], str]:
    """Build the ``docker run`` command for a containerised tool.

    Each path argument must be an existing input file; it is bind-mounted
    read-only at /work/argN and the argument is rewritten to that path. An
    output path's parent directory (which must exist and be empty, so nothing
    else is exposed) is mounted writable at /out/argN. Nothing else of the
    host is visible, the container has no network, its root filesystem is
    read-only, it holds no capabilities, and it is removed when the tool exits.
    """
    usable, docker, why = container_runtime()
    if not usable or not docker:
        raise ToolUnavailableError("Container execution unavailable: {0}".format(why),
                                   detail={"tool": name})
    tool = _container_tool_name(name)
    container_name = "malsight-tool-{0}-{1}".format(tool, uuid.uuid4().hex[:12])

    mounts: list[str] = []
    mapped: list[str] = []
    for index, value in enumerate(tool_args):
        if index in output_index:
            target_dir = Path(value).parent
            if not target_dir.is_dir() or any(target_dir.iterdir()) \
                    or "," in str(target_dir.resolve()):
                raise ToolInvocationError(
                    "Containerised {0} needs an empty, dedicated output directory".format(name),
                    detail={"tool": name})
            mount_point = "/out/arg{0}".format(index)
            mounts += ["--mount", "type=bind,source={0},target={1}".format(
                target_dir.resolve(), mount_point)]
            mapped.append("{0}/{1}".format(mount_point, Path(value).name))
        elif index in path_index:
            source = Path(value)
            if not source.is_file():
                raise ToolInvocationError(
                    "Containerised {0} accepts input files only; {1} is not one".format(
                        name, source.name), detail={"tool": name})
            if "," in str(source.resolve()):   # would split the --mount option
                raise ToolInvocationError("Input path contains a comma", detail={"tool": name})
            target = "/work/arg{0}{1}".format(index, source.suffix.lower()[:8])
            mounts += ["--mount", "type=bind,source={0},target={1},readonly".format(
                source.resolve(), target)]
            mapped.append(target)
        else:
            mapped.append(value)

    argv = [
        docker, "run", "--rm", "--name", container_name,
        "--network", "none", "--read-only",
        # The tools are PyInstaller builds that unpack into TMPDIR and run
        # from there, so /tmp must allow exec.
        "--tmpfs", "/tmp:rw,exec,nosuid,size=1g",
        "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
        "--pids-limit", "512", "--memory", settings.TOOL_CONTAINER_MEMORY,
        "-e", "TMPDIR=/tmp", "-e", "HOME=/tmp",
        *mounts,
        "--entrypoint", _CONTAINER_TOOL_PATHS[tool],
        settings.TOOL_CONTAINER_IMAGE,
        *mapped,
    ]
    return argv, mapped, container_name


def _remove_container(container_name: str) -> None:
    """Best effort: a timed-out ``docker run`` leaves its container running."""
    _, docker, _ = container_runtime()
    if not docker:
        return
    try:
        subprocess.run([docker, "rm", "-f", container_name],  # noqa: S603 - fixed argv
                       shell=False, capture_output=True, timeout=60, env=_docker_environment(),
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                       if os.name == "nt" else 0)
    except (OSError, subprocess.TimeoutExpired):
        log.warning("Could not remove timed-out tool container",
                    extra={"container": container_name})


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
        ("upx", settings.UPX_PATH),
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

    # Without py-tlsh, the in-tree port of the reference code produces the
    # same digests (tests/test_tlsh_ref.py), so TLSH is never unavailable.
    found["tlsh"] = "py-tlsh" if hashing._TLSH_NATIVE else "MalSight TLSH port (reference-identical)"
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
