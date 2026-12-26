"""
MalSight :: Central configuration.

All runtime paths, security toggles and thresholds are resolved here exactly
once, at import time, so that every subsystem (ingest, tooling, agent, web)
shares one authoritative view of the deployment.

Configuration precedence:  environment variables  >  .env file  >  defaults.
"""
from __future__ import annotations

import os
import secrets
from pathlib import Path
from typing import Final

# --------------------------------------------------------------------------
# .env loading (dependency-free: we do not want a hard requirement on
# pydantic-settings just to read a handful of keys).
# --------------------------------------------------------------------------
PROJECT_ROOT: Final[Path] = Path(__file__).resolve().parent.parent


def _load_dotenv(path: Path) -> None:
    if not path.is_file():
        return
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv(PROJECT_ROOT / ".env")


def _env(key: str, default: str) -> str:
    return os.environ.get(key, default)


def _env_bool(key: str, default: bool) -> bool:
    return _env(key, "1" if default else "0").strip().lower() in {"1", "true", "yes", "on"}


def _env_int(key: str, default: int) -> int:
    try:
        return int(_env(key, str(default)))
    except ValueError:
        return default


def _env_float(key: str, default: float) -> float:
    try:
        return float(_env(key, str(default)))
    except ValueError:
        return default


class Settings:
    """Immutable-by-convention settings object. Instantiated once as `settings`."""

    # ---------------- Application ----------------
    APP_NAME: str = "MalSight"
    APP_TAGLINE: str = "Agentic Malware Analysis Architecture"
    VERSION: str = "1.0.0"
    FEATURE_SCHEMA_VERSION: str = "v1"
    ENV: str = _env("MALSIGHT_ENV", "development")
    DEBUG: bool = _env_bool("MALSIGHT_DEBUG", True)

    HOST: str = _env("MALSIGHT_HOST", "127.0.0.1")
    PORT: int = _env_int("MALSIGHT_PORT", 8000)
    # Names a browser may use to reach MalSight. Any other Host header is
    # refused, which stops DNS rebinding: a web page whose own domain is
    # pointed at 127.0.0.1. Add this computer's name or address when sensors
    # or browsers on other machines connect to it ("*" turns the check off).
    ALLOWED_HOSTS: frozenset = frozenset(
        h.strip().lower() for h in _env("MALSIGHT_ALLOWED_HOSTS",
                                        "localhost,127.0.0.1,::1").split(",") if h.strip())
    # Reverse proxies whose X-Forwarded-User / X-Forwarded-For are believed.
    # Empty: those headers are ignored, because any client can send them.
    TRUSTED_PROXIES: frozenset = frozenset(
        h.strip() for h in _env("MALSIGHT_TRUSTED_PROXIES", "").split(",") if h.strip())

    # Used for session/CSRF signing. A generated ephemeral key means sessions
    # do not survive a restart - acceptable for dev, flagged loudly in prod.
    SECRET_KEY: str = _env("MALSIGHT_SECRET_KEY", secrets.token_urlsafe(48))

    # ---------------- Storage ----------------
    # NOTE: DATA_DIR intentionally sits OUTSIDE the web static root. Nothing
    # under it is ever mounted by StaticFiles (security control SC-3).
    DATA_DIR: Path = Path(_env("MALSIGHT_DATA_DIR", str(PROJECT_ROOT / "data"))).resolve()
    QUARANTINE_DIR: Path = DATA_DIR / "quarantine"
    REPORT_DIR: Path = DATA_DIR / "reports"
    MODEL_DIR: Path = DATA_DIR / "models"
    ARTIFACT_DIR: Path = DATA_DIR / "artifacts"
    LOG_DIR: Path = DATA_DIR / "logs"
    RULES_DIR: Path = Path(_env("MALSIGHT_RULES_DIR", str(PROJECT_ROOT / "rules"))).resolve()

    # ---------------- Database ----------------
    # Postgres when provided, otherwise a local SQLite file (zero-config path).
    DATABASE_URL: str = _env(
        "MALSIGHT_DATABASE_URL",
        "sqlite:///" + (DATA_DIR / "malsight.db").as_posix(),
    )
    DB_ECHO: bool = _env_bool("MALSIGHT_DB_ECHO", False)

    # ---------------- Ingestion limits ----------------
    MAX_UPLOAD_BYTES: int = _env_int("MALSIGHT_MAX_UPLOAD_BYTES", 128 * 1024 * 1024)
    MIN_UPLOAD_BYTES: int = 64
    # .ocx (ActiveX control) and .pyd (Python extension) are DLLs under another name.
    PE_EXTENSIONS: frozenset = frozenset({".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx",
                                          ".pyd"})
    # Office documents: OLE2, OOXML (macro-enabled and not) and RTF.
    OFFICE_EXTENSIONS: frozenset = frozenset({
        ".doc", ".dot", ".docx", ".docm", ".dotm",
        ".xls", ".xlt", ".xla", ".xlsx", ".xlsm", ".xlsb", ".xltm", ".xlam",
        ".ppt", ".pps", ".pot", ".pptx", ".pptm", ".ppsx", ".ppsm", ".potm",
        ".rtf",
    })
    PDF_EXTENSIONS: frozenset = frozenset({".pdf"})
    SCRIPT_EXTENSIONS: frozenset = frozenset({
        ".ps1", ".psm1", ".js", ".jse", ".vbs", ".vbe", ".bat", ".cmd", ".hta", ".wsf",
        # The script analyser also reads HTML lure pages (ClickFix) and Python
        # (LLM-enabled malware such as LAMEHUG was shipped as Python).
        ".html", ".htm", ".py", ".pyw",
    })
    ALLOWED_EXTENSIONS: frozenset = (PE_EXTENSIONS | OFFICE_EXTENSIONS | PDF_EXTENSIONS
                                     | SCRIPT_EXTENSIONS)
    UPLOAD_CHUNK_BYTES: int = 1024 * 1024

    # ---------------- Security controls ----------------
    # SC-1: samples are never written to disk in executable form.
    DEFANG_METHOD: str = _env("MALSIGHT_DEFANG_METHOD", "aes").lower()  # aes | xor
    DEFANG_XOR_KEY: int = _env_int("MALSIGHT_DEFANG_XOR_KEY", 0x55) & 0xFF
    # 32-byte key material for AES-256-GCM, hex encoded. Derived from SECRET_KEY
    # when unset so that a fresh checkout still works end to end.
    DEFANG_AES_KEY_HEX: str = _env("MALSIGHT_DEFANG_AES_KEY", "")
    QUARANTINE_SUFFIX: str = ".bin.vir"

    # SC-2: external tool execution.
    ALLOW_EXTERNAL_TOOLS: bool = _env_bool("MALSIGHT_ALLOW_EXTERNAL_TOOLS", True)
    TOOL_TIMEOUT_SECONDS: int = _env_int("MALSIGHT_TOOL_TIMEOUT", 120)
    GHIDRA_TIMEOUT_SECONDS: int = _env_int("MALSIGHT_GHIDRA_TIMEOUT", 600)
    # capa and FLOSS are single-threaded and slow on large binaries (capa
    # took 274 s on kernel32.dll in Docker). Past the budget the run falls
    # back to the internal parser, so these are deliberately generous.
    CAPA_TIMEOUT_SECONDS: int = _env_int("MALSIGHT_CAPA_TIMEOUT", 900)
    # Above this size capa runs at file scope only (pefile backend), see capa_tool.
    CAPA_FULL_ANALYSIS_MAX_MB: int = _env_int("MALSIGHT_CAPA_FULL_MAX_MB", 6)
    # Known-good hash lists in rules/reputation/. Turn off to measure what the
    # analysis itself concludes about trusted files (evaluation only).
    REPUTATION_ENABLED: bool = _env_bool("MALSIGHT_REPUTATION_ENABLED", True)
    FLOSS_TIMEOUT_SECONDS: int = _env_int("MALSIGHT_FLOSS_TIMEOUT", 600)
    # Address-space ceiling (MB) for each native tool on Linux/macOS, applied
    # with prlimit. FLOSS took 27 GB in 28 s on a PE with a corrupted section
    # table and was killed by the kernel - on a 32 GB machine that can take
    # the database or the web app down with it. Past the ceiling the tool
    # fails, and the internal parser answers instead. Ghidra is exempt: the
    # JVM reserves address space up front and caps its own heap (MAXMEM).
    # 0 disables. Containerised tools use TOOL_CONTAINER_MEMORY instead.
    TOOL_MEMORY_LIMIT_MB: int = _env_int("MALSIGHT_TOOL_MEMORY_MB", 6144)

    # Explicit allowlist of binaries the wrapper layer may ever invoke.
    TOOL_BINARY_ALLOWLIST: frozenset = frozenset(
        {
            "die", "diec", "diec.exe", "die.exe",
            "yara", "yara.exe", "yr", "yr.exe",
            "floss", "floss.exe",
            "capa", "capa.exe",
            "analyzeHeadless", "analyzeHeadless.bat",
            "tlsh", "tlsh.exe", "ssdeep", "ssdeep.exe",
            "vmrun", "vmrun.exe",
            "upx", "upx.exe",
        }
    )

    # Optional explicit paths to native tools (bypasses $PATH lookup).
    DIE_PATH: str = _env("MALSIGHT_DIE_PATH", "")
    YARA_PATH: str = _env("MALSIGHT_YARA_PATH", "")
    FLOSS_PATH: str = _env("MALSIGHT_FLOSS_PATH", "")
    CAPA_PATH: str = _env("MALSIGHT_CAPA_PATH", "")
    GHIDRA_HEADLESS_PATH: str = _env("MALSIGHT_GHIDRA_HEADLESS", "")
    UPX_PATH: str = _env("MALSIGHT_UPX_PATH", "")
    # JDK for Ghidra when no system Java is installed. Its bin/ is put first on
    # the tool's PATH and it is exported as JAVA_HOME to tool processes only.
    JAVA_HOME: str = _env("MALSIGHT_JAVA_HOME", "")

    # Containerised tool execution. Tools named here that cannot run on the
    # host - on Windows, Smart App Control blocks the unsigned capa and FLOSS
    # builds; on Ubuntu 26.04 Detect It Easy lacks its Qt 5 libraries - run
    # instead from TOOL_CONTAINER_IMAGE: the same pinned Linux
    # binaries the Docker deployment uses, in a throwaway container with no
    # network, a read-only root filesystem, no capabilities, and the sample
    # mounted read-only. Empty disables it.
    TOOL_CONTAINER_IMAGE: str = _env("MALSIGHT_TOOL_CONTAINER_IMAGE", "")
    CONTAINER_TOOLS: frozenset = frozenset(
        t.strip().lower() for t in _env("MALSIGHT_CONTAINER_TOOLS", "capa,floss,upx,diec").split(",")
        if t.strip()
    )
    TOOL_CONTAINER_MEMORY: str = _env("MALSIGHT_TOOL_CONTAINER_MEMORY", "4g")

    # ---------------- Orchestrator agent ----------------
    AGENT_MAX_ITERATIONS: int = _env_int("MALSIGHT_AGENT_MAX_ITERATIONS", 8)
    AGENT_EVIDENCE_SUFFICIENCY: float = _env_float("MALSIGHT_AGENT_SUFFICIENCY", 0.72)
    AGENT_MIN_EVIDENCE_ITEMS: int = _env_int("MALSIGHT_AGENT_MIN_EVIDENCE", 12)

    # ---------------- Dynamic analysis (Component 11) ----------------
    # Simulation is the default. Real detonation requires BOTH an explicit
    # config flag and a per-sample human approval recorded in the database.
    DYNAMIC_ENABLED: bool = _env_bool("MALSIGHT_DYNAMIC_ENABLED", True)
    DYNAMIC_BACKEND: str = _env("MALSIGHT_DYNAMIC_BACKEND", "projection").lower()
    DYNAMIC_REQUIRE_APPROVAL: bool = _env_bool("MALSIGHT_DYNAMIC_REQUIRE_APPROVAL", True)
    DYNAMIC_TIMEOUT_SECONDS: int = _env_int("MALSIGHT_DYNAMIC_TIMEOUT", 180)
    # File integrity monitoring + ransomware scoring inside the analysis VM:
    # seed a lab of office files and decoys, scan before and after the sample.
    DYNAMIC_GUEST_FIM: bool = _env_bool("MALSIGHT_DYNAMIC_GUEST_FIM", True)
    # MalSight's own ETW collector in the guest: every file operation with the
    # process that did it, for the behaviour engine (rules, 0-100 risk score).
    # Linux: open VMware Workstation before starting the VM (it freezes without).
    VMWARE_OPEN_WINDOW: bool = _env_bool("MALSIGHT_VMWARE_OPEN_WINDOW", True)
    DYNAMIC_GUEST_ETW: bool = _env_bool("MALSIGHT_DYNAMIC_GUEST_ETW", True)
    # Keep the raw telemetry of each detonation in data/recordings for replay.
    DYNAMIC_KEEP_RECORDING: bool = _env_bool("MALSIGHT_DYNAMIC_KEEP_RECORDING", True)
    # LLM-enabled malware: imitate AI services inside the guest (a
    # stand-in service). auto = only when the sample names an AI service; on; off.
    LLM_LAB: str = _env("MALSIGHT_LLM_LAB", "auto").lower()
    VMWARE_VMRUN_PATH: str = _env("MALSIGHT_VMRUN_PATH", "")
    VMWARE_VMX_PATH: str = _env("MALSIGHT_VMX_PATH", "")
    VMWARE_SNAPSHOT: str = _env("MALSIGHT_VM_SNAPSHOT", "clean-baseline")
    # Account inside the analysis guest. Set these in .env yourself; they are
    # passed to vmrun only and redacted from every log line.
    VMWARE_GUEST_USER: str = _env("MALSIGHT_VM_USER", "")
    VMWARE_GUEST_PASSWORD: str = _env("MALSIGHT_VM_PASSWORD", "")

    # ---------------- ML (Components 8/9) ----------------
    ML_MODEL_NAME: str = _env("MALSIGHT_ML_MODEL", "randomforest")
    # Which trained feature subset to load. "v1" is the full schema (the
    # synthetic bootstrap corpus); "v1-ember" is the subset EMBER can supply.
    # Set this once a dataset-trained model exists so it is used in preference
    # to the bootstrap one.
    # "auto" prefers a model trained on a real corpus (EMBER) when one has been
    # trained, and falls back to the synthetic bootstrap model otherwise.
    ML_TRAINED_SCHEMA: str = _env("MALSIGHT_ML_TRAINED_SCHEMA", "auto")
    ML_DECISION_THRESHOLD: float = _env_float("MALSIGHT_ML_THRESHOLD", 0.5)
    ML_CALIBRATION: str = _env("MALSIGHT_ML_CALIBRATION", "isotonic")
    SHAP_TOP_K: int = _env_int("MALSIGHT_SHAP_TOP_K", 5)
    # Which model scores PE files. "auto" uses the EMBER2024 model (2,568
    # features from the raw bytes, trained with training/train_compare.py) when
    # its files are in EMBER2024_DIR, else the EMBER 2018 model above;
    # "ember2024" asks for it explicitly; "ember2018" never uses it.
    ML_ENGINE: str = _env("MALSIGHT_ML_ENGINE", "auto")
    # Empty means <MODEL_DIR>/ember2024, resolved when the model is loaded.
    EMBER2024_DIR: str = _env("MALSIGHT_EMBER2024_DIR", "")
    EMBER2024_MODEL: str = _env("MALSIGHT_EMBER2024_MODEL", "xgboost")

    # ---------------- Similarity (TLSH / ssdeep) ----------------
    TLSH_MATCH_DISTANCE: int = _env_int("MALSIGHT_TLSH_DISTANCE", 80)
    SSDEEP_MATCH_SCORE: int = _env_int("MALSIGHT_SSDEEP_SCORE", 55)

    # ---------------- AI investigation layer (Component 13) ----------------
    AI_BACKEND: str = _env("MALSIGHT_AI_BACKEND", "local")  # local | anthropic
    ANTHROPIC_API_KEY: str = _env("ANTHROPIC_API_KEY", "")
    ANTHROPIC_MODEL: str = _env("MALSIGHT_AI_MODEL", "claude-opus-5-5")
    # low | medium | high | xhigh | max. Claude Opus 5.5 always thinks; effort
    # is the depth control (its default is medium - set explicitly here).
    AI_EFFORT: str = _env("MALSIGHT_AI_EFFORT", "high")
    AI_MAX_TOKENS: int = _env_int("MALSIGHT_AI_MAX_TOKENS", 16000)

    # ---------------- Behaviour monitoring (Mode B) ----------------
    # Shared secret a sensor presents to the server (X-MalSight-Sensor-Token).
    # Monitoring endpoints refuse every request while it is unset.
    SENSOR_TOKEN: str = _env("MALSIGHT_SENSOR_TOKEN", "")
    # Hand executables and scripts that appear in a monitored folder to the
    # agent for a full static investigation.
    MONITOR_HANDOFF: bool = _env_bool("MALSIGHT_MONITOR_HANDOFF", True)
    MONITOR_HANDOFF_MAX_BYTES: int = _env_int("MALSIGHT_MONITOR_HANDOFF_MAX_BYTES", 32 * 1024 * 1024)
    MONITOR_ALERT_THRESHOLD: float = _env_float("MALSIGHT_MONITOR_THRESHOLD", 0.60)
    MONITOR_WINDOW_SECONDS: float = _env_float("MALSIGHT_MONITOR_WINDOW", 10.0)
    # Feed the file changes of every VM run to the Monitor as sensor
    # "win10-sandbox". The VM has no network, so its changes arrive after the run.
    MONITOR_VM_RELAY: bool = _env_bool("MALSIGHT_MONITOR_VM_RELAY", True)
    # Write verdicts and detections as JSON lines for a Wazuh agent (docs/WAZUH.md).
    WAZUH_EXPORT: bool = _env_bool("MALSIGHT_WAZUH_EXPORT", False)
    WAZUH_LOG: str = _env("MALSIGHT_WAZUH_LOG", str(DATA_DIR / "logs" / "wazuh-alerts.json"))
    # Show only the analysis VM (sensor "win10-sandbox") on the Monitor pages.
    # Host sensors still register and store events; they are only hidden.
    MONITOR_VM_ONLY: bool = _env_bool("MALSIGHT_MONITOR_VM_ONLY", False)
    # Run the sample from the guest user's Temp folder under its original file
    # name, as a user who opened it from an archive would, instead of
    # C:\malsight\<sample id>.exe (an unusual folder and a renamed file).
    VM_LAUNCH_FROM_TEMP: bool = _env_bool("MALSIGHT_VM_LAUNCH_FROM_TEMP", True)

    # ---------------- Scoring thresholds ----------------
    SEVERITY_BANDS: tuple = (
        ("critical", 85.0),
        ("high", 70.0),
        ("medium", 45.0),
        ("low", 20.0),
        ("informational", 0.0),
    )

    # ---------------- Derived helpers ----------------
    @property
    def is_sqlite(self) -> bool:
        return self.DATABASE_URL.startswith("sqlite")

    @property
    def is_production(self) -> bool:
        return self.ENV.lower() in {"prod", "production"}

    def ensure_directories(self) -> None:
        """Create every runtime directory. Idempotent; safe to call repeatedly."""
        for path in (
            self.DATA_DIR,
            self.QUARANTINE_DIR,
            self.REPORT_DIR,
            self.MODEL_DIR,
            self.ARTIFACT_DIR,
            self.LOG_DIR,
            self.RULES_DIR / "yara",
            self.RULES_DIR / "capa",
        ):
            path.mkdir(parents=True, exist_ok=True)
        # Quarantine must never be served; drop a marker deployment tooling
        # (and humans) can grep for.
        marker = self.QUARANTINE_DIR / "DO_NOT_SERVE.txt"
        if not marker.exists():
            marker.write_text(
                "This directory contains DEFANGED malware samples.\n"
                "Contents are AES-256-GCM or XOR masked and carry a .bin.vir suffix.\n"
                "It MUST NOT be exposed by any web server, file share, or sync client.\n",
                encoding="utf-8",
            )

    def describe(self) -> dict:
        """Redacted snapshot used by /api/health and the dashboard footer."""
        return {
            "app": self.APP_NAME,
            "version": self.VERSION,
            "env": self.ENV,
            "database": "sqlite" if self.is_sqlite else "postgresql",
            "defang_method": self.DEFANG_METHOD,
            "external_tools_allowed": self.ALLOW_EXTERNAL_TOOLS,
            "dynamic_backend": self.DYNAMIC_BACKEND,
            "dynamic_requires_approval": self.DYNAMIC_REQUIRE_APPROVAL,
            "ai_backend": self.AI_BACKEND,
            "feature_schema": self.FEATURE_SCHEMA_VERSION,
            "monitoring": bool(self.SENSOR_TOKEN),
        }



def _use_data_drive_for_temp(directory: Path) -> Path:
    """Put every temporary file MalSight makes under its own data directory.

    Temporary sample copies, Ghidra workspaces and VM logs otherwise land in
    the system temp folder (on Windows, the C: drive), and so would the
    unpacking folders of capa/FLOSS, which inherit TEMP. Keeping them under
    DATA_DIR keeps them on the drive the operator chose, inside the area the
    web server never serves.
    """
    import tempfile

    directory.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = str(directory)
    return directory

settings = Settings()
settings.ensure_directories()
TEMP_DIR: Final[Path] = _use_data_drive_for_temp(settings.DATA_DIR / "tmp")
