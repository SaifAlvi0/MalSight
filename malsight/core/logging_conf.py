"""MalSight :: logging configuration.

Two sinks: a human-readable console stream and a rotating JSON-lines audit log
under ``data/logs``.  The JSON sink is what an instructor/auditor reads to see
the full provenance chain for an investigation, so it never drops records on
formatting errors.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import sys
from typing import Any

from malsight.config import settings

_CONFIGURED = False

_RESERVED = {
    "name", "msg", "args", "levelname", "levelno", "pathname", "filename",
    "module", "exc_info", "exc_text", "stack_info", "lineno", "funcName",
    "created", "msecs", "relativeCreated", "thread", "threadName",
    "processName", "process", "taskName", "message", "asctime",
}


class SafeLogger(logging.Logger):
    """A Logger whose ``extra=`` can never raise.

    ``logging.Logger.makeRecord`` raises ``KeyError`` when an ``extra`` key
    collides with a LogRecord attribute. Several things MalSight naturally
    wants to log are named exactly that - ``filename``, ``name``, ``module``,
    ``process`` - and a logging call that throws turns a successful upload into
    a 500. Nothing should ever fail because of how a log line was labelled, so
    colliding keys are renamed here rather than rejected, and the value is kept.
    """

    def makeRecord(self, name, level, fn, lno, msg, args, exc_info,
                   func=None, extra=None, sinfo=None):  # noqa: ANN001
        if extra:
            extra = {
                (("field_" + key) if key in _RESERVED else key): value
                for key, value in extra.items()
            }
        return super().makeRecord(name, level, fn, lno, msg, args, exc_info,
                                  func, extra, sinfo)


# Installed at import time, before any MalSight module calls get_logger().
logging.setLoggerClass(SafeLogger)


class JsonLineFormatter(logging.Formatter):
    """Emit one JSON object per record, including any `extra=` fields."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key, value in record.__dict__.items():
            if key in _RESERVED or key.startswith("_"):
                continue
            try:
                json.dumps(value)
                payload[key] = value
            except (TypeError, ValueError):
                payload[key] = repr(value)
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False)


class ConsoleFormatter(logging.Formatter):
    """Compact, aligned console output with the component tag up front."""

    _COLORS = {
        "DEBUG": "\x1b[38;5;245m",
        "INFO": "\x1b[38;5;39m",
        "WARNING": "\x1b[38;5;214m",
        "ERROR": "\x1b[38;5;196m",
        "CRITICAL": "\x1b[1;38;5;199m",
    }
    _RESET = "\x1b[0m"

    def __init__(self, use_color: bool = True) -> None:
        super().__init__("%(asctime)s %(levelname)-8s %(name)-28s %(message)s", "%H:%M:%S")
        self.use_color = use_color

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if not self.use_color:
            return text
        color = self._COLORS.get(record.levelname, "")
        return "{0}{1}{2}".format(color, text, self._RESET) if color else text


def configure_logging(level: int | None = None) -> None:
    """Install handlers exactly once per process."""
    global _CONFIGURED
    if _CONFIGURED:
        return

    level = level if level is not None else (logging.DEBUG if settings.DEBUG else logging.INFO)
    root = logging.getLogger()
    root.setLevel(level)
    for handler in list(root.handlers):
        root.removeHandler(handler)

    console = logging.StreamHandler(stream=sys.stdout)
    console.setLevel(level)
    console.setFormatter(ConsoleFormatter(use_color=sys.stdout.isatty()))
    root.addHandler(console)

    settings.LOG_DIR.mkdir(parents=True, exist_ok=True)
    audit = logging.handlers.RotatingFileHandler(
        settings.LOG_DIR / "malsight.jsonl",
        maxBytes=16 * 1024 * 1024,
        backupCount=5,
        encoding="utf-8",
    )
    audit.setLevel(logging.DEBUG)
    audit.setFormatter(JsonLineFormatter())
    root.addHandler(audit)

    # Third-party noise suppression.
    for noisy in ("uvicorn.access", "multipart", "python_multipart", "matplotlib", "PIL"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    _CONFIGURED = True


def get_logger(name: str) -> logging.Logger:
    """Module-level logger accessor; configures logging on first use."""
    configure_logging()
    return logging.getLogger(name)


def safe_extra(payload: dict) -> dict:
    """Make a dict safe to pass as ``extra=``.

    ``logging`` raises ``KeyError`` if an ``extra`` key collides with a
    LogRecord attribute, and several of our ``to_dict()`` payloads naturally
    contain ``name``, ``module`` or ``filename``.  Colliding keys are prefixed
    rather than dropped, so no provenance is lost from the audit log.
    """
    cleaned: dict[str, Any] = {}
    for key, value in (payload or {}).items():
        cleaned[("field_" + key) if key in _RESERVED else key] = value
    return cleaned
