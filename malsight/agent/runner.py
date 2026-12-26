"""
MalSight :: analysis execution.

Runs investigations on a bounded thread pool so an upload returns immediately
while the agent works, and so a Ghidra pass cannot time out a browser request.
No broker, no second process: ``python main.py`` starts everything.

Why a thread pool rather than asyncio: the analysis path is dominated by
CPU-bound parsing and by blocking subprocess calls to native tools, neither of
which an event loop helps with. The pool is deliberately small - concurrent
analyses contend for the same cores, and running four at once makes all four
slower without finishing any sooner.

Each job gets its own SQLAlchemy session. Sharing one across threads is the
classic way to corrupt an ORM's identity map, and an investigation that
silently writes another sample's evidence would be worse than one that fails.
"""
from __future__ import annotations

import threading
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field

from malsight.agent.orchestrator import OrchestratorAgent
from malsight.config import settings
from malsight.core.logging_conf import get_logger
from malsight.core.security import vault
from malsight.db import repository as repo
from malsight.db.base import SessionLocal
from malsight.db.models import RunStatus
from malsight.integrations import wazuh

log = get_logger("malsight.runner")

MAX_WORKERS = 2


def default_workers() -> int:
    """One analysis at a time on SQLite. SQLite takes one writer at a time:
    on 19 Dec 2026 two analyses running together failed with "database is
    locked" despite WAL and a 30 s busy timeout. PostgreSQL keeps two."""
    return 1 if settings.is_sqlite else MAX_WORKERS


@dataclass
class JobState:
    run_id: str
    sample_id: str
    status: str = "queued"
    phase: str = "queued"
    message: str = ""
    error: str | None = None
    future: Future | None = field(default=None, repr=False)

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "sample_id": self.sample_id,
            "status": self.status,
            "phase": self.phase,
            "message": self.message,
            "error": self.error,
        }


class AnalysisRunner:
    """Owns the worker pool and the in-memory view of in-flight work."""

    def __init__(self, max_workers: int | None = None) -> None:
        max_workers = max_workers or default_workers()
        self.max_workers = max_workers
        self._pool = ThreadPoolExecutor(max_workers=max_workers,
                                        thread_name_prefix="malsight-analysis")
        self._jobs: dict[str, JobState] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------
    def submit(self, sample_id: str, run_id: str, *,
               approved_by: str | None = None) -> JobState:
        job = JobState(run_id=run_id, sample_id=sample_id)
        with self._lock:
            self._jobs[run_id] = job
        job.future = self._pool.submit(self._execute, job, approved_by)
        log.info("Analysis queued", extra={"run_id": run_id, "sample_id": sample_id})
        return job

    def status(self, run_id: str) -> JobState | None:
        with self._lock:
            return self._jobs.get(run_id)

    def active(self) -> list:
        with self._lock:
            return [j.to_dict() for j in self._jobs.values()
                    if j.status in ("queued", "running")]

    def shutdown(self, wait: bool = False) -> None:
        self._pool.shutdown(wait=wait, cancel_futures=not wait)

    # ------------------------------------------------------------------
    def _execute(self, job: JobState, approved_by: str | None) -> None:
        job.status = "running"
        job.phase = "loading"
        session = SessionLocal()
        try:
            sample = repo.get_sample(session, job.sample_id)
            run = repo.get_run(session, job.run_id)
            if sample is None or run is None:
                raise LookupError("Sample or run disappeared before analysis started")

            job.phase = "unsealing"
            # The only point in the request path where plaintext sample bytes
            # exist, and they stay in this thread's memory (SC-1).
            data = vault.load(sample.sample_id)

            job.phase = "investigating"
            agent = OrchestratorAgent(session, approved_by=approved_by)
            agent.run(sample, run, data)

            job.status = "completed" if run.status == RunStatus.COMPLETED else "failed"
            job.phase = "done"
            job.message = "Verdict: {0} (threat score {1:.0f})".format(
                run.verdict, run.threat_score)
            job.error = run.error
            wazuh.export_run(session, job.run_id)
        except Exception as exc:  # noqa: BLE001 - the pool must never swallow this silently
            log.exception("Analysis job failed", extra={"run_id": job.run_id})
            job.status = "failed"
            job.phase = "error"
            job.error = "{0}: {1}".format(type(exc).__name__, exc)
            try:
                session.rollback()
                run = repo.get_run(session, job.run_id)
                if run is not None and run.status not in (RunStatus.COMPLETED,
                                                          RunStatus.FAILED):
                    repo.mark_run_finished(session, run, status=RunStatus.FAILED,
                                           error=job.error)
                    session.commit()
            except Exception:  # noqa: BLE001
                log.exception("Failed to record job failure", extra={"run_id": job.run_id})
        finally:
            session.close()


_RUNNER: AnalysisRunner | None = None


def get_runner() -> AnalysisRunner:
    global _RUNNER
    if _RUNNER is None:
        _RUNNER = AnalysisRunner()
    return _RUNNER


def analyze_now(sample_id: str, *, approved_by: str | None = None):
    """Synchronous analysis, used by the CLI and the test suite."""
    session = SessionLocal()
    try:
        sample = repo.get_sample(session, sample_id)
        if sample is None:
            raise LookupError("No such sample: {0}".format(sample_id))
        run = repo.create_run(session, sample, config_snapshot=settings.describe())
        session.commit()
        data = vault.load(sample.sample_id)
        agent = OrchestratorAgent(session, approved_by=approved_by)
        return agent.run(sample, run, data)
    finally:
        session.close()
