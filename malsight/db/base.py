"""
MalSight :: database engine, session factory and schema bootstrap.

PostgreSQL is the intended production store; SQLite is the zero-configuration
fallback so the platform runs immediately after ``pip install -r
requirements.txt`` with no server to provision.  The ORM layer is written
against the common subset, with JSON columns upgraded to JSONB on PostgreSQL.

SQLite needs two pragmas to behave like a real database under the concurrent
load an analysis run generates:

* ``foreign_keys=ON``  - SQLite ignores FK constraints unless asked.
* ``journal_mode=WAL`` - lets the web request reading an investigation proceed
  while the analysis worker is writing evidence rows.
"""
from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager

from sqlalchemy import Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from malsight.config import settings
from malsight.core.logging_conf import get_logger

log = get_logger("malsight.db")


def _build_engine() -> Engine:
    if settings.is_sqlite:
        engine = create_engine(
            settings.DATABASE_URL,
            echo=settings.DB_ECHO,
            future=True,
            connect_args={"check_same_thread": False, "timeout": 30},
        )

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _record):  # noqa: ANN001
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA journal_mode=WAL")
            cursor.execute("PRAGMA synchronous=NORMAL")
            cursor.execute("PRAGMA busy_timeout=30000")
            cursor.close()

        return engine

    return create_engine(
        settings.DATABASE_URL,
        echo=settings.DB_ECHO,
        future=True,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        pool_recycle=1800,
    )


engine: Engine = _build_engine()

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
    expire_on_commit=False,
    class_=Session,
)


@contextmanager
def session_scope() -> Iterator[Session]:
    """Transactional scope. Commits on success, rolls back on any exception."""
    session = SessionLocal()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency. Read-mostly; callers commit explicitly."""
    session = SessionLocal()
    try:
        yield session
    finally:
        session.close()


def init_db(drop: bool = False) -> None:
    """Create (or recreate) every table. Called by ``main.py --init-db``."""
    from malsight.db import models  # noqa: F401 - registers mappers

    if drop:
        log.warning("Dropping all MalSight tables")
        models.Base.metadata.drop_all(bind=engine)
    models.Base.metadata.create_all(bind=engine)
    log.info(
        "Database schema ready",
        extra={
            "backend": "sqlite" if settings.is_sqlite else "postgresql",
            "tables": len(models.Base.metadata.tables),
        },
    )


def healthcheck() -> dict:
    """Used by ``/api/health``."""
    from sqlalchemy import text

    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"database": "ok", "backend": "sqlite" if settings.is_sqlite else "postgresql"}
    except Exception as exc:  # noqa: BLE001
        return {"database": "error", "error": str(exc)}
