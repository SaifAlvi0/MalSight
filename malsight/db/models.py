"""
MalSight :: relational schema (Component 6 - Evidence Store).

Design rules enforced across every table here:

1. **Provenance is never optional.**  Any row that asserts something about a
   sample records *which tool said it*, *which implementation of that tool*
   (native binary vs. MalSight fallback parser), and *how confident* the
   assertion is.  A SOC analyst reading a report must be able to trace every
   claim back to a specific tool execution row.

2. **Evidence is append-only.**  Nothing in the pipeline updates an evidence
   row after insert; the agent accumulates, it does not rewrite history.  That
   makes an investigation replayable and auditable.

3. **Cascades mirror the investigation lifecycle.**  Deleting a sample removes
   its runs and everything derived from them; nothing is orphaned.
"""
from __future__ import annotations

import datetime as dt
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

# JSON on SQLite, JSONB (indexable, binary) on PostgreSQL.
JSONType = JSON().with_variant(JSONB, "postgresql")


# --------------------------------------------------------------------------
# NUL bytes
# --------------------------------------------------------------------------
# Strings recovered from malware routinely contain NUL: every UTF-16 string a
# YARA rule matches "wide" is V\x00M\x00w\x00a\x00r\x00e\x00. PostgreSQL
# rejects NUL in both TEXT and JSONB ("unsupported Unicode escape sequence"),
# so a single wide-string match aborted the whole run - SQLite accepted it,
# which is why only the Docker deployment failed. Every string bound for the
# database is escaped to a visible "\x00" instead, on every backend, so both
# store the same thing.
_NUL = "\x00"


def scrub_nul(value):
    """Recursively replace NUL characters with the literal text ``\\x00``."""
    if isinstance(value, str):
        return value.replace(_NUL, "\\x00") if _NUL in value else value
    if isinstance(value, dict):
        return {scrub_nul(k): scrub_nul(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [scrub_nul(v) for v in value]
    return value


def _scrub_before_flush(session, _flush_context, _instances) -> None:
    from sqlalchemy import inspect as sa_inspect

    for obj in list(session.new) + list(session.dirty):
        mapper = sa_inspect(obj).mapper
        for attr in mapper.column_attrs:
            current = getattr(obj, attr.key, None)
            if isinstance(current, (str, dict, list)):
                cleaned = scrub_nul(current)
                if cleaned != current:
                    setattr(obj, attr.key, cleaned)


from sqlalchemy import event as _sa_event  # noqa: E402
from sqlalchemy.orm import Session as _Session  # noqa: E402

_sa_event.listen(_Session, "before_flush", _scrub_before_flush)


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


class Base(DeclarativeBase):
    """Declarative base with a shared JSON type map."""

    type_annotation_map = {dict[str, Any]: JSONType, list: JSONType}


class TimestampMixin:
    created_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), nullable=False
    )


# ==========================================================================
# Vocabularies
# ==========================================================================
class SampleStatus:
    RECEIVED = "received"
    QUEUED = "queued"
    ANALYZING = "analyzing"
    COMPLETED = "completed"
    FAILED = "failed"
    QUARANTINED = "quarantined"
    ALL = (RECEIVED, QUEUED, ANALYZING, COMPLETED, FAILED, QUARANTINED)


class RunStatus:
    QUEUED = "queued"
    RUNNING = "running"
    AWAITING_APPROVAL = "awaiting_approval"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"
    ALL = (QUEUED, RUNNING, AWAITING_APPROVAL, COMPLETED, FAILED, CANCELLED)


class Verdict:
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    BENIGN = "benign"
    UNKNOWN = "unknown"
    ALL = (MALICIOUS, SUSPICIOUS, BENIGN, UNKNOWN)


class EvidenceDirection:
    """Component 10 buckets every indicator into one of these."""

    SUPPORTING = "supporting"        # argues the sample is malicious
    CONTRADICTORY = "contradictory"  # argues it is benign / weakens the case
    NEUTRAL = "neutral"              # context, no directional weight
    ALL = (SUPPORTING, CONTRADICTORY, NEUTRAL)


class ToolImplementation:
    NATIVE = "native"      # the real binary/library was present and used
    FALLBACK = "fallback"  # MalSight's deterministic internal parser
    LIBRARY = "library"    # a Python library (lief, pefile, yara-python)
    ALL = (NATIVE, FALLBACK, LIBRARY)


# ==========================================================================
# Component 1 + 2 :: Sample
# ==========================================================================
class Sample(Base, TimestampMixin):
    """One uploaded binary. Bytes live in the quarantine vault, never here."""

    __tablename__ = "samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sample_id: Mapped[str] = mapped_column(String(16), unique=True, index=True, nullable=False)

    # -- submission metadata -------------------------------------------
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    safe_filename: Mapped[str] = mapped_column(String(256), nullable=False)
    extension: Mapped[str] = mapped_column(String(16), default="", nullable=False)
    submitted_by: Mapped[str] = mapped_column(String(128), default="analyst", nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    submission_channel: Mapped[str] = mapped_column(String(16), default="web", nullable=False)

    # -- Component 2 pre-processing ------------------------------------
    size: Mapped[int] = mapped_column(Integer, nullable=False)
    md5: Mapped[str] = mapped_column(String(32), index=True, nullable=False)
    sha1: Mapped[str] = mapped_column(String(40), index=True, nullable=False)
    sha256: Mapped[str] = mapped_column(String(64), index=True, unique=True, nullable=False)
    sha512: Mapped[str | None] = mapped_column(String(128))
    tlsh: Mapped[str | None] = mapped_column(String(256), index=True)
    tlsh_impl: Mapped[str] = mapped_column(String(32), default="unavailable", nullable=False)
    ssdeep: Mapped[str | None] = mapped_column(String(256), index=True)
    ssdeep_impl: Mapped[str] = mapped_column(String(32), default="unavailable", nullable=False)
    entropy: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    chi_square: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # -- file identification (magic bytes, not the filename) ------------
    magic_signature: Mapped[str | None] = mapped_column(String(128))
    mime_type: Mapped[str | None] = mapped_column(String(128))
    file_format: Mapped[str] = mapped_column(String(32), default="unknown", nullable=False)
    pe_subsystem: Mapped[str | None] = mapped_column(String(48))
    architecture: Mapped[str | None] = mapped_column(String(32))
    bitness: Mapped[int | None] = mapped_column(Integer)
    extension_matches_content: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # -- SC-1 quarantine provenance ------------------------------------
    vault_path: Mapped[str] = mapped_column(String(1024), nullable=False)
    defang_method: Mapped[str] = mapped_column(String(32), nullable=False)
    stored_size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # -- lifecycle ------------------------------------------------------
    status: Mapped[str] = mapped_column(String(24), default=SampleStatus.RECEIVED,
                                        index=True, nullable=False)
    tags: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    notes: Mapped[str | None] = mapped_column(Text)

    runs: Mapped[list["AnalysisRun"]] = relationship(
        back_populates="sample", cascade="all, delete-orphan",
        order_by="AnalysisRun.id.desc()",
    )
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="sample", cascade="all, delete-orphan"
    )
    iocs: Mapped[list["Ioc"]] = relationship(
        back_populates="sample", cascade="all, delete-orphan"
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="sample", cascade="all, delete-orphan"
    )

    __table_args__ = (
        Index("ix_samples_created_status", "created_at", "status"),
    )

    @property
    def latest_run(self) -> "AnalysisRun | None":
        return self.runs[0] if self.runs else None

    def to_dict(self, *, include_hashes: bool = True) -> dict:
        payload = {
            "sample_id": self.sample_id,
            "filename": self.original_filename,
            "safe_filename": self.safe_filename,
            "extension": self.extension,
            "size": self.size,
            "file_format": self.file_format,
            "architecture": self.architecture,
            "bitness": self.bitness,
            "pe_subsystem": self.pe_subsystem,
            "magic_signature": self.magic_signature,
            "mime_type": self.mime_type,
            "entropy": round(self.entropy, 4),
            "chi_square": round(self.chi_square, 2),
            "extension_matches_content": self.extension_matches_content,
            "status": self.status,
            "tags": self.tags or [],
            "submitted_by": self.submitted_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "defang_method": self.defang_method,
        }
        if include_hashes:
            payload["hashes"] = {
                "md5": self.md5,
                "sha1": self.sha1,
                "sha256": self.sha256,
                "sha512": self.sha512,
                "tlsh": self.tlsh,
                "tlsh_impl": self.tlsh_impl,
                "ssdeep": self.ssdeep,
                "ssdeep_impl": self.ssdeep_impl,
            }
        return payload


# ==========================================================================
# Component 4 :: Analysis run (the orchestrator's unit of work)
# ==========================================================================
class AnalysisRun(Base, TimestampMixin):
    __tablename__ = "analysis_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_id: Mapped[str] = mapped_column(String(24), unique=True, index=True, nullable=False)
    sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )

    pipeline: Mapped[str] = mapped_column(String(32), default="pe", nullable=False)
    status: Mapped[str] = mapped_column(String(24), default=RunStatus.QUEUED,
                                        index=True, nullable=False)

    started_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    # -- agent loop accounting -----------------------------------------
    iterations: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    stop_reason: Mapped[str | None] = mapped_column(String(64))
    sufficiency_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # -- outcome --------------------------------------------------------
    verdict: Mapped[str] = mapped_column(String(16), default=Verdict.UNKNOWN,
                                         index=True, nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    threat_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="informational", nullable=False)
    malware_family: Mapped[str | None] = mapped_column(String(96))

    # -- dynamic analysis decision (Component 10 -> 11) -----------------
    dynamic_requested: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dynamic_performed: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    dynamic_reason: Mapped[str | None] = mapped_column(Text)

    error: Mapped[str | None] = mapped_column(Text)
    config_snapshot: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    sample: Mapped["Sample"] = relationship(back_populates="runs")
    steps: Mapped[list["AgentStep"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="AgentStep.step_index"
    )
    tool_executions: Mapped[list["ToolExecution"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="ToolExecution.id"
    )
    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="Evidence.id"
    )
    assessments: Mapped[list["AssessmentSnapshot"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="AssessmentSnapshot.iteration"
    )
    feature_vectors: Mapped[list["FeatureVector"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    classifications: Mapped[list["Classification"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="Classification.id.desc()"
    )
    dynamic_runs: Mapped[list["DynamicRun"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    attack_mappings: Mapped[list["AttackMapping"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    iocs: Mapped[list["Ioc"]] = relationship(back_populates="run", cascade="all, delete-orphan")
    insights: Mapped[list["AiInsight"]] = relationship(
        back_populates="run", cascade="all, delete-orphan", order_by="AiInsight.order_index"
    )
    similar_samples: Mapped[list["SimilarSample"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    reports: Mapped[list["Report"]] = relationship(
        back_populates="run", cascade="all, delete-orphan"
    )
    malware_classification: Mapped["MalwareClassification | None"] = relationship(
        back_populates="run", cascade="all, delete-orphan", uselist=False
    )

    __table_args__ = (Index("ix_runs_status_created", "status", "created_at"),)

    @property
    def latest_classification(self) -> "Classification | None":
        return self.classifications[0] if self.classifications else None

    def to_dict(self) -> dict:
        return {
            "run_id": self.run_id,
            "pipeline": self.pipeline,
            "status": self.status,
            "iterations": self.iterations,
            "stop_reason": self.stop_reason,
            "sufficiency_score": round(self.sufficiency_score, 4),
            "verdict": self.verdict,
            "confidence": round(self.confidence, 4),
            "threat_score": round(self.threat_score, 2),
            "severity": self.severity,
            "malware_family": self.malware_family,
            "dynamic_requested": self.dynamic_requested,
            "dynamic_performed": self.dynamic_performed,
            "dynamic_reason": self.dynamic_reason,
            "duration_ms": self.duration_ms,
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
            "error": self.error,
        }


# ==========================================================================
# Component 4 :: Agent decision trace
# ==========================================================================
class AgentStep(Base, TimestampMixin):
    """One decision of the orchestrator loop.

    This table is what makes the system *agentic* rather than a fixed script:
    it records what the agent knew, what it chose to do next, and why.  The
    dashboard renders it as the investigation timeline.
    """

    __tablename__ = "agent_steps"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    step_index: Mapped[int] = mapped_column(Integer, nullable=False)
    iteration: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    phase: Mapped[str] = mapped_column(String(48), nullable=False)
    action: Mapped[str] = mapped_column(String(96), nullable=False)
    target: Mapped[str | None] = mapped_column(String(128))
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    decision: Mapped[str | None] = mapped_column(String(64))
    status: Mapped[str] = mapped_column(String(24), default="completed", nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    state_delta: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="steps")

    __table_args__ = (
        UniqueConstraint("run_pk", "step_index", name="uq_agent_step_order"),
    )

    def to_dict(self) -> dict:
        return {
            "step_index": self.step_index,
            "iteration": self.iteration,
            "phase": self.phase,
            "action": self.action,
            "target": self.target,
            "rationale": self.rationale,
            "decision": self.decision,
            "status": self.status,
            "duration_ms": self.duration_ms,
            "state_delta": self.state_delta or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# ==========================================================================
# Component 5 :: Tool execution provenance
# ==========================================================================
class ToolExecution(Base, TimestampMixin):
    __tablename__ = "tool_executions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    tool_name: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    component: Mapped[str] = mapped_column(String(48), default="static", nullable=False)
    implementation: Mapped[str] = mapped_column(String(16), default=ToolImplementation.FALLBACK,
                                                nullable=False)
    tool_version: Mapped[str | None] = mapped_column(String(64))
    binary_path: Mapped[str | None] = mapped_column(String(1024))

    status: Mapped[str] = mapped_column(String(24), default="completed", nullable=False)
    returncode: Mapped[int | None] = mapped_column(Integer)
    duration_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    argv: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)

    # Normalised, tool-specific result payload. Raw stdout is written to
    # data/artifacts and referenced by path so the DB stays queryable.
    summary: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    raw_output_path: Mapped[str | None] = mapped_column(String(1024))
    evidence_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)

    run: Mapped["AnalysisRun"] = relationship(back_populates="tool_executions")

    def to_dict(self) -> dict:
        return {
            "tool": self.tool_name,
            "component": self.component,
            "implementation": self.implementation,
            "version": self.tool_version,
            "status": self.status,
            "returncode": self.returncode,
            "duration_ms": self.duration_ms,
            "evidence_count": self.evidence_count,
            "summary": self.summary or {},
            "error": self.error,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# ==========================================================================
# Component 6 :: Evidence
# ==========================================================================
class Evidence(Base, TimestampMixin):
    """A single normalised assertion about a sample, with full provenance."""

    __tablename__ = "evidence"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    evidence_id: Mapped[str] = mapped_column(String(20), unique=True, index=True, nullable=False)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )
    tool_execution_pk: Mapped[int | None] = mapped_column(
        ForeignKey("tool_executions.id", ondelete="SET NULL")
    )

    # What kind of claim this is: packer, import, capability, string,
    # signature_match, section_anomaly, network_indicator, behaviour, ...
    category: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    key: Mapped[str] = mapped_column(String(192), nullable=False)
    value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    description: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Provenance (rule 1 at the top of this module).
    source_tool: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    source_component: Mapped[str] = mapped_column(String(48), default="static", nullable=False)
    implementation: Mapped[str] = mapped_column(String(16), default=ToolImplementation.FALLBACK,
                                                nullable=False)

    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    weight: Mapped[float] = mapped_column(Float, default=1.0, nullable=False)
    direction: Mapped[str] = mapped_column(String(16), default=EvidenceDirection.NEUTRAL,
                                           index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), default="informational", nullable=False)

    attack_technique: Mapped[str | None] = mapped_column(String(24), index=True)
    context: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="evidence")
    sample: Mapped["Sample"] = relationship(back_populates="evidence")

    __table_args__ = (
        Index("ix_evidence_run_category", "run_pk", "category"),
        Index("ix_evidence_run_direction", "run_pk", "direction"),
    )

    def to_dict(self) -> dict:
        return {
            "evidence_id": self.evidence_id,
            "category": self.category,
            "key": self.key,
            "value": self.value,
            "description": self.description,
            "source_tool": self.source_tool,
            "source_component": self.source_component,
            "implementation": self.implementation,
            "confidence": round(self.confidence, 3),
            "weight": round(self.weight, 3),
            "direction": self.direction,
            "severity": self.severity,
            "attack_technique": self.attack_technique,
            "context": self.context or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# ==========================================================================
# Component 7 :: Feature vector
# ==========================================================================
class FeatureVector(Base, TimestampMixin):
    __tablename__ = "feature_vectors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    schema_version: Mapped[str] = mapped_column(String(8), default="v1", nullable=False)
    feature_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    # Ordered name list + parallel value list keeps the matrix reproducible
    # even if the schema gains features in a later version.
    feature_names: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    values: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    groups: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="feature_vectors")
    classifications: Mapped[list["Classification"]] = relationship(back_populates="feature_vector")

    def as_mapping(self) -> dict:
        return dict(zip(self.feature_names or [], self.values or []))

    def to_dict(self) -> dict:
        return {
            "schema_version": self.schema_version,
            "feature_count": self.feature_count,
            "features": self.as_mapping(),
            "groups": self.groups or {},
        }


# ==========================================================================
# Component 8 :: Classification
# ==========================================================================
class Classification(Base, TimestampMixin):
    __tablename__ = "classifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    feature_vector_pk: Mapped[int | None] = mapped_column(
        ForeignKey("feature_vectors.id", ondelete="SET NULL")
    )

    model_name: Mapped[str] = mapped_column(String(48), nullable=False)
    model_version: Mapped[str] = mapped_column(String(32), default="1.0.0", nullable=False)
    model_source: Mapped[str] = mapped_column(String(24), default="trained", nullable=False)

    label: Mapped[str] = mapped_column(String(16), nullable=False)
    probability_malicious: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    calibrated_probability: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    calibration_method: Mapped[str] = mapped_column(String(24), default="none", nullable=False)
    decision_threshold: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    confidence_band: Mapped[str] = mapped_column(String(16), default="low", nullable=False)
    training_metrics: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="classifications")
    feature_vector: Mapped["FeatureVector | None"] = relationship(back_populates="classifications")
    shap_values: Mapped[list["ShapValue"]] = relationship(
        back_populates="classification", cascade="all, delete-orphan",
        order_by="ShapValue.rank",
    )

    def to_dict(self) -> dict:
        return {
            "model": self.model_name,
            "model_version": self.model_version,
            "model_source": self.model_source,
            "label": self.label,
            "probability_malicious": round(self.probability_malicious, 4),
            "calibrated_probability": round(self.calibrated_probability, 4),
            "calibration_method": self.calibration_method,
            "decision_threshold": self.decision_threshold,
            "confidence_band": self.confidence_band,
            "training_metrics": self.training_metrics or {},
            "shap": [s.to_dict() for s in self.shap_values],
        }


# ==========================================================================
# Component 9 :: SHAP explainability
# ==========================================================================
class ShapValue(Base):
    __tablename__ = "shap_values"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    classification_pk: Mapped[int] = mapped_column(
        ForeignKey("classifications.id", ondelete="CASCADE"), index=True, nullable=False
    )

    rank: Mapped[int] = mapped_column(Integer, nullable=False)
    feature_name: Mapped[str] = mapped_column(String(96), nullable=False)
    feature_label: Mapped[str] = mapped_column(String(160), default="", nullable=False)
    feature_value: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    shap_value: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    base_value: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    direction: Mapped[str] = mapped_column(String(16), default="neutral", nullable=False)
    explanation: Mapped[str] = mapped_column(Text, default="", nullable=False)

    classification: Mapped["Classification"] = relationship(back_populates="shap_values")

    def to_dict(self) -> dict:
        return {
            "rank": self.rank,
            "feature": self.feature_name,
            "label": self.feature_label,
            "value": self.feature_value,
            "shap_value": round(self.shap_value, 5),
            "base_value": round(self.base_value, 5),
            "direction": self.direction,
            "explanation": self.explanation,
        }


# ==========================================================================
# Component 10 :: Evidence assessment snapshot
# ==========================================================================
class AssessmentSnapshot(Base, TimestampMixin):
    """What the agent believed at the end of one loop iteration."""

    __tablename__ = "assessment_snapshots"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    iteration: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    supporting_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    contradictory_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    neutral_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    supporting_weight: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    contradictory_weight: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    missing_evidence: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    coverage: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    sufficiency_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    is_sufficient: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    recommendation: Mapped[str] = mapped_column(String(64), default="continue", nullable=False)
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="assessments")

    def to_dict(self) -> dict:
        return {
            "iteration": self.iteration,
            "supporting_count": self.supporting_count,
            "contradictory_count": self.contradictory_count,
            "neutral_count": self.neutral_count,
            "supporting_weight": round(self.supporting_weight, 3),
            "contradictory_weight": round(self.contradictory_weight, 3),
            "missing_evidence": self.missing_evidence or [],
            "coverage": self.coverage or {},
            "sufficiency_score": round(self.sufficiency_score, 4),
            "is_sufficient": self.is_sufficient,
            "recommendation": self.recommendation,
            "rationale": self.rationale,
        }


# ==========================================================================
# Component 11 :: Dynamic analysis
# ==========================================================================
class DynamicRun(Base, TimestampMixin):
    __tablename__ = "dynamic_runs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    backend: Mapped[str] = mapped_column(String(24), default="simulated", nullable=False)
    simulated: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    status: Mapped[str] = mapped_column(String(24), default="completed", nullable=False)

    # Human-in-the-loop gate. A real detonation never happens without a row
    # here recording who approved it and when.
    approval_required: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    approved_by: Mapped[str | None] = mapped_column(String(128))
    approved_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    approval_note: Mapped[str | None] = mapped_column(Text)

    vm_name: Mapped[str | None] = mapped_column(String(128))
    snapshot: Mapped[str | None] = mapped_column(String(128))
    reverted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    execution_seconds: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    process_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    network_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    registry_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    file_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)

    artifacts: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    error: Mapped[str | None] = mapped_column(Text)

    run: Mapped["AnalysisRun"] = relationship(back_populates="dynamic_runs")
    events: Mapped[list["DynamicEvent"]] = relationship(
        back_populates="dynamic_run", cascade="all, delete-orphan",
        order_by="DynamicEvent.offset_ms",
    )

    def to_dict(self) -> dict:
        return {
            "backend": self.backend,
            "simulated": self.simulated,
            "status": self.status,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at.isoformat() if self.approved_at else None,
            "vm_name": self.vm_name,
            "snapshot": self.snapshot,
            "reverted": self.reverted,
            "execution_seconds": self.execution_seconds,
            "counts": {
                "process": self.process_count,
                "network": self.network_count,
                "registry": self.registry_count,
                "file": self.file_count,
            },
            "artifacts": self.artifacts or {},
            "error": self.error,
        }


class DynamicEvent(Base):
    """One telemetry record from Sysmon / Procmon / FakeNet-NG / Wireshark."""

    __tablename__ = "dynamic_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    dynamic_run_pk: Mapped[int] = mapped_column(
        ForeignKey("dynamic_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    source: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    event_code: Mapped[str | None] = mapped_column(String(24))
    offset_ms: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    category: Mapped[str] = mapped_column(String(32), default="other", nullable=False)
    process_name: Mapped[str | None] = mapped_column(String(192))
    process_id: Mapped[int | None] = mapped_column(Integer)
    operation: Mapped[str] = mapped_column(String(96), default="", nullable=False)
    target: Mapped[str] = mapped_column(Text, default="", nullable=False)
    result: Mapped[str | None] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16), default="informational", nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    dynamic_run: Mapped["DynamicRun"] = relationship(back_populates="events")

    __table_args__ = (Index("ix_dynamic_events_run_source", "dynamic_run_pk", "source"),)

    def to_dict(self) -> dict:
        return {
            "source": self.source,
            "event_code": self.event_code,
            "offset_ms": self.offset_ms,
            "category": self.category,
            "process": self.process_name,
            "pid": self.process_id,
            "operation": self.operation,
            "target": self.target,
            "result": self.result,
            "severity": self.severity,
            "detail": self.detail or {},
        }


# ==========================================================================
# Component 12 :: Correlation and intelligence
# ==========================================================================
class MalwareClassification(Base, TimestampMixin):
    """Category and family decided by the classification engine
    (malsight/intel/classifier.py). One row per run; ``payload`` keeps the
    full result: matched rules, supporting and contradicting evidence,
    family candidates, ATT&CK ids and the reasoning."""
    __tablename__ = "malware_classifications"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    engine_version: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(String(24), nullable=False)
    category_id: Mapped[str | None] = mapped_column(String(40), index=True)
    category: Mapped[str | None] = mapped_column(String(64))
    category_confidence: Mapped[str] = mapped_column(String(24), nullable=False)
    category_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    family_id: Mapped[str | None] = mapped_column(String(64), index=True)
    family: Mapped[str] = mapped_column(String(96), default="Unknown", nullable=False)
    family_confidence: Mapped[str] = mapped_column(String(24), nullable=False)
    payload: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="malware_classification")


class AttackMapping(Base, TimestampMixin):
    __tablename__ = "attack_mappings"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    tactic_id: Mapped[str] = mapped_column(String(16), nullable=False)
    tactic_name: Mapped[str] = mapped_column(String(64), nullable=False)
    technique_id: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    technique_name: Mapped[str] = mapped_column(String(160), nullable=False)
    subtechnique_id: Mapped[str | None] = mapped_column(String(16))
    subtechnique_name: Mapped[str | None] = mapped_column(String(160))

    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    evidence_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    rationale: Mapped[str] = mapped_column(Text, default="", nullable=False)
    evidence_refs: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    source: Mapped[str] = mapped_column(String(24), default="static", nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="attack_mappings")

    __table_args__ = (
        UniqueConstraint("run_pk", "technique_id", "subtechnique_id", name="uq_attack_per_run"),
    )

    @property
    def full_id(self) -> str:
        return self.subtechnique_id or self.technique_id

    def to_dict(self) -> dict:
        return {
            "tactic_id": self.tactic_id,
            "tactic": self.tactic_name,
            "technique_id": self.technique_id,
            "technique": self.technique_name,
            "subtechnique_id": self.subtechnique_id,
            "subtechnique": self.subtechnique_name,
            "display_id": self.full_id,
            "confidence": round(self.confidence, 3),
            "evidence_count": self.evidence_count,
            "rationale": self.rationale,
            "evidence_refs": self.evidence_refs or [],
            "source": self.source,
            "url": "https://attack.mitre.org/techniques/{0}/".format(
                self.full_id.replace(".", "/")
            ),
        }


class Ioc(Base, TimestampMixin):
    """Indicator of compromise. ``value`` is stored raw for pivoting;
    ``defanged_value`` is what the UI and PDF render so nobody clicks it."""

    __tablename__ = "iocs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )

    ioc_type: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    value: Mapped[str] = mapped_column(Text, nullable=False)
    defanged_value: Mapped[str] = mapped_column(Text, default="", nullable=False)
    context: Mapped[str] = mapped_column(Text, default="", nullable=False)
    source_tool: Mapped[str] = mapped_column(String(48), default="", nullable=False)
    source_component: Mapped[str] = mapped_column(String(24), default="static", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    is_benign_known: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="iocs")
    sample: Mapped["Sample"] = relationship(back_populates="iocs")

    __table_args__ = (
        UniqueConstraint("run_pk", "ioc_type", "value", name="uq_ioc_per_run"),
        Index("ix_iocs_type_value", "ioc_type", "value"),
    )

    def to_dict(self) -> dict:
        return {
            "type": self.ioc_type,
            "value": self.defanged_value or self.value,
            "raw_value": self.value,
            "context": self.context,
            "source_tool": self.source_tool,
            "source_component": self.source_component,
            "confidence": round(self.confidence, 3),
            "known_benign": self.is_benign_known,
        }


class SimilarSample(Base, TimestampMixin):
    """A fuzzy-hash neighbour discovered during correlation."""

    __tablename__ = "similar_samples"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )
    matched_sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )

    method: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    distance: Mapped[int | None] = mapped_column(Integer)
    implementation: Mapped[str] = mapped_column(String(32), default="fallback", nullable=False)
    note: Mapped[str] = mapped_column(Text, default="", nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="similar_samples")
    sample: Mapped["Sample"] = relationship(foreign_keys=[sample_pk])
    matched_sample: Mapped["Sample"] = relationship(foreign_keys=[matched_sample_pk])

    def to_dict(self) -> dict:
        return {
            "method": self.method,
            "score": round(self.score, 2),
            "distance": self.distance,
            "implementation": self.implementation,
            "note": self.note,
            "matched_sample_id": self.matched_sample.sample_id if self.matched_sample else None,
            "matched_filename": self.matched_sample.original_filename if self.matched_sample else None,
        }


# ==========================================================================
# Component 13 :: AI investigation layer
# ==========================================================================
class AiInsight(Base, TimestampMixin):
    __tablename__ = "ai_insights"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )

    # summary | correlation | verification | gap | recommendation | next_step
    kind: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    order_index: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    title: Mapped[str] = mapped_column(String(192), nullable=False)
    body: Mapped[str] = mapped_column(Text, default="", nullable=False)
    confidence: Mapped[float] = mapped_column(Float, default=0.5, nullable=False)
    backend: Mapped[str] = mapped_column(String(24), default="local", nullable=False)
    model: Mapped[str | None] = mapped_column(String(64))
    # Evidence ids this statement is grounded in - the anti-hallucination link.
    grounded_in: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="insights")

    def to_dict(self) -> dict:
        return {
            "kind": self.kind,
            "order": self.order_index,
            "title": self.title,
            "body": self.body,
            "confidence": round(self.confidence, 3),
            "backend": self.backend,
            "model": self.model,
            "grounded_in": self.grounded_in or [],
        }


# ==========================================================================
# Component 14 :: Reports
# ==========================================================================
class Report(Base, TimestampMixin):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    report_id: Mapped[str] = mapped_column(String(20), unique=True, index=True, nullable=False)
    run_pk: Mapped[int] = mapped_column(
        ForeignKey("analysis_runs.id", ondelete="CASCADE"), index=True, nullable=False
    )
    sample_pk: Mapped[int] = mapped_column(
        ForeignKey("samples.id", ondelete="CASCADE"), index=True, nullable=False
    )

    report_type: Mapped[str] = mapped_column(String(24), default="full", nullable=False)
    fmt: Mapped[str] = mapped_column("format", String(8), nullable=False)
    title: Mapped[str] = mapped_column(String(256), default="", nullable=False)
    path: Mapped[str] = mapped_column(String(1024), nullable=False)
    size: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    sha256: Mapped[str | None] = mapped_column(String(64))
    generated_by: Mapped[str] = mapped_column(String(128), default="malsight", nullable=False)

    run: Mapped["AnalysisRun"] = relationship(back_populates="reports")
    sample: Mapped["Sample"] = relationship(back_populates="reports")

    def to_dict(self) -> dict:
        return {
            "report_id": self.report_id,
            "type": self.report_type,
            "format": self.fmt,
            "title": self.title,
            "size": self.size,
            "sha256": self.sha256,
            "generated_by": self.generated_by,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# ==========================================================================
# Cross-cutting :: audit trail
# ==========================================================================
class AuditLog(Base, TimestampMixin):
    """Security-relevant actions: uploads, detonation approvals, deletions,
    report exports.  Separate from the application log because this is the
    record an assessor or an incident reviewer reads."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    actor: Mapped[str] = mapped_column(String(128), default="anonymous", nullable=False)
    action: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    target_type: Mapped[str] = mapped_column(String(32), default="", nullable=False)
    target_id: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    outcome: Mapped[str] = mapped_column(String(16), default="success", nullable=False)
    source_ip: Mapped[str | None] = mapped_column(String(64))
    control: Mapped[str | None] = mapped_column(String(16))
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    def to_dict(self) -> dict:
        return {
            "actor": self.actor,
            "action": self.action,
            "target_type": self.target_type,
            "target_id": self.target_id,
            "outcome": self.outcome,
            "source_ip": self.source_ip,
            "control": self.control,
            "detail": self.detail or {},
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


# ==========================================================================
# Behaviour monitoring (Mode B): sensors, their events, and alerts
# ==========================================================================
class MonitorSensor(Base, TimestampMixin):
    """A machine running the MalSight sensor (FIM + ransomware detection)."""

    __tablename__ = "monitor_sensors"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sensor_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), default="", nullable=False)
    platform: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    roots: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    baseline_digest: Mapped[str] = mapped_column(String(64), default="", nullable=False)
    baseline_files: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    decoys: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    last_seen: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    status: Mapped[str] = mapped_column(String(16), default="online", nullable=False)
    detail: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    def to_dict(self) -> dict:
        return {
            "sensor_id": self.sensor_id, "hostname": self.hostname, "platform": self.platform,
            "roots": self.roots or [], "baseline_digest": self.baseline_digest,
            "baseline_files": self.baseline_files, "decoys": self.decoys,
            "status": self.status, "detail": self.detail or {},
            "first_seen": self.created_at.isoformat() if self.created_at else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
        }


class MonitorEvent(Base):
    """One normalised event from a sensor (ECS-style; the raw document is
    kept in ``raw``). Append-only, like evidence."""

    __tablename__ = "monitor_events"
    __table_args__ = (Index("ix_monitor_events_sensor_time", "sensor_pk", "event_time"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sensor_pk: Mapped[int] = mapped_column(
        ForeignKey("monitor_sensors.id", ondelete="CASCADE"), nullable=False)
    alert_pk: Mapped[int | None] = mapped_column(
        ForeignKey("monitor_alerts.id", ondelete="SET NULL"), index=True)
    event_time: Mapped[dt.datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    received_at: Mapped[dt.datetime] = mapped_column(
        DateTime(timezone=True), default=_utcnow, server_default=func.now(), nullable=False)
    category: Mapped[str] = mapped_column(String(16), nullable=False)    # file | process
    action: Mapped[str] = mapped_column(String(24), nullable=False)
    path: Mapped[str] = mapped_column(Text, default="", nullable=False)
    old_path: Mapped[str | None] = mapped_column(Text)
    sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    real_type: Mapped[str | None] = mapped_column(String(16))
    entropy_before: Mapped[float | None] = mapped_column(Float)
    entropy_after: Mapped[float | None] = mapped_column(Float)
    decoy: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    attack: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    raw: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)

    sensor: Mapped["MonitorSensor"] = relationship()

    def to_dict(self) -> dict:
        return {
            "id": self.id, "category": self.category, "action": self.action, "path": self.path,
            "old_path": self.old_path, "sha256": self.sha256, "real_type": self.real_type,
            "entropy_before": self.entropy_before, "entropy_after": self.entropy_after,
            "decoy": self.decoy, "attack": self.attack or [], "score": self.score,
            "event_time": self.event_time.isoformat() if self.event_time else None,
            "sensor_id": self.sensor.sensor_id if self.sensor else None,
            "alert_id": None,
        }


class MonitorAlert(Base, TimestampMixin):
    """A detection raised by one of MalSight's own engines."""

    __tablename__ = "monitor_alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    alert_id: Mapped[str] = mapped_column(String(32), unique=True, index=True, nullable=False)
    sensor_pk: Mapped[int] = mapped_column(
        ForeignKey("monitor_sensors.id", ondelete="CASCADE"), index=True, nullable=False)
    engine: Mapped[str] = mapped_column(String(24), nullable=False)   # ransomware | fim | baseline
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False)
    score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    status: Mapped[str] = mapped_column(String(16), default="open", index=True, nullable=False)
    attack: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    signals: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    incident: Mapped[dict[str, Any]] = mapped_column(JSONType, default=dict, nullable=False)
    handoffs: Mapped[list] = mapped_column(JSONType, default=list, nullable=False)
    summary: Mapped[str] = mapped_column(Text, default="", nullable=False)
    first_event_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    detected_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime(timezone=True))

    sensor: Mapped["MonitorSensor"] = relationship()

    def to_dict(self) -> dict:
        return {
            "alert_id": self.alert_id, "engine": self.engine, "title": self.title,
            "severity": self.severity, "score": self.score, "status": self.status,
            "attack": self.attack or [], "signals": self.signals or {},
            "incident": self.incident or {}, "handoffs": self.handoffs or [],
            "summary": self.summary,
            "sensor_id": self.sensor.sensor_id if self.sensor else None,
            "hostname": self.sensor.hostname if self.sensor else None,
            "first_event_at": self.first_event_at.isoformat() if self.first_event_at else None,
            "detected_at": self.detected_at.isoformat() if self.detected_at else None,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


ALL_MODELS = (
    Sample, AnalysisRun, AgentStep, ToolExecution, Evidence, FeatureVector,
    Classification, ShapValue, AssessmentSnapshot, DynamicRun, DynamicEvent,
    AttackMapping, Ioc, SimilarSample, AiInsight, Report, AuditLog,
    MonitorSensor, MonitorEvent, MonitorAlert,
)
