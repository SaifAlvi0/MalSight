"""MalSight :: exception hierarchy.

Every failure surfaced to the API layer derives from :class:`MalSightError`,
which carries an HTTP status and a machine-readable code so the web layer can
translate it without a pile of isinstance checks.
"""
from __future__ import annotations


class MalSightError(Exception):
    """Base class for every MalSight failure."""

    code: str = "malsight_error"
    http_status: int = 500

    def __init__(self, message: str, *, detail: object = None) -> None:
        super().__init__(message)
        self.message = message
        self.detail = detail

    def to_dict(self) -> dict:
        payload = {"error": self.code, "message": self.message}
        if self.detail is not None:
            payload["detail"] = self.detail
        return payload


# --------------------------------------------------------------------------
# Ingestion / validation (Components 1-3)
# --------------------------------------------------------------------------
class IngestError(MalSightError):
    code = "ingest_error"
    http_status = 400


class EmptyUploadError(IngestError):
    code = "empty_upload"


class FileTooLargeError(IngestError):
    code = "file_too_large"
    http_status = 413


class UnsupportedFileTypeError(IngestError):
    code = "unsupported_file_type"
    http_status = 415


class MalformedSampleError(IngestError):
    code = "malformed_sample"


class DuplicateSampleError(IngestError):
    code = "duplicate_sample"
    http_status = 409


class RoutingError(MalSightError):
    code = "routing_error"
    http_status = 422


# --------------------------------------------------------------------------
# Security controls
# --------------------------------------------------------------------------
class SecurityViolation(MalSightError):
    """Raised whenever a control in the security matrix would be bypassed."""

    code = "security_violation"
    http_status = 403


class PathTraversalError(SecurityViolation):
    code = "path_traversal"


class DefangError(MalSightError):
    code = "defang_error"
    http_status = 500


class VaultIntegrityError(DefangError):
    code = "vault_integrity_error"


# --------------------------------------------------------------------------
# Tooling (Component 5)
# --------------------------------------------------------------------------
class ToolError(MalSightError):
    code = "tool_error"
    http_status = 500


class ToolUnavailableError(ToolError):
    """Native binary absent - the caller should fall back to the mock parser."""

    code = "tool_unavailable"
    http_status = 503


class ToolTimeoutError(ToolError):
    code = "tool_timeout"
    http_status = 504


class ToolInvocationError(ToolError):
    code = "tool_invocation_error"


# --------------------------------------------------------------------------
# Agent / analysis lifecycle (Components 4, 10, 11)
# --------------------------------------------------------------------------
class AgentError(MalSightError):
    code = "agent_error"


class AnalysisNotFoundError(MalSightError):
    code = "analysis_not_found"
    http_status = 404


class SampleNotFoundError(MalSightError):
    code = "sample_not_found"
    http_status = 404


class ApprovalRequiredError(MalSightError):
    """Dynamic detonation requested without a recorded human approval."""

    code = "approval_required"
    http_status = 428


class ModelNotTrainedError(MalSightError):
    code = "model_not_trained"
    http_status = 503
