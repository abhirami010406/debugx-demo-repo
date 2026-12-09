
from typing import Any, Dict, List, Optional

from pydantic import (
    BaseModel,
    Field,
    field_validator,
    model_validator,
)


# ============================================================
# INCIDENT REQUEST
# ============================================================

class IncidentRequest(BaseModel):
    method: str = "GET"
    endpoint: str = "/"
    status_code: int = 500

    error_type: str = "UnknownError"
    error_message: str = ""
    stack_trace: str = ""

    source_code: str = ""
    source_file: str = ""

    service_name: Optional[str] = None
    environment: Optional[str] = None

    repository: Optional[str] = None
    commit_sha: Optional[str] = None
    branch: Optional[str] = None

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        return str(value or "GET").strip().upper()

    @field_validator("status_code")
    @classmethod
    def validate_status_code(cls, value: int) -> int:
        value = int(value)

        if value < 100 or value > 599:
            raise ValueError(
                "status_code must be between 100 and 599"
            )

        return value

    @field_validator(
        "endpoint",
        "error_type",
        "error_message",
        "stack_trace",
        "source_code",
        "source_file",
        mode="before",
    )
    @classmethod
    def normalize_text(cls, value: Any) -> str:
        if value is None:
            return ""
        return str(value).strip()


# ============================================================
# AUTOMATIC INGESTION REQUEST
# ============================================================

class IngestRequest(BaseModel):
    method: str = "GET"
    endpoint: str = "/"
    status_code: int = 500

    error_type: str = ""
    error_message: str = ""
    stack_trace: str = ""

    source_file: Optional[str] = None
    source_code: Optional[str] = None
    service_name: Optional[str] = None
    environment: Optional[str] = None

    repository: Optional[str] = None
    commit_sha: Optional[str] = None
    branch: Optional[str] = None

    @field_validator("method")
    @classmethod
    def normalize_method(cls, value: str) -> str:
        return str(value or "GET").strip().upper()

    @field_validator("status_code")
    @classmethod
    def validate_status_code(cls, value: int) -> int:
        value = int(value)

        if value < 100 or value > 599:
            raise ValueError(
                "status_code must be between 100 and 599"
            )

        return value

    @field_validator(
        "endpoint",
        "error_type",
        "error_message",
        "stack_trace",
        "source_file",
        "service_name",
        "environment",
        "repository",
        "commit_sha",
        "branch",
        mode="before",
    )
    @classmethod
    def normalize_optional_text(cls, value: Any) -> Any:
        if value is None:
            return None

        return str(value).strip()

    @model_validator(mode="after")
    def require_error_details(self) -> "IngestRequest":
        error_details = (
            self.error_type,
            self.error_message,
            self.stack_trace,
        )

        if not any(
            value and value.strip()
            for value in error_details
        ):
            raise ValueError(
                "At least one of error_type, error_message, "
                "or stack_trace must contain meaningful text."
            )

        return self


# ============================================================
# ACCEPT FIX REQUEST
# ============================================================

class AcceptFixRequest(BaseModel):
    incident_id: str

    # GitHub repository
    owner: Optional[str] = None
    repo: Optional[str] = None

    # Developer-approved content
    new_content: Optional[str] = None

    # File to modify
    file_path: Optional[str] = None

    # GitHub branch configuration
    base_branch: Optional[str] = "main"
    branch_name: Optional[str] = None

    # Commit / PR metadata
    commit_message: Optional[str] = None
    pull_request_title: Optional[str] = None
    pull_request_body: Optional[str] = None


class ReviewFixRequest(BaseModel):
    decision: str
    review_note: Optional[str] = None

    @field_validator("decision")
    @classmethod
    def validate_decision(cls, value: str) -> str:
        value = str(value or "").strip().lower()
        if value not in {"approve", "reject"}:
            raise ValueError("Decision must be 'approve' or 'reject'.")
        return value


# ============================================================
# EVIDENCE
# ============================================================

class EvidenceItem(BaseModel):
    type: str = ""
    title: str = ""
    description: str = ""
    source: str = ""
    confidence: float = 0.0

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, value: Any) -> float:
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0

        return max(0.0, min(1.0, value))


# ============================================================
# FIX PREVIEW
# ============================================================

class FixPreview(BaseModel):
    available: bool = False
    validated: bool = False
    validation_status: str = "unavailable"
    validation_reasons: List[str] = Field(
        default_factory=list
    )
    original_code: str = ""
    fixed_code: str = ""
    changed: bool = False


# ============================================================
# FIX RISK
# ============================================================

class FixRisk(BaseModel):
    fix_risk_score: int = 0
    risk_level: str = "LOW"
    risk_reasons: List[str] = Field(
        default_factory=list
    )

    @field_validator("fix_risk_score")
    @classmethod
    def validate_risk_score(cls, value: Any) -> int:
        try:
            value = int(value)
        except (TypeError, ValueError):
            value = 0

        return max(0, min(100, value))

    @field_validator("risk_level")
    @classmethod
    def normalize_risk_level(cls, value: str) -> str:
        value = str(value or "LOW").strip().upper()

        allowed = {
            "LOW",
            "MEDIUM",
            "HIGH",
            "CRITICAL",
            "UNKNOWN",
        }

        if value not in allowed:
            return "UNKNOWN"

        return value


# ============================================================
# EXTERNAL INTELLIGENCE
# ============================================================

class IntelligenceItem(BaseModel):
    title: str = ""
    url: Optional[str] = None
    description: str = ""
    source: str = ""


# ============================================================
# ANALYSIS RESULT
# ============================================================

class AnalysisResult(BaseModel):
    incident_id: str = ""
    created_at: str = ""
    fingerprint: str = ""

    occurrence_count: int = 1
    first_seen_at: str = ""
    last_seen_at: str = ""

    method: str = "GET"
    endpoint: str = "/"
    status_code: int = 500

    error_type: str = "UnknownError"
    error_message: str = ""
    stack_trace: str = ""

    source_file: str = ""
    source_code: str = ""

    root_cause: str = ""

    evidence: List[EvidenceItem] = Field(
        default_factory=list
    )

    affected_file: str = ""
    affected_line: Optional[int] = None
    affected_function: Optional[str] = None
    affected_location: str = ""

    suggested_fix: str = ""
    fixed_code: str = ""

    fix_preview: FixPreview = Field(
        default_factory=FixPreview
    )

    severity: str = "Low"
    priority: str = "P3"

    confidence: float = 0.0

    fix_risk: FixRisk = Field(
        default_factory=FixRisk
    )

    github_intelligence: List[IntelligenceItem] = Field(
        default_factory=list
    )

    rag_intelligence: List[IntelligenceItem] = Field(
        default_factory=list
    )

    failure_memory: Optional[Dict[str, Any]] = None

    analysis_source: str = "local_fallback"

    processing_time_ms: Optional[int] = None

    # Metadata preserved during automatic ingestion
    service_name: Optional[str] = None
    environment: Optional[str] = None

    repository: Optional[str] = None
    commit_sha: Optional[str] = None
    branch: Optional[str] = None

    # Developer review and GitHub fix lifecycle
    fix_reviewed: bool = False
    developer_reviewed: bool = False
    developer_approved: bool = False

    fix_review_status: str = "pending"

    pull_request_number: Optional[int] = None
    pull_request_url: Optional[str] = None
    fix_branch: Optional[str] = None
    fix_commit_sha: Optional[str] = None

    @field_validator("confidence")
    @classmethod
    def validate_confidence(cls, value: Any) -> float:
        try:
            value = float(value)
        except (TypeError, ValueError):
            value = 0.0

        return max(0.0, min(1.0, value))

    @field_validator("affected_line")
    @classmethod
    def validate_line_number(
        cls,
        value: Optional[int],
    ) -> Optional[int]:
        if value is None:
            return None

        try:
            value = int(value)
        except (TypeError, ValueError):
            return None

        return value if value > 0 else None

    @field_validator("processing_time_ms")
    @classmethod
    def validate_processing_time(
        cls,
        value: Optional[int],
    ) -> Optional[int]:
        if value is None:
            return None

        try:
            value = int(value)
        except (TypeError, ValueError):
            return None

        return max(0, value)
