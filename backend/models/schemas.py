"""Pydantic schemas for LeakLens-AI API requests and responses."""

from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, field_validator


class RiskLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class RedactionMode(str, Enum):
    MASK = "mask"
    REPLACE = "replace"
    REMOVE = "remove"


class DetectedEntity(BaseModel):
    entity_type: str
    category: str
    text: str
    masked_text: str = ""
    start: int
    end: int
    score: float = Field(ge=0.0, le=1.0)
    source: str = "presidio"
    detection_method: str = "pattern"  # "pattern" or "nlp"
    recognizer_name: str = "PresidioAnalyzer"
    severity: RiskLevel = RiskLevel.MEDIUM
    explanation: str = ""
    recommended_action: str = ""


class SectionHeatmapItem(BaseModel):
    section_index: int
    label: str
    start: int
    end: int
    entity_count: int
    max_severity: RiskLevel
    entity_types: Dict[str, int]


class ClassificationResult(BaseModel):
    configured: bool
    label: Optional[str] = None
    confidence: Optional[float] = None
    scores: Optional[Dict[str, float]] = None
    message: str


class TextScanRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=200000)
    custom_keywords: List[str] = Field(default_factory=list, max_length=50)
    score_threshold: float = Field(default=0.4, ge=0.0, le=1.0)
    run_classification: bool = False

    @field_validator("text")
    @classmethod
    def text_must_not_be_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Input text cannot be empty or whitespace only.")
        return v

    @field_validator("custom_keywords")
    @classmethod
    def clean_keywords(cls, v: List[str]) -> List[str]:
        return [kw.strip() for kw in v if kw and kw.strip()][:50]


class ScanResponse(BaseModel):
    scan_id: str
    created_at: datetime
    scan_type: str
    source_name: str
    content_length: int
    entity_count: int
    entities: List[DetectedEntity]
    entity_categories: Dict[str, int]
    entity_types: Dict[str, int]
    risk_score: float
    risk_level: RiskLevel
    highest_risk_category: Optional[str] = None
    risk_explanation: str
    is_heuristic_assessment: bool = True
    recommended_actions: List[str]
    redaction_status: str
    classification: Optional[ClassificationResult] = None
    extracted_text_preview: Optional[str] = None
    page_count: Optional[int] = None
    pages_with_detections: List[int] = Field(default_factory=list)
    section_heatmap: List[SectionHeatmapItem] = Field(default_factory=list)
    status: str


class SelectedSpan(BaseModel):
    start: int
    end: int
    entity_type: str = "SENSITIVE"


class RedactRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=200000)
    mode: RedactionMode = RedactionMode.REPLACE
    custom_keywords: List[str] = Field(default_factory=list, max_length=50)
    score_threshold: float = Field(default=0.4, ge=0.0, le=1.0)
    scan_id: Optional[str] = None
    entity_types: Optional[List[str]] = None
    selected_spans: Optional[List[SelectedSpan]] = None

    @field_validator("text")
    @classmethod
    def text_must_not_be_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Input text cannot be empty or whitespace only.")
        return v


class RedactResponse(BaseModel):
    sanitized_text: str
    mode: RedactionMode
    redacted_count: int
    entity_types_redacted: Dict[str, int]
    scan_id: Optional[str] = None


class ScanHistoryItem(BaseModel):
    scan_id: str
    created_at: datetime
    scan_type: str
    source_name: str
    content_length: int
    entity_count: int
    risk_score: float
    risk_level: RiskLevel
    redaction_status: str
    classification_label: Optional[str] = None
    status: str


class ScanDetailResponse(BaseModel):
    scan_id: str
    created_at: datetime
    scan_type: str
    source_name: str
    content_length: int
    entity_count: int
    entity_categories: Dict[str, int]
    entity_types: Dict[str, int]
    risk_score: float
    risk_level: RiskLevel
    risk_explanation: str
    recommended_actions: List[str]
    redaction_status: str
    classification_label: Optional[str] = None
    status: str


class AnalyticsResponse(BaseModel):
    total_scans: int
    total_entities_detected: int
    high_risk_scans: int
    critical_risk_scans: int = 0
    total_redactions: int = 0
    average_risk_score: float
    risk_distribution: Dict[str, int]
    top_entity_types: List[Dict[str, Any]]
    top_categories: List[Dict[str, Any]]
    scan_activity_over_time: List[Dict[str, Any]] = Field(default_factory=list)
    redaction_stats: Dict[str, int] = Field(default_factory=dict)
    recent_scans: List[ScanHistoryItem]


class QRGenerateRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=2000)

    @field_validator("text")
    @classmethod
    def text_not_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("Text to encode cannot be empty.")
        return v.strip()


class URLCheckRequest(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)

    @field_validator("url")
    @classmethod
    def validate_url(cls, v: str) -> str:
        cleaned = v.strip()
        if not (cleaned.startswith("http://") or cleaned.startswith("https://")):
            raise ValueError("URL must start with http:// or https://")
        return cleaned


class URLCheckResponse(BaseModel):
    url: str
    virustotal: Dict[str, Any]
    google_safe_browsing: Dict[str, Any]


class QRSecurityFlag(BaseModel):
    code: str
    severity: RiskLevel
    title: str
    description: str


class QRPayloadScanRequest(BaseModel):
    payload: str = Field(..., min_length=1, max_length=8000)
    source_name: str = Field(default="QR Camera / Payload", max_length=255)

    @field_validator("payload")
    @classmethod
    def payload_must_not_be_blank(cls, v: str) -> str:
        if not v or not v.strip():
            raise ValueError("QR payload cannot be empty.")
        return v.strip()


class QRScanResponse(BaseModel):
    scan_id: str
    created_at: datetime
    source_name: str
    decoded_payload: str
    payload_type: str
    verdict: str
    risk_score: float
    risk_level: RiskLevel
    risk_explanation: str
    security_flags: List[QRSecurityFlag]
    recommended_actions: List[str]
    entities: List[DetectedEntity]
    entity_count: int
    url_reputation: Optional[Dict[str, Any]] = None


class HealthResponse(BaseModel):
    status: str
    app_name: str
    spacy_model: str
    spacy_loaded: bool
    presidio_ready: bool
    database_ready: bool
    integrations: Dict[str, bool]
