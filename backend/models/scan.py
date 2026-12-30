"""SQLAlchemy ORM models for LeakLens-AI."""

import uuid
from datetime import datetime, timezone
from sqlalchemy import Column, DateTime, Float, Integer, String, Text

from backend.database.db import Base


class ScanRecord(Base):
    """Stores metadata and privacy-safe summary of each scan (no raw sensitive content)."""

    __tablename__ = "scan_records"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    scan_type = Column(String(32), nullable=False)  # "text" or "file"
    source_name = Column(String(255), nullable=False, default="Direct Text Input")
    content_length = Column(Integer, nullable=False, default=0)
    entity_count = Column(Integer, nullable=False, default=0)
    risk_score = Column(Float, nullable=False, default=0.0)
    risk_level = Column(String(16), nullable=False, default="LOW")
    risk_explanation = Column(Text, nullable=False, default="")
    recommended_actions_json = Column(Text, nullable=False, default="[]")
    entity_categories_json = Column(Text, nullable=False, default="{}")
    entity_types_json = Column(Text, nullable=False, default="{}")
    redaction_status = Column(String(32), nullable=False, default="NOT_REDACTED")
    redaction_count = Column(Integer, nullable=False, default=0)
    classification_label = Column(String(64), nullable=True)
    status = Column(String(32), nullable=False, default="COMPLETED")
