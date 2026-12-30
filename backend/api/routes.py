"""REST API endpoints for LeakLens-AI."""

import json
import os
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Response, UploadFile
from sqlalchemy import desc, text as sql_text
from sqlalchemy.orm import Session

from backend.config import get_settings
from backend.database.db import get_db
from backend.detection.qr_scanner import (
    ALLOWED_QR_IMAGE_EXTENSIONS,
    analyze_qr_payload,
    decode_qr_image_bytes,
    generate_qr_image_bytes,
)
from backend.detection.risk_engine import assess_risk
from backend.detection.scanner import (
    ALLOWED_EXTENSIONS,
    build_section_heatmap,
    check_url_reputation,
    classify_text_huggingface,
    extract_text_from_file,
    get_base_analyzer,
    get_spacy_nlp,
    scan_text_content,
)
from backend.models.scan import ScanRecord
from backend.models.schemas import (
    AnalyticsResponse,
    HealthResponse,
    QRGenerateRequest,
    QRPayloadScanRequest,
    QRScanResponse,
    RedactRequest,
    RedactResponse,
    RiskLevel,
    ScanDetailResponse,
    ScanHistoryItem,
    ScanResponse,
    TextScanRequest,
    URLCheckRequest,
    URLCheckResponse,
)
from backend.redaction.anonymizer import redact_text_content
from backend.reports.generator import (
    generate_csv_report,
    generate_json_report,
    generate_pdf_report,
)

router = APIRouter(prefix="/api")


def _record_to_history_item(rec: ScanRecord) -> ScanHistoryItem:
    return ScanHistoryItem(
        scan_id=rec.id,
        created_at=rec.created_at,
        scan_type=rec.scan_type,
        source_name=rec.source_name,
        content_length=rec.content_length,
        entity_count=rec.entity_count,
        risk_score=rec.risk_score,
        risk_level=RiskLevel(rec.risk_level),
        redaction_status=rec.redaction_status,
        classification_label=rec.classification_label,
        status=rec.status,
    )


@router.get("/health", response_model=HealthResponse)
def health_check(db: Session = Depends(get_db)):
    """Verify backend health, NLP models, Presidio engine, and database connectivity."""
    settings = get_settings()
    spacy_loaded = False
    presidio_ready = False
    database_ready = False

    try:
        db.execute(sql_text("SELECT 1"))
        database_ready = True
    except Exception:
        database_ready = False

    try:
        get_spacy_nlp()
        spacy_loaded = True
    except Exception:
        spacy_loaded = False

    try:
        get_base_analyzer()
        presidio_ready = True
    except Exception:
        presidio_ready = False

    overall = "healthy" if (spacy_loaded and presidio_ready and database_ready) else "degraded"

    return HealthResponse(
        status=overall,
        app_name=settings.app_name,
        spacy_model=settings.spacy_model,
        spacy_loaded=spacy_loaded,
        presidio_ready=presidio_ready,
        database_ready=database_ready,
        integrations={
            "huggingface": bool(settings.huggingface_api_key),
            "virustotal": bool(settings.virustotal_api_key),
            "google_safe_browsing": bool(settings.google_safe_browsing_api_key),
        },
    )


@router.get("/settings/status")
def settings_status():
    """Return non-secret configuration and privacy settings status."""
    settings = get_settings()
    return {
        "app_name": settings.app_name,
        "spacy_model": settings.spacy_model,
        "default_score_threshold": settings.default_score_threshold,
        "max_upload_size_mb": settings.max_upload_size_mb,
        "rate_limit_requests": settings.rate_limit_requests,
        "rate_limit_window_seconds": settings.rate_limit_window_seconds,
        "store_raw_content": settings.store_raw_content,
        "integrations": {
            "huggingface": {
                "configured": bool(settings.huggingface_api_key),
                "model": settings.huggingface_model,
            },
            "virustotal": {"configured": bool(settings.virustotal_api_key)},
            "google_safe_browsing": {"configured": bool(settings.google_safe_browsing_api_key)},
        },
    }


@router.post("/scan/text", response_model=ScanResponse)
async def scan_text(payload: TextScanRequest, db: Session = Depends(get_db)):
    """Scan raw text for PII, secrets, and confidential keywords."""
    entities, categories, types = scan_text_content(
        text=payload.text,
        custom_keywords=payload.custom_keywords,
        score_threshold=payload.score_threshold,
    )
    risk_score, risk_level, risk_explanation, actions, highest_cat = assess_risk(entities)
    heatmap = build_section_heatmap(payload.text, entities)

    classification = None
    classification_label = None
    if payload.run_classification:
        classification = await classify_text_huggingface(payload.text)
        classification_label = classification.label

    record = ScanRecord(
        scan_type="text",
        source_name="Direct Text Input",
        content_length=len(payload.text),
        entity_count=len(entities),
        risk_score=risk_score,
        risk_level=risk_level.value,
        risk_explanation=risk_explanation,
        recommended_actions_json=json.dumps(actions),
        entity_categories_json=json.dumps(categories),
        entity_types_json=json.dumps(types),
        redaction_status="NOT_REDACTED",
        redaction_count=0,
        classification_label=classification_label,
        status="COMPLETED",
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return ScanResponse(
        scan_id=record.id,
        created_at=record.created_at,
        scan_type=record.scan_type,
        source_name=record.source_name,
        content_length=record.content_length,
        entity_count=record.entity_count,
        entities=entities,
        entity_categories=categories,
        entity_types=types,
        risk_score=risk_score,
        risk_level=risk_level,
        highest_risk_category=highest_cat,
        risk_explanation=risk_explanation,
        is_heuristic_assessment=True,
        recommended_actions=actions,
        redaction_status=record.redaction_status,
        classification=classification,
        section_heatmap=heatmap,
        status=record.status,
    )


@router.post("/scan/file", response_model=ScanResponse)
async def scan_file(
    file: UploadFile = File(...),
    custom_keywords: str = Form(default=""),
    score_threshold: float = Form(default=0.4),
    run_classification: bool = Form(default=False),
    db: Session = Depends(get_db),
):
    """Securely upload, extract, scan, and delete a TXT, PDF, DOCX, or CSV document."""
    settings = get_settings()

    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required.")

    safe_name = Path(file.filename).name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{ext}'. Allowed types: {', '.join(sorted(ALLOWED_EXTENSIONS))}.",
        )

    if not (0.0 <= score_threshold <= 1.0):
        raise HTTPException(status_code=422, detail="score_threshold must be between 0.0 and 1.0.")

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")

    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds maximum allowed size of {settings.max_upload_size_mb} MB.",
        )

    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=ext) as tmp:
            tmp.write(raw_bytes)
            tmp_path = Path(tmp.name)

        extracted_text, page_texts = extract_text_from_file(tmp_path, ext)
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="Failed to parse uploaded document safely.")
    finally:
        if tmp_path and tmp_path.exists():
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    if not extracted_text or not extracted_text.strip():
        raise HTTPException(status_code=400, detail="No readable text content found in the uploaded file.")

    keywords_list = [k.strip() for k in custom_keywords.split(",") if k.strip()] if custom_keywords else []
    entities, categories, types = scan_text_content(
        text=extracted_text,
        custom_keywords=keywords_list,
        score_threshold=score_threshold,
    )
    risk_score, risk_level, risk_explanation, actions, highest_cat = assess_risk(entities)
    heatmap = build_section_heatmap(extracted_text, entities)

    # Identify PDF page numbers that contain sensitive detections
    page_count = len(page_texts) if ext == ".pdf" else None
    pages_with_detections: List[int] = []
    if ext == ".pdf" and page_texts:
        for idx, p_text in enumerate(page_texts, start=1):
            if not p_text.strip():
                continue
            p_ents, _, _ = scan_text_content(
                text=p_text,
                custom_keywords=keywords_list,
                score_threshold=score_threshold,
            )
            if p_ents:
                pages_with_detections.append(idx)

    classification = None
    classification_label = None
    if run_classification:
        classification = await classify_text_huggingface(extracted_text)
        classification_label = classification.label

    record = ScanRecord(
        scan_type="file",
        source_name=safe_name,
        content_length=len(extracted_text),
        entity_count=len(entities),
        risk_score=risk_score,
        risk_level=risk_level.value,
        risk_explanation=risk_explanation,
        recommended_actions_json=json.dumps(actions),
        entity_categories_json=json.dumps(categories),
        entity_types_json=json.dumps(types),
        redaction_status="NOT_REDACTED",
        redaction_count=0,
        classification_label=classification_label,
        status="COMPLETED",
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return ScanResponse(
        scan_id=record.id,
        created_at=record.created_at,
        scan_type=record.scan_type,
        source_name=record.source_name,
        content_length=record.content_length,
        entity_count=record.entity_count,
        entities=entities,
        entity_categories=categories,
        entity_types=types,
        risk_score=risk_score,
        risk_level=risk_level,
        highest_risk_category=highest_cat,
        risk_explanation=risk_explanation,
        is_heuristic_assessment=True,
        recommended_actions=actions,
        redaction_status=record.redaction_status,
        classification=classification,
        extracted_text_preview=extracted_text[:4000],
        page_count=page_count,
        pages_with_detections=pages_with_detections,
        section_heatmap=heatmap,
        status=record.status,
    )


@router.post("/redact", response_model=RedactResponse)
def redact_text(payload: RedactRequest, db: Session = Depends(get_db)):
    """Redact, mask, or remove sensitive entities (or selected spans) using Presidio Anonymizer."""
    sanitized, count, redacted_types = redact_text_content(
        text=payload.text,
        mode=payload.mode,
        custom_keywords=payload.custom_keywords,
        score_threshold=payload.score_threshold,
        entity_types_filter=payload.entity_types,
        selected_spans=payload.selected_spans,
    )

    if payload.scan_id:
        record = db.query(ScanRecord).filter(ScanRecord.id == payload.scan_id).first()
        if record:
            record.redaction_status = f"REDACTED_{payload.mode.value.upper()}"
            record.redaction_count = (record.redaction_count or 0) + count
            db.commit()

    return RedactResponse(
        sanitized_text=sanitized,
        mode=payload.mode,
        redacted_count=count,
        entity_types_redacted=redacted_types,
        scan_id=payload.scan_id,
    )


@router.get("/scan/history", response_model=List[ScanHistoryItem])
def get_scan_history(
    limit: int = Query(default=50, ge=1, le=200),
    risk_level: Optional[RiskLevel] = Query(default=None),
    q: Optional[str] = Query(default=None),
    db: Session = Depends(get_db),
):
    """Return recent scan metadata records with optional risk and search filters."""
    query = db.query(ScanRecord)
    if risk_level:
        query = query.filter(ScanRecord.risk_level == risk_level.value)
    if q and q.strip():
        pattern = f"%{q.strip()}%"
        query = query.filter(
            ScanRecord.source_name.ilike(pattern) | ScanRecord.id.ilike(pattern)
        )
    records = query.order_by(desc(ScanRecord.created_at)).limit(limit).all()
    return [_record_to_history_item(r) for r in records]


@router.delete("/scan/history")
def clear_scan_history(db: Session = Depends(get_db)):
    """Delete all scan history metadata records."""
    deleted = db.query(ScanRecord).delete()
    db.commit()
    return {"deleted_count": deleted, "status": "cleared"}


@router.delete("/scan/{scan_id}")
def delete_scan_record(scan_id: str, db: Session = Depends(get_db)):
    """Delete a single scan record by ID."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")
    db.delete(record)
    db.commit()
    return {"scan_id": scan_id, "status": "deleted"}


@router.get("/scan/{scan_id}", response_model=ScanDetailResponse)
def get_scan_detail(scan_id: str, db: Session = Depends(get_db)):
    """Retrieve metadata and risk assessment details for a specific scan ID."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    return ScanDetailResponse(
        scan_id=record.id,
        created_at=record.created_at,
        scan_type=record.scan_type,
        source_name=record.source_name,
        content_length=record.content_length,
        entity_count=record.entity_count,
        entity_categories=json.loads(record.entity_categories_json or "{}"),
        entity_types=json.loads(record.entity_types_json or "{}"),
        risk_score=record.risk_score,
        risk_level=RiskLevel(record.risk_level),
        risk_explanation=record.risk_explanation,
        recommended_actions=json.loads(record.recommended_actions_json or "[]"),
        redaction_status=record.redaction_status,
        classification_label=record.classification_label,
        status=record.status,
    )


@router.get("/analytics", response_model=AnalyticsResponse)
def get_analytics(db: Session = Depends(get_db)):
    """Aggregate real scan statistics from the SQLite database."""
    records = db.query(ScanRecord).order_by(desc(ScanRecord.created_at)).all()

    total_scans = len(records)
    total_entities = sum(r.entity_count for r in records)
    high_risk_scans = sum(1 for r in records if r.risk_level == "HIGH")
    critical_risk_scans = sum(1 for r in records if r.risk_level == "CRITICAL")
    total_redactions = sum(getattr(r, "redaction_count", 0) or 0 for r in records)
    avg_risk = round(sum(r.risk_score for r in records) / total_scans, 1) if total_scans else 0.0

    risk_dist: Dict[str, int] = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    entity_type_totals: Dict[str, int] = {}
    category_totals: Dict[str, int] = {}
    daily_counts: Dict[str, int] = {}
    redaction_stats: Dict[str, int] = {}

    for rec in records:
        if rec.risk_level in risk_dist:
            risk_dist[rec.risk_level] += 1
        redaction_stats[rec.redaction_status] = redaction_stats.get(rec.redaction_status, 0) + 1
        if rec.created_at:
            day_key = rec.created_at.strftime("%Y-%m-%d")
            daily_counts[day_key] = daily_counts.get(day_key, 0) + 1
        for k, v in json.loads(rec.entity_types_json or "{}").items():
            entity_type_totals[k] = entity_type_totals.get(k, 0) + v
        for k, v in json.loads(rec.entity_categories_json or "{}").items():
            category_totals[k] = category_totals.get(k, 0) + v

    top_entity_types = [
        {"name": k, "count": v}
        for k, v in sorted(entity_type_totals.items(), key=lambda x: -x[1])[:8]
    ]
    top_categories = [
        {"name": k, "count": v}
        for k, v in sorted(category_totals.items(), key=lambda x: -x[1])[:8]
    ]
    scan_activity_over_time = [
        {"date": d, "scans": c} for d, c in sorted(daily_counts.items())[-14:]
    ]

    return AnalyticsResponse(
        total_scans=total_scans,
        total_entities_detected=total_entities,
        high_risk_scans=high_risk_scans,
        critical_risk_scans=critical_risk_scans,
        total_redactions=total_redactions,
        average_risk_score=avg_risk,
        risk_distribution=risk_dist,
        top_entity_types=top_entity_types,
        top_categories=top_categories,
        scan_activity_over_time=scan_activity_over_time,
        redaction_stats=redaction_stats,
        recent_scans=[_record_to_history_item(r) for r in records[:10]],
    )


@router.get("/report/{scan_id}")
def download_report(
    scan_id: str,
    format: str = Query(default="json", pattern="^(json|csv|pdf)$"),
    db: Session = Depends(get_db),
):
    """Download a privacy-safe scan report in JSON, CSV, or PDF format."""
    record = db.query(ScanRecord).filter(ScanRecord.id == scan_id).first()
    if not record:
        raise HTTPException(status_code=404, detail="Scan record not found.")

    if format == "pdf":
        content = generate_pdf_report(record)
        return Response(
            content=content,
            media_type="application/pdf",
            headers={"Content-Disposition": f'attachment; filename="leaklens-report-{scan_id[:8]}.pdf"'},
        )
    if format == "csv":
        content = generate_csv_report(record)
        return Response(
            content=content,
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="leaklens-report-{scan_id[:8]}.csv"'},
        )

    content = generate_json_report(record)
    return Response(
        content=content,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="leaklens-report-{scan_id[:8]}.json"'},
    )


@router.post("/security/check-url", response_model=URLCheckResponse)
async def check_url(payload: URLCheckRequest):
    """Optionally check an authorized URL against VirusTotal and Google Safe Browsing."""
    result = await check_url_reputation(payload.url)
    return URLCheckResponse(**result)


async def _finalize_qr_scan(
    decoded_payload: str,
    source_name: str,
    db: Session,
) -> QRScanResponse:
    analysis = analyze_qr_payload(decoded_payload)

    url_reputation = None
    if analysis["payload_type"] == "URL" and decoded_payload.lower().startswith(("http://", "https://")):
        url_reputation = await check_url_reputation(decoded_payload)

    record = ScanRecord(
        scan_type="qr",
        source_name=source_name,
        content_length=len(decoded_payload),
        entity_count=len(analysis["entities"]),
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"].value,
        risk_explanation=analysis["risk_explanation"],
        recommended_actions_json=json.dumps(analysis["recommended_actions"]),
        entity_categories_json=json.dumps(analysis["entity_categories"]),
        entity_types_json=json.dumps(analysis["entity_types"]),
        redaction_status="NOT_REDACTED",
        classification_label=analysis["verdict"],
        status="COMPLETED",
    )
    db.add(record)
    db.commit()
    db.refresh(record)

    return QRScanResponse(
        scan_id=record.id,
        created_at=record.created_at,
        source_name=source_name,
        decoded_payload=decoded_payload,
        payload_type=analysis["payload_type"],
        verdict=analysis["verdict"],
        risk_score=analysis["risk_score"],
        risk_level=analysis["risk_level"],
        risk_explanation=analysis["risk_explanation"],
        security_flags=analysis["security_flags"],
        recommended_actions=analysis["recommended_actions"],
        entities=analysis["entities"],
        entity_count=len(analysis["entities"]),
        url_reputation=url_reputation,
    )


@router.post("/scan/qr/image", response_model=QRScanResponse)
async def scan_qr_image(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    """Decode an uploaded QR code image and analyze it for fake/phishing/PII risks."""
    settings = get_settings()
    if not file.filename:
        raise HTTPException(status_code=400, detail="Filename is required.")

    safe_name = Path(file.filename).name
    ext = Path(safe_name).suffix.lower()
    if ext not in ALLOWED_QR_IMAGE_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported image format '{ext}'. Allowed: {', '.join(sorted(ALLOWED_QR_IMAGE_EXTENSIONS))}.",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(status_code=400, detail="Uploaded image file is empty.")
    if len(raw_bytes) > settings.max_upload_bytes:
        raise HTTPException(
            status_code=413,
            detail=f"Image exceeds maximum allowed size of {settings.max_upload_size_mb} MB.",
        )

    try:
        decoded_payload = decode_qr_image_bytes(raw_bytes)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return await _finalize_qr_scan(decoded_payload, safe_name, db)


@router.post("/scan/qr/payload", response_model=QRScanResponse)
async def scan_qr_payload(
    body: QRPayloadScanRequest,
    db: Session = Depends(get_db),
):
    """Analyze a decoded QR payload (from live camera scan or manual input) for fake/phishing/PII risks."""
    return await _finalize_qr_scan(body.payload, body.source_name, db)


@router.post("/qr/generate")
def generate_sanitized_qr(body: QRGenerateRequest):
    """Generate a PNG QR code image from sanitized text using qrcode."""
    png_bytes = generate_qr_image_bytes(body.text)
    return Response(
        content=png_bytes,
        media_type="image/png",
        headers={"Content-Disposition": 'inline; filename="leaklens-sanitized-qr.png"'},
    )
