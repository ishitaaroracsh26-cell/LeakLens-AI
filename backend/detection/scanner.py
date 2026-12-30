"""
Core sensitive data scanner combining Microsoft Presidio, spaCy en_core_web_lg,
Indian & secret pattern recognizers, explainable detections, and document extraction.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import base64

import httpx
import pandas as pd
import pymupdf  # PyMuPDF
import spacy
from docx import Document as DocxDocument
from presidio_analyzer import AnalyzerEngine, RecognizerRegistry
from presidio_analyzer.nlp_engine import NlpEngineProvider

from backend.config import get_settings
from backend.detection.recognizers import (
    build_confidential_keyword_recognizer,
    build_government_id_recognizers,
    build_secret_recognizers,
)
from backend.models.schemas import (
    ClassificationResult,
    DetectedEntity,
    RiskLevel,
    SectionHeatmapItem,
)


ENTITY_CATEGORY_MAP: Dict[str, str] = {
    "EMAIL_ADDRESS": "Contact & Identity",
    "PHONE_NUMBER": "Contact & Identity",
    "INDIAN_MOBILE_NUMBER": "Indian Identity & Contact",
    "PERSON": "Contact & Identity",
    "NRP": "Contact & Identity",
    "POSTAL_CODE": "Location & Organization",
    "VEHICLE_REGISTRATION": "Indian Identity & Contact",
    "CREDIT_CARD": "Financial",
    "IBAN_CODE": "Financial",
    "US_BANK_NUMBER": "Financial",
    "BANK_ACCOUNT_NUMBER": "Financial",
    "IFSC_CODE": "Financial",
    "UPI_ID": "Financial",
    "CRYPTO": "Financial",
    "IP_ADDRESS": "Network & Technical",
    "URL": "Network & Technical",
    "GOV_ID_SSN": "Government ID Pattern",
    "GOV_ID_PAN": "Government ID Pattern",
    "GOV_ID_AADHAAR": "Government ID Pattern",
    "US_SSN": "Government ID Pattern",
    "US_PASSPORT": "Government ID Pattern",
    "US_DRIVER_LICENSE": "Government ID Pattern",
    "MEDICAL_LICENSE": "Government ID Pattern",
    "API_KEY_SECRET": "Secrets & Credentials",
    "DB_CONNECTION_STRING": "Secrets & Credentials",
    "PRIVATE_KEY": "Secrets & Credentials",
    "PASSWORD_SECRET": "Secrets & Credentials",
    "CONFIDENTIAL_KEYWORD": "Confidential Keywords",
    "LOCATION": "Location & Organization",
    "GPE": "Location & Organization",
    "LOC": "Location & Organization",
    "ORG": "Location & Organization",
}

SECRET_TYPES_TO_MASK = {
    "API_KEY_SECRET",
    "DB_CONNECTION_STRING",
    "PRIVATE_KEY",
    "PASSWORD_SECRET",
    "CREDIT_CARD",
    "GOV_ID_SSN",
    "GOV_ID_AADHAAR",
    "GOV_ID_PAN",
    "BANK_ACCOUNT_NUMBER",
}

ENTITY_SEVERITY_LEVELS: Dict[str, RiskLevel] = {
    "API_KEY_SECRET": RiskLevel.CRITICAL,
    "DB_CONNECTION_STRING": RiskLevel.CRITICAL,
    "PRIVATE_KEY": RiskLevel.CRITICAL,
    "PASSWORD_SECRET": RiskLevel.CRITICAL,
    "CREDIT_CARD": RiskLevel.CRITICAL,
    "GOV_ID_SSN": RiskLevel.CRITICAL,
    "GOV_ID_AADHAAR": RiskLevel.HIGH,
    "GOV_ID_PAN": RiskLevel.HIGH,
    "US_SSN": RiskLevel.CRITICAL,
    "US_PASSPORT": RiskLevel.HIGH,
    "BANK_ACCOUNT_NUMBER": RiskLevel.HIGH,
    "IBAN_CODE": RiskLevel.HIGH,
    "IFSC_CODE": RiskLevel.MEDIUM,
    "UPI_ID": RiskLevel.MEDIUM,
    "CONFIDENTIAL_KEYWORD": RiskLevel.HIGH,
    "PHONE_NUMBER": RiskLevel.MEDIUM,
    "INDIAN_MOBILE_NUMBER": RiskLevel.MEDIUM,
    "EMAIL_ADDRESS": RiskLevel.MEDIUM,
    "IP_ADDRESS": RiskLevel.MEDIUM,
    "VEHICLE_REGISTRATION": RiskLevel.MEDIUM,
    "PERSON": RiskLevel.LOW,
    "ORG": RiskLevel.LOW,
    "GPE": RiskLevel.LOW,
    "LOCATION": RiskLevel.LOW,
    "POSTAL_CODE": RiskLevel.LOW,
}

ENTITY_EXPLANATIONS: Dict[str, Tuple[str, str]] = {
    "EMAIL_ADDRESS": (
        "The text matched a valid email address format.",
        "Redact or mask the email address before sharing externally.",
    ),
    "PHONE_NUMBER": (
        "The text matched a telephone number pattern.",
        "Mask or remove personal phone numbers to prevent unauthorized contact.",
    ),
    "INDIAN_MOBILE_NUMBER": (
        "Matched an Indian 10-digit/+91 mobile number pattern (pattern-based detection).",
        "Mask the mobile number before publishing or exporting.",
    ),
    "GOV_ID_PAN": (
        "Matched an Indian PAN-like alphanumeric pattern (pattern-matched only; not government-verified).",
        "Redact or tokenize PAN-like identifiers immediately.",
    ),
    "GOV_ID_AADHAAR": (
        "Matched an Aadhaar-like 12-digit grouped pattern (pattern-matched only; not government-verified).",
        "Mask or remove Aadhaar-like numbers to comply with privacy rules.",
    ),
    "GOV_ID_SSN": (
        "Matched a US Social Security Number pattern (pattern-matched only).",
        "Remove or replace SSN patterns immediately.",
    ),
    "VEHICLE_REGISTRATION": (
        "Matched an Indian vehicle registration plate pattern.",
        "Redact vehicle registration numbers if linked to an individual.",
    ),
    "IFSC_CODE": (
        "Matched an Indian bank IFSC branch code pattern.",
        "Redact alongside bank account details.",
    ),
    "UPI_ID": (
        "Matched an Indian UPI Virtual Payment Address (VPA) pattern.",
        "Mask or remove UPI IDs before public sharing.",
    ),
    "CREDIT_CARD": (
        "Matched a payment card number pattern.",
        "Purge or redact card numbers under PCI-DSS security controls.",
    ),
    "BANK_ACCOUNT_NUMBER": (
        "Matched a labeled bank account number pattern.",
        "Restrict access and redact financial account identifiers.",
    ),
    "API_KEY_SECRET": (
        "Matched a known API key or bearer token secret signature.",
        "Revoke/rotate this credential immediately and remove it from text.",
    ),
    "DB_CONNECTION_STRING": (
        "Matched a database connection URI that may contain embedded credentials.",
        "Rotate database credentials and strip connection URIs.",
    ),
    "PRIVATE_KEY": (
        "Matched a PEM/SSH private key header.",
        "Revoke the key pair immediately and never store private keys in plain text.",
    ),
    "PASSWORD_SECRET": (
        "Matched a password or client_secret assignment pattern.",
        "Change the exposed password and redact it from logs or documents.",
    ),
    "IP_ADDRESS": (
        "Matched an IPv4 or IPv6 network address.",
        "Mask internal or user IP addresses before sharing logs.",
    ),
    "PERSON": (
        "Identified as a person's name using spaCy contextual Named Entity Recognition (NLP).",
        "Redact personal names if anonymizing the document.",
    ),
    "ORG": (
        "Identified as an organization name using spaCy NER (NLP).",
        "Review whether internal/client organization names should be masked.",
    ),
    "GPE": (
        "Identified as a city, state, or country using spaCy NER (NLP).",
        "Review whether location details reveal sensitive context.",
    ),
    "LOCATION": (
        "Identified as a geographic location using NLP.",
        "Mask specific location details if needed for anonymity.",
    ),
    "CONFIDENTIAL_KEYWORD": (
        "Matched a configured confidential marking or custom keyword.",
        "Verify document classification and restrict distribution.",
    ),
}

ALLOWED_EXTENSIONS = {".txt", ".pdf", ".docx", ".csv"}


def categorize_entity(entity_type: str) -> str:
    return ENTITY_CATEGORY_MAP.get(entity_type, "Other Sensitive Data")


def mask_sensitive_preview(raw_value: str, entity_type: str) -> str:
    """Never expose full secrets or high-severity IDs in dashboards/logs."""
    if entity_type not in SECRET_TYPES_TO_MASK:
        return raw_value
    if len(raw_value) <= 6:
        return "*" * len(raw_value)
    return raw_value[:3] + ("*" * min(10, len(raw_value) - 5)) + raw_value[-2:]


def build_entity_explanation(entity_type: str, detection_method: str) -> Tuple[str, str]:
    default_reason = (
        "Detected via contextual Named Entity Recognition (spaCy NLP)."
        if detection_method == "nlp"
        else f"Input matched the {entity_type.replace('_', ' ').lower()} detection pattern."
    )
    default_action = "Review and redact this item before sharing externally."
    return ENTITY_EXPLANATIONS.get(entity_type, (default_reason, default_action))


# Global variables so we only load the heavy AI models once (saves time and RAM)
_spacy_nlp = None
_base_analyzer = None


def get_spacy_nlp():
    """Load the spaCy language model (en_core_web_lg) once and reuse it."""
    global _spacy_nlp
    if _spacy_nlp is None:
        settings = get_settings()
        _spacy_nlp = spacy.load(settings.spacy_model)
    return _spacy_nlp


def get_base_analyzer() -> AnalyzerEngine:
    """Create the Presidio AnalyzerEngine with spaCy + our custom recognizers."""
    global _base_analyzer
    if _base_analyzer is None:
        settings = get_settings()
        configuration = {
            "nlp_engine_name": "spacy",
            "models": [{"lang_code": "en", "model_name": settings.spacy_model}],
        }
        provider = NlpEngineProvider(nlp_configuration=configuration)
        nlp_engine = provider.create_engine()

        registry = RecognizerRegistry()
        registry.load_predefined_recognizers(nlp_engine=nlp_engine)

        for rec in build_government_id_recognizers():
            registry.add_recognizer(rec)
        for rec in build_secret_recognizers():
            registry.add_recognizer(rec)
        registry.add_recognizer(build_confidential_keyword_recognizer())

        _base_analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            registry=registry,
            supported_languages=["en"],
        )
    return _base_analyzer


def scan_text_content(
    text: str,
    custom_keywords: Optional[List[str]] = None,
    score_threshold: float = 0.4,
) -> Tuple[List[DetectedEntity], Dict[str, int], Dict[str, int]]:
    """
    Analyze text using Microsoft Presidio + spaCy NER + custom recognizers.
    Returns (entities, entity_categories, entity_types).
    """
    analyzer = get_base_analyzer()

    ad_hoc = []
    if custom_keywords:
        ad_hoc.append(build_confidential_keyword_recognizer(custom_keywords))

    results = analyzer.analyze(
        text=text,
        language="en",
        score_threshold=score_threshold,
        ad_hoc_recognizers=ad_hoc or None,
    )

    entities: List[DetectedEntity] = []
    seen_spans: List[Tuple[int, int, str]] = []

    for res in results:
        snippet = text[res.start : res.end]
        if not snippet.strip():
            continue
        rec_meta = getattr(res, "recognition_metadata", {}) or {}
        rec_name = rec_meta.get("recognizer_name", "PresidioRecognizer")
        method = "nlp" if "Spacy" in str(rec_name) or res.entity_type in {"PERSON", "ORG", "GPE", "LOCATION"} else "pattern"
        reason, action = build_entity_explanation(res.entity_type, method)
        masked = mask_sensitive_preview(snippet, res.entity_type)

        entities.append(
            DetectedEntity(
                entity_type=res.entity_type,
                category=categorize_entity(res.entity_type),
                text=masked,
                masked_text=masked,
                start=res.start,
                end=res.end,
                score=round(float(res.score), 3),
                source="presidio",
                detection_method=method,
                recognizer_name=str(rec_name),
                severity=ENTITY_SEVERITY_LEVELS.get(res.entity_type, RiskLevel.MEDIUM),
                explanation=reason,
                recommended_action=action,
            )
        )
        seen_spans.append((res.start, res.end, res.entity_type))

    # Supplement with spaCy ORG / GPE / LOC / PERSON if not already covered
    nlp = get_spacy_nlp()
    doc = nlp(text[:100000])
    for ent in doc.ents:
        if ent.label_ not in {"PERSON", "ORG", "GPE", "LOC"}:
            continue
        mapped_type = "LOCATION" if ent.label_ == "LOC" else ent.label_
        overlaps = any(
            not (ent.end_char <= s_start or ent.start_char >= s_end)
            for s_start, s_end, _ in seen_spans
        )
        if overlaps or not ent.text.strip():
            continue
        reason, action = build_entity_explanation(mapped_type, "nlp")
        entities.append(
            DetectedEntity(
                entity_type=mapped_type,
                category=categorize_entity(mapped_type),
                text=ent.text,
                masked_text=ent.text,
                start=ent.start_char,
                end=ent.end_char,
                score=0.72,
                source="spacy",
                detection_method="nlp",
                recognizer_name="SpacyNER_en_core_web_lg",
                severity=ENTITY_SEVERITY_LEVELS.get(mapped_type, RiskLevel.LOW),
                explanation=reason,
                recommended_action=action,
            )
        )
        seen_spans.append((ent.start_char, ent.end_char, mapped_type))

    entities.sort(key=lambda e: (e.start, -e.score))

    # Prevent double-counting overlapping spans
    deduped: List[DetectedEntity] = []
    for ent in entities:
        if deduped and ent.start < deduped[-1].end:
            if ent.score > deduped[-1].score:
                deduped[-1] = ent
            continue
        deduped.append(ent)

    categories: Dict[str, int] = {}
    types: Dict[str, int] = {}
    for ent in deduped:
        categories[ent.category] = categories.get(ent.category, 0) + 1
        types[ent.entity_type] = types.get(ent.entity_type, 0) + 1

    return deduped, categories, types


def build_section_heatmap(text: str, entities: List[DetectedEntity]) -> List[SectionHeatmapItem]:
    """
    Split text into logical sections (paragraphs/chunks) and compute entity density & max severity
    for the Privacy Risk Heatmap.
    """
    if not text:
        return []

    severity_rank = {
        RiskLevel.LOW: 1,
        RiskLevel.MEDIUM: 2,
        RiskLevel.HIGH: 3,
        RiskLevel.CRITICAL: 4,
    }

    sections: List[SectionHeatmapItem] = []
    lines = text.splitlines(keepends=True)
    chunk_size = max(1, min(6, (len(lines) // 6) + 1))

    cursor = 0
    sec_idx = 1
    for i in range(0, len(lines), chunk_size):
        chunk = "".join(lines[i : i + chunk_size])
        start = cursor
        end = cursor + len(chunk)
        cursor = end

        sec_entities = [e for e in entities if not (e.end <= start or e.start >= end)]
        max_sev = RiskLevel.LOW
        type_counts: Dict[str, int] = {}
        for e in sec_entities:
            type_counts[e.entity_type] = type_counts.get(e.entity_type, 0) + 1
            if severity_rank[e.severity] > severity_rank[max_sev]:
                max_sev = e.severity

        sections.append(
            SectionHeatmapItem(
                section_index=sec_idx,
                label=f"Section {sec_idx} (Lines {i + 1}–{min(i + chunk_size, len(lines))})",
                start=start,
                end=end,
                entity_count=len(sec_entities),
                max_severity=max_sev,
                entity_types=type_counts,
            )
        )
        sec_idx += 1

    return sections


def extract_text_from_file(file_path: Path, extension: str) -> Tuple[str, List[str]]:
    """
    Extract plain text from TXT, PDF, DOCX, or CSV files.
    Returns (full_text, list_of_page_texts). For PDFs, list_of_page_texts has one string per page.
    """
    ext = extension.lower()
    if ext not in ALLOWED_EXTENSIONS:
        raise ValueError(f"Unsupported file format: {ext}. Allowed: {', '.join(sorted(ALLOWED_EXTENSIONS))}")

    if ext == ".txt":
        content = file_path.read_text(encoding="utf-8", errors="replace")
        return content, [content]

    if ext == ".pdf":
        pages: List[str] = []
        with pymupdf.open(str(file_path)) as doc:
            for page in doc:
                pages.append(page.get_text("text"))
        return "\n".join(pages), pages

    if ext == ".docx":
        doc = DocxDocument(str(file_path))
        paragraphs = [p.text for p in doc.paragraphs if p.text.strip()]
        for table in doc.tables:
            for row in table.rows:
                row_text = " | ".join(cell.text.strip() for cell in row.cells if cell.text.strip())
                if row_text:
                    paragraphs.append(row_text)
        content = "\n".join(paragraphs)
        return content, [content]

    if ext == ".csv":
        df = pd.read_csv(file_path, dtype=str, keep_default_na=False)
        content = df.to_csv(index=False)
        return content, [content]

    raise ValueError(f"Unsupported file format: {ext}")


async def classify_text_huggingface(text: str) -> ClassificationResult:
    """Optionally classify text using Hugging Face Inference API zero-shot classification."""
    settings = get_settings()
    if not settings.huggingface_api_key:
        return ClassificationResult(
            configured=False,
            message="Hugging Face API key is not configured. Using local Presidio + spaCy detection.",
        )

    candidate_labels = [
        "Personal information",
        "Confidential information",
        "Public information",
        "Potentially sensitive information",
    ]
    url = f"https://api-inference.huggingface.co/models/{settings.huggingface_model}"
    headers = {"Authorization": f"Bearer {settings.huggingface_api_key}"}
    payload = {
        "inputs": text[:1500],
        "parameters": {"candidate_labels": candidate_labels},
    }

    try:
        async with httpx.AsyncClient(timeout=15.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            labels = data.get("labels", [])
            scores = data.get("scores", [])
            if labels and scores:
                score_map = {lbl: round(float(sc), 4) for lbl, sc in zip(labels, scores)}
                return ClassificationResult(
                    configured=True,
                    label=labels[0],
                    confidence=round(float(scores[0]), 4),
                    scores=score_map,
                    message=f"Classified via {settings.huggingface_model}",
                )
            return ClassificationResult(
                configured=True,
                message="Hugging Face API returned an unexpected response format.",
            )
    except Exception as exc:
        return ClassificationResult(
            configured=True,
            message=f"Hugging Face API request failed: {type(exc).__name__}",
        )


async def check_url_reputation(url_to_check: str) -> Dict[str, Any]:
    """Check a URL against VirusTotal and Google Safe Browsing if API keys are configured."""
    settings = get_settings()
    vt_result: Dict[str, Any] = {"configured": bool(settings.virustotal_api_key)}
    gsb_result: Dict[str, Any] = {"configured": bool(settings.google_safe_browsing_api_key)}

    async with httpx.AsyncClient(timeout=15.0) as client:
        if settings.virustotal_api_key:
            try:
                url_id = base64.urlsafe_b64encode(url_to_check.encode()).decode().strip("=")
                resp = await client.get(
                    f"https://www.virustotal.com/api/v3/urls/{url_id}",
                    headers={"x-apikey": settings.virustotal_api_key},
                )
                if resp.status_code == 200:
                    stats = (
                        resp.json()
                        .get("data", {})
                        .get("attributes", {})
                        .get("last_analysis_stats", {})
                    )
                    vt_result["status"] = "ok"
                    vt_result["stats"] = stats
                    vt_result["malicious_count"] = stats.get("malicious", 0)
                else:
                    vt_result["status"] = "unavailable"
                    vt_result["message"] = f"VirusTotal returned HTTP {resp.status_code}"
            except Exception as exc:
                vt_result["status"] = "error"
                vt_result["message"] = f"VirusTotal check failed: {type(exc).__name__}"
        else:
            vt_result["message"] = "VIRUSTOTAL_API_KEY not configured."

        if settings.google_safe_browsing_api_key:
            try:
                gsb_url = (
                    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
                    f"?key={settings.google_safe_browsing_api_key}"
                )
                payload = {
                    "client": {"clientId": "leaklens-ai", "clientVersion": "1.0.0"},
                    "threatInfo": {
                        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
                        "platformTypes": ["ANY_PLATFORM"],
                        "threatEntryTypes": ["URL"],
                        "threatEntries": [{"url": url_to_check}],
                    },
                }
                resp = await client.post(gsb_url, json=payload)
                if resp.status_code == 200:
                    matches = resp.json().get("matches", [])
                    gsb_result["status"] = "ok"
                    gsb_result["unsafe"] = len(matches) > 0
                    gsb_result["matches"] = matches
                else:
                    gsb_result["status"] = "unavailable"
                    gsb_result["message"] = f"Safe Browsing returned HTTP {resp.status_code}"
            except Exception as exc:
                gsb_result["status"] = "error"
                gsb_result["message"] = f"Safe Browsing check failed: {type(exc).__name__}"
        else:
            gsb_result["message"] = "GOOGLE_SAFE_BROWSING_API_KEY not configured."

    return {
        "url": url_to_check,
        "virustotal": vt_result,
        "google_safe_browsing": gsb_result,
    }
