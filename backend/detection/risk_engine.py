"""
Risk Assessment Engine for LeakLens-AI.
Uses configurable severity weights and normalized 0-100 heuristic scoring:
  0-24   : LOW
  25-49  : MEDIUM
  50-74  : HIGH
  75-100 : CRITICAL
"""

from typing import Dict, List, Optional, Tuple
from backend.models.schemas import DetectedEntity, RiskLevel


# Configurable risk weights (documented for transparency)
ENTITY_SEVERITY_WEIGHTS: Dict[str, float] = {
    # Credential exposure (40)
    "API_KEY_SECRET": 40.0,
    "DB_CONNECTION_STRING": 40.0,
    "PRIVATE_KEY": 40.0,
    "PASSWORD_SECRET": 38.0,
    # Government ID patterns (35)
    "GOV_ID_SSN": 35.0,
    "US_SSN": 35.0,
    "GOV_ID_PAN": 35.0,
    "GOV_ID_AADHAAR": 35.0,
    "US_PASSPORT": 35.0,
    "US_DRIVER_LICENSE": 30.0,
    "MEDICAL_LICENSE": 28.0,
    # Financial information (35)
    "CREDIT_CARD": 35.0,
    "BANK_ACCOUNT_NUMBER": 35.0,
    "IBAN_CODE": 35.0,
    "US_BANK_NUMBER": 35.0,
    "IFSC_CODE": 22.0,
    "UPI_ID": 25.0,
    "CRYPTO": 25.0,
    # Contact & Network (15-20)
    "PHONE_NUMBER": 20.0,
    "INDIAN_MOBILE_NUMBER": 20.0,
    "EMAIL_ADDRESS": 15.0,
    "IP_ADDRESS": 15.0,
    "VEHICLE_REGISTRATION": 15.0,
    "CONFIDENTIAL_KEYWORD": 20.0,
    "PERSON": 10.0,
    "ORG": 6.0,
    "GPE": 5.0,
    "LOCATION": 5.0,
    "POSTAL_CODE": 5.0,
    "URL": 8.0,
}

DEFAULT_ENTITY_WEIGHT = 10.0

HIGH_SEVERITY_ENTITIES = {
    "API_KEY_SECRET",
    "DB_CONNECTION_STRING",
    "PRIVATE_KEY",
    "PASSWORD_SECRET",
    "CREDIT_CARD",
    "GOV_ID_SSN",
    "GOV_ID_PAN",
    "GOV_ID_AADHAAR",
    "US_SSN",
    "US_PASSPORT",
    "IBAN_CODE",
    "US_BANK_NUMBER",
    "BANK_ACCOUNT_NUMBER",
}


def assess_risk(
    entities: List[DetectedEntity],
) -> Tuple[float, RiskLevel, str, List[str], Optional[str]]:
    """
    Calculate a 0-100 heuristic risk score, risk level, plain-English explanation,
    recommended actions, and highest-risk category.
    Note: This is a heuristic risk score, not an independently audited security certification.
    """
    if not entities:
        return (
            0.0,
            RiskLevel.LOW,
            "No sensitive entities, PII, or confidential markers were detected in the scanned content.",
            ["No immediate redaction required. Continue standard data handling practices."],
            None,
        )

    # Group by entity_type (already deduplicated by span in scanner.py to prevent double counting)
    grouped: Dict[str, List[DetectedEntity]] = {}
    category_scores: Dict[str, float] = {}
    for entity in entities:
        grouped.setdefault(entity.entity_type, []).append(entity)

    total_score = 0.0
    high_risk_types_found: List[str] = []

    for entity_type, items in grouped.items():
        weight = ENTITY_SEVERITY_WEIGHTS.get(entity_type, DEFAULT_ENTITY_WEIGHT)
        avg_confidence = sum(item.score for item in items) / len(items)
        extra_count = min(len(items) - 1, 10)
        multiplier = 1.0 + (extra_count * 0.15)

        contribution = weight * avg_confidence * multiplier
        total_score += contribution

        cat = items[0].category
        category_scores[cat] = category_scores.get(cat, 0.0) + contribution

        if entity_type in HIGH_SEVERITY_ENTITIES:
            high_risk_types_found.append(entity_type)

    num_types = len(grouped)
    if num_types >= 4:
        total_score += 12.0
    elif num_types >= 2:
        total_score += 5.0

    has_confidential_word = "CONFIDENTIAL_KEYWORD" in grouped
    has_sensitive_data = any(
        t in grouped
        for t in (
            "EMAIL_ADDRESS",
            "PHONE_NUMBER",
            "INDIAN_MOBILE_NUMBER",
            "PERSON",
            "CREDIT_CARD",
            "API_KEY_SECRET",
            "DB_CONNECTION_STRING",
        )
    )
    if has_confidential_word and has_sensitive_data:
        total_score += 10.0

    risk_score = round(min(100.0, max(0.0, total_score)), 1)

    if risk_score >= 75.0:
        level = RiskLevel.CRITICAL
    elif risk_score >= 50.0:
        level = RiskLevel.HIGH
    elif risk_score >= 25.0:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    highest_risk_category = (
        max(category_scores.items(), key=lambda x: x[1])[0] if category_scores else None
    )

    summary_parts = [
        f"{len(v)} {k.replace('_', ' ').title()}"
        for k, v in sorted(grouped.items(), key=lambda x: -len(x[1]))[:5]
    ]
    reasons = [
        f"Heuristic risk analysis detected {len(entities)} sensitive item(s) across {num_types} type(s): {', '.join(summary_parts)}."
    ]
    if high_risk_types_found:
        formatted = ", ".join(t.replace("_", " ") for t in sorted(set(high_risk_types_found)))
        reasons.append(f"High-severity identifiers present ({formatted}).")
    if has_confidential_word:
        reasons.append("Explicit confidentiality markings appear alongside sensitive data.")
    if num_types >= 3:
        reasons.append("Multiple combined PII/secret types elevate correlation risk.")

    explanation = " ".join(reasons)

    actions: List[str] = []
    if level in (RiskLevel.CRITICAL, RiskLevel.HIGH):
        actions.append("Apply immediate redaction or masking in Redaction Studio before sharing or storing.")
    if any(k in grouped for k in ("API_KEY_SECRET", "DB_CONNECTION_STRING", "PRIVATE_KEY", "PASSWORD_SECRET")):
        actions.append("Rotate and revoke any exposed API keys, database URIs, private keys, or passwords immediately.")
    if any(k in grouped for k in ("CREDIT_CARD", "BANK_ACCOUNT_NUMBER", "IBAN_CODE", "US_BANK_NUMBER", "UPI_ID")):
        actions.append("Restrict access under financial/PCI-DSS controls and purge unredacted copies.")
    if any(k in grouped for k in ("GOV_ID_SSN", "GOV_ID_PAN", "GOV_ID_AADHAAR", "US_SSN", "US_PASSPORT")):
        actions.append("Tokenize or redact government ID patterns and verify access permissions.")
    if any(k in grouped for k in ("EMAIL_ADDRESS", "PHONE_NUMBER", "INDIAN_MOBILE_NUMBER", "PERSON")):
        actions.append("Mask personal contact details to follow data minimization best practices.")
    if not actions:
        actions.append("Review detected entities and apply masking if exporting externally.")

    return risk_score, level, explanation, actions, highest_risk_category
