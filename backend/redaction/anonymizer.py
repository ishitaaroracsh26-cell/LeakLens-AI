"""
Redaction & Anonymization helper using Microsoft Presidio.
Supports 3 simple modes:
1. mask    -> replaces characters with '*' while preserving minimal context
2. replace -> replaces with '[REDACTED]'
3. remove  -> deletes the sensitive text completely
Also supports redacting only user-selected spans!
"""

from typing import Dict, List, Optional, Tuple
from presidio_analyzer import RecognizerResult
from presidio_anonymizer import AnonymizerEngine
from presidio_anonymizer.entities import OperatorConfig

from backend.detection.scanner import scan_text_content
from backend.models.schemas import RedactionMode, SelectedSpan


_anonymizer = AnonymizerEngine()


def redact_text_content(
    text: str,
    mode: RedactionMode = RedactionMode.REPLACE,
    custom_keywords: Optional[List[str]] = None,
    score_threshold: float = 0.4,
    entity_types_filter: Optional[List[str]] = None,
    selected_spans: Optional[List[SelectedSpan]] = None,
) -> Tuple[str, int, Dict[str, int]]:
    """Find sensitive items in text (or use selected_spans) and hide them using Presidio Anonymizer."""

    recognizer_results: List[RecognizerResult] = []
    redacted_counts: Dict[str, int] = {}

    if selected_spans is not None:
        # Use the exact spans selected by the user in Redaction Studio
        # Sort and remove overlaps safely
        sorted_spans = sorted(selected_spans, key=lambda s: (s.start, s.end))
        last_end = -1
        for sp in sorted_spans:
            if sp.start < 0 or sp.end > len(text) or sp.start >= sp.end:
                continue
            if sp.start < last_end:
                continue
            recognizer_results.append(
                RecognizerResult(
                    entity_type=sp.entity_type,
                    start=sp.start,
                    end=sp.end,
                    score=1.0,
                )
            )
            redacted_counts[sp.entity_type] = redacted_counts.get(sp.entity_type, 0) + 1
            last_end = sp.end
    else:
        # Step 1: Scan the text to find where each sensitive item starts and ends
        entities, _, _ = scan_text_content(
            text=text,
            custom_keywords=custom_keywords,
            score_threshold=score_threshold,
        )

        # Optional: only redact specific entity types if the user asked for them
        if entity_types_filter:
            allowed = {e.upper() for e in entity_types_filter}
            entities = [e for e in entities if e.entity_type.upper() in allowed]

        for e in entities:
            recognizer_results.append(
                RecognizerResult(
                    entity_type=e.entity_type,
                    start=e.start,
                    end=e.end,
                    score=e.score,
                )
            )
            redacted_counts[e.entity_type] = redacted_counts.get(e.entity_type, 0) + 1

    if not recognizer_results:
        return text, 0, {}

    # Pick the redaction rule based on the user's chosen mode
    if mode == RedactionMode.MASK:
        operator = OperatorConfig(
            "mask",
            {"type": "mask", "masking_char": "*", "chars_to_mask": 12, "from_end": False},
        )
    elif mode == RedactionMode.REMOVE:
        operator = OperatorConfig("redact", {})
    else:
        operator = OperatorConfig("replace", {"new_value": "[REDACTED]"})

    # Run Presidio Anonymizer to produce the clean text
    result = _anonymizer.anonymize(
        text=text,
        analyzer_results=recognizer_results,
        operators={"DEFAULT": operator},
    )

    return result.text, len(recognizer_results), redacted_counts
