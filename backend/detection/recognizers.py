"""
Custom Presidio recognizers for:
- Indian & global government IDs (pattern-based only; not government-verified)
- Financial identifiers (IFSC, UPI IDs, bank accounts)
- Digital secrets (API keys, Bearer tokens, DB connection strings, private keys, passwords)
- Custom confidential keywords
"""

import re
from typing import List
from presidio_analyzer import Pattern, PatternRecognizer


def build_government_id_recognizers() -> List[PatternRecognizer]:
    """Create pattern-based recognizers for Indian & US identification patterns."""
    # US SSN pattern (XXX-XX-XXXX)
    ssn_recognizer = PatternRecognizer(
        supported_entity="GOV_ID_SSN",
        name="CustomSSNRecognizer",
        patterns=[
            Pattern(
                name="ssn_dashed",
                regex=r"\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b",
                score=0.85,
            )
        ],
        context=["ssn", "social security", "tax id", "tin"],
    )

    # Indian PAN-like pattern (5 uppercase letters, 4 digits, 1 uppercase letter)
    pan_recognizer = PatternRecognizer(
        supported_entity="GOV_ID_PAN",
        name="IndianPANPatternRecognizer",
        patterns=[
            Pattern(
                name="indian_pan_pattern",
                regex=r"\b[A-Z]{5}[0-9]{4}[A-Z]\b",
                score=0.78,
            )
        ],
        context=["pan", "permanent account", "tax", "income tax"],
    )

    # Indian Aadhaar-like 12-digit spaced/dashed pattern
    aadhaar_recognizer = PatternRecognizer(
        supported_entity="GOV_ID_AADHAAR",
        name="IndianAadhaarPatternRecognizer",
        patterns=[
            Pattern(
                name="aadhaar_grouped_pattern",
                regex=r"\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b",
                score=0.72,
            )
        ],
        context=["aadhaar", "uidai", "aadhar", "national id"],
    )

    # Indian mobile number pattern (+91 or 10 digits starting with 6-9)
    indian_mobile_recognizer = PatternRecognizer(
        supported_entity="INDIAN_MOBILE_NUMBER",
        name="IndianMobilePatternRecognizer",
        patterns=[
            Pattern(
                name="indian_mobile_intl",
                regex=r"(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{9}\b",
                score=0.75,
            )
        ],
        context=["mobile", "phone", "call", "whatsapp", "contact", "tel"],
    )

    # Indian Vehicle Registration pattern (e.g. MH-12-AB-1234 or DL01CA1234)
    vehicle_recognizer = PatternRecognizer(
        supported_entity="VEHICLE_REGISTRATION",
        name="IndianVehiclePatternRecognizer",
        patterns=[
            Pattern(
                name="indian_vehicle_plate",
                regex=r"\b[A-Z]{2}[\s-]?\d{2}[\s-]?[A-Z]{1,3}[\s-]?\d{4}\b",
                score=0.72,
            )
        ],
        context=["vehicle", "registration", "rc", "car", "bike", "plate", "rto"],
    )

    # Postal / PIN code pattern (labeled 6-digit Indian PIN or 5-digit ZIP)
    postal_recognizer = PatternRecognizer(
        supported_entity="POSTAL_CODE",
        name="PostalCodePatternRecognizer",
        patterns=[
            Pattern(
                name="labeled_pin_zip",
                regex=r"(?i)(?:pin\s*code|pincode|postal\s*code|zip\s*code|zip)\s*[:\-]?\s*(\d{5,6})\b",
                score=0.7,
            )
        ],
        context=["pin", "pincode", "postal", "zip", "address"],
    )

    return [
        ssn_recognizer,
        pan_recognizer,
        aadhaar_recognizer,
        indian_mobile_recognizer,
        vehicle_recognizer,
        postal_recognizer,
    ]


def build_secret_recognizers() -> List[PatternRecognizer]:
    """Create recognizers for digital secrets, credentials, and financial identifiers."""
    api_key_recognizer = PatternRecognizer(
        supported_entity="API_KEY_SECRET",
        name="SecretLeakKeyRecognizer",
        patterns=[
            Pattern(name="openai_key", regex=r"\bsk-[A-Za-z0-9_-]{20,}\b", score=0.92),
            Pattern(name="github_pat", regex=r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", score=0.95),
            Pattern(name="aws_access_key", regex=r"\bAKIA[0-9A-Z]{16}\b", score=0.95),
            Pattern(name="google_api_key", regex=r"\bAIza[0-9A-Za-z\-_]{35}\b", score=0.94),
            Pattern(
                name="bearer_jwt",
                regex=r"\b(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
                score=0.9,
            ),
        ],
        context=["api key", "secret", "token", "bearer", "authorization", "credential"],
    )

    db_conn_recognizer = PatternRecognizer(
        supported_entity="DB_CONNECTION_STRING",
        name="DatabaseConnectionRecognizer",
        patterns=[
            Pattern(
                name="db_uri",
                regex=r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|mssql)://[^\s'\"<>]{8,}",
                score=0.92,
            )
        ],
        context=["database", "db", "connection", "uri", "dsn"],
    )

    private_key_recognizer = PatternRecognizer(
        supported_entity="PRIVATE_KEY",
        name="PrivateKeyHeaderRecognizer",
        patterns=[
            Pattern(
                name="pem_private_key",
                regex=r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
                score=0.96,
            )
        ],
        context=["private key", "ssh", "pem", "rsa", "certificate"],
    )

    password_recognizer = PatternRecognizer(
        supported_entity="PASSWORD_SECRET",
        name="PasswordAssignmentRecognizer",
        patterns=[
            Pattern(
                name="password_assignment",
                regex=r"(?i)(?:password|passwd|pwd|secret_key|client_secret)\s*[:=]\s*['\"]?[^\s'\"]{6,}['\"]?",
                score=0.85,
            )
        ],
        context=["password", "pwd", "secret", "login", "credentials"],
    )

    bank_account_recognizer = PatternRecognizer(
        supported_entity="BANK_ACCOUNT_NUMBER",
        name="IndianFinancialPatternRecognizer",
        patterns=[
            Pattern(
                name="bank_acct_labeled",
                regex=r"(?i)(?:account\s*(?:no|num|number|#)?\s*[:\-]?\s*)(\d{9,18})\b",
                score=0.82,
            ),
        ],
        context=["bank", "account", "routing", "ifsc", "iban", "swift", "wire"],
    )

    ifsc_recognizer = PatternRecognizer(
        supported_entity="IFSC_CODE",
        name="IndianIFSCRecognizer",
        patterns=[
            Pattern(
                name="ifsc_code",
                regex=r"\b[A-Z]{4}0[A-Z0-9]{6}\b",
                score=0.8,
            )
        ],
        context=["ifsc", "bank", "branch", "neft", "rtgs", "imps"],
    )

    upi_recognizer = PatternRecognizer(
        supported_entity="UPI_ID",
        name="IndianUPIRecognizer",
        patterns=[
            Pattern(
                name="upi_vpa",
                regex=r"\b[a-zA-Z0-9._-]{2,64}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl|sbi|hdfcbank|icici)\b",
                score=0.88,
            )
        ],
        context=["upi", "vpa", "pay", "payment", "gpay", "phonepe", "paytm"],
    )

    return [
        api_key_recognizer,
        db_conn_recognizer,
        private_key_recognizer,
        password_recognizer,
        bank_account_recognizer,
        ifsc_recognizer,
        upi_recognizer,
    ]


DEFAULT_CONFIDENTIAL_KEYWORDS = [
    "CONFIDENTIAL",
    "INTERNAL USE ONLY",
    "INTERNAL ONLY",
    "STRICTLY CONFIDENTIAL",
    "PROPRIETARY",
    "DO NOT DISTRIBUTE",
    "TOP SECRET",
    "CLASSIFIED",
    "TRADE SECRET",
    "NDA",
]


def build_confidential_keyword_recognizer(
    custom_keywords: List[str] | None = None,
) -> PatternRecognizer:
    """Create a dynamic recognizer for default + user-supplied confidential keywords."""
    all_keywords = list(DEFAULT_CONFIDENTIAL_KEYWORDS)
    if custom_keywords:
        for kw in custom_keywords:
            cleaned = kw.strip()
            if cleaned and cleaned.upper() not in {k.upper() for k in all_keywords}:
                all_keywords.append(cleaned)

    patterns = [
        Pattern(
            name=f"kw_{idx}",
            regex=r"(?i)\b" + re.escape(kw) + r"\b",
            score=0.75,
        )
        for idx, kw in enumerate(all_keywords)
    ]

    return PatternRecognizer(
        supported_entity="CONFIDENTIAL_KEYWORD",
        name="ConfidentialKeywordRecognizer",
        patterns=patterns,
    )
