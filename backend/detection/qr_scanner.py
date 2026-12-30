"""QR Code image decoder and Fake / Phishing / Quishing detection engine."""

import io
import ipaddress
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, urlparse

import cv2
import numpy as np
import qrcode

from backend.detection.risk_engine import assess_risk
from backend.detection.scanner import scan_text_content
from backend.models.schemas import QRSecurityFlag, RiskLevel

ALLOWED_QR_IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg", ".webp", ".bmp"}

URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "is.gd",
    "rb.gy",
    "cutt.ly",
    "shorturl.at",
    "ow.ly",
    "rebrand.ly",
    "tiny.cc",
    "buff.ly",
}

RISKY_TLDS = {
    ".tk",
    ".ml",
    ".ga",
    ".cf",
    ".gq",
    ".xyz",
    ".top",
    ".click",
    ".zip",
    ".loan",
    ".work",
    ".buzz",
    ".cfd",
    ".sbs",
}

DANGEROUS_EXTENSIONS = (".exe", ".apk", ".bat", ".ps1", ".msi", ".scr", ".vbs", ".cmd", ".dmg")

BRAND_OFFICIAL_DOMAINS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com",),
    "google": ("google.com", "accounts.google.com", "pay.google.com"),
    "microsoft": ("microsoft.com", "login.microsoftonline.com", "live.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amzn.to"),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "paytm": ("paytm.com",),
    "phonepe": ("phonepe.com",),
    "binance": ("binance.com",),
    "metamask": ("metamask.io",),
    "netflix": ("netflix.com",),
}

PHISHING_KEYWORDS = {
    "login",
    "verify",
    "verification",
    "kyc",
    "update-account",
    "suspended",
    "urgent",
    "claim",
    "reward",
    "prize",
    "lottery",
    "refund",
    "wallet-connect",
    "airdrop",
}


def decode_qr_image_bytes(image_bytes: bytes) -> str:
    """Decode a QR code from raw image bytes using OpenCV QRCodeDetector."""
    np_arr = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(np_arr, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("Unable to read image file. Please upload a valid PNG, JPG, WEBP, or BMP image.")

    detector = cv2.QRCodeDetector()
    data, _, _ = detector.detectAndDecode(img)
    if data and data.strip():
        return data.strip()

    # Fallback pass: grayscale + 2x upscale for small/low-res QR images
    gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
    data, _, _ = detector.detectAndDecode(gray)
    if data and data.strip():
        return data.strip()

    upscaled = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
    data, _, _ = detector.detectAndDecode(upscaled)
    if data and data.strip():
        return data.strip()

    raise ValueError("No readable QR code was detected in the uploaded image.")


def classify_qr_payload(payload: str) -> str:
    lower = payload.strip().lower()
    if lower.startswith(("http://", "https://", "javascript:", "data:", "file://")):
        return "URL"
    if lower.startswith("upi://"):
        return "UPI_PAYMENT"
    if lower.startswith("wifi:"):
        return "WIFI"
    if lower.startswith("begin:vcard"):
        return "VCARD"
    if lower.startswith("mailto:"):
        return "EMAIL"
    if lower.startswith(("smsto:", "sms:")):
        return "SMS"
    return "TEXT"


def _is_ip_host(host: str) -> bool:
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        return False


def analyze_qr_payload(payload: str) -> Dict[str, Any]:
    """
    Analyze a decoded QR payload for fake/phishing/quishing indicators and embedded PII.
    """
    payload_type = classify_qr_payload(payload)
    flags: List[QRSecurityFlag] = []
    score = 0.0

    lower = payload.lower().strip()

    # 1. Dangerous URI schemes
    if lower.startswith(("javascript:", "data:", "vbscript:", "file://")):
        flags.append(
            QRSecurityFlag(
                code="DANGEROUS_SCHEME",
                severity=RiskLevel.CRITICAL,
                title="Dangerous URI Scheme Detected",
                description=f"Payload uses an executable or local URI scheme ({payload.split(':', 1)[0]}:), commonly used in malicious QR attacks.",
            )
        )
        score += 75.0

    # 2. URL-specific quishing & fake domain checks
    if payload_type == "URL" and lower.startswith(("http://", "https://")):
        parsed = urlparse(payload)
        host = (parsed.hostname or "").lower()
        full_url_lower = payload.lower()

        if parsed.scheme == "http":
            flags.append(
                QRSecurityFlag(
                    code="INSECURE_HTTP",
                    severity=RiskLevel.MEDIUM,
                    title="Unencrypted HTTP Destination",
                    description="QR link uses unencrypted HTTP instead of HTTPS, exposing traffic to interception.",
                )
            )
            score += 20.0

        if "@" in (parsed.netloc or ""):
            flags.append(
                QRSecurityFlag(
                    code="USERINFO_SPOOFING",
                    severity=RiskLevel.CRITICAL,
                    title="URL @ Credential/Host Spoofing",
                    description="URL contains '@' in the authority section, a classic phishing trick to disguise the real destination host.",
                )
            )
            score += 55.0

        if host and _is_ip_host(host):
            flags.append(
                QRSecurityFlag(
                    code="RAW_IP_URL",
                    severity=RiskLevel.HIGH,
                    title="Raw IP Address Host",
                    description=f"QR points directly to IP address ({host}) rather than a verified domain name.",
                )
            )
            score += 40.0

        if "xn--" in host:
            flags.append(
                QRSecurityFlag(
                    code="PUNYCODE_HOMOGRAPH",
                    severity=RiskLevel.HIGH,
                    title="Punycode / Homograph Domain",
                    description="Domain uses Punycode (xn--), which can visually impersonate legitimate brands.",
                )
            )
            score += 40.0

        if host in URL_SHORTENERS or any(host.endswith("." + s) for s in URL_SHORTENERS):
            flags.append(
                QRSecurityFlag(
                    code="URL_SHORTENER",
                    severity=RiskLevel.MEDIUM,
                    title="Obfuscated Shortened URL",
                    description=f"QR uses URL shortener ({host}), hiding the final destination from inspection.",
                )
            )
            score += 28.0

        if any(host.endswith(tld) for tld in RISKY_TLDS):
            flags.append(
                QRSecurityFlag(
                    code="RISKY_TLD",
                    severity=RiskLevel.MEDIUM,
                    title="High-Risk / Frequently Abused TLD",
                    description=f"Destination domain '{host}' uses a TLD frequently associated with disposable phishing campaigns.",
                )
            )
            score += 25.0

        if parsed.path.lower().endswith(DANGEROUS_EXTENSIONS):
            flags.append(
                QRSecurityFlag(
                    code="EXECUTABLE_DOWNLOAD",
                    severity=RiskLevel.CRITICAL,
                    title="Direct Executable / Package Download",
                    description="QR link points directly to an executable or installer file.",
                )
            )
            score += 65.0

        if host.count("-") >= 3 or host.count(".") >= 4:
            flags.append(
                QRSecurityFlag(
                    code="SUSPICIOUS_HOST_STRUCTURE",
                    severity=RiskLevel.MEDIUM,
                    title="Suspicious Subdomain or Hyphen Pattern",
                    description=f"Host '{host}' has an unusually complex subdomain/hyphen structure typical of spoofed pages.",
                )
            )
            score += 20.0

        # Brand impersonation check
        for brand, official_domains in BRAND_OFFICIAL_DOMAINS.items():
            if brand in full_url_lower:
                is_official = any(
                    host == off or host.endswith("." + off) for off in official_domains
                )
                if not is_official:
                    flags.append(
                        QRSecurityFlag(
                            code="BRAND_IMPERSONATION",
                            severity=RiskLevel.CRITICAL,
                            title=f"Potential '{brand.upper()}' Brand Impersonation",
                            description=f"URL references '{brand}' but resolves to '{host}', which is not an official {brand} domain.",
                        )
                    )
                    score += 55.0
                    break

        # Phishing lure keywords
        matched_lures = [kw for kw in PHISHING_KEYWORDS if kw in full_url_lower]
        if matched_lures:
            flags.append(
                QRSecurityFlag(
                    code="PHISHING_LURE_KEYWORDS",
                    severity=RiskLevel.MEDIUM,
                    title="Phishing Lure Keywords in URL",
                    description=f"URL contains high-urgency or credential-harvesting terms: {', '.join(matched_lures[:4])}.",
                )
            )
            score += 20.0

    # 3. UPI Payment QR checks
    elif payload_type == "UPI_PAYMENT":
        parsed = urlparse(payload)
        params = parse_qs(parsed.query)
        pa = params.get("pa", [""])[0]
        pn = params.get("pn", [""])[0]
        am = params.get("am", [""])[0]
        tn = params.get("tn", [""])[0].lower()

        if not pa or "@" not in pa:
            flags.append(
                QRSecurityFlag(
                    code="INVALID_UPI_VPA",
                    severity=RiskLevel.HIGH,
                    title="Malformed or Missing UPI VPA",
                    description="UPI QR lacks a valid payee Virtual Payment Address (pa=).",
                )
            )
            score += 45.0

        if not pn:
            flags.append(
                QRSecurityFlag(
                    code="MISSING_PAYEE_NAME",
                    severity=RiskLevel.MEDIUM,
                    title="Missing Payee Display Name",
                    description="UPI QR omits the payee name (pn=), making it harder to verify the recipient.",
                )
            )
            score += 20.0

        if am:
            try:
                amount_val = float(am)
                if amount_val >= 5000:
                    flags.append(
                        QRSecurityFlag(
                            code="HIGH_PRESET_AMOUNT",
                            severity=RiskLevel.HIGH,
                            title=f"High Pre-Filled Payment Amount ({am})",
                            description="UPI QR pre-fills a large payment amount; verify carefully before authorizing.",
                        )
                    )
                    score += 35.0
            except ValueError:
                pass

        if any(kw in tn for kw in ("refund", "lottery", "prize", "kyc", "claim")):
            flags.append(
                QRSecurityFlag(
                    code="UPI_SCAM_NOTE",
                    severity=RiskLevel.CRITICAL,
                    title="Suspicious Payment Note (Refund/KYC Lure)",
                    description="Remember: scanning a QR code sends money—it never receives a refund or prize.",
                )
            )
            score += 55.0

    # 4. WiFi QR checks
    elif payload_type == "WIFI":
        if re.search(r"(?i)T:nopass", payload) or not re.search(r"(?i)T:(WPA|WEP)", payload):
            flags.append(
                QRSecurityFlag(
                    code="OPEN_WIFI_QR",
                    severity=RiskLevel.MEDIUM,
                    title="Unencrypted / Open Wi-Fi Network",
                    description="Wi-Fi QR configures an unencrypted network, exposing traffic to local sniffing.",
                )
            )
            score += 30.0

    # 5. Embedded PII / Sensitive Data scan via Presidio + spaCy
    entities, categories, types = scan_text_content(text=payload, score_threshold=0.45)
    pii_score, _, _, pii_actions, _ = assess_risk(entities)
    if entities:
        score = max(score, min(100.0, score + pii_score * 0.45))

    risk_score = round(min(100.0, max(0.0, score)), 1)

    if risk_score >= 70.0:
        risk_level = RiskLevel.CRITICAL
        verdict = "LIKELY_FAKE"
    elif risk_score >= 50.0:
        risk_level = RiskLevel.HIGH
        verdict = "LIKELY_FAKE"
    elif risk_score >= 20.0:
        risk_level = RiskLevel.MEDIUM
        verdict = "SUSPICIOUS"
    else:
        risk_level = RiskLevel.LOW
        verdict = "NO_LOCAL_THREAT_INDICATORS"

    if flags:
        flag_titles = "; ".join(f.title for f in flags[:4])
        explanation = f"Detected {len(flags)} QR security risk indicator(s): {flag_titles}."
    elif entities:
        explanation = f"No fake/phishing URL patterns found, but the QR payload embeds {len(entities)} sensitive/PII item(s)."
    else:
        explanation = (
            "No local phishing or obfuscation patterns matched. "
            "Note: absence from local checks or reputation lists does not guarantee a URL is safe."
        )

    actions: List[str] = []
    if verdict == "LIKELY_FAKE":
        actions.append("DO NOT open this link or authorize any payment—high likelihood of fake/phishing QR (quishing).")
    elif verdict == "SUSPICIOUS":
        actions.append("Verify the destination domain or recipient out-of-band before interacting with this QR code.")
    else:
        actions.append("Always verify the destination domain visually before opening any QR link.")

    if entities:
        actions.extend(pii_actions[:2])

    return {
        "payload_type": payload_type,
        "verdict": verdict,
        "risk_score": risk_score,
        "risk_level": risk_level,
        "risk_explanation": explanation,
        "security_flags": flags,
        "recommended_actions": actions,
        "entities": entities,
        "entity_categories": categories,
        "entity_types": types,
    }


def generate_qr_image_bytes(text: str) -> bytes:
    """Generate a PNG QR code image from sanitized text using qrcode."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=3,
    )
    qr.add_data(text)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    buffer = io.BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()
