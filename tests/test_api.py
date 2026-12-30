"""Comprehensive pytest suite for LeakLens-AI backend."""

import io
import os
import tempfile

import pytest
from fastapi.testclient import TestClient

# Use a dedicated temporary SQLite database for tests
_test_db_fd, _test_db_path = tempfile.mkstemp(suffix=".db")
os.close(_test_db_fd)
os.environ["DATABASE_URL"] = f"sqlite:///{_test_db_path}"

from backend.config import get_settings  # noqa: E402

get_settings.cache_clear()

from backend.database.db import init_db  # noqa: E402
from backend.main import app  # noqa: E402


@pytest.fixture(scope="module")
def client():
    init_db()
    with TestClient(app) as c:
        yield c
    if os.path.exists(_test_db_path):
        try:
            os.remove(_test_db_path)
        except OSError:
            pass


def test_health_endpoint(client: TestClient):
    resp = client.get("/api/health")
    assert resp.status_code == 200
    data = resp.json()
    assert data["status"] == "healthy"
    assert data["spacy_loaded"] is True
    assert data["presidio_ready"] is True
    assert data["database_ready"] is True


def test_email_detection(client: TestClient):
    resp = client.post(
        "/api/scan/text",
        json={"text": "Please contact security@leaklens-example.org for details."},
    )
    assert resp.status_code == 200
    data = resp.json()
    entity_types = {e["entity_type"] for e in data["entities"]}
    assert "EMAIL_ADDRESS" in entity_types
    assert data["entity_count"] >= 1


def test_phone_detection(client: TestClient):
    resp = client.post(
        "/api/scan/text",
        json={"text": "Call the incident desk at +1-415-555-0192 immediately."},
    )
    assert resp.status_code == 200
    data = resp.json()
    entity_types = {e["entity_type"] for e in data["entities"]}
    assert "PHONE_NUMBER" in entity_types


def test_name_detection(client: TestClient):
    resp = client.post(
        "/api/scan/text",
        json={"text": "Dr. Eleanor Vance signed the authorization memo yesterday."},
    )
    assert resp.status_code == 200
    data = resp.json()
    entity_types = {e["entity_type"] for e in data["entities"]}
    assert "PERSON" in entity_types


def test_ip_address_detection(client: TestClient):
    resp = client.post(
        "/api/scan/text",
        json={"text": "Suspicious login originated from 192.168.14.220 on port 22."},
    )
    assert resp.status_code == 200
    data = resp.json()
    entity_types = {e["entity_type"] for e in data["entities"]}
    assert "IP_ADDRESS" in entity_types


def test_multiple_pii_and_risk_classification(client: TestClient):
    # Low risk (no entities)
    low_resp = client.post(
        "/api/scan/text",
        json={"text": "The weather is sunny and the public park opens at nine."},
    )
    assert low_resp.status_code == 200
    assert low_resp.json()["risk_level"] == "LOW"

    # High / Critical risk (multiple PII + secret + confidential keyword)
    high_text = (
        "CONFIDENTIAL: Employee Johnathan Carter (email: j.carter@acme-corp.com, "
        "phone: 415-555-0148, SSN: 123-45-6789) reported server IP 10.24.88.12 "
        "with API key sk-proj-abcdefghijklmnopqrstuvwxyz123456."
    )
    high_resp = client.post("/api/scan/text", json={"text": high_text})
    assert high_resp.status_code == 200
    data = high_resp.json()
    types = {e["entity_type"] for e in data["entities"]}
    assert "EMAIL_ADDRESS" in types
    assert "IP_ADDRESS" in types
    assert "CONFIDENTIAL_KEYWORD" in types
    assert "API_KEY_SECRET" in types
    assert data["risk_level"] in ("HIGH", "CRITICAL")
    assert data["risk_score"] >= 55.0
    assert len(data["risk_explanation"]) > 10


def test_redaction_modes(client: TestClient):
    sample = "Contact Alice Mercer at alice.mercer@example.com or 192.168.1.50."

    # Replace mode
    r_replace = client.post("/api/redact", json={"text": sample, "mode": "replace"})
    assert r_replace.status_code == 200
    assert "[REDACTED]" in r_replace.json()["sanitized_text"]
    assert "alice.mercer@example.com" not in r_replace.json()["sanitized_text"]

    # Mask mode
    r_mask = client.post("/api/redact", json={"text": sample, "mode": "mask"})
    assert r_mask.status_code == 200
    assert "*" in r_mask.json()["sanitized_text"]
    assert "alice.mercer@example.com" not in r_mask.json()["sanitized_text"]

    # Remove mode
    r_remove = client.post("/api/redact", json={"text": sample, "mode": "remove"})
    assert r_remove.status_code == 200
    assert "alice.mercer@example.com" not in r_remove.json()["sanitized_text"]


def test_empty_input_rejected(client: TestClient):
    resp = client.post("/api/scan/text", json={"text": "   "})
    assert resp.status_code == 422


def test_invalid_file_uploads(client: TestClient):
    # Unsupported extension
    resp_ext = client.post(
        "/api/scan/file",
        files={"file": ("malware.exe", io.BytesIO(b"MZ..."), "application/octet-stream")},
    )
    assert resp_ext.status_code == 400

    # Empty file
    resp_empty = client.post(
        "/api/scan/file",
        files={"file": ("empty.txt", io.BytesIO(b""), "text/plain")},
    )
    assert resp_empty.status_code == 400


def test_valid_txt_and_csv_file_scan_and_reports(client: TestClient):
    txt_content = b"INTERNAL ONLY: Contact bob.smith@example.org from 10.0.0.5."
    resp = client.post(
        "/api/scan/file",
        files={"file": ("notes.txt", io.BytesIO(txt_content), "text/plain")},
    )
    assert resp.status_code == 200
    scan_data = resp.json()
    scan_id = scan_data["scan_id"]
    assert scan_data["scan_type"] == "file"
    assert scan_data["entity_count"] >= 2

    # History & detail
    hist = client.get("/api/scan/history")
    assert hist.status_code == 200
    assert any(item["scan_id"] == scan_id for item in hist.json())

    detail = client.get(f"/api/scan/{scan_id}")
    assert detail.status_code == 200
    assert detail.json()["scan_id"] == scan_id

    # Analytics
    analytics = client.get("/api/analytics")
    assert analytics.status_code == 200
    assert analytics.json()["total_scans"] >= 1

    # Reports (json, csv, pdf)
    for fmt, expected_ct in [
        ("json", "application/json"),
        ("csv", "text/csv"),
        ("pdf", "application/pdf"),
    ]:
        rep = client.get(f"/api/report/{scan_id}?format={fmt}")
        assert rep.status_code == 200
        assert expected_ct in rep.headers["content-type"]
        assert len(rep.content) > 50


def test_qr_fake_phishing_and_upi_detection(client: TestClient):
    # Official URL should report NO_LOCAL_THREAT_INDICATORS (never claiming absolute safety)
    safe_resp = client.post(
        "/api/scan/qr/payload",
        json={"payload": "https://www.google.com/search?q=privacy"},
    )
    assert safe_resp.status_code == 200
    assert safe_resp.json()["verdict"] == "NO_LOCAL_THREAT_INDICATORS"
    assert safe_resp.json()["payload_type"] == "URL"

    # Fake brand impersonation + risky TLD + phishing lure
    fake_resp = client.post(
        "/api/scan/qr/payload",
        json={"payload": "https://paypal-verify-login.xyz/account/update"},
    )
    assert fake_resp.status_code == 200
    fake_data = fake_resp.json()
    assert fake_data["verdict"] == "LIKELY_FAKE"
    flag_codes = {f["code"] for f in fake_data["security_flags"]}
    assert "BRAND_IMPERSONATION" in flag_codes
    assert "RISKY_TLD" in flag_codes

    # Fake UPI refund scam
    upi_resp = client.post(
        "/api/scan/qr/payload",
        json={"payload": "upi://pay?pa=scammer@okaxis&am=9500&tn=KYC%20Refund%20Claim"},
    )
    assert upi_resp.status_code == 200
    upi_data = upi_resp.json()
    assert upi_data["payload_type"] == "UPI_PAYMENT"
    assert upi_data["verdict"] == "LIKELY_FAKE"

    # Invalid QR image upload
    bad_img = client.post(
        "/api/scan/qr/image",
        files={"file": ("not_qr.png", io.BytesIO(b"not-an-image"), "image/png")},
    )
    assert bad_img.status_code == 400

    # Sanitized QR code generation
    qr_gen = client.post("/api/qr/generate", json={"text": "Contact [REDACTED] at Helpdesk"})
    assert qr_gen.status_code == 200
    assert "image/png" in qr_gen.headers["content-type"]
    assert len(qr_gen.content) > 100


def test_indian_patterns_explainability_and_selective_redaction(client: TestClient):
    text = (
        "CONFIDENTIAL: PAN ABCDE1234F, IFSC SBIN0001234, UPI user.test@okaxis, "
        "Vehicle MH-12-AB-1234, DB postgres://admin:secretpass@db.internal:5432/prod"
    )
    scan_resp = client.post("/api/scan/text", json={"text": text})
    assert scan_resp.status_code == 200
    data = scan_resp.json()
    types = {e["entity_type"] for e in data["entities"]}
    assert "GOV_ID_PAN" in types
    assert "IFSC_CODE" in types
    assert "UPI_ID" in types
    assert "VEHICLE_REGISTRATION" in types
    assert "DB_CONNECTION_STRING" in types
    assert data["is_heuristic_assessment"] is True
    assert len(data["section_heatmap"]) >= 1

    # Verify secret masking in entity preview and explainable AI fields
    db_ent = next(e for e in data["entities"] if e["entity_type"] == "DB_CONNECTION_STRING")
    assert "secretpass" not in db_ent["text"]
    assert db_ent["explanation"]
    assert db_ent["recommended_action"]

    # Selective span redaction (redact only the first entity)
    first_ent = data["entities"][0]
    sel_resp = client.post(
        "/api/redact",
        json={
            "text": text,
            "mode": "replace",
            "scan_id": data["scan_id"],
            "selected_spans": [
                {"start": first_ent["start"], "end": first_ent["end"], "entity_type": first_ent["entity_type"]}
            ],
        },
    )
    assert sel_resp.status_code == 200
    assert sel_resp.json()["redacted_count"] == 1

    # Delete scan record
    del_resp = client.delete(f"/api/scan/{data['scan_id']}")
    assert del_resp.status_code == 200
    assert del_resp.json()["status"] == "deleted"

