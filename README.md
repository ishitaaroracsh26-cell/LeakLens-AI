# LeakLens-AI

**AI-Powered Sensitive Data, Privacy Leak & Fake QR Detection Platform**

LeakLens-AI is a full-stack cybersecurity web application that detects personally identifiable information (PII), Indian-specific ID patterns, financial identifiers, leaked credentials/secrets, and confidential disclosures across raw text, uploaded documents (`TXT`, `PDF`, `DOCX`, `CSV`), and QR codes — with explainable risk scoring (`LOW`–`CRITICAL`), interactive selective redaction, a privacy risk heatmap, and downloadable privacy-safe reports (`PDF`, `JSON`, `CSV`).

## Features

- **Advanced PII & Indian Pattern Detection** (`Presidio` + `spaCy en_core_web_lg` + custom regex recognizers):
  - Emails, phone numbers, person names, organizations, locations, IP addresses, postal codes
  - Pattern-based Indian identifiers: Aadhaar-like, PAN-like, Indian mobile numbers, IFSC codes, UPI IDs, vehicle registrations, bank account numbers *(pattern-matched only — not government-verified)*
  - Secret Leak Detector: API keys/Bearer tokens, database connection URIs, PEM/SSH private key headers, password assignments *(secret previews are masked in UI/responses)*
  - Custom user-supplied confidential keywords
- **Explainable AI & Privacy Risk Heatmap**:
  - Per-entity reason, detection method (`pattern` vs `nlp`), recognizer name, confidence score, severity, and recommended action
  - Section-by-section severity heatmap with click-to-inspect explanation cards
- **Document Privacy Scanner**:
  - Supports `TXT`, `PDF` (PyMuPDF with page-number tracking), `DOCX` (`python-docx`), and `CSV` (`pandas`)
  - Immediate temporary file deletion after scanning
- **Intelligent Redaction Studio**:
  - `Mask`, `[REDACTED]`, and `Remove` modes backed by Presidio `AnonymizerEngine`
  - Individual entity selection, Select All / Deselect All, Redact Selected / Redact All, Undo / Redo / Reset, Copy, and sanitized TXT download
- **QR Code & Fake QR (Quishing) Detector + Generator**:
  - Upload QR images (`OpenCV`), live camera scanning (`jsQR`), or inspect decoded payloads directly
  - Detects brand impersonation, URL shorteners, Punycode homographs, `@` host spoofing, raw IP hosts, risky TLDs, dangerous URI schemes, fake UPI refund/KYC lures, open Wi-Fi QRs, and embedded PII
  - Generate QR codes from sanitized text via Python `qrcode`
- **Dashboard, Scan History & Reports**:
  - Live SQLite-backed analytics via SQLAlchemy + Recharts (raw sensitive content is never stored by default)
  - Search, filter by risk, delete individual scans, clear history, and download `PDF`, `JSON`, and `CSV` reports

## Tech Stack

- **Backend**: Python 3, FastAPI, Uvicorn, Pydantic, SQLAlchemy (SQLite), Microsoft Presidio, spaCy (`en_core_web_lg`), PyMuPDF, `python-docx`, `pandas`, `reportlab`, `opencv-python-headless`, `qrcode`
- **Frontend**: React 18, Vite, Tailwind CSS, Recharts, Lucide Icons, `jsQR`
- **Optional External Integrations**: Hugging Face Inference API, VirusTotal API, Google Safe Browsing API (configured via `.env`)

## Local Setup (Windows)

```powershell
# 1. Backend
python -m venv backend\.venv
.\backend\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\backend\.venv\Scripts\python.exe -m spacy download en_core_web_lg
copy .env.example .env
.\backend\.venv\Scripts\python.exe -m uvicorn backend.main:app --reload --host 127.0.0.1 --port 8000

# 2. Frontend (separate terminal)
cd frontend
npm install
npm run dev

# 3. Tests
.\backend\.venv\Scripts\python.exe -m pytest -v
```

Open `http://localhost:5173` in your browser (API docs at `http://127.0.0.1:8000/docs`).

## Deployment (Public Live Domain)

- **Backend (Render)**: Deploy using [render.yaml](render.yaml) or [backend/Dockerfile](backend/Dockerfile). Set `ALLOWED_ORIGINS` to your deployed frontend URL (plus any optional API keys).
- **Frontend (Vercel)**: Deploy using [vercel.json](vercel.json). Set environment variable `VITE_API_BASE_URL` to `https://<your-render-backend>.onrender.com/api`.

## Privacy & Disclaimer

- Pattern matches do **not** verify authenticity against any government or bank database.
- Risk scores (`0–100`) are heuristic indicators, not an independently audited security certification.
- Absence of a URL from local checks or reputation databases does **not** guarantee it is safe.
