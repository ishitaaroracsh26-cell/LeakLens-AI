# LeakLens-AI — Beginner's Study Guide (How Everything Works)

Welcome! This guide explains the entire **LeakLens-AI** project in simple, step-by-step language so you can easily read, modify, and explain it.

---

## 1. Big Picture: How the App Works

The project has two parts:
1. **Frontend (`frontend/`)**: The dark cybersecurity website built with **React + Tailwind CSS** that you see in your browser (`http://localhost:5173`).
2. **Backend (`backend/`)**: The Python **FastAPI** server (`http://127.0.0.1:8000`) that does all the real AI detection, QR decoding, redaction, and report generation.

When you click a button on the website (like **SCAN**), the frontend sends a `fetch()` request to `/api/...`, and the backend replies with JSON data.

---

## 2. Folder-by-Folder Walkthrough

### Backend (`backend/`)
- **`backend/main.py`**: Starts the FastAPI server, sets up CORS (so the frontend can talk to it), and adds simple rate limiting.
- **`backend/config.py`**: Reads settings from `.env` using `os.getenv()`. No secret keys are hardcoded.
- **`backend/database/db.py` & `backend/models/scan.py`**: Connects to SQLite (`leaklens.db`) using SQLAlchemy. Notice we only store *scan counts and risk scores* — never the user's raw sensitive text!
- **`backend/detection/recognizers.py`**: Custom regex rules for Government IDs (SSN, PAN, Aadhaar), API Keys (`sk-...`, `ghp_...`, `AKIA...`), Bank Accounts, and Confidential Keywords (`CONFIDENTIAL`, `INTERNAL ONLY`, etc.).
- **`backend/detection/scanner.py`**:
  - Loads **Microsoft Presidio** + **spaCy (`en_core_web_lg`)** to find emails, phones, names, IPs, credit cards, locations, and organizations.
  - Extracts text from `.txt`, `.pdf` (PyMuPDF), `.docx` (python-docx), and `.csv` (pandas).
- **`backend/detection/qr_scanner.py`**:
  - Decodes QR code images using **OpenCV** (`cv2.QRCodeDetector`).
  - Runs manual `if/else` security checks to catch **fake/phishing QR codes** (brand impersonation, shortened links like `bit.ly`, raw IP links, `@` spoofing, risky TLDs, and fake UPI refund scams).
- **`backend/detection/risk_engine.py`**: Adds up severity weights for each detected item to compute a `0–100` score (`LOW`, `MEDIUM`, `HIGH`, `CRITICAL`).
- **`backend/redaction/anonymizer.py`**: Uses Presidio Anonymizer to **mask** (`****`), **replace** (`[REDACTED]`), or **remove** sensitive text.
- **`backend/reports/generator.py`**: Builds downloadable **PDF** (`reportlab`), **JSON**, and **CSV** reports.
- **`backend/api/routes.py`**: Defines all the `/api/...` URLs that the frontend calls.

### Frontend (`frontend/src/`)
- **`src/api/client.js`**: Contains simple `fetch()` functions for calling every backend endpoint.
- **`src/pages/`**: One React file per page (`LandingPage.jsx`, `DashboardPage.jsx`, `TextScannerPage.jsx`, `DocumentScannerPage.jsx`, `QRScannerPage.jsx`, `RedactionStudioPage.jsx`, `ReportsPage.jsx`, `SettingsPage.jsx`).

---

## 3. How to Run & Test

- **One-click start**: Double-click `start.bat`
- **Run automated tests**:
  ```powershell
  .\backend\.venv\Scripts\python.exe -m pytest -v
  ```
