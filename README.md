# Digital Credential Verifier | نظام التحقق من الشهادات الرقمية

A FastAPI web application for submitting and verifying digital credentials from **Credly**, **Accredible**, and **Microsoft Learn**, with a bilingual (English/Arabic) student submission portal and an admin review dashboard.

## Features
- **Student Portal:** Submit a student ID, full name, and public credential URL for verification.
- **Automated Checks:** Extracts recipient name, credential title, issuer, and expiration date using HTTP metadata parsing (and headless Chromium via Playwright for dynamic Accredible pages).
- **Duplicate Prevention:** Uses SQLite with a partial unique index to flag duplicate verified credentials.
- **Admin Dashboard:** Protected by token-based login to review submissions, inspect audit logs and raw metadata, and update statuses (`Verified`, `Flagged`, `Rejected`).

## Setup & Running Locally

1. **Install Python dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

2. **Install Chromium for Playwright** (required for Accredible pages):
   ```bash
   playwright install chromium
   ```

3. **Configure environment variables:**
   Copy `.env.example` to `.env` (or export them in your terminal) and set:
   - `ADMIN_USERNAME` (default: `admin`)
   - `ADMIN_PASSWORD` *(required)*
   - `ADMIN_SECRET` *(required)*
   - `VERIFICATION_DB_PATH` *(optional; defaults to `verification.db`)*
   - `ALLOWED_ORIGINS` *(optional; comma-separated CORS origins)*

4. **Start the server:**
   ```bash
   uvicorn main:app --reload
   ```
   The SQLite database is initialized automatically on startup. Open `http://127.0.0.1:8000` in your browser.