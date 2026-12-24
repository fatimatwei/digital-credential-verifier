# Digital Credential Verifier | نظام التحقق من الشهادات الرقمية

A FastAPI web application for submitting and verifying digital credentials from **Credly**, **Accredible**, and **Microsoft Learn**, with a bilingual (English/Arabic) student submission portal and an admin review dashboard.

## Screanshots
<img width="1670" height="860" alt="image" src="https://github.com/user-attachments/assets/b40299dd-03b9-417b-9265-3fe3018afbb3" />

<img width="1670" height="860" alt="image" src="https://github.com/user-attachments/assets/8c2d7aa8-377f-4bba-b887-204163beff82" />

<img width="1670" height="860" alt="image" src="https://github.com/user-attachments/assets/86d6c9c1-918e-44de-a132-a8da36160671" />


## Features
- **Student Portal:** Submit a student ID, full name, and public credential URL for verification.

- **Automated Checks:** Checks recipient name, issuer and expiration date for Credly and Accredible (using headless Chromium via Playwright for Accredible pages).

- **Duplicate Prevention:** Uses SQLite with a partial unique index to flag duplicate verified credentials.
- **Admin Dashboard:** Protected by token-based login to review submissions, inspect audit logs and raw metadata, and update statuses (`Verified`, `Flagged`, `Rejected`).

## How Verification Works
- Only `https://` links are accepted.
- Credly and Accredible links are checked automatically. A link is marked **Verified** only if all checks pass. Missing pages (404) are **Rejected**, and other problems are **Flagged** for admin review.
- Microsoft Learn links should be reviewed manually by an admin. The student's Learn profile must be public.

## Known Limitations
- The app does not prove that a badge belongs to the person submitting it, because students type their own name and ID.
- Name matching can flag correct names with spelling differences, and ignores word order.
- There is no rate limiting on submissions or admin login.
- Credential pages and endpoints can change, which may break automatic checks.
- This project is meant for local use and is not hardened for production.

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
