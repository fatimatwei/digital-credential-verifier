import asyncio
import re
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse
import httpx
from bs4 import BeautifulSoup
from rapidfuzz import fuzz
from playwright.async_api import async_playwright

ALLOWED_ISSUERS = [
    "ibm",
    "cisco",
    "microsoft",
    "amazon web services",
    "aws",
    "correlation one",
    "htux",
]

REASON_MESSAGES = {
    "INVALID_URL": "URL must start with http:// or https://.",
    "UNSUPPORTED_PROVIDER": "Credential provider is not supported for automatic verification.",
    "LINK_UNREACHABLE": "Credential link could not be reached.",
    "MANUAL_REVIEW": "Queued for manual administrator review.",
    "DUPLICATE_VERIFIED_CREDENTIAL": "Credential is already verified for another submission.",
    "ACCREDIBLE_DYNAMIC_PAGE_NEEDS_REVIEW": "Accredible page requires manual administrator review.",
    "RECIPIENT_NOT_FOUND": "Recipient name could not be extracted from the credential.",
    "ISSUER_NOT_APPROVED_OR_UNKNOWN": "Issuer is missing or not on the approved list.",
    "CREDENTIAL_EXPIRED": "Credential expiration date has passed.",
}


def reason_message(flag_reason: str | None) -> str:
    if not flag_reason:
        return "Verified match."
    parts = [p.strip() for p in flag_reason.split(",") if p.strip()]
    messages: list[str] = []
    for code in parts:
        if code in REASON_MESSAGES:
            messages.append(REASON_MESSAGES[code])
        elif code.startswith("PRIVATE_OR_MISSING_HTTP_"):
            http_code = code.removeprefix("PRIVATE_OR_MISSING_HTTP_")
            messages.append(f"Credential link is private or not found (HTTP {http_code}).")
        elif code.startswith("HTTP_ERROR_"):
            http_code = code.removeprefix("HTTP_ERROR_")
            messages.append(f"Credential page returned an HTTP error ({http_code}).")
        elif code.startswith("NAME_MISMATCH_"):
            sim = code.removeprefix("NAME_MISMATCH_")
            messages.append(f"Recipient name similarity is below threshold ({sim}%).")
        else:
            messages.append("Manual review required.")
    return " ".join(dict.fromkeys(messages))


HEADERS = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
        "AppleWebKit/537.36 (KHTML, like Gecko) "
        "Chrome/124.0.0.0 Safari/537.36"
    ),
    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
}

UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)


def detect_provider(url: str) -> str:
    host = (urlparse(url.strip()).hostname or "").lower()
    if "credly.com" in host:
        return "credly"
    if "accredible.com" in host or "credential.net" in host:
        return "accredible"
    if "learn.microsoft.com" in host:
        return "microsoft_learn"
    return "unsupported"


def extract_credential_id(url: str, provider: str) -> str | None:
    path = urlparse(url.strip()).path
    if provider == "credly":
        match = UUID_RE.search(path)
        if match:
            return match.group(0).lower()
    parts = [p for p in path.split("/") if p and p != "public_url"]
    return parts[-1] if parts else None


def normalize_name(name: str) -> str:
    cleaned = "".join(ch.lower() if ch.isalnum() or ch.isspace() else " " for ch in name)
    titles = {"mr", "mrs", "ms", "dr", "eng", "prof", "al"}
    tokens = [tok for tok in cleaned.split() if tok not in titles]
    return " ".join(tokens)


def compute_name_similarity(student_name: str, official_recipient: str | None) -> float:
    if not official_recipient:
        return 0.0
    a = normalize_name(student_name)
    b = normalize_name(official_recipient)
    if not a or not b:
        return 0.0
    return round(float(fuzz.token_sort_ratio(a, b)), 1)


def is_issuer_approved(issuer: str | None) -> bool:
    if not issuer:
        return False
    low = issuer.lower()
    return any(allowed in low for allowed in ALLOWED_ISSUERS)


def is_expired(expires_date: str | None) -> bool:
    if not expires_date:
        return False
    for fmt in ("%Y-%m-%d", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%dT%H:%M:%S.%fZ", "%B %d, %Y", "%b %d, %Y"):
        try:
            dt = datetime.strptime(expires_date[:26].replace("Z", ""), fmt)
            return dt.date() < datetime.now(timezone.utc).date()
        except ValueError:
            continue
    return False


def _extract_meta_tags(soup: BeautifulSoup) -> dict[str, str]:
    data: dict[str, str] = {}
    for tag in soup.find_all("meta"):
        key = (tag.get("property") or tag.get("name") or "").strip().lower()
        val = (tag.get("content") or "").strip()
        if key and val:
            data[key] = val
    return data


def _parse_issued_by_to(text: str) -> tuple[str | None, str | None, str | None]:
    match = re.search(
        r"^(?P<title>.+?)\s+(?:was\s+)?issued\s+by\s+(?P<issuer>.+?)\s+to\s+(?P<recipient>[^.]+)",
        text.strip(),
        re.IGNORECASE,
    )
    if not match:
        return None, None, None
    return (
        match.group("title").strip().rstrip(".") or None,
        match.group("issuer").strip().rstrip(".") or None,
        match.group("recipient").strip().rstrip(".") or None,
    )


async def _fetch_accredible_rendered_text(url: str) -> str:
    def _run_in_thread() -> str:
        if sys.platform.startswith("win"):
            loop = asyncio.ProactorEventLoop()
            asyncio.set_event_loop(loop)
        else:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

        async def _scrape() -> str:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                try:
                    page = await browser.new_page()
                    await page.goto(url, wait_until="domcontentloaded", timeout=30000)
                    await page.wait_for_timeout(3000)
                    return await page.inner_text("body")
                finally:
                    await browser.close()

        try:
            return loop.run_until_complete(_scrape())
        finally:
            loop.close()

    return await asyncio.to_thread(_run_in_thread)


async def verify_credential_url(url: str, student_name: str) -> dict:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        return {
            "provider": "invalid",
            "credential_id": None,
            "official_title": None,
            "official_issuer": None,
            "official_recipient": None,
            "issued_date": None,
            "expires_date": None,
            "name_similarity": 0.0,
            "status": "Flagged",
            "flag_reason": "INVALID_URL",
            "raw_payload": {"error": "URL must start with http:// or https://"},
        }

    provider = detect_provider(url)
    credential_id = extract_credential_id(url, provider)

    if provider == "unsupported":
        return {
            "provider": provider,
            "credential_id": credential_id,
            "official_title": None,
            "official_issuer": None,
            "official_recipient": None,
            "issued_date": None,
            "expires_date": None,
            "name_similarity": 0.0,
            "status": "Flagged",
            "flag_reason": "UNSUPPORTED_PROVIDER",
            "raw_payload": {"host": parsed.hostname, "url": url},
        }

    try:
        async with httpx.AsyncClient(headers=HEADERS, follow_redirects=True, timeout=15.0) as client:
            resp = await client.get(url)
    except httpx.HTTPError as exc:
        return {
            "provider": provider,
            "credential_id": credential_id,
            "official_title": None,
            "official_issuer": None,
            "official_recipient": None,
            "issued_date": None,
            "expires_date": None,
            "name_similarity": 0.0,            
            "status": "Flagged",
            "flag_reason": "LINK_UNREACHABLE",
            "raw_payload": {"error": str(exc)},
        }

    if resp.status_code in (401, 403, 404):
        code = f"PRIVATE_OR_MISSING_HTTP_{resp.status_code}"
        initial_status = "Rejected" if resp.status_code == 404 else "Flagged"
        return {
            "provider": provider,
            "credential_id": credential_id,
            "official_title": None,
            "official_issuer": None,
            "official_recipient": None,
            "issued_date": None,
            "expires_date": None,
            "name_similarity": 0.0,
            "status": initial_status,
            "flag_reason": code,
            "raw_payload": {"status_code": resp.status_code, "final_url": str(resp.url)},
        }

    if resp.status_code >= 400:
        code = f"HTTP_ERROR_{resp.status_code}"
        return {
            "provider": provider,
            "credential_id": credential_id,
            "official_title": None,
            "official_issuer": None,
            "official_recipient": None,
            "issued_date": None,
            "expires_date": None,
            "name_similarity": 0.0,
            "status": "Flagged",
            "flag_reason": code,
            "raw_payload": {"status_code": resp.status_code, "final_url": str(resp.url)},
        }

    soup = BeautifulSoup(resp.text, "html.parser")
    meta = _extract_meta_tags(soup)
    page_title = soup.title.string.strip() if soup.title and soup.title.string else ""
    raw_title = meta.get("og:title") or page_title or ""

    parsed_title, parsed_issuer, parsed_recipient = _parse_issued_by_to(raw_title)
    official_title = parsed_title or (raw_title or None)
    official_recipient = parsed_recipient
    official_issuer = parsed_issuer
    issued_date = None
    expires_date = None

    raw_payload = {
        "final_url": str(resp.url),
        "status_code": resp.status_code,
        "og_title": meta.get("og:title"),
        "og_description": meta.get("og:description"),
    }

    if provider == "accredible":
        official_title = None
        official_issuer = None
        issued_date = None
        expires_date = None
        try:
            rendered_text = await _fetch_accredible_rendered_text(url)
            rendered_lines = [line.strip() for line in rendered_text.splitlines() if line.strip()]
            raw_payload["rendered_text_preview"] = " | ".join(rendered_lines[:60])[:1500]
            raw_payload["student_name_in_rendered"] = student_name.strip().lower() in rendered_text.lower()

            for line in rendered_lines:
                if compute_name_similarity(student_name, line) >= 80.0 and len(line) <= 80:
                    official_recipient = line
                    break

            if official_recipient and official_recipient in rendered_lines:
                idx = rendered_lines.index(official_recipient)
                for candidate in rendered_lines[idx + 1 : idx + 6]:
                    if candidate != official_recipient and 3 <= len(candidate) <= 120:
                        official_title = candidate
                        break

            if "More about the Issuer" in rendered_lines:
                m_idx = rendered_lines.index("More about the Issuer")
                if m_idx + 1 < len(rendered_lines):
                    official_issuer = rendered_lines[m_idx + 1]

            if not official_issuer:
                low_rendered = rendered_text.lower()
                for issuer in ALLOWED_ISSUERS:
                    if issuer in low_rendered:
                        official_issuer = issuer.upper() if len(issuer) <= 4 else issuer.title()
                        break

            if "ISSUED ON" in rendered_lines:
                i_idx = rendered_lines.index("ISSUED ON")
                if i_idx + 1 < len(rendered_lines):
                    issued_date = rendered_lines[i_idx + 1]

            if "EXPIRES ON" in rendered_lines:
                e_idx = rendered_lines.index("EXPIRES ON")
                if e_idx + 1 < len(rendered_lines):
                    exp_val = rendered_lines[e_idx + 1]
                    if "does not expire" not in exp_val.lower():
                        expires_date = exp_val
        except Exception as exc:
            raw_payload["playwright_error"] = str(exc)

    similarity = compute_name_similarity(student_name, official_recipient)
    reasons = []

    if provider == "accredible" and not official_recipient and not official_issuer:
        reasons.append("ACCREDIBLE_DYNAMIC_PAGE_NEEDS_REVIEW")
    else:
        if not official_recipient:
            reasons.append("RECIPIENT_NOT_FOUND")
        elif similarity < 75.0:
            reasons.append(f"NAME_MISMATCH_{similarity}")
        if not is_issuer_approved(official_issuer):
            reasons.append("ISSUER_NOT_APPROVED_OR_UNKNOWN")

    if is_expired(expires_date):
        reasons.append("CREDENTIAL_EXPIRED")

    status = "Verified" if not reasons else "Flagged"
    flag_reason = ", ".join(reasons) if reasons else None

    return {
        "provider": provider,
        "credential_id": credential_id,
        "official_title": official_title,
        "official_issuer": official_issuer,
        "official_recipient": official_recipient,
        "issued_date": issued_date,
        "expires_date": expires_date,
        "name_similarity": similarity,
        "status": status,
        "flag_reason": flag_reason,
        "raw_payload": raw_payload,
    }