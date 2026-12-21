import asyncio
import re
import sys
import threading
from datetime import date, datetime, timezone
from urllib.parse import urlparse
import httpx
from bs4 import BeautifulSoup
from rapidfuzz import fuzz
from playwright.async_api import async_playwright

_playwright_lock = threading.Lock()
_playwright_thread: threading.Thread | None = None
_playwright_loop: asyncio.AbstractEventLoop | None = None
_playwright_ready = threading.Event()
_playwright_ctx = None
_playwright_browser = None


_browser_init_lock: asyncio.Lock | None = None

async def _ensure_browser():
    global _playwright_ctx, _playwright_browser, _browser_init_lock
    if _browser_init_lock is None:
        _browser_init_lock = asyncio.Lock()
    async with _browser_init_lock:
        if _playwright_browser is None:
            _playwright_ctx = await async_playwright().start()
            _playwright_browser = await _playwright_ctx.chromium.launch(headless=True)
    return _playwright_browser

def _worker_loop() -> None:
    global _playwright_loop
    if sys.platform.startswith("win"):
        loop = asyncio.ProactorEventLoop()
    else:
        loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    _playwright_loop = loop
    _playwright_ready.set()
    loop.run_forever()


def _get_loop() -> asyncio.AbstractEventLoop:
    global _playwright_thread
    with _playwright_lock:
        if _playwright_thread is None or not _playwright_thread.is_alive():
            _playwright_ready.clear()
            _playwright_thread = threading.Thread(target=_worker_loop, daemon=True)
            _playwright_thread.start()
            _playwright_ready.wait(timeout=15)
    assert _playwright_loop is not None
    return _playwright_loop


async def _fetch_accredible_rendered_text(url: str) -> str:
    loop = _get_loop()

    async def _scrape() -> str:
        browser = await _ensure_browser()
        context = await browser.new_context(
            user_agent=HEADERS["User-Agent"],
            ignore_https_errors=False,
        )
        page = await context.new_page()
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=30000)
            try:
                await page.wait_for_load_state("networkidle", timeout=8000)
            except Exception:
                await page.wait_for_timeout(2000)
            text = await page.inner_text("body")
            if not is_safe_final_url(page.url, "accredible"):
                raise RuntimeError("UNSAFE_REDIRECT")
            return text
        finally:
            await context.close()

    future = asyncio.run_coroutine_threadsafe(_scrape(), loop)
    return await asyncio.wrap_future(future)


async def shutdown_verifier() -> None:
    global _playwright_ctx, _playwright_browser, _playwright_loop, _playwright_thread, _browser_init_lock
    with _playwright_lock:
        if _playwright_loop is None or not _playwright_loop.is_running():
            return

        async def _teardown():
            global _playwright_ctx, _playwright_browser, _browser_init_lock
            if _playwright_browser is not None:
                await _playwright_browser.close()
                _playwright_browser = None
            if _playwright_ctx is not None:
                await _playwright_ctx.stop()
                _playwright_ctx = None
            _browser_init_lock = None

        future = asyncio.run_coroutine_threadsafe(_teardown(), _playwright_loop)
        try:
            future.result(timeout=15)
        finally:
            _playwright_loop.call_soon_threadsafe(_playwright_loop.stop)
            _playwright_loop = None
            _playwright_thread = None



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
    "INVALID_URL": "URL must start with https://.",
    "UNSAFE_REDIRECT": "Link redirected away from the credential provider.",
    "EXPIRY_UNCHECKED": "Expiration date could not be checked.",
    "CREDENTIAL_REVOKED": "Credential has been revoked by the issuer.",
    "VERIFICATION_ERROR": "Verification failed unexpectedly.",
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


def _host_is(host: str, domain: str) -> bool:
    return host == domain or host.endswith("." + domain)


def is_safe_final_url(url: str, provider: str) -> bool:
    return url.lower().startswith("https://") and detect_provider(url) == provider


def detect_provider(url: str) -> str:
    try:
        host = (urlparse(url.strip()).hostname or "").lower()
    except ValueError:
        return "unsupported"
    if _host_is(host, "credly.com"):
        return "credly"
    if _host_is(host, "accredible.com") or _host_is(host, "credential.net"):
        return "accredible"
    if host == "learn.microsoft.com":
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
    return any(re.search(rf"\b{re.escape(a)}\b", low) for a in ALLOWED_ISSUERS)


def parse_date(value: str) -> date | None:
    value = value.strip()
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
    except ValueError:
        pass
    for fmt in ("%B %d, %Y", "%b %d, %Y", "%d %B %Y", "%d %b %Y"):
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            continue
    return None


async def _check_credly_expiry(credential_id: str) -> tuple[str | None, str | None]:
    """Return (expires_date, problem_code) from Credly's Open Badges assertion."""
    if not UUID_RE.fullmatch(credential_id or ""):
        return None, "EXPIRY_UNCHECKED"
    api_url = f"https://api.credly.com/v1/obi/v2/badge_assertions/{credential_id}"
    try:
        async with httpx.AsyncClient(headers={"Accept": "application/json"}, timeout=15.0) as client:
            resp = await client.get(api_url)
        data = resp.json()
        if data.get("revoked"):
            return None, "CREDENTIAL_REVOKED"
        if resp.status_code != 200 or "issuedOn" not in data:
            return None, "EXPIRY_UNCHECKED"
        return data.get("expires"), None
    except (httpx.HTTPError, ValueError, AttributeError):
        return None, "EXPIRY_UNCHECKED"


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

async def verify_credential_url(url: str, student_name: str) -> dict:
    parsed = urlparse(url.strip())
    if parsed.scheme != "https" or not parsed.netloc:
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
            "raw_payload": {"error": "URL must start with https://"},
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

    if not is_safe_final_url(str(resp.url), provider):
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
            "flag_reason": "UNSAFE_REDIRECT",
            "raw_payload": {"final_url": str(resp.url)},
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

    if provider == "credly":
        expires_date, problem = await _check_credly_expiry(credential_id)
        if problem:
            reasons.append(problem)

    if provider == "accredible" and not official_recipient and not official_issuer:
        reasons.append("ACCREDIBLE_DYNAMIC_PAGE_NEEDS_REVIEW")
    else:
        if not official_recipient:
            reasons.append("RECIPIENT_NOT_FOUND")
        elif similarity < 75.0:
            reasons.append(f"NAME_MISMATCH_{similarity}")
        if not is_issuer_approved(official_issuer):
            reasons.append("ISSUER_NOT_APPROVED_OR_UNKNOWN")

    if expires_date:
        expiry = parse_date(expires_date)
        if expiry is None:
            reasons.append("EXPIRY_UNCHECKED")
        elif expiry < datetime.now(timezone.utc).date():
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

verify_credential_url.__shutdown__ = shutdown_verifier