"""Weak Authentication & Session Security Scanner."""

from urllib.parse import urljoin, urlparse
import requests
import urllib3
from bs4 import BeautifulSoup

from scanners.utils import build_snippet, dedupe_findings, extract_form_details

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

SENSITIVE_EXPOSED_PATHS = [
    ("/.env", ["db_password", "postgres_password", "jwt_secret", "aws_secret", "app_key="]),
    ("/.git/HEAD", ["ref: refs/"]),
    ("/phpinfo.php", ["php version", "configuration"]),
]


def run_weak_auth_scan(target_url: str, cookies: dict = None) -> dict:
    """Checks cleartext password forms, cookie flags, and exposed credential/config files."""
    details = []
    session = requests.Session()
    session.headers["User-Agent"] = "VULKN_Auth_Scanner/1.0"
    if cookies:
        session.cookies.update(cookies)

    parsed = urlparse(target_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    try:
        response = session.get(target_url, timeout=5, verify=False)
        soup = BeautifulSoup(response.content, "lxml")

        # 1. Check login/password forms submitted over cleartext HTTP
        for form in soup.find_all("form"):
            form_info = extract_form_details(form)
            has_password = any(inp["type"] == "password" for inp in form_info["inputs"])
            if has_password:
                action_url = urljoin(target_url, form_info["action"])
                if action_url.startswith("http://") or target_url.startswith("http://"):
                    details.append({
                        "type": "Weak Auth (Cleartext Login Form)",
                        "payload_used": None,
                        "severity": "High",
                        "description": (
                            f"Password authentication form targeting '{action_url}' is served/submitted over "
                            "unencrypted HTTP instead of HTTPS."
                        ),
                        "request_url": action_url,
                        "request_method": form_info["method"].upper(),
                        "status_code": response.status_code,
                        "confirmed": True,
                    })

        # 2. Check Set-Cookie security flags on any cookies set by target
        raw_set_cookie = response.headers.get("Set-Cookie", "")
        if raw_set_cookie:
            lower_cookie = raw_set_cookie.lower()
            missing_flags = []
            if "httponly" not in lower_cookie:
                missing_flags.append("HttpOnly")
            if target_url.startswith("https://") and "secure" not in lower_cookie:
                missing_flags.append("Secure")
            if "samesite" not in lower_cookie:
                missing_flags.append("SameSite")

            if missing_flags:
                details.append({
                    "type": "Weak Session Cookie Configuration",
                    "payload_used": None,
                    "severity": "Medium",
                    "description": (
                        f"Session cookie returned by {target_url} is missing protective flag(s): "
                        f"{', '.join(missing_flags)}."
                    ),
                    "request_url": target_url,
                    "request_method": "GET",
                    "status_code": response.status_code,
                    "response_snippet": build_snippet(raw_set_cookie),
                    "confirmed": True,
                })
    except requests.RequestException:
        pass

    # 3. Check exposed sensitive config/auth artifacts on the origin
    for path, signatures in SENSITIVE_EXPOSED_PATHS:
        probe_url = urljoin(origin, path)
        try:
            res = session.get(probe_url, timeout=4, verify=False, allow_redirects=False)
            body_lower = res.text.lower()
            if res.status_code == 200 and any(sig in body_lower for sig in signatures):
                details.append({
                    "type": "Weak Auth / Sensitive Config Exposure",
                    "payload_used": path,
                    "severity": "Critical" if path in ("/.env", "/.git/HEAD") else "High",
                    "description": f"Sensitive resource '{probe_url}' is publicly accessible (HTTP 200).",
                    "request_url": probe_url,
                    "request_method": "GET",
                    "status_code": res.status_code,
                    "response_snippet": build_snippet(res.text),
                    "confirmed": True,
                })
        except requests.RequestException:
            continue

    unique_details = dedupe_findings(details)
    return {
        "scanner_name": "Weak Authentication & Session Scanner",
        "target_url": target_url,
        "vulnerabilities_found": len(unique_details),
        "details": unique_details,
    }
