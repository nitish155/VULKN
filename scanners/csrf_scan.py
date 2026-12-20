from urllib.parse import urljoin
import requests
import urllib3
from bs4 import BeautifulSoup

from scanners.utils import dedupe_findings

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

CSRF_TOKEN_KEYWORDS = ["csrf", "xsrf", "token", "authenticity", "_csrf_token"]


def run_csrf_scan(target_url: str, cookies: dict = None) -> dict:
    details = []
    session = requests.Session()
    session.headers["User-Agent"] = "VULKN_CSRF_Scanner/1.0"
    if cookies:
        session.cookies.update(cookies)

    try:
        response = session.get(target_url, timeout=5, verify=False)
        soup = BeautifulSoup(response.content, "lxml")

        for form in soup.find_all("form"):
            action = form.attrs.get("action", "")
            method = form.attrs.get("method", "get").lower()

            if method == "post":
                has_token = False
                for input_tag in form.find_all("input"):
                    input_name = input_tag.attrs.get("name", "").lower()
                    input_type = input_tag.attrs.get("type", "").lower()
                    if input_type == "hidden" and any(kw in input_name for kw in CSRF_TOKEN_KEYWORDS):
                        has_token = True
                        break

                if not has_token:
                    form_url = urljoin(target_url, action)
                    details.append({
                        "type": "Missing Anti-CSRF Token",
                        "payload_used": None,
                        "severity": "Medium",
                        "description": (
                            f"A state-changing POST form targeting '{form_url}' "
                            "does not contain a recognized Anti-CSRF token."
                        ),
                        "request_url": form_url,
                        "request_method": "POST",
                        "status_code": response.status_code,
                        "confirmed": True,
                    })
    except requests.RequestException:
        pass

    unique_details = dedupe_findings(details)
    return {
        "scanner_name": "Cross-Site Request Forgery (CSRF)",
        "target_url": target_url,
        "vulnerabilities_found": len(unique_details),
        "details": unique_details,
    }
