import re
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlparse, urlunparse
import requests
import urllib3
from bs4 import BeautifulSoup

from scanners.utils import build_snippet, dedupe_findings, extract_form_details

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

XSS_PAYLOADS = [
    "<script>alert('VULKN_XSS')</script>",
    "\"><script>alert('VULKN_XSS')</script>",
    "}]};(confirm)()//\\",
    "<A%0aONMouseOvER%0d=%0d[8].find(confirm)>z",
    "</tiTlE/><a%0donpOintErentER%0d=%0d(prompt)``>z",
    "</SCRiPT/><DETAILs/+/onpoINTERenTEr%0a=%0aa=prompt,a()//",
]

DOM_SOURCES = [r"window\.location", r"URLSearchParams", r"location\.search", r"location\.hash"]
DOM_SINKS = [r"document\.write", r"document\.writeln", r"innerHTML", r"eval\("]


def analyze_dom_xss(html_content, target_url: str) -> list[dict]:
    dom_findings = []
    soup = BeautifulSoup(html_content, "lxml")

    for script in soup.find_all("script"):
        if script.string:
            js_code = script.string
            for source in DOM_SOURCES:
                if re.search(source, js_code, re.IGNORECASE):
                    for sink in DOM_SINKS:
                        if re.search(sink, js_code, re.IGNORECASE):
                            dom_findings.append({
                                "type": "DOM-Based XSS",
                                "payload_used": f"{source} -> {sink}",
                                "severity": "Critical",
                                "description": (
                                    f"Dangerous DOM data flow detected at {target_url}. "
                                    f"Source '{source}' flows into Sink '{sink}'."
                                ),
                                "request_url": target_url,
                                "request_method": "GET",
                                "status_code": 200,
                                "response_snippet": build_snippet(js_code),
                                "confirmed": False,
                            })
    return dom_findings


def run_xss_scan(target_url: str, cookies: dict = None) -> dict:
    details = []
    session = requests.Session()
    session.headers["User-Agent"] = "VULKN_Advanced_XSS/2.0"
    if cookies:
        session.cookies.update(cookies)

    parsed_url = urlparse(target_url)
    query_params = parse_qs(parsed_url.query)

    if query_params:
        for payload in XSS_PAYLOADS:
            for key in query_params:
                malicious_params = query_params.copy()
                malicious_params[key] = [payload]
                malicious_query = urlencode(malicious_params, doseq=True)
                test_url = urlunparse(list(parsed_url[:4]) + [malicious_query] + list(parsed_url[5:]))
                try:
                    t0 = time.time()
                    response = session.get(test_url, timeout=5, verify=False)
                    duration_ms = round((time.time() - t0) * 1000, 2)
                    if payload in response.text:
                        details.append({
                            "type": "Reflected XSS (URL Param)",
                            "payload_used": payload,
                            "severity": "High",
                            "description": f"Injected payload was reflected unescaped in {test_url}.",
                            "request_url": test_url,
                            "request_method": "GET",
                            "status_code": response.status_code,
                            "response_time_ms": duration_ms,
                            "response_snippet": build_snippet(response.text),
                            "confirmed": True,
                        })
                except requests.RequestException:
                    continue

    try:
        response = session.get(target_url, timeout=5, verify=False)
        html_content = response.content
        details.extend(analyze_dom_xss(html_content, target_url))

        soup = BeautifulSoup(html_content, "lxml")
        for form in soup.find_all("form"):
            form_details = extract_form_details(form)
            form_url = urljoin(target_url, form_details["action"])
            method = form_details["method"].upper()

            for payload in XSS_PAYLOADS:
                data = {}
                for input_data in form_details["inputs"]:
                    if input_data["type"] == "hidden" or input_data["value"]:
                        data[input_data["name"]] = input_data["value"]
                    elif input_data["type"] != "submit":
                        data[input_data["name"]] = payload

                try:
                    t0 = time.time()
                    if form_details["method"] == "post":
                        res = session.post(form_url, data=data, timeout=5, verify=False)
                    else:
                        res = session.get(form_url, params=data, timeout=5, verify=False)
                    duration_ms = round((time.time() - t0) * 1000, 2)

                    if payload in res.text:
                        details.append({
                            "type": "Reflected XSS (Form Input)",
                            "payload_used": payload,
                            "severity": "High",
                            "description": f"Form at {form_url} reflects input without sanitization.",
                            "request_url": form_url,
                            "request_method": method,
                            "status_code": res.status_code,
                            "response_time_ms": duration_ms,
                            "response_snippet": build_snippet(res.text),
                            "confirmed": True,
                        })
                except requests.RequestException:
                    continue
    except requests.RequestException:
        pass

    unique_details = dedupe_findings(details)
    return {
        "scanner_name": "Advanced Cross-Site Scripting (Reflected + DOM)",
        "target_url": target_url,
        "vulnerabilities_found": len(unique_details),
        "details": unique_details,
    }
