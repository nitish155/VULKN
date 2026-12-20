"""End-to-end scan orchestration: crawl -> 7 scanners -> AI & NLP enrichment -> DB persistence."""

from datetime import datetime, timezone
import os
from urllib.parse import urlparse
import requests

from database import SessionLocal, get_scan_results_collection
import models
from orchestrator.crawler import crawl_target
from scanners.csrf_scan import run_csrf_scan
from scanners.dir_traversal import run_dir_traversal_scan
from scanners.headers_scan import run_headers_scan
from scanners.port_scan import run_port_scan
from scanners.sqli_scan import run_sqli_scan
from scanners.utils import dedupe_findings
from scanners.weak_auth import run_weak_auth_scan
from scanners.xss_scan import run_xss_scan


def _get_ai_base_url() -> str:
    return os.getenv("AI_SERVICE_URL", "http://localhost:8001").rstrip("/")


def _map_vuln_category(finding_type: str) -> str:
    lower = (finding_type or "").lower()
    if "sqli" in lower:
        return "SQLi"
    if "xss" in lower:
        return "XSS"
    if "traversal" in lower:
        return "DirTraversal"
    if "csrf" in lower:
        return "CSRF"
    if "port" in lower:
        return "OpenPort"
    if "weak auth" in lower or "cookie" in lower:
        return "WeakAuth"
    if "header" in lower or "disclosure" in lower:
        return "Headers"
    return finding_type or "Unknown"


def calculate_network_features(url: str, payload: str = "", method: str = "GET") -> dict:
    """Translates request properties into the 4 Isolation Forest numeric features."""
    parsed = urlparse(url)
    payload_str = payload or ""
    req_len = len(url) + len(payload_str)
    num_params = len(parsed.query.split("&")) if parsed.query else 0
    method_upper = (method or "GET").upper()
    method_enc = 1 if method_upper == "POST" else 2 if method_upper == "PUT" else 0
    body_len = len(payload_str) if method_enc in (1, 2) else 0
    return {
        "request_length": req_len,
        "method_encoded": method_enc,
        "num_parameters": num_params,
        "body_length": body_len,
    }


def enrich_finding_with_ai(finding: dict, target_url: str) -> dict:
    """Runs /classify, /classify-response, /analyze-nlp, and /score on a single finding."""
    ai_base = _get_ai_base_url()
    req_url = finding.get("request_url") or target_url
    req_method = finding.get("request_method") or "GET"
    payload = finding.get("payload_used") or ""
    snippet = finding.get("response_snippet") or finding.get("description") or ""
    status_code = finding.get("status_code") or (
        500 if "error" in (finding.get("description") or "").lower() else 200
    )
    vuln_category = _map_vuln_category(finding.get("type", ""))
    confirmed = bool(finding.get("confirmed", True))

    ai_analysis = {
        "anomaly_score": None,
        "ai_label": None,
        "response_label": None,
        "confidence": None,
        "reasoning": None,
        "ai_verified": False,
    }
    nlp_analysis = {
        "database_names": [],
        "file_paths": [],
        "stack_traces": [],
        "version_strings": [],
        "risk_level": "Low",
        "summary": "No sensitive info detected",
    }

    try:
        # 1. Dual-layer HTTP request classification (CSIC TF-IDF + Isolation Forest)
        features = calculate_network_features(req_url, payload, req_method)
        features.update({
            "url": req_url,
            "body": payload if str(req_method).upper() in ("POST", "PUT") else "",
            "method": str(req_method).upper(),
        })
        r1 = requests.post(f"{ai_base}/classify", json=features, timeout=5)
        if r1.status_code == 200:
            d1 = r1.json()
            ai_analysis["anomaly_score"] = d1.get("anomaly_score")
            ai_analysis["ai_label"] = d1.get("ai_label")
            if d1.get("http_label") is not None:
                ai_analysis["http_label"] = d1.get("http_label")
                ai_analysis["http_attack_prob"] = d1.get("http_attack_prob")

        # 2. Rule-based response classification
        r2 = requests.post(
            f"{ai_base}/classify-response",
            json={
                "response_body": snippet,
                "status_code": int(status_code),
                "vuln_type": vuln_category,
            },
            timeout=5,
        )
        resp_confidence = 0.75 if confirmed else 0.35
        has_errors = False
        if r2.status_code == 200:
            d2 = r2.json()
            ai_analysis["response_label"] = d2.get("label")
            resp_confidence = max(d2.get("confidence", 0.0), resp_confidence if confirmed else 0.0)
            signals = d2.get("details", {}).get("signals", [])
            has_errors = len(signals) > 0
            ai_analysis["confidence"] = round(resp_confidence, 3)

        # 3. NLP entity extraction on response snippet + description
        nlp_text = f"{finding.get('description', '')}\n{snippet}".strip()
        r_nlp = requests.post(f"{ai_base}/analyze-nlp", json={"text": nlp_text}, timeout=5)
        if r_nlp.status_code == 200:
            nlp_analysis = r_nlp.json()

        # 4. Severity & CVSS scoring
        r3 = requests.post(
            f"{ai_base}/score",
            json={
                "vuln_type": vuln_category,
                "confidence": resp_confidence,
                "confirmed_vulnerable": confirmed,
                "error_keywords_found": has_errors,
            },
            timeout=5,
        )
        if r3.status_code == 200:
            d3 = r3.json()
            finding["severity"] = d3.get("severity", finding.get("severity", "Medium"))
            finding["cvss_score"] = d3.get("cvss_score")
            reasoning = d3.get("reasoning", [])
            ai_analysis["reasoning"] = reasoning[0] if reasoning else None
            ai_analysis["ai_verified"] = True
    except requests.RequestException as exc:
        ai_analysis["reasoning"] = f"AI service unavailable: {exc}"

    finding["ai_analysis"] = ai_analysis
    finding["nlp_analysis"] = nlp_analysis
    return finding


def _save_mongo_document(doc: dict) -> None:
    try:
        collection = get_scan_results_collection()
        collection.replace_one({"scan_id": doc["scan_id"]}, doc, upsert=True)
    except Exception as exc:
        print(f"[orchestrator] Warning: could not persist MongoDB document: {exc}")


def execute_scan(
    scan_id: str,
    url: str,
    cookies: dict | None = None,
    max_pages: int = 5,
) -> dict:
    """Runs crawl + all 7 scanners + AI/NLP enrichment and stores results in Postgres and MongoDB."""
    db = SessionLocal()
    task = None
    try:
        task = db.query(models.Scan).filter(models.Scan.id == scan_id).first()
        if task:
            task.status = "running"
            task.started_at = models.utcnow()
            task.scanners_run = 0
            task.scanners_total = 7
            db.commit()

        crawled_urls = crawl_target(url, max_pages=max_pages, cookies=cookies)

        scanner_specs = [
            ("SQL Injection", run_sqli_scan, True),
            ("XSS", run_xss_scan, True),
            ("CSRF", run_csrf_scan, True),
            ("Directory Traversal", run_dir_traversal_scan, False),
            ("Security Headers", run_headers_scan, False),
            ("Weak Auth", run_weak_auth_scan, False),
            ("Nmap Port Scan", run_port_scan, False),
        ]

        raw_findings: list[dict] = []
        scanner_summary: list[dict] = []

        for idx, (label, fn, multi_page) in enumerate(scanner_specs, start=1):
            targets = crawled_urls if multi_page else [url]
            stage_findings: list[dict] = []
            stage_errors: list[str] = []

            for target in targets:
                try:
                    result = fn(target, cookies=cookies)
                    stage_findings.extend(result.get("details", []))
                    if result.get("errors"):
                        stage_errors.extend(result["errors"])
                except Exception as exc:
                    stage_errors.append(f"{label} error on {target}: {exc}")

            raw_findings.extend(stage_findings)
            scanner_summary.append({
                "scanner": label,
                "vulnerabilities_found": len(stage_findings),
                "errors": stage_errors,
            })

            if task:
                task.scanners_run = idx
                db.commit()

        deduped = dedupe_findings(raw_findings)
        enriched = [enrich_finding_with_ai(item, url) for item in deduped]

        # Persist structured summary rows in PostgreSQL findings table
        if task:
            db.query(models.Finding).filter(models.Finding.scan_id == scan_id).delete()
            for item in enriched:
                ai_info = item.get("ai_analysis", {})
                nlp_info = item.get("nlp_analysis", {})
                db.add(
                    models.Finding(
                        scan_id=scan_id,
                        vuln_type=item.get("type", "Unknown"),
                        severity=item.get("severity", "Medium"),
                        cvss_score=item.get("cvss_score"),
                        description=item.get("description", ""),
                        evidence=item.get("response_snippet"),
                        payload_used=item.get("payload_used"),
                        request_url=item.get("request_url"),
                        request_method=item.get("request_method"),
                        ai_score=ai_info.get("anomaly_score"),
                        ai_label=ai_info.get("ai_label"),
                        ai_reasoning=ai_info.get("reasoning"),
                        nlp_summary=nlp_info.get("summary"),
                        confirmed=bool(item.get("confirmed", False)),
                    )
                )
            task.status = "completed"
            task.completed_at = models.utcnow()
            db.commit()

        mongo_doc = {
            "scan_id": scan_id,
            "target_url": url,
            "crawled_urls": crawled_urls,
            "scanned_at": datetime.now(timezone.utc).isoformat(),
            "scanner_summary": scanner_summary,
            "findings": [
                {
                    "vuln_type": f.get("type"),
                    "severity": f.get("severity"),
                    "cvss_score": f.get("cvss_score"),
                    "description": f.get("description"),
                    "payload_used": f.get("payload_used"),
                    "request_url": f.get("request_url"),
                    "request_method": f.get("request_method"),
                    "status_code": f.get("status_code"),
                    "response_time_ms": f.get("response_time_ms"),
                    "evidence": f.get("response_snippet"),
                    "confirmed": bool(f.get("confirmed", False)),
                    "ai_analysis": f.get("ai_analysis"),
                    "nlp_analysis": f.get("nlp_analysis"),
                }
                for f in enriched
            ],
        }
        _save_mongo_document(mongo_doc)
        return mongo_doc

    except Exception as exc:
        if task:
            task.status = "failed"
            task.completed_at = models.utcnow()
            db.commit()
        raise RuntimeError(f"Scan {scan_id} failed: {exc}") from exc
    finally:
        db.close()
