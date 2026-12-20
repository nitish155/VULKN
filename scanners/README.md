# Scanners
Contains all 7 vulnerability scanner modules used by the scan orchestrator.

## Scanners
- `sqli_scan.py` — SQL Injection (error-based & time-based blind)
- `xss_scan.py` — Cross-Site Scripting (reflected & DOM flow analysis)
- `csrf_scan.py` — Cross-Site Request Forgery (missing token detection on POST forms)
- `port_scan.py` — Nmap TCP Port & Service Scanner
- `dir_traversal.py` — Directory / Path Traversal Scanner
- `headers_scan.py` — HTTP Security Headers & Info Disclosure
- `weak_auth.py` — Weak Authentication, Cookie Flags & Exposed Secrets
- `utils.py` — Shared form extraction & deduplication helpers
