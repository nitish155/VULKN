"""URL validation (SSRF guard) and same-origin page crawler."""

from collections import deque
import ipaddress
import os
import socket
from urllib.parse import urljoin, urlparse, urldefrag
import requests
import urllib3
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".css", ".js", ".map", ".woff", ".woff2", ".ttf", ".eot",
    ".pdf", ".zip", ".tar", ".gz", ".mp4", ".mp3",
)


def _allow_private_targets() -> bool:
    return os.getenv("ALLOW_PRIVATE_TARGETS", "true").strip().lower() in ("1", "true", "yes")


def validate_target_url(url: str) -> str:
    """Validates and normalizes a scan target URL; rejects unsafe schemes or private targets when restricted."""
    cleaned = (url or "").strip()
    if not cleaned:
        raise ValueError("Target URL must not be empty")

    parsed = urlparse(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Target URL must start with http:// or https://")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Target URL must include a valid hostname")

    if not _allow_private_targets():
        _ensure_public_host(hostname)

    return cleaned


def _ensure_public_host(hostname: str) -> None:
    if hostname.lower() in ("localhost", "localhost.localdomain"):
        raise ValueError("Scanning localhost targets is disabled by ALLOW_PRIVATE_TARGETS=false")
    try:
        ip_obj = ipaddress.ip_address(hostname)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            raise ValueError(f"Scanning private/reserved IP '{hostname}' is disabled")
        return
    except ValueError as exc:
        if "disabled" in str(exc):
            raise

    try:
        addr_infos = socket.getaddrinfo(hostname, None)
        for info in addr_infos:
            resolved_ip = ipaddress.ip_address(info[4][0])
            if resolved_ip.is_private or resolved_ip.is_loopback or resolved_ip.is_link_local:
                raise ValueError(f"Hostname '{hostname}' resolves to private address '{resolved_ip}'")
    except socket.gaierror:
        # Leave DNS resolution errors to scanner stage if host is unreachable
        pass


def _is_crawlable_link(candidate: str, base_netloc: str) -> bool:
    parsed = urlparse(candidate)
    if parsed.scheme not in ("http", "https"):
        return False
    if parsed.netloc != base_netloc:
        return False
    path_lower = parsed.path.lower()
    if any(tok in path_lower for tok in ("logout", "log_out", "signout", "sign_out")):
        return False
    return not path_lower.endswith(STATIC_EXTENSIONS)


def crawl_target(
    base_url: str,
    max_pages: int = 5,
    cookies: dict | None = None,
    timeout: int = 5,
) -> list[str]:
    """Discovers up to `max_pages` same-origin URLs starting from `base_url`."""
    if max_pages <= 1:
        return [base_url]

    base_parsed = urlparse(base_url)
    base_netloc = base_parsed.netloc
    visited: list[str] = []
    seen: set[str] = set()
    queue: deque[str] = deque([base_url])

    session = requests.Session()
    session.headers["User-Agent"] = "VULKN_Crawler/1.0"
    if cookies:
        session.cookies.update(cookies)

    while queue and len(visited) < max_pages:
        current = queue.popleft()
        normalized, _ = urldefrag(current)
        if normalized in seen:
            continue
        seen.add(normalized)
        visited.append(normalized)

        try:
            resp = session.get(normalized, timeout=timeout, verify=False)
        except requests.RequestException:
            continue

        content_type = resp.headers.get("Content-Type", "").lower()
        if "html" not in content_type and not resp.text.lstrip().startswith("<"):
            continue

        soup = BeautifulSoup(resp.content, "lxml")
        for tag in soup.find_all(["a", "form"]):
            raw_href = tag.attrs.get("href") or tag.attrs.get("action")
            if not raw_href:
                continue
            raw_href = raw_href.strip()
            if raw_href.startswith(("mailto:", "tel:", "javascript:", "#")):
                continue
            resolved, _ = urldefrag(urljoin(normalized, raw_href))
            if resolved not in seen and _is_crawlable_link(resolved, base_netloc):
                queue.append(resolved)

    return visited or [base_url]
