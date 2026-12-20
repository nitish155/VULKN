"""Unit tests for URL validation, crawler, and all 7 vulnerability scanners."""

from unittest.mock import MagicMock, patch
import pytest

from orchestrator.crawler import crawl_target, validate_target_url
from scanners.csrf_scan import run_csrf_scan
from scanners.dir_traversal import run_dir_traversal_scan
from scanners.headers_scan import run_headers_scan
from scanners.port_scan import run_port_scan
from scanners.sqli_scan import run_sqli_scan
from scanners.weak_auth import run_weak_auth_scan
from scanners.xss_scan import run_xss_scan


def _make_response(text="", status_code=200, headers=None):
    resp = MagicMock()
    resp.text = text
    resp.content = text.encode("utf-8")
    resp.status_code = status_code
    resp.headers = headers or {"Content-Type": "text/html"}
    return resp


def test_validate_target_url(monkeypatch):
    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "true")
    assert validate_target_url("http://localhost:8080") == "http://localhost:8080"

    with pytest.raises(ValueError):
        validate_target_url("ftp://example.com")

    monkeypatch.setenv("ALLOW_PRIVATE_TARGETS", "false")
    with pytest.raises(ValueError):
        validate_target_url("http://127.0.0.1:8000")
    with pytest.raises(ValueError):
        validate_target_url("http://localhost:3000")


def test_crawler_discovers_same_origin_links():
    pages = {
        "http://example.com": _make_response(
            '<a href="/login">Login</a><a href="/logout.php">Logout</a><a href="https://other.com/ext">Ext</a><img src="/logo.png">'
        ),
        "http://example.com/login": _make_response("<form action='/auth'></form>"),
        "http://example.com/auth": _make_response("ok"),
    }

    with patch("orchestrator.crawler.requests.Session.get", side_effect=lambda url, **kw: pages[url]):
        urls = crawl_target("http://example.com", max_pages=5)

    assert urls == ["http://example.com", "http://example.com/login", "http://example.com/auth"]


def test_sqli_and_xss_and_csrf_scanners():
    sqli_html = "<form method='post' action='/login'><input name='user' type='text'></form>"

    def fake_sqli_get(url, **kw):
        if "id=" in url:
            return _make_response("You have an error in your SQL syntax near ''", status_code=500)
        return _make_response(sqli_html)

    with (
        patch("scanners.sqli_scan.requests.Session.get", side_effect=fake_sqli_get),
        patch("scanners.sqli_scan.requests.Session.post", return_value=_make_response("ok")),
    ):
        sqli_res = run_sqli_scan("http://example.com/item?id=1")
    assert sqli_res["vulnerabilities_found"] >= 1
    assert "SQLi" in sqli_res["details"][0]["type"]

    xss_html = "<script>var x = location.search; document.write(x);</script>"
    with patch(
        "scanners.xss_scan.requests.Session.get",
        return_value=_make_response(f"{xss_html} <script>alert('VULKN_XSS')</script>"),
    ):
        xss_res = run_xss_scan("http://example.com/search?q=hi")
    types = [d["type"] for d in xss_res["details"]]
    assert "Reflected XSS (URL Param)" in types
    assert "DOM-Based XSS" in types

    csrf_html = "<form method='post' action='/transfer'><input name='amount' type='text'></form>"
    with patch("scanners.csrf_scan.requests.Session.get", return_value=_make_response(csrf_html)):
        csrf_res = run_csrf_scan("http://example.com/transfer")
    assert csrf_res["vulnerabilities_found"] == 1


def test_headers_traversal_weak_auth_and_port_scan():
    with patch(
        "scanners.headers_scan.requests.get",
        return_value=_make_response("ok", headers={"Server": "Apache/2.4.41"}),
    ):
        hdr_res = run_headers_scan("https://example.com")
    assert hdr_res["vulnerabilities_found"] >= 4

    with patch("scanners.dir_traversal.requests.get", return_value=_make_response("root:x:0:0:root:/root:/bin/bash")):
        dir_res = run_dir_traversal_scan("http://example.com/?page=")
    assert dir_res["vulnerabilities_found"] == 1

    login_html = "<form method='post' action='/login'><input type='password' name='pw'></form>"
    with patch(
        "scanners.weak_auth.requests.Session.get",
        side_effect=[
            _make_response(login_html, headers={"Set-Cookie": "SESSION=abc"}),
            _make_response("not found", status_code=404),
            _make_response("not found", status_code=404),
            _make_response("not found", status_code=404),
        ],
    ):
        wa_res = run_weak_auth_scan("http://example.com/login")
    assert wa_res["vulnerabilities_found"] == 2

    with patch("scanners.port_scan.shutil.which", return_value=None):
        port_res = run_port_scan("http://example.com")
    assert port_res["vulnerabilities_found"] == 0
    assert "errors" in port_res
