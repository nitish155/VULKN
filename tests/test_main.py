"""API & end-to-end integration tests using an isolated SQLite DB, in-memory OTP/Mongo stubs."""

import os
from unittest.mock import MagicMock, patch
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

os.environ["SKIP_DB_INIT"] = "true"
os.environ["JWT_SECRET"] = "test-jwt-secret-key-for-vulkn-ci"
os.environ["ALLOW_PRIVATE_TARGETS"] = "true"

import auth_service.email_otp as email_otp  # noqa: E402
import auth_service.router as auth_router  # noqa: E402
import database  # noqa: E402
import models  # noqa: E402
import orchestrator.runner as runner  # noqa: E402
from main import app  # noqa: E402


class InMemoryMongoCollection:
    def __init__(self):
        self.docs = {}

    def replace_one(self, query, doc, upsert=False):
        self.docs[query["scan_id"]] = dict(doc)

    def find_one(self, query, projection=None):
        doc = self.docs.get(query["scan_id"])
        if not doc:
            return None
        copied = dict(doc)
        if projection and projection.get("_id") == 0:
            copied.pop("_id", None)
        return copied

    def delete_many(self, query):
        self.docs.pop(query["scan_id"], None)


@pytest.fixture()
def test_env(tmp_path, monkeypatch):
    db_file = tmp_path / "test_vulkn.db"
    test_engine = create_engine(
        f"sqlite:///{db_file}", connect_args={"check_same_thread": False}
    )
    TestSessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)

    monkeypatch.setattr(database, "engine", test_engine)
    monkeypatch.setattr(database, "SessionLocal", TestSessionLocal)
    monkeypatch.setattr(runner, "SessionLocal", TestSessionLocal)

    mongo_stub = InMemoryMongoCollection()
    monkeypatch.setattr(database, "scan_results_collection", mongo_stub)
    monkeypatch.setattr(database, "get_scan_results_collection", lambda: mongo_stub)

    # Isolate OTP store (memory mode) & capture sent OTP emails
    test_otp_store = email_otp.OtpStore()
    monkeypatch.setattr(test_otp_store, "_get_redis", lambda: None)
    monkeypatch.setattr(email_otp, "otp_store", test_otp_store)
    monkeypatch.setattr(auth_router, "otp_store", test_otp_store)

    sent_otps = {}
    monkeypatch.setattr(
        auth_router,
        "send_otp_email",
        lambda email, code, purpose="register": sent_otps.__setitem__((purpose, email.lower()), code),
    )

    reports_dir = tmp_path / "reports"
    monkeypatch.setenv("REPORTS_DIR", str(reports_dir))

    models.Base.metadata.create_all(bind=test_engine)

    def override_get_db():
        db = TestSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[database.get_db] = override_get_db
    with TestClient(app) as client:
        yield client, mongo_stub, sent_otps
    app.dependency_overrides.clear()
    test_engine.dispose()


def _register_and_headers(
    client: TestClient,
    sent_otps: dict,
    email: str = "analyst@vulkn.dev",
    password: str = "Secret123!",
):
    res = client.post("/auth/register", json={"email": email, "password": password})
    assert res.status_code == 201
    assert res.json()["requires_verification"] is True
    otp = sent_otps[("register", email.lower())]

    ver = client.post("/auth/verify-otp", json={"email": email, "otp": otp, "purpose": "register"})
    assert ver.status_code == 200
    token = ver.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_health_check(test_env):
    client, _, _ = test_env
    res = client.get("/health")
    assert res.status_code == 200
    assert res.json()["status"] == "online"


def test_auth_otp_register_login_me_and_password_change(test_env, monkeypatch):
    client, _, sent_otps = test_env
    # Empty JWT_SECRET should still fall back safely instead of raising InvalidKeyError
    monkeypatch.setenv("JWT_SECRET", "")

    reg = client.post("/auth/register", json={"email": "sec@vulkn.dev", "password": "Pass1234"})
    assert reg.status_code == 201
    assert reg.json()["requires_verification"] is True
    assert reg.json()["otp_purpose"] == "register"

    # Login before OTP verification is blocked with 403
    unverified = client.post("/auth/login", json={"email": "sec@vulkn.dev", "password": "Pass1234"})
    assert unverified.status_code == 403

    # Wrong OTP fails
    bad_otp = client.post(
        "/auth/verify-otp",
        json={"email": "sec@vulkn.dev", "otp": "000000", "purpose": "register"},
    )
    assert bad_otp.status_code == 400

    # Resend registration OTP works and sends fresh code
    resend = client.post("/auth/resend-otp", json={"email": "sec@vulkn.dev", "purpose": "register"})
    assert resend.status_code == 200
    reg_otp = sent_otps[("register", "sec@vulkn.dev")]

    # Valid registration OTP activates account and issues token
    ver = client.post(
        "/auth/verify-otp",
        json={"email": "sec@vulkn.dev", "otp": reg_otp, "purpose": "register"},
    )
    assert ver.status_code == 200
    headers = {"Authorization": f"Bearer {ver.json()['access_token']}"}

    # Duplicate active email returns 409
    dup = client.post("/auth/register", json={"email": "sec@vulkn.dev", "password": "Pass1234"})
    assert dup.status_code == 409

    # /auth/me requires valid bearer token
    assert client.get("/auth/me").status_code == 401
    me = client.get("/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "sec@vulkn.dev"

    # Sign In triggers MFA OTP (does NOT return access_token yet)
    login_step1 = client.post("/auth/login", json={"email": "sec@vulkn.dev", "password": "Pass1234"})
    assert login_step1.status_code == 200
    assert login_step1.json()["requires_mfa"] is True
    assert "access_token" not in login_step1.json()
    mfa_otp = sent_otps[("login", "sec@vulkn.dev")]

    # Wrong MFA OTP fails; valid MFA OTP completes login and returns JWT
    assert client.post(
        "/auth/verify-otp",
        json={"email": "sec@vulkn.dev", "otp": "111111", "purpose": "login"},
    ).status_code == 400
    mfa_verify = client.post(
        "/auth/verify-otp",
        json={"email": "sec@vulkn.dev", "otp": mfa_otp, "purpose": "login"},
    )
    assert mfa_verify.status_code == 200
    assert "access_token" in mfa_verify.json()

    # Change password and verify old password fails while new password triggers MFA
    chg = client.put(
        "/auth/password",
        headers=headers,
        json={"current_password": "Pass1234", "new_password": "NewPass5678"},
    )
    assert chg.status_code == 200
    assert client.post("/auth/login", json={"email": "sec@vulkn.dev", "password": "Pass1234"}).status_code == 401
    new_login = client.post("/auth/login", json={"email": "sec@vulkn.dev", "password": "NewPass5678"})
    assert new_login.status_code == 200
    assert new_login.json()["requires_mfa"] is True


def test_scan_lifecycle_results_pdf_and_delete(test_env, monkeypatch):
    client, mongo_stub, sent_otps = test_env
    headers = _register_and_headers(client, sent_otps)

    bad = client.post("/scan", headers=headers, json={"url": "ftp://example.com"})
    assert bad.status_code == 400

    queued_calls = []
    monkeypatch.setattr(
        "routers.scan.run_all_scanners.delay",
        lambda scan_id, url, cookies=None, max_pages=5: queued_calls.append((scan_id, url)),
    )

    kickoff = client.post("/scan", headers=headers, json={"url": "http://example.com", "max_pages": 2})
    assert kickoff.status_code == 202
    scan_id = kickoff.json()["scan_id"]
    assert len(queued_calls) == 1

    st = client.get(f"/scan/{scan_id}", headers=headers)
    assert st.status_code == 200
    assert st.json()["status"] == "queued"

    monkeypatch.setattr(runner, "crawl_target", lambda url, max_pages=5, cookies=None: [url])
    monkeypatch.setattr(
        runner,
        "run_sqli_scan",
        lambda url, cookies=None: {
            "vulnerabilities_found": 1,
            "details": [{
                "type": "Error-Based SQLi",
                "payload_used": "' OR '1'='1",
                "severity": "Critical",
                "description": "Database error leaked: 'mysql_fetch_array()'",
                "request_url": f"{url}?id=1'",
                "request_method": "GET",
                "status_code": 500,
                "response_time_ms": 120.5,
                "response_snippet": "Fatal error: mysql_fetch_array() in /var/www/html/login.php",
                "confirmed": True,
            }],
        },
    )
    empty_scan = lambda url, cookies=None: {"vulnerabilities_found": 0, "details": []}
    for name in (
        "run_xss_scan",
        "run_csrf_scan",
        "run_dir_traversal_scan",
        "run_headers_scan",
        "run_weak_auth_scan",
        "run_port_scan",
    ):
        monkeypatch.setattr(runner, name, empty_scan)

    def fake_ai_post(url, json=None, timeout=5):
        resp = MagicMock()
        resp.status_code = 200
        if url.endswith("/classify"):
            resp.json.return_value = {"anomaly_score": -0.68, "ai_label": "anomalous", "confidence": 0.9}
        elif url.endswith("/classify-response"):
            resp.json.return_value = {"label": "attack", "confidence": 0.95, "details": {"signals": ["SQL error"]}}
        elif url.endswith("/analyze-nlp"):
            resp.json.return_value = {
                "database_names": ["mysql"],
                "file_paths": ["/var/www/html/login.php"],
                "stack_traces": [],
                "version_strings": [],
                "risk_level": "Medium",
                "summary": "DB: mysql | Files: 1 path(s)",
            }
        elif url.endswith("/score"):
            resp.json.return_value = {
                "severity": "Critical",
                "cvss_score": 9.8,
                "reasoning": ["Rule 1: SQLi confirmed -> Critical (9.8)"],
            }
        return resp

    with patch("orchestrator.runner.requests.post", side_effect=fake_ai_post):
        runner.execute_scan(scan_id, "http://example.com", max_pages=1)

    scans_list = client.get("/scans", headers=headers)
    assert scans_list.status_code == 200
    assert scans_list.json()["scans"][0]["total_findings"] == 1
    assert scans_list.json()["scans"][0]["severity_counts"]["Critical"] == 1

    results = client.get(f"/scan/{scan_id}/results", headers=headers).json()
    assert results["status"] == "completed"
    assert len(results["findings"]) == 1
    assert results["findings"][0]["cvss_score"] == 9.8
    assert results["findings"][0]["ai_label"] == "anomalous"
    assert "mysql" in results["findings"][0]["nlp_summary"]
    assert scan_id in mongo_stub.docs

    rep_post = client.post(f"/scans/{scan_id}/report", headers=headers)
    assert rep_post.status_code == 200
    assert rep_post.json()["status"] == "ready"

    pdf_res = client.get(f"/scans/{scan_id}/report/download", headers=headers)
    assert pdf_res.status_code == 200
    assert pdf_res.headers["content-type"] == "application/pdf"
    assert pdf_res.content.startswith(b"%PDF-")

    rep_list = client.get("/reports", headers=headers)
    assert rep_list.status_code == 200
    assert len(rep_list.json()["reports"]) == 1

    del_res = client.delete(f"/scan/{scan_id}", headers=headers)
    assert del_res.status_code == 200
    assert scan_id not in mongo_stub.docs
    assert client.get(f"/scan/{scan_id}", headers=headers).status_code == 404
