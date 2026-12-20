"""Unit tests for the VULKN AI microservice endpoints and NLP/severity/ML wiring."""

from fastapi.testclient import TestClient
from ai_service.main import app

client = TestClient(app)


def test_ai_health_and_model_info():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"

    info = client.get("/model-info")
    assert info.status_code == 200
    data = info.json()
    assert data["response_classifier"]["loaded"] is True
    assert data["nlp_analyzer"]["loaded"] is True


def test_classify_request_features():
    anomalous = client.post(
        "/classify",
        json={"request_length": 260, "method_encoded": 1, "num_parameters": 5, "body_length": 220},
    )
    assert anomalous.status_code == 200
    assert anomalous.json()["ai_label"] in ("anomalous", "normal")

    normal = client.post(
        "/classify",
        json={"request_length": 25, "method_encoded": 0, "num_parameters": 0, "body_length": 0},
    )
    assert normal.status_code == 200
    assert normal.json()["ai_label"] == "normal"


def test_classify_response_rules():
    sqli = client.post(
        "/classify-response",
        json={"response_body": "Warning: mysql_fetch_array() SQL syntax error", "status_code": 500},
    )
    assert sqli.status_code == 200
    assert sqli.json()["label"] == "attack"
    assert sqli.json()["confidence"] >= 0.8

    benign = client.post(
        "/classify-response",
        json={"response_body": "Invalid username or password.", "status_code": 200},
    )
    assert benign.status_code == 200
    assert benign.json()["label"] == "benign"


def test_classify_payload_and_nlp_and_score():
    payload_res = client.post("/classify-payload", json={"payload": "' OR 1=1 UNION SELECT NULL--"})
    assert payload_res.status_code == 200
    assert payload_res.json()["label"] == "attack"

    nlp_res = client.post(
        "/analyze-nlp",
        json={
            "text": (
                "Fatal error: mysql_connect() in /var/www/html/db.php on line 8\n"
                "Traceback (most recent call last)\n"
                "Server: Apache/2.4.41 PHP/7.4.3"
            )
        },
    )
    assert nlp_res.status_code == 200
    nlp_data = nlp_res.json()
    assert "mysql" in nlp_data["database_names"]
    assert "/var/www/html/db.php" in nlp_data["file_paths"]
    assert len(nlp_data["version_strings"]) >= 1
    assert nlp_data["risk_level"] == "High"

    score_res = client.post(
        "/score",
        json={
            "vuln_type": "SQLi",
            "confidence": 0.95,
            "confirmed_vulnerable": True,
            "error_keywords_found": True,
        },
    )
    assert score_res.status_code == 200
    assert score_res.json()["severity"] == "Critical"
    assert score_res.json()["cvss_score"] == 9.8


def test_trained_models_and_spacy_when_available():
    health = client.get("/health").json()
    if health["if_loaded"]:
        r = client.post(
            "/classify",
            json={"request_length": 195, "method_encoded": 1, "num_parameters": 5, "body_length": 146},
        )
        assert r.status_code == 200
        assert r.json()["model_version"] == "IsolationForest-v1-c0.10"
        assert r.json()["ai_label"] == "anomalous"

    if health.get("csic_clf_loaded") and health.get("if_v2_loaded"):
        atk = client.post(
            "/classify",
            json={
                "request_length": 62,
                "method_encoded": 0,
                "num_parameters": 1,
                "body_length": 0,
                "url": "http://localhost:8080/tienda1/publico/anadir.jsp?id=2%27%20OR%201%3D1--",
                "method": "GET",
            },
        )
        assert atk.status_code == 200
        assert atk.json()["http_label"] == "attack"
        assert atk.json()["ai_label"] == "anomalous"

        norm = client.post(
            "/classify",
            json={
                "request_length": 39,
                "method_encoded": 0,
                "num_parameters": 0,
                "body_length": 0,
                "url": "http://localhost:8080/tienda1/index.jsp",
                "method": "GET",
            },
        )
        assert norm.status_code == 200
        assert norm.json()["http_label"] == "benign"

    if health["lr_loaded"]:
        atk_payload = client.post("/classify-payload", json={"payload": "' OR 1=1 UNION SELECT NULL--"})
        assert atk_payload.status_code == 200
        assert atk_payload.json()["classifier"] == "tfidf-logistic-regression-v2"
        assert atk_payload.json()["label"] == "attack"

        # Benign HTML that fooled the old 5-feature model
        benign_html = client.post(
            "/classify-payload",
            json={"payload": '<li><a href="/wiki/File:Socrates.png" class="image">Socrates</a></li>'},
        )
        assert benign_html.status_code == 200
        assert benign_html.json()["label"] == "benign"

    if health["nlp_spacy_loaded"]:
        r = client.post("/analyze-nlp", json={"text": "Microsoft SQL Server running on Google Cloud"})
        assert r.status_code == 200
        assert len(r.json()["spacy_entities"]) >= 1
