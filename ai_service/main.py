"""
VULKN — ai_service/main.py
AI-powered anomaly detection, supervised HTTP/payload TF-IDF classification,
rule-based response analysis, NLP entity extraction, and CVSS severity scoring.
"""

from datetime import datetime, timezone
import json
import os
import joblib
import pandas as pd
from fastapi import FastAPI
from pydantic import BaseModel

from ai_service.features import (
    HTTP_IF_V1_FEATURES,
    HTTP_IF_V2_FEATURES,
    clean_http_url,
    extract_http_lexical_features,
)
from ai_service.nlp_analyzer import extract_entities, nlp as spacy_nlp
from ai_service.severity import CVSS_BASE, cvss_to_label, score_finding

app = FastAPI(
    title="VULKN AI Service",
    description="ML-powered anomaly detection, TF-IDF classification, NLP extraction, and severity scoring",
    version="0.5.0",
)

MODEL_PATH = os.getenv("MODEL_PATH", "datasets/isolation_forest_final.joblib")
IF_V2_MODEL_PATH = os.getenv("IF_V2_MODEL_PATH", "datasets/isolation_forest_v2.joblib")
CSIC_CLF_PATH = os.getenv("CSIC_CLF_PATH", "datasets/csic_tfidf_lr.joblib")
LR_MODEL_PATH = os.getenv("LR_MODEL_PATH", "datasets/logistic_regression_v2.joblib")
LR_CONFIG_PATH = os.getenv("LR_CONFIG_PATH", "datasets/lr_v2_config.json")

model = None
if_v2_model = None
csic_clf = None
lr_model = None
lr_config: dict = {}


def _safe_load_joblib(path: str, label: str):
    try:
        loaded = joblib.load(path)
        print(f"[ai_service] {label} loaded from {path}")
        return loaded
    except FileNotFoundError:
        print(f"[ai_service] WARNING: {label} not found at {path}")
        return None
    except Exception as exc:
        print(f"[ai_service] ERROR loading {label}: {exc}")
        return None


def load_all_models() -> None:
    global model, if_v2_model, csic_clf, lr_model, lr_config
    model = _safe_load_joblib(MODEL_PATH, "IF v1 (4-feature)")
    if_v2_model = _safe_load_joblib(IF_V2_MODEL_PATH, "IF v2 (7-feature)")
    csic_clf = _safe_load_joblib(CSIC_CLF_PATH, "CSIC TF-IDF classifier")
    lr_model = _safe_load_joblib(LR_MODEL_PATH, "Payload classifier v2")
    try:
        with open(LR_CONFIG_PATH, "r", encoding="utf-8") as f:
            lr_config = json.load(f)
    except FileNotFoundError:
        lr_config = {}
    except Exception as exc:
        print(f"[ai_service] ERROR loading LR config: {exc}")
        lr_config = {}


load_all_models()

SQL_ERROR_PATTERNS = [
    "sql syntax", "syntax error near", "mysql_fetch", "mysql_num_rows",
    "mysql_query", "pg_query", "ora-", "microsoft ole db",
    "odbc drivers", "sql server", "unclosed quotation mark",
    "invalid column name", "division by zero", "supplied argument is not",
    "table or view does not exist", "psycopg2", "sqlite3.operationalerror",
    "you have an error in your sql", "warning: mysql",
    "mysqli_fetch", "pdo exception", "sqlstate",
    "error in your sql syntax", "mysql_real_escape",
    "sql error", "database error",
]

XSS_REFLECTION_PATTERNS = [
    "onerror=", "onmouseover=", "onload=", "onclick=", "onfocus=",
    "onblur=", "onpointer", "autofocus", "alert(", "alert (",
    "javascript:", "<script", "</script>", "<img src=x",
    "expression(", "document.cookie", "window.location",
    "<svg", "ondeactivate", "ondragenter", "<tt onmouseover",
]

AUTH_BYPASS_PATTERNS = [
    "welcome admin", "logged in as admin", "admin panel",
    "you are logged in", "login successful", "access granted",
    "authentication successful",
]

INFO_LEAK_PATTERNS = [
    "root:x:0:0", "uid=0", "/etc/passwd", "/etc/shadow",
    "aws_access_key", "api_key=", "secret_key",
    "stack trace", "traceback (most recent", "exception in thread",
]

PAYLOAD_ATTACK_TOKENS = [
    "' or ", "\" or ", "union select", "sleep(", "waitfor delay", "pg_sleep",
    "<script", "onerror=", "onload=", "alert(", "../", "/etc/passwd", "win.ini",
]


def classify_response_rules(body: str, status_code: int) -> dict:
    """Rule-based classifier for HTTP response bodies."""
    bl = (body or "").lower()
    score = 0.0
    signals = []
    attack_type = "unknown"

    sql_matches = [p for p in SQL_ERROR_PATTERNS if p in bl]
    xss_matches = [p for p in XSS_REFLECTION_PATTERNS if p in bl]
    auth_matches = [p for p in AUTH_BYPASS_PATTERNS if p in bl]
    info_matches = [p for p in INFO_LEAK_PATTERNS if p in bl]

    if sql_matches:
        score += 0.6
        attack_type = "SQLi"
        signals.append(f"SQL error patterns: {sql_matches[:3]}")
    if xss_matches:
        score += 0.5
        attack_type = "XSS"
        signals.append(f"XSS patterns reflected: {xss_matches[:3]}")
    if auth_matches:
        score += 0.4
        attack_type = "SQLi"
        signals.append(f"Auth bypass indicators: {auth_matches[:2]}")
    if info_matches:
        score += 0.5
        signals.append(f"Information leak: {info_matches[:2]}")

    if status_code == 500 and sql_matches:
        score += 0.3
        signals.append("HTTP 500 + SQL error = strong SQLi evidence")
    elif status_code == 500:
        score += 0.1
        signals.append("HTTP 500 = server error (possible attack)")
    elif status_code == 200 and (sql_matches or xss_matches or auth_matches):
        signals.append("HTTP 200 + attack pattern = potential injection success")
    elif status_code in (401, 403) and not auth_matches:
        score -= 0.2
        signals.append("HTTP 401/403 = server rejected (less likely vulnerable)")

    final_confidence = min(max(score, 0.0), 1.0)
    final_label = "attack" if final_confidence > 0.3 else "benign"

    return {
        "confidence": round(final_confidence, 3),
        "label": final_label,
        "signals": signals,
        "attack_type": attack_type if final_label == "attack" else "none",
    }


class ClassifyInput(BaseModel):
    request_length: int
    method_encoded: int
    num_parameters: int
    body_length: int
    url: str = ""
    body: str = ""
    method: str = ""


class ClassifyResult(BaseModel):
    request_length: int
    method_encoded: int
    num_parameters: int
    body_length: int
    anomaly_score: float
    ai_label: str
    confidence: float
    model_version: str
    http_attack_prob: float | None = None
    http_label: str | None = None


class SeverityInput(BaseModel):
    vuln_type: str
    anomaly_score: float
    confirmed_vulnerable: bool


class ResponseClassifyInput(BaseModel):
    response_body: str
    status_code: int
    scan_id: str = ""
    vuln_type: str = ""


class PayloadClassifyInput(BaseModel):
    payload: str


class NlpAnalyzeInput(BaseModel):
    text: str


class ScoreInput(BaseModel):
    vuln_type: str
    confidence: float
    confirmed_vulnerable: bool
    error_keywords_found: bool = False


def predict_if(features: dict) -> dict:
    x_df = pd.DataFrame([features])[HTTP_IF_V1_FEATURES]
    if model is not None:
        pred = int(model.predict(x_df)[0])
        score = float(model.score_samples(x_df)[0])
        label = "anomalous" if pred == -1 else "normal"
        distance = abs(score - float(model.offset_))
        confidence = min(round(distance * 5, 2), 1.0)
        version = "IsolationForest-v1-c0.10"
    else:
        score = -0.65 if (features["body_length"] > 200 or features["request_length"] > 150) else -0.45
        label = "anomalous" if score < -0.60 else "normal"
        confidence = 0.7 if label == "anomalous" else 0.6
        version = "heuristic-fallback"
    return {
        "anomaly_score": round(score, 4),
        "ai_label": label,
        "confidence": confidence,
        "model_version": version,
    }


def predict_http_dual(data: ClassifyInput) -> dict:
    """Runs upgraded 7-feature Isolation Forest + supervised CSIC TF-IDF classifier."""
    method_str = data.method.strip().upper() or {0: "GET", 1: "POST", 2: "PUT"}.get(
        data.method_encoded, "GET"
    )
    has_text = bool(data.url.strip() or data.body.strip())

    if not has_text:
        return predict_if({
            "request_length": data.request_length,
            "method_encoded": data.method_encoded,
            "num_parameters": data.num_parameters,
            "body_length": data.body_length,
        })

    # Unsupervised 7-feature Isolation Forest
    if if_v2_model is not None:
        lex = extract_http_lexical_features(data.url, data.body, method_str)
        x_v2 = pd.DataFrame([lex])[HTTP_IF_V2_FEATURES]
        if_pred = int(if_v2_model.predict(x_v2)[0])
        if_score = float(if_v2_model.score_samples(x_v2)[0])
        if_offset = float(if_v2_model.named_steps["iforest"].offset_)
        if_conf = min(round(abs(if_score - if_offset) * 5, 2), 1.0)
        if_version = "IF-7f"
    else:
        base_if = predict_if({
            "request_length": data.request_length,
            "method_encoded": data.method_encoded,
            "num_parameters": data.num_parameters,
            "body_length": data.body_length,
        })
        if_pred = -1 if base_if["ai_label"] == "anomalous" else 1
        if_score = base_if["anomaly_score"]
        if_conf = base_if["confidence"]
        if_version = base_if["model_version"]

    # Supervised CSIC TF-IDF classifier
    http_prob = None
    http_label = None
    if csic_clf is not None:
        req_text = f"{method_str} {clean_http_url(data.url)} {data.body}".strip()
        http_prob = round(float(csic_clf.predict_proba([req_text])[0][1]), 4)
        http_label = "attack" if http_prob >= 0.5 else "benign"

    is_anomalous = (http_label == "attack") or (if_pred == -1)
    if http_prob is not None:
        combined_conf = round(max(if_conf, http_prob if is_anomalous else (1.0 - http_prob)), 3)
        version = f"Dual-CSIC-TFIDF+{if_version}"
    else:
        combined_conf = if_conf
        version = if_version

    return {
        "anomaly_score": round(if_score, 4),
        "ai_label": "anomalous" if is_anomalous else "normal",
        "confidence": combined_conf,
        "model_version": version,
        "http_attack_prob": http_prob,
        "http_label": http_label,
    }


def _extract_lr_numeric_features(text: str) -> pd.DataFrame:
    s = str(text)
    sl = s.lower()
    su = s.upper()
    special_chars = lr_config.get("special_chars", ["'", '"', "<", ">", "--", ";", "(", ")", "="])
    keywords = lr_config.get("keywords", ["select", "union", "script", "alert", "onerror"])
    error_keywords = lr_config.get("error_keywords", ["error", "exception", "warning", "syntax"])
    features = lr_config.get(
        "features",
        [
            "payload_length",
            "special_char_count",
            "keyword_count",
            "error_keyword_presence",
            "response_size_norm",
        ],
    )
    pl = len(s)
    sc = sum(su.count(c.upper()) for c in special_chars)
    kw = sum(1 for k in keywords if k in sl)
    err_kw = 1 if any(e in sl for e in error_keywords) else 0
    size_norm = min(pl / 100.0, 10.0)
    return pd.DataFrame([[pl, sc, kw, err_kw, size_norm]], columns=features)


@app.get("/")
def root():
    return {
        "service": "VULKN AI Service",
        "status": "running",
        "version": "0.5.0",
        "models": {
            "isolation_forest": model is not None,
            "isolation_forest_v2": if_v2_model is not None,
            "csic_http_classifier": csic_clf is not None,
            "logistic_regression": lr_model is not None,
            "response_classifier": "rule-based (active)",
            "nlp_analyzer": "spacy+regex" if spacy_nlp is not None else "regex (spacy model optional)",
        },
    }


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "ai_service",
        "if_loaded": model is not None,
        "if_v2_loaded": if_v2_model is not None,
        "csic_clf_loaded": csic_clf is not None,
        "lr_loaded": lr_model is not None,
        "nlp_spacy_loaded": spacy_nlp is not None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
    }


@app.post("/classify", response_model=ClassifyResult)
def classify(data: ClassifyInput):
    result = predict_http_dual(data)
    return ClassifyResult(
        request_length=data.request_length,
        method_encoded=data.method_encoded,
        num_parameters=data.num_parameters,
        body_length=data.body_length,
        anomaly_score=result["anomaly_score"],
        ai_label=result["ai_label"],
        confidence=result["confidence"],
        model_version=result["model_version"],
        http_attack_prob=result.get("http_attack_prob"),
        http_label=result.get("http_label"),
    )


@app.post("/classify-response")
def classify_response_body(data: ResponseClassifyInput):
    result = classify_response_rules(data.response_body, data.status_code)
    return {
        "label": result["label"],
        "confidence": result["confidence"],
        "details": {
            "attack_type": result["attack_type"],
            "signals": result["signals"],
            "status_code": data.status_code,
            "body_length": len(data.response_body),
            "classifier": "rule-based-pattern-matching",
        },
    }


@app.post("/classify-payload")
def classify_payload(data: PayloadClassifyInput):
    text = data.payload or ""
    if lr_model is not None:
        try:
            is_text_pipeline = (
                lr_config.get("input_type") == "text"
                or hasattr(lr_model, "named_steps")
            )
            x_input = [text] if is_text_pipeline else _extract_lr_numeric_features(text)
            pred = int(lr_model.predict(x_input)[0])
            proba = (
                float(lr_model.predict_proba(x_input)[0][1])
                if hasattr(lr_model, "predict_proba")
                else (0.9 if pred == 1 else 0.1)
            )
            classifier_name = (
                "tfidf-logistic-regression-v2"
                if is_text_pipeline
                else "logistic-regression-v2"
            )
            return {
                "label": "attack" if pred == 1 else "benign",
                "confidence": round(proba, 3),
                "classifier": classifier_name,
            }
        except Exception as exc:
            print(f"[ai_service] LR inference error, using fallback: {exc}")

    lower = text.lower()
    matched = [tok for tok in PAYLOAD_ATTACK_TOKENS if tok in lower]
    conf = min(0.45 * len(matched), 0.95) if matched else 0.1
    return {
        "label": "attack" if matched else "benign",
        "confidence": round(conf, 3),
        "matched_tokens": matched,
        "classifier": "rule-based-payload-fallback",
    }


@app.post("/analyze-nlp")
def analyze_nlp(data: NlpAnalyzeInput):
    """Extracts DB names, file paths, stack traces, version strings, and NER entities."""
    return extract_entities(data.text)


@app.post("/severity")
def get_severity(data: SeverityInput):
    base_score = CVSS_BASE.get(data.vuln_type, 5.0)
    if data.confirmed_vulnerable and data.anomaly_score < -0.60:
        final_score = min(base_score * 1.1, 10.0)
    elif data.confirmed_vulnerable:
        final_score = base_score
    else:
        final_score = base_score * 0.7

    return {
        "vuln_type": data.vuln_type,
        "base_cvss": base_score,
        "final_score": round(final_score, 1),
        "severity": cvss_to_label(final_score),
        "ai_confirmed": data.anomaly_score < -0.60,
    }


@app.post("/score")
def score_finding_endpoint(data: ScoreInput):
    scored = score_finding(
        vuln_type=data.vuln_type,
        confidence=data.confidence,
        confirmed_vulnerable=data.confirmed_vulnerable,
        error_keywords_found=data.error_keywords_found,
    )
    return {
        "vuln_type": data.vuln_type,
        "severity": scored["severity"],
        "cvss_score": scored["cvss_score"],
        "confidence": round(data.confidence, 3),
        "reasoning": scored["reasoning"],
        "model_used": "severity-rules-v1",
    }


@app.get("/model-info")
def model_info():
    return {
        "isolation_forest": {
            "loaded": model is not None,
            "algorithm": "IsolationForest",
            "contamination": model.contamination if model else None,
            "threshold": round(float(model.offset_), 4) if model else None,
            "n_estimators": model.n_estimators if model else None,
            "endpoint": "POST /classify",
            "input": ", ".join(HTTP_IF_V1_FEATURES),
        },
        "isolation_forest_v2": {
            "loaded": if_v2_model is not None,
            "algorithm": "StandardScaler + IsolationForest (7 lexical features)",
            "endpoint": "POST /classify (when url/body provided)",
            "input": ", ".join(HTTP_IF_V2_FEATURES),
        },
        "csic_http_classifier": {
            "loaded": csic_clf is not None,
            "algorithm": "TfidfVectorizer(char_wb, 2-5) + LogisticRegression",
            "endpoint": "POST /classify (when url/body provided)",
        },
        "logistic_regression": {
            "loaded": lr_model is not None,
            "algorithm": lr_config.get("model_type", "LogisticRegression"),
            "version": lr_config.get("version"),
            "accuracy": lr_config.get("accuracy"),
            "precision": lr_config.get("precision"),
            "recall": lr_config.get("recall"),
            "endpoint": "POST /classify-payload",
            "features": lr_config.get("features"),
        },
        "response_classifier": {
            "loaded": True,
            "algorithm": "Rule-based pattern matching",
            "endpoint": "POST /classify-response",
            "pattern_counts": {
                "sql_errors": len(SQL_ERROR_PATTERNS),
                "xss_patterns": len(XSS_REFLECTION_PATTERNS),
                "auth_bypass": len(AUTH_BYPASS_PATTERNS),
                "info_leak": len(INFO_LEAK_PATTERNS),
            },
        },
        "nlp_analyzer": {
            "loaded": True,
            "spacy_loaded": spacy_nlp is not None,
            "endpoint": "POST /analyze-nlp",
        },
    }


@app.get("/threshold-info")
def threshold_info():
    threshold = float(model.offset_) if model else -0.6004
    return {
        "threshold": round(threshold, 4),
        "contamination": model.contamination if model else 0.10,
        "interpretation": {
            "score_below_threshold": "anomalous",
            "score_above_threshold": "normal",
        },
    }
