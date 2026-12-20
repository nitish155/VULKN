"""
VULKN — Reproducible ML Training Pipeline (Upgraded Dual-Layer + TF-IDF)
Outputs:
  - datasets/isolation_forest_final.joblib (4-feature legacy fallback IF)
  - datasets/isolation_forest_v2.joblib    (7-feature scaled lexical IF)
  - datasets/csic_tfidf_lr.joblib          (supervised char n-gram HTTP classifier)
  - datasets/logistic_regression_v2.joblib (supervised char n-gram payload classifier)
  - datasets/lr_v2_config.json             (metadata + metrics)
"""

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from ai_service.features import (
    HTTP_IF_V1_FEATURES,
    HTTP_IF_V2_FEATURES,
    extract_http_lexical_dataframe,
)


def train_csic_models(datasets_dir: str = "datasets") -> dict:
    csic_path = os.path.join(datasets_dir, "csic_database.csv")
    df = pd.read_csv(csic_path)
    y = df["classification"].astype(int)

    x_lex = extract_http_lexical_dataframe(df["URL"], df["content"], df["Method"])
    x_v1_all = x_lex[HTTP_IF_V1_FEATURES]
    x_v1_norm = x_v1_all[y == 0]
    x_v2_norm = x_lex[HTTP_IF_V2_FEATURES][y == 0]

    x_v1_norm.to_csv(os.path.join(datasets_dir, "X_normal_train.csv"), index=False)
    x_v1_all.to_csv(os.path.join(datasets_dir, "X_all_features.csv"), index=False)
    y.to_csv(os.path.join(datasets_dir, "y_labels.csv"), index=False)

    # 1. Legacy 4-feature Isolation Forest (backward compatibility)
    if_v1 = IsolationForest(n_estimators=100, contamination=0.10, random_state=42)
    if_v1.fit(x_v1_norm)
    v1_out = os.path.join(datasets_dir, "isolation_forest_final.joblib")
    joblib.dump(if_v1, v1_out)

    # 2. Upgraded 7-feature Scaled Isolation Forest
    if_v2 = Pipeline([
        ("scaler", StandardScaler()),
        ("iforest", IsolationForest(n_estimators=200, contamination=0.10, random_state=42)),
    ])
    if_v2.fit(x_v2_norm)
    v2_preds = (if_v2.predict(x_lex[HTTP_IF_V2_FEATURES]) == -1).astype(int)
    v2_rec = recall_score(y, v2_preds) * 100
    v2_prec = precision_score(y, v2_preds) * 100
    v2_out = os.path.join(datasets_dir, "isolation_forest_v2.joblib")
    joblib.dump(if_v2, v2_out)
    print(f"[train] Saved {v2_out} | Recall={v2_rec:.2f}% | Precision={v2_prec:.2f}%")

    # 3. Supervised CSIC HTTP Classifier (TF-IDF Char 2-5 + LogisticRegression)
    clean_urls = (
        df["URL"].astype(str).str.replace(r"\s+HTTP/\d\.\d\s*$", "", regex=True).str.strip()
    )
    http_texts = (
        df["Method"].astype(str) + " " + clean_urls + " " + df["content"].fillna("").astype(str)
    ).str.strip()

    x_tr, x_te, y_tr, y_te = train_test_split(
        http_texts, y, test_size=0.2, random_state=42, stratify=y
    )
    csic_clf = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb", ngram_range=(2, 5), max_features=40000, sublinear_tf=True
            ),
        ),
        ("clf", LogisticRegression(max_iter=1000, C=3.0, random_state=42)),
    ])
    csic_clf.fit(x_tr, y_tr)
    c_pred = csic_clf.predict(x_te)
    c_acc = accuracy_score(y_te, c_pred) * 100
    c_prec = precision_score(y_te, c_pred) * 100
    c_rec = recall_score(y_te, c_pred) * 100

    csic_out = os.path.join(datasets_dir, "csic_tfidf_lr.joblib")
    joblib.dump(csic_clf, csic_out)
    print(
        f"[train] Saved {csic_out} ({os.path.getsize(csic_out) / 1024:.1f} KB) | "
        f"Accuracy={c_acc:.2f}% | Precision={c_prec:.2f}% | Recall={c_rec:.2f}%"
    )
    return {
        "if_v2_recall": round(v2_rec, 2),
        "if_v2_precision": round(v2_prec, 2),
        "csic_accuracy": round(c_acc, 2),
        "csic_precision": round(c_prec, 2),
        "csic_recall": round(c_rec, 2),
    }


def train_payload_classifier(datasets_dir: str = "datasets") -> None:
    df_sqli = pd.read_csv(os.path.join(datasets_dir, "sqli.csv")).rename(
        columns={"Query": "payload", "Label": "label"}
    )[["payload", "label"]].copy()
    df_sqli["vuln_type"] = "SQLi"

    df_xss = pd.read_csv(os.path.join(datasets_dir, "xss.csv")).rename(
        columns={"Sentence": "payload", "Label": "label"}
    )[["payload", "label"]].copy()
    df_xss["vuln_type"] = "XSS"

    for frame in (df_sqli, df_xss):
        frame.dropna(subset=["payload"], inplace=True)

    df_sqli = df_sqli[df_sqli["payload"].astype(str).str.strip() != ""].drop_duplicates(
        subset=["payload", "label"]
    )
    df_xss = df_xss[df_xss["payload"].astype(str).str.strip() != ""].drop_duplicates(
        subset=["payload", "label"]
    )
    df_sqli["label"] = df_sqli["label"].astype(int)
    df_xss["label"] = df_xss["label"].astype(int)

    df_sqli.to_csv(os.path.join(datasets_dir, "sqli_clean.csv"), index=False)
    df_xss.to_csv(os.path.join(datasets_dir, "xss_clean.csv"), index=False)

    combined = pd.concat([df_sqli, df_xss], ignore_index=True).sample(
        frac=1, random_state=42
    ).reset_index(drop=True)

    x_tr, x_te, y_tr, y_te = train_test_split(
        combined["payload"].astype(str),
        combined["label"],
        test_size=0.2,
        random_state=42,
        stratify=combined["label"],
    )

    pipeline = Pipeline([
        (
            "tfidf",
            TfidfVectorizer(
                analyzer="char_wb", ngram_range=(2, 5), max_features=30000, sublinear_tf=True
            ),
        ),
        ("clf", LogisticRegression(max_iter=1000, C=3.0, random_state=42)),
    ])
    pipeline.fit(x_tr, y_tr)
    y_pred = pipeline.predict(x_te)

    acc = accuracy_score(y_te, y_pred) * 100
    prec = precision_score(y_te, y_pred) * 100
    rec = recall_score(y_te, y_pred) * 100

    model_path = os.path.join(datasets_dir, "logistic_regression_v2.joblib")
    config_path = os.path.join(datasets_dir, "lr_v2_config.json")
    joblib.dump(pipeline, model_path)

    config_v2 = {
        "input_type": "text",
        "features": ["char_wb ngram_range=(2,5) TF-IDF (max_features=30000)"],
        "model_type": "Pipeline(TfidfVectorizer+LogisticRegression)",
        "version": "v2-tfidf",
        "accuracy": round(acc, 2),
        "precision": round(prec, 2),
        "recall": round(rec, 2),
        "accuracy_v1_baseline": 75.0,
        "trained_on": f"SQLi({len(df_sqli)}) + XSS({len(df_xss)}) rows",
    }
    with open(config_path, "w", encoding="utf-8") as f:
        json.dump(config_v2, f, indent=2)

    print(
        f"[train] Saved {model_path} ({os.path.getsize(model_path) / 1024:.1f} KB) | "
        f"Accuracy={acc:.2f}% | Precision={prec:.2f}% | Recall={rec:.2f}%"
    )
    print(classification_report(y_te, y_pred, target_names=["Benign", "Attack"]))


if __name__ == "__main__":
    train_csic_models("datasets")
    train_payload_classifier("datasets")
