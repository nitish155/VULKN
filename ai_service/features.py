"""Shared HTTP lexical feature extraction for training and live AI inference."""

import re
import pandas as pd

HTTP_IF_V1_FEATURES = ["request_length", "method_encoded", "num_parameters", "body_length"]
HTTP_IF_V2_FEATURES = [
    "request_length",
    "method_encoded",
    "num_parameters",
    "body_length",
    "pct_encoded",
    "special_chars",
    "non_alnum_ratio",
]

_PCT_ENC_RE = re.compile(r"%[0-9a-fA-F]{2}")
_SPECIAL_RE = re.compile(r"['\"<>;~`]|\.\.")


def clean_http_url(url: str) -> str:
    return re.sub(r"\s+HTTP/\d\.\d\s*$", "", str(url or "")).strip()


def count_url_params(url: str) -> int:
    url_str = str(url or "")
    if "?" not in url_str:
        return 0
    query_part = clean_http_url(url_str.split("?", 1)[1])
    return len([p for p in query_part.split("&") if p]) if query_part else 0


def encode_http_method(method: str) -> int:
    mapping = {"GET": 0, "POST": 1, "PUT": 2}
    return mapping.get(str(method or "GET").upper(), 3)


def extract_http_lexical_features(url: str, body: str = "", method: str = "GET") -> dict:
    """Computes the 7 HTTP request features used by Isolation Forest v2."""
    cleaned = clean_http_url(url)
    body_str = str(body or "")
    full = f"{cleaned} {body_str}".strip()
    non_alnum = sum(1 for ch in full if not ch.isalnum())
    return {
        "request_length": len(cleaned),
        "method_encoded": encode_http_method(method),
        "num_parameters": count_url_params(cleaned),
        "body_length": len(body_str),
        "pct_encoded": len(_PCT_ENC_RE.findall(full)),
        "special_chars": len(_SPECIAL_RE.findall(full)),
        "non_alnum_ratio": non_alnum / max(len(full), 1),
    }


def extract_http_lexical_dataframe(
    urls: pd.Series, bodies: pd.Series, methods: pd.Series
) -> pd.DataFrame:
    """Vectorized extraction of the 7 HTTP request features for CSIC training."""
    cleaned_urls = urls.astype(str).str.replace(r"\s+HTTP/\d\.\d\s*$", "", regex=True).str.strip()
    clean_bodies = bodies.fillna("").astype(str)
    full = cleaned_urls + " " + clean_bodies

    return pd.DataFrame({
        "request_length": cleaned_urls.str.len(),
        "method_encoded": methods.map({"GET": 0, "POST": 1, "PUT": 2}).fillna(3).astype(int),
        "num_parameters": cleaned_urls.apply(count_url_params),
        "body_length": clean_bodies.str.len(),
        "pct_encoded": full.str.count(r"%[0-9a-fA-F]{2}"),
        "special_chars": full.str.count(r"['\"<>;~`]|\.\."),
        "non_alnum_ratio": full.apply(lambda s: sum(1 for c in s if not c.isalnum()) / max(len(s), 1)),
    })
