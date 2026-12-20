"""Shared helper utilities for VULKN scanner modules."""

from typing import Any


def extract_form_details(form) -> dict[str, Any]:
    """Extracts action, HTTP method, and input definitions from a BeautifulSoup form."""
    action = form.attrs.get("action", "")
    method = form.attrs.get("method", "get").lower()
    inputs = []

    for input_tag in form.find_all(["input", "textarea", "select"]):
        input_type = input_tag.attrs.get("type", "text").lower()
        input_name = input_tag.attrs.get("name")
        input_value = input_tag.attrs.get("value", "")
        if input_name:
            inputs.append({
                "type": input_type,
                "name": input_name,
                "value": input_value,
            })

    return {
        "action": action,
        "method": method,
        "inputs": inputs,
    }


def dedupe_findings(details: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicates finding dicts safely without failing on unhashable values."""
    seen: set[tuple] = set()
    unique: list[dict[str, Any]] = []
    for item in details:
        key = (
            item.get("type"),
            item.get("payload_used"),
            item.get("request_url"),
            item.get("description"),
        )
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def build_snippet(text: str, limit: int = 500) -> str:
    """Truncates an HTTP response body to a clean snippet."""
    if not text:
        return ""
    return text[:limit]
