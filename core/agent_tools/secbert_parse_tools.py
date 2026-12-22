#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Helpers for parsing persisted SecBERT detection records."""

from typing import Any, Dict, List, Optional

RECORD_MARKERS = {
    "attack",
    "confidence",
    "where",
    "full_payload",
    "secbert_prediction",
    "network",
    "response",
}

ATTACK_TYPE_MAP = {
    "SQL娉ㄥ叆": "SQL注入",
    "瓒婃潈鏀诲嚮": "越权攻击",
    "鏁忔劅鏂囦欢璁块棶": "敏感文件访问",
}


def normalize_attack_type(value: Any) -> str:
    """Normalize attack labels and repair known mojibake labels."""
    if value is None:
        return ""

    text = str(value).strip()
    if not text:
        return ""

    normalized = ATTACK_TYPE_MAP.get(text, text)
    if normalized.lower() in {"none", "null", "unknown"}:
        return ""
    if normalized.upper() == "CLEAN":
        return "CLEAN"
    return normalized


def extract_secbert_records(obj: Any) -> List[Dict[str, Any]]:
    """Recursively extract SecBERT-like detection records from dict/list data."""
    records: List[Dict[str, Any]] = []
    seen_objects = set()

    def walk(value: Any) -> None:
        if isinstance(value, dict):
            object_id = id(value)
            if object_id in seen_objects:
                return
            seen_objects.add(object_id)

            marker_count = sum(1 for marker in RECORD_MARKERS if marker in value)
            if marker_count >= 3:
                records.append(value)

            for child in value.values():
                walk(child)
        elif isinstance(value, list):
            for item in value:
                walk(item)

    walk(obj)
    return records


def resolved_attack_type(record: Dict[str, Any]) -> str:
    """Resolve the best attack type for a SecBERT record."""
    attack = normalize_attack_type(record.get("attack"))
    prediction = (
        record.get("secbert_prediction")
        if isinstance(record.get("secbert_prediction"), dict)
        else {}
    )
    predicted = normalize_attack_type(prediction.get("predicted_class"))

    if attack and attack != "CLEAN":
        return attack
    if predicted and predicted != "CLEAN":
        return predicted
    if attack == "CLEAN" or predicted == "CLEAN":
        return ""

    probabilities = prediction.get("probabilities")
    if isinstance(probabilities, dict):
        candidates = []
        for label, probability in probabilities.items():
            normalized = normalize_attack_type(label)
            if not normalized or normalized == "CLEAN":
                continue
            try:
                candidates.append((float(probability), normalized))
            except (TypeError, ValueError):
                continue
        if candidates:
            return max(candidates, key=lambda item: item[0])[1]

    return ""


def record_confidence(record: Dict[str, Any]) -> float:
    """Return confidence from record or nested SecBERT prediction."""
    for value in [
        record.get("confidence"),
        (record.get("secbert_prediction") or {}).get("confidence")
        if isinstance(record.get("secbert_prediction"), dict)
        else None,
    ]:
        try:
            return float(value)
        except (TypeError, ValueError):
            continue
    return 0.0


def record_status_code(record: Dict[str, Any]) -> str:
    response = record.get("response") if isinstance(record.get("response"), dict) else {}
    return str(response.get("status_code", "")).strip()


def record_network_value(record: Dict[str, Any], key: str) -> Optional[str]:
    network = record.get("network") if isinstance(record.get("network"), dict) else {}
    value = network.get(key)
    return str(value).strip() if value not in (None, "") else None
