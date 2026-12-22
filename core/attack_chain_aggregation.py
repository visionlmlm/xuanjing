#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Aggregate five-dimensional sessions into attack chains and semantic subchains."""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from datetime import datetime
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import unquote, urlparse

CHAIN_GAP_SECONDS = 120
HIGH_CONFIDENCE_THRESHOLD = 0.80
MAX_REPRESENTATIVE_ACTIONS = 8

LABEL_SQLI = "\u0053\u0051\u004c\u6ce8\u5165"
LABEL_FILE = "\u6587\u4ef6\u8bfb\u53d6\u4e0e\u654f\u611f\u8def\u5f84\u63a2\u6d4b"
LABEL_RCE = "\u8fdc\u7a0b\u4ee3\u7801\u6267\u884c"
LABEL_XXE = "\u0058\u004d\u004c\u5b9e\u4f53\u653b\u51fb"
LABEL_XSS = "\u8de8\u7ad9\u811a\u672c\u653b\u51fb"
LABEL_SSRF = "\u670d\u52a1\u7aef\u8bf7\u6c42\u4f2a\u9020"
LABEL_AUTH = "\u8d8a\u6743\u8bbf\u95ee"
LABEL_MIXED = "\u6df7\u5408\u6f0f\u6d1e\u626b\u63cf\u94fe"
LABEL_SQL_CHAIN = "\u0053\u0051\u004c\u6ce8\u5165\u653b\u51fb\u94fe"
LABEL_FILE_CHAIN = "\u6587\u4ef6\u5305\u542b/\u6587\u4ef6\u8bfb\u53d6\u94fe"
LABEL_SENSITIVE_CHAIN = "\u654f\u611f\u8def\u5f84\u63a2\u6d4b\u94fe"
LABEL_ADMIN_CHAIN = "\u540e\u53f0\u7ba1\u7406\u8def\u5f84\u63a2\u6d4b\u94fe"
LABEL_ACCESS_CHAIN = "\u8bbf\u95ee\u6d3b\u52a8\u94fe"

CLEAN_ATTACK_LABELS = {"", "clean", "normal", "none", "null", "benign", "safe"}

HIGH_RISK_FAMILIES = {
    LABEL_SQLI,
    LABEL_FILE,
    LABEL_RCE,
    LABEL_XXE,
    LABEL_SSRF,
}

ATTACK_SEVERITY = {
    LABEL_RCE: 30,
    LABEL_SSRF: 26,
    LABEL_XXE: 24,
    "Deserialization": 24,
    LABEL_SQLI: 22,
    LABEL_FILE: 20,
    "SensitiveAccess": 18,
    "SSTI": 18,
    LABEL_AUTH: 16,
    LABEL_XSS: 14,
    "OpenRedirect": 10,
}

SENSITIVE_PATH_MARKERS = (
    "/etc/passwd",
    "/shadow",
    ".env",
    "config",
    "backup",
    ".bak",
    ".git",
    "web-inf",
)

ADMIN_PATH_MARKERS = (
    "admin",
    "administrator",
    "manage",
    "manager",
    "login",
    "wp-admin",
    "phpmyadmin",
    "console",
)


def build_attack_chains(
    cleaned_user_sessions: Iterable[Dict[str, Any]],
    gap_seconds: int = CHAIN_GAP_SECONDS,
) -> List[Dict[str, Any]]:
    """Build overview chains grouped by src_ip, dst_ip, dst_port and time window."""
    sessions = [s for s in cleaned_user_sessions if isinstance(s, dict)]
    grouped: Dict[Tuple[str, str, str], List[Dict[str, Any]]] = defaultdict(list)

    for session in sessions:
        grouped[_chain_key(session)].append(session)

    chains: List[Dict[str, Any]] = []
    for key, key_sessions in grouped.items():
        key_sessions.sort(
            key=lambda item: (_session_start_epoch(item), item.get("session_id", ""))
        )
        current: List[Dict[str, Any]] = []
        previous_start: Optional[float] = None
        previous_end: Optional[float] = None

        for session in key_sessions:
            start_epoch = _session_start_epoch(session)
            end_epoch = _session_end_epoch(session)
            if current and previous_start is not None and previous_end is not None:
                adjacent_gap = min(
                    abs(start_epoch - previous_start), abs(start_epoch - previous_end)
                )
                if adjacent_gap > gap_seconds:
                    chains.append(_build_chain(key, current, len(chains) + 1))
                    current = []
            current.append(session)
            previous_start = start_epoch
            previous_end = end_epoch

        if current:
            chains.append(_build_chain(key, current, len(chains) + 1))

    chains.sort(
        key=lambda chain: (chain.get("_start_epoch", 0), chain.get("chain_id", ""))
    )
    for chain in chains:
        chain.pop("_start_epoch", None)
    return chains


def build_attack_subchains(
    cleaned_user_sessions: Iterable[Dict[str, Any]],
    parent_chains: Optional[Iterable[Dict[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Build semantic subchains grouped by endpoint, attack family and technique."""
    sessions = [s for s in cleaned_user_sessions if isinstance(s, dict)]
    parents = [p for p in (parent_chains or []) if isinstance(p, dict)]
    groups: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}

    for session in sessions:
        key = _chain_key(session)
        session_id = str(session.get("session_id") or "")
        for action in session.get("action_list") or []:
            if not isinstance(action, dict):
                continue
            attack_family = _attack_family(
                action.get("attack") or action.get("vulnerability")
            )
            if _is_clean_family(attack_family):
                continue
            technique_group = _technique_group(attack_family, action)
            group_key = key + (attack_family, technique_group)
            group = groups.setdefault(
                group_key,
                {
                    "key": key,
                    "attack_family": attack_family,
                    "technique_group": technique_group,
                    "sessions": set(),
                    "actions": [],
                },
            )
            copied = dict(action)
            copied["session_id"] = session_id
            copied["_session_start"] = _session_start_epoch(session)
            copied["_session_end"] = _session_end_epoch(session)
            group["sessions"].add(session_id)
            group["actions"].append(copied)

    subchains: List[Dict[str, Any]] = []
    for group in groups.values():
        subchains.append(_build_subchain(group, parents, len(subchains) + 1))

    subchains.sort(
        key=lambda item: (
            item.get("_start_epoch", 0),
            -item.get("risk_score", 0),
            item.get("subchain_id", ""),
        )
    )
    for subchain in subchains:
        subchain.pop("_start_epoch", None)
    return subchains


def _build_chain(
    key: Tuple[str, str, str], sessions: List[Dict[str, Any]], ordinal: int
) -> Dict[str, Any]:
    src_ip, dst_ip, dst_port = key
    start_epoch = min(_session_start_epoch(session) for session in sessions)
    end_epoch = max(_session_end_epoch(session) for session in sessions)
    actions = _flatten_actions(sessions)
    attack_types = _attack_type_counts(actions)
    status_codes = _status_code_counts(actions)
    target_paths = _target_paths(actions)
    attack_count = sum(attack_types.values())
    high_conf_count = _high_confidence_attack_count(actions)
    suspected_success_count = sum(
        1 for action in actions if _truthy(action.get("success"))
    )
    success_200_count = sum(
        1 for action in actions if str(action.get("status_code") or "") == "200"
    )

    return {
        "chain_id": _chain_id(key, start_epoch, ordinal),
        "chain_key": {"src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port},
        "start_time": _format_chain_time(start_epoch, sessions, "start_time"),
        "end_time": _format_chain_time(end_epoch, sessions, "end_time"),
        "session_count": len(sessions),
        "transaction_count": sum(
            _int_value(session.get("transaction_count")) for session in sessions
        ),
        "attack_count": attack_count,
        "high_confidence_attack_count": high_conf_count,
        "suspected_success_count": suspected_success_count,
        "attack_types": dict(attack_types),
        "status_code_distribution": dict(status_codes),
        "target_paths": target_paths,
        "representative_actions": _representative_actions(actions),
        "chain_type": _classify_chain(attack_types, target_paths),
        "risk_score": _risk_score(
            attack_types=attack_types,
            attack_count=attack_count,
            high_confidence_attack_count=high_conf_count,
            suspected_success_count=suspected_success_count,
            http_200_count=success_200_count,
        ),
        "_start_epoch": start_epoch,
    }


def _build_subchain(
    group: Dict[str, Any], parents: List[Dict[str, Any]], ordinal: int
) -> Dict[str, Any]:
    key = group["key"]
    src_ip, dst_ip, dst_port = key
    actions = list(group["actions"])
    start_epoch = min(_action_epoch(action, "_session_start") for action in actions)
    end_epoch = max(_action_epoch(action, "_session_end") for action in actions)
    attack_types = _attack_type_counts(actions)
    status_codes = _status_code_counts(actions)
    target_paths = _target_paths(actions)
    attack_count = sum(attack_types.values())
    high_conf_count = _high_confidence_attack_count(actions)
    suspected_success_count = sum(
        1 for action in actions if _truthy(action.get("success"))
    )
    success_200_count = sum(
        1 for action in actions if str(action.get("status_code") or "") == "200"
    )
    risk = _risk_score(
        attack_types,
        attack_count,
        high_conf_count,
        suspected_success_count,
        success_200_count,
    )

    return {
        "subchain_id": _subchain_id(
            key, group["attack_family"], group["technique_group"], start_epoch, ordinal
        ),
        "parent_chain_id": _parent_chain_id(key, start_epoch, end_epoch, parents),
        "chain_key": {"src_ip": src_ip, "dst_ip": dst_ip, "dst_port": dst_port},
        "attack_family": group["attack_family"],
        "technique_group": group["technique_group"],
        "start_time": _format_epoch(start_epoch),
        "end_time": _format_epoch(end_epoch),
        "session_count": len(group["sessions"]),
        "transaction_count": len(actions),
        "attack_count": attack_count,
        "high_confidence_attack_count": high_conf_count,
        "suspected_success_count": suspected_success_count,
        "status_code_distribution": dict(status_codes),
        "target_paths": target_paths,
        "representative_actions": _representative_actions(actions),
        "risk_score": risk,
        "summary": _subchain_summary(
            group["attack_family"],
            group["technique_group"],
            attack_count,
            len(group["sessions"]),
            risk,
        ),
        "_start_epoch": start_epoch,
    }


def _flatten_actions(sessions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    actions: List[Dict[str, Any]] = []
    for session in sessions:
        session_id = session.get("session_id", "")
        for index, action in enumerate(session.get("action_list") or []):
            if not isinstance(action, dict):
                continue
            copied = dict(action)
            copied["session_id"] = session_id
            copied["_source_order"] = len(actions) + index
            actions.append(copied)
    return actions


def _representative_actions(actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    ranked = sorted(actions, key=_representative_score, reverse=True)
    selected = []
    for action in ranked[:MAX_REPRESENTATIVE_ACTIONS]:
        selected.append(
            {
                "timestamp": str(action.get("timestamp") or ""),
                "session_id": action.get("session_id", ""),
                "method": str(action.get("method") or ""),
                # Public replay retains the event labels, without raw traffic or response text.
                "status_code": str(action.get("status_code") or ""),
                "attack": str(action.get("attack") or "CLEAN"),
                "attack_family": _attack_family(
                    action.get("attack") or action.get("vulnerability")
                ),
                "technique_group": _technique_group(
                    _attack_family(action.get("attack") or action.get("vulnerability")),
                    action,
                ),
                "vulnerability": action.get("vulnerability", "None"),
                "confidence": action.get("confidence", 0.0),
                "success": bool(action.get("success", False)),
            }
        )
    return selected


def _representative_score(action: Dict[str, Any]) -> float:
    family = _attack_family(action.get("attack") or action.get("vulnerability"))
    confidence = _float_value(action.get("confidence"))
    score = confidence * 20
    if not _is_clean_family(family):
        score += 30
    if _truthy(action.get("success")):
        score += 35
    if str(action.get("status_code") or "") == "200":
        score += 20
    if confidence >= HIGH_CONFIDENCE_THRESHOLD:
        score += 25
    if family in HIGH_RISK_FAMILIES:
        score += 20
    score += ATTACK_SEVERITY.get(family, 0)
    score += _technique_signal_score(action)
    return score


def _risk_score(
    attack_types: Counter,
    attack_count: int,
    high_confidence_attack_count: int,
    suspected_success_count: int,
    http_200_count: int,
) -> int:
    score = 0
    score += min(attack_count * 4, 30)
    score += min(high_confidence_attack_count * 8, 24)
    score += min(suspected_success_count * 12, 24)
    score += min(http_200_count * 3, 12)
    for attack_type, count in attack_types.items():
        score += min(ATTACK_SEVERITY.get(attack_type, 8), 30)
        if count > 1:
            score += min((count - 1) * 2, 8)
    return max(0, min(100, int(score)))


def _classify_chain(attack_types: Counter, target_paths: List[str]) -> str:
    families = set(attack_types.keys())
    path_text = " ".join(target_paths).lower()
    if len(families) > 1:
        return LABEL_MIXED
    if LABEL_SQLI in families:
        return LABEL_SQL_CHAIN
    if LABEL_FILE in families or any(
        marker in path_text for marker in ("/etc/passwd", "../", "..%2f")
    ):
        return LABEL_FILE_CHAIN
    if "SensitiveAccess" in families or any(
        marker in path_text for marker in SENSITIVE_PATH_MARKERS
    ):
        return LABEL_SENSITIVE_CHAIN
    if any(marker in path_text for marker in ADMIN_PATH_MARKERS):
        return LABEL_ADMIN_CHAIN
    if families:
        return f"{next(iter(families))}\u653b\u51fb\u94fe"
    return LABEL_ACCESS_CHAIN


def _attack_type_counts(actions: List[Dict[str, Any]]) -> Counter:
    counter = Counter()
    for action in actions:
        family = _attack_family(action.get("attack") or action.get("vulnerability"))
        if not _is_clean_family(family):
            counter[family] += 1
    return counter


def _attack_family(value: Any) -> str:
    text = str(value or "").strip()
    lower = text.lower()
    if lower in CLEAN_ATTACK_LABELS:
        return "CLEAN"
    if "sql" in lower or "\u6ce8" in text or "\u05e2" in text:
        return LABEL_SQLI
    if (
        "lfi" in lower
        or "rfi" in lower
        or "file" in lower
        or "\u6587\u4ef6" in text
        or "\ufffd\ufffd\ufffd\ufffd" in text
    ):
        return LABEL_FILE
    if "sensitive" in lower or "\u654f\u611f" in text:
        return LABEL_FILE
    if "rce" in lower or "command" in lower or "exec" in lower:
        return LABEL_RCE
    if "xxe" in lower or "xml" in lower:
        return LABEL_XXE
    if "xss" in lower or "script" in lower:
        return LABEL_XSS
    if "ssrf" in lower:
        return LABEL_SSRF
    if "unauthorized" in lower or "\u8d8a\u6743" in text:
        return LABEL_AUTH
    return text


def _technique_group(attack_family: str, action: Dict[str, Any]) -> str:
    text = _action_text(action)
    if attack_family == LABEL_SQLI:
        if (
            "sleep(" in text
            or "benchmark(" in text
            or "waitfor" in text
            or "pg_sleep" in text
        ):
            return "time_based"
        if "union" in text or "select" in text:
            return "union_based"
        if any(
            token in text
            for token in (
                "extractvalue",
                "updatexml",
                "sql syntax",
                "mysql",
                "ora-",
                "postgres",
            )
        ):
            return "error_based"
        if any(
            token in text
            for token in (
                " or ",
                " and ",
                "%20or%20",
                "%20and%20",
                "1=1",
                "1%3d1",
                "true",
                "false",
            )
        ):
            return "boolean_based"
        return "generic_sqli"
    if attack_family == LABEL_FILE:
        if "../" in text or "..%2f" in text or "%2e%2e" in text:
            return "path_traversal"
        if any(marker in text for marker in ADMIN_PATH_MARKERS):
            return "sensitive_admin_path"
        if any(
            token in text
            for token in (
                "include",
                "file=",
                "path=",
                "template=",
                "readme.txt",
                ".php",
                ".jsp",
            )
        ):
            return "file_include"
        return "generic_file_probe"
    return "generic"


def _technique_signal_score(action: Dict[str, Any]) -> int:
    family = _attack_family(action.get("attack") or action.get("vulnerability"))
    technique = _technique_group(family, action)
    if technique in {
        "union_based",
        "time_based",
        "error_based",
        "path_traversal",
        "file_include",
    }:
        return 18
    if technique in {"boolean_based", "sensitive_admin_path"}:
        return 12
    return 4 if not _is_clean_family(family) else 0


def _status_code_counts(actions: List[Dict[str, Any]]) -> Counter:
    counter = Counter()
    for action in actions:
        status_code = str(action.get("status_code") or "")
        if status_code:
            counter[status_code] += 1
    return counter


def _target_paths(actions: List[Dict[str, Any]], limit: int = 30) -> List[str]:
    paths: List[str] = []
    seen = set()
    for action in actions:
        path = _path_from_url(str(action.get("url") or ""))
        if path and path not in seen:
            seen.add(path)
            paths.append(path)
        if len(paths) >= limit:
            break
    return paths


def _path_from_url(url: str) -> str:
    if not url:
        return ""
    try:
        parsed = urlparse(url)
        if parsed.path:
            return parsed.path
    except ValueError:
        pass
    if url.startswith("/"):
        return url.split("?", 1)[0]
    return url.split("?", 1)[0]


def _action_text(action: Dict[str, Any]) -> str:
    parts = [
        str(action.get("url") or ""),
        str(action.get("payload") or ""),
        str(action.get("response_snippet") or ""),
    ]
    return unquote(" ".join(parts)).lower()


def _chain_key(session: Dict[str, Any]) -> Tuple[str, str, str]:
    session_key = (
        session.get("session_key")
        if isinstance(session.get("session_key"), dict)
        else {}
    )
    src_ip = str(session.get("src_ip") or session_key.get("src_ip") or "")
    dst_ip = str(session.get("dst_ip") or session_key.get("dst_ip") or "")
    dst_port = str(session.get("dst_port") or session_key.get("dst_port") or "")
    return (src_ip, dst_ip, dst_port)


def _session_start_epoch(session: Dict[str, Any]) -> float:
    value = _timestamp_to_epoch(session.get("start_time"))
    if value is not None:
        return value
    for action in session.get("action_list") or []:
        if isinstance(action, dict):
            value = _timestamp_to_epoch(action.get("timestamp"))
            if value is not None:
                return value
    return 0.0


def _session_end_epoch(session: Dict[str, Any]) -> float:
    value = _timestamp_to_epoch(session.get("end_time"))
    if value is not None:
        return value
    for action in reversed(list(session.get("action_list") or [])):
        if isinstance(action, dict):
            value = _timestamp_to_epoch(action.get("timestamp"))
            if value is not None:
                return value
    return _session_start_epoch(session)


def _action_epoch(action: Dict[str, Any], fallback_field: str) -> float:
    value = _timestamp_to_epoch(action.get("timestamp"))
    if value is not None:
        return value
    return _float_value(action.get(fallback_field))


def _format_chain_time(epoch: float, sessions: List[Dict[str, Any]], field: str) -> str:
    for session in sessions:
        if _timestamp_to_epoch(session.get(field)) == epoch:
            return str(session.get(field) or "")
    return _format_epoch(epoch)


def _format_epoch(epoch: float) -> str:
    if epoch > 1000000000:
        return f"{epoch:.9f}".rstrip("0").rstrip(".")
    return datetime.fromtimestamp(epoch).isoformat()


def _timestamp_to_epoch(value: Any) -> Optional[float]:
    if value in (None, ""):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        pass
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(text).timestamp()
    except ValueError:
        return None


def _chain_id(key: Tuple[str, str, str], start_epoch: float, ordinal: int) -> str:
    material = "|".join(key + (str(int(start_epoch)), str(ordinal)))
    digest = hashlib.sha1(material.encode("utf-8")).hexdigest()[:12]
    return f"chain_{ordinal}_{digest}"


def _subchain_id(
    key: Tuple[str, str, str],
    family: str,
    technique: str,
    start_epoch: float,
    ordinal: int,
) -> str:
    material = "|".join(key + (family, technique, str(int(start_epoch)), str(ordinal)))
    digest = hashlib.sha1(material.encode("utf-8")).hexdigest()[:12]
    return f"subchain_{ordinal}_{digest}"


def _parent_chain_id(
    key: Tuple[str, str, str],
    start_epoch: float,
    end_epoch: float,
    parents: List[Dict[str, Any]],
) -> str:
    for parent in parents:
        parent_key = (
            parent.get("chain_key") if isinstance(parent.get("chain_key"), dict) else {}
        )
        candidate = (
            str(parent_key.get("src_ip") or ""),
            str(parent_key.get("dst_ip") or ""),
            str(parent_key.get("dst_port") or ""),
        )
        if candidate != key:
            continue
        parent_start = _timestamp_to_epoch(parent.get("start_time"))
        parent_end = _timestamp_to_epoch(parent.get("end_time"))
        if parent_start is None or parent_end is None:
            continue
        if (
            parent_start <= start_epoch <= parent_end
            or parent_start <= end_epoch <= parent_end
        ):
            return str(parent.get("chain_id") or "")
    return ""


def _subchain_summary(
    family: str, technique: str, attack_count: int, session_count: int, risk_score: int
) -> str:
    return f"{family}/{technique}: {attack_count} attacks across {session_count} sessions, risk_score={risk_score}"


def _high_confidence_attack_count(actions: List[Dict[str, Any]]) -> int:
    return sum(
        1
        for action in actions
        if not _is_clean_family(
            _attack_family(action.get("attack") or action.get("vulnerability"))
        )
        and _float_value(action.get("confidence")) >= HIGH_CONFIDENCE_THRESHOLD
    )


def _is_clean_family(family: str) -> bool:
    return str(family or "").strip().lower() in CLEAN_ATTACK_LABELS or family == "CLEAN"


def _int_value(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


def _float_value(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {
        "1",
        "true",
        "yes",
        "y",
        "\u7591\u4f3c\u6210\u529f",
    }
