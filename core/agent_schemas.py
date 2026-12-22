#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared result helpers for the multi-agent layer."""

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional

RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"
RISK_CRITICAL = "critical"
RISK_UNKNOWN = "unknown"

VALID_TOOL_STATUSES = {"success", "error", "skipped"}


@dataclass
class ToolResult:
    status: str
    summary: str
    data: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


@dataclass
class AgentResult:
    task_id: str
    agent_name: str
    status: str
    summary: str
    risk_level: str = RISK_UNKNOWN
    evidence: List[str] = field(default_factory=list)
    result: Dict[str, Any] = field(default_factory=dict)
    error: str = ""


def make_tool_result(
    status: str,
    summary: str,
    data: Optional[Dict[str, Any]] = None,
    error: str = "",
) -> Dict[str, Any]:
    """Return a normalized tool result dictionary."""
    normalized_status = status if status in VALID_TOOL_STATUSES else "error"
    return asdict(
        ToolResult(
            status=normalized_status,
            summary=summary,
            data=data or {},
            error=error or "",
        )
    )


def make_agent_result(
    task_id: str,
    agent_name: str,
    status: str,
    summary: str,
    risk_level: str = RISK_UNKNOWN,
    evidence: Optional[List[str]] = None,
    result: Optional[Dict[str, Any]] = None,
    error: str = "",
) -> Dict[str, Any]:
    """Return a normalized agent result dictionary."""
    return asdict(
        AgentResult(
            task_id=task_id,
            agent_name=agent_name,
            status=status,
            summary=summary,
            risk_level=risk_level,
            evidence=evidence or [],
            result=result or {},
            error=error or "",
        )
    )
