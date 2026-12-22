#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Shared multi-agent workflow state helpers."""

from copy import deepcopy
from datetime import datetime
from typing import Any, Dict, List, Optional

WORKFLOW_TEMPLATE: List[Dict[str, Any]] = [
    {
        "agent_name": "UploadAgent",
        "display_name": "上传任务",
        "status": "pending",
        "description": "接收 PCAP 文件并创建检测任务。",
    },
    {
        "agent_name": "TrafficSplitAgent",
        "display_name": "流量拆分",
        "status": "pending",
        "description": "执行端口扫描、目录扫描、流量拆分和 HTTP 事务提取。",
    },
    {
        "agent_name": "TrafficDispatchAgent",
        "display_name": "任务调度",
        "status": "pending",
        "description": "按协议会话、响应状态和攻击类型分发给不同分析 Agent。",
    },
    {
        "agent_name": "AttackDetectionAgent",
        "display_name": "攻击分类检测",
        "status": "pending",
        "description": "当前模型：SecBERT。",
    },
    {
        "agent_name": "QwenBusinessLogicAgent",
        "display_name": "业务逻辑研判",
        "status": "pending",
        "description": "调用 Qwen 对高风险代表样本进行业务逻辑研判。",
    },
    {
        "agent_name": "AlertTriageAgent",
        "display_name": "告警融合研判",
        "status": "pending",
        "description": "融合攻击分类、HTTP 响应状态、Qwen 结果生成风险判断和处置建议。",
    },
    {
        "agent_name": "RuleOptimizationAgent",
        "display_name": "防御规则生成",
        "status": "pending",
        "description": "基于研判结果生成可复制、可导出的 Suricata 防御规则。",
    },
]


def _now() -> str:
    return datetime.now().isoformat(timespec="seconds")


def default_agent_workflow() -> List[Dict[str, Any]]:
    workflow = deepcopy(WORKFLOW_TEMPLATE)
    for node in workflow:
        node.setdefault("input_summary", "")
        node.setdefault("output_summary", "")
        node.setdefault("started_at", "")
        node.setdefault("finished_at", "")
        node.setdefault("duration", 0.0)
    return workflow


def normalize_agent_workflow(workflow: Any) -> List[Dict[str, Any]]:
    if not isinstance(workflow, list):
        workflow = []

    by_name = {
        str(node.get("agent_name")): dict(node)
        for node in workflow
        if isinstance(node, dict) and node.get("agent_name")
    }
    normalized = []
    for template in default_agent_workflow():
        node = {**template, **by_name.get(template["agent_name"], {})}
        node.setdefault("status", "pending")
        node.setdefault("input_summary", "")
        node.setdefault("output_summary", "")
        node.setdefault("started_at", "")
        node.setdefault("finished_at", "")
        node.setdefault("duration", 0.0)
        normalized.append(node)
    return normalized


def update_workflow_node(
    workflow: Any,
    agent_name: str,
    status: str,
    input_summary: Optional[str] = None,
    output_summary: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> List[Dict[str, Any]]:
    nodes = normalize_agent_workflow(workflow)
    status = str(status or "pending").lower()

    for node in nodes:
        if node.get("agent_name") != agent_name:
            continue
        if node.get("status") == "completed" and status == "skipped":
            return nodes

        previous_started_at = node.get("started_at") or ""
        node["status"] = status
        if input_summary is not None:
            node["input_summary"] = str(input_summary)
        if output_summary is not None:
            node["output_summary"] = str(output_summary)
        if status == "running" and not previous_started_at:
            node["started_at"] = _now()
        if status in {"completed", "skipped", "failed"}:
            if not previous_started_at:
                node["started_at"] = _now()
            node["finished_at"] = _now()
            node["duration"] = _duration_seconds(node.get("started_at"), node.get("finished_at"))
        if extra:
            node.update(extra)
        return nodes

    return nodes


def _duration_seconds(started_at: Any, finished_at: Any) -> float:
    try:
        start = datetime.fromisoformat(str(started_at))
        end = datetime.fromisoformat(str(finished_at))
        return round((end - start).total_seconds(), 2)
    except Exception:
        return 0.0
