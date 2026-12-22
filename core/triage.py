"""Offline projection of AlertTriageAgent's deterministic fallback."""

from typing import Any, Dict, List

from .agent_schemas import (
    RISK_CRITICAL,
    RISK_HIGH,
    RISK_LOW,
    RISK_MEDIUM,
    RISK_UNKNOWN,
    make_agent_result,
)
from .agent_tools.secbert_parse_tools import (
    extract_secbert_records,
    record_confidence,
    record_status_code,
    resolved_attack_type,
)


class AlertTriageAgent:
    def review(self, task_id: str, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Summarize existing predictions. Do not infer the outcome of an incident."""
        records = extract_secbert_records(alerts)
        hits = [r for r in records if resolved_attack_type(r)]
        strong = sum(record_confidence(r) >= 0.8 for r in hits)
        ok = sum(record_status_code(r) == "200" for r in hits)
        blocked = sum(record_status_code(r).startswith("4") for r in hits)
        risk = self._risk_level(alerts, ok, strong, len(hits))
        if not records and risk == RISK_LOW:
            risk = RISK_UNKNOWN
        return make_agent_result(
            task_id=task_id,
            agent_name="AlertTriageAgent",
            status="success",
            risk_level=risk,
            summary=self._success_judgement(ok, len(hits), blocked),
            evidence=[
                f"检测记录 {len(records)} 条，标记为攻击 {len(hits)} 条",
                f"攻击类记录中，高置信 {strong} 条，HTTP 200 有 {ok} 条，4xx 有 {blocked} 条",
            ],
            result={
                "source": "rule_fallback",
                "recommendation": self._recommendation(risk, ok, strong, "skipped"),
            },
        )

    def _risk_level(
        self,
        alerts: List[Dict[str, Any]],
        suspicious_success_count: int,
        high_confidence_attack_count: int,
        secbert_attack_count: int,
    ) -> str:
        severities = [str(alert.get("severity", "")).lower() for alert in alerts]
        if RISK_CRITICAL in severities:
            return RISK_CRITICAL
        if RISK_HIGH in severities:
            return RISK_HIGH
        if suspicious_success_count > 0:
            return RISK_HIGH
        if high_confidence_attack_count > 0:
            return RISK_HIGH
        if secbert_attack_count > 0:
            return RISK_MEDIUM
        return RISK_LOW if alerts else RISK_UNKNOWN

    def _success_judgement(
        self, suspicious_success_count: int, secbert_attack_count: int, status_4xx_count: int
    ) -> str:
        if suspicious_success_count > 0:
            return "发现部分攻击类请求返回 200，疑似存在攻击成功或资源暴露风险，但仍需结合响应体和业务日志确认。"
        if secbert_attack_count > 0 and status_4xx_count > 0:
            return "存在返回 4xx 的攻击类请求，当前无法确认攻击成功。"
        return "当前证据不足，无法判断。"

    def _recommendation(
        self,
        risk_level: str,
        suspicious_success_count: int,
        high_confidence_attack_count: int,
        qwen_status: str,
    ) -> str:
        if suspicious_success_count > 0:
            return "优先核查返回 200 的攻击请求响应体、Web 日志和业务侧访问记录，确认是否存在数据泄露或资源暴露。"
        if risk_level in {RISK_HIGH, RISK_CRITICAL} or high_confidence_attack_count > 0:
            return "建议优先核查高置信度攻击样本，结合源 IP、目标 URI 和响应状态评估阻断与规则优化策略。"
        if qwen_status == "skipped":
            return "本次未运行 Qwen，建议补充业务日志后人工复核。"
        return "建议持续观察并补充响应体、业务日志和更多流量样本。"
