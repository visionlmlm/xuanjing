"""Offline subset of the coordinator. No provider requests or tool execution."""

from typing import Any, Dict, List, Optional


class CoordinatorAgent:
    agent_name = "CoordinatorAgent"

    # ------------------------------------------------------------------
    # 可调度 Agent 注册表：名称 -> 职责描述（同时用于 prompt 拼接与校验）
    # ------------------------------------------------------------------
    AVAILABLE_AGENTS: Dict[str, str] = {
        "TrafficAnalysisAgent": "解析 PCAP 流量，执行 Suricata 规则匹配与 SecBERT 攻击分类，产出原始检测证据",
        "AlertTriageAgent": "基于检测证据 + Skill 卡片 + RAG 知识做告警研判，输出风险等级与研判结论",
        "RuleOptimizationAgent": "基于研判结论生成/优化 Suricata 防御规则，建议仅在高风险时调度",
        "SOCAssistantAgent": "回答用户的自然语言安全问题，提供处置建议（需要用户问题输入）",
    }

    def _validate_plan(
        self,
        raw_plan: List[Any],
        pcap_path: Optional[str],
        question: Optional[str],
    ) -> tuple[List[str], List[str]]:
        """对 LLM 计划做白名单过滤 + 依赖修复，保证执行安全。

        返回 (修复后的计划, 自动修复记录)。修复记录会写入 router.auto_fixed，
        便于在前端/日志中区分"LLM 原始决策"与"系统兜底修正"。
        """
        fixes: List[str] = []
        # 1) 白名单过滤 + 去重（保持顺序）
        plan: List[str] = []
        for item in raw_plan:
            name = str(item).strip()
            if name in self.AVAILABLE_AGENTS and name not in plan:
                plan.append(name)
            elif name and name not in self.AVAILABLE_AGENTS:
                fixes.append(f"剔除未知 Agent：{name}")

        # 2) 输入约束：没有用户问题却排了 SOCAssistantAgent → 移除
        if "SOCAssistantAgent" in plan and not question:
            plan.remove("SOCAssistantAgent")
            fixes.append("移除 SOCAssistantAgent（无用户问题）")

        # 3) 依赖修复：有 PCAP 时必须先流量分析再研判
        if pcap_path:
            if "TrafficAnalysisAgent" not in plan:
                plan.insert(0, "TrafficAnalysisAgent")
                fixes.append("补充 TrafficAnalysisAgent（携带 PCAP 必须分析流量）")
            if "AlertTriageAgent" not in plan:
                idx = plan.index("TrafficAnalysisAgent") + 1
                plan.insert(idx, "AlertTriageAgent")
                fixes.append("补充 AlertTriageAgent（流量分析后必须研判）")
            # 顺序保证：TrafficAnalysisAgent 在 AlertTriageAgent 之前
            ti, ai = plan.index("TrafficAnalysisAgent"), plan.index("AlertTriageAgent")
            if ti > ai:
                plan[ti], plan[ai] = plan[ai], plan[ti]
                fixes.append("交换顺序：TrafficAnalysisAgent 必须先于 AlertTriageAgent")

        # 4) 依赖修复：RuleOptimizationAgent 必须排在 AlertTriageAgent 之后
        if "RuleOptimizationAgent" in plan:
            if "AlertTriageAgent" not in plan:
                plan.insert(plan.index("RuleOptimizationAgent"), "AlertTriageAgent")
                fixes.append("补充 AlertTriageAgent（规则优化依赖研判结论）")
            ri, ai = plan.index("RuleOptimizationAgent"), plan.index("AlertTriageAgent")
            if ri < ai:
                plan.remove("RuleOptimizationAgent")
                plan.append("RuleOptimizationAgent")
                fixes.append("调序：RuleOptimizationAgent 移到 AlertTriageAgent 之后")

        return plan, fixes

    # ==================================================================
    # 规则降级路由（保留原有确定性逻辑，仅作为 LLM 不可用时的兜底）
    # ==================================================================
    def _plan_with_rules(
        self,
        pcap_path: Optional[str],
        question: Optional[str],
        context: Dict[str, Any],
    ) -> Dict[str, Any]:
        """确定性规则路由：与旧版 if-else 行为一致，但显式标注降级来源。"""
        plan: List[str] = []
        reasons: List[str] = []

        if question:
            plan.append("SOCAssistantAgent")
            reasons.append("存在用户问题")
        if pcap_path:
            plan += ["TrafficAnalysisAgent", "AlertTriageAgent"]
            reasons.append("携带 PCAP，执行流量分析+研判")
        elif not question:
            plan.append("AlertTriageAgent")
            reasons.append("无新输入，复核已有上下文")

        # 完整版高风险时由执行器在研判后追加 RuleOptimizationAgent，
        # 动态追加（见 run() 中的执行期决策），与旧版行为保持一致

        return {
            "plan": plan,
            "source": "rule_fallback",
            "model": "",
            "reason": "LLM 路由不可用，规则降级：" + "；".join(reasons),
            "raw_decision": {},
            "auto_fixed": [],
        }
