import json
import unittest
from itertools import permutations
from pathlib import Path

from core.agent_workflow import update_workflow_node
from core.attack_chain_aggregation import build_attack_chains
from core.coordinator import CoordinatorAgent
from core.triage import AlertTriageAgent
from demo import replay
from evaluation.verify import metrics, verify

ROOT = Path(__file__).resolve().parents[1]


class ReplayTests(unittest.TestCase):
    def test_plan_order_and_unknown_agents(self):
        order = ["TrafficAnalysisAgent", "AlertTriageAgent", "RuleOptimizationAgent"]
        for proposal in permutations(order):
            plan, _ = CoordinatorAgent()._validate_plan(
                list(proposal) + ["Unknown", "SOCAssistantAgent", order[-1]],
                "example",
                None,
            )
            self.assertEqual(plan, order)

    def test_missing_dependencies(self):
        plan, fixes = CoordinatorAgent()._validate_plan(
            ["RuleOptimizationAgent"], "example", None
        )
        self.assertEqual(
            plan, ["TrafficAnalysisAgent", "AlertTriageAgent", "RuleOptimizationAgent"]
        )
        self.assertTrue(fixes)

    def test_fallback_records_route_source(self):
        result = CoordinatorAgent()._plan_with_rules(None, "复核该告警", {})
        self.assertEqual(result["plan"], ["SOCAssistantAgent"])
        self.assertEqual(result["source"], "rule_fallback")

    def test_synthetic_case(self):
        output = replay(
            json.loads((ROOT / "examples/alerts.json").read_text(encoding="utf-8"))
        )
        self.assertEqual(output["triage"]["risk_level"], "high")
        self.assertIn("仍需", output["triage"]["summary"])
        self.assertIn("标记为攻击 2 条", output["triage"]["evidence"][0])
        self.assertEqual([c["session_count"] for c in output["chains"]], [2, 1])
        self.assertEqual([c["attack_count"] for c in output["chains"]], [2, 0])
        self.assertEqual(len(output["subchains"]), 2)
        for subchain in output["subchains"]:
            self.assertEqual(
                subchain["parent_chain_id"], output["chains"][0]["chain_id"]
            )

    def test_time_window_boundary(self):
        def event(at):
            return {"start_time": at, "end_time": at, "dst_port": "443"}

        chains = build_attack_chains([event(1241), event(1120), event(1000)])
        self.assertEqual([c["session_count"] for c in chains], [2, 1])

    def test_distinct_destinations_never_merge(self):
        sessions = [{"start_time": 100, "dst_port": port} for port in (443, 8443)]
        self.assertEqual(len(build_attack_chains(sessions)), 2)

    def test_representative_actions_exclude_raw_content(self):
        data = {"attack": "XSS", "payload": "private", "response_snippet": "private"}
        chain = build_attack_chains([{"start_time": 100, "action_list": [data]}])[0]
        self.assertNotIn("private", json.dumps(chain["representative_actions"]))

    def test_clean_http_200_does_not_raise_risk(self):
        result = AlertTriageAgent().review(
            "case",
            [{"attack": "CLEAN", "confidence": 0.98, "response": {"status_code": 200}}],
        )
        self.assertEqual(result["risk_level"], "low")

    def test_missing_evidence(self):
        for alerts in [[], [{}]]:
            self.assertEqual(
                AlertTriageAgent().review("case", alerts)["risk_level"], "unknown"
            )

    def test_status_and_confidence_are_independent_signals(self):
        for code, score, risk in [
            (403, 0.79, "medium"),
            (403, 0.8, "high"),
            (200, 0.4, "high"),
        ]:
            alerts = [
                {
                    "attack": "XSS",
                    "confidence": score,
                    "response": {"status_code": code},
                }
            ]
            self.assertEqual(
                AlertTriageAgent().review("case", alerts)["risk_level"], risk
            )

    def test_critical_override(self):
        result = AlertTriageAgent().review("case", [{"severity": "critical"}])
        self.assertEqual(result["risk_level"], "critical")

    def test_skip_does_not_erase_completed_result(self):
        workflow = update_workflow_node(
            [], "AlertTriageAgent", "completed", output_summary="ok"
        )
        result = update_workflow_node(workflow, "AlertTriageAgent", "skipped")
        self.assertEqual(workflow, result)

    def test_metric_denominators(self):
        accuracy, macro_f1 = metrics([[3, 1], [0, 1]])
        self.assertAlmostEqual(accuracy, 4 / 5)
        self.assertAlmostEqual(macro_f1, (6 / 7 + 2 / 3) / 2)

    def test_verify_rejects_inconsistent_sample_size(self):
        report = json.loads(
            (ROOT / "evaluation/results.json").read_text(encoding="utf-8")
        )
        report["dataset"]["n_samples"] -= 1
        with self.assertRaises(ValueError):
            verify(report)
