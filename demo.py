"""Replay a deliberately out-of-order plan and synthetic detection records."""

import json
from pathlib import Path

from core.agent_workflow import update_workflow_node
from core.attack_chain_aggregation import build_attack_chains, build_attack_subchains
from core.coordinator import CoordinatorAgent
from core.triage import AlertTriageAgent


def replay(example: dict) -> dict:
    planner = CoordinatorAgent()
    # Only the presence of a capture matters for dependency checks. No file is opened.
    plan, fixes = planner._validate_plan(
        example["proposal"], pcap_path="synthetic.pcap", question=None
    )
    # This fixture represents one client and one service, one event per session.
    sessions = []
    for alert in example["alerts"]:
        for record in alert["records"]:
            sessions.append(
                {
                    "session_id": f"s{len(sessions) + 1}",
                    "session_key": {
                        "src_ip": "client-A",
                        "dst_ip": "service-B",
                        "dst_port": "443",
                    },
                    "start_time": record["timestamp"],
                    "end_time": record["timestamp"],
                    "transaction_count": 1,
                    "action_list": [
                        {
                            "timestamp": record["timestamp"],
                            "attack": record["attack"],
                            "confidence": record["confidence"],
                            "status_code": record["response"]["status_code"],
                        }
                    ],
                }
            )
    chains = build_attack_chains(sessions)
    subchains = build_attack_subchains(sessions, chains)
    result = AlertTriageAgent().review("example", example["alerts"])
    workflow = update_workflow_node([], "AlertTriageAgent", "running")
    workflow = update_workflow_node(
        workflow, "AlertTriageAgent", "completed", output_summary=result["summary"]
    )
    return {
        "plan": plan,
        "fixes": fixes,
        "triage": result,
        "workflow": workflow,
        "chains": chains,
        "subchains": subchains,
    }


if __name__ == "__main__":
    sample = Path(__file__).parent / "examples/alerts.json"
    sample_data = json.loads(sample.read_text(encoding="utf-8"))
    output = replay(sample_data)
    print("提议顺序   " + " → ".join(sample_data["proposal"]))
    print("校验后     " + " → ".join(output["plan"]))
    for change in output["fixes"]:
        print("  · " + change)
    print("\n会话归并   相邻间隔阈值 120 秒")
    for i, chain in enumerate(output["chains"], 1):
        print(
            f"  · 时间组 {i} 共 {chain['session_count']} 个会话，其中攻击类记录 {chain['attack_count']} 条"
        )
    print("语义子链   " + "、".join(s["attack_family"] for s in output["subchains"]))
    triage = output["triage"]
    print(f"\n风险等级   {triage['risk_level']}  ({triage['result']['source']})")
    for item in triage["evidence"]:
        print("  · " + item)
    print("研判结论   " + triage["summary"])
    print("建议       " + triage["result"]["recommendation"])
    print("\n使用合成会话和预置检测标签，未读取网络流量或下发规则。")
