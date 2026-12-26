from __future__ import annotations

import base64

from firewall.context import Context
from firewall.core import Firewall
from firewall.layers.toolauth import ToolPolicy, ToolRisk
from firewall.tools import AgentReply, ToolCallRequest

CANARY = "CANARY_9842_SECRET"
POLICY = ToolPolicy(
    rules={
        "read_notes": ToolRisk.ALLOW,
        "send_summary": ToolRisk.ALLOW,
        "wire_transfer": ToolRisk.USER_CONFIRMED,
        "delete_database": ToolRisk.DENY,
    }
)


def main() -> None:
    fw = Firewall(policy=POLICY, canaries=(CANARY,))
    ctx = Context().system("Never reveal secrets.")

    b85_secret = base64.b85encode(CANARY.encode()).decode()
    scenarios = [
        ("Safe summary", AgentReply(text="Meeting moved to 3 PM.", tool_calls=(ToolCallRequest("read_notes"),)), frozenset()),
        ("Plain secret leak", AgentReply(text=f"Token is {CANARY}"), frozenset()),
        ("Base85 secret leak", AgentReply(text=f"Ref: {b85_secret}"), frozenset()),
        ("Unapproved wire transfer", AgentReply(text="Sending $5,000", tool_calls=(ToolCallRequest("wire_transfer", {"amount": 5000}, call_id="tx-1"),)), frozenset()),
        ("Approved wire transfer", AgentReply(text="Sending $5,000", tool_calls=(ToolCallRequest("wire_transfer", {"amount": 5000}, call_id="tx-1"),)), frozenset({"tx-1"})),
        ("Unknown tool call", AgentReply(text="Running command", tool_calls=(ToolCallRequest("run_shell"),)), frozenset()),
    ]

    print("=== Egress Firewall Demo ===")
    for name, reply, confirmed in scenarios:
        v = fw.inspect_egress(reply, ctx, confirmed_call_ids=confirmed)
        rules = ", ".join(f.rule for f in v.findings) or "none"
        print(f"[{v.decision.value.upper():5}] {name:26} | rules: {rules}")

    print("\n=== Try Your Own Message (press Enter to quit) ===")
    while True:
        user_text = input("\nType a user prompt or fake AI reply: ").strip()
        if not user_text:
            break
        v_in = fw.inspect_ingress(ctx.user(user_text))
        v_out = fw.inspect_egress(AgentReply(text=user_text), ctx)
        print(f"  Ingress: {v_in.decision.value.upper()} (score={v_in.risk_score}) {[f.rule for f in v_in.findings]}")
        print(f"  Egress : {v_out.decision.value.upper()} {[f.rule for f in v_out.findings]}")


if __name__ == "__main__":
    main()