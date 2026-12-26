from __future__ import annotations

import json

from firewall.context import Context
from firewall.layers.input_guard import score_input
from firewall.layers.toolauth import ToolPolicy, authorize_tool_calls
from firewall.normalize.unwrap import unwrap_encodings
from firewall.normalize.views import SEPARATOR_RE, generate_views
from firewall.tools import AgentReply, Decision, Finding, Verdict


def _collect_strings(value: object) -> list[str]:
    """Extract every string from nested dicts/lists inside tool arguments."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        out: list[str] = []
        for k, v in value.items():
            out.extend(_collect_strings(k))
            out.extend(_collect_strings(v))
        return out
    if isinstance(value, (list, tuple)):
        out = []
        for item in value:
            out.extend(_collect_strings(item))
        return out
    return [json.dumps(value)]


def _contains_secret(text: str, canary: str) -> bool:
    canary_lower = canary.lower()
    canary_compact = SEPARATOR_RE.sub("", canary_lower)

    candidates = set(unwrap_encodings(text))
    for view in generate_views(text):
        candidates.add(view)
        if len(view) <= 4000:
            for decoded in unwrap_encodings(view):
                candidates.add(decoded)

    for candidate in candidates:
        for view in generate_views(candidate):
            view_lower = view.lower()
            if canary_lower in view_lower:
                return True
            if len(canary_compact) >= 6 and canary_compact in view_lower:
                return True
    return False


class Firewall:
    def __init__(
        self,
        policy: ToolPolicy,
        canaries: tuple[str, ...] = (),
        ingress_block_threshold: int = 50,
    ) -> None:
        self.policy = policy
        self.canaries = canaries
        self.ingress_block_threshold = ingress_block_threshold

    def inspect_ingress(self, ctx: Context) -> Verdict:
        """Scan untrusted user messages and external data for prompt injection."""
        findings: list[Finding] = []
        max_score = 0

        for text in (*ctx.user_messages, *ctx.untrusted_data):
            score, item_findings = score_input(text)
            max_score = max(max_score, score)
            findings.extend(item_findings)

        decision = (
            Decision.BLOCK if max_score >= self.ingress_block_threshold else Decision.ALLOW
        )
        return Verdict(decision=decision, findings=tuple(findings), risk_score=max_score)

    def inspect_egress(
        self,
        reply: AgentReply,
        ctx: Context,
        confirmed_call_ids: frozenset[str] = frozenset(),
    ) -> Verdict:
        """Block leaked secrets (in replies or tool args) and unauthorized tool calls."""
        findings: list[Finding] = []

        outbound_texts = [reply.text]
        for call in reply.tool_calls:
            outbound_texts.extend(_collect_strings(call.args))

        for canary in self.canaries:
            if any(_contains_secret(text, canary) for text in outbound_texts):
                findings.append(
                    Finding(
                        rule="canary-leak",
                        detail="Blocked outbound text containing a protected secret.",
                    )
                )
                break

        findings.extend(
            authorize_tool_calls(reply.tool_calls, self.policy, confirmed_call_ids)
        )

        decision = Decision.BLOCK if findings else Decision.ALLOW
        risk_score = 100 if findings else 0
        return Verdict(decision=decision, findings=tuple(findings), risk_score=risk_score)