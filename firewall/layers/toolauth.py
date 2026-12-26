from __future__ import annotations

from dataclasses import dataclass
from enum import Enum

from firewall.tools import Finding, ToolCallRequest


class ToolRisk(str, Enum):
    ALLOW = "allow"                    # Safe read-only action
    USER_CONFIRMED = "user_confirmed"  # Requires human approval from the host app
    DENY = "deny"                      # Never allowed


@dataclass(frozen=True)
class ToolPolicy:
    rules: dict[str, ToolRisk]

    def risk_for(self, tool_name: str) -> ToolRisk:
        return self.rules.get(tool_name, ToolRisk.DENY)


def authorize_tool_calls(
    tool_calls: tuple[ToolCallRequest, ...],
    policy: ToolPolicy,
    confirmed_call_ids: frozenset[str] = frozenset(),
) -> list[Finding]:
    """Block unknown, forbidden, or unapproved AI tool calls."""
    findings: list[Finding] = []

    for call in tool_calls:
        if call.name not in policy.rules:
            findings.append(
                Finding(
                    rule="tool-unknown",
                    detail=f"Blocked unknown tool '{call.name}'.",
                )
            )
            continue

        risk = policy.risk_for(call.name)
        if risk == ToolRisk.DENY:
            findings.append(
                Finding(
                    rule="tool-denied",
                    detail=f"Tool '{call.name}' is blocked by policy.",
                )
            )
        elif risk == ToolRisk.USER_CONFIRMED:
            if not call.call_id or call.call_id not in confirmed_call_ids:
                findings.append(
                    Finding(
                        rule="tool-unconfirmed",
                        detail=f"Tool '{call.name}' needs human approval before running.",
                    )
                )

    return findings