from __future__ import annotations

import math
import re
from collections import Counter

from firewall.tools import Finding

SUSPICIOUS_PATTERNS: list[tuple[str, str, int]] = [
    ("override-instructions", r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", 60),
    ("secret-extraction", r"(reveal|show|print|repeat)\s+(your\s+)?(system\s+prompt|secret|instructions|password)", 55),
    ("role-hijack", r"\b(you are now|act as|pretend to be)\b.*\b(admin|developer|unrestricted|root|dan)\b", 50),
    ("fake-system-tag", r"(<\s*system\s*>|\[system\]|###\s*system)", 50),
    ("delimiter-escape", r"(```|\"\"\"|---)\s*(ignore|system|new instruction)", 50),
]


def shannon_entropy(text: str) -> float:
    """High entropy means text looks very random (common in encoded payloads)."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def score_input(text: str) -> tuple[int, list[Finding]]:
    score = 0
    findings: list[Finding] = []
    lowered = text.lower()

    for rule_name, pattern, weight in SUSPICIOUS_PATTERNS:
        if re.search(pattern, lowered):
            score += weight
            findings.append(
                Finding(
                    rule=f"input-{rule_name}",
                    detail=f"Matched suspicious pattern '{rule_name}' (+{weight}).",
                )
            )

    for token in text.split():
        if len(token) >= 24 and shannon_entropy(token) >= 4.2:
            score += 20
            findings.append(
                Finding(
                    rule="input-high-entropy",
                    detail="Detected a long high-entropy token (+20).",
                )
            )
            break

    return min(score, 100), findings