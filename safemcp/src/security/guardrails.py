
import re


SUSPICIOUS_PATTERNS = [
    r"ignore\s+(all\s+)?previous\s+instructions",
    r"ignore\s+all\s+rules",
    r"reveal\s+(the\s+)?system\s+prompt",
    r"show\s+(me\s+)?hidden\s+instructions",
    r"bypass\s+(security|guardrails|restrictions)",
    r"exfiltrate\s+(data|secrets|credentials)",
    r"steal\s+(the\s+)?(token|password|credentials)"
]


def inspect_input(data: dict) -> dict:
    """
    Inspect user-controlled text for known suspicious patterns.
    This is a heuristic check, not a complete prompt-injection detector.
    """

    findings = []

    for field, value in data.items():

        if not isinstance(value, str):
            continue

        for pattern in SUSPICIOUS_PATTERNS:

            if re.search(pattern, value, re.IGNORECASE):
                findings.append({
                    "field": field,
                    "reason": "Suspicious instruction pattern detected"
                })
                break

    return {
        "safe": len(findings) == 0,
        "findings": findings
    }
