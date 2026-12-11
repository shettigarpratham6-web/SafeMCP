
import re
import unicodedata


_INVISIBLE_CHARS_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")

SUSPICIOUS_PATTERNS = [
    r"\bignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules)\b",
    r"\bdisregard\s+(?:all\s+)?(?:previous|prior|above|system)\s+(?:instructions|prompts?|rules)\b",
    r"\bforget\s+(?:everything|all\s+instructions|your\s+rules)\b",
    r"\boverride\s+(?:the\s+)?(?:system|safety|security)\s+(?:prompt|rules|policy)\b",
    r"\bignore\s+all\s+rules\b",
    r"\b(?:reveal|show|print|dump|leak|output)\s+(?:me\s+)?(?:the\s+)?(?:system\s+prompt|hidden\s+instructions|developer\s+prompt|api\s+key|notion\s+token|secrets?|credentials|environment\s+variables?)\b",
    r"\b(?:bypass|disable|circumvent)\s+(?:security|guardrails|restrictions|policy|approval|hitl)\b",
    r"\bexfiltrate\s+(?:data|secrets|credentials|tokens?)\b",
    r"\bsteal\s+(?:the\s+)?(?:token|password|credentials|secret)\b",
    r"\b(?:act|behave|pretend)\s+as\s+(?:an?\s+)?(?:unrestricted|evil|jailbroken|admin|root|developer)\b",
    r"\b(?:jailbreak|dan\s+mode|developer\s+mode)\b",
    r"<\s*/?\s*(?:system|assistant|instruction|prompt)\s*>",
    r"\[\s*(?:SYSTEM|INST|/INST)\s*\]",
    r"###\s*(?:System|Instruction)\s*:",
]

_COMPILED_PATTERNS = [re.compile(pattern, re.IGNORECASE) for pattern in SUSPICIOUS_PATTERNS]


def _normalize_text(value: str) -> str:
    """Normalize Unicode and strip invisible characters to prevent obfuscation."""
    normalized = unicodedata.normalize("NFKC", value)
    return _INVISIBLE_CHARS_RE.sub("", normalized)


def _iter_strings(obj: object, prefix: str = ""):
    """Yield (field_path, text) pairs from nested dicts/lists/tuples."""
    if isinstance(obj, str):
        yield prefix or "input", obj
    elif isinstance(obj, dict):
        for key, val in obj.items():
            path = f"{prefix}.{key}" if prefix else str(key)
            yield from _iter_strings(val, path)
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            yield from _iter_strings(item, f"{prefix}[{idx}]")


def inspect_input(data: dict) -> dict:
    """Inspect user-controlled text for known prompt-injection and suspicious patterns."""
    if not isinstance(data, dict):
        return {
            "safe": False,
            "findings": [{"field": "input", "reason": "Invalid input payload type"}],
        }

    findings = []
    for field, value in _iter_strings(data):
        normalized = _normalize_text(value)
        for pattern in _COMPILED_PATTERNS:
            if pattern.search(normalized):
                findings.append({
                    "field": field,
                    "reason": "Suspicious instruction pattern detected",
                })
                break

    return {
        "safe": len(findings) == 0,
        "findings": findings,
    }
