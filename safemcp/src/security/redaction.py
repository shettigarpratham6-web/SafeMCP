import re
from typing import Any

from src.utils.config import settings

REDACTED = "[REDACTED]"

_SENSITIVE_KEY_NAMES = {
    "token",
    "notion_token",
    "secret",
    "password",
    "api_key",
    "apikey",
    "authorization",
}

_TEXT_PATTERNS = [
    re.compile(r"\b(?:ntn|secret)_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\bBearer\s+[A-Za-z0-9._\-+/=]{6,}", re.IGNORECASE),
    re.compile(
        r"(?i)\b(notion_token|api[_-]?key|secret|password|authorization|token)"
        r"\s*([:=])\s*(['\"]?)[^\s'\",}\]]+\3"
    ),
    re.compile(r"Traceback \(most recent call last\):[\s\S]*"),
    re.compile(r'File "[^"]+", line \d+[^\n]*'),
]


def redact_text(text: str) -> str:
    """Scrub tokens, secrets, internal config values, and stack traces from text."""
    if not isinstance(text, str) or not text:
        return text

    result = text
    configured_token = getattr(settings, "notion_token", "")
    if isinstance(configured_token, str) and configured_token.strip():
        result = result.replace(configured_token.strip(), REDACTED)

    for idx, pattern in enumerate(_TEXT_PATTERNS):
        if idx == 2:
            result = pattern.sub(rf"\1\2{REDACTED}", result)
        else:
            result = pattern.sub(REDACTED, result)

    return result


def redact_data(value: Any) -> Any:
    """Recursively redact sensitive values in dicts, lists, and strings."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, dict):
        sanitized = {}
        for k, v in value.items():
            if isinstance(k, str) and k.lower() in _SENSITIVE_KEY_NAMES:
                sanitized[k] = REDACTED
            else:
                sanitized[k] = redact_data(v)
        return sanitized
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_data(item) for item in value)
    return value
