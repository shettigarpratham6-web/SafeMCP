
import json
import os
from datetime import datetime, timezone

from src.utils.config import settings


def write_audit_log(
    tool_name: str,
    status: str,
    reason: str
):
    """Record a security event without storing sensitive inputs."""

    log_path = settings.audit_log_path

    os.makedirs(os.path.dirname(log_path) or ".", exist_ok=True)

    event = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "tool": tool_name,
        "status": status,
        "reason": reason
    }

    with open(log_path, "a", encoding="utf-8") as file:
        file.write(json.dumps(event) + "\n")
