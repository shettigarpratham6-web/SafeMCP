
from pydantic import ValidationError

from src.security.schemas import (
    SearchInput,
    PageInput,
    CreatePageInput,
    UpdatePageInput
)

from src.security.guardrails import inspect_input
from src.security.policy import check_policy
from src.security.audit import write_audit_log


def secure_execute(
    tool_name: str,
    schema,
    arguments: dict,
    operation,
    write: bool = False
):
    """Validate, inspect, authorize and execute a tool safely."""

    # 1. Validate input
    try:
        validated = schema.model_validate(arguments)
        safe_arguments = validated.model_dump()

    except ValidationError:
        write_audit_log(
            tool_name,
            "BLOCKED",
            "Input validation failed"
        )

        return {
            "success": False,
            "error": "Invalid tool input"
        }

    # 2. Inspect suspicious input
    inspection = inspect_input(safe_arguments)

    if not inspection["safe"]:
        write_audit_log(
            tool_name,
            "BLOCKED",
            "Suspicious input detected"
        )

        return {
            "success": False,
            "error": "Request blocked by security guardrails",
            "findings": inspection["findings"]
        }

    # 3. Enforce write/read policy
    policy = check_policy(tool_name)

    if not policy["allowed"]:
        write_audit_log(
            tool_name,
            "BLOCKED",
            policy["reason"]
        )

        return {
            "success": False,
            "error": policy["reason"]
        }

    # 4. Execute operation
    try:
        result = operation(**safe_arguments)

        write_audit_log(
            tool_name,
            "SUCCESS",
            "Operation executed successfully"
        )

        return {
            "success": True,
            "data": result
        }

    except Exception:
        write_audit_log(
            tool_name,
            "ERROR",
            "Operation failed"
        )

        return {
            "success": False,
            "error": "Operation failed. Check server logs."
        }
