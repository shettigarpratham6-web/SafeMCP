import json
from enum import Enum
from typing import Any

from mcp.types import CallToolResult, TextContent


class ErrorCode(str, Enum):
    """Standardized SafeMCP error codes."""

    VALIDATION_ERROR = "VALIDATION_ERROR"
    SECURITY_BLOCKED = "SECURITY_BLOCKED"
    POLICY_DENIED = "POLICY_DENIED"
    APPROVAL_REQUIRED = "APPROVAL_REQUIRED"
    APPROVAL_REJECTED = "APPROVAL_REJECTED"
    APPROVAL_EXPIRED = "APPROVAL_EXPIRED"
    NOT_FOUND = "NOT_FOUND"
    NOTION_API_ERROR = "NOTION_API_ERROR"
    TIMEOUT = "TIMEOUT"
    INTERNAL_ERROR = "INTERNAL_ERROR"


def success_response(
    data: Any = None,
    message: str = "Operation completed successfully",
) -> dict[str, Any]:
    """Build a standardized JSON-serializable success response."""
    return {
        "ok": True,
        "message": message,
        "data": {} if data is None else data,
        "error": None,
    }


def error_response(
    code: ErrorCode | str,
    message: str,
    retryable: bool = False,
    data: Any = None,
    top_message: str = "Operation failed",
) -> dict[str, Any]:
    """Build a standardized JSON-serializable error response."""
    normalized_code = ErrorCode(code).value if not isinstance(code, ErrorCode) else code.value
    return {
        "ok": False,
        "message": top_message,
        "data": data,
        "error": {
            "code": normalized_code,
            "message": message,
            "retryable": bool(retryable),
        },
    }


def to_mcp_tool_result(payload: dict[str, Any]) -> CallToolResult:
    """Wrap a structured response dict in an MCP CallToolResult with is_error set."""
    return CallToolResult(
        content=[TextContent(type="text", text=json.dumps(payload))],
        structured_content=payload,
        is_error=not bool(payload.get("ok", False)),
    )


def format_tool_execution_result(
    result: dict[str, Any],
    success_message: str,
) -> CallToolResult:
    """Convert a secure_execute() result dict into a standardized MCP CallToolResult."""
    if result.get("approval_required"):
        approval_data = {
            "approval_required": True,
            "approval_id": result.get("approval_id"),
            "status": result.get("status", "PENDING"),
        }
        payload = error_response(
            code=ErrorCode.APPROVAL_REQUIRED,
            message=result.get("message", "Operation is waiting for human approval."),
            retryable=False,
            data=approval_data,
            top_message="Human approval is required before executing this write operation.",
        )
        return to_mcp_tool_result(payload)

    if result.get("success"):
        payload = success_response(
            data=result.get("data"),
            message=success_message,
        )
        return to_mcp_tool_result(payload)

    payload = error_response(
        code=result.get("error_code", ErrorCode.INTERNAL_ERROR),
        message=result.get("error", "Operation failed."),
        retryable=bool(result.get("retryable", False)),
    )
    return to_mcp_tool_result(payload)
