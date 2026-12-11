
from enum import Enum

from src.utils.config import settings


class ToolPermission(str, Enum):
    READ_ONLY = "read_only"
    WRITE = "write"
    HITL_REVIEW = "hitl_review"


READ_TOOLS = {
    "notion_search_pages",
    "notion_get_page_content",
}

WRITE_TOOLS = {
    "notion_create_page",
    "notion_update_page",
}

TOOL_PERMISSIONS: dict[str, ToolPermission] = {
    "notion_search_pages": ToolPermission.READ_ONLY,
    "notion_get_page_content": ToolPermission.READ_ONLY,
    "notion_create_page": ToolPermission.WRITE,
    "notion_update_page": ToolPermission.WRITE,
    "notion_list_pending_approvals": ToolPermission.READ_ONLY,
    "notion_approve_request": ToolPermission.HITL_REVIEW,
    "notion_reject_request": ToolPermission.HITL_REVIEW,
    "notion_execute_approved_request": ToolPermission.WRITE,
}


def get_tool_permission(tool_name: str) -> ToolPermission | None:
    """Return the registered permission level for a tool, or None if unregistered."""
    if not isinstance(tool_name, str):
        return None
    return TOOL_PERMISSIONS.get(tool_name)


def check_policy(
    tool_name: str,
    require_write_enabled: bool = False,
) -> dict:
    """Check whether a tool is permitted by security policy (fail-closed)."""
    if not isinstance(tool_name, str) or not tool_name:
        return {
            "allowed": False,
            "reason": "Invalid tool identifier",
        }

    permission = get_tool_permission(tool_name)

    if tool_name in READ_TOOLS or permission == ToolPermission.READ_ONLY:
        return {
            "allowed": True,
            "reason": "Read operation permitted",
        }

    if permission == ToolPermission.HITL_REVIEW:
        return {
            "allowed": True,
            "reason": "HITL review operation permitted",
        }

    if tool_name in WRITE_TOOLS or permission == ToolPermission.WRITE:
        if not require_write_enabled:
            return {
                "allowed": True,
                "reason": "Write operation requires human approval",
            }

        if not bool(getattr(settings, "allow_write_operations", False)):
            return {
                "allowed": False,
                "reason": "Write execution is disabled by security policy",
            }

        return {
            "allowed": True,
            "reason": "Write execution permitted by configuration",
        }

    return {
        "allowed": False,
        "reason": "Tool is not registered in the security policy",
    }