
from src.utils.config import settings

READ_TOOLS = {
    "notion_search_pages",
    "notion_get_page_content"
}

WRITE_TOOLS = {
    "notion_create_page",
    "notion_update_page"
}

def check_policy(
    tool_name: str,
    require_write_enabled: bool = False
) -> dict:
    """Check whether a tool is permitted by security policy."""

    if tool_name in READ_TOOLS:
        return {
            "allowed": True,
            "reason": "Read operation permitted"
        }

    if tool_name in WRITE_TOOLS:

        # Allow creating an approval request without executing the write.
        if not require_write_enabled:
            return {
                "allowed": True,
                "reason": "Write operation requires human approval"
            }

        # Actual execution requires the global write permission.
        if not settings.allow_write_operations:
            return {
                "allowed": False,
                "reason": "Write execution is disabled by security policy"
            }

        return {
            "allowed": True,
            "reason": "Write execution permitted by configuration"
        }

    return {
        "allowed": False,
        "reason": "Tool is not registered in the security policy"
    }