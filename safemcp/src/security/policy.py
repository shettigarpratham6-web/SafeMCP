
from src.utils.config import settings


READ_TOOLS = {
    "notion_search_pages",
    "notion_get_page_content"
}

WRITE_TOOLS = {
    "notion_create_page",
    "notion_update_page"
}


def check_policy(tool_name: str) -> dict:
    """Decide whether the requested tool can execute."""

    if tool_name in READ_TOOLS:
        return {
            "allowed": True,
            "reason": "Read operation permitted"
        }

    if tool_name in WRITE_TOOLS:

        if not settings.allow_write_operations:
            return {
                "allowed": False,
                "reason": "Write operations are disabled by security policy"
            }

        return {
            "allowed": True,
            "reason": "Write operation permitted by configuration"
        }

    return {
        "allowed": False,
        "reason": "Tool is not registered in the security policy"
    }
