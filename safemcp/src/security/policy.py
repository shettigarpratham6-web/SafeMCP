
from enum import Enum
import json
from pathlib import Path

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

_TOOL_FLAG_MAP = {
    "notion_search_pages": "allow_search_pages",
    "notion_get_page_content": "allow_get_page_content",
    "notion_create_page": "allow_create_page",
    "notion_update_page": "allow_update_page",
}

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "reader": {
        "notion_search_pages",
        "notion_get_page_content",
        "notion_list_pending_approvals",
    },
    "writer": {
        "notion_search_pages",
        "notion_get_page_content",
        "notion_list_pending_approvals",
        "notion_create_page",
        "notion_update_page",
    },
    "approver": {
        "notion_search_pages",
        "notion_get_page_content",
        "notion_list_pending_approvals",
        "notion_approve_request",
        "notion_reject_request",
    },
    "admin": set(TOOL_PERMISSIONS.keys()),
}


def load_policy_config() -> dict:
    """Load policy settings from environment settings and optional JSON policy file."""
    config = {
        "tool_permissions": {
            tool: bool(getattr(settings, attr, True))
            for tool, attr in _TOOL_FLAG_MAP.items()
        },
        "default_client_role": str(getattr(settings, "default_client_role", "reader")),
        "client_roles": dict(getattr(settings, "client_roles", {}) or {}),
        "client_permissions": dict(getattr(settings, "client_permissions", {}) or {}),
    }

    policy_path = getattr(settings, "policy_config_path", None)
    if isinstance(policy_path, str) and policy_path.strip():
        raw = Path(policy_path).read_text(encoding="utf-8")
        file_cfg = json.loads(raw)
        if not isinstance(file_cfg, dict):
            raise ValueError("Policy configuration must be a JSON object.")

        if isinstance(file_cfg.get("tool_permissions"), dict):
            config["tool_permissions"].update(
                {k: bool(v) for k, v in file_cfg["tool_permissions"].items()}
            )
        if isinstance(file_cfg.get("default_client_role"), str):
            config["default_client_role"] = file_cfg["default_client_role"]
        if isinstance(file_cfg.get("client_roles"), dict):
            config["client_roles"].update(file_cfg["client_roles"])
        if isinstance(file_cfg.get("client_permissions"), dict):
            config["client_permissions"].update(file_cfg["client_permissions"])

    return config


def get_tool_permission(tool_name: str) -> ToolPermission | None:
    """Return the registered permission level for a tool, or None if unregistered."""
    if not isinstance(tool_name, str):
        return None
    return TOOL_PERMISSIONS.get(tool_name)


def authorize_client(tool_name: str, client_id: str = "default") -> dict:
    """Enforce client-level and least-privilege role permissions (fail-closed)."""
    if not isinstance(tool_name, str) or tool_name not in TOOL_PERMISSIONS:
        return {"allowed": False, "reason": "Tool is not registered in the security policy"}

    try:
        cfg = load_policy_config()
    except Exception:
        return {"allowed": False, "reason": "Failed to load security policy configuration"}

    cid = client_id.strip() if isinstance(client_id, str) and client_id.strip() else "default"

    client_perms = cfg.get("client_permissions", {})
    if cid in client_perms:
        allowed_tools = client_perms[cid]
        if not isinstance(allowed_tools, (list, set, tuple)) or tool_name not in allowed_tools:
            return {
                "allowed": False,
                "reason": f"Client '{cid}' is not authorized for tool '{tool_name}'",
            }
        return {"allowed": True, "reason": "Client tool permission granted"}

    client_roles = cfg.get("client_roles", {})
    if cid in client_roles:
        role = client_roles[cid]
    elif cid == "default":
        role = "admin"
    else:
        role = cfg.get("default_client_role", "reader")

    role_tools = ROLE_PERMISSIONS.get(role)
    if role_tools is None or tool_name not in role_tools:
        return {
            "allowed": False,
            "reason": f"Client '{cid}' with role '{role}' lacks permission for '{tool_name}'",
        }

    return {"allowed": True, "reason": f"Client authorized under role '{role}'"}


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
    if permission is None and tool_name not in READ_TOOLS and tool_name not in WRITE_TOOLS:
        return {
            "allowed": False,
            "reason": "Tool is not registered in the security policy",
        }

    try:
        cfg = load_policy_config()
    except Exception:
        return {
            "allowed": False,
            "reason": "Failed to load security policy configuration",
        }

    if not cfg.get("tool_permissions", {}).get(tool_name, True):
        return {
            "allowed": False,
            "reason": f"Tool '{tool_name}' is disabled by per-tool policy",
        }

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