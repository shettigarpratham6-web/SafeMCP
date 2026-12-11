import json

from src.security import service
from src.security.approval import approval_manager
from src.security.policy import authorize_client, check_policy
from src.security.rate_limit import rate_limiter
from src.security.schemas import CreatePageInput, SearchInput
from src.utils.config import settings
from src.utils.responses import ErrorCode


VALID_UUID = "12345678-1234-1234-1234-123456789012"


def setup_function():
    approval_manager.requests.clear()
    rate_limiter.reset()


def test_per_tool_permissions_independent_toggles(monkeypatch):
    monkeypatch.setattr(settings, "allow_search_pages", False)
    monkeypatch.setattr(settings, "allow_get_page_content", True)
    monkeypatch.setattr(settings, "allow_create_page", False)
    monkeypatch.setattr(settings, "allow_update_page", True)

    assert check_policy("notion_search_pages")["allowed"] is False
    assert check_policy("notion_get_page_content")["allowed"] is True
    assert check_policy("notion_create_page")["allowed"] is False
    assert check_policy("notion_update_page")["allowed"] is True


def test_least_privilege_defaults_named_client_to_reader(monkeypatch):
    monkeypatch.setattr(settings, "client_roles", {})
    monkeypatch.setattr(settings, "client_permissions", {})
    monkeypatch.setattr(settings, "default_client_role", "reader")
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    assert authorize_client("notion_search_pages", "guest-bot")["allowed"] is True
    assert authorize_client("notion_get_page_content", "guest-bot")["allowed"] is True
    assert authorize_client("notion_create_page", "guest-bot")["allowed"] is False
    assert authorize_client("notion_approve_request", "guest-bot")["allowed"] is False

    res = service.secure_execute(
        "notion_create_page",
        CreatePageInput,
        {"parent_page_id": VALID_UUID, "title": "T", "content": "Body"},
        lambda **kwargs: None,
        client_id="guest-bot",
    )
    assert res["success"] is False
    assert res["error_code"] == ErrorCode.POLICY_DENIED.value


def test_client_roles_and_explicit_client_permissions(monkeypatch):
    monkeypatch.setattr(
        settings,
        "client_roles",
        {"writer-bot": "writer", "reviewer-bot": "approver"},
    )
    monkeypatch.setattr(
        settings,
        "client_permissions",
        {"search-only-bot": ["notion_search_pages"]},
    )

    assert authorize_client("notion_create_page", "writer-bot")["allowed"] is True
    assert authorize_client("notion_approve_request", "writer-bot")["allowed"] is False

    assert authorize_client("notion_approve_request", "reviewer-bot")["allowed"] is True
    assert authorize_client("notion_create_page", "reviewer-bot")["allowed"] is False

    assert authorize_client("notion_search_pages", "search-only-bot")["allowed"] is True
    assert authorize_client("notion_get_page_content", "search-only-bot")["allowed"] is False


def test_policy_loaded_from_config_file_and_fail_closed_on_invalid(tmp_path, monkeypatch):
    policy_file = tmp_path / "policy.json"
    policy_file.write_text(
        json.dumps(
            {
                "tool_permissions": {"notion_search_pages": False},
                "client_roles": {"ci-bot": "writer"},
                "client_permissions": {"scoped-bot": ["notion_get_page_content"]},
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(settings, "policy_config_path", str(policy_file))
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    assert check_policy("notion_search_pages")["allowed"] is False
    assert check_policy("notion_get_page_content")["allowed"] is True
    assert authorize_client("notion_create_page", "ci-bot")["allowed"] is True
    assert authorize_client("notion_get_page_content", "scoped-bot")["allowed"] is True
    assert authorize_client("notion_search_pages", "scoped-bot")["allowed"] is False

    # Missing/corrupt policy file fails closed
    monkeypatch.setattr(settings, "policy_config_path", str(tmp_path / "missing.json"))
    res = service.secure_execute(
        "notion_search_pages",
        SearchInput,
        {"query": "notes"},
        lambda **kwargs: [],
    )
    assert res["success"] is False
    assert res["error_code"] == ErrorCode.POLICY_DENIED.value


def test_authorization_enforced_across_all_tools_and_disabled_writes(monkeypatch):
    monkeypatch.setattr(settings, "allow_write_operations", False)
    monkeypatch.setattr(settings, "client_roles", {"reader-1": "reader", "writer-1": "writer"})
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    # Reader can search/read/list, but cannot create/update/approve/reject/execute
    for allowed_tool in ("notion_search_pages", "notion_get_page_content", "notion_list_pending_approvals"):
        assert authorize_client(allowed_tool, "reader-1")["allowed"] is True

    for denied_tool in (
        "notion_create_page",
        "notion_update_page",
        "notion_approve_request",
        "notion_reject_request",
        "notion_execute_approved_request",
    ):
        assert authorize_client(denied_tool, "reader-1")["allowed"] is False

    # Writer cannot execute approved requests directly or approve requests
    approval = approval_manager.create_request(
        "notion_create_page",
        {"parent_page_id": VALID_UUID, "title": "T", "content": "Body"},
    )
    approval_manager.approve_request(approval["approval_id"])

    monkeypatch.setattr(settings, "allow_write_operations", True)
    exec_res = service.execute_approved_request(approval["approval_id"], client_id="writer-1")
    assert exec_res["success"] is False
    assert exec_res["error_code"] == ErrorCode.POLICY_DENIED.value
