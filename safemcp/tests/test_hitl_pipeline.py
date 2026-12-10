
from src.security import service
from src.security.approval import approval_manager
from src.security.schemas import CreatePageInput
from src.security.approval_models import ApprovalStatus
from src.utils.config import settings

def setup_function():
    approval_manager.requests.clear()

def test_write_requires_human_approval(monkeypatch):

    monkeypatch.setattr(settings, "allow_write_operations", False)
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    result = service.secure_execute(
        "notion_create_page",
        CreatePageInput,
        {
            "parent_page_id": "12345678-1234-1234-1234-123456789012",
            "title": "Test Page",
            "content": "SafeMCP testing"
        },
        lambda **kwargs: {"created": True}
    )

    assert result["success"] is True
    assert result["approval_required"] is True

    approval_id = result["approval_id"]

    assert approval_manager.get_request(approval_id).status == ApprovalStatus.PENDING

def test_approved_write_blocked_when_policy_disabled(monkeypatch):

    monkeypatch.setattr(settings, "allow_write_operations", False)
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    approval = approval_manager.create_request(
        "notion_create_page",
        {
            "parent_page_id": "12345678-1234-1234-1234-123456789012",
            "title": "Test Page",
            "content": "SafeMCP testing"
        }
    )

    approval_id = approval["approval_id"]
    approval_manager.approve_request(approval_id)

    called = []

    monkeypatch.setitem(
        service.TOOL_REGISTRY,
        "notion_create_page",
        (CreatePageInput, lambda **kwargs: called.append(kwargs))
    )

    result = service.execute_approved_request(approval_id)

    assert result["success"] is False
    assert called == []

def test_approved_write_executes_when_policy_enabled(monkeypatch):

    monkeypatch.setattr(settings, "allow_write_operations", True)
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    approval = approval_manager.create_request(
        "notion_create_page",
        {
            "parent_page_id": "12345678-1234-1234-1234-123456789012",
            "title": "Test Page",
            "content": "SafeMCP testing"
        }
    )

    approval_id = approval["approval_id"]
    approval_manager.approve_request(approval_id)

    called = []

    monkeypatch.setitem(
        service.TOOL_REGISTRY,
        "notion_create_page",
        (
            CreatePageInput,
            lambda **kwargs: called.append(kwargs) or {"created": True}
        )
    )

    result = service.execute_approved_request(approval_id)

    assert result["success"] is True
    assert len(called) == 1

    assert approval_manager.get_request(approval_id).status == ApprovalStatus.EXECUTED