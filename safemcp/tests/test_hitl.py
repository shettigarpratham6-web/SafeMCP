from datetime import datetime, timedelta, timezone

from src.security import hitl, service
from src.security.approval import ApprovalManager, approval_manager
from src.security.approval_models import ApprovalStatus
from src.security.rate_limit import rate_limiter
from src.security.schemas import CreatePageInput
from src.utils.config import settings


VALID_UUID = "12345678-1234-1234-1234-123456789012"


def setup_function():
    approval_manager.requests.clear()
    rate_limiter.reset()


def test_configured_approval_expiry_and_details(monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "approval_expiry_minutes", 5)
    manager = ApprovalManager(db_path=str(tmp_path / "approvals.db"))

    created = manager.create_request(
        "notion_create_page",
        {"parent_page_id": VALID_UUID, "title": "Release", "content": "Notes"},
        requester="ops-agent",
    )
    assert created["requester"] == "ops-agent"
    assert "Release" in created["requested_action"]

    delta = datetime.fromisoformat(created["expires_at"]) - datetime.fromisoformat(created["created_at"])
    assert timedelta(minutes=4, seconds=50) <= delta <= timedelta(minutes=5, seconds=10)

    formatted = hitl.format_approval_details(created)
    assert "notion_create_page" in formatted
    assert "ops-agent" in formatted
    assert "Release" in formatted


def test_approval_integrity_blocks_duplicate_approval_and_replay(monkeypatch):
    monkeypatch.setattr(settings, "allow_write_operations", True)
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    created = approval_manager.create_request(
        "notion_create_page",
        {"parent_page_id": VALID_UUID, "title": "Once", "content": "Body"},
    )
    approval_id = created["approval_id"]

    assert approval_manager.approve_request(approval_id)["success"] is True
    # Duplicate approval must fail
    dup = approval_manager.approve_request(approval_id)
    assert dup["success"] is False

    called = []
    monkeypatch.setitem(
        service.TOOL_REGISTRY,
        "notion_create_page",
        (CreatePageInput, lambda **kwargs: called.append(kwargs) or {"ok": True}),
    )

    first_exec = service.execute_approved_request(approval_id)
    assert first_exec["success"] is True
    assert approval_manager.get_request(approval_id).status == ApprovalStatus.EXECUTED

    # Replay execution must be blocked
    replay = service.execute_approved_request(approval_id)
    assert replay["success"] is False
    assert len(called) == 1


def test_failed_execution_sets_failed_status_and_blocks_replay(monkeypatch):
    monkeypatch.setattr(settings, "allow_write_operations", True)
    monkeypatch.setattr(service, "write_audit_log", lambda *args: None)

    created = approval_manager.create_request(
        "notion_create_page",
        {"parent_page_id": VALID_UUID, "title": "Fail", "content": "Body"},
    )
    approval_id = created["approval_id"]
    approval_manager.approve_request(approval_id)

    monkeypatch.setitem(
        service.TOOL_REGISTRY,
        "notion_create_page",
        (CreatePageInput, lambda **kwargs: (_ for _ in ()).throw(RuntimeError("boom"))),
    )

    failed_exec = service.execute_approved_request(approval_id)
    assert failed_exec["success"] is False
    assert approval_manager.get_request(approval_id).status == ApprovalStatus.FAILED

    # Replay after FAILED is blocked
    replay = service.execute_approved_request(approval_id)
    assert replay["success"] is False


def test_human_approval_interface_approve_and_reject(monkeypatch, tmp_path):
    monkeypatch.setattr(hitl, "write_audit_log", lambda *args: None)
    manager = ApprovalManager(db_path=str(tmp_path / "approvals.db"))

    r1 = manager.create_request("notion_create_page", {"parent_page_id": VALID_UUID, "title": "A", "content": "B"})
    r2 = manager.create_request("notion_update_page", {"page_id": VALID_UUID, "new_title": "C"})

    answers = iter(["y", "n"])
    outputs = []
    decisions = hitl.review_pending_approvals(
        manager=manager,
        input_fn=lambda _: next(answers),
        output_fn=outputs.append,
    )

    assert len(decisions) == 2
    assert manager.get_request(r1["approval_id"]).status == ApprovalStatus.APPROVED
    assert manager.get_request(r2["approval_id"]).status == ApprovalStatus.REJECTED
    assert any("notion_create_page" in line for line in outputs)
