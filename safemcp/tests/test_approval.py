
from datetime import datetime, timedelta, timezone

from src.security.approval import ApprovalManager
from src.security.approval_models import ApprovalStatus


def test_create_approval_request():

    manager = ApprovalManager()

    result = manager.create_request(
        "notion_create_page",
        {"title": "Test Page"}
    )

    assert result["status"] == "PENDING"
    assert result["approval_id"]


def test_approve_request():

    manager = ApprovalManager()

    result = manager.create_request(
        "notion_create_page",
        {"title": "Test Page"}
    )

    approval_id = result["approval_id"]

    response = manager.approve_request(approval_id)

    assert response["success"] is True
    assert manager.get_request(approval_id).status == ApprovalStatus.APPROVED


def test_reject_request():

    manager = ApprovalManager()

    result = manager.create_request(
        "notion_update_page",
        {"new_title": "Updated"}
    )

    approval_id = result["approval_id"]

    response = manager.reject_request(approval_id)

    assert response["success"] is True
    assert manager.get_request(approval_id).status == ApprovalStatus.REJECTED


def test_invalid_approval_id():

    manager = ApprovalManager()

    response = manager.approve_request("invalid-id")

    assert response["success"] is False


def test_sqlite_persistence_and_restart_recovery(tmp_path):
    db_file = str(tmp_path / "approvals.db")

    manager_1 = ApprovalManager(db_path=db_file)
    created = manager_1.create_request(
        "notion_create_page",
        {"parent_page_id": "12345678-1234-1234-1234-123456789012", "title": "Persisted", "content": "Body"},
    )
    approval_id = created["approval_id"]

    # Simulate server restart with a new manager pointing to the same SQLite DB
    manager_2 = ApprovalManager(db_path=db_file)
    pending = manager_2.get_pending_requests()
    assert any(r["approval_id"] == approval_id for r in pending)

    approved = manager_2.approve_request(approval_id)
    assert approved["success"] is True

    manager_3 = ApprovalManager(db_path=db_file)
    req = manager_3.get_request(approval_id)
    assert req is not None
    assert req.status == ApprovalStatus.APPROVED
    assert req.tool_name == "notion_create_page"
    assert req.arguments["title"] == "Persisted"


def test_sqlite_rejection_and_expiry_persistence(tmp_path):
    db_file = str(tmp_path / "approvals.db")
    manager = ApprovalManager(db_path=db_file)

    to_reject = manager.create_request("notion_update_page", {"new_title": "Rejected"})
    assert manager.reject_request(to_reject["approval_id"])["success"] is True

    to_expire = manager.create_request("notion_update_page", {"new_title": "Expired"})
    req_obj = manager.requests[to_expire["approval_id"]]
    req_obj.expires_at = datetime.now(timezone.utc) - timedelta(minutes=1)

    restarted = ApprovalManager(db_path=db_file)
    assert restarted.get_request(to_reject["approval_id"]).status == ApprovalStatus.REJECTED
    assert restarted.get_request(to_expire["approval_id"]).status == ApprovalStatus.EXPIRED
    assert restarted.approve_request(to_expire["approval_id"])["success"] is False
