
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
