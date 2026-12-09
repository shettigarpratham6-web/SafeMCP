
from datetime import datetime, timezone, timedelta

from src.security.approval_models import (
    ApprovalRequest,
    ApprovalStatus
)


class ApprovalManager:

    def __init__(self, expiry_minutes: int = 10):

        self.expiry_minutes = expiry_minutes

        # Store approval requests in memory
        self.requests = {}

    def create_request(self, tool_name: str, arguments: dict):

        request = ApprovalRequest(
            tool_name=tool_name,
            arguments=arguments,
            expires_at=datetime.now(timezone.utc)
            + timedelta(minutes=self.expiry_minutes)
        )

        self.requests[request.approval_id] = request

        return request.model_dump(mode="json")
    def get_request(self, approval_id: str):

        self._expire_old_requests()

        return self.requests.get(approval_id)

    



    def get_pending_requests(self):

        self._expire_old_requests()

        return [
            request.model_dump(mode="json")
            for request in self.requests.values()
            if request.status == ApprovalStatus.PENDING
        ]

    def approve_request(self, approval_id: str):

        request = self.get_request(approval_id)

        if request is None:
            return {"success": False, "error": "Approval request not found"}

        self._expire_old_requests()

        if request.status != ApprovalStatus.PENDING:
            return {
                "success": False,
                "error": f"Request is already {request.status.value}"
            }

        request.status = ApprovalStatus.APPROVED
        request.reviewed_at = datetime.now(timezone.utc)

        return {
            "success": True,
            "message": "Request approved",
            "approval_id": approval_id
        }

    def reject_request(self, approval_id: str):

        request = self.get_request(approval_id)

        if request is None:
            return {"success": False, "error": "Approval request not found"}

        self._expire_old_requests()

        if request.status != ApprovalStatus.PENDING:
            return {
                "success": False,
                "error": f"Request is already {request.status.value}"
            }

        request.status = ApprovalStatus.REJECTED
        request.reviewed_at = datetime.now(timezone.utc)

        return {
            "success": True,
            "message": "Request rejected",
            "approval_id": approval_id
        }
    def mark_executed(self, approval_id: str):

        request = self.get_request(approval_id)

        if request is None:
            return {
            "success": False,
            "error": "Approval request not found"
        }

        if request.status != ApprovalStatus.APPROVED:
            return {
            "success": False,
            "error": "Request is not approved"
        }

        request.status = ApprovalStatus.EXECUTED
        request.reviewed_at = datetime.now(timezone.utc)

        return {
        "success": True,
        "message": "Request marked as executed",
        "approval_id": approval_id
    }

    def _expire_old_requests(self):

        current_time = datetime.now(timezone.utc)

        for request in self.requests.values():

            if (
                request.status == ApprovalStatus.PENDING
                and current_time >= request.expires_at
            ):

                request.status = ApprovalStatus.EXPIRED
                request.reviewed_at = current_time


# Create one shared approval manager
approval_manager = ApprovalManager()
