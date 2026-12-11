import json

from src.security.approval import ApprovalManager, approval_manager
from src.security.audit import write_audit_log
from src.security.redaction import redact_data


def format_approval_details(request: dict) -> str:
    """Format an approval request for human review."""
    safe_args = json.dumps(redact_data(request.get("arguments", {})))
    return (
        f"Approval ID: {request.get('approval_id')}\n"
        f"Tool:        {request.get('tool_name')}\n"
        f"Action:      {request.get('requested_action')}\n"
        f"Requester:   {request.get('requester', 'default')}\n"
        f"Arguments:   {safe_args}\n"
        f"Expires At:  {request.get('expires_at')}"
    )


def review_pending_approvals(
    manager: ApprovalManager = approval_manager,
    input_fn=input,
    output_fn=print,
) -> list[dict]:
    """Interactive CLI interface for a human to approve or reject pending requests."""
    pending = manager.get_pending_requests()
    if not pending:
        output_fn("No pending approval requests.")
        return []

    decisions = []
    for req in pending:
        output_fn("-" * 40)
        output_fn(format_approval_details(req))
        choice = input_fn("Approve? [y/n/skip]: ").strip().lower()
        approval_id = req["approval_id"]

        if choice in {"y", "yes"}:
            res = manager.approve_request(approval_id)
            write_audit_log("hitl_review", "APPROVED" if res["success"] else "BLOCKED", f"Approval {approval_id}")
            decisions.append(res)
        elif choice in {"n", "no"}:
            res = manager.reject_request(approval_id)
            write_audit_log("hitl_review", "REJECTED" if res["success"] else "BLOCKED", f"Approval {approval_id}")
            decisions.append(res)
        else:
            decisions.append({"success": True, "skipped": True, "approval_id": approval_id})

    return decisions


if __name__ == "__main__":
    review_pending_approvals()
