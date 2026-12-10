
from pydantic import ValidationError

from src.security.schemas import (
    SearchInput,
    PageInput,
    CreatePageInput,
    UpdatePageInput
)

from src.security.guardrails import inspect_input
from src.security.policy import check_policy, WRITE_TOOLS
from src.security.audit import write_audit_log

from src.security.approval import approval_manager
from src.security.approval_models import ApprovalStatus

from src.notion.operations import (
    search_pages,
    get_page_content,
    create_page,
    update_page_title
)


# Map each tool to its schema and operation
TOOL_REGISTRY = {
    "notion_search_pages": (SearchInput, search_pages),
    "notion_get_page_content": (PageInput, get_page_content),
    "notion_create_page": (CreatePageInput, create_page),
    "notion_update_page": (UpdatePageInput, update_page_title)
}


def validate_request(tool_name, schema, arguments):

    try:
        validated = schema.model_validate(arguments)
        safe_arguments = validated.model_dump()

    except ValidationError:
        write_audit_log(
            tool_name,
            "BLOCKED",
            "Input validation failed"
        )

        return None

    inspection = inspect_input(safe_arguments)

    if not inspection["safe"]:

        write_audit_log(
            tool_name,
            "BLOCKED",
            "Suspicious input detected"
        )

        return None

    return safe_arguments


def secure_execute(
    tool_name: str,
    schema,
    arguments: dict,
    operation,
    write: bool = False
):

    # 1. Validate input and inspect guardrails
    safe_arguments = validate_request(
        tool_name,
        schema,
        arguments
    )

    if safe_arguments is None:
        return {
            "success": False,
            "error": "Request blocked by security validation"
        }

    # 2. Check security policy
    policy = check_policy(tool_name)

    if not policy["allowed"]:

        write_audit_log(
            tool_name,
            "BLOCKED",
            policy["reason"]
        )

        return {
            "success": False,
            "error": policy["reason"]
        }

    # 3. Require human approval for write operations
    if tool_name in WRITE_TOOLS:

        approval = approval_manager.create_request(
            tool_name,
            safe_arguments
        )

        write_audit_log(
            tool_name,
            "PENDING_APPROVAL",
            "Human approval required"
        )

        return {
            "success": True,
            "approval_required": True,
            "approval_id": approval["approval_id"],
            "message": "Operation is waiting for human approval"
        }

    # 4. Execute read operations directly
    try:

        result = operation(**safe_arguments)

        write_audit_log(
            tool_name,
            "SUCCESS",
            "Read operation executed successfully"
        )

        return {
            "success": True,
            "data": result
        }

    except Exception:

        write_audit_log(
            tool_name,
            "ERROR",
            "Operation failed"
        )

        return {
            "success": False,
            "error": "Operation failed. Check server logs."
        }


def execute_approved_request(approval_id: str):

    # 1. Retrieve approval request
    request = approval_manager.get_request(approval_id)

    if request is None:
        return {
            "success": False,
            "error": "Approval request not found"
        }

    # 2. Ensure the request was approved
    if request.status != ApprovalStatus.APPROVED:
        return {
            "success": False,
            "error": f"Request is not approved: {request.status.value}"
        }

    # 3. Only registered write tools can execute here
    if request.tool_name not in WRITE_TOOLS:
        return {
            "success": False,
            "error": "Only registered write operations can use this workflow"
        }

    if request.tool_name not in TOOL_REGISTRY:
        return {
            "success": False,
            "error": "Unregistered tool"
        }

    schema, operation = TOOL_REGISTRY[request.tool_name]

    # 4. Validate the stored arguments again
    safe_arguments = validate_request(
        request.tool_name,
        schema,
        request.arguments
    )

    if safe_arguments is None:
        return {
            "success": False,
            "error": "Approved request failed security validation"
        }

    # 5. Recheck policy before executing the approved write
    policy = check_policy(
        request.tool_name,
        require_write_enabled=True
    )

    if not policy["allowed"]:

        write_audit_log(
            request.tool_name,
            "BLOCKED",
            "Policy rejected approved request"
        )

        return {
            "success": False,
            "error": policy["reason"]
        }

    # 6. Execute the approved operation
    try:

        result = operation(**safe_arguments)

        # 7. Mark request as executed
        execution_status = approval_manager.mark_executed(
            approval_id
        )

        if not execution_status["success"]:
            return execution_status

        write_audit_log(
            request.tool_name,
            "EXECUTED",
            "Human-approved operation executed successfully"
        )

        return {
            "success": True,
            "message": "Approved operation executed successfully",
            "approval_id": approval_id,
            "data": result
        }

    except Exception:

        write_audit_log(
            request.tool_name,
            "ERROR",
            "Approved operation failed"
        )

        return {
            "success": False,
            "error": "Approved operation failed. Check server logs."
        }
