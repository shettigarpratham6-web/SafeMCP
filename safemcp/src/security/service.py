
from notion_client.errors import (
    APIErrorCode,
    APIResponseError,
    HTTPResponseError,
    NotionClientErrorBase,
    RequestTimeoutError,
)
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
from src.utils.responses import ErrorCode


_RETRYABLE_NOTION_CODES = {
    APIErrorCode.RateLimited,
    APIErrorCode.InternalServerError,
    APIErrorCode.ServiceUnavailable,
    APIErrorCode.GatewayTimeout,
}
_RETRYABLE_HTTP_STATUSES = {429, 500, 502, 503, 504}


def _classify_execution_exception(exc: Exception) -> tuple[str, str, bool]:
    """Map an execution exception to a safe (error_code, message, retryable) tuple."""
    if isinstance(exc, (RequestTimeoutError, TimeoutError)):
        return (
            ErrorCode.TIMEOUT.value,
            "The Notion API request timed out. Please try again.",
            True,
        )

    if isinstance(exc, APIResponseError):
        status = getattr(exc, "status", None)
        if exc.code == APIErrorCode.ObjectNotFound or status == 404:
            return (
                ErrorCode.NOT_FOUND.value,
                "The requested Notion page was not found or is not accessible.",
                False,
            )

        retryable = (
            exc.code in _RETRYABLE_NOTION_CODES
            or status in _RETRYABLE_HTTP_STATUSES
        )
        return (
            ErrorCode.NOTION_API_ERROR.value,
            "The Notion API returned an error while processing the request.",
            retryable,
        )

    if isinstance(exc, HTTPResponseError):
        status = getattr(exc, "status", None)
        if status == 404:
            return (
                ErrorCode.NOT_FOUND.value,
                "The requested Notion page was not found or is not accessible.",
                False,
            )
        return (
            ErrorCode.NOTION_API_ERROR.value,
            "The Notion API returned an HTTP error while processing the request.",
            status in _RETRYABLE_HTTP_STATUSES,
        )

    if isinstance(exc, NotionClientErrorBase):
        return (
            ErrorCode.NOTION_API_ERROR.value,
            "A Notion client error occurred while processing the request.",
            False,
        )

    return (
        ErrorCode.INTERNAL_ERROR.value,
        "An unexpected internal error occurred. Check server logs.",
        False,
    )


# Map each tool to its schema and operation
TOOL_REGISTRY = {
    "notion_search_pages": (SearchInput, search_pages),
    "notion_get_page_content": (PageInput, get_page_content),
    "notion_create_page": (CreatePageInput, create_page),
    "notion_update_page": (UpdatePageInput, update_page_title)
}


def _validate_with_error(tool_name, schema, arguments):
    """Validate arguments and inspect guardrails, returning (safe_args, error_code, error_message)."""
    try:
        validated = schema.model_validate(arguments)
        safe_arguments = validated.model_dump()

    except ValidationError:
        write_audit_log(
            tool_name,
            "BLOCKED",
            "Input validation failed"
        )

        return (
            None,
            ErrorCode.VALIDATION_ERROR.value,
            "The provided input parameters are invalid.",
        )

    inspection = inspect_input(safe_arguments)

    if not inspection["safe"]:

        write_audit_log(
            tool_name,
            "BLOCKED",
            "Suspicious input detected"
        )

        return (
            None,
            ErrorCode.SECURITY_BLOCKED.value,
            "Request blocked by security guardrails.",
        )

    return safe_arguments, None, None


def validate_request(tool_name, schema, arguments):

    safe_arguments, _, _ = _validate_with_error(tool_name, schema, arguments)
    return safe_arguments


def secure_execute(
    tool_name: str,
    schema,
    arguments: dict,
    operation,
    write: bool = False
):

    # 1. Validate input and inspect guardrails
    safe_arguments, error_code, error_message = _validate_with_error(
        tool_name,
        schema,
        arguments
    )

    if safe_arguments is None:
        return {
            "success": False,
            "error_code": error_code,
            "error": error_message,
            "retryable": False,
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
            "error_code": ErrorCode.POLICY_DENIED.value,
            "error": policy["reason"],
            "retryable": False,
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
            "status": approval.get("status", ApprovalStatus.PENDING.value),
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

    except Exception as exc:

        error_code, safe_message, retryable = _classify_execution_exception(exc)

        write_audit_log(
            tool_name,
            "ERROR",
            f"Operation failed ({error_code})"
        )

        return {
            "success": False,
            "error_code": error_code,
            "error": safe_message,
            "retryable": retryable,
        }


def execute_approved_request(approval_id: str):

    # 1. Retrieve approval request
    request = approval_manager.get_request(approval_id)

    if request is None:
        return {
            "success": False,
            "error_code": ErrorCode.NOT_FOUND.value,
            "error": "Approval request not found",
            "retryable": False,
        }

    # 2. Ensure the request was approved
    if request.status != ApprovalStatus.APPROVED:
        if request.status == ApprovalStatus.REJECTED:
            status_code = ErrorCode.APPROVAL_REJECTED.value
        elif request.status == ApprovalStatus.EXPIRED:
            status_code = ErrorCode.APPROVAL_EXPIRED.value
        else:
            status_code = ErrorCode.APPROVAL_REQUIRED.value

        return {
            "success": False,
            "error_code": status_code,
            "error": f"Request is not approved: {request.status.value}",
            "retryable": False,
        }

    # 3. Only registered write tools can execute here
    if request.tool_name not in WRITE_TOOLS:
        return {
            "success": False,
            "error_code": ErrorCode.POLICY_DENIED.value,
            "error": "Only registered write operations can use this workflow",
            "retryable": False,
        }

    if request.tool_name not in TOOL_REGISTRY:
        return {
            "success": False,
            "error_code": ErrorCode.POLICY_DENIED.value,
            "error": "Unregistered tool",
            "retryable": False,
        }

    schema, operation = TOOL_REGISTRY[request.tool_name]

    # 4. Validate the stored arguments again
    safe_arguments, error_code, error_message = _validate_with_error(
        request.tool_name,
        schema,
        request.arguments
    )

    if safe_arguments is None:
        return {
            "success": False,
            "error_code": error_code,
            "error": error_message or "Approved request failed security validation",
            "retryable": False,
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
            "error_code": ErrorCode.POLICY_DENIED.value,
            "error": policy["reason"],
            "retryable": False,
        }

    # 6. Execute the approved operation
    try:

        result = operation(**safe_arguments)

        # 7. Mark request as executed
        execution_status = approval_manager.mark_executed(
            approval_id
        )

        if not execution_status["success"]:
            return {
                **execution_status,
                "error_code": ErrorCode.INTERNAL_ERROR.value,
                "retryable": False,
            }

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

    except Exception as exc:

        error_code, safe_message, retryable = _classify_execution_exception(exc)

        write_audit_log(
            request.tool_name,
            "ERROR",
            f"Approved operation failed ({error_code})"
        )

        return {
            "success": False,
            "error_code": error_code,
            "error": safe_message,
            "retryable": retryable,
        }
