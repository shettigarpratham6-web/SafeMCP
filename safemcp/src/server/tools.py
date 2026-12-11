
from typing import Annotated

from mcp.types import CallToolResult
from pydantic import Field

from src.server.instance import mcp

from src.notion.operations import (
    search_pages,
    get_page_content,
    create_page,
    update_page_title
)

from src.security.service import (
    secure_execute,
    execute_approved_request
)

from src.security.schemas import (
    ApprovalIdInput,
    CreatePageInput,
    PageInput,
    SearchInput,
    UpdatePageInput,
)

from src.security.approval import approval_manager
from src.security.audit import write_audit_log
from src.security.policy import authorize_client, check_policy
from src.security.rate_limit import rate_limiter
from src.security.redaction import redact_data
from src.utils.responses import ErrorCode, format_tool_execution_result


# ==========================================
# EXISTING NOTION MCP TOOLS
# ==========================================


@mcp.tool()
def notion_search_pages(
    query: Annotated[
        str,
        Field(
            min_length=1,
            max_length=200,
            description=(
                "Required search query text used to match accessible Notion page titles "
                "(1 to 200 non-whitespace characters)."
            ),
        ),
    ],
    limit: Annotated[
        int,
        Field(
            default=10,
            ge=1,
            le=20,
            description=(
                "Optional maximum number of matching Notion pages to return "
                "(integer from 1 to 20, default: 10)."
            ),
        ),
    ] = 10,
) -> CallToolResult:
    """Search accessible Notion pages by title.

    Read-only operation: does not modify any Notion data and executes directly
    through the security pipeline without requiring human approval.

    When to use:
    - Use this tool to find Notion pages by keyword or title, or to discover
      a page's `page_id` before calling `notion_get_page_content`,
      `notion_create_page`, or `notion_update_page`.

    Parameters:
    - query: Required non-empty search string (1-200 characters; leading and
      trailing whitespace is stripped, whitespace-only values are rejected).
    - limit: Optional integer controlling the maximum number of results
      returned (minimum 1, maximum 20, default 10).
    """

    result = secure_execute(
        "notion_search_pages",
        SearchInput,
        {"query": query, "limit": limit},
        search_pages
    )
    return format_tool_execution_result(
        result,
        success_message="Notion pages retrieved successfully",
    )


@mcp.tool()
def notion_get_page_content(
    page_id: Annotated[
        str,
        Field(
            min_length=32,
            max_length=36,
            description=(
                "Required Notion page ID as a 32-character hexadecimal string "
                "or a 36-character hyphenated UUID (8-4-4-4-12)."
            ),
        ),
    ],
) -> CallToolResult:
    """Retrieve the text content of an accessible Notion page.

    Read-only operation: does not modify any Notion data and executes directly
    through the security pipeline without requiring human approval.

    When to use:
    - Use this tool when you already have a Notion `page_id` and need to read
      the page's text blocks. If you do not know the `page_id`, call
      `notion_search_pages` first.

    Parameters:
    - page_id: Required Notion page identifier. Must be a valid Notion UUID
      formatted as either 32 hexadecimal characters (no hyphens) or 36
      characters with hyphens (`8-4-4-4-12`).
    """

    result = secure_execute(
        "notion_get_page_content",
        PageInput,
        {"page_id": page_id},
        get_page_content
    )
    return format_tool_execution_result(
        result,
        success_message="Notion page content retrieved successfully",
    )


@mcp.tool()
def notion_create_page(
    parent_page_id: Annotated[
        str,
        Field(
            min_length=32,
            max_length=36,
            description=(
                "Required parent Notion page ID where the child page will be created, "
                "as a 32-character hexadecimal string or a 36-character hyphenated UUID (8-4-4-4-12)."
            ),
        ),
    ],
    title: Annotated[
        str,
        Field(
            min_length=1,
            max_length=100,
            description=(
                "Required title for the new Notion page "
                "(1 to 100 non-whitespace characters)."
            ),
        ),
    ],
    content: Annotated[
        str,
        Field(
            min_length=1,
            max_length=2000,
            description=(
                "Required initial paragraph text content for the new Notion page "
                "(1 to 2000 non-whitespace characters)."
            ),
        ),
    ],
) -> CallToolResult:
    """Create a new child Notion page under an existing parent page.

    Write operation — human approval required: this tool does not create the
    page immediately. Submitting a valid request creates a pending approval
    request and returns an `approval_id` that must be approved and executed
    through the human-in-the-loop (HITL) approval workflow before execution.

    Parameters:
    - parent_page_id: Required Notion ID of the existing parent page. Must be a
      valid 32-character hexadecimal ID or 36-character hyphenated UUID (`8-4-4-4-12`).
    - title: Required non-empty title for the new page (1-100 characters;
      whitespace-only values are rejected).
    - content: Required non-empty initial paragraph text for the new page
      (1-2000 characters; whitespace-only values are rejected).
    """

    result = secure_execute(
        "notion_create_page",
        CreatePageInput,
        {
            "parent_page_id": parent_page_id,
            "title": title,
            "content": content
        },
        create_page
    )
    return format_tool_execution_result(
        result,
        success_message="Notion page created successfully",
    )


@mcp.tool()
def notion_update_page(
    page_id: Annotated[
        str,
        Field(
            min_length=32,
            max_length=36,
            description=(
                "Required Notion page ID to update, as a 32-character hexadecimal string "
                "or a 36-character hyphenated UUID (8-4-4-4-12)."
            ),
        ),
    ],
    new_title: Annotated[
        str,
        Field(
            min_length=1,
            max_length=100,
            description=(
                "Required new title for the existing Notion page "
                "(1 to 100 non-whitespace characters)."
            ),
        ),
    ],
) -> CallToolResult:
    """Update the title of an existing Notion page.

    Write operation — human approval required: this tool does not update the
    page immediately. Submitting a valid request creates a pending approval
    request and returns an `approval_id` that must be approved and executed
    through the human-in-the-loop (HITL) approval workflow before execution.

    Parameters:
    - page_id: Required Notion ID of the page to rename. Must be a valid
      32-character hexadecimal ID or 36-character hyphenated UUID (`8-4-4-4-12`).
    - new_title: Required non-empty replacement title (1-100 characters;
      whitespace-only values are rejected).
    """

    result = secure_execute(
        "notion_update_page",
        UpdatePageInput,
        {
            "page_id": page_id,
            "new_title": new_title
        },
        update_page_title
    )
    return format_tool_execution_result(
        result,
        success_message="Notion page title updated successfully",
    )


# ==========================================
# PHASE 4: HUMAN-IN-THE-LOOP APPROVAL TOOLS
# ==========================================


def _hitl_preflight(tool_name: str, approval_id: str | None = None) -> tuple[str | None, dict | None]:
    """Run rate limit, policy, and optional approval_id validation (fail closed)."""
    try:
        allowed, retry_after = rate_limiter.check("default")
        if not allowed:
            write_audit_log(tool_name, "BLOCKED", f"Rate limit exceeded (retry_after={retry_after}s)")
            return None, {
                "success": False,
                "error_code": ErrorCode.RATE_LIMITED.value,
                "error": f"Rate limit exceeded. Retry after {retry_after} seconds.",
                "retryable": True,
            }

        policy = check_policy(tool_name)
        if not isinstance(policy, dict) or not policy.get("allowed", False):
            reason = policy.get("reason", "Operation denied by policy") if isinstance(policy, dict) else "Operation denied by policy"
            write_audit_log(tool_name, "BLOCKED", reason)
            return None, {
                "success": False,
                "error_code": ErrorCode.POLICY_DENIED.value,
                "error": reason,
                "retryable": False,
            }

        auth = authorize_client(tool_name, "default")
        if not isinstance(auth, dict) or not auth.get("allowed", False):
            reason = auth.get("reason", "Client is not authorized") if isinstance(auth, dict) else "Client is not authorized"
            write_audit_log(tool_name, "BLOCKED", reason)
            return None, {
                "success": False,
                "error_code": ErrorCode.POLICY_DENIED.value,
                "error": reason,
                "retryable": False,
            }

        if approval_id is not None:
            validated = ApprovalIdInput.model_validate({"approval_id": approval_id})
            return validated.approval_id, None

        return None, None
    except Exception:
        write_audit_log(tool_name, "BLOCKED", "HITL preflight validation failed")
        return None, {
            "success": False,
            "error_code": ErrorCode.VALIDATION_ERROR.value,
            "error": "The provided input parameters are invalid.",
            "retryable": False,
        }


@mcp.tool()
def notion_list_pending_approvals():
    """List all Notion operations waiting for human approval."""

    _, err = _hitl_preflight("notion_list_pending_approvals")
    if err is not None:
        return err

    pending_requests = approval_manager.get_pending_requests()

    return redact_data({
        "success": True,
        "total": len(pending_requests),
        "pending_approvals": pending_requests,
    })


@mcp.tool()
def notion_approve_request(approval_id: str):
    """Approve a pending Notion operation."""

    validated_id, err = _hitl_preflight("notion_approve_request", approval_id)
    if err is not None:
        return err

    result = approval_manager.approve_request(validated_id)

    if result["success"]:
        write_audit_log(
            "notion_approve_request",
            "APPROVED",
            f"Approval request {validated_id} approved",
        )
    else:
        write_audit_log(
            "notion_approve_request",
            "BLOCKED",
            result["error"],
        )

    return redact_data(result)


@mcp.tool()
def notion_reject_request(approval_id: str):
    """Reject a pending Notion operation."""

    validated_id, err = _hitl_preflight("notion_reject_request", approval_id)
    if err is not None:
        return err

    result = approval_manager.reject_request(validated_id)

    if result["success"]:
        write_audit_log(
            "notion_reject_request",
            "REJECTED",
            f"Approval request {validated_id} rejected",
        )
    else:
        write_audit_log(
            "notion_reject_request",
            "BLOCKED",
            result["error"],
        )

    return redact_data(result)


@mcp.tool()
def notion_execute_approved_request(approval_id: str):
    """
    Execute a Notion operation after human approval.

    The security pipeline checks approval status,
    input validation, guardrails and write policy
    before executing the operation.
    """

    validated_id, err = _hitl_preflight("notion_execute_approved_request", approval_id)
    if err is not None:
        return err

    return execute_approved_request(validated_id)

