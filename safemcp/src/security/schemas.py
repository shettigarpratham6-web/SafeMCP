
import re
from pydantic import BaseModel, ConfigDict, Field, field_validator


NOTION_ID_PATTERN = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$"
)
UUID_PATTERN = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)


def _reject_control_chars(value: str, allow_newlines: bool = False) -> str:
    """Reject null bytes and unexpected ASCII control characters."""
    if not isinstance(value, str):
        raise ValueError("Value must be a string.")
    allowed = {"\n", "\r", "\t"} if allow_newlines else set()
    for ch in value:
        code = ord(ch)
        if (code < 32 or code == 127) and ch not in allowed:
            raise ValueError("Value contains disallowed control characters.")
    return value


def _validate_non_empty_text(value: str, allow_newlines: bool = False) -> str:
    """Reject control characters and empty or whitespace-only text."""
    _reject_control_chars(value, allow_newlines=allow_newlines)
    if not value.strip():
        raise ValueError("Value must not be empty or whitespace-only.")
    return value


def _validate_notion_id(value: str) -> str:
    """Validate Notion page ID as 32-char hex or 36-char hyphenated UUID."""
    _reject_control_chars(value)
    if not NOTION_ID_PATTERN.fullmatch(value):
        raise ValueError(
            "Invalid Notion page ID format. Expected a 32-character hexadecimal ID "
            "or a 36-character hyphenated UUID (8-4-4-4-12)."
        )
    return value


class SearchInput(BaseModel):
    """Validated input schema for searching accessible Notion pages."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    query: str = Field(
        ...,
        min_length=1,
        max_length=200,
        description=(
            "Search query text used to match accessible Notion page titles. "
            "Must be 1 to 200 non-whitespace characters."
        ),
    )
    limit: int = Field(
        default=10,
        ge=1,
        le=20,
        description=(
            "Maximum number of matching Notion pages to return. "
            "Must be an integer between 1 and 20 (default: 10)."
        ),
    )

    @field_validator("query", mode="before")
    @classmethod
    def validate_query_not_blank(cls, value: str) -> str:
        return _validate_non_empty_text(value)

    @field_validator("limit", mode="before")
    @classmethod
    def validate_limit_strict_int(cls, value: object) -> int:
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError("Limit must be an integer.")
        return value


class PageInput(BaseModel):
    """Validated input schema for retrieving a Notion page's content."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    page_id: str = Field(
        ...,
        min_length=32,
        max_length=36,
        description=(
            "Target Notion page ID. Must be a 32-character hexadecimal ID "
            "or a 36-character hyphenated UUID (8-4-4-4-12)."
        ),
    )

    @field_validator("page_id")
    @classmethod
    def validate_page_id(cls, value: str) -> str:
        return _validate_notion_id(value)


class CreatePageInput(BaseModel):
    """Validated input schema for creating a new child Notion page."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    parent_page_id: str = Field(
        ...,
        min_length=32,
        max_length=36,
        description=(
            "Parent Notion page ID under which the new page will be created. "
            "Must be a 32-character hexadecimal ID or a 36-character hyphenated UUID (8-4-4-4-12)."
        ),
    )
    title: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description=(
            "Title for the new Notion page. "
            "Must be 1 to 100 non-whitespace characters."
        ),
    )
    content: str = Field(
        ...,
        min_length=1,
        max_length=2000,
        description=(
            "Paragraph text content for the new Notion page. "
            "Must be 1 to 2000 non-whitespace characters."
        ),
    )

    @field_validator("parent_page_id")
    @classmethod
    def validate_parent_page_id(cls, value: str) -> str:
        return _validate_notion_id(value)

    @field_validator("title", mode="before")
    @classmethod
    def validate_title_not_blank(cls, value: str) -> str:
        return _validate_non_empty_text(value)

    @field_validator("content", mode="before")
    @classmethod
    def validate_content_not_blank(cls, value: str) -> str:
        return _validate_non_empty_text(value, allow_newlines=True)


class UpdatePageInput(BaseModel):
    """Validated input schema for updating an existing Notion page title."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    page_id: str = Field(
        ...,
        min_length=32,
        max_length=36,
        description=(
            "Target Notion page ID to update. Must be a 32-character hexadecimal ID "
            "or a 36-character hyphenated UUID (8-4-4-4-12)."
        ),
    )
    new_title: str = Field(
        ...,
        min_length=1,
        max_length=100,
        description=(
            "New title for the Notion page. "
            "Must be 1 to 100 non-whitespace characters."
        ),
    )

    @field_validator("page_id")
    @classmethod
    def validate_page_id(cls, value: str) -> str:
        return _validate_notion_id(value)

    @field_validator("new_title", mode="before")
    @classmethod
    def validate_new_title_not_blank(cls, value: str) -> str:
        return _validate_non_empty_text(value)


class ApprovalIdInput(BaseModel):
    """Validated input schema for HITL approval operations."""

    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    approval_id: str = Field(
        ...,
        min_length=36,
        max_length=36,
        description="Approval request UUID (8-4-4-4-12).",
    )

    @field_validator("approval_id")
    @classmethod
    def validate_approval_id(cls, value: str) -> str:
        _reject_control_chars(value)
        if not UUID_PATTERN.fullmatch(value):
            raise ValueError("Invalid approval ID format. Expected a UUID (8-4-4-4-12).")
        return value
