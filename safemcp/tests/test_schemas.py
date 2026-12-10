import asyncio
import pytest
from pydantic import ValidationError

import src.server.tools  # noqa: F401 - registers tools on mcp
from src.server.instance import mcp
from src.security.schemas import (
    CreatePageInput,
    PageInput,
    SearchInput,
    UpdatePageInput,
)


VALID_UUID_HYPHENATED = "12345678-1234-1234-1234-123456789012"
VALID_UUID_COMPACT = "12345678123412341234123456789012"


def test_search_input_defaults_and_whitespace_stripping():
    data = SearchInput(query="  Project Notes  ")
    assert data.query == "Project Notes"
    assert data.limit == 10


@pytest.mark.parametrize("query", ["", "   ", "\t\n"])
def test_search_input_rejects_empty_and_whitespace(query):
    with pytest.raises(ValidationError):
        SearchInput(query=query)


def test_search_input_rejects_query_over_max_length():
    with pytest.raises(ValidationError):
        SearchInput(query="a" * 201)


@pytest.mark.parametrize("limit", [0, -1, 21, 100])
def test_search_input_rejects_out_of_range_limit(limit):
    with pytest.raises(ValidationError):
        SearchInput(query="SafeMCP", limit=limit)


@pytest.mark.parametrize("page_id", [VALID_UUID_HYPHENATED, VALID_UUID_COMPACT])
def test_page_input_accepts_valid_notion_ids(page_id):
    data = PageInput(page_id=f"  {page_id}  ")
    assert data.page_id == page_id


@pytest.mark.parametrize(
    "bad_id",
    [
        "",
        "   ",
        "1234",
        "zzzzzzzz-zzzz-zzzz-zzzz-zzzzzzzzzzzz",
        "12345678-12345678-12345678-12345678",
        "12345678-1234-1234-1234-12345678901g",
        "not-a-valid-page-id-at-all-12345",
    ],
)
def test_page_input_rejects_invalid_notion_ids(bad_id):
    with pytest.raises(ValidationError):
        PageInput(page_id=bad_id)


def test_create_page_input_accepts_valid_data():
    data = CreatePageInput(
        parent_page_id=VALID_UUID_COMPACT,
        title="Release Checklist",
        content="Initial page body",
    )
    assert data.parent_page_id == VALID_UUID_COMPACT
    assert data.title == "Release Checklist"
    assert data.content == "Initial page body"


@pytest.mark.parametrize(
    "kwargs",
    [
        {"parent_page_id": "invalid-id", "title": "Title", "content": "Body"},
        {"parent_page_id": VALID_UUID_HYPHENATED, "title": "   ", "content": "Body"},
        {"parent_page_id": VALID_UUID_HYPHENATED, "title": "Title", "content": "   "},
        {"parent_page_id": VALID_UUID_HYPHENATED, "title": "t" * 101, "content": "Body"},
        {"parent_page_id": VALID_UUID_HYPHENATED, "title": "Title", "content": "c" * 2001},
    ],
)
def test_create_page_input_rejects_invalid_fields(kwargs):
    with pytest.raises(ValidationError):
        CreatePageInput(**kwargs)


def test_update_page_input_accepts_valid_and_rejects_invalid():
    valid = UpdatePageInput(page_id=VALID_UUID_HYPHENATED, new_title="Updated Title")
    assert valid.page_id == VALID_UUID_HYPHENATED
    assert valid.new_title == "Updated Title"

    with pytest.raises(ValidationError):
        UpdatePageInput(page_id="bad-id", new_title="Updated Title")

    with pytest.raises(ValidationError):
        UpdatePageInput(page_id=VALID_UUID_HYPHENATED, new_title="   ")

    with pytest.raises(ValidationError):
        UpdatePageInput(page_id=VALID_UUID_HYPHENATED, new_title="x" * 101)


def test_schemas_reject_unexpected_fields():
    with pytest.raises(ValidationError):
        SearchInput(query="SafeMCP", unexpected="extra")


def test_mcp_tools_discoverable_with_schemas_and_descriptions():
    tools = asyncio.run(mcp.list_tools())
    by_name = {tool.name: tool for tool in tools}

    expected_tools = {
        "notion_search_pages",
        "notion_get_page_content",
        "notion_create_page",
        "notion_update_page",
    }
    assert expected_tools.issubset(by_name.keys())

    for name in expected_tools:
        tool = by_name[name]
        assert tool.description and len(tool.description.strip()) > 30
        props = tool.input_schema.get("properties", {})
        for prop_schema in props.values():
            assert "description" in prop_schema and prop_schema["description"]

    search_props = by_name["notion_search_pages"].input_schema["properties"]
    assert search_props["query"]["minLength"] == 1
    assert search_props["query"]["maxLength"] == 200
    assert search_props["limit"]["default"] == 10
    assert search_props["limit"]["minimum"] == 1
    assert search_props["limit"]["maximum"] == 20
