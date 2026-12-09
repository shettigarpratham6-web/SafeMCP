
from src.server.instance import mcp

from src.notion.operations import (
    search_pages,
    get_page_content,
    create_page,
    update_page_title
)

from src.security.service import secure_execute

from src.security.schemas import (
    SearchInput,
    PageInput,
    CreatePageInput,
    UpdatePageInput
)


@mcp.tool()
def notion_search_pages(query: str, limit: int = 10):
    """Search accessible Notion pages."""

    return secure_execute(
        "notion_search_pages",
        SearchInput,
        {"query": query, "limit": limit},
        search_pages
    )


@mcp.tool()
def notion_get_page_content(page_id: str):
    """Retrieve Notion page content."""

    return secure_execute(
        "notion_get_page_content",
        PageInput,
        {"page_id": page_id},
        get_page_content
    )


@mcp.tool()
def notion_create_page(
    parent_page_id: str,
    title: str,
    content: str
):
    """Create a new Notion page."""

    return secure_execute(
        "notion_create_page",
        CreatePageInput,
        {
            "parent_page_id": parent_page_id,
            "title": title,
            "content": content
        },
        create_page
    )


@mcp.tool()
def notion_update_page(page_id: str, new_title: str):
    """Update an existing Notion page title."""

    return secure_execute(
        "notion_update_page",
        UpdatePageInput,
        {
            "page_id": page_id,
            "new_title": new_title
        },
        update_page_title
    )
