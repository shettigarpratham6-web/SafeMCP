from src.server.instance import mcp

from src.notion.operations import (
    search_pages,
    get_page_content,
    create_page,
    update_page_title
)

@mcp.tool()
def notion_search_pages(query: str, limit: int = 10):
    """
    Search accessible Notion pages using their titles.

    Args:
        query: Text to search for.
        limit: Maximum number of pages to return.
    """
    return search_pages(query, limit)

@mcp.tool()
def notion_get_page_content(page_id: str):
    """
    Retrieve text content from a Notion page.

    Args:
        page_id: ID of the Notion page.
    """
    return get_page_content(page_id)

@mcp.tool()
def notion_create_page(
    parent_page_id: str,
    title: str,
    content: str
):
    """
    Create a new child page inside a Notion page.

    Args:
        parent_page_id: ID of the parent Notion page.
        title: Title of the new page.
        content: Text content of the new page.
    """
    return create_page(parent_page_id, title, content)


@mcp.tool()
def notion_update_page(page_id: str, new_title: str):
    """
    Update the title of an existing Notion page.

    Args:
        page_id: ID of the page to update.
        new_title: New title for the page.
    """
    return update_page_title(page_id, new_title)