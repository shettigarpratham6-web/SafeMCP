from src.server.instance import mcp

from src.notion.operations import (
    search_pages,
    get_page_content,
    create_page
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