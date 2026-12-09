
from src.notion.client import notion

def search_pages(query: str, limit: int = 10):
    """Search accessible Notion pages by title."""

    if not query.strip():
        raise ValueError("Search query cannot be empty.")

    if not 1 <= limit <= 100:
        raise ValueError("Limit must be between 1 and 100.")

    response = notion.search(
        query=query,
        filter={
            "property": "object",
            "value": "page"
        },
        page_size=limit
    )

    results = []

    for page in response.get("results", []):
        properties = page.get("properties", {})

        title = "Untitled"

        for property_data in properties.values():
            if property_data.get("type") == "title":
                title_parts = property_data.get("title", [])
                title = "".join(
                    part.get("plain_text", "")
                    for part in title_parts
                )
                break

        results.append({
            "id": page.get("id"),
            "title": title,
            "url": page.get("url")
        })

    return results

def get_page_content(page_id: str):
    """Retrieve text content from an accessible Notion page."""

    if not page_id.strip():
        raise ValueError("Page ID cannot be empty.")

    blocks = []
    cursor = None

    while True:
        params = {
            "block_id": page_id,
            "page_size": 100
        }

        if cursor:
            params["start_cursor"] = cursor

        response = notion.blocks.children.list(**params)

        for block in response.get("results", []):
            block_type = block.get("type")
            block_data = block.get(block_type, {})

            rich_text = block_data.get("rich_text", [])

            text = "".join(
                item.get("plain_text", "")
                for item in rich_text
            )

            if text:
                blocks.append({
                    "type": block_type,
                    "text": text
                })

        if not response.get("has_more"):
            break

        cursor = response.get("next_cursor")

    return {
        "page_id": page_id,
        "content": blocks
    }

def create_page(
    parent_page_id: str,
    title: str,
    content: str
):
    """Create a child page inside an accessible Notion page."""

    if not parent_page_id.strip():
        raise ValueError("Parent page ID cannot be empty.")

    if not title.strip():
        raise ValueError("Page title cannot be empty.")

    if not content.strip():
        raise ValueError("Page content cannot be empty.")

    page = notion.pages.create(
        parent={
            "type": "page_id",
            "page_id": parent_page_id
        },
        properties={
            "title": {
                "title": [
                    {
                        "text": {
                            "content": title
                        }
                    }
                ]
            }
        },
        children=[
            {
                "object": "block",
                "type": "paragraph",
                "paragraph": {
                    "rich_text": [
                        {
                            "type": "text",
                            "text": {
                                "content": content
                            }
                        }
                    ]
                }
            }
        ]
    )

    return {
        "success": True,
        "page_id": page.get("id"),
        "title": title,
        "url": page.get("url")
    }


def update_page_title(page_id: str, new_title: str):
    """Update the title of an existing Notion page."""

    if not page_id.strip():
        raise ValueError("Page ID cannot be empty.")

    if not new_title.strip():
        raise ValueError("New title cannot be empty.")

    page = notion.pages.update(
        page_id=page_id,
        properties={
            "title": {
                "title": [
                    {
                        "text": {
                            "content": new_title
                        }
                    }
                ]
            }
        }
    )

    return {
        "success": True,
        "page_id": page.get("id"),
        "new_title": new_title,
        "url": page.get("url")
    }
