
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
