
from notion_client import Client
from src.utils.config import settings


# Initialize Notion client
notion = Client(
    auth=settings.notion_token
)


def verify_connection():
    try:
        user = notion.users.me()

        print("Successfully connected to Notion!")
        print("Integration:", user.get("name"))
        print("Integration ID:", user.get("id"))

    except Exception as error:
        print("Connection failed:", error)


if __name__ == "__main__":
    verify_connection()
