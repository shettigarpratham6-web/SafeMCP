
from src.server.instance import mcp

# Importing tools registers them with the MCP server
import src.server.tools

if __name__ == "__main__":
    print("Starting SafeMCP server...", file=__import__("sys").stderr)

    mcp.run(transport="stdio")