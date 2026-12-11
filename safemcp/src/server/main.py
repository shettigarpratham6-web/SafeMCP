import importlib
import os
import signal
import sys
import traceback

import anyio
from pydantic import ValidationError


DISCONNECT_EXCEPTIONS = (
    EOFError,
    BrokenPipeError,
    ConnectionResetError,
    anyio.EndOfStream,
    anyio.BrokenResourceError,
    anyio.ClosedResourceError,
)


def log_stderr(message: str) -> None:
    """Write server lifecycle and error messages to stderr (never stdout)."""
    print(f"[SafeMCP] {message}", file=sys.stderr, flush=True)


def _is_disconnect_exception(exc: BaseException) -> bool:
    """Return True if exc (or all leaves of an ExceptionGroup) represents client disconnect."""
    if isinstance(exc, BaseExceptionGroup):
        return bool(exc.exceptions) and all(
            _is_disconnect_exception(sub) for sub in exc.exceptions
        )
    return isinstance(exc, DISCONNECT_EXCEPTIONS)


def validate_startup_config(settings_obj) -> None:
    """Validate required configuration before starting the MCP server."""
    notion_token = getattr(settings_obj, "notion_token", "")
    if not isinstance(notion_token, str) or not notion_token.strip():
        raise ValueError("NOTION_TOKEN is missing or empty.")

    audit_log_path = getattr(settings_obj, "audit_log_path", "")
    if not isinstance(audit_log_path, str) or not audit_log_path.strip():
        raise ValueError("AUDIT_LOG_PATH must be a non-empty file path.")

    log_dir = os.path.dirname(audit_log_path) or "."
    os.makedirs(log_dir, exist_ok=True)


def initialize_server():
    """Load configuration, validate startup state, and register MCP tools."""
    config_module = importlib.import_module("src.utils.config")
    validate_startup_config(config_module.settings)

    instance_module = importlib.import_module("src.server.instance")
    # Importing tools registers them with the MCP server
    importlib.import_module("src.server.tools")
    return instance_module.mcp


def cleanup_resources() -> None:
    """Clean up initialized client resources during server shutdown."""
    client_module = sys.modules.get("src.notion.client")
    if client_module is not None:
        notion_client = getattr(client_module, "notion", None)
        if notion_client is not None and hasattr(notion_client, "close"):
            try:
                notion_client.close()
            except Exception as exc:
                log_stderr(f"Error closing Notion client during shutdown: {exc}")


def _handle_sigterm(signum, frame) -> None:
    raise SystemExit(0)


def main() -> int:
    """Run the SafeMCP stdio server with graceful startup and shutdown handling."""
    previous_sigterm = None
    has_sigterm = hasattr(signal, "SIGTERM")
    if has_sigterm:
        previous_sigterm = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, _handle_sigterm)

    try:
        log_stderr("Initializing SafeMCP server...")
        mcp = initialize_server()
        log_stderr("Starting SafeMCP server (stdio transport)...")
        mcp.run(transport="stdio")
        log_stderr("MCP client disconnected; SafeMCP server stopped.")
        return 0

    except (ValidationError, ValueError) as exc:
        if isinstance(exc, ValidationError):
            log_stderr("Startup failed: invalid or missing server configuration.")
        else:
            log_stderr(f"Startup failed: {exc}")
        return 1

    except KeyboardInterrupt:
        log_stderr("Shutdown signal (SIGINT) received; stopping SafeMCP server.")
        return 0

    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 0
        if code == 0:
            log_stderr("Shutdown signal received; stopping SafeMCP server.")
        else:
            log_stderr(f"SafeMCP server exiting with code {code}.")
        return code

    except BaseException as exc:
        if _is_disconnect_exception(exc):
            log_stderr("MCP client disconnected; shutting down SafeMCP server.")
            return 0
        from src.security.redaction import redact_text

        log_stderr(f"Unexpected server runtime error: {type(exc).__name__}: {redact_text(str(exc))}")
        return 1

    finally:
        cleanup_resources()
        if has_sigterm and previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
        log_stderr("SafeMCP server shutdown complete.")


if __name__ == "__main__":
    sys.exit(main())
