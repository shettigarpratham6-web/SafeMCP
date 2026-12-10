import asyncio
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import anyio
import pytest
from mcp.client.session import ClientSession
from mcp.client.stdio import StdioServerParameters, stdio_client
from pydantic import ValidationError

from src.server import main as server_main


PROJECT_ROOT = Path(__file__).resolve().parent.parent


def test_normal_startup_and_cleanup(monkeypatch, capsys):
    closed = []
    fake_notion = SimpleNamespace(close=lambda: closed.append(True))
    fake_mcp = SimpleNamespace(run=lambda transport="stdio": None)

    monkeypatch.setattr(server_main, "initialize_server", lambda: fake_mcp)
    monkeypatch.setitem(
        sys.modules,
        "src.notion.client",
        SimpleNamespace(notion=fake_notion),
    )

    exit_code = server_main.main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert closed == [True]
    assert captured.out == ""
    assert "Starting SafeMCP server" in captured.err
    assert "shutdown complete" in captured.err


def test_startup_failure_missing_config_subprocess(tmp_path):
    env = os.environ.copy()
    env.pop("NOTION_TOKEN", None)
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    proc = subprocess.run(
        [sys.executable, "-m", "src.server.main"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
    )

    assert proc.returncode == 1
    assert proc.stdout == ""
    assert "Startup failed" in proc.stderr


def test_validate_startup_config_rejects_empty_token(tmp_path):
    bad_settings = SimpleNamespace(
        notion_token="   ",
        audit_log_path=str(tmp_path / "audit.jsonl"),
    )
    with pytest.raises(ValueError, match="NOTION_TOKEN"):
        server_main.validate_startup_config(bad_settings)


def test_startup_failure_validation_error_in_main(monkeypatch, capsys):
    def raise_validation():
        raise ValidationError.from_exception_data("Settings", [])

    monkeypatch.setattr(server_main, "initialize_server", raise_validation)

    exit_code = server_main.main()
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Startup failed" in captured.err


@pytest.mark.parametrize(
    "disconnect_exc",
    [
        BrokenPipeError("client closed pipe"),
        EOFError("eof"),
        anyio.EndOfStream(),
        ExceptionGroup("eg", [anyio.BrokenResourceError()]),
    ],
)
def test_client_disconnection_exits_cleanly(monkeypatch, capsys, disconnect_exc):
    def fake_run(transport="stdio"):
        raise disconnect_exc

    monkeypatch.setattr(
        server_main,
        "initialize_server",
        lambda: SimpleNamespace(run=fake_run),
    )

    exit_code = server_main.main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out == ""
    assert "disconnected" in captured.err.lower()
    assert "shutdown complete" in captured.err


def test_keyboard_interrupt_shuts_down_cleanly(monkeypatch, capsys):
    def fake_run(transport="stdio"):
        raise KeyboardInterrupt()

    monkeypatch.setattr(
        server_main,
        "initialize_server",
        lambda: SimpleNamespace(run=fake_run),
    )

    exit_code = server_main.main()
    captured = capsys.readouterr()

    assert exit_code == 0
    assert captured.out == ""
    assert "SIGINT" in captured.err


def test_unexpected_runtime_error_not_swallowed(monkeypatch, capsys):
    def fake_run(transport="stdio"):
        raise RuntimeError("boom")

    monkeypatch.setattr(
        server_main,
        "initialize_server",
        lambda: SimpleNamespace(run=fake_run),
    )

    exit_code = server_main.main()
    captured = capsys.readouterr()

    assert exit_code == 1
    assert captured.out == ""
    assert "Unexpected server runtime error" in captured.err
    assert "RuntimeError: boom" in captured.err


def test_stdio_client_connect_disconnect_and_reconnect():
    env = os.environ.copy()
    env.setdefault("NOTION_TOKEN", "test_token_for_stdio_lifecycle")
    env["PYTHONPATH"] = str(PROJECT_ROOT)

    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "src.server.main"],
        env=env,
        cwd=str(PROJECT_ROOT),
    )

    async def connect_once():
        async with stdio_client(server_params) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                await session.initialize()
                tools_result = await session.list_tools()
                return {t.name for t in tools_result.tools}

    first_tools = asyncio.run(connect_once())
    second_tools = asyncio.run(connect_once())

    expected = {
        "notion_search_pages",
        "notion_get_page_content",
        "notion_create_page",
        "notion_update_page",
    }
    assert expected.issubset(first_tools)
    assert expected.issubset(second_tools)
