import json
from pathlib import Path

import pytest

from target import (
    HttpTarget,
    StdioTarget,
    TargetConfigError,
    load_lab,
    load_target_text,
    public_view,
)

ROOT = Path(__file__).resolve().parent.parent


def test_parses_stdio_and_http():
    stdio = load_target_text(
        json.dumps(
            {
                "type": "stdio",
                "command": "uvx",
                "args": ["some-mcp"],
                "env": {"TOKEN": "secret-value"},
                "cwd": "/tmp/work",
            }
        )
    )
    http = load_target_text(
        json.dumps({"type": "http", "url": "https://mcp.example/mcp", "headers": {"Authorization": "secret-value"}})
    )
    assert isinstance(stdio, StdioTarget)
    assert stdio.command == "uvx"
    assert stdio.env == {"TOKEN": "secret-value"}
    assert isinstance(http, HttpTarget)
    assert http.url == "https://mcp.example/mcp"


def test_mcp_servers_format_needs_a_choice_when_several():
    raw = json.dumps(
        {
            "mcpServers": {
                "local": {"command": "echo", "args": ["a"]},
                "remote": {"url": "https://mcp.example/mcp"},
            }
        }
    )
    with pytest.raises(TargetConfigError, match="--server"):
        load_target_text(raw)
    chosen = load_target_text(raw, server="remote")
    assert isinstance(chosen, HttpTarget)
    assert chosen.name == "remote"


def test_invalid_config_is_a_clear_error():
    with pytest.raises(TargetConfigError, match="command"):
        load_target_text(json.dumps({"type": "stdio", "args": []}))
    with pytest.raises(TargetConfigError, match="JSON"):
        load_target_text("{")


def test_public_view_hides_env_and_headers():
    target = load_target_text(
        json.dumps(
            {
                "type": "stdio",
                "name": "notes",
                "command": "npx",
                "args": ["server"],
                "env": {"API_KEY": "sk-ant-abcdefghijklmnopqrst"},
            }
        )
    )
    rendered = json.dumps(public_view(target))
    assert "sk-ant-abcdefghijklmnopqrst" not in rendered
    assert public_view(target)["env"] == {"API_KEY": "***"}
    http = load_target_text(
        json.dumps({"type": "http", "url": "https://mcp.example/mcp", "headers": {"Authorization": "Bearer secret"}})
    )
    assert "Bearer secret" not in json.dumps(public_view(http))
    assert public_view(http)["headers"] == {"Authorization": "***"}


def test_lab_fallback_mounts_the_project_sandbox():
    sandbox = ROOT / "sandbox"
    target = load_lab(sandbox)
    assert target.command == "docker"
    assert target.name == "lab"
    assert f"{sandbox.resolve()}:/sandbox:ro" in target.args
    assert "veilmcp-lab-filesystem" in target.args
