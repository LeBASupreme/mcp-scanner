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
    scrub,
    secret_values,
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


def test_public_view_hides_secret_args():
    key = "sk-ant-" + "b" * 24
    target = StdioTarget(
        command="npx",
        args=[
            "srv",
            "--token",
            "plain-value-1",
            "--api-key=plain-value-2",
            "-e",
            "GITHUB_TOKEN=plain-value-3",
            key,
            "--repository",
            "./repo",
        ],
    )
    view = public_view(target)
    rendered = json.dumps(view)
    for secret in ("plain-value-1", "plain-value-2", "plain-value-3", key):
        assert secret not in rendered
    assert view["args"] == [
        "srv",
        "--token",
        "***",
        "--api-key=***",
        "-e",
        "GITHUB_TOKEN=***",
        "***",
        "--repository",
        "./repo",
    ]
    hidden = secret_values(target)
    assert {"plain-value-1", "plain-value-2", "plain-value-3", key} <= set(hidden)


def test_public_view_hides_url_credentials_and_sensitive_query():
    target = HttpTarget(url="https://user:hunter2@mcp.example/mcp?api_key=abc123&transport=sse")
    view = public_view(target)
    assert view["url"] == "https://***@mcp.example/mcp?api_key=***&transport=sse"
    assert {"hunter2", "abc123", "user"} <= set(secret_values(target))


def test_secret_values_include_the_bearer_credential():
    target = HttpTarget(url="https://mcp.example/mcp", headers={"Authorization": "Bearer tok-123456"})
    assert "tok-123456" in secret_values(target)
    assert scrub("server said tok-123456 is bad", secret_values(target)) == "server said *** is bad"


def test_scrub_ignores_short_values_and_masks_known_keys():
    target = StdioTarget(command="srv", args=[], env={"DEBUG": "1", "TOKEN": "super-secret"})
    text = scrub("scan exceeded 120s with super-secret and sk-ant-" + "c" * 24, secret_values(target))
    assert text == "scan exceeded 120s with *** and ***"


def test_lab_fallback_mounts_the_project_sandbox():
    sandbox = ROOT / "sandbox"
    target = load_lab(sandbox)
    assert target.command == "docker"
    assert target.name == "lab"
    assert f"{sandbox.resolve()}:/sandbox:ro" in target.args
    assert "veilmcp-lab-filesystem" in target.args
