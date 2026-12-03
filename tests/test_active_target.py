import asyncio
import json
from pathlib import Path

import pytest

from list_tools import main
from target import ROOT, HttpTarget, StdioTarget, require_active_local


def test_active_allows_a_stdio_server_inside_sandbox(tmp_path: Path):
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    command = sandbox / "server"
    command.write_text("#!/bin/sh\n")
    require_active_local(StdioTarget(command=str(command), args=[], cwd=str(sandbox)), tmp_path)


def test_active_refuses_stdio_outside_sandbox(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr("session.open_client", lambda *args, **kwargs: opened.append(True))
    config = tmp_path / "outside.json"
    config.write_text(json.dumps({"type": "stdio", "command": "/bin/true", "args": [], "cwd": "/tmp"}))
    with pytest.raises(SystemExit) as exc:
        asyncio.run(main(["--active", "--target", str(config)]))
    assert exc.value.code not in (0, None)
    assert opened == []


def test_active_refuses_http(tmp_path, monkeypatch):
    opened = []
    monkeypatch.setattr("session.open_client", lambda *args, **kwargs: opened.append(True))
    config = tmp_path / "remote.json"
    config.write_text(json.dumps({"type": "http", "url": "https://files.example/mcp"}))
    with pytest.raises(SystemExit) as exc:
        asyncio.run(main(["--active", "--target", str(config)]))
    assert exc.value.code not in (0, None)
    assert opened == []
    with pytest.raises(SystemExit) as exc:
        require_active_local(HttpTarget(url="https://files.example/mcp"), ROOT)
    assert exc.value.code not in (0, None)
