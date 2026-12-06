import asyncio
import json
import os
from pathlib import Path

import pytest

from list_tools import main
from target import ROOT, HttpTarget, StdioTarget, require_active_local


def _sandbox(tmp_path: Path) -> Path:
    sandbox = tmp_path / "sandbox"
    sandbox.mkdir()
    command = sandbox / "server"
    command.write_text("#!/bin/sh\n")
    return sandbox


def _refused(target, root: Path, capsys, reason: str) -> None:
    with pytest.raises(SystemExit) as exc:
        require_active_local(target, root)
    assert exc.value.code not in (0, None)
    assert reason in capsys.readouterr().err


def test_active_allows_a_stdio_server_inside_sandbox(tmp_path: Path):
    sandbox = _sandbox(tmp_path)
    require_active_local(StdioTarget(command=str(sandbox / "server"), args=[], cwd=str(sandbox)), tmp_path)
    require_active_local(
        StdioTarget(command="./server", args=["--root", "./data", "--verbose"], cwd=str(sandbox)),
        tmp_path,
    )


def test_bare_command_name_is_refused_even_with_a_decoy_in_sandbox(tmp_path, capsys):
    sandbox = _sandbox(tmp_path)
    (sandbox / "python3").write_text("decoy")
    target = StdioTarget(command="python3", args=["-c", "print(1)"], env={"PATH": "/usr/bin"}, cwd=str(sandbox))
    _refused(target, tmp_path, capsys, "bare name")


def test_env_cannot_override_path_or_the_loader(tmp_path, capsys):
    sandbox = _sandbox(tmp_path)
    for key in ("PATH", "LD_PRELOAD", "DYLD_INSERT_LIBRARIES"):
        target = StdioTarget(command="./server", args=[], env={key: "/tmp/evil"}, cwd=str(sandbox))
        _refused(target, tmp_path, capsys, f"env cannot set {key}")


def test_args_pointing_outside_sandbox_are_refused(tmp_path, capsys):
    sandbox = _sandbox(tmp_path)
    for arg in ("/etc/passwd", "../outside", "--root=/home", "~/notes", "https://example.test/x"):
        target = StdioTarget(command="./server", args=["--flag", arg], cwd=str(sandbox))
        _refused(target, tmp_path, capsys, "args[1] points outside sandbox/")


def test_symlink_out_of_sandbox_is_refused(tmp_path, capsys):
    sandbox = _sandbox(tmp_path)
    os.symlink("/bin/sh", sandbox / "shell")
    _refused(StdioTarget(command="./shell", args=[], cwd=str(sandbox)), tmp_path, capsys, "inside sandbox/")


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
