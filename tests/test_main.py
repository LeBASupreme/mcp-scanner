import asyncio
import json

import pytest

from list_tools import main


def test_config_error_exits_cleanly_without_traceback(tmp_path, capsys):
    config = tmp_path / "remote.json"
    config.write_text(
        json.dumps({"mcpServers": {"a": {"command": "srv", "args": ["--token", "tok-SECRET-1"]}}}),
        encoding="utf-8",
    )
    with pytest.raises(SystemExit) as exc:
        asyncio.run(main(["--target", str(config), "--server", "tok-SECRET-1"]))
    assert exc.value.code == 2
    err = capsys.readouterr().err
    assert err.startswith("error: unknown MCP server")
    assert "Traceback" not in err


def test_missing_config_is_exit_code_2(tmp_path, capsys):
    with pytest.raises(SystemExit) as exc:
        asyncio.run(main(["--target", str(tmp_path / "absent.json")]))
    assert exc.value.code == 2
    assert "target config not found" in capsys.readouterr().err
