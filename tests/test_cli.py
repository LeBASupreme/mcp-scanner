import json
import threading
import tomllib
from datetime import datetime, timezone
from pathlib import Path

import pytest
from conftest import FakeClient, tool

import list_tools
from list_tools import VERSION, build_payload, exit_status, write_report
from rules import make_finding
from session import scan_error

ROOT = Path(__file__).resolve().parent.parent
STDIO = {"command": "/opt/fake/server"}


def test_version_matches_pyproject():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    assert VERSION == project["version"]


def test_payload_has_tool_date_and_summary():
    findings = [make_finding("ASI02", "write", "write", severity="medium"), scan_error("timeout")]
    payload = build_payload({"type": "stdio"}, findings, now=datetime(2026, 12, 6, 17, 0, tzinfo=timezone.utc))
    assert payload["tool"] == {"name": "veilmcp", "version": VERSION}
    assert payload["scanned_at"] == "2026-12-06T17:00:00+00:00"
    assert payload["summary"]["alerts"] == 1
    assert payload["summary"]["errors"] == 1
    assert payload["findings"] == findings


def test_write_report_is_atomic(tmp_path):
    path = tmp_path / "findings.json"
    write_report(path, {"findings": []})
    assert json.loads(path.read_text()) == {"findings": []}
    with pytest.raises(TypeError):
        write_report(path, {"findings": [object()]})
    assert json.loads(path.read_text()) == {"findings": []}
    assert [item.name for item in tmp_path.iterdir()] == ["findings.json"]


@pytest.mark.parametrize(
    ("severities", "fail_on", "code"),
    [
        (["high"], "none", 0),
        (["low"], "low", 1),
        (["low"], "medium", 0),
        (["medium"], "medium", 1),
        (["medium"], "high", 0),
        (["info"], "low", 0),
        ([None], "high", 1),
    ],
)
def test_exit_status(severities, fail_on, code):
    findings = [make_finding("ASI02", "x", "y", severity=severity) for severity in severities]
    assert exit_status(findings, fail_on) == code


def test_scan_error_is_exit_2_only_with_fail_on():
    assert exit_status([scan_error("timeout")], "none") == 0
    assert exit_status([scan_error("timeout")], "high") == 2
    findings = [scan_error("timeout"), make_finding("ASI04", "env.K", "key", severity="high")]
    assert exit_status(findings, "high") == 1


def test_output_flag_and_fail_on(run_scan, tmp_path):
    client = FakeClient([[tool("delete_file", "Delete a file")]])
    output = tmp_path / "custom.json"
    result = run_scan(client, STDIO, "--fail-on", "medium", output=output)
    assert result.code == 1
    assert result.payload["tool"]["version"] == VERSION
    assert result.payload["summary"]["by_severity"]["medium"] == 1
    assert f"findings written to {output}" in result.out
    assert not (tmp_path / "findings.json").exists()


def test_output_defaults_to_veilmcp_output(run_scan, tmp_path, monkeypatch):
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    monkeypatch.setenv("VEILMCP_OUTPUT", str(out_dir / "report.json"))
    assert list_tools.default_output() == out_dir / "report.json"


def test_output_defaults_to_project_root_outside_repo(tmp_path, monkeypatch):
    monkeypatch.delenv("VEILMCP_OUTPUT", raising=False)
    monkeypatch.chdir(tmp_path)
    assert list_tools.default_output() == ROOT / "findings.json"


def test_missing_output_directory_fails_before_scanning(run_scan, tmp_path):
    client = FakeClient([[tool("read_file", "Read")]])
    result = run_scan(client, STDIO, output=tmp_path / "missing" / "findings.json")
    assert result.code == 2
    assert "output directory does not exist" in result.err
    assert result.opened == []


def test_classifier_is_loaded_before_the_session(run_scan, monkeypatch):
    order = []
    loop_thread = threading.get_ident()
    threads = []

    def classifier(texts):
        threads.append(threading.get_ident())
        return [{"label": "SAFE", "score": 1.0} for _ in texts]

    def fake_pipeline():
        order.append("model")
        return classifier

    class Client(FakeClient):
        async def list_tools(self, cursor=None):
            order.append("session")
            return await super().list_tools(cursor)

    monkeypatch.setattr(list_tools, "get_pipeline", fake_pipeline)
    result = run_scan(Client([[tool("read_file", "Read a file")]]), STDIO, classifier=None)
    assert result.code == 0
    assert order == ["model", "session"]
    assert threads and all(ident != loop_thread for ident in threads)


def test_missing_model_is_a_clean_error(run_scan, monkeypatch):
    def broken():
        raise ImportError("No module named 'transformers'")

    monkeypatch.setattr(list_tools, "get_pipeline", broken)
    result = run_scan(FakeClient(), STDIO, classifier=None)
    assert result.code == 2
    assert "cannot load the injection classifier" in result.err
    assert result.opened == []


def test_read_hello_prints_no_debug_value(capsys, tmp_path):
    import asyncio

    (tmp_path / "hello.txt").write_text("hello")
    lines = []
    asyncio.run(list_tools.read_hello(FakeClient(), tmp_path, say=lines.append))
    assert lines == ["hello"]
    assert capsys.readouterr().out == ""


def test_check_injection_script_is_gone():
    assert not (ROOT / "veilmcp" / "check_injection.py").exists()
