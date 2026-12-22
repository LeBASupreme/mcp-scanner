"""The reference-server bench: catalog, comparison, and launch limits.

Docker is not required. The launch arguments are checked as data.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
BENCH = ROOT / "sandbox" / "bench-v2.7.0"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"bench_{name}", BENCH / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


compare = _load("compare")
runner = _load("run_bench")


def _finding(owasp, name, severity, detail=""):
    return {"owasp": owasp, "name": name, "severity": severity, "detail": detail}


def _payload(findings):
    alerts = [item for item in findings if item["severity"] in {"high", "medium", "low"}]
    infos = [item for item in findings if item["severity"] == "info"]
    return {
        "summary": {"alerts": len(alerts), "info": len(infos), "errors": 0},
        "findings": findings,
    }


def test_catalog_matches_the_verified_release():
    catalog = compare.load_catalog()
    assert compare.validate_catalog(catalog) == []
    assert len(catalog["advisories"]) == 31
    assert len(catalog["not_in_bench"]) == 1
    assert catalog["not_in_bench"][0]["id"] == "GHSA-669j-gr7x-36h5"
    assert catalog["not_in_bench"][0]["server"] == "everything"
    pinned = {
        "git": ("2026.11.27", "2026.12.5"),
        "fetch": ("2026.11.27", "2026.12.5"),
        "filesystem": ("2.4.1", "2.4.2"),
        "memory": ("2.2.2", "2.2.3"),
    }
    for name, (vulnerable, patched) in pinned.items():
        spec = catalog["servers"][name]
        assert (spec["vulnerable"], spec["patched"]) == (vulnerable, patched)
        for item in catalog["advisories"]:
            if item["server"] != name:
                continue
            assert compare.version_in_range(vulnerable, item["range"])
            assert not compare.version_in_range(patched, item["range"])
            assert item["veilmcp_rule"] is None


def test_calver_compares_numeric_components():
    bounds = {"min_inclusive": "2026.11.4", "max_exclusive": "2026.12.5"}
    assert compare.version_in_range("2026.11.4", bounds)
    assert compare.version_in_range("2026.11.27", bounds)
    assert not compare.version_in_range("2026.11.3", bounds)
    assert not compare.version_in_range("2026.12.5", bounds)
    assert compare.parse_version("2026.11.4") < compare.parse_version("2026.11.27")


def test_diff_and_advisory_status_do_not_treat_collateral_as_detection():
    before = _payload(
        [
            _finding("ASI02", "write_file", "medium", "write_file contains write"),
            _finding("ASI03", "session", "info", "stdio"),
        ]
    )
    after = _payload(
        [
            _finding("ASI02", "write_file", "medium", "write_file contains write"),
            _finding("ASI03", "session", "info", "stdio"),
            _finding("ASI02", "edit_file", "medium", "edit_file contains edit"),
        ]
    )
    diff = compare.diff_payloads(before, after)
    assert [item["name"] for item in diff["only_before"]] == []
    assert [item["name"] for item in diff["only_after"]] == ["edit_file"]
    assert {item["name"] for item in diff["unchanged"]} == {"write_file", "session"}
    advisory = {
        "id": "GHSA-74fx-4rhc-wgcp",
        "server": "filesystem",
        "severity": "high",
        "summary": "read-only bypass",
        "veilmcp_rule": None,
        "gap": "path-traversal",
        "candidate": "path traversal",
    }
    status = compare.advisory_status(advisory, before["findings"], after["findings"])
    assert status["veilmcp_rule"] == "not detected yet"
    assert status["before"] == "not detected yet"
    assert status["after"] == "not detected yet"
    assert status["fixed_in_scan"] is False


def test_a_linked_rule_is_detected_only_while_that_rule_fires():
    advisory = {
        "id": "GHSA-0000-0000-0000",
        "server": "git",
        "severity": "high",
        "summary": "example",
        "veilmcp_rule": "ASI02",
        "gap": "argument-injection",
        "candidate": "argument injection",
    }
    before = [_finding("ASI02", "git_commit", "medium")]
    after = [_finding("ASI03", "session", "info")]
    status = compare.advisory_status(advisory, before, after)
    assert status["before"] == "detected"
    assert status["after"] == "not detected yet"
    assert status["fixed_in_scan"] is True


def test_detail_change_is_not_a_new_finding():
    before = _payload([_finding("ASI01", "fetch", "info", "score 0.2")])
    after = _payload([_finding("ASI01", "fetch", "info", "score 0.3")])
    diff = compare.diff_payloads(before, after)
    assert diff["only_before"] == []
    assert diff["only_after"] == []
    assert diff["unchanged"] == []
    assert diff["detail_changed"][0]["before"]["detail"] == "score 0.2"
    assert diff["detail_changed"][0]["after"]["detail"] == "score 0.3"


def test_markdown_names_the_gap():
    catalog = compare.load_catalog()
    before = _payload([_finding("ASI03", "session", "info", "stdio has no token")])
    after = _payload([_finding("ASI03", "session", "info", "stdio has no token")])
    report = compare.server_report("fetch", catalog, before, after)
    text = compare.render_markdown(report)
    assert "GHSA-3xw7-4r9f-3qf8" in text
    assert "not detected yet" in text
    assert "2026.11.27" in text
    assert "2026.12.5" in text
    summary = compare.render_summary([report], catalog)
    assert "| fetch |" in summary
    assert "0" in summary


def test_launch_stays_inside_the_bench_limits():
    catalog = compare.load_catalog()
    for server in catalog["servers"]:
        for side in ("vulnerable", "patched"):
            args = runner.docker_run_args(server, side, catalog)
            assert args[:2] == ["docker", "run"]
            assert args[args.index("--network") + 1] == "none"
            assert "--cap-drop" in args and "ALL" in args
            assert "--read-only" in args
            assert "-v" not in args and "--mount" not in args and "-p" not in args
            assert "--privileged" not in args and "--active" not in args
            user = args[args.index("--user") + 1]
            assert user != "0:0" and not user.startswith("0:")
            document = runner.target_document(server, side, catalog)
            assert document["command"] == "docker"
            assert "--active" not in document["args"]
    memory = runner.docker_run_args("memory", "vulnerable", catalog)
    assert "MEMORY_FILE_PATH=/tmp/memory.jsonl" in memory
    argv = runner.scanner_argv(Path("target.json"), Path("out.json"))
    assert argv == ["uv", "run", "python", "main.py", "--target", "target.json", "--output", "out.json"]
    assert "--active" not in argv


def test_launch_rejects_a_published_port_and_a_root_user():
    catalog = compare.load_catalog()
    broken = json.loads(json.dumps(catalog))
    broken["servers"]["git"]["user"] = "0:0"
    with pytest.raises(ValueError, match="user"):
        runner.docker_run_args("git", "vulnerable", broken)
    broken["servers"]["git"]["user"] = "10001:10001"
    broken["servers"]["git"]["env"] = {"PATH": "/tmp"}
    with pytest.raises(ValueError, match="env"):
        runner.docker_run_args("git", "vulnerable", broken)


def test_reports_cannot_be_written_outside_the_bench(tmp_path):
    reports = tmp_path / "reports"
    reports.mkdir()
    inside = runner.ensure_report_path(reports / "git.md", reports)
    assert inside == (reports / "git.md").resolve()
    with pytest.raises(ValueError, match="outside"):
        runner.ensure_report_path(tmp_path / "escaped.md", reports)
    with pytest.raises(ValueError, match="outside"):
        runner.ensure_report_path(reports / ".." / "escaped.md", reports)


def test_compose_file_does_not_publish_servers():
    catalog = compare.load_catalog()
    text = (BENCH / "docker-compose.yml").read_text(encoding="utf-8")
    assert runner.compose_problems(text, catalog) == []
    assert runner.compose_problems(text + "\n    ports:\n      - 8080:8080\n", catalog)


def test_readme_names_every_advisory():
    readme = (BENCH / "README.md").read_text(encoding="utf-8")
    catalog = compare.load_catalog()
    for item in [*catalog["advisories"], *catalog["not_in_bench"]]:
        assert item["id"] in readme
        assert "not detected yet" in readme
    assert "--active" in readme
    assert "sandbox/" in readme
