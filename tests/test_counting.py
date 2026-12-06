import pytest

from rules import is_alert, is_error, make_finding, summarize
from rules.asi05_skills import PARTIAL
from session import scan_error


def test_missing_severity_counts_as_alert():
    finding = make_finding("ASI02", "write_file", "write_file can write without a visible limit")
    assert "severity" not in finding
    assert is_alert(finding)


def test_info_does_not_count_as_alert():
    finding = make_finding("ASI05", "skills", PARTIAL, severity="info")
    assert not is_alert(finding)
    assert PARTIAL.startswith("partial coverage")


def test_high_medium_low_count_as_alerts():
    for severity in ("high", "medium", "low"):
        finding = make_finding("ASI07", "task", "missing guard", severity=severity)
        assert is_alert(finding)


def test_scan_error_is_neither_alert_nor_info():
    finding = scan_error("scan exceeded 120s")
    assert finding["severity"] == "error"
    assert is_error(finding)
    assert not is_alert(finding)


def test_unknown_severity_is_refused():
    with pytest.raises(ValueError):
        make_finding("ASI02", "x", "y", severity="critical")


def test_every_rule_sets_a_severity():
    import json
    from pathlib import Path

    from rules import SEVERITIES, apply_rules
    from rules.asi05_skills import SKILL_EXTENSION

    fixtures = Path(__file__).parent / "fixtures"

    def load(name):
        return json.loads((fixtures / name).read_text())

    tasks = load("asi07_markdownify.json")
    context = {
        **tasks,
        "config": load("asi04_vulnerable.json"),
        "extensions": {SKILL_EXTENSION: {}},
        "skill_resources": [load("asi05_trapped.json")],
        "oauth_metadata": load("asi08_vulnerable.json"),
        "tools": load("asi06_vulnerable.json")["tools"] + tasks["tools"],
    }
    findings = apply_rules(context)
    assert {item["owasp"][:5] for item in findings} == {"ASI04", "ASI05", "ASI06", "ASI07", "ASI08"}
    assert all(item.get("severity") in SEVERITIES for item in findings)


def test_summarize_counts_each_kind():
    findings = [
        make_finding("ASI04", "env.KEY", "key", severity="high"),
        make_finding("ASI02", "write", "write", severity="medium"),
        make_finding("ASI03", "session", "stdio", severity="info"),
        scan_error("timeout"),
    ]
    assert summarize(findings) == {
        "alerts": 2,
        "info": 1,
        "errors": 1,
        "by_severity": {"high": 1, "medium": 1, "low": 0},
    }
