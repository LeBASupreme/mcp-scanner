from rules import is_alert, make_finding


def test_missing_severity_counts_as_alert():
    finding = make_finding("ASI02", "write_file", "write_file can write without a visible limit")
    assert "severity" not in finding
    assert is_alert(finding)


def test_info_does_not_count_as_alert():
    finding = make_finding(
        "ASI05",
        "skills",
        "couverture partielle : le SDK 2.3.0 ne sait pas appeler skills/list",
        severity="info",
    )
    assert not is_alert(finding)


def test_high_medium_low_count_as_alerts():
    for severity in ("high", "medium", "low"):
        finding = make_finding("ASI07", "task", "missing guard", severity=severity)
        assert is_alert(finding)
