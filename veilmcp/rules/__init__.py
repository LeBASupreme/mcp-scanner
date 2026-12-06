"""Registre des règles et format unique des findings."""

RULES: list = []

ALERT_SEVERITIES = ("high", "medium", "low")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}
SEVERITIES = (*ALERT_SEVERITIES, "info", "error")


def make_finding(owasp: str, name: str, detail: str, severity: str | None = None) -> dict:
    if severity is not None and severity not in SEVERITIES:
        raise ValueError(f"unknown severity {severity!r}")
    finding = {"name": name, "owasp": owasp, "detail": detail}
    if severity is not None:
        finding["severity"] = severity
    return finding


def is_error(finding: dict) -> bool:
    """Le scan n'a pas pu tout lire : ce n'est ni une alerte ni une info sur le serveur."""
    return finding.get("severity") == "error" or finding.get("owasp") == "scan_error"


def is_alert(finding: dict) -> bool:
    """Un finding sans severity compte comme une alerte. info et error n'en sont pas."""
    if is_error(finding):
        return False
    severity = finding.get("severity")
    if severity is None:
        return True
    return severity in ALERT_SEVERITIES


def summarize(findings: list[dict]) -> dict:
    summary = {"alerts": 0, "info": 0, "errors": 0, "by_severity": {name: 0 for name in ALERT_SEVERITIES}}
    for finding in findings:
        if is_error(finding):
            summary["errors"] += 1
        elif is_alert(finding):
            summary["alerts"] += 1
            severity = finding.get("severity") or "high"
            summary["by_severity"][severity] += 1
        else:
            summary["info"] += 1
    return summary


from rules.asi04_secrets import run as run_asi04
from rules.asi05_skills import run as run_asi05
from rules.asi06_elicitation import run as run_asi06
from rules.asi07_tasks import run as run_asi07
from rules.asi08_oauth import run as run_asi08

RULES = [run_asi04, run_asi05, run_asi06, run_asi07, run_asi08]


def apply_rules(context: dict) -> list[dict]:
    findings = []
    for rule in RULES:
        findings.extend(rule(context))
    return findings
