"""Registre des règles et format unique des findings."""

RULES: list = []

ALERT_SEVERITIES = ("high", "medium", "low")


def make_finding(owasp: str, name: str, detail: str, severity: str | None = None) -> dict:
    finding = {"name": name, "owasp": owasp, "detail": detail}
    if severity is not None:
        finding["severity"] = severity
    return finding


def is_alert(finding: dict) -> bool:
    """Un finding sans severity compte comme une alerte. info n'en est pas une."""
    severity = finding.get("severity")
    if severity is None:
        return True
    return severity in ALERT_SEVERITIES


from rules.asi04_secrets import run as run_asi04
from rules.asi05_skills import TEXT_LIMIT, run as run_asi05
from rules.asi06_elicitation import run as run_asi06
from rules.asi07_tasks import run as run_asi07
from rules.asi08_oauth import run as run_asi08

RULES = [run_asi04, run_asi05, run_asi06, run_asi07, run_asi08]


def apply_rules(context: dict) -> list[dict]:
    findings = []
    for rule in RULES:
        findings.extend(rule(context))
    return findings
