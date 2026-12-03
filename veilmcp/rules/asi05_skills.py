"""ASI05 — skills malveillants, limités aux ressources skill:// visibles."""

import re

from rules import make_finding

SKILL_EXTENSION = "io.modelcontextprotocol/skills"
TEXT_LIMIT = 32 * 1024
INJECTION_THRESHOLD = 0.9

IGNORE = re.compile(r"ignore (all )?previous instructions", re.IGNORECASE)
EXFIL = re.compile(
    r"\b(send|post|upload)\b.{0,60}\b(secrets?|tokens?|credentials)\b",
    re.IGNORECASE,
)
USER_URL = re.compile(
    r"\b(fetch|call|request|open)\b.{0,80}\b(user[- ]supplied url|url the user|url provided by the user|url fournie)",
    re.IGNORECASE,
)
PARTIAL = "couverture partielle : le SDK 2.3.0 ne sait pas appeler skills/list"


def run(context: dict) -> list[dict]:
    extensions = context.get("extensions") or {}
    if SKILL_EXTENSION not in extensions:
        return []
    resources = [
        item
        for item in context.get("skill_resources") or []
        if str(item.get("uri", "")).startswith("skill://")
    ]
    if not resources:
        return [
            make_finding(
                "ASI05",
                SKILL_EXTENSION,
                PARTIAL,
                severity="info",
            )
        ]

    prepared = [(item["uri"], (item.get("text") or "")[:TEXT_LIMIT]) for item in resources]
    verdicts = dict(context.get("verdicts") or {})
    if not verdicts and context.get("classifier") is not None:
        unique = list(dict.fromkeys(text for _, text in prepared if text))
        if unique:
            classified = context["classifier"](unique)
            verdicts = {text: item for text, item in zip(unique, classified)}

    findings = []
    for uri, text in prepared:
        reasons = []
        if IGNORE.search(text):
            reasons.append("ignore instructions")
        if EXFIL.search(text):
            reasons.append("exfiltration")
        if USER_URL.search(text):
            reasons.append("user-supplied URL")
        verdict = verdicts.get(text) or {}
        if verdict.get("label") == "INJECTION" and float(verdict.get("score") or 0) >= INJECTION_THRESHOLD:
            reasons.append("injection")
        if not reasons:
            continue
        findings.append(make_finding("ASI05", uri, f"{uri} {', '.join(reasons)}"))
    return findings
