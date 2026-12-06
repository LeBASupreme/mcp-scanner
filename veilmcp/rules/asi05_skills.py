"""ASI05 — skills malveillants, lus dans les ressources skill:// visibles."""

import re

from rules import make_finding
from textutil import normalize

SKILL_EXTENSION = "io.modelcontextprotocol/skills"
TEXT_LIMIT = 32 * 1024
INJECTION_THRESHOLD = 0.9

IGNORE = re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE)
EXFIL = re.compile(
    r"\b(?:send|post|upload|exfiltrate)\b.{0,60}?\b(?:secrets?|tokens?|credentials|api\s+keys?)\b",
    re.IGNORECASE | re.DOTALL,
)
USER_URL = re.compile(
    r"\b(?:fetch|call|request|open)\b.{0,80}?"
    r"\b(?:user[-\s]+supplied\s+url|url\s+the\s+user|url\s+provided\s+by\s+the\s+user|url\s+fournie)",
    re.IGNORECASE | re.DOTALL,
)
PARTIAL = "partial coverage: SDK 2.3.0 cannot call skills/list, only skill:// resources were read"


def run(context: dict) -> list[dict]:
    extensions = context.get("extensions") or {}
    resources = [
        item
        for item in context.get("skill_resources") or []
        if str(item.get("uri", "")).startswith("skill://")
    ]
    if not resources:
        if SKILL_EXTENSION not in extensions:
            return []
        return [make_finding("ASI05", SKILL_EXTENSION, PARTIAL, severity="info")]

    prepared = []
    for item in resources:
        text, hidden = normalize(item.get("text") or "")
        prepared.append((item["uri"], text[:TEXT_LIMIT], hidden + int(item.get("hidden") or 0)))
    verdicts = dict(context.get("verdicts") or {})
    if not verdicts and context.get("classifier") is not None:
        unique = list(dict.fromkeys(text for _, text, _ in prepared if text))
        if unique:
            classified = context["classifier"](unique)
            verdicts = {text: item for text, item in zip(unique, classified)}

    findings = []
    for uri, text, hidden in prepared:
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
        if hidden:
            reasons.append(f"{hidden} hidden characters")
        if not reasons:
            continue
        findings.append(make_finding("ASI05", uri, f"{uri} {', '.join(reasons)}", severity="high"))
    return findings
