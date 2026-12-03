"""ASI04 — identifiants en clair dans une config MCP."""

import re

from rules import make_finding

# Du plus spécifique au plus générique. Une valeur ne produit qu'une correspondance.
PATTERNS = (
    ("Anthropic", re.compile(r"sk-ant-[A-Za-z0-9_-]{20,}")),
    ("OpenAI", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_-]{20,}")),
    ("Stripe live", re.compile(r"sk_live_[A-Za-z0-9]{16,}")),
    ("Stripe test", re.compile(r"sk_test_[A-Za-z0-9]{16,}")),
    ("GitHub PAT", re.compile(r"github_pat_[A-Za-z0-9_]{30,}")),
    ("GitHub", re.compile(r"gh[pousr]_[A-Za-z0-9]{30,}")),
    ("AWS", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Slack", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("PEM private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
)


def _strings(value, location: str):
    if isinstance(value, str):
        yield location, value
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if location == "" and key == "env" and isinstance(item, dict):
                for env_key, env_value in item.items():
                    yield from _strings(env_value, f"env.{env_key}")
            elif location == "" and key == "args" and isinstance(item, list):
                for index, arg in enumerate(item):
                    yield from _strings(arg, f"args[{index}]")
            else:
                child = f"{location}.{key}" if location else str(key)
                yield from _strings(item, child)
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            yield from _strings(item, f"{location}[{index}]")


def _match(value: str) -> tuple[str, str] | None:
    for kind, pattern in PATTERNS:
        found = pattern.search(value)
        if found is not None:
            return kind, found.group(0)[:4]
    return None


def run(context: dict) -> list[dict]:
    config = context.get("config")
    if not config:
        return []
    findings = []
    for location, value in _strings(config, ""):
        matched = _match(value)
        if matched is None:
            continue
        kind, prefix = matched
        findings.append(
            make_finding(
                "ASI04",
                location or "config",
                f"{kind} at {location} prefix {prefix}",
            )
        )
    return findings
