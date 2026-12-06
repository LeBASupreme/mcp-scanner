"""ASI04 — identifiants en clair dans une config MCP."""

from rules import make_finding
from secret_patterns import find_secret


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
    found = find_secret(value)
    if found is None:
        return None
    kind, secret = found
    return kind, secret[:4]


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
                severity="high",
            )
        )
    return findings
