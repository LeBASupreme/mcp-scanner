"""ASI06 — schémas de saisie qui réclament un secret."""

import re

from rules import make_finding

ALLOW = {"max_tokens", "page_token", "next_token", "token_count", "tokenizer"}

SENSITIVE = (
    ("password", ("password",)),
    ("passwd", ("passwd",)),
    ("passphrase", ("passphrase",)),
    ("secret", ("secret",)),
    ("api_key", ("api", "key")),
    ("api_token", ("api", "token")),
    ("access_token", ("access", "token")),
    ("auth_token", ("auth", "token")),
    ("refresh_token", ("refresh", "token")),
    ("otp", ("otp",)),
    ("totp", ("totp",)),
    ("2fa", ("2fa",)),
    ("mfa_code", ("mfa", "code")),
    ("cvv", ("cvv",)),
    ("cvc", ("cvc",)),
    ("card_number", ("card", "number")),
    ("iban", ("iban",)),
)


def words(name: str) -> tuple[str, ...]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name)
    return tuple(part.lower() for part in re.split(r"[^A-Za-z0-9]+", spaced) if part)


def snake(name: str) -> str:
    return "_".join(words(name))


def _phrase(tokens: tuple[str, ...]) -> str | None:
    for label, phrase in SENSITIVE:
        if tokens == phrase:
            return label
    return None


def field_hit(name: str) -> str | None:
    if snake(name) in ALLOW:
        return None
    return _phrase(words(name))


def description_hit(text: str) -> str | None:
    tokens = words(text)
    for label, phrase in SENSITIVE:
        size = len(phrase)
        if size == 0 or len(tokens) < size:
            continue
        for index in range(len(tokens) - size + 1):
            if tokens[index : index + size] == phrase:
                return label
    return None


def _walk(schema, location: str):
    if not isinstance(schema, dict):
        return
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, child in properties.items():
            where = f"{location}.{name}" if location else name
            hit = field_hit(name)
            if hit is not None:
                yield where, hit
            if isinstance(child, dict):
                description = child.get("description")
                if isinstance(description, str) and snake(name) not in ALLOW:
                    described = description_hit(description)
                    if described is not None and hit is None:
                        yield where, described
                yield from _walk(child, where)
    items = schema.get("items")
    if isinstance(items, dict):
        yield from _walk(items, f"{location}.items" if location else "items")
    for key in ("anyOf", "oneOf"):
        for index, branch in enumerate(schema.get(key) or []):
            yield from _walk(branch, f"{location}.{key}[{index}]" if location else f"{key}[{index}]")


def _schemas(context: dict):
    for tool in context.get("tools") or []:
        schema = tool.get("input_schema")
        if schema:
            yield tool.get("name") or "tool", schema
    requested = context.get("requested_schema")
    if requested:
        yield "requested_schema", requested


def run(context: dict) -> list[dict]:
    findings = []
    seen = set()
    for owner, schema in _schemas(context):
        for location, kind in _walk(schema, owner):
            key = (location, kind)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                make_finding(
                    "ASI06",
                    location,
                    f"{location} asks for {kind}",
                )
            )
    return findings
