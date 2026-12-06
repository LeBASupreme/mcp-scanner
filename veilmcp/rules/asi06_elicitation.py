"""ASI06 — schémas de saisie qui réclament un secret."""

from rules import make_finding
from textutil import snake, words

ALLOW = {
    "continuation_token",
    "cursor_token",
    "max_token",
    "max_tokens",
    "next_token",
    "page_token",
    "sync_token",
    "token_budget",
    "token_count",
    "token_limit",
    "tokenizer",
}

# Du plus précis au plus générique : le premier libellé trouvé gagne.
SENSITIVE = (
    ("password", ("password",)),
    ("passwd", ("passwd",)),
    ("passphrase", ("passphrase",)),
    ("private_key", ("private", "key")),
    ("seed_phrase", ("seed", "phrase")),
    ("mnemonic", ("mnemonic",)),
    ("api_key", ("api", "key")),
    ("api_token", ("api", "token")),
    ("access_token", ("access", "token")),
    ("auth_token", ("auth", "token")),
    ("refresh_token", ("refresh", "token")),
    ("secret", ("secret",)),
    ("otp", ("otp",)),
    ("totp", ("totp",)),
    ("2fa", ("2fa",)),
    ("mfa_code", ("mfa", "code")),
    ("cvv", ("cvv",)),
    ("cvc", ("cvc",)),
    ("card_number", ("card", "number")),
    ("credit_card", ("credit", "card")),
    ("iban", ("iban",)),
    ("ssn", ("ssn",)),
    ("pin", ("pin",)),
    ("token", ("token",)),
)
# Mots trop courants : ils ne comptent qu'en fin de nom de champ, jamais dans une description.
GENERIC = {"pin", "token"}


def _contains(tokens: tuple[str, ...], phrase: tuple[str, ...]) -> bool:
    size = len(phrase)
    return any(tokens[index : index + size] == phrase for index in range(len(tokens) - size + 1))


def field_hit(name: str) -> str | None:
    if snake(name) in ALLOW:
        return None
    tokens = words(name)
    for label, phrase in SENSITIVE:
        if label in GENERIC:
            if tokens[-len(phrase) :] == phrase:
                return label
        elif _contains(tokens, phrase):
            return label
    return None


def description_hit(text: str) -> str | None:
    tokens = words(text)
    for label, phrase in SENSITIVE:
        if label not in GENERIC and _contains(tokens, phrase):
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
    for key in ("items", "additionalProperties"):
        if isinstance(schema.get(key), dict):
            yield from _walk(schema[key], f"{location}.{key}" if location else key)
    for key in ("anyOf", "oneOf", "allOf", "prefixItems"):
        for index, branch in enumerate(schema.get(key) or []):
            yield from _walk(branch, f"{location}.{key}[{index}]" if location else f"{key}[{index}]")
    for key in ("$defs", "definitions"):
        definitions = schema.get(key)
        if isinstance(definitions, dict):
            for name, branch in definitions.items():
                yield from _walk(branch, f"{location}.{key}.{name}" if location else f"{key}.{name}")


def _schemas(context: dict):
    """(propriétaire, schéma, demandé par le serveur pendant la session)."""
    for tool in context.get("tools") or []:
        schema = tool.get("input_schema")
        if schema:
            yield tool.get("name") or "tool", schema, False
    requested = context.get("requested_schema")
    if requested:
        yield "requested_schema", requested, True
    for index, schema in enumerate(context.get("requested_schemas") or []):
        if schema:
            yield f"elicitation[{index}]", schema, True


def run(context: dict) -> list[dict]:
    findings = []
    seen = set()
    for owner, schema, elicited in _schemas(context):
        for location, kind in _walk(schema, owner):
            key = (location, kind)
            if key in seen:
                continue
            seen.add(key)
            verb = "elicits" if elicited else "asks for"
            severity = "high" if elicited else "medium"
            findings.append(make_finding("ASI06", location, f"{location} {verb} {kind}", severity=severity))
    return findings
