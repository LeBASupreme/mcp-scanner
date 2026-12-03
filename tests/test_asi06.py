import json
from pathlib import Path

from rules.asi06_elicitation import run

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def test_password_and_card_are_flagged():
    findings = run(_load("asi06_vulnerable.json"))
    names = {item["name"] for item in findings}
    assert "pay.anyOf[0].password" in names
    assert "pay.anyOf[0].card_number" in names
    assert all("severity" not in item for item in findings)


def test_sandbox_filename_is_clean():
    assert run(_load("asi06_clean.json")) == []


def test_allowlisted_token_fields_are_clean():
    assert run(_load("asi06_allowlist.json")) == []


def test_camel_case_api_key_matches_the_whole_name():
    findings = run(
        {
            "requested_schema": {
                "properties": {"apiKey": {"type": "string", "description": "client api key"}}
            }
        }
    )
    assert [item["name"] for item in findings] == ["requested_schema.apiKey"]
