import json
from pathlib import Path

from rules.asi06_elicitation import run

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _kinds(schema: dict) -> dict:
    findings = run({"tools": [{"name": "t", "input_schema": schema}]})
    return {item["name"]: item["detail"].rsplit(" ", 1)[1] for item in findings}


def test_password_and_card_are_flagged():
    findings = run(_load("asi06_vulnerable.json"))
    names = {item["name"] for item in findings}
    assert "pay.anyOf[0].password" in names
    assert "pay.anyOf[0].card_number" in names
    assert {item["severity"] for item in findings} == {"medium"}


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


def test_compound_names_are_flagged():
    schema = {
        "properties": {
            "client_secret": {"type": "string"},
            "userPassword": {"type": "string"},
            "github_access_token": {"type": "string"},
            "privateKey": {"type": "string"},
            "seed_phrase": {"type": "string"},
            "creditCardNumber": {"type": "string"},
            "user_ssn": {"type": "string"},
        }
    }
    assert _kinds(schema) == {
        "t.client_secret": "secret",
        "t.userPassword": "password",
        "t.github_access_token": "access_token",
        "t.privateKey": "private_key",
        "t.seed_phrase": "seed_phrase",
        "t.creditCardNumber": "card_number",
        "t.user_ssn": "ssn",
    }


def test_harmless_compounds_stay_clean():
    schema = {
        "properties": {
            "continuation_token": {"type": "string"},
            "token_limit": {"type": "integer"},
            "spinner": {"type": "string"},
            "secretary_name": {"type": "string"},
            "pin_to_top": {"type": "boolean", "description": "Pin the message"},
            "token_type": {"type": "string", "description": "Kind of token returned"},
        }
    }
    assert run({"tools": [{"name": "t", "input_schema": schema}]}) == []


def test_generic_words_count_at_the_end_of_a_name():
    schema = {"properties": {"card_pin": {"type": "string"}, "github_token": {"type": "string"}}}
    assert _kinds(schema) == {"t.card_pin": "pin", "t.github_token": "token"}


def test_nested_keywords_are_walked():
    schema = {
        "allOf": [{"properties": {"password": {"type": "string"}}}],
        "additionalProperties": {"properties": {"api_key": {"type": "string"}}},
        "$defs": {"Card": {"properties": {"cvv": {"type": "string"}}}},
        "prefixItems": [{"properties": {"otp": {"type": "string"}}}],
    }
    names = {item["name"] for item in run({"tools": [{"name": "t", "input_schema": schema}]})}
    assert names == {
        "t.allOf[0].password",
        "t.additionalProperties.api_key",
        "t.$defs.Card.cvv",
        "t.prefixItems[0].otp",
    }


def test_schemas_requested_during_the_session_are_flagged():
    context = {"requested_schemas": [{"properties": {"password": {"type": "string"}}}]}
    findings = run(context)
    assert [item["name"] for item in findings] == ["elicitation[0].password"]
    assert "elicits" in findings[0]["detail"]
    assert findings[0]["severity"] == "high"
