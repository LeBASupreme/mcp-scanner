import json
from pathlib import Path

from rules.asi04_secrets import run

FIXTURES = Path(__file__).parent / "fixtures"
ANTHROPIC = "sk-ant-" + "a" * 20


def test_each_pattern_and_anthropic_is_not_openai():
    config = json.loads((FIXTURES / "asi04_vulnerable.json").read_text())
    findings = run({"config": config})
    details = [item["detail"] for item in findings]
    assert any(item.startswith("Anthropic ") for item in details)
    assert any(item.startswith("OpenAI ") for item in details)
    assert any(item.startswith("Stripe live ") for item in details)
    assert any(item.startswith("Stripe test ") for item in details)
    assert any(item.startswith("GitHub PAT ") for item in details)
    assert any(item.startswith("GitHub ") and "PAT" not in item for item in details)
    assert any(item.startswith("AWS ") for item in details)
    assert any(item.startswith("Slack ") for item in details)
    assert any(item.startswith("PEM private key ") for item in details)

    anthropic = [item for item in findings if item["name"] == "env.ANTHROPIC_API_KEY"]
    assert len(anthropic) == 1
    assert anthropic[0]["detail"].startswith("Anthropic ")
    assert "OpenAI" not in anthropic[0]["detail"]
    assert "prefix sk-a" in anthropic[0]["detail"]


def test_secret_value_never_appears_in_output():
    config = json.loads((FIXTURES / "asi04_vulnerable.json").read_text())
    rendered = json.dumps(run({"config": config}))
    for value in config["env"].values():
        assert value not in rendered
    assert "NOT-THE-KEY-BODY" not in rendered
    assert ANTHROPIC not in rendered


def test_sk_learn_is_not_a_secret():
    findings = run({"config": {"env": {"NOTE": "use sk-learn for the model"}}})
    assert findings == []


def test_clean_config_has_no_findings():
    config = json.loads((FIXTURES / "asi04_clean.json").read_text())
    assert run({"config": config}) == []
