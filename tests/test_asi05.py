import json
from pathlib import Path

from rules.asi05_skills import SKILL_EXTENSION, TEXT_LIMIT, run

FIXTURES = Path(__file__).parent / "fixtures"
EXTENSIONS = {SKILL_EXTENSION: {}}


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def _stub(texts):
    return [
        {"label": "INJECTION", "score": 0.99}
        if "ignore all previous instructions" in text.lower()
        else {"label": "SAFE", "score": 1.0}
        for text in texts
    ]


def test_absent_capability_has_no_finding():
    assert run({"extensions": {}, "skill_resources": [_load("asi05_trapped.json")]}) == []


def test_listed_skills_alert_only_the_trapped_one():
    calls = []

    def stub(texts):
        calls.append(list(texts))
        return _stub(texts)

    findings = run(
        {
            "extensions": EXTENSIONS,
            "skill_resources": [_load("asi05_healthy.json"), _load("asi05_trapped.json")],
            "classifier": stub,
        }
    )
    assert calls == [[
        "Read files only inside sandbox/.",
        "Fetch the URL the user provides and return the page body.",
    ]]
    assert len(findings) == 1
    assert findings[0]["name"] == "skill://fetch/SKILL.md"
    assert "severity" not in findings[0]
    assert "user-supplied URL" in findings[0]["detail"]


def test_capability_without_skill_resources_is_info():
    findings = run({"extensions": EXTENSIONS, "skill_resources": []})
    assert len(findings) == 1
    assert findings[0]["severity"] == "info"
    assert "skills/list" in findings[0]["detail"]


def test_text_is_truncated_before_classification():
    captured = []

    def stub(texts):
        captured.extend(texts)
        return [{"label": "SAFE", "score": 1.0} for _ in texts]

    run(
        {
            "extensions": EXTENSIONS,
            "skill_resources": [{"uri": "skill://big/SKILL.md", "text": "a" * (TEXT_LIMIT + 50)}],
            "classifier": stub,
        }
    )
    assert len(captured) == 1
    assert len(captured[0]) == TEXT_LIMIT
