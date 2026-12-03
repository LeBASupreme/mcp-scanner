import json
from pathlib import Path

from rules.asi08_oauth import run

FIXTURES = Path(__file__).parent / "fixtures"


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


def test_open_registration_missing_pkce_and_broad_redirects():
    findings = run({"oauth_metadata": _load("asi08_vulnerable.json")})
    details = [item["detail"] for item in findings]
    assert any("open" in item for item in details)
    assert any("S256" in item for item in details)
    assert any("wildcard" in item for item in details)
    assert any("insecure redirect" in item for item in details)
    assert any("broad redirect" in item for item in details)
    assert all("severity" not in item for item in findings)


def test_restricted_metadata_is_clean():
    assert run({"oauth_metadata": _load("asi08_healthy.json")}) == []


def test_missing_document_has_no_finding():
    assert run({}) == []
    assert run({"oauth_metadata": None}) == []
