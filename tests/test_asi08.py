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
    severities = {item["detail"].split(",")[0]: item["severity"] for item in findings}
    assert severities["dynamic client registration is open"] == "medium"
    assert severities["PKCE S256 is absent"] == "high"
    assert severities["redirect_uri is wildcard"] == "high"
    assert severities["redirect_uri is insecure redirect"] == "medium"
    assert severities["redirect_uri is broad redirect"] == "low"


def test_restricted_metadata_is_clean():
    assert run({"oauth_metadata": _load("asi08_healthy.json")}) == []


def test_rfc8414_metadata_without_redirect_uris_is_clean():
    document = {
        "issuer": "https://auth.example.test",
        "authorization_endpoint": "https://auth.example.test/authorize",
        "token_endpoint": "https://auth.example.test/token",
        "code_challenge_methods_supported": ["S256"],
    }
    assert run({"oauth_metadata": document}) == []


def test_ipv6_loopback_redirect_is_local():
    document = {"code_challenge_methods_supported": ["S256"], "redirect_uris": ["http://[::1]:8080/cb"]}
    assert run({"oauth_metadata": document}) == []


def test_malformed_fields_do_not_crash():
    findings = run({"oauth_metadata": {"code_challenge_methods_supported": "S256", "redirect_uris": [None, 3]}})
    details = [item["detail"] for item in findings]
    assert details == ["PKCE S256 is absent", "redirect_uri is empty", "redirect_uri is empty"]


def test_missing_document_has_no_finding():
    assert run({}) == []
    assert run({"oauth_metadata": None}) == []
    assert run({"oauth_metadata": ["not", "an", "object"]}) == []


def test_main_rejects_metadata_that_is_not_an_object(tmp_path):
    import pytest

    from list_tools import load_oauth_metadata
    from target import TargetConfigError

    bad = tmp_path / "meta.json"
    bad.write_text("[1, 2]")
    with pytest.raises(TargetConfigError, match="JSON object"):
        load_oauth_metadata(str(bad))
    bad.write_text("{not json")
    with pytest.raises(TargetConfigError, match="not valid JSON"):
        load_oauth_metadata(str(bad))
