"""ASI08 — enregistrement OAuth ouvert, lu dans un document local."""

from urllib.parse import urlparse

from rules import make_finding

LOCAL_HOSTS = {"localhost", "127.0.0.1"}


def _broad_redirect(uri: str) -> str | None:
    if not uri or "*" in uri:
        return "wildcard"
    parsed = urlparse(uri)
    if parsed.scheme == "http" and parsed.hostname not in LOCAL_HOSTS:
        return "insecure redirect"
    if parsed.scheme == "https" and (parsed.path in {"", "/"}):
        return "broad redirect"
    if parsed.scheme not in {"http", "https"}:
        return "unsupported redirect"
    return None


def run(context: dict) -> list[dict]:
    document = context.get("oauth_metadata")
    if not document:
        return []
    findings = []
    if document.get("registration_endpoint") and not document.get("initial_access_token_required"):
        findings.append(
            make_finding(
                "ASI08",
                "registration_endpoint",
                "dynamic client registration is open, no initial access token is required",
            )
        )
    methods = document.get("code_challenge_methods_supported") or []
    if "S256" not in methods:
        findings.append(
            make_finding(
                "ASI08",
                "code_challenge_methods_supported",
                "PKCE S256 is absent",
            )
        )
    redirects = document.get("redirect_uris") or []
    if not redirects:
        findings.append(
            make_finding("ASI08", "redirect_uris", "redirect_uris are missing")
        )
    for uri in redirects:
        reason = _broad_redirect(uri)
        if reason is not None:
            findings.append(make_finding("ASI08", uri, f"redirect_uri is {reason}"))
    return findings
