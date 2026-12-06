"""ASI08 — enregistrement OAuth ouvert, lu dans un document local.

Le document attendu est celui d'un serveur d'autorisation (RFC 8414). redirect_uris n'en fait pas partie :
c'est un champ d'enregistrement client (RFC 7591), vérifié seulement s'il est présent.
"""

import ipaddress
from urllib.parse import urlparse

from rules import make_finding


def _loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


REDIRECT_SEVERITY = {
    "wildcard": "high",
    "insecure redirect": "medium",
    "broad redirect": "low",
    "unsupported redirect": "low",
    "empty": "low",
}


def _broad_redirect(uri) -> str | None:
    if not isinstance(uri, str) or not uri:
        return "empty"
    if "*" in uri:
        return "wildcard"
    parsed = urlparse(uri)
    if parsed.scheme == "http" and not _loopback(parsed.hostname):
        return "insecure redirect"
    if parsed.scheme == "https" and (parsed.path in {"", "/"}):
        return "broad redirect"
    if parsed.scheme not in {"http", "https"}:
        return "unsupported redirect"
    return None


def run(context: dict) -> list[dict]:
    document = context.get("oauth_metadata")
    if not isinstance(document, dict) or not document:
        return []
    findings = []
    # initial_access_token_required n'est pas standard : son absence ne prouve rien, sa valeur true rassure.
    if document.get("registration_endpoint") and document.get("initial_access_token_required") is not True:
        findings.append(
            make_finding(
                "ASI08",
                "registration_endpoint",
                "dynamic client registration is open, no initial access token is required",
                severity="medium",
            )
        )
    methods = document.get("code_challenge_methods_supported")
    if not isinstance(methods, list) or "S256" not in methods:
        findings.append(
            make_finding(
                "ASI08",
                "code_challenge_methods_supported",
                "PKCE S256 is absent",
                severity="high",
            )
        )
    redirects = document.get("redirect_uris")
    if isinstance(redirects, list):
        for uri in redirects:
            reason = _broad_redirect(uri)
            if reason is not None:
                findings.append(
                    make_finding("ASI08", str(uri), f"redirect_uri is {reason}", severity=REDIRECT_SEVERITY[reason])
                )
    return findings
