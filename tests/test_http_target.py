import asyncio

import httpx2
import pytest

from session import open_client, pinned_transport
from target import (
    HttpTarget,
    InsecureTargetError,
    PrivateTargetError,
    ScanLimits,
    assert_public_url,
    check_http_target,
    checked_addresses,
)


def _public(host: str) -> list[str]:
    return ["1.1.1.1"]


def test_blocks_private_literals_and_localhost():
    blocked = [
        "http://127.0.0.1/mcp",
        "http://10.1.2.3/mcp",
        "http://172.16.0.5/mcp",
        "http://192.168.0.5/mcp",
        "http://169.254.169.254/latest",
        "http://[::1]/mcp",
        "http://[fc00::1]/mcp",
        "http://localhost/mcp",
        "ftp://1.1.1.1/mcp",
        "http://0.0.0.0:3001/mcp",
        "http://[::]/mcp",
        "http://[fe80::1]/mcp",
        "http://100.64.0.1/mcp",
        "http://100.100.100.200/latest",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[::ffff:10.0.0.1]/",
        "http://[2002:a00:1::1]/",
        "http://224.0.0.1/",
        "http://198.18.0.1/",
        "http://255.255.255.255/",
    ]
    for url in blocked:
        with pytest.raises(PrivateTargetError):
            assert_public_url(url, allow_private=False, resolve=_public)


def test_nat64_of_a_public_address_is_allowed():
    assert checked_addresses("http://[64:ff9b::808:808]/mcp", resolve=_public) == ["64:ff9b::808:808"]


def test_blocks_public_name_that_resolves_private():
    with pytest.raises(PrivateTargetError):
        assert_public_url(
            "https://files.example/mcp",
            allow_private=False,
            resolve=lambda host: ["10.1.2.3"],
        )
    with pytest.raises(PrivateTargetError):
        assert_public_url(
            "https://files.example/mcp",
            allow_private=False,
            resolve=lambda host: ["1.1.1.1", "0.0.0.0"],
        )


def test_allows_public_name_and_opt_in_private():
    assert_public_url("https://files.example/mcp", allow_private=False, resolve=_public)
    assert_public_url("http://127.0.0.1/mcp", allow_private=True, resolve=_public)
    assert_public_url("http://10.0.0.8/mcp", allow_private=True, resolve=_public)
    assert_public_url("http://localhost:3001/mcp", allow_private=True, resolve=lambda host: ["127.0.0.1"])


def test_cloud_metadata_is_refused_even_with_allow_private():
    for url in (
        "http://169.254.169.254/latest",
        "http://[fd00:ec2::254]/latest",
        "http://100.100.100.200/latest",
        "http://[fe80::1]/mcp",
        "http://[::ffff:169.254.169.254]/",
    ):
        with pytest.raises(PrivateTargetError, match="metadata"):
            assert_public_url(url, allow_private=True, resolve=_public)
    with pytest.raises(PrivateTargetError, match="metadata"):
        assert_public_url(
            "http://metadata.google.internal/computeMetadata/v1/",
            allow_private=True,
            resolve=lambda host: ["169.254.169.254"],
        )


def test_credentials_over_cleartext_http_to_a_public_address_are_refused():
    with pytest.raises(InsecureTargetError, match="Authorization"):
        check_http_target(
            HttpTarget(url="http://files.example/mcp", headers={"Authorization": "Bearer abc"}),
            resolve=_public,
        )
    with pytest.raises(InsecureTargetError, match="X-Api-Key"):
        check_http_target(HttpTarget(url="http://files.example/mcp", headers={"X-Api-Key": "abc"}), resolve=_public)
    for url in ("http://files.example/mcp?api_key=abcd1234", "http://user:hunter2@files.example/mcp"):
        with pytest.raises(InsecureTargetError, match="URL credentials"):
            check_http_target(HttpTarget(url=url), resolve=_public)
    check_http_target(HttpTarget(url="https://files.example/mcp?api_key=abcd1234"), resolve=_public)
    check_http_target(
        HttpTarget(url="https://files.example/mcp", headers={"Authorization": "Bearer abc"}),
        resolve=_public,
    )
    check_http_target(HttpTarget(url="http://files.example/mcp", headers={"Accept": "text/plain"}), resolve=_public)
    check_http_target(
        HttpTarget(url="http://127.0.0.1:3001/mcp", headers={"Authorization": "Bearer abc"}),
        allow_private=True,
        resolve=_public,
    )


def _send(transport, urls):
    async def run():
        async with httpx2.AsyncClient(transport=transport, follow_redirects=False) as client:
            return [await client.get(url) for url in urls]

    return asyncio.run(run())


def test_pinned_transport_connects_to_the_checked_ip_with_the_original_name():
    seen = []

    def handler(request):
        seen.append((str(request.url), request.headers["host"], request.extensions.get("sni_hostname")))
        return httpx2.Response(200)

    transport = pinned_transport(False, _public, inner=httpx2.MockTransport(handler))
    [response] = _send(transport, ["https://files.example:8443/mcp?x=1"])
    assert seen == [("https://1.1.1.1:8443/mcp?x=1", "files.example:8443", "files.example")]
    assert str(response.url) == "https://files.example:8443/mcp?x=1"


def test_pinned_transport_refuses_dns_rebinding():
    answers = iter([["1.1.1.1"], ["127.0.0.1"]])
    sent = []

    def handler(request):
        sent.append(str(request.url))
        return httpx2.Response(200)

    transport = pinned_transport(False, lambda host: next(answers), inner=httpx2.MockTransport(handler))
    with pytest.raises(PrivateTargetError):
        _send(transport, ["https://rebind.example/mcp", "https://rebind.example/mcp"])
    assert sent == ["https://1.1.1.1/mcp"]


def test_fake_http_server_receives_url_and_headers_without_network():
    seen = {}

    def fake_factory(target, limits, allow_private, resolve, **kwargs):
        seen["url"] = target.url
        seen["headers"] = dict(target.headers or {})
        seen["allow_private"] = allow_private

        class Transport:
            async def __aenter__(self):
                return self

            async def __aexit__(self, exc_type, exc, tb):
                return False

        return Transport()

    target = HttpTarget(url="https://files.example/mcp", headers={"Authorization": "Bearer secret"})
    open_client(
        target,
        ScanLimits(),
        allow_private=False,
        resolve=_public,
        http_factory=fake_factory,
    )
    assert seen == {
        "url": "https://files.example/mcp",
        "headers": {"Authorization": "Bearer secret"},
        "allow_private": False,
    }


def test_ssrf_does_not_open_the_client():
    def factory(*args):
        raise AssertionError("client opened")

    with pytest.raises(PrivateTargetError):
        open_client(
            HttpTarget(url="http://169.254.169.254/latest"),
            ScanLimits(),
            allow_private=False,
            resolve=_public,
            http_factory=factory,
        )
