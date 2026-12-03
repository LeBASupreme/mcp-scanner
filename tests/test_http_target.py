import pytest

from session import open_client
from target import HttpTarget, PrivateTargetError, ScanLimits, assert_public_url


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
    ]
    for url in blocked:
        with pytest.raises(PrivateTargetError):
            assert_public_url(url, allow_private=False, resolve=_public)


def test_blocks_public_name_that_resolves_private():
    with pytest.raises(PrivateTargetError):
        assert_public_url(
            "https://files.example/mcp",
            allow_private=False,
            resolve=lambda host: ["10.1.2.3"],
        )


def test_allows_public_name_and_opt_in_private():
    assert_public_url("https://files.example/mcp", allow_private=False, resolve=_public) is None
    assert_public_url("http://127.0.0.1/mcp", allow_private=True, resolve=_public) is None


def test_redirect_to_a_private_address_is_refused():
    from urllib.parse import urljoin

    location = urljoin("https://files.example/mcp", "http://169.254.169.254/latest")
    with pytest.raises(PrivateTargetError):
        assert_public_url(location, allow_private=False, resolve=_public)
    with pytest.raises(PrivateTargetError):
        assert_public_url(
            "https://meta.example/latest",
            allow_private=False,
            resolve=lambda host: ["169.254.169.254"],
        )


def test_fake_http_server_receives_url_and_headers_without_network():
    seen = {}

    def fake_factory(target, limits, allow_private, resolve):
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
