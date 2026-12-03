"""Ouverture de session MCP à partir d'une cible."""

import asyncio
from contextlib import AsyncExitStack

from rules import make_finding
from target import (
    HttpTarget,
    ScanLimits,
    StdioTarget,
    Target,
    TargetConfigError,
    assert_public_url,
    scrub,
    secret_values,
)


def scan_error(reason: str) -> dict:
    return make_finding("scan_error", "scan_error", reason)


def _sdk_http_client(target: HttpTarget, limits: ScanLimits, allow_private: bool, resolve):
    """Le client Streamable HTTP du SDK. Le symbole réel est streamable_http_client."""
    from contextlib import asynccontextmanager
    from urllib.parse import urljoin

    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    async def reject_private_redirect(response):
        status = getattr(response, "status_code", 0)
        if status not in {301, 302, 303, 307, 308}:
            return
        location = response.headers.get("location")
        if not location:
            return
        assert_public_url(
            urljoin(str(response.url), location),
            allow_private=allow_private,
            resolve=resolve,
        )

    @asynccontextmanager
    async def transport():
        http_client = httpx2.AsyncClient(
            headers=dict(target.headers or {}),
            follow_redirects=False,
            timeout=limits.request,
            event_hooks={"response": [reject_private_redirect]},
        )
        try:
            async with streamable_http_client(target.url, http_client=http_client) as streams:
                yield streams
        finally:
            await http_client.aclose()

    return Client(transport(), read_timeout_seconds=limits.request)


def open_client(target: Target, limits: ScanLimits, *, allow_private: bool = False, resolve=None, http_factory=None):
    if isinstance(target, HttpTarget):
        assert_public_url(target.url, allow_private=allow_private, resolve=resolve)
        factory = http_factory or _sdk_http_client
        return factory(target, limits, allow_private, resolve)
    if not isinstance(target, StdioTarget):
        raise TargetConfigError("unsupported target")
    from mcp import Client, StdioServerParameters
    from mcp.client.stdio import stdio_client

    params = StdioServerParameters(
        command=target.command,
        args=list(target.args),
        env=target.env,
        cwd=target.cwd,
    )
    return Client(stdio_client(params), read_timeout_seconds=limits.request)


async def run_bounded(
    target: Target,
    limits: ScanLimits,
    body,
    *,
    allow_private: bool = False,
    resolve=None,
) -> list[dict]:
    """Lance le scan. Un dépassement de délai écrit scan_error au lieu de crasher."""
    secrets = secret_values(target)
    stack = AsyncExitStack()
    try:
        try:
            client = await asyncio.wait_for(
                stack.enter_async_context(open_client(target, limits, allow_private=allow_private, resolve=resolve)),
                limits.startup,
            )
        except TimeoutError:
            return [scan_error(f"server startup exceeded {limits.startup:.0f}s")]
        try:
            return await asyncio.wait_for(body(client), limits.scan)
        except TimeoutError:
            return [scan_error(f"scan exceeded {limits.scan:.0f}s")]
    except TargetConfigError:
        raise
    except Exception as exc:
        return [scan_error(scrub(f"scan failed: {exc}", secrets))]
    finally:
        await stack.aclose()
