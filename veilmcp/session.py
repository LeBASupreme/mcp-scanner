"""Ouverture de session MCP à partir d'une cible."""

import asyncio
import sys
import tempfile
from contextlib import AsyncExitStack

from rules import make_finding
from target import (
    HttpTarget,
    PrivateTargetError,
    ScanLimits,
    StdioTarget,
    Target,
    TargetConfigError,
    check_http_target,
    checked_addresses,
    scrub,
    secret_values,
)
from textutil import terminal_safe

STDERR_LIMIT = 64 * 1024


def scan_error(reason: str) -> dict:
    return make_finding("scan_error", "scan_error", reason, severity="error")


def replay_server_stderr(handle, secrets: list[str], out=None) -> None:
    """Réaffiche la fin du stderr du serveur, masquée et sans séquence de contrôle, puis ferme le fichier."""
    try:
        handle.flush()
        size = handle.seek(0, 2)
        handle.seek(max(0, size - STDERR_LIMIT))
        text = handle.read().decode("utf-8", errors="replace")
    finally:
        handle.close()
    for line in text.splitlines():
        print(f"server: {terminal_safe(scrub(line, secrets))}", file=out or sys.stderr)


def pinned_transport(allow_private: bool, resolve, inner=None):
    """Transport httpx2 qui se connecte à l'IP qu'il vient de vérifier.

    Chaque requête (redirections du SDK comprises) est résolue et contrôlée une seule fois,
    puis envoyée à cette IP : un second lookup DNS ne peut pas la détourner vers une adresse interne.
    Le SNI et l'en-tête Host gardent le nom d'origine, donc le certificat reste vérifié sur ce nom.
    """
    import httpx2

    class PinnedTransport(httpx2.AsyncBaseTransport):
        def __init__(self):
            self._inner = inner or httpx2.AsyncHTTPTransport(trust_env=False)

        async def handle_async_request(self, request):
            addresses = await asyncio.to_thread(
                checked_addresses, str(request.url), allow_private=allow_private, resolve=resolve
            )
            extensions = dict(request.extensions)
            if request.url.scheme == "https":
                extensions["sni_hostname"] = request.url.host
            pinned = httpx2.Request(
                request.method,
                request.url.copy_with(host=addresses[0]),
                headers=request.headers,
                stream=request.stream,
                extensions=extensions,
            )
            return await self._inner.handle_async_request(pinned)

        async def aclose(self):
            await self._inner.aclose()

    return PinnedTransport()


def _sdk_http_client(
    target: HttpTarget, limits: ScanLimits, allow_private: bool, resolve, *, elicitation_callback=None
):
    """Le client Streamable HTTP du SDK. Le symbole réel est streamable_http_client."""
    from contextlib import asynccontextmanager

    import httpx2
    from mcp import Client
    from mcp.client.streamable_http import streamable_http_client

    @asynccontextmanager
    async def transport():
        http_client = httpx2.AsyncClient(
            headers=dict(target.headers or {}),
            follow_redirects=False,
            timeout=limits.request,
            transport=pinned_transport(allow_private, resolve),
            trust_env=False,
        )
        try:
            async with streamable_http_client(target.url, http_client=http_client) as streams:
                yield streams
        finally:
            await http_client.aclose()

    return Client(transport(), read_timeout_seconds=limits.request, elicitation_callback=elicitation_callback)


def open_client(
    target: Target,
    limits: ScanLimits,
    *,
    allow_private: bool = False,
    resolve=None,
    http_factory=None,
    elicitation_callback=None,
    errlog=None,
):
    if isinstance(target, HttpTarget):
        check_http_target(target, allow_private=allow_private, resolve=resolve)
        factory = http_factory or _sdk_http_client
        return factory(target, limits, allow_private, resolve, elicitation_callback=elicitation_callback)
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
    return Client(
        stdio_client(params, errlog=errlog or sys.stderr),
        read_timeout_seconds=limits.request,
        elicitation_callback=elicitation_callback,
    )


async def run_bounded(
    target: Target,
    limits: ScanLimits,
    body,
    *,
    allow_private: bool = False,
    resolve=None,
    elicitation_callback=None,
) -> list[dict]:
    """Lance le scan. Un dépassement de délai écrit scan_error au lieu de crasher."""
    secrets = secret_values(target)
    stack = AsyncExitStack()
    extra = {}
    if isinstance(target, StdioTarget):
        # Pas de stderr du serveur en direct dans le terminal : il pourrait y écrire un secret ou une séquence ANSI.
        errlog = tempfile.TemporaryFile()
        stack.callback(replay_server_stderr, errlog, secrets)
        extra["errlog"] = errlog
    try:
        try:
            client_context = open_client(
                target,
                limits,
                allow_private=allow_private,
                resolve=resolve,
                elicitation_callback=elicitation_callback,
                **extra,
            )
            client = await asyncio.wait_for(stack.enter_async_context(client_context), limits.startup)
        except TimeoutError:
            return [scan_error(f"server startup exceeded {limits.startup:g}s")]
        try:
            return await asyncio.wait_for(body(client), limits.scan)
        except TimeoutError:
            return [scan_error(f"scan exceeded {limits.scan:g}s")]
    except (TargetConfigError, PrivateTargetError):
        raise
    except Exception as exc:
        return [scan_error(scrub(f"scan failed: {exc}", secrets))]
    finally:
        await stack.aclose()
