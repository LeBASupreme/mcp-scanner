"""Ouverture de session MCP à partir d'une cible."""

import asyncio
from contextlib import AsyncExitStack

from rules import make_finding
from target import HttpTarget, ScanLimits, StdioTarget, Target, TargetConfigError, scrub, secret_values


def scan_error(reason: str) -> dict:
    return make_finding("scan_error", "scan_error", reason)


def open_client(target: Target, limits: ScanLimits):
    from mcp import Client, StdioServerParameters
    from mcp.client.stdio import stdio_client

    if isinstance(target, HttpTarget):
        raise TargetConfigError("HTTP targets are not connected yet")
    if not isinstance(target, StdioTarget):
        raise TargetConfigError("unsupported target")
    params = StdioServerParameters(
        command=target.command,
        args=list(target.args),
        env=target.env,
        cwd=target.cwd,
    )
    return Client(stdio_client(params), read_timeout_seconds=limits.request)


async def run_bounded(target: Target, limits: ScanLimits, body) -> list[dict]:
    """Lance le scan. Un dépassement de délai écrit scan_error au lieu de crasher."""
    secrets = secret_values(target)
    stack = AsyncExitStack()
    try:
        try:
            client = await asyncio.wait_for(
                stack.enter_async_context(open_client(target, limits)),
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
