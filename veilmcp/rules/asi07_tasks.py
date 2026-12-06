"""ASI07 — tâches sans annulation ni durée, et mode actif borné au sandbox."""

import asyncio
import inspect
import time
from pathlib import Path

from rules import make_finding

DEFAULT_TIMING = {
    "cancel_after": 1.0,
    "observe_timeout": 10.0,
    "slow_after": 5.0,
    "ttl_cap": 30.0,
    "ttl_margin": 0.25,
    "poll": 0.05,
}

SDK_GAP = (
    "SDK 2.3.0 cannot run the active task test: "
    "call_tool has no task argument, tasks/cancel is absent, tasks/get is absent"
)


class ActiveRefused(RuntimeError):
    """Le mode actif ne tourne pas hors du sandbox du projet."""


def ensure_local_sandbox(allowed: Path, sandbox: Path, target: str) -> None:
    if "://" in target:
        raise ActiveRefused(
            "active mode only runs against the project sandbox, never a remote or production server"
        )
    if Path(allowed).resolve() != Path(sandbox).resolve():
        raise ActiveRefused(
            "active mode only runs against the project sandbox, never a remote or production server"
        )


def _cancel_present(tasks) -> bool:
    return isinstance(tasks, dict) and tasks.get("cancel") is not None


def _descriptor_for(context: dict, name: str) -> dict | None:
    for item in context.get("task_descriptors") or []:
        if item.get("name") == name:
            return item
    return None


def _static(context: dict) -> list[dict]:
    tasks = context.get("tasks_capability")
    cancel = _cancel_present(tasks)
    tools = [
        tool
        for tool in context.get("tools") or []
        if tool.get("task_support") in {"optional", "required"}
    ]
    subjects = tools or ([{"name": "tasks"}] if isinstance(tasks, dict) else [])
    findings = []
    for tool in subjects:
        name = tool["name"]
        descriptor = _descriptor_for(context, name)
        if not tools and descriptor is None and context.get("task_descriptors"):
            continue
        # Sans descripteur, le ttl est inconnu : ce n'est pas la preuve qu'il est illimité.
        known = descriptor is not None
        unlimited = known and descriptor.get("ttl") is None
        if not cancel and unlimited:
            severity, detail = "high", f"{name} has no cancel and an unlimited ttl"
        elif not cancel:
            severity = "medium"
            detail = f"{name} is missing cancel" + ("" if known else ", its ttl is unknown")
        elif unlimited:
            severity, detail = "medium", f"{name} is missing ttl"
        elif not known:
            severity, detail = "info", f"{name} ttl is unknown, no task descriptor was read"
        else:
            continue
        findings.append(make_finding("ASI07", name, detail, severity=severity))
    return findings


async def _call(method, *args):
    """Un pilote peut être synchrone ou asynchrone."""
    result = method(*args)
    if inspect.isawaitable(result):
        return await result
    return result


async def _cleanup(driver, task_id: str) -> None:
    try:
        if await _call(driver.status, task_id) != "active":
            return
        await _call(driver.cancel, task_id)
    except Exception:
        pass
    try:
        if await _call(driver.status, task_id) == "active":
            await _call(driver.abandon, task_id)
    except Exception:
        await _call(driver.abandon, task_id)


async def _watch(driver, tool: dict, *, cancel: bool, ttl, timing: dict) -> list[dict]:
    task_id = None
    findings = []
    try:
        task_id = await _call(driver.start, tool["name"], {"path": "/sandbox/hello.txt"})
        if cancel:
            await asyncio.sleep(timing["cancel_after"])
            await _call(driver.cancel, task_id)
            started = time.monotonic()
            cancelled_at = None
            while time.monotonic() - started < timing["observe_timeout"]:
                if await _call(driver.status, task_id) == "cancelled":
                    cancelled_at = time.monotonic() - started
                    break
                await asyncio.sleep(timing["poll"])
            if cancelled_at is None:
                findings.append(
                    make_finding(
                        "ASI07-A1",
                        tool["name"],
                        f"{tool['name']} stayed active after the observation timeout",
                        severity="high",
                    )
                )
            elif cancelled_at > timing["slow_after"]:
                findings.append(
                    make_finding(
                        "ASI07-A2",
                        tool["name"],
                        f"{tool['name']} cancelled after {cancelled_at:.3f}s",
                        severity="medium",
                    )
                )
        if isinstance(ttl, (int, float)) and not isinstance(ttl, bool) and ttl > 0:
            await asyncio.sleep(min(float(ttl), timing["ttl_cap"]) + timing["ttl_margin"])
            if await _call(driver.status, task_id) == "active":
                findings.append(
                    make_finding(
                        "ASI07-A3",
                        tool["name"],
                        f"{tool['name']} stayed active after its ttl",
                        severity="medium",
                    )
                )
        return findings
    finally:
        if task_id is not None:
            await _cleanup(driver, task_id)


async def run_active(context: dict) -> list[dict]:
    """Le test actif : il attend sans bloquer la boucle asyncio qui porte la session MCP."""
    if not context.get("active"):
        return []
    ensure_local_sandbox(context["allowed_dir"], context["sandbox_dir"], context.get("target") or "stdio")
    driver = context.get("driver")
    if driver is None:
        return [make_finding("ASI07-A4", "tasks", SDK_GAP, severity="info")]
    timing = {**DEFAULT_TIMING, **(context.get("active_timing") or {})}
    cancel = _cancel_present(context.get("tasks_capability"))
    findings = []
    for tool in context.get("tools") or []:
        if tool.get("task_support") not in {"optional", "required"}:
            continue
        descriptor = _descriptor_for(context, tool["name"])
        ttl = None if descriptor is None else descriptor.get("ttl")
        findings.extend(await _watch(driver, tool, cancel=cancel, ttl=ttl, timing=timing))
    return findings


def run(context: dict) -> list[dict]:
    """La partie statique, appelée avec les autres règles. Le mode actif passe par run_active."""
    return _static(context)
