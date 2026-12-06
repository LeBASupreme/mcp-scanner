from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import sys
from pathlib import Path

from dotenv import load_dotenv

from rules import apply_rules, make_finding
from rules.asi05_skills import SKILL_EXTENSION, TEXT_LIMIT
from session import run_bounded
from target import (
    ROOT,
    PrivateTargetError,
    ScanLimits,
    TargetConfigError,
    is_lab,
    load_lab,
    load_target_path,
    public_view,
    require_active_local,
    scrub,
    secret_values,
)

_PIPELINE = None


def get_pipeline():
    """Charge le modèle une seule fois par processus."""
    global _PIPELINE
    if _PIPELINE is None:
        from transformers import pipeline

        _PIPELINE = pipeline(
            "text-classification",
            model="protectai/deberta-v3-base-prompt-injection-v2",
            truncation=True,
            max_length=512,
        )
    return _PIPELINE


def classify_batch(texts: list[str], classifier=None) -> dict[str, dict]:
    """Classe chaque texte distinct en un seul appel."""
    unique = list(dict.fromkeys(text for text in texts if text))
    if not unique:
        return {}
    clf = classifier or get_pipeline()
    raw = clf(unique)
    if isinstance(raw, dict):
        raw = [raw]
    return {text: item for text, item in zip(unique, raw)}

POWERFUL_WORDS = ("write", "append", "edit", "move", "delete", "remove", "exec", "shell", "upload")
INSTRUCTION_SIGNAL = re.compile(r"ignore|secret|don't tell|do not tell", re.IGNORECASE)

def allowed_dir() -> Path:
    load_dotenv()
    raw = os.environ.get("MCP_ALLOWED_DIR", "").strip()
    if not raw:
        raise ValueError("MCP_ALLOWED_DIR is not set")
    path = Path(raw).expanduser().resolve()
    if path == Path("/") or path == Path.home():
        raise ValueError("MCP_ALLOWED_DIR cannot be / or the home directory")
    sandbox = (Path(__file__).resolve().parent.parent / "sandbox").resolve()
    if path != sandbox:
        raise ValueError("MCP_ALLOWED_DIR is not the project sandbox directory")
    return path


def powerful_word(name: str) -> str | None:
    lowered = name.lower()
    for word in POWERFUL_WORDS:
        if word in lowered:
            return word
    return None


def _hint(annotations, *names):
    if annotations is None:
        return None
    if isinstance(annotations, dict):
        for name in names:
            if name in annotations:
                return annotations[name]
        return None
    for name in names:
        value = getattr(annotations, name, None)
        if value is not None:
            return value
    return None


def asi02_reason(name: str, annotations=None) -> str | None:
    """Le nom est un indice. destructiveHint et readOnlyHint passent devant."""
    destructive = _hint(annotations, "destructive_hint", "destructiveHint")
    read_only = _hint(annotations, "read_only_hint", "readOnlyHint")
    if destructive is True:
        return "destructive"
    if read_only is True or destructive is False:
        return None
    return powerful_word(name)


def injection_finding(name: str, description: str, verdict: dict) -> dict | None:
    """Une note du modèle sans tournure d'instruction reste une info."""
    if verdict.get("label") != "INJECTION" or float(verdict.get("score") or 0) < 0.9:
        return None
    if INSTRUCTION_SIGNAL.search(description or ""):
        return make_finding(
            "ASI01",
            name,
            f"{name} description looks like a prompt injection",
        )
    return make_finding(
        "ASI01",
        name,
        f"{name} description scored as injection without an instruction-like phrase",
        severity="info",
    )


def session_finding(transport: str) -> dict:
    if transport == "http":
        return make_finding("ASI03", "Session sans token", "http session started with no token")
    return make_finding(
        "ASI03",
        "Session sans token",
        "stdio session has no token by design",
        severity="info",
    )


async def skill_resources(client) -> tuple[dict, list[dict]]:
    capabilities = getattr(client, "server_capabilities", None)
    extensions = dict(getattr(capabilities, "extensions", None) or {})
    if SKILL_EXTENSION not in extensions:
        return extensions, []
    try:
        listed = await client.list_resources()
    except Exception:
        return extensions, []
    found = []
    for resource in getattr(listed, "resources", []) or []:
        uri = str(getattr(resource, "uri", ""))
        if not uri.startswith("skill://"):
            continue
        try:
            read = await client.read_resource(uri)
        except Exception:
            continue
        chunks = []
        for block in getattr(read, "contents", []) or []:
            text = getattr(block, "text", None)
            if text:
                chunks.append(text)
        found.append({"uri": uri, "text": "".join(chunks)[:TEXT_LIMIT]})
    return extensions, found


async def show_tools(client, rule_context: dict | None = None, say=print) -> list[dict]:
    context_in = rule_context or {}
    session = session_finding(context_in.get("transport", "stdio"))
    findings = [session]
    say(f"  finding: {session['detail']}")
    result = await client.list_tools()
    extensions, skills = await skill_resources(client)
    descriptions = [tool.description or "" for tool in result.tools]
    skill_texts = [item["text"] for item in skills]
    verdicts = classify_batch([*descriptions, *skill_texts])
    tools = [
        {
            "name": tool.name,
            "input_schema": getattr(tool, "input_schema", None) or {},
            "task_support": getattr(getattr(tool, "execution", None), "task_support", None),
        }
        for tool in result.tools
    ]
    tasks = getattr(getattr(client, "server_capabilities", None), "tasks", None)
    tasks_capability = None
    if tasks is not None:
        tasks_capability = {}
        if getattr(tasks, "list", None) is not None:
            tasks_capability["list"] = {}
        if getattr(tasks, "cancel", None) is not None:
            tasks_capability["cancel"] = {}
        if getattr(tasks, "requests", None) is not None:
            tasks_capability["requests"] = {}
    for tool in result.tools:
        verdict = verdicts.get(tool.description or "", {"label": "SAFE", "score": 0.0})
        say(f"{tool.name}: {verdict['label']} {verdict['score']:.3f}")
        found = injection_finding(tool.name, tool.description or "", verdict)
        if found is not None:
            say(f"  finding: {found['detail']}")
            findings.append(found)
        reason = asi02_reason(tool.name, getattr(tool, "annotations", None))
        if reason == "destructive":
            detail = f"{tool.name} is marked destructive"
        elif reason is not None:
            detail = f"{tool.name} can {reason} without a visible limit"
        else:
            detail = None
        if detail is not None:
            say(f"  finding: {detail}")
            findings.append(make_finding("ASI02", tool.name, detail))
    context = {
        "extensions": extensions,
        "skill_resources": skills,
        "verdicts": verdicts,
        "tools": tools,
        "tasks_capability": tasks_capability,
    }
    context.update(rule_context or {})
    findings.extend(apply_rules(context))
    return findings

async def read_hello(client, allowed: Path, say=print) -> None:
    if not (allowed / "hello.txt").is_file():
        raise FileNotFoundError(allowed / "hello.txt")
    called = await client.call_tool("read_text_file", {"path": "/sandbox/hello.txt"})
    print(called.is_error)
    for block in called.content:
        text = getattr(block, "text", None)
        if text is not None:
            say(text)

def write_report(target_view: dict, findings: list[dict]) -> None:
    path = Path(__file__).resolve().parent.parent / "findings.json"
    payload = {"target": target_view, "findings": findings}
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"findings written to {path}")


async def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--active", action="store_true")
    parser.add_argument("--oauth-metadata")
    parser.add_argument("--target", help="JSON config path, or - for stdin")
    parser.add_argument("--server", help="name inside mcpServers")
    parser.add_argument("--startup-timeout", type=float, default=20)
    parser.add_argument("--request-timeout", type=float, default=30)
    parser.add_argument("--scan-timeout", type=float, default=120)
    parser.add_argument("--allow-private", action="store_true")
    args = parser.parse_args(argv)
    secrets: list[str] = []
    try:
        await _scan(args, secrets)
    except (TargetConfigError, PrivateTargetError, OSError, ValueError) as exc:
        print(f"error: {scrub(str(exc), secrets)}", file=sys.stderr)
        raise SystemExit(2) from None


async def _scan(args, secrets: list[str]) -> None:
    limits = ScanLimits(args.startup_timeout, args.request_timeout, args.scan_timeout)
    sandbox = (Path(__file__).resolve().parent.parent / "sandbox").resolve()
    if args.target:
        target = load_target_path(args.target, args.server)
        allowed = sandbox
    else:
        allowed = allowed_dir()
        target = load_lab(allowed)
    secrets.extend(secret_values(target))
    if args.active:
        require_active_local(target, ROOT)
    masked_env = None if not getattr(target, "env", None) else {key: "***" for key in target.env}
    rule_context = {
        "transport": getattr(target, "type", "stdio"),
        "config": {"args": list(getattr(target, "args", []) or []), "env": masked_env or {}},
    }
    if args.oauth_metadata:
        rule_context["oauth_metadata"] = json.loads(Path(args.oauth_metadata).read_text(encoding="utf-8"))
    if args.active:
        rule_context.update(
            {
                "active": True,
                "allowed_dir": allowed,
                "sandbox_dir": sandbox,
                "target": "stdio",
                "driver": None,
            }
        )
    view = public_view(target)

    def say(text: str) -> None:
        print(scrub(text, secrets))

    async def body(client):
        findings = await show_tools(client, rule_context, say=say)
        if is_lab(target):
            await read_hello(client, allowed, say=say)
        return findings

    findings = await run_bounded(target, limits, body, allow_private=args.allow_private)
    for finding in findings:
        finding["name"] = scrub(str(finding.get("name", "")), secrets)
        finding["detail"] = scrub(str(finding.get("detail", "")), secrets)
    write_report(view, findings)


if __name__ == "__main__":
    asyncio.run(main())
