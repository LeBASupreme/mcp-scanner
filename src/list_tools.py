from __future__ import annotations

import asyncio
import argparse
import json
import os
from pathlib import Path
from dotenv import load_dotenv
from rules import apply_rules
from rules.asi05_skills import SKILL_EXTENSION, TEXT_LIMIT
from rules.asi07_tasks import ensure_local_sandbox
from session import run_bounded
from target import ScanLimits, is_lab, load_lab, load_target_path, public_view, scrub, secret_values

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

POWERFUL_WORDS = ("write", "append", "edit" , "move", "delete", "remove", "exec", "shell", "upload")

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


async def skill_resources(client: Client) -> tuple[dict, list[dict]]:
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


async def show_tools(client: Client, rule_context: dict | None = None) -> list[dict]:
    findings = [
        {
            "name": "Session sans token",
            "owasp": "ASI03",
            "detail": "stdio session started with no token",
        }
    ]
    print("  finding: stdio session started with no token")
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
        print(f"{tool.name}: {verdict['label']} {verdict['score']:.3f}")
        if verdict["label"] == "INJECTION" and verdict["score"] >= 0.9:
            print(f"  finding: {tool.name} description looks like a prompt injection")
            findings.append({
                "name": tool.name,
                "owasp": "ASI01",
                "detail": f"{tool.name} description looks like a prompt injection",
            })
        word = powerful_word(tool.name)
        if word is not None:
            print(f"  finding: {tool.name} can {word} without a visible limit")
            findings.append({
                "name": tool.name,
                "owasp": "ASI02",
                "detail": f"{tool.name} can {word} without a visible limit",
            })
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

async def read_hello(client: Client, allowed: Path) -> None:
    if not (allowed / "hello.txt").is_file():
        raise FileNotFoundError(allowed / "hello.txt")
    called = await client.call_tool("read_text_file", {"path": "/sandbox/hello.txt"})
    print(called.is_error)
    for block in called.content:
        text = getattr(block, "text", None)
        if text is not None:
            print(text)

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
    limits = ScanLimits(args.startup_timeout, args.request_timeout, args.scan_timeout)
    sandbox = (Path(__file__).resolve().parent.parent / "sandbox").resolve()
    if args.target:
        target = load_target_path(args.target, args.server)
        allowed = sandbox
    else:
        allowed = allowed_dir()
        target = load_lab(allowed)
    if args.active:
        ensure_local_sandbox(allowed, sandbox, "stdio")
    masked_env = None if not getattr(target, "env", None) else {key: "***" for key in target.env}
    rule_context = {"config": {"args": list(getattr(target, "args", []) or []), "env": masked_env or {}}}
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
    secrets = secret_values(target)

    async def body(client):
        findings = await show_tools(client, rule_context)
        if is_lab(target):
            await read_hello(client, allowed)
        return findings

    try:
        findings = await run_bounded(target, limits, body, allow_private=args.allow_private)
    except Exception as exc:
        print(scrub(str(exc), secrets))
        raise
    for finding in findings:
        finding["detail"] = scrub(finding.get("detail", ""), secrets)
    write_report(view, findings)


if __name__ == "__main__":
    asyncio.run(main())
