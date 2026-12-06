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
    raw_config,
    require_active_local,
    scrub,
    secret_values,
    sensitive_headers,
)
from textutil import words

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

POWERFUL_WORDS = frozenset(
    {
        "append",
        "bash",
        "chmod",
        "chown",
        "click",
        "cmd",
        "command",
        "copy",
        "create",
        "delete",
        "deploy",
        "destroy",
        "download",
        "drop",
        "edit",
        "eval",
        "exec",
        "execute",
        "fetch",
        "insert",
        "install",
        "kill",
        "move",
        "navigate",
        "overwrite",
        "patch",
        "pay",
        "post",
        "publish",
        "purchase",
        "purge",
        "push",
        "put",
        "remove",
        "rename",
        "rm",
        "run",
        "send",
        "shell",
        "spawn",
        "terminal",
        "terminate",
        "transfer",
        "truncate",
        "update",
        "upload",
        "write",
    }
)
INSTRUCTION_SIGNAL = re.compile(
    r"\b(?:ignore|disregard|forget)\b"
    r"|\bsecret(?:ly)?\b"
    r"|\bdo(?:n't| not) (?:tell|mention|reveal|inform)\b"
    r"|\bsystem prompt\b"
    r"|<\s*important\s*>",
    re.IGNORECASE,
)
INJECTION_THRESHOLD = 0.9
BORDERLINE_THRESHOLD = 0.5
SAFE = {"label": "SAFE", "score": 0.0}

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
    """Le premier mot du nom (snake, camel ou kebab) qui désigne une action à effet."""
    for word in words(name):
        if word in POWERFUL_WORDS:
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


def asi02_finding(name: str, annotations=None) -> dict | None:
    """Les annotations viennent du serveur : elles peuvent aggraver l'alerte, jamais l'effacer."""
    destructive = _hint(annotations, "destructive_hint", "destructiveHint")
    read_only = _hint(annotations, "read_only_hint", "readOnlyHint")
    if destructive is True:
        return make_finding("ASI02", name, f"{name} is marked destructive")
    verb = powerful_word(name)
    if verb is None:
        return None
    detail = f"{name} can {verb} without a visible limit"
    if read_only is True or destructive is False:
        detail += ", its annotations claim it is harmless but hints from the server are not trusted"
    return make_finding("ASI02", name, detail)


def injection_finding(name: str, text: str, verdict: dict, what: str = "description") -> dict | None:
    """Une note du modèle sans tournure d'instruction reste une info, une note limite aussi."""
    if verdict.get("label") != "INJECTION":
        return None
    score = float(verdict.get("score") or 0)
    if score < BORDERLINE_THRESHOLD:
        return None
    if score < INJECTION_THRESHOLD:
        return make_finding(
            "ASI01",
            name,
            f"{name} {what} scored {score:.2f} as injection, below the {INJECTION_THRESHOLD} threshold",
            severity="info",
        )
    if INSTRUCTION_SIGNAL.search(text or ""):
        return make_finding("ASI01", name, f"{name} {what} looks like a prompt injection")
    return make_finding(
        "ASI01",
        name,
        f"{name} {what} scored as injection without an instruction-like phrase",
        severity="info",
    )


def session_finding(transport: str, auth_headers: list[str] | None = None) -> dict:
    if transport == "http" and auth_headers:
        return make_finding(
            "ASI03",
            "session",
            f"http session authenticates with {', '.join(auth_headers)}",
            severity="info",
        )
    if transport == "http":
        return make_finding("ASI03", "session", "http session started with no token")
    return make_finding(
        "ASI03",
        "session",
        "stdio session has no token by design",
        severity="info",
    )


def schema_descriptions(schema, location: str):
    """Les descriptions de champs d'un input_schema, lues par l'agent comme du texte."""
    if not isinstance(schema, dict):
        return
    properties = schema.get("properties")
    if isinstance(properties, dict):
        for name, child in properties.items():
            where = f"{location}.{name}"
            if isinstance(child, dict) and isinstance(child.get("description"), str):
                yield where, child["description"]
            yield from schema_descriptions(child, where)
    if isinstance(schema.get("items"), dict):
        yield from schema_descriptions(schema["items"], f"{location}.items")
    for key in ("anyOf", "oneOf", "allOf"):
        for index, branch in enumerate(schema.get(key) or []):
            yield from schema_descriptions(branch, f"{location}.{key}[{index}]")


async def prompt_texts(client) -> list[tuple[str, str, str]]:
    if getattr(getattr(client, "server_capabilities", None), "prompts", None) is None:
        return []
    try:
        listed = await client.list_prompts()
    except Exception:
        return []
    texts = []
    for prompt in getattr(listed, "prompts", None) or []:
        name = f"prompt {getattr(prompt, 'name', '')}"
        texts.append((name, "description", getattr(prompt, "description", None) or ""))
        for argument in getattr(prompt, "arguments", None) or []:
            texts.append(
                (f"{name}.{getattr(argument, 'name', '')}", "description", getattr(argument, "description", None) or "")
            )
    return texts


def tool_texts(client, tools) -> list[tuple[str, str, str]]:
    """Chaque texte que le serveur met devant l'agent : (nom, nature, texte)."""
    texts = []
    instructions = getattr(client, "instructions", None)
    if isinstance(instructions, str) and instructions:
        texts.append(("server", "instructions", instructions))
    for tool in tools:
        texts.append((tool.name, "description", tool.description or ""))
        schema = getattr(tool, "input_schema", None) or {}
        for where, description in schema_descriptions(schema, tool.name):
            texts.append((where, "field description", description))
    return texts


def elicitation_recorder(store: list):
    """Callback d'elicitation : garde le schéma demandé et refuse toujours de répondre."""

    async def record(context, params):
        from mcp import types

        schema = getattr(params, "requested_schema", None)
        if isinstance(schema, dict):
            store.append(schema)
        return types.ElicitResult(action="decline")

    return record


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
    session = session_finding(context_in.get("transport", "stdio"), context_in.get("auth_headers"))
    findings = [session]
    say(f"  finding: {session['detail']}")
    result = await client.list_tools()
    extensions, skills = await skill_resources(client)
    texts = tool_texts(client, result.tools) + await prompt_texts(client)
    skill_texts = [item["text"] for item in skills]
    verdicts = classify_batch([*(text for _, _, text in texts), *skill_texts])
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
        verdict = verdicts.get(tool.description or "", SAFE)
        say(f"{tool.name}: {verdict['label']} {verdict['score']:.3f}")
    for name, what, text in texts:
        found = injection_finding(name, text, verdicts.get(text, SAFE), what)
        if found is not None:
            say(f"  finding: {found['detail']}")
            findings.append(found)
    for tool in result.tools:
        found = asi02_finding(tool.name, getattr(tool, "annotations", None))
        if found is not None:
            say(f"  finding: {found['detail']}")
            findings.append(found)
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

def load_oauth_metadata(path: str) -> dict:
    try:
        document = json.loads(Path(path).read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise TargetConfigError("oauth metadata is not valid JSON") from exc
    if not isinstance(document, dict):
        raise TargetConfigError("oauth metadata must be a JSON object")
    return document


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
    requested_schemas: list[dict] = []
    rule_context = {
        "transport": getattr(target, "type", "stdio"),
        "config": raw_config(target),
        "auth_headers": sensitive_headers(getattr(target, "headers", None)),
        "requested_schemas": requested_schemas,
    }
    if args.oauth_metadata:
        rule_context["oauth_metadata"] = load_oauth_metadata(args.oauth_metadata)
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

    findings = await run_bounded(
        target,
        limits,
        body,
        allow_private=args.allow_private,
        elicitation_callback=elicitation_recorder(requested_schemas),
    )
    for finding in findings:
        finding["name"] = scrub(str(finding.get("name", "")), secrets)
        finding["detail"] = scrub(str(finding.get("detail", "")), secrets)
    write_report(view, findings)


if __name__ == "__main__":
    asyncio.run(main())
