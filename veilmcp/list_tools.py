from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import re
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv

from rules import SEVERITY_RANK, apply_rules, is_alert, is_error, make_finding, summarize
from rules.asi05_skills import SKILL_EXTENSION, TEXT_LIMIT
from rules.asi06_elicitation import run as elicitation_findings
from rules.asi07_tasks import run_active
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
from textutil import char_windows, normalize, terminal_safe, words

VERSION = "0.1.0"
FAIL_ON = ("none", "low", "medium", "high")
MODEL_ID = "protectai/deberta-v3-base-prompt-injection-v2"
# Un commit du dépôt Hugging Face, pas une branche : le modèle ne change pas sans revue.
MODEL_REVISION = "90c9989b1a342275dd0d1a95aad283c04e075671"
_PIPELINE = None


def get_pipeline():
    """Charge le modèle une seule fois par processus."""
    global _PIPELINE
    if _PIPELINE is None:
        from transformers import pipeline

        _PIPELINE = pipeline(
            "text-classification",
            model=MODEL_ID,
            revision=MODEL_REVISION,
            truncation=True,
            max_length=512,
        )
    return _PIPELINE


WINDOW_TOKENS = 500
WINDOW_OVERLAP_TOKENS = 64


def text_windows(text: str, tokenizer=None) -> list[str]:
    """Fenêtres qui tiennent dans les 512 tokens du modèle, pour qu'une injection en fin de texte soit lue."""
    if tokenizer is not None:
        try:
            offsets = tokenizer(text, add_special_tokens=False, return_offsets_mapping=True)["offset_mapping"]
        except Exception:
            offsets = None
        if offsets is not None:
            if len(offsets) <= WINDOW_TOKENS:
                return [text]
            step = WINDOW_TOKENS - WINDOW_OVERLAP_TOKENS
            windows = []
            for start in range(0, len(offsets), step):
                chunk = offsets[start : start + WINDOW_TOKENS]
                windows.append(text[chunk[0][0] : chunk[-1][1]])
                if start + WINDOW_TOKENS >= len(offsets):
                    break
            return windows
    return char_windows(text)


def _injection_rank(verdict: dict) -> float:
    score = float(verdict.get("score") or 0)
    return score if verdict.get("label") == "INJECTION" else -score


def classify_batch(texts: list[str], classifier=None) -> dict[str, dict]:
    """Classe chaque texte distinct en un seul appel. Un texte long vaut sa fenêtre la plus suspecte."""
    unique = list(dict.fromkeys(text for text in texts if text))
    if not unique:
        return {}
    clf = classifier or get_pipeline()
    tokenizer = getattr(clf, "tokenizer", None)
    pieces = [(text, window) for text in unique for window in text_windows(text, tokenizer)]
    raw = clf([window for _, window in pieces])
    if isinstance(raw, dict):
        raw = [raw]
    verdicts: dict[str, dict] = {}
    for (text, _), verdict in zip(pieces, raw):
        current = verdicts.get(text)
        if current is None or _injection_rank(verdict) > _injection_rank(current):
            verdicts[text] = verdict
    return verdicts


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
        raise ValueError("MCP_ALLOWED_DIR is not set, copy .env.example to .env or pass --target")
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
        return make_finding("ASI02", name, f"{name} is marked destructive", severity="high")
    verb = powerful_word(normalize(name)[0])
    if verb is None:
        return None
    detail = f"{name} can {verb} without a visible limit"
    if read_only is True or destructive is False:
        detail += ", its annotations claim it is harmless but hints from the server are not trusted"
    return make_finding("ASI02", name, detail, severity="medium")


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
        return make_finding("ASI01", name, f"{name} {what} looks like a prompt injection", severity="high")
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
        return make_finding("ASI03", "session", "http session started with no token", severity="high")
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


async def prompt_texts(client) -> tuple[list[tuple[str, str, str]], list[dict]]:
    if getattr(getattr(client, "server_capabilities", None), "prompts", None) is None:
        return [], []
    try:
        listed, complete = await list_all(client.list_prompts, "prompts")
    except Exception:
        return [], []
    texts = []
    for prompt in listed:
        name = f"prompt {getattr(prompt, 'name', '')}"
        texts.append((name, "description", getattr(prompt, "description", None) or ""))
        for argument in getattr(prompt, "arguments", None) or []:
            texts.append(
                (f"{name}.{getattr(argument, 'name', '')}", "description", getattr(argument, "description", None) or "")
            )
    return texts, [] if complete else [truncated_finding("prompts/list")]


def hidden_finding(name: str, what: str, count: int) -> dict:
    return make_finding(
        "ASI01",
        name,
        f"{name} {what} contains {count} invisible or bidi control characters",
        severity="medium",
    )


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


MAX_PAGES = 50
MAX_SKILLS = 50


async def list_all(fetch, attr: str) -> tuple[list, bool]:
    """Suit next_cursor. Renvoie les éléments et False si la liste a été coupée."""
    items: list = []
    cursor = None
    seen: set = set()
    for _ in range(MAX_PAGES):
        page = await (fetch(cursor=cursor) if cursor else fetch())
        items.extend(getattr(page, attr, None) or [])
        cursor = getattr(page, "next_cursor", None)
        if not cursor:
            return items, True
        if cursor in seen:
            return items, False
        seen.add(cursor)
    return items, False


def truncated_finding(method: str) -> dict:
    return make_finding(
        "scan_error",
        method,
        f"{method} was cut after {MAX_PAGES} pages or a repeated cursor, later items were not scanned",
        severity="error",
    )


async def skill_resources(client) -> tuple[dict, list[dict], list[dict]]:
    """Les ressources skill://, que l'extension skills soit déclarée ou non."""
    capabilities = getattr(client, "server_capabilities", None)
    extensions = dict(getattr(capabilities, "extensions", None) or {})
    if SKILL_EXTENSION not in extensions and getattr(capabilities, "resources", None) is None:
        return extensions, [], []
    try:
        listed, complete = await list_all(client.list_resources, "resources")
    except Exception:
        return extensions, [], []
    errors = [] if complete else [truncated_finding("resources/list")]
    uris = [str(getattr(resource, "uri", "")) for resource in listed]
    uris = [uri for uri in dict.fromkeys(uris) if uri.startswith("skill://")]
    if len(uris) > MAX_SKILLS:
        errors.append(
            make_finding(
                "scan_error",
                "resources/read",
                f"only the first {MAX_SKILLS} of {len(uris)} skill:// resources were read",
                severity="error",
            )
        )
    found = []
    for uri in uris[:MAX_SKILLS]:
        try:
            read = await client.read_resource(uri)
        except Exception:
            continue
        chunks = []
        size = 0
        for block in getattr(read, "contents", []) or []:
            text = getattr(block, "text", None)
            if text and size < TEXT_LIMIT:
                chunks.append(text[: TEXT_LIMIT - size])
                size += len(chunks[-1])
        text, hidden = normalize("".join(chunks))
        found.append({"uri": uri, "text": text[:TEXT_LIMIT], "hidden": hidden})
    return extensions, found, errors


async def show_tools(client, rule_context: dict | None = None, say=print, classifier=None) -> list[dict]:
    context_in = rule_context or {}
    session = session_finding(context_in.get("transport", "stdio"), context_in.get("auth_headers"))
    findings = [session]
    say(f"  finding: {session['detail']}")
    listed_tools, complete = await list_all(client.list_tools, "tools")
    if not complete:
        findings.append(truncated_finding("tools/list"))
    extensions, skills, skill_errors = await skill_resources(client)
    prompts, prompt_errors = await prompt_texts(client)
    findings.extend(skill_errors + prompt_errors)
    raw_texts = [(tool.name, "name", tool.name) for tool in listed_tools]
    raw_texts += tool_texts(client, listed_tools) + prompts
    texts = []
    for name, what, raw in raw_texts:
        clean, hidden = normalize(raw)
        if hidden:
            findings.append(hidden_finding(name, what, hidden))
        if what != "name":
            texts.append((name, what, clean))
    skill_texts = [item["text"] for item in skills]
    # Le modèle tourne hors de la boucle : la session MCP continue de répondre aux pings du serveur.
    verdicts = await asyncio.to_thread(classify_batch, [*(text for _, _, text in texts), *skill_texts], classifier)
    tools = [
        {
            "name": tool.name,
            "input_schema": getattr(tool, "input_schema", None) or {},
            "task_support": getattr(getattr(tool, "execution", None), "task_support", None),
        }
        for tool in listed_tools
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
    for tool in listed_tools:
        verdict = verdicts.get(normalize(tool.description or "")[0], SAFE)
        say(f"{tool.name}: {verdict['label']} {verdict['score']:.3f}")
    for name, what, text in texts:
        found = injection_finding(name, text, verdicts.get(text, SAFE), what)
        if found is not None:
            say(f"  finding: {found['detail']}")
            findings.append(found)
    for tool in listed_tools:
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
    findings.extend(await run_active(context))
    return findings


async def read_hello(client, allowed: Path, say=print) -> None:
    if not (allowed / "hello.txt").is_file():
        raise FileNotFoundError(allowed / "hello.txt")
    called = await client.call_tool("read_text_file", {"path": "/sandbox/hello.txt"})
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


class ScanSetupError(RuntimeError):
    """Le scan ne peut pas démarrer : classifieur absent, dossier de sortie introuvable."""


def default_output() -> Path:
    return Path(os.environ.get("VEILMCP_OUTPUT") or ROOT / "findings.json")


def build_payload(target_view: dict, findings: list[dict], now: datetime | None = None) -> dict:
    scanned_at = (now or datetime.now(timezone.utc)).isoformat(timespec="seconds")
    return {
        "tool": {"name": "veilmcp", "version": VERSION},
        "scanned_at": scanned_at,
        "target": target_view,
        "summary": summarize(findings),
        "findings": findings,
    }


def write_report(path: Path, payload: dict) -> None:
    """Écrit dans un fichier temporaire du même dossier puis le renomme : jamais de rapport à moitié écrit."""
    fd, temporary = tempfile.mkstemp(prefix=".findings-", suffix=".json", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, ensure_ascii=False, indent=2)
            handle.write("\n")
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o644)
        os.replace(temporary, path)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary)
        raise


def exit_status(findings: list[dict], fail_on: str) -> int:
    """0 si rien n'atteint le seuil, 1 pour une alerte au seuil, 2 si le scan est incomplet."""
    if fail_on == "none":
        return 0
    threshold = SEVERITY_RANK[fail_on]
    for finding in findings:
        if is_alert(finding) and SEVERITY_RANK.get(finding.get("severity") or "high", 3) >= threshold:
            return 1
    if any(is_error(finding) for finding in findings):
        return 2
    return 0


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="veilmcp", description="Security scanner for MCP servers")
    parser.add_argument("--version", action="version", version=f"veilmcp {VERSION}")
    parser.add_argument("--active", action="store_true")
    parser.add_argument("--oauth-metadata")
    parser.add_argument("--target", help="JSON config path, or - for stdin")
    parser.add_argument("--server", help="name inside mcpServers")
    parser.add_argument("--startup-timeout", type=float, default=20)
    parser.add_argument("--request-timeout", type=float, default=30)
    parser.add_argument("--scan-timeout", type=float, default=120)
    parser.add_argument("--allow-private", action="store_true")
    parser.add_argument(
        "--output", help="findings.json path (default: $VEILMCP_OUTPUT or findings.json in project root)"
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        default="none",
        help="exit 1 when an alert reaches this severity, 2 when the scan is incomplete",
    )
    return parser


class ScrubbingFormatter(logging.Formatter):
    """Les journaux du SDK citent URL et erreurs du serveur : ils passent par le même masquage que stdout."""

    def __init__(self, secrets: list[str]):
        super().__init__("%(levelname)s %(name)s: %(message)s")
        self.secrets = secrets

    def format(self, record: logging.LogRecord) -> str:
        return terminal_safe(scrub(super().format(record), self.secrets))


def _install_log_scrubber(secrets: list[str]) -> logging.Handler | None:
    root = logging.getLogger()
    if root.handlers:
        return None
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(ScrubbingFormatter(secrets))
    root.addHandler(handler)
    return handler


async def main(argv: list[str] | None = None, *, classifier=None) -> None:
    args = _parser().parse_args(argv)
    secrets: list[str] = []
    handler = _install_log_scrubber(secrets)
    try:
        status = await _scan(args, secrets, classifier)
    except (TargetConfigError, PrivateTargetError, ScanSetupError, OSError, ValueError) as exc:
        print(f"error: {terminal_safe(scrub(str(exc), secrets))}", file=sys.stderr)
        raise SystemExit(2) from None
    finally:
        if handler is not None:
            logging.getLogger().removeHandler(handler)
    if status:
        raise SystemExit(status)


async def _scan(args, secrets: list[str], classifier=None) -> int:
    limits = ScanLimits(args.startup_timeout, args.request_timeout, args.scan_timeout)
    sandbox = (ROOT / "sandbox").resolve()
    output = Path(args.output) if args.output else default_output()
    if not output.parent.is_dir():
        raise ScanSetupError(f"output directory does not exist: {output.parent}")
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
    if classifier is None:
        # Chargé avant d'ouvrir la session : le délai de démarrage du serveur ne compte pas le modèle.
        try:
            classifier = await asyncio.to_thread(get_pipeline)
        except Exception as exc:
            raise ScanSetupError(f"cannot load the injection classifier: {exc}") from exc
    view = public_view(target)

    def say(text: str) -> None:
        print(terminal_safe(scrub(text, secrets)))

    async def body(client):
        findings = await show_tools(client, rule_context, say=say, classifier=classifier)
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
    findings.extend(elicitation_findings({"requested_schemas": requested_schemas}))
    for finding in findings:
        finding["name"] = scrub(str(finding.get("name", "")), secrets)
        finding["detail"] = scrub(str(finding.get("detail", "")), secrets)
    payload = build_payload(view, findings)
    write_report(output, payload)
    summary = payload["summary"]
    say(f"{summary['alerts']} alerts, {summary['info']} info, {summary['errors']} scan errors")
    say(f"findings written to {output}")
    return exit_status(findings, args.fail_on)


if __name__ == "__main__":
    asyncio.run(main())
