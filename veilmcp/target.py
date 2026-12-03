"""Cible de scan : stdio, HTTP, ou une config Claude/Cursor."""

import ipaddress
import json
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent.parent
LAB_CONFIG = ROOT / "examples" / "lab-filesystem.json"


class TargetConfigError(ValueError):
    """La config de cible est illisible ou incomplète."""


@dataclass(frozen=True)
class ScanLimits:
    startup: float = 20
    request: float = 30
    scan: float = 120


@dataclass(frozen=True)
class StdioTarget:
    command: str
    args: list[str]
    env: dict[str, str] | None = None
    cwd: str | None = None
    name: str | None = None
    type: str = "stdio"


@dataclass(frozen=True)
class HttpTarget:
    url: str
    headers: dict[str, str] | None = None
    name: str | None = None
    type: str = "http"


Target = StdioTarget | HttpTarget


def _string_dict(value, label: str) -> dict[str, str] | None:
    if value is None:
        return None
    if not isinstance(value, dict):
        raise TargetConfigError(f"{label} must be an object of strings")
    cleaned = {}
    for key, item in value.items():
        if not isinstance(key, str) or not isinstance(item, str):
            raise TargetConfigError(f"{label} must be an object of strings")
        cleaned[key] = item
    return cleaned


def _stdio(entry: dict, name: str | None) -> StdioTarget:
    command = entry.get("command")
    if not isinstance(command, str) or not command.strip():
        raise TargetConfigError("stdio target requires a command")
    args = entry.get("args") or []
    if not isinstance(args, list) or not all(isinstance(item, str) for item in args):
        raise TargetConfigError("stdio args must be a list of strings")
    cwd = entry.get("cwd")
    if cwd is not None and not isinstance(cwd, str):
        raise TargetConfigError("stdio cwd must be a string")
    return StdioTarget(
        command=command,
        args=list(args),
        env=_string_dict(entry.get("env"), "env"),
        cwd=cwd,
        name=name or (entry.get("name") if isinstance(entry.get("name"), str) else None),
    )


def _http(entry: dict, name: str | None) -> HttpTarget:
    url = entry.get("url")
    if not isinstance(url, str) or not url.strip():
        raise TargetConfigError("http target requires a url")
    return HttpTarget(
        url=url,
        headers=_string_dict(entry.get("headers"), "headers"),
        name=name or (entry.get("name") if isinstance(entry.get("name"), str) else None),
    )


def _one(entry: dict, name: str | None) -> Target:
    if not isinstance(entry, dict):
        raise TargetConfigError("target entry must be an object")
    kind = entry.get("type")
    if kind is None:
        if "command" in entry:
            kind = "stdio"
        elif "url" in entry:
            kind = "http"
    if kind == "stdio":
        return _stdio(entry, name)
    if kind == "http":
        return _http(entry, name)
    raise TargetConfigError("target type must be stdio or http")


def parse_target(raw: dict, server: str | None = None) -> Target:
    if not isinstance(raw, dict):
        raise TargetConfigError("target config must be a JSON object")
    servers = raw.get("mcpServers")
    if servers is None:
        return _one(raw, None)
    if not isinstance(servers, dict) or not servers:
        raise TargetConfigError("mcpServers must be a non-empty object")
    if server is None:
        if len(servers) != 1:
            names = ", ".join(str(name) for name in servers)
            raise TargetConfigError(f"several MCP servers, choose one with --server: {names}")
        server = next(iter(servers))
    if server not in servers:
        raise TargetConfigError(f"unknown MCP server: {server}")
    return _one(servers[server], server)


def load_target_text(text: str, server: str | None = None) -> Target:
    try:
        raw = json.loads(text)
    except json.JSONDecodeError as exc:
        raise TargetConfigError("target config is not valid JSON") from exc
    return parse_target(raw, server)


def load_target_path(path: str, server: str | None = None) -> Target:
    if path == "-":
        return load_target_text(sys.stdin.read(), server)
    file = Path(path)
    if not file.is_file():
        raise TargetConfigError(f"target config not found: {path}")
    return load_target_text(file.read_text(encoding="utf-8"), server)


def load_lab(sandbox: Path) -> StdioTarget:
    target = load_target_path(str(LAB_CONFIG))
    if not isinstance(target, StdioTarget):
        raise TargetConfigError("lab config must be a stdio target")
    mounted = str(sandbox.resolve())
    args = [item.replace("{sandbox}", mounted) for item in target.args]
    return StdioTarget(
        command=target.command,
        args=args,
        env=target.env,
        cwd=target.cwd,
        name=target.name or "lab",
    )


def is_lab(target: Target) -> bool:
    return isinstance(target, StdioTarget) and "veilmcp-lab-filesystem" in target.args


def public_view(target: Target) -> dict:
    """Vue enregistrable : les valeurs de env et headers sont masquées."""
    if isinstance(target, StdioTarget):
        env = None if target.env is None else {key: "***" for key in target.env}
        return {
            "type": "stdio",
            "name": target.name,
            "command": target.command,
            "args": list(target.args),
            "env": env,
            "cwd": target.cwd,
        }
    headers = None if target.headers is None else {key: "***" for key in target.headers}
    return {
        "type": "http",
        "name": target.name,
        "url": target.url,
        "headers": headers,
    }


def secret_values(target: Target) -> list[str]:
    values = []
    if isinstance(target, StdioTarget) and target.env:
        values.extend(target.env.values())
    if isinstance(target, HttpTarget) and target.headers:
        values.extend(target.headers.values())
    return [value for value in values if value]


def scrub(text: str, secrets: list[str]) -> str:
    for secret in secrets:
        text = text.replace(secret, "***")
    return text


class PrivateTargetError(ValueError):
    """L'URL vise une adresse locale, privée, ou une métadonnée cloud."""


_PRIVATE_NETS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)


def _as_ip(value: str):
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def _is_private_ip(value: str) -> bool:
    ip = _as_ip(value)
    if ip is None:
        return False
    if ip == ipaddress.ip_address("::1"):
        return True
    return any(ip in network for network in _PRIVATE_NETS)


def _resolve_default(host: str) -> list[str]:
    import socket

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise PrivateTargetError("DNS lookup failed") from exc
    return [item[4][0] for item in infos]


def assert_public_url(url: str, *, allow_private: bool = False, resolve=None) -> None:
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise PrivateTargetError("URL scheme must be http or https")
    if allow_private:
        return
    if host.lower().rstrip(".") == "localhost" or _is_private_ip(host):
        raise PrivateTargetError("refusing a private or local address")
    if _as_ip(host) is not None:
        return
    addresses = (resolve or _resolve_default)(host)
    if not addresses or any(_is_private_ip(address) for address in addresses):
        raise PrivateTargetError("refusing a private or local address")


def _inside(path: Path, sandbox: Path) -> bool:
    try:
        path.resolve().relative_to(sandbox)
    except ValueError:
        return False
    return True


def _resolved_command(target: StdioTarget) -> Path:
    raw = Path(target.command)
    base = Path(target.cwd).expanduser() if target.cwd else Path.cwd()
    candidate = raw if raw.is_absolute() else base / raw
    if raw.is_absolute() or candidate.exists():
        return candidate.resolve()
    found = shutil.which(target.command)
    if found:
        return Path(found).resolve()
    return candidate.resolve()


def require_active_local(target: Target, root: Path) -> None:
    """--active ne tourne que si command et cwd sont dans sandbox/, jamais en HTTP."""
    sandbox = (root / "sandbox").resolve()
    command = _resolved_command(target) if isinstance(target, StdioTarget) else None
    if isinstance(target, StdioTarget) and target.cwd:
        cwd = Path(target.cwd).expanduser().resolve()
    else:
        cwd = Path.cwd().resolve()
    if command is None or not _inside(command, sandbox) or not _inside(cwd, sandbox):
        print(
            "active mode only runs a stdio server whose command and cwd resolve inside sandbox/",
            file=sys.stderr,
        )
        raise SystemExit(1)

