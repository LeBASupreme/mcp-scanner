"""Cible de scan : stdio, HTTP, ou une config Claude/Cursor."""

import ipaddress
import json
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import unquote, urlparse, urlsplit, urlunsplit

from secret_patterns import MASK, mask_secrets
from textutil import words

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


SECRET_WORDS = frozenset(
    {
        "apikey",
        "auth",
        "authorization",
        "bearer",
        "cookie",
        "credential",
        "credentials",
        "key",
        "pass",
        "passwd",
        "password",
        "pat",
        "pwd",
        "secret",
        "session",
        "token",
    }
)
QUERY_SECRET_WORDS = SECRET_WORDS | {"code", "hmac", "jwt", "sas", "sig", "signature"}
_ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.S)
# En dessous, une valeur d'env (« 1 », « true ») n'est pas un secret et la remplacer abîmerait les messages.
MIN_SECRET_LEN = 4


def _secret_name(name: str, vocabulary=SECRET_WORDS) -> bool:
    return any(word in vocabulary for word in words(name))


def redact_url(url: str) -> tuple[str, list[str]]:
    """Retire le userinfo et les paramètres de requête sensibles d'une URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url, []
    if not parts.scheme or not parts.netloc:
        return url, []
    removed: list[str] = []
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, _, hostport = netloc.rpartition("@")
        removed.extend(unquote(item) for item in userinfo.split(":", 1) if item)
        netloc = f"{MASK}@{hostport}"
    pieces = []
    for piece in parts.query.split("&") if parts.query else []:
        key, sep, value = piece.partition("=")
        if sep and value and _secret_name(unquote(key), QUERY_SECRET_WORDS):
            removed.append(unquote(value))
            pieces.append(f"{key}={MASK}")
        else:
            pieces.append(piece)
    return urlunsplit((parts.scheme, netloc, parts.path, "&".join(pieces), parts.fragment)), removed


def _redact_text(value: str) -> tuple[str, list[str]]:
    removed: list[str] = []
    if "://" in value:
        value, found = redact_url(value)
        removed.extend(found)
    value, found = mask_secrets(value)
    removed.extend(found)
    return value, removed


def _split_assignment(arg: str) -> tuple[str, str] | None:
    if arg.startswith("-") and "=" in arg:
        name, _, value = arg.partition("=")
        return name, value
    matched = _ASSIGNMENT.match(arg)
    if matched:
        return matched.group(1), matched.group(2)
    return None


def redact_args(args: list[str]) -> tuple[list[str], list[str]]:
    """Masque la valeur des options sensibles (--token x, --token=x, API_KEY=x) et les clés reconnues."""
    shown: list[str] = []
    removed: list[str] = []
    mask_next = False
    for arg in args:
        if mask_next:
            mask_next = False
            if arg and not arg.startswith("--"):
                shown.append(MASK)
                removed.append(arg)
                continue
        assignment = _split_assignment(arg)
        if assignment is not None:
            name, value = assignment
            if value and _secret_name(name.lstrip("-")):
                shown.append(f"{name}={MASK}")
                removed.append(value)
                continue
            redacted, found = _redact_text(value)
            shown.append(f"{name}={redacted}")
            removed.extend(found)
            continue
        if arg.startswith("-") and _secret_name(arg.lstrip("-")):
            mask_next = True
            shown.append(arg)
            continue
        redacted, found = _redact_text(arg)
        shown.append(redacted)
        removed.extend(found)
    return shown, removed


def public_view(target: Target) -> dict:
    """Vue enregistrable : env, headers, options sensibles et secrets d'URL sont masqués."""
    if isinstance(target, StdioTarget):
        env = None if target.env is None else {key: MASK for key in target.env}
        return {
            "type": "stdio",
            "name": target.name,
            "command": _redact_text(target.command)[0],
            "args": redact_args(list(target.args))[0],
            "env": env,
            "cwd": target.cwd,
        }
    headers = None if target.headers is None else {key: MASK for key in target.headers}
    return {
        "type": "http",
        "name": target.name,
        "url": _redact_text(target.url)[0],
        "headers": headers,
    }


def raw_config(target: Target) -> dict:
    """Valeurs en clair, pour les règles seulement : ce dict n'est jamais écrit ni affiché."""
    if isinstance(target, StdioTarget):
        return {
            "command": target.command,
            "args": list(target.args),
            "env": dict(target.env or {}),
            "cwd": target.cwd,
        }
    return {"url": target.url, "headers": dict(target.headers or {})}


def secret_values(target: Target) -> list[str]:
    values: list[str] = []
    if isinstance(target, StdioTarget):
        values.extend((target.env or {}).values())
        values.extend(redact_args(list(target.args))[1])
        values.extend(_redact_text(target.command)[1])
    if isinstance(target, HttpTarget):
        for value in (target.headers or {}).values():
            values.append(value)
            scheme, _, credential = value.partition(" ")
            if scheme and credential:
                values.append(credential.strip())
        values.extend(_redact_text(target.url)[1])
    unique = {value for value in values if value and len(value) >= MIN_SECRET_LEN}
    return sorted(unique, key=len, reverse=True)


def scrub(text: str, secrets: list[str]) -> str:
    """Retire les secrets connus de la cible, puis toute clé reconnue par ses motifs."""
    for secret in sorted(secrets, key=len, reverse=True):
        if len(secret) >= MIN_SECRET_LEN:
            text = text.replace(secret, MASK)
    return mask_secrets(text)[0]


class PrivateTargetError(ValueError):
    """L'URL vise une adresse locale, privée, ou une métadonnée cloud."""


class InsecureTargetError(TargetConfigError):
    """Des identifiants partiraient en clair vers une adresse publique."""


# Refusés même avec --allow-private : le lien-local héberge les métadonnées cloud (AWS, GCP, Azure).
_ALWAYS_BLOCKED_NETS = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
)
_METADATA_ADDRESSES = frozenset(
    {
        ipaddress.ip_address("fd00:ec2::254"),
        ipaddress.ip_address("100.100.100.200"),
    }
)
_NAT64_NETS = (
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
)
SENSITIVE_HEADERS = frozenset({"authorization", "proxy-authorization", "cookie"})


def _as_ip(value: str):
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None


def _embedded_ipv4(ip):
    """L'IPv4 que transporte une IPv6 mappée, NAT64, 6to4 ou Teredo."""
    if not isinstance(ip, ipaddress.IPv6Address):
        return None
    if ip.ipv4_mapped:
        return ip.ipv4_mapped
    if any(ip in network for network in _NAT64_NETS):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    if ip.sixtofour:
        return ip.sixtofour
    if ip.teredo:
        return ip.teredo[1]
    return None


def _is_metadata(ip) -> bool:
    inner = _embedded_ipv4(ip)
    if inner is not None and _is_metadata(inner):
        return True
    return ip in _METADATA_ADDRESSES or any(ip in network for network in _ALWAYS_BLOCKED_NETS)


def _is_public(ip) -> bool:
    inner = _embedded_ipv4(ip)
    if inner is not None:
        return _is_public(inner)
    if ip.is_multicast or ip.is_reserved or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return False
    return ip.is_global


def _resolve_default(host: str) -> list[str]:
    import socket

    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as exc:
        raise PrivateTargetError("DNS lookup failed") from exc
    return [item[4][0] for item in infos]


def checked_addresses(url: str, *, allow_private: bool = False, resolve=None) -> list[str]:
    """Résout l'hôte et renvoie ses adresses si toutes sont autorisées."""
    parsed = urlparse(url)
    host = parsed.hostname
    if parsed.scheme not in {"http", "https"} or not host:
        raise PrivateTargetError("URL scheme must be http or https")
    if not allow_private and host.lower().rstrip(".") == "localhost":
        raise PrivateTargetError("refusing a private or local address")
    addresses = [host] if _as_ip(host) is not None else list((resolve or _resolve_default)(host))
    if not addresses:
        raise PrivateTargetError("DNS lookup returned no address")
    checked = []
    for address in addresses:
        ip = _as_ip(address)
        if ip is None:
            raise PrivateTargetError("DNS lookup returned an invalid address")
        if _is_metadata(ip):
            raise PrivateTargetError("refusing a cloud metadata or link-local address")
        if not allow_private and not _is_public(ip):
            raise PrivateTargetError("refusing a private or local address")
        checked.append(str(ip))
    return checked


def assert_public_url(url: str, *, allow_private: bool = False, resolve=None) -> None:
    checked_addresses(url, allow_private=allow_private, resolve=resolve)


def sensitive_headers(headers: dict[str, str] | None) -> list[str]:
    return [name for name in headers or {} if name.lower() in SENSITIVE_HEADERS or _secret_name(name)]


def check_http_target(target: HttpTarget, *, allow_private: bool = False, resolve=None) -> list[str]:
    """Valide l'URL et refuse d'envoyer des identifiants en http:// vers une adresse publique."""
    addresses = checked_addresses(target.url, allow_private=allow_private, resolve=resolve)
    names = sensitive_headers(target.headers)
    if redact_url(target.url)[1]:
        names.append("URL credentials")
    if names and urlparse(target.url).scheme == "http" and any(_is_public(_as_ip(item)) for item in addresses):
        raise InsecureTargetError(f"refusing to send {', '.join(names)} over http:// to a public address, use https://")
    return addresses


def _inside(path: Path, sandbox: Path) -> bool:
    try:
        path.resolve().relative_to(sandbox)
    except ValueError:
        return False
    return True


BLOCKED_ENV_KEYS = frozenset({"PATH"})
BLOCKED_ENV_PREFIXES = ("LD_", "DYLD_")


def _refuse_active(reason: str) -> None:
    print(f"active mode refused: {reason}", file=sys.stderr)
    raise SystemExit(2)


def _arg_escapes(arg: str, cwd: Path, sandbox: Path) -> bool:
    value = arg.partition("=")[2] if arg.startswith("-") and "=" in arg else arg
    if "://" in value:
        return True
    if not (value.startswith(("/", "~", ".")) or "/" in value):
        return False
    path = Path(value).expanduser()
    return not _inside(path if path.is_absolute() else cwd / path, sandbox)


def require_active_local(target: Target, root: Path) -> None:
    """--active ne tourne qu'avec un serveur stdio dont command, cwd et chemins d'args restent dans sandbox/.

    Les chemins sont résolus comme le fera exec : relatifs à cwd, sans expansion de ~ ni recherche
    dans PATH. sandbox/ n'est pas une isolation : le serveur garde les droits de l'utilisateur.
    """
    sandbox = (root / "sandbox").resolve()
    if not isinstance(target, StdioTarget):
        _refuse_active("only a stdio server inside sandbox/ can be probed, never an HTTP server")
    cwd = Path(target.cwd).resolve() if target.cwd else Path.cwd().resolve()
    if not _inside(cwd, sandbox):
        _refuse_active("cwd must resolve inside sandbox/")
    if "/" not in target.command:
        _refuse_active("command must be a path such as ./server, a bare name is looked up in PATH")
    command = Path(target.command)
    command = command if command.is_absolute() else cwd / command
    if not _inside(command, sandbox) or not command.resolve().is_file():
        _refuse_active("command must resolve to a file inside sandbox/")
    blocked = sorted(
        key
        for key in target.env or {}
        if key.upper() in BLOCKED_ENV_KEYS or key.upper().startswith(BLOCKED_ENV_PREFIXES)
    )
    if blocked:
        _refuse_active(f"env cannot set {', '.join(blocked)}")
    for index, arg in enumerate(target.args):
        if _arg_escapes(arg, cwd, sandbox):
            _refuse_active(f"args[{index}] points outside sandbox/")

