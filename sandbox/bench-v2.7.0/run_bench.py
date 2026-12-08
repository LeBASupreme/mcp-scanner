"""Build the pinned reference-server images and scan them with Veilmcp.

Passive scan only. ``--active`` is never passed: the docker binary is outside
``sandbox/``, and these advisories are not what the active task probe checks.
Containers have no published ports, no network, no extra capabilities, and a
non-root user. Reports are written under this directory's ``reports/``.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

BENCH = Path(__file__).resolve().parent
REPO = BENCH.parent.parent
COMPOSE = BENCH / "docker-compose.yml"
REPORTS = BENCH / "reports"
SIDES = ("vulnerable", "patched")

IMAGE_RE = re.compile(r"^veilmcp-bench-[a-z]+:[A-Za-z0-9._+-]+$")
USER_RE = re.compile(r"^[1-9][0-9]*:[1-9][0-9]*$")
ENV_ALLOW = {"MEMORY_FILE_PATH": "/tmp/memory.jsonl"}
FORBIDDEN = {
    "--active",
    "--privileged",
    "--publish",
    "-p",
    "-v",
    "--volume",
    "--mount",
    "--network=host",
    "--pid=host",
    "--ipc=host",
}


def _compare():
    name = "veilmcp_bench_compare"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, BENCH / "compare.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def assert_bench_inside_sandbox() -> None:
    sandbox = (REPO / "sandbox").resolve()
    bench = BENCH.resolve()
    if sandbox != bench and sandbox not in bench.parents:
        raise SystemExit("bench must live under sandbox/")
    if not (REPO / "main.py").is_file():
        raise SystemExit("repository root is missing main.py")


def ensure_report_path(path: Path, reports: Path | None = None) -> Path:
    root = (reports or REPORTS).resolve()
    resolved = path.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"refusing to write outside {root}")
    return resolved


def service_name(server: str, side: str) -> str:
    if side not in SIDES:
        raise ValueError(f"unknown side {side}")
    return f"{server}-{side}"


def docker_run_args(server: str, side: str, catalog: dict) -> list[str]:
    """Arguments Veilmcp uses as the stdio command. No mounts and no ports."""
    spec = catalog["servers"][server]
    image = f"{spec['image']}:{spec[side]}"
    user = spec["user"]
    if IMAGE_RE.fullmatch(image) is None:
        raise ValueError(f"refusing image {image}")
    if USER_RE.fullmatch(user) is None:
        raise ValueError(f"refusing user {user}")
    command = list(spec["command"])
    if not command or any(not isinstance(part, str) or not part or ".." in part for part in command):
        raise ValueError(f"refusing command for {server}")
    args = [
        "docker",
        "run",
        "-i",
        "--rm",
        "--init",
        "--network",
        "none",
        "--cap-drop",
        "ALL",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "64",
        "--memory",
        "256m",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=64m",
        "--user",
        user,
    ]
    env = spec.get("env") or {}
    for key, value in env.items():
        if ENV_ALLOW.get(key) != value:
            raise ValueError(f"refusing env {key}")
        args.extend(["-e", f"{key}={value}"])
    args.append(image)
    args.extend(command)
    _assert_launch_safe(args)
    return args


def _assert_launch_safe(args: list[str]) -> None:
    if args[:2] != ["docker", "run"]:
        raise ValueError("launch must be docker run")
    if args[args.index("--network") + 1] != "none":
        raise ValueError("launch must set --network none")
    for token in args:
        if token in FORBIDDEN or token.startswith("--volume") or token.startswith("--mount"):
            raise ValueError(f"refusing launch token {token}")
        if token.startswith("/") and token not in {"/tmp:rw,noexec,nosuid,size=64m", "/data", "/tmp/repo"}:
            if not token.startswith("/tmp/"):
                raise ValueError(f"refusing path {token}")


def target_document(server: str, side: str, catalog: dict) -> dict:
    launch = docker_run_args(server, side, catalog)
    return {
        "type": "stdio",
        "name": f"bench-{server}-{side}",
        "command": launch[0],
        "args": launch[1:],
        "env": None,
        "cwd": None,
    }


def scanner_argv(target: Path, output: Path) -> list[str]:
    argv = ["uv", "run", "python", "main.py", "--target", str(target), "--output", str(output)]
    if "--active" in argv or "--allow-private" in argv:
        raise ValueError("the bench must not enable active mode or private HTTP targets")
    return argv


def compose_problems(text: str, catalog: dict) -> list[str]:
    """Static checks that the compose file does not publish the servers."""
    problems = []
    if re.search(r"^\s*ports\s*:", text, re.M):
        problems.append("compose file publishes ports")
    if "network_mode: none" not in text:
        problems.append("compose file does not set network_mode: none")
    services = 0
    for server, spec in catalog["servers"].items():
        for side in SIDES:
            services += 1
            image = f"{spec['image']}:{spec[side]}"
            if f"image: {image}" not in text:
                problems.append(f"compose file is missing {image}")
            if f"{server}-{side}:" not in text:
                problems.append(f"compose file is missing service {server}-{side}")
    isolated = len(re.findall(r"(?m)^    network_mode: none$", text))
    if isolated != services:
        problems.append("each service needs its own network_mode: none")
    if re.search(r'user:\s*"0(:0)?"', text) or re.search(r"user:\s*root\b", text):
        problems.append("compose file runs a service as root")
    for needle in ("cap_drop:", "- ALL", "no-new-privileges:true", "read_only: true"):
        if needle not in text:
            problems.append(f"compose file is missing {needle}")
    if "host.docker.internal" in text or "--network host" in text:
        problems.append("compose file reaches the host network")
    return problems


def _run(argv: list[str], cwd: Path) -> int:
    print("+", " ".join(argv), flush=True)
    completed = subprocess.run(argv, cwd=cwd, check=False)
    return completed.returncode


def scan_server(server: str, side: str, catalog: dict) -> Path:
    reports = REPORTS.resolve()
    reports.mkdir(parents=True, exist_ok=True)
    target_dir = ensure_report_path(reports / "targets", reports)
    target_dir.mkdir(parents=True, exist_ok=True)
    target_path = ensure_report_path(target_dir / f"{server}-{side}.json", reports)
    output = ensure_report_path(reports / f"{server}-{side}.json", reports)
    target_path.write_text(
        json.dumps(target_document(server, side, catalog), indent=2) + "\n",
        encoding="utf-8",
    )
    status = _run(scanner_argv(target_path, output), REPO)
    if status != 0:
        raise RuntimeError(f"veilmcp exited {status} for {server} {side}")
    if not output.is_file():
        raise RuntimeError(f"veilmcp wrote no findings for {server} {side}")
    return output


def write_reports(catalog: dict, payloads: dict[str, dict[str, dict]]) -> None:
    compare = _compare()
    reports = []
    for server, sides in payloads.items():
        report = compare.server_report(server, catalog, sides["vulnerable"], sides["patched"])
        reports.append(report)
        path = ensure_report_path(REPORTS / f"{server}.md")
        path.write_text(compare.render_markdown(report), encoding="utf-8")
        json_path = ensure_report_path(REPORTS / f"{server}.json")
        json_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    summary = ensure_report_path(REPORTS / "summary.md")
    summary.write_text(compare.render_summary(reports, catalog), encoding="utf-8")
    blob = ensure_report_path(REPORTS / "summary.json")
    blob.write_text(json.dumps({"servers": reports}, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan pinned MCP reference servers with Veilmcp")
    parser.add_argument("--server", choices=["git", "filesystem", "fetch", "memory"])
    parser.add_argument("--skip-build", action="store_true")
    parser.add_argument(
        "--compare-only",
        action="store_true",
        help="compare findings already written under reports/, without Docker",
    )
    args = parser.parse_args(argv)
    assert_bench_inside_sandbox()
    compare = _compare()
    catalog = compare.load_catalog()
    problems = compare.validate_catalog(catalog)
    problems.extend(compose_problems(COMPOSE.read_text(encoding="utf-8"), catalog))
    if problems:
        for problem in problems:
            print(f"catalog: {problem}", file=sys.stderr)
        return 2
    names = [args.server] if args.server else list(catalog["servers"])
    if not args.compare_only:
        if not args.skip_build:
            build = ["docker", "compose", "-f", str(COMPOSE), "build"]
            for server in names:
                for side in SIDES:
                    build.append(service_name(server, side))
            if _run(build, BENCH) != 0:
                return 1
        for server in names:
            for side in SIDES:
                try:
                    scan_server(server, side, catalog)
                except RuntimeError as exc:
                    print(f"error: {exc}", file=sys.stderr)
                    return 1
    payloads: dict[str, dict[str, dict]] = {}
    for server in names:
        payloads[server] = {}
        for side in SIDES:
            path = REPORTS / f"{server}-{side}.json"
            if not path.is_file():
                print(f"error: missing {path}", file=sys.stderr)
                return 1
            payloads[server][side] = json.loads(path.read_text(encoding="utf-8"))
    write_reports(catalog, payloads)
    print(f"reports written to {REPORTS}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
