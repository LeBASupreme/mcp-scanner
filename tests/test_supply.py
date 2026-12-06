import json
import re
from pathlib import Path

from list_tools import MODEL_REVISION
from target import LAB_CONFIG, load_lab

ROOT = Path(__file__).resolve().parent.parent


def test_docker_images_are_pinned_by_digest():
    for dockerfile in ("scanner/Dockerfile", "lab/filesystem/Dockerfile"):
        lines = (ROOT / dockerfile).read_text().splitlines()
        froms = [line for line in lines if line.startswith("FROM ")]
        assert froms and all(re.search(r"@sha256:[0-9a-f]{64}\b", line) for line in froms), dockerfile


def test_scanner_image_uses_the_pinned_model_offline():
    dockerfile = (ROOT / "scanner/Dockerfile").read_text()
    assert f"MODEL_REVISION={MODEL_REVISION}" in dockerfile
    assert "HF_HUB_OFFLINE=1" in dockerfile
    assert "--require-hashes" in dockerfile
    assert 'chmod -R a+rX "${HF_HOME}"' in dockerfile
    assert re.fullmatch(r"[0-9a-f]{40}", MODEL_REVISION)


def test_every_requirement_has_a_hash():
    text = (ROOT / "requirements.txt").read_text()
    entries = re.split(r"\n(?=[A-Za-z0-9])", text.split("\n\n", 1)[1].strip())
    assert entries
    for entry in entries:
        assert re.match(r"[A-Za-z0-9_.-]+==", entry), entry
        assert "--hash=sha256:" in entry, entry.splitlines()[0]


def test_lab_container_is_hardened():
    args = load_lab(ROOT / "sandbox").args
    joined = " ".join(args)
    for flag in (
        "--network none",
        "--cap-drop ALL",
        "--read-only",
        "--security-opt no-new-privileges",
        "--pids-limit 64",
        "--memory 256m",
    ):
        assert flag in joined, flag
    assert LAB_CONFIG.is_file()


def test_lab_dependencies_are_locked():
    lock = json.loads((ROOT / "lab/filesystem/package-lock.json").read_text())
    packages = {key: value for key, value in lock["packages"].items() if key}
    assert packages and all("integrity" in value for value in packages.values())
    assert "npm ci" in (ROOT / "lab/filesystem/Dockerfile").read_text()


def test_example_servers_are_pinned():
    for path in sorted((ROOT / "examples").glob("*.json")):
        document = json.loads(path.read_text())
        entries = document.get("mcpServers", {"": document}).values()
        for entry in entries:
            if entry.get("command") not in {"npx", "uvx"}:
                continue
            package = next(arg for arg in entry["args"] if not arg.startswith("-"))
            assert re.search(r".@\d", package), f"{path.name}: {package}"


def test_workflow_actions_are_pinned_by_sha():
    workflow = (ROOT / ".github/workflows/tests.yml").read_text()
    uses = re.findall(r"uses:\s*(\S+)", workflow)
    assert uses and all(re.search(r"@[0-9a-f]{40}$", item) for item in uses), uses
