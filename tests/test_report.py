import base64
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
HTML = (ROOT / "report.html").read_text(encoding="utf-8")
PAYLOAD = "<img src=x onerror=alert(1)>"


def _block(tag: str) -> str:
    return re.search(rf"<{tag}>(.*?)</{tag}>", HTML, re.S).group(1)


def _sha(text: str) -> str:
    return base64.b64encode(hashlib.sha256(text.encode("utf-8")).digest()).decode()


def test_csp_hashes_match_the_inline_blocks():
    csp = re.search(r'http-equiv="Content-Security-Policy" content="([^"]+)"', HTML).group(1)
    assert "default-src 'self'" in csp
    assert f"script-src 'sha256-{_sha(_block('script'))}'" in csp
    assert f"style-src 'sha256-{_sha(_block('style'))}'" in csp


def test_no_html_sinks_and_no_remote_script():
    script = _block("script")
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval("):
        assert sink not in script
    assert "<script src" not in HTML
    assert "cdn." not in HTML


HARNESS = r"""
const vm = require("vm");
const fs = require("fs");
const [scriptPath, payloadPath] = process.argv.slice(2);
const created = [];
class Node {
  constructor(tag) { this.tagName = tag; this.children = []; this.className = ""; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  set innerHTML(value) { throw new Error("innerHTML used"); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this._text = ""; }
  insertAdjacentHTML() { throw new Error("insertAdjacentHTML used"); }
}
const roots = {
  target: new Node("p"), meta: new Node("p"), summary: new Node("section"), findings: new Node("section"),
};
const document = {
  createElement(tag) { const node = new Node(tag); created.push(tag); return node; },
  getElementById(id) { return roots[id]; },
};
const payload = JSON.parse(fs.readFileSync(payloadPath, "utf8"));
const fetch = () => Promise.resolve({ ok: true, status: 200, json: () => Promise.resolve(payload) });
vm.runInNewContext(fs.readFileSync(scriptPath, "utf8"), { document, fetch, String, Array, Error, Promise });
setTimeout(() => {
  process.stdout.write(JSON.stringify({
    created,
    target: roots.target.textContent,
    summary: roots.summary.textContent,
    findings: roots.findings.textContent,
  }));
}, 50);
"""


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_hostile_findings_render_as_text(tmp_path):
    payload = {
        "tool": {"name": "veilmcp", "version": "0.1.0"},
        "scanned_at": "2026-12-06T17:00:00+00:00",
        "target": {"type": "stdio", "name": PAYLOAD, "command": "npx", "args": ["srv"]},
        "findings": [
            {"name": PAYLOAD, "owasp": "ASI02", "detail": f"{PAYLOAD} can delete", "severity": "medium"},
            {"name": "stdio", "owasp": "ASI03", "detail": "no token", "severity": "info"},
            {"name": "scan_error", "owasp": "scan_error", "detail": "timeout", "severity": "error"},
        ],
    }
    script = tmp_path / "report.js"
    script.write_text(_block("script"), encoding="utf-8")
    data = tmp_path / "findings.json"
    data.write_text(json.dumps(payload), encoding="utf-8")
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")
    result = subprocess.run(
        ["node", str(harness), str(script), str(data)], capture_output=True, text=True, timeout=30, check=True
    )
    rendered = json.loads(result.stdout)
    assert "img" not in rendered["created"]
    assert "script" not in rendered["created"]
    assert PAYLOAD in rendered["findings"]
    assert PAYLOAD in rendered["target"]
    assert rendered["summary"] == "1Alertes1Info1Erreurs"
