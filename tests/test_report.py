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
  constructor(tag, hidden = false) { this.tagName = tag; this.children = []; this.hidden = hidden; this._text = ""; }
  set textContent(value) { this._text = String(value); this.children = []; }
  get textContent() { return this._text + this.children.map((c) => c.textContent).join(""); }
  set innerHTML(value) { throw new Error("innerHTML used"); }
  append(...nodes) { this.children.push(...nodes); }
  replaceChildren(...nodes) { this.children = nodes; this._text = ""; }
  insertAdjacentHTML() { throw new Error("insertAdjacentHTML used"); }
}
const roots = {
  target: new Node("p"), meta: new Node("p"), status: new Node("p"),
  summary: new Node("section", true), findings: new Node("section", true),
};
const document = {
  createElement(tag) { const node = new Node(tag); created.push(tag); return node; },
  getElementById(id) { return roots[id]; },
};
const scenario = JSON.parse(fs.readFileSync(payloadPath, "utf8"));
const fetch = async () => {
  if (scenario.networkError) throw new Error("network error");
  const status = scenario.httpStatus ?? 200;
  return { ok: status >= 200 && status < 300, status, text: async () => scenario.body };
};
vm.runInNewContext(fs.readFileSync(scriptPath, "utf8"), { document, fetch }).then(() => {
  process.stdout.write(JSON.stringify({
    created,
    target: roots.target.textContent,
    status: roots.status.textContent,
    summary: roots.summary.textContent,
    summaryHidden: roots.summary.hidden,
    findings: roots.findings.textContent,
    findingsHidden: roots.findings.hidden,
  }));
});
"""


@pytest.fixture
def render_report(tmp_path):
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")

    script = tmp_path / "report.js"
    script.write_text(_block("script"), encoding="utf-8")
    data = tmp_path / "scenario.json"
    harness = tmp_path / "harness.js"
    harness.write_text(HARNESS, encoding="utf-8")

    def render(**scenario):
        data.write_text(json.dumps(scenario), encoding="utf-8")
        result = subprocess.run(
            [node, str(harness), str(script), str(data)], capture_output=True, text=True, timeout=30, check=True
        )
        return json.loads(result.stdout)

    return render


def test_hostile_findings_render_as_text(render_report):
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
    rendered = render_report(body=json.dumps(payload))
    assert "img" not in rendered["created"]
    assert "script" not in rendered["created"]
    assert PAYLOAD in rendered["findings"]
    assert PAYLOAD in rendered["target"]
    assert rendered["summary"] == "1Alerts1Info1Errors"


@pytest.mark.parametrize("scenario", [{"httpStatus": 404}, {"networkError": True}])
def test_unavailable_reports_hide_counters(render_report, scenario):
    rendered = render_report(**scenario)
    assert rendered["status"].startswith("Report unavailable:")
    assert rendered["summaryHidden"] and rendered["summary"] == ""
    assert rendered["findingsHidden"] and rendered["findings"] == ""


@pytest.mark.parametrize("body", ["{", "{}", "null", '{"findings": {}}', '{"findings": [{}]}'])
def test_invalid_reports_hide_counters(render_report, body):
    rendered = render_report(body=body)
    assert rendered["status"].startswith("Invalid report:")
    assert rendered["summaryHidden"] and rendered["summary"] == ""
    assert rendered["findingsHidden"] and rendered["findings"] == ""


@pytest.mark.parametrize("payload", [{"findings": []}, []])
def test_empty_reports_show_no_alerts(render_report, payload):
    rendered = render_report(body=json.dumps(payload))
    assert rendered["status"] == "No alerts."
    assert not rendered["summaryHidden"]
    assert rendered["summary"] == "0Alerts0Info0Errors"
    assert rendered["findingsHidden"]


def test_incomplete_report_is_not_presented_as_clear(render_report):
    # Legacy reports may have no severity; scan_error still marks an incomplete scan.
    payload = [{"name": "startup", "owasp": "scan_error", "detail": "Timed out"}]
    rendered = render_report(body=json.dumps(payload))
    assert rendered["status"].startswith("Scan incomplete.")
    assert rendered["summary"] == "0Alerts0Info1Errors"
    assert not rendered["findingsHidden"]
    assert "Timed out" in rendered["findings"]
