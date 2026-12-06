import asyncio

from session import run_bounded
from target import ScanLimits, StdioTarget


class _Slow:
    async def __aenter__(self):
        await asyncio.sleep(5)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


def _patch_open(monkeypatch, context):
    calls = []

    def fake_open(target, limits, **kwargs):
        calls.append((target, kwargs))
        return context

    monkeypatch.setattr("session.open_client", fake_open)
    return calls


def test_startup_timeout_is_a_finding_not_a_crash(monkeypatch):
    calls = _patch_open(monkeypatch, _Slow())
    target = StdioTarget(command="echo", args=[], env={"TOKEN": "super-secret"})
    findings = asyncio.run(run_bounded(target, ScanLimits(startup=0.05, request=1, scan=1), lambda client: None))
    assert len(calls) == 1 and calls[0][0] is target
    assert [item["detail"] for item in findings] == ["server startup exceeded 0.05s"]
    assert findings[0]["severity"] == "error"


def test_scan_timeout_is_a_finding(monkeypatch):
    class Ready:
        async def __aenter__(self):
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    _patch_open(monkeypatch, Ready())

    async def body(client):
        await asyncio.sleep(5)

    target = StdioTarget(command="echo", args=[])
    findings = asyncio.run(run_bounded(target, ScanLimits(startup=1, request=1, scan=0.05), body))
    assert [item["detail"] for item in findings] == ["scan exceeded 0.05s"]


def test_errors_are_scrubbed(monkeypatch):
    class Broken:
        async def __aenter__(self):
            raise RuntimeError("server said super-secret-value")

        async def __aexit__(self, exc_type, exc, tb):
            return False

    _patch_open(monkeypatch, Broken())
    target = StdioTarget(command="echo", args=[], env={"TOKEN": "super-secret-value"})
    findings = asyncio.run(run_bounded(target, ScanLimits(startup=1, request=1, scan=1), lambda client: None))
    assert findings[0]["detail"].startswith("scan failed: ")
    assert "super-secret-value" not in findings[0]["detail"]


def test_server_stderr_is_scrubbed_and_escaped(capsys):
    import sys

    script = "import sys; sys.stderr.write('banner \\x1b[2J key=TOPSECRET-123\\n'); sys.stderr.flush()"
    target = StdioTarget(command=sys.executable, args=["-c", script], env={"API_TOKEN": "TOPSECRET-123"})
    findings = asyncio.run(run_bounded(target, ScanLimits(startup=10, request=5, scan=5), lambda client: None))
    assert findings[0]["owasp"] == "scan_error"
    err = capsys.readouterr().err
    assert "server: banner \\u001b[2J key=***" in err
    assert "TOPSECRET-123" not in err and "\x1b" not in err


def test_elicitation_callback_reaches_open_client(monkeypatch):
    calls = _patch_open(monkeypatch, _Slow())

    async def callback(context, params):
        return None

    target = StdioTarget(command="echo", args=[])
    limits = ScanLimits(startup=0.01, request=1, scan=1)
    asyncio.run(run_bounded(target, limits, lambda client: None, elicitation_callback=callback))
    assert calls[0][1]["elicitation_callback"] is callback
