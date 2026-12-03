import asyncio

from session import run_bounded
from target import ScanLimits, StdioTarget


def test_startup_timeout_is_a_finding_not_a_crash(monkeypatch):
    class Slow:
        async def __aenter__(self):
            await asyncio.sleep(5)
            return self

        async def __aexit__(self, exc_type, exc, tb):
            return False

    monkeypatch.setattr("session.open_client", lambda target, limits: Slow())
    target = StdioTarget(command="echo", args=[], env={"TOKEN": "super-secret"})
    findings = asyncio.run(run_bounded(target, ScanLimits(startup=0.05, request=1, scan=1), lambda client: None))
    assert findings[0]["name"] == "scan_error"
    assert "startup" in findings[0]["detail"]
    assert "super-secret" not in findings[0]["detail"]
