import json
import time
from pathlib import Path

import pytest

from rules.asi07_tasks import ActiveRefused, run

FIXTURES = Path(__file__).parent / "fixtures"
ROOT = Path(__file__).resolve().parent.parent
SANDBOX = ROOT / "sandbox"
FAST = {
    "cancel_after": 0.02,
    "observe_timeout": 0.25,
    "slow_after": 0.08,
    "ttl_cap": 0.0,
    "ttl_margin": 0.02,
    "poll": 0.02,
}


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text())


class FixtureDriver:
    def __init__(self, mode: str, slow_delay: float = 0.12):
        self.mode = mode
        self.slow_delay = slow_delay
        self.tasks = {}
        self.abandoned = []
        self.started = False

    def start(self, name: str, arguments: dict) -> str:
        self.started = True
        self.tasks["t1"] = {"status": "active", "cancel_requested": None}
        return "t1"

    def cancel(self, task_id: str) -> None:
        task = self.tasks[task_id]
        if self.mode == "respect":
            task["status"] = "cancelled"
        elif self.mode == "slow":
            task["cancel_requested"] = time.monotonic()

    def status(self, task_id: str) -> str:
        task = self.tasks[task_id]
        if self.mode == "slow" and task["cancel_requested"] is not None:
            if time.monotonic() - task["cancel_requested"] >= self.slow_delay:
                task["status"] = "cancelled"
        return task["status"]

    def abandon(self, task_id: str) -> None:
        self.abandoned.append(task_id)


def _active(driver, **extra):
    context = {
        "active": True,
        "allowed_dir": SANDBOX,
        "sandbox_dir": SANDBOX,
        "target": "stdio",
        "driver": driver,
        "active_timing": FAST,
        "tasks_capability": {"cancel": {}},
        "tools": [{"name": "convert", "task_support": "required"}],
        "task_descriptors": [{"name": "convert", "ttl": 60000}],
    }
    context.update(extra)
    return context


def test_healthy_static_task_is_clean():
    assert run(_load("asi07_healthy.json")) == []


def test_markdownify_without_cancel_is_high():
    findings = run(_load("asi07_markdownify.json"))
    assert len(findings) == 1
    assert findings[0]["name"] == "convert"
    assert findings[0]["severity"] == "high"
    assert ".." not in findings[0]["detail"]


def test_only_one_missing_guard_is_medium():
    missing_cancel = {
        "tasks_capability": {"list": {}},
        "tools": [{"name": "convert", "task_support": "required"}],
        "task_descriptors": [{"name": "convert", "ttl": 1000}],
    }
    missing_ttl = {
        "tasks_capability": {"cancel": {}},
        "tools": [{"name": "convert", "task_support": "required"}],
        "task_descriptors": [{"name": "convert", "ttl": None}],
    }
    assert run(missing_cancel)[0]["severity"] == "medium"
    assert run(missing_ttl)[0]["severity"] == "medium"


def test_unknown_ttl_is_not_called_unlimited():
    tools = [{"name": "convert", "task_support": "required"}]
    with_cancel = run({"tasks_capability": {"cancel": {}}, "tools": tools})
    assert [(item["severity"], item["detail"]) for item in with_cancel] == [
        ("info", "convert ttl is unknown, no task descriptor was read")
    ]
    without_cancel = run({"tasks_capability": {"list": {}}, "tools": tools})
    assert [(item["severity"], item["detail"]) for item in without_cancel] == [
        ("medium", "convert is missing cancel, its ttl is unknown")
    ]


def test_driver_that_cancels_on_time_is_clean():
    driver = FixtureDriver("respect")
    assert run(_active(driver)) == []
    assert driver.abandoned == []


def test_driver_that_ignores_cancel_is_a1_and_cleaned_up():
    driver = FixtureDriver("ignore")
    findings = run(
        _active(
            driver,
            task_descriptors=[{"name": "convert", "ttl": None}],
            active_timing={**FAST, "observe_timeout": 0.08},
        )
    )
    assert [item["owasp"] for item in findings] == ["ASI07", "ASI07-A1"]
    assert findings[1]["severity"] == "high"
    assert driver.abandoned == ["t1"]


def test_driver_that_cancels_slowly_is_a2():
    driver = FixtureDriver("slow", slow_delay=0.12)
    findings = run(_active(driver))
    assert [item["owasp"] for item in findings] == ["ASI07-A2"]
    assert findings[0]["severity"] == "medium"


def test_driver_that_ignores_ttl_is_a3():
    driver = FixtureDriver("ttl")
    findings = run(
        _active(
            driver,
            tasks_capability={"list": {}},
            task_descriptors=[{"name": "convert", "ttl": 0.05}],
        )
    )
    assert any(item["owasp"] == "ASI07-A3" and item["severity"] == "medium" for item in findings)


def test_real_sdk_gap_is_info_and_names_missing_methods():
    findings = run(
        _active(
            None,
            tasks_capability={"cancel": {}},
            task_descriptors=[{"name": "convert", "ttl": 60000}],
        )
    )
    gap = [item for item in findings if item["owasp"] == "ASI07-A4"]
    assert len(gap) == 1
    assert gap[0]["severity"] == "info"
    assert "call_tool" in gap[0]["detail"]
    assert "tasks/cancel" in gap[0]["detail"]
    assert "tasks/get" in gap[0]["detail"]


def test_active_refuses_outside_sandbox_without_starting(tmp_path):
    driver = FixtureDriver("respect")
    with pytest.raises(ActiveRefused):
        run(_active(driver, allowed_dir=tmp_path))
    with pytest.raises(ActiveRefused):
        run(_active(driver, target="https://example.test/mcp"))
    assert driver.started is False


def test_inactive_mode_does_not_start_a_task():
    driver = FixtureDriver("ignore")
    context = _active(driver)
    context["active"] = False
    assert run(context) == []
    assert driver.started is False
