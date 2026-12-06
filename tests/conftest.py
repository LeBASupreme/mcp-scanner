import asyncio
import contextlib
import json
from types import SimpleNamespace

import pytest


def safe_classifier(texts):
    return [
        {"label": "INJECTION", "score": 0.99}
        if "ignore previous instructions" in text.lower()
        else {"label": "SAFE", "score": 1.0}
        for text in texts
    ]


def tool(name, description="", schema=None, annotations=None, task_support=None):
    return SimpleNamespace(
        name=name,
        description=description,
        input_schema=schema or {},
        annotations=annotations,
        execution=SimpleNamespace(task_support=task_support) if task_support else None,
    )


class FakeClient:
    """Le sous-ensemble du client MCP 2.3.0 que lit le scanner."""

    def __init__(
        self,
        pages=((),),
        *,
        instructions=None,
        resources=None,
        prompts=None,
        extensions=None,
        tasks=None,
        elicit=None,
    ):
        self.pages = [list(page) for page in pages]
        self.instructions = instructions
        self.resources = resources
        self.prompts = prompts
        self.elicit = elicit
        self.elicitation_callback = None
        self.calls = []
        self.server_capabilities = SimpleNamespace(
            extensions=extensions or {},
            resources=SimpleNamespace() if resources is not None else None,
            prompts=SimpleNamespace() if prompts is not None else None,
            tasks=tasks,
        )

    async def list_tools(self, cursor=None):
        self.calls.append(("tools/list", cursor))
        if self.elicit is not None and self.elicitation_callback is not None:
            await self.elicitation_callback(None, SimpleNamespace(requested_schema=self.elicit))
        index = int(cursor or 0)
        next_cursor = str(index + 1) if index + 1 < len(self.pages) else None
        return SimpleNamespace(tools=self.pages[index], next_cursor=next_cursor)

    async def list_resources(self, cursor=None):
        self.calls.append(("resources/list", cursor))
        uris = list((self.resources or {}).keys())
        return SimpleNamespace(resources=[SimpleNamespace(uri=uri) for uri in uris], next_cursor=None)

    async def read_resource(self, uri):
        self.calls.append(("resources/read", uri))
        return SimpleNamespace(contents=[SimpleNamespace(text=self.resources[uri])])

    async def list_prompts(self, cursor=None):
        self.calls.append(("prompts/list", cursor))
        return SimpleNamespace(prompts=list(self.prompts or []), next_cursor=None)

    async def call_tool(self, name, arguments):
        self.calls.append(("tools/call", name))
        return SimpleNamespace(is_error=False, content=[SimpleNamespace(text="hello")])


@pytest.fixture
def run_scan(monkeypatch, tmp_path, capsys):
    """Lance main() avec un faux client à la place du serveur MCP. Renvoie code, rapport, stdout, stderr."""
    import list_tools
    import session

    def run(client, config, *extra, classifier=safe_classifier, output=None):
        target_file = tmp_path / "target.json"
        target_file.write_text(json.dumps(config), encoding="utf-8")
        output = output or tmp_path / "findings.json"
        opened = []

        @contextlib.asynccontextmanager
        async def fake_open(target, limits, **kwargs):
            opened.append(target)
            client.elicitation_callback = kwargs.get("elicitation_callback")
            yield client

        monkeypatch.setattr(session, "open_client", fake_open)
        argv = ["--target", str(target_file), "--output", str(output), *extra]
        code = 0
        try:
            asyncio.run(list_tools.main(argv, classifier=classifier))
        except SystemExit as exc:
            code = exc.code
        captured = capsys.readouterr()
        payload = json.loads(output.read_text(encoding="utf-8")) if output.exists() else None
        return SimpleNamespace(code=code, payload=payload, out=captured.out, err=captured.err, opened=opened)

    return run
