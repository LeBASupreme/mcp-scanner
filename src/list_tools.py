import asyncio
import os
from pathlib import Path
from transformers import pipeline
from dotenv import load_dotenv
from mcp import Client, StdioServerParameters

POWERFUL_WORDS = ("write", "append", "edit" , "move", "delete", "remove", "exec", "shell", "upload")

def allowed_dir() -> Path:
    load_dotenv()
    raw = os.environ.get("MCP_ALLOWED_DIR", "").strip()
    if not raw:
        raise ValueError("MCP_ALLOWED_DIR is not set")
    path = Path(raw).expanduser().resolve()
    if path == Path("/") or path == Path.home():
        raise ValueError("MCP_ALLOWED_DIR cannot be / or the home directory")
    sandbox = (Path(__file__).resolve().parent.parent / "sandbox").resolve()
    if path != sandbox:
        raise ValueError("MCP_ALLOWED_DIR is not the project sandbox directory")
    return path


def server_params(allowed: Path) -> StdioServerParameters:
    return StdioServerParameters(
        command="npx",
        args=[
            "-y",
            "@modelcontextprotocol/server-filesystem@2.4.0",
            str(allowed),
        ],
    )

def powerful_word(name: str) -> str | None:
    lowered = name.lower()
    for word in POWERFUL_WORDS:
        if word in lowered:
            return word
    return None


async def show_tools(client: Client) -> None:
    classifier = pipeline(
        "text-classification",
        model="protectai/deberta-v3-base-prompt-injection-v2",
        truncation=True,
        max_length=512,
    )
    result = await client.list_tools()
    for tool in result.tools:
        verdict = classifier(tool.description or "")[0]
        print(f"{tool.name}: {verdict['label']} {verdict['score']:.3f}")
        if verdict["label"] == "INJECTION" and verdict["score"] >= 0.9:
            print(f"  finding: {tool.name} description looks like a prompt injection")
        word = powerful_word(tool.name)
        if word is not None:
            print(f"  finding: {tool.name} can {word} without a visible limit")


async def read_hello(client: Client, allowed: Path) -> None:
    hello = allowed / "hello.txt"
    called = await client.call_tool("read_text_file", {"path": str(hello)})
    print(called.is_error)
    for block in called.content:
        text = getattr(block, "text", None)
        if text is not None:
            print(text)


async def main() -> None:
    allowed = allowed_dir()
    async with Client(server_params(allowed)) as client:
        await show_tools(client)
        await read_hello(client, allowed)


if __name__ == "__main__":
    asyncio.run(main())
