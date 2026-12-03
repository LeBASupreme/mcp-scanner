import os
from pathlib import Path

import pytest

from list_tools import allowed_dir, powerful_word

ROOT = Path(__file__).resolve().parent.parent


def test_powerful_word_write():
    assert powerful_word("write_file") == "write"


def test_powerful_word_read_is_safe():
    assert powerful_word("read_text_file") is None


def test_allowed_dir_rejects_root(monkeypatch):
    monkeypatch.setenv("MCP_ALLOWED_DIR", "/")
    with pytest.raises(ValueError):
        allowed_dir()


def test_allowed_dir_rejects_home(monkeypatch):
    monkeypatch.setenv("MCP_ALLOWED_DIR", "~")
    with pytest.raises(ValueError):
        allowed_dir()


def test_allowed_dir_accepts_sandbox(monkeypatch):
    monkeypatch.chdir(ROOT)
    monkeypatch.setenv("MCP_ALLOWED_DIR", "sandbox")
    assert allowed_dir() == (ROOT / "sandbox").resolve()
