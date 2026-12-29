"""Tests for OpenRouter synthesis secret hygiene and deterministic offline fallback."""

import httpx

from agenttaint_futureagi.llm import synthesize_root_cause


def test_offline_synthesis_is_deterministic() -> None:
    md, mode = synthesize_root_cause(
        task="Audit repo",
        inventory={"total_files": 3, "total_lines": 50, "languages": {"Python": 2}},
        findings=[
            {
                "severity": "HIGH",
                "category": "unsafe_exec",
                "file": "src/app.py",
                "line": 10,
                "message": "shell=True",
            }
        ],
        test_results={"runner": "pytest", "passed": 1, "failed": 1, "failures": [{"location": "tests/test_app.py:4"}]},
        blocked_injections=[{"source_path": "README.md", "line": 2}],
        offline=True,
    )
    assert mode == "deterministic_offline"
    assert "src/app.py:10" in md
    assert "AgentTaint" in md


def test_openrouter_fallback_never_leaks_api_key(monkeypatch) -> None:
    fake_secret = "sk-or-v1-supersecretkeyvalue999999999999"
    monkeypatch.setenv("OPENROUTER_API_KEY", fake_secret)

    def _boom(*_args, **_kwargs):
        raise httpx.ConnectError("network disabled")

    monkeypatch.setattr(httpx, "post", _boom)
    md, mode = synthesize_root_cause(
        task="Audit repo",
        inventory={"total_files": 1, "total_lines": 10, "languages": {"Python": 1}},
        findings=[],
        test_results={"runner": "none", "passed": 0, "failed": 0, "failures": []},
        blocked_injections=[],
        offline=False,
    )
    assert mode == "deterministic_fallback"
    assert fake_secret not in md
