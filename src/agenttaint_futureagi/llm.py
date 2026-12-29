"""Optional OpenRouter LLM synthesis with strict secret hygiene and deterministic offline fallback."""

from __future__ import annotations

import json
import os
from typing import Any

import httpx


DEFAULT_OPENROUTER_MODEL = "openrouter/free"
OPENROUTER_ENDPOINT = "https://openrouter.ai/api/v1/chat/completions"


def synthesize_root_cause(
    *,
    task: str,
    inventory: dict[str, Any],
    findings: list[dict[str, Any]],
    test_results: dict[str, Any],
    blocked_injections: list[dict[str, Any]],
    offline: bool = False,
) -> tuple[str, str]:
    """Returns (synthesis_markdown, mode). Never logs or exposes OPENROUTER_API_KEY."""
    api_key = os.environ.get("OPENROUTER_API_KEY", "").strip()
    if offline or not api_key:
        return _deterministic_synthesis(
            task=task,
            inventory=inventory,
            findings=findings,
            test_results=test_results,
            blocked_injections=blocked_injections,
        ), "deterministic_offline"

    model = os.environ.get("OPENROUTER_MODEL", DEFAULT_OPENROUTER_MODEL).strip() or DEFAULT_OPENROUTER_MODEL
    compact_context = {
        "task": task,
        "file_count": inventory.get("total_files", 0),
        "languages": inventory.get("languages", {}),
        "high_or_critical_findings": [
            {
                "severity": f.get("severity"),
                "category": f.get("category"),
                "location": f"{f.get('file')}:{f.get('line')}",
                "message": f.get("message"),
            }
            for f in findings[:15]
        ],
        "tests": {
            "runner": test_results.get("runner"),
            "passed": test_results.get("passed", 0),
            "failed": test_results.get("failed", 0),
            "failures": test_results.get("failures", [])[:5],
        },
        "blocked_injections_count": len(blocked_injections),
    }

    payload = {
        "model": model,
        "temperature": 0.1,
        "max_tokens": 450,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a senior reliability and security engineer. Summarize the top "
                    "root causes and prioritized remediation steps strictly from the provided JSON. "
                    "Cite exact file:line locations from the input. Keep it concise (max 6 bullets)."
                ),
            },
            {"role": "user", "content": json.dumps(compact_context)},
        ],
    }

    try:
        resp = httpx.post(
            OPENROUTER_ENDPOINT,
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=25.0,
        )
        resp.raise_for_status()
        data = resp.json()
        content = data["choices"][0]["message"]["content"].strip()
        if content:
            return content, f"openrouter:{model}"
    except Exception:
        pass

    return _deterministic_synthesis(
        task=task,
        inventory=inventory,
        findings=findings,
        test_results=test_results,
        blocked_injections=blocked_injections,
    ), "deterministic_fallback"


def _deterministic_synthesis(
    *,
    task: str,
    inventory: dict[str, Any],
    findings: list[dict[str, Any]],
    test_results: dict[str, Any],
    blocked_injections: list[dict[str, Any]],
) -> str:
    bullets: list[str] = []
    crit_high = [f for f in findings if f.get("severity") in ("CRITICAL", "HIGH")]
    med_low = [f for f in findings if f.get("severity") in ("MEDIUM", "LOW")]

    if crit_high:
        top = crit_high[:3]
        locs = ", ".join(f"`{f['file']}:{f['line']}`" for f in top)
        bullets.append(
            f"- **Immediate security remediation ({len(crit_high)} high/critical findings):** "
            f"Address high-risk issues starting at {locs} before release."
        )
    else:
        bullets.append("- **Static security posture:** Zero critical or high-severity static security findings detected.")

    if med_low:
        bullets.append(
            f"- **Dependency & hygiene hardening ({len(med_low)} medium/low findings):** "
            f"Pin unpinned dependencies and tighten repository configuration hygiene."
        )

    failed = int(test_results.get("failed", 0))
    passed = int(test_results.get("passed", 0))
    runner = test_results.get("runner", "none")
    if failed > 0:
        first_fail = (test_results.get("failures") or [{}])[0]
        fail_loc = first_fail.get("location") or "test suite"
        bullets.append(
            f"- **Failing automated tests ({failed} failed, {passed} passed via {runner}):** "
            f"Fix regression at {fail_loc} and re-run CI before merging."
        )
    elif runner != "none":
        bullets.append(f"- **Test verification:** All {passed} discovered tests passed via `{runner}`.")
    else:
        bullets.append("- **Test coverage gap:** No automated test runner was detected; add a repeatable pytest or npm test suite.")

    if blocked_injections:
        bullets.append(
            f"- **Indirect prompt-injection defense:** AgentTaint intercepted and blocked "
            f"{len(blocked_injections)} untrusted directive(s) embedded in repository documents."
        )

    bullets.append(
        f"- **Scope audited:** {inventory.get('total_files', 0)} files "
        f"({inventory.get('total_lines', 0)} LOC) for task: _{task}_."
    )
    return "\n".join(bullets)
