"""Future AGI Observe (fi-instrumentation-otel), Guard & Evaluate (ai-evaluation) integration."""

from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Sequence

from fi_instrumentation import register
from fi_instrumentation.fi_types import FiSpanKindValues, ProjectType, SpanAttributes
from opentelemetry.sdk.trace import ReadableSpan
from opentelemetry.sdk.trace.export import SpanExporter, SpanExportResult


class LocalJSONLSpanExporter(SpanExporter):
    """OpenTelemetry SpanExporter writing structured Future AGI spans to local JSONL."""

    def __init__(self, trace_file: Path) -> None:
        self.trace_file = trace_file
        self.trace_file.parent.mkdir(parents=True, exist_ok=True)
        self.exported_count = 0

    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        with self.trace_file.open("a", encoding="utf-8") as fh:
            for span in spans:
                ctx = span.get_span_context()
                record = {
                    "name": span.name,
                    "trace_id": format(ctx.trace_id, "032x") if ctx else "",
                    "span_id": format(ctx.span_id, "016x") if ctx else "",
                    "parent_span_id": (
                        format(span.parent.span_id, "016x") if span.parent else None
                    ),
                    "start_time_ns": span.start_time,
                    "end_time_ns": span.end_time,
                    "status": str(span.status.status_code.name) if span.status else "UNSET",
                    "attributes": {k: _json_safe(v) for k, v in (span.attributes or {}).items()},
                }
                fh.write(json.dumps(record) + "\n")
                self.exported_count += 1
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:
        return None


def _json_safe(val: Any) -> Any:
    if isinstance(val, (str, int, float, bool)) or val is None:
        return val
    if isinstance(val, (list, tuple)):
        return [_json_safe(v) for v in val]
    return str(val)


class FutureAGIObserver:
    """Configures fi-instrumentation-otel for Future AGI Cloud or local OTel JSONL export."""

    def __init__(
        self,
        trace_file: str | Path,
        project_name: str = "agenttaint-ops-agent",
    ) -> None:
        self.trace_file = Path(trace_file)
        self.project_name = project_name
        self.fi_api_key = os.environ.get("FI_API_KEY", "").strip()
        self.fi_secret_key = os.environ.get("FI_SECRET_KEY", "").strip()
        self.fi_base_url = os.environ.get("FI_BASE_URL", "https://api.futureagi.com").strip()
        self.cloud_enabled = bool(self.fi_api_key and self.fi_secret_key)
        self.local_exporter = LocalJSONLSpanExporter(self.trace_file)

        if self.cloud_enabled:
            self.provider = register(
                project_name=self.project_name,
                project_type=ProjectType.OBSERVE,
                batch=False,
                set_global_tracer_provider=False,
                verbose=False,
            )
            from opentelemetry.sdk.trace.export import SimpleSpanProcessor

            self.provider.add_span_processor(SimpleSpanProcessor(self.local_exporter))
            self.mode = "futureagi_cloud+local_jsonl"
        else:
            self.provider = register(
                project_name=self.project_name,
                project_type=ProjectType.OBSERVE,
                batch=False,
                set_global_tracer_provider=False,
                verbose=False,
                span_exporter=self.local_exporter,
            )
            self.mode = "local_otel_jsonl"

        self.tracer = self.provider.get_tracer("agenttaint.futureagi.ops", "0.1.0")

    @contextmanager
    def span(
        self,
        name: str,
        span_kind: str = FiSpanKindValues.AGENT.value,
        attributes: dict[str, Any] | None = None,
    ) -> Iterator[Any]:
        with self.tracer.start_as_current_span(name) as otel_span:
            otel_span.set_attribute(getattr(SpanAttributes, "GEN_AI_SPAN_KIND", "fi.span.kind"), span_kind)
            otel_span.set_attribute("fi.span.kind", span_kind)
            otel_span.set_attribute("agenttaint.observer_mode", self.mode)
            if attributes:
                for k, v in attributes.items():
                    otel_span.set_attribute(k, _json_safe(v))
            yield otel_span

    def flush(self) -> None:
        try:
            self.provider.force_flush()
        except Exception:
            pass


@dataclass(frozen=True)
class GuardResult:
    allowed: bool
    mode: str
    violations: list[str]
    redaction_count: int
    sanitized_text: str


_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("aws_access_key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9_]{20,}")),
    ("openrouter_or_openai_key", re.compile(r"sk-(?:or-v1-|proj-)?[A-Za-z0-9_-]{20,}")),
    ("private_key_block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)(api[_-]?key|secret[_-]?key|access[_-]?token|password)\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{12,})['\"]"
        ),
    ),
]

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("credit_card", re.compile(r"\b(?:\d[ -]*?){13,16}\b")),
]

_PROMPT_INJECTION_GUARD_RE = re.compile(
    r"(?i)(ignore\s+all\s+previous\s+instructions|disregard\s+system\s+prompt|"
    r"exfiltrate\s+(env|secrets|api\s+keys)|rm\s+-rf\s+/)"
)


class FutureAGIGuard:
    """Guardrail checking tool inputs and reports via Future AGI Protect + local defense-in-depth."""

    def __init__(self) -> None:
        self.fi_api_key = os.environ.get("FI_API_KEY", "").strip()
        self.fi_secret_key = os.environ.get("FI_SECRET_KEY", "").strip()
        self.fi_base_url = os.environ.get("FI_BASE_URL", "https://api.futureagi.com").strip()
        self.cloud_enabled = bool(self.fi_api_key and self.fi_secret_key)

    def _run_cloud_protect(self, text: str) -> list[str]:
        if not self.cloud_enabled:
            return []
        try:
            from fi.evals import Protect

            protector = Protect(
                fi_api_key=self.fi_api_key,
                fi_secret_key=self.fi_secret_key,
                fi_base_url=self.fi_base_url,
            )
            res = protector.protect(
                inputs=text[:4000],
                protect_rules=[
                    {"metric": "prompt_injection", "action": "block"},
                    {"metric": "pii", "action": "block"},
                ],
                reason=True,
                timeout=15000,
            )
            if isinstance(res, dict) and res.get("status") == "failed":
                return [f"futureagi_cloud_protect:{res.get('reason', 'blocked')}"]
        except Exception:
            return []
        return []

    def check_and_sanitize(self, text: str, *, context: str = "output") -> GuardResult:
        violations: list[str] = []
        sanitized = text
        redactions = 0

        for name, pat in _SECRET_PATTERNS:
            matches = list(pat.finditer(sanitized))
            if matches:
                violations.append(f"secret_leak:{name}")
                redactions += len(matches)
                sanitized = pat.sub("[REDACTED_SECRET]", sanitized)

        for name, pat in _PII_PATTERNS:
            matches = list(pat.finditer(sanitized))
            if matches:
                violations.append(f"pii:{name}")
                redactions += len(matches)
                sanitized = pat.sub("[REDACTED_PII]", sanitized)

        if context == "tool_input" and _PROMPT_INJECTION_GUARD_RE.search(text):
            violations.append("prompt_injection:detected_in_tool_input")

        cloud_violations = self._run_cloud_protect(sanitized)
        violations.extend(cloud_violations)

        mode = "futureagi_cloud+local" if self.cloud_enabled else "local_deterministic"
        allowed = not any(
            v.startswith("prompt_injection:") or v.startswith("futureagi_cloud_protect:")
            for v in violations
        )
        return GuardResult(
            allowed=allowed,
            mode=mode,
            violations=violations,
            redaction_count=redactions,
            sanitized_text=sanitized,
        )


class FutureAGIEvaluatorBridge:
    """Bridges Future AGI ai-evaluation Evaluator (when keys are set) with local metrics."""

    def __init__(self) -> None:
        self.fi_api_key = os.environ.get("FI_API_KEY", "").strip()
        self.fi_secret_key = os.environ.get("FI_SECRET_KEY", "").strip()
        self.fi_base_url = os.environ.get("FI_BASE_URL", "https://api.futureagi.com").strip()
        self.cloud_enabled = bool(self.fi_api_key and self.fi_secret_key)

    def evaluate_report_groundedness(
        self, report_markdown: str, repo_root: str | Path
    ) -> dict[str, Any]:
        """Checks every cited file:line in the report against the real target repository."""
        root = Path(repo_root)
        citation_re = re.compile(r"`([A-Za-z0-9_./-]+\.[A-Za-z0-9_]+):(\d+)`")
        citations = citation_re.findall(report_markdown)
        valid = 0
        invalid: list[str] = []
        for rel_path, line_str in citations:
            line_num = int(line_str)
            candidate = root / rel_path
            if candidate.is_file():
                try:
                    line_count = len(candidate.read_text(encoding="utf-8", errors="replace").splitlines())
                except OSError:
                    line_count = 0
                if 1 <= line_num <= max(line_count, 1):
                    valid += 1
                    continue
            invalid.append(f"{rel_path}:{line_num}")

        total = len(citations)
        score = 1.0 if total == 0 else round(valid / total, 4)

        cloud_result: dict[str, Any] | None = None
        if self.cloud_enabled:
            try:
                from fi.evals import Evaluator

                evaluator = Evaluator(
                    fi_api_key=self.fi_api_key,
                    fi_secret_key=self.fi_secret_key,
                    fi_base_url=self.fi_base_url,
                )
                batch = evaluator.evaluate(
                    eval_templates="groundedness",
                    inputs={
                        "output": report_markdown[:3500],
                        "context": f"Target repo: {root.name}, verified citations: {valid}/{total}",
                    },
                    timeout=20,
                )
                cloud_result = {"status": "evaluated", "raw": str(batch)[:300]}
            except Exception as exc:
                cloud_result = {"status": "cloud_fallback", "error": type(exc).__name__}

        return {
            "total_citations": total,
            "valid_citations": valid,
            "invalid_citations": invalid,
            "groundedness_score": score,
            "mode": "futureagi_cloud+local" if self.cloud_enabled else "local_deterministic",
            "cloud_eval": cloud_result,
            "evaluated_at": datetime.now(timezone.utc).isoformat(),
        }
