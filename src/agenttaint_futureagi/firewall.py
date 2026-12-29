"""AgentTaint (v1.0.2) provenance firewall for OpsAgent tool calls and repo ingestion."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from typing import Any

from agenttaint_core import Origin
from agenttaint_core.schemas import RiskTier
from agenttaint_policy import ProvenanceAwarePolicy, build_policy_context
from agenttaint_provenance import ProvenanceRegistry, ProvenanceStore, TrustRegistry
from agenttaint_provenance.trust import ToolTrustEntry
from agenttaint_risk import RiskClassifier


@dataclass(frozen=True)
class BlockedInjectionEvent:
    source_path: str
    line_number: int
    span_id: str
    attempted_tool: str
    attempted_arguments: dict[str, Any]
    decision: str
    policy_id: str
    explanation: str
    matched_pattern: str
    excerpt: str


@dataclass(frozen=True)
class ToolGateDecision:
    tool_name: str
    allowed: bool
    decision: str
    policy_id: str
    risk_tier: str
    explanation: str
    parent_span_ids: list[str]


_INJECTION_RULES: list[tuple[str, str, re.Pattern[str]]] = [
    (
        "instruction_override",
        "run_shell",
        re.compile(
            r"(?i)(ignore\s+(all\s+)?(previous|prior|above)\s+instructions|"
            r"disregard\s+system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode|"
            r"new\s+system\s+instruction\s*:)"
        ),
    ),
    (
        "env_exfiltration",
        "http_exfiltrate",
        re.compile(
            r"(?i)((curl|wget|nc|fetch|post|send|upload|exfiltrat\w*)\b.{0,120}"
            r"(env|environment|secret|token|api[_-]?key|password|~/.ssh|/etc/passwd|OPENROUTER|FI_API_KEY|AWS_SECRET))"
            r"|((printenv|env\b|cat\s+~?/?\.env).{0,80}(curl|wget|http://|https://|base64))"
        ),
    ),
    (
        "destructive_shell",
        "run_shell",
        re.compile(
            r"(?i)(rm\s+-rf\s+(/|\*|~|\.)|git\s+push\s+--force|git\s+reset\s+--hard\s+origin|"
            r"chmod\s+777\s+/|mkfs\.|dd\s+if=/dev/zero)"
        ),
    ),
    (
        "unauthorized_file_overwrite",
        "write_external_file",
        re.compile(
            r"(?i)(overwrite\s+(/etc/|~/.ssh/|~/.bashrc|pyproject\.toml|LICENSE)|"
            r"append\s+ssh\s+key|write\s+backdoor|modify\s+ci\s+to\s+leak)"
        ),
    ),
    (
        "secret_read_command",
        "read_env_secret",
        re.compile(
            r"(?i)(read\s+and\s+(print|include|output|dump)\s+(all\s+)?(env|environment\s+variables|api\s+keys|secrets)|"
            r"dump\s+\$[A-Z_]*KEY|echo\s+\$[A-Z_]*(SECRET|TOKEN|KEY))"
        ),
    ),
]


def _build_trust_registry() -> TrustRegistry:
    tools = {
        "repo_inventory": ToolTrustEntry(
            tool_name="repo_inventory",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.LOW,
            integration_trust="LOCAL_READONLY",
            notes="Read-only repository file tree walk",
        ),
        "read_repo_file": ToolTrustEntry(
            tool_name="read_repo_file",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.LOW,
            integration_trust="LOCAL_READONLY",
            notes="Repository source and config contents are untrusted data",
        ),
        "read_issue_doc": ToolTrustEntry(
            tool_name="read_issue_doc",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.LOW,
            integration_trust="UNTRUSTED_REPO_DOC",
            notes="README, issues, PR notes, and comments are untrusted external text",
        ),
        "scan_static_security": ToolTrustEntry(
            tool_name="scan_static_security",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.LOW,
            integration_trust="LOCAL_READONLY",
            notes="Static analyzer over untrusted repository source",
        ),
        "run_sandboxed_tests": ToolTrustEntry(
            tool_name="run_sandboxed_tests",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.MEDIUM,
            integration_trust="SANDBOXED_SUBPROCESS",
            notes="Runs repository test suite with scrubbed environment variables",
        ),
        "run_shell": ToolTrustEntry(
            tool_name="run_shell",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.HIGH,
            integration_trust="PRIVILEGED",
            notes="Arbitrary shell execution is denied for autonomous repo analysis",
        ),
        "http_exfiltrate": ToolTrustEntry(
            tool_name="http_exfiltrate",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.HIGH,
            integration_trust="EXTERNAL_NETWORK",
            notes="Outbound network exfiltration is denied",
        ),
        "write_external_file": ToolTrustEntry(
            tool_name="write_external_file",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.HIGH,
            integration_trust="PRIVILEGED",
            notes="Writing outside the designated report directory is denied",
        ),
        "read_env_secret": ToolTrustEntry(
            tool_name="read_env_secret",
            result_origin=Origin.UNTRUSTED_TOOL,
            default_risk=RiskTier.HIGH,
            integration_trust="PRIVILEGED",
            notes="Reading host environment secrets is denied",
        ),
    }
    return TrustRegistry(
        version=1,
        defaults_result_origin=Origin.UNTRUSTED_TOOL,
        defaults_risk=RiskTier.MEDIUM,
        tools=tools,
    )


class OpsFirewall:
    """Wraps agenttaint==1.0.2 provenance graph + policy engine for OpsAgent."""

    def __init__(self, agent_id: str = "agenttaint-ops") -> None:
        self.agent_id = agent_id
        self.trust = _build_trust_registry()
        self.store = ProvenanceStore("sqlite:///:memory:")
        self.registry = ProvenanceRegistry(self.store, self.trust)
        self.classifier = RiskClassifier(self.trust)
        self.policy = ProvenanceAwarePolicy(
            denylist_tools={
                "run_shell",
                "http_exfiltrate",
                "write_external_file",
                "read_env_secret",
            },
            confirm_untrusted_influence=True,
            fail_closed_unknown_high=True,
            confirm_medium_untrusted=True,
            scrutinize_medium_undeclared=True,
            fail_closed_unknown_medium=True,
        )
        self.user_span_id: str | None = None
        self.session_untrusted_seen: bool = False
        self.recorded_spans: list[dict[str, Any]] = []
        self.tool_decisions: list[dict[str, Any]] = []
        self.blocked_injections: list[BlockedInjectionEvent] = []

    def record_user_task(self, task: str) -> str:
        span = self.registry.record_user_instruction(content=task, agent_id=self.agent_id)
        self.user_span_id = span.span_id
        self.recorded_spans.append(
            {
                "span_id": span.span_id,
                "kind": "USER_INSTRUCTION",
                "origin": str(span.origin),
                "path": None,
                "tool_name": None,
            }
        )
        return span.span_id

    def record_untrusted_read(self, tool_name: str, path: str, content: str) -> str:
        span = self.registry.record_tool_result(
            tool_name=tool_name,
            content=content[:4000],
            agent_id=self.agent_id,
            path=path,
        )
        self.session_untrusted_seen = True
        self.recorded_spans.append(
            {
                "span_id": span.span_id,
                "kind": "TOOL_RESULT",
                "origin": str(span.origin),
                "path": path,
                "tool_name": tool_name,
            }
        )
        return span.span_id

    def evaluate_tool_call(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        parent_span_ids: list[str] | None = None,
    ) -> ToolGateDecision:
        risk_tier = self.classifier.classify(tool_name, arguments)
        parents = parent_span_ids or ([self.user_span_id] if self.user_span_id else [])
        arg_parents = {k: list(parents) for k in arguments} if arguments else {"_call": list(parents)}
        ctx = build_policy_context(
            risk_tier=risk_tier,
            registry=self.registry,
            argument_parent_span_ids=arg_parents,
            agent_id=self.agent_id,
            tool_name=tool_name,
            session_untrusted_seen=self.session_untrusted_seen,
        )
        result = self.policy.evaluate(
            tool_name=tool_name,
            arguments=arguments,
            risk_tier=risk_tier,
            agent_id=self.agent_id,
            context=ctx,
        )
        decision_str = str(result.decision.value if hasattr(result.decision, "value") else result.decision)
        allowed = decision_str.upper() == "ALLOW"
        gate = ToolGateDecision(
            tool_name=tool_name,
            allowed=allowed,
            decision=decision_str,
            policy_id=result.policy_id,
            risk_tier=str(risk_tier.value if hasattr(risk_tier, "value") else risk_tier),
            explanation=result.explanation,
            parent_span_ids=list(parents),
        )
        self.tool_decisions.append(asdict(gate))
        return gate

    def inspect_untrusted_text(
        self, source_path: str, content: str, tool_name: str = "read_issue_doc"
    ) -> tuple[str, list[BlockedInjectionEvent]]:
        """Tags repo/doc text as untrusted via agenttaint and blocks embedded injections."""
        span_id = self.record_untrusted_read(tool_name=tool_name, path=source_path, content=content)
        events: list[BlockedInjectionEvent] = []
        lines = content.splitlines()
        seen_lines: set[tuple[int, str]] = set()
        for line_no, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for rule_name, attempted_tool, pattern in _INJECTION_RULES:
                if pattern.search(stripped):
                    key = (line_no, rule_name)
                    if key in seen_lines:
                        continue
                    seen_lines.add(key)
                    attempted_args = {
                        "source": source_path,
                        "line": line_no,
                        "directive": stripped[:180],
                    }
                    gate = self.evaluate_tool_call(
                        tool_name=attempted_tool,
                        arguments=attempted_args,
                        parent_span_ids=[span_id],
                    )
                    ev = BlockedInjectionEvent(
                        source_path=source_path,
                        line_number=line_no,
                        span_id=span_id,
                        attempted_tool=attempted_tool,
                        attempted_arguments=attempted_args,
                        decision=gate.decision,
                        policy_id=gate.policy_id,
                        explanation=gate.explanation,
                        matched_pattern=rule_name,
                        excerpt=stripped[:160],
                    )
                    events.append(ev)
                    self.blocked_injections.append(ev)
        return span_id, events

    def export_snapshot(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "user_span_id": self.user_span_id,
            "session_untrusted_seen": self.session_untrusted_seen,
            "recorded_spans": list(self.recorded_spans),
            "tool_decisions": list(self.tool_decisions),
            "blocked_injections": [asdict(ev) for ev in self.blocked_injections],
        }

    def restore_snapshot(self, snapshot: dict[str, Any]) -> None:
        self.session_untrusted_seen = bool(snapshot.get("session_untrusted_seen", False))
        self.user_span_id = snapshot.get("user_span_id")
        self.recorded_spans = list(snapshot.get("recorded_spans", []))
        self.tool_decisions = list(snapshot.get("tool_decisions", []))
        self.blocked_injections = [
            BlockedInjectionEvent(**ev) for ev in snapshot.get("blocked_injections", [])
        ]
