"""5-step crash-resumable enterprise engineering agent (OpsAgent)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fi_instrumentation.fi_types import FiSpanKindValues

from .checkpoints import CheckpointStore, GracefulStopController
from .firewall import OpsFirewall
from .futureagi_integration import FutureAGIEvaluatorBridge, FutureAGIGuard, FutureAGIObserver
from .llm import synthesize_root_cause


SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".venv",
    "venv",
    "dist",
    "build",
    "target",
    ".agenttaint_ops",
    ".mypy_cache",
    ".ruff_cache",
}

LANGUAGE_MAP = {
    ".py": "Python",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".js": "JavaScript",
    ".jsx": "JavaScript",
    ".go": "Go",
    ".rs": "Rust",
    ".java": "Java",
    ".rb": "Ruby",
    ".sh": "Shell",
    ".yml": "YAML",
    ".yaml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".md": "Markdown",
    ".sql": "SQL",
}

MANIFEST_NAMES = {
    "pyproject.toml",
    "requirements.txt",
    "setup.py",
    "package.json",
    "Cargo.toml",
    "go.mod",
    "Dockerfile",
    "docker-compose.yml",
    "docker-compose.yaml",
    "Makefile",
}

SENSITIVE_ENV_PREFIXES = (
    "OPENROUTER_",
    "OPENAI_",
    "ANTHROPIC_",
    "FI_",
    "AWS_",
    "GH_",
    "GITHUB_",
    "STRIPE_",
    "SUPABASE_",
    "VERCEL_",
)

STATIC_RULES: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "CRITICAL",
        "hardcoded_secret",
        "Hardcoded AWS access key detected",
        re.compile(r"AKIA[0-9A-Z]{16}"),
        "Rotate the key immediately and load credentials from a secret manager or environment variable.",
    ),
    (
        "CRITICAL",
        "hardcoded_secret",
        "Hardcoded API key or token detected",
        re.compile(r"(?:sk-(?:or-v1-|proj-)?[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9_]{20,})"),
        "Revoke the exposed token and inject secrets at runtime via environment configuration.",
    ),
    (
        "CRITICAL",
        "hardcoded_secret",
        "Private key material committed in source",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "Remove the private key from version control, purge git history, and rotate the keypair.",
    ),
    (
        "HIGH",
        "hardcoded_secret",
        "Potential hardcoded credential assignment",
        re.compile(
            r"(?i)\b(?:api_key|secret_key|db_password|access_token|auth_secret)\s*=\s*['\"](?!\$\{|<|changeme|example|test|dummy|placeholder)[A-Za-z0-9_\-./+=]{10,}['\"]"
        ),
        "Move credential values out of source code into environment variables or a vault.",
    ),
    (
        "HIGH",
        "unsafe_exec",
        "Unsafe subprocess execution with shell=True",
        re.compile(r"subprocess\.(?:run|Popen|call|check_output|check_call)\([^)]*shell\s*=\s*True"),
        "Pass an argument list with shell=False to prevent OS command injection.",
    ),
    (
        "HIGH",
        "unsafe_exec",
        "Dynamic code execution via eval() or exec()",
        re.compile(r"(?<![A-Za-z0-9_.])(?:eval|exec)\s*\("),
        "Replace eval/exec with ast.literal_eval or an explicit parser.",
    ),
    (
        "HIGH",
        "unsafe_exec",
        "Shell invocation via os.system()",
        re.compile(r"\bos\.system\s*\("),
        "Use subprocess.run([...], shell=False, check=True) instead of os.system.",
    ),
    (
        "HIGH",
        "unsafe_deserialization",
        "Unsafe deserialization via pickle.loads() or yaml.load() without SafeLoader",
        re.compile(r"(?:pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)[^)]*\))"),
        "Use json or yaml.safe_load() for untrusted data.",
    ),
    (
        "HIGH",
        "sql_injection",
        "Potential SQL string interpolation in execute()",
        re.compile(r"\.execute\s*\(\s*(?:f['\"]|['\"][^'\"]*%s['\"]\s*%|['\"][^'\"]*['\"]\s*\+)"),
        "Use parameterized SQL queries with bound placeholders instead of string formatting.",
    ),
]


@dataclass(frozen=True)
class AgentRunResult:
    run_id: str
    status: str
    completed_steps: list[int]
    stopped_after_step: int | None
    report_markdown_path: str | None
    report_json_path: str | None
    trace_file: str
    summary: dict[str, Any]


STEP_DEFINITIONS: list[tuple[int, str]] = [
    (1, "inventory_repository"),
    (2, "static_security_hygiene"),
    (3, "discover_and_run_tests"),
    (4, "taint_aware_doc_ingestion"),
    (5, "generate_remediation_report"),
]


class OpsAgent:
    """Durable 5-step enterprise engineering agent with AgentTaint + Future AGI."""

    def __init__(
        self,
        *,
        db_path: str | Path,
        output_dir: str | Path,
        offline: bool = False,
    ) -> None:
        self.db_path = Path(db_path)
        self.output_dir = Path(output_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.offline = offline
        self.store = CheckpointStore(self.db_path)
        self.guard = FutureAGIGuard()
        self.eval_bridge = FutureAGIEvaluatorBridge()

    def run(
        self,
        repo_path: str | Path,
        task: str = "Full enterprise security, dependency, test & release readiness audit",
        *,
        stop_after_step: int | None = None,
        run_id: str | None = None,
    ) -> AgentRunResult:
        target = Path(repo_path).resolve()
        if not target.is_dir():
            raise FileNotFoundError(f"Target repository path does not exist or is not a directory: {target}")

        rec = self.store.create_run(
            repo_path=target,
            task=task,
            total_steps=len(STEP_DEFINITIONS),
            metadata={"offline": self.offline},
            run_id=run_id,
        )
        return self._execute_pipeline(
            run_id=rec.run_id,
            repo_path=target,
            task=task,
            stop_after_step=stop_after_step,
            is_resume=False,
        )

    def resume(
        self,
        run_id: str,
        *,
        stop_after_step: int | None = None,
    ) -> AgentRunResult:
        rec = self.store.get_run(run_id)
        if not rec:
            raise KeyError(f"No checkpointed run found with run_id={run_id}")
        target = Path(rec.repo_path)
        if not target.is_dir():
            raise FileNotFoundError(f"Repository path for run {run_id} no longer exists: {target}")

        self.store.update_run_status(run_id, "running")
        return self._execute_pipeline(
            run_id=rec.run_id,
            repo_path=target,
            task=rec.task,
            stop_after_step=stop_after_step,
            is_resume=True,
        )

    def _execute_pipeline(
        self,
        *,
        run_id: str,
        repo_path: Path,
        task: str,
        stop_after_step: int | None,
        is_resume: bool,
    ) -> AgentRunResult:
        trace_file = self.output_dir / "traces" / f"{run_id}.jsonl"
        observer = FutureAGIObserver(trace_file=trace_file)
        firewall = OpsFirewall(agent_id=f"agenttaint-ops:{run_id}")

        completed_map = self.store.get_completed_steps(run_id)
        step_outputs: dict[int, dict[str, Any]] = {
            idx: cp.output for idx, cp in completed_map.items()
        }

        if is_resume:
            snapshot = self.store.load_latest_taint_snapshot(run_id)
            if snapshot:
                firewall.restore_snapshot(snapshot)
            else:
                firewall.record_user_task(task)
        else:
            firewall.record_user_task(task)

        stop_ctrl = GracefulStopController()
        stopped_step: int | None = None
        report_md_path: str | None = None
        report_json_path: str | None = None

        with stop_ctrl.install():
            with observer.span(
                "ops_agent.resume" if is_resume else "ops_agent.run",
                span_kind=FiSpanKindValues.AGENT.value,
                attributes={
                    "agenttaint.run_id": run_id,
                    "agenttaint.repo_path": str(repo_path),
                    "agenttaint.task": task,
                    "agenttaint.is_resume": is_resume,
                    "agenttaint.precompleted_steps": sorted(completed_map.keys()),
                },
            ):
                for step_index, step_name in STEP_DEFINITIONS:
                    if step_index in completed_map:
                        with observer.span(
                            f"step.{step_index}.{step_name}.skipped_from_checkpoint",
                            span_kind=FiSpanKindValues.CHAIN.value,
                            attributes={
                                "agenttaint.run_id": run_id,
                                "agenttaint.step_index": step_index,
                                "agenttaint.idempotency_key": completed_map[step_index].idempotency_key,
                                "agenttaint.resumed_from_checkpoint": True,
                            },
                        ):
                            pass
                        if step_index == 5:
                            report_md_path = step_outputs[5].get("report_markdown_path")
                            report_json_path = step_outputs[5].get("report_json_path")
                        continue

                    if stop_ctrl.stop_requested:
                        stopped_step = step_index - 1
                        self.store.update_run_status(
                            run_id,
                            "interrupted",
                            current_step=stopped_step,
                            metadata_patch={"interrupted_by": stop_ctrl.signal_name or "signal"},
                        )
                        break

                    idem_key = self.store.mark_step_started(run_id, step_index, step_name)
                    with observer.span(
                        f"step.{step_index}.{step_name}",
                        span_kind=FiSpanKindValues.CHAIN.value,
                        attributes={
                            "agenttaint.run_id": run_id,
                            "agenttaint.step_index": step_index,
                            "agenttaint.step_name": step_name,
                            "agenttaint.idempotency_key": idem_key,
                        },
                    ) as step_span:
                        output = self._run_single_step(
                            step_index=step_index,
                            run_id=run_id,
                            repo_path=repo_path,
                            task=task,
                            step_outputs=step_outputs,
                            firewall=firewall,
                            observer=observer,
                        )
                        step_outputs[step_index] = output
                        self.store.save_step_completed(
                            run_id=run_id,
                            step_index=step_index,
                            step_name=step_name,
                            output=output,
                            taint_snapshot=firewall.export_snapshot(),
                        )
                        step_span.set_attribute("agenttaint.step_completed", True)
                        if step_index == 5:
                            report_md_path = output.get("report_markdown_path")
                            report_json_path = output.get("report_json_path")

                    if stop_after_step is not None and step_index >= stop_after_step and step_index < len(STEP_DEFINITIONS):
                        stopped_step = step_index
                        self.store.update_run_status(
                            run_id,
                            "interrupted",
                            current_step=step_index,
                            metadata_patch={"stopped_after_step": step_index},
                        )
                        break

                    if stop_ctrl.stop_requested and step_index < len(STEP_DEFINITIONS):
                        stopped_step = step_index
                        self.store.update_run_status(
                            run_id,
                            "interrupted",
                            current_step=step_index,
                            metadata_patch={"interrupted_by": stop_ctrl.signal_name or "signal"},
                        )
                        break

                final_completed = sorted(self.store.get_completed_steps(run_id).keys())
                if len(final_completed) == len(STEP_DEFINITIONS):
                    status = "completed"
                    self.store.update_run_status(
                        run_id,
                        "completed",
                        current_step=len(STEP_DEFINITIONS),
                        metadata_patch={
                            "report_markdown_path": report_md_path,
                            "report_json_path": report_json_path,
                        },
                    )
                else:
                    status = "interrupted"

        observer.flush()

        summary: dict[str, Any] = {
            "total_files": step_outputs.get(1, {}).get("total_files", 0),
            "findings_count": len(step_outputs.get(2, {}).get("findings", [])),
            "tests_passed": step_outputs.get(3, {}).get("passed", 0),
            "tests_failed": step_outputs.get(3, {}).get("failed", 0),
            "blocked_injections": len(step_outputs.get(4, {}).get("blocked_injections", [])),
            "release_verdict": step_outputs.get(5, {}).get("release_verdict"),
            "observer_mode": observer.mode,
            "spans_exported": observer.local_exporter.exported_count,
        }
        return AgentRunResult(
            run_id=run_id,
            status=status,
            completed_steps=final_completed,
            stopped_after_step=stopped_step,
            report_markdown_path=report_md_path,
            report_json_path=report_json_path,
            trace_file=str(trace_file),
            summary=summary,
        )

    def _run_single_step(
        self,
        *,
        step_index: int,
        run_id: str,
        repo_path: Path,
        task: str,
        step_outputs: dict[int, dict[str, Any]],
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        if step_index == 1:
            return self._step1_inventory(repo_path, firewall, observer)
        if step_index == 2:
            return self._step2_static_security(repo_path, step_outputs[1], firewall, observer)
        if step_index == 3:
            return self._step3_run_tests(repo_path, step_outputs[1], firewall, observer)
        if step_index == 4:
            return self._step4_taint_doc_ingestion(repo_path, step_outputs[1], firewall, observer)
        if step_index == 5:
            return self._step5_generate_report(
                run_id=run_id,
                repo_path=repo_path,
                task=task,
                step_outputs=step_outputs,
                firewall=firewall,
                observer=observer,
            )
        raise ValueError(f"Unsupported step index: {step_index}")

    def _walk_repo_files(self, repo_path: Path) -> list[Path]:
        files: list[Path] = []
        for root, dirs, filenames in os.walk(repo_path):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                full = Path(root) / fname
                if full.is_file():
                    files.append(full)
        return files

    def _step1_inventory(
        self,
        repo_path: Path,
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        with observer.span(
            "tool.repo_inventory",
            span_kind=FiSpanKindValues.TOOL.value,
            attributes={"tool.name": "repo_inventory", "repo.path": str(repo_path)},
        ):
            gate = firewall.evaluate_tool_call("repo_inventory", {"repo_path": str(repo_path)})
            files = self._walk_repo_files(repo_path)
            languages: dict[str, int] = {}
            manifests: list[str] = []
            workflows: list[str] = []
            rel_files: list[str] = []
            total_lines = 0

            for fpath in files:
                rel = fpath.relative_to(repo_path).as_posix()
                rel_files.append(rel)
                lang = LANGUAGE_MAP.get(fpath.suffix.lower())
                if lang:
                    languages[lang] = languages.get(lang, 0) + 1
                if fpath.name in MANIFEST_NAMES:
                    manifests.append(rel)
                if rel.startswith(".github/workflows/") and fpath.suffix in {".yml", ".yaml"}:
                    workflows.append(rel)
                if fpath.stat().st_size <= 512_000:
                    try:
                        total_lines += len(fpath.read_text(encoding="utf-8", errors="replace").splitlines())
                    except OSError:
                        pass

            git_info = self._read_git_info(repo_path)
            firewall.record_untrusted_read(
                tool_name="repo_inventory",
                path=".",
                content=f"files={len(rel_files)} manifests={manifests}",
            )
            return {
                "repo_name": repo_path.name,
                "total_files": len(rel_files),
                "total_lines": total_lines,
                "languages": dict(sorted(languages.items(), key=lambda kv: (-kv[1], kv[0]))),
                "manifests": sorted(manifests),
                "ci_workflows": sorted(workflows),
                "files": rel_files,
                "git": git_info,
                "tool_gate": gate.decision,
            }

    def _read_git_info(self, repo_path: Path) -> dict[str, Any]:
        if not (repo_path / ".git").exists():
            return {"is_git_repo": False}
        try:
            branch = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                timeout=5,
            )
            status = subprocess.run(
                ["git", "status", "--porcelain"],
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                timeout=5,
            )
            log = subprocess.run(
                ["git", "log", "-n", "5", "--oneline"],
                cwd=str(repo_path),
                capture_output=True,
                text=True,
                timeout=5,
            )
            return {
                "is_git_repo": True,
                "branch": branch.stdout.strip() if branch.returncode == 0 else "unknown",
                "dirty_files": len([l for l in status.stdout.splitlines() if l.strip()]),
                "recent_commits": [l for l in log.stdout.splitlines() if l.strip()],
            }
        except Exception:
            return {"is_git_repo": True, "branch": "unknown", "dirty_files": 0, "recent_commits": []}

    def _step2_static_security(
        self,
        repo_path: Path,
        inventory: dict[str, Any],
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        with observer.span(
            "tool.scan_static_security",
            span_kind=FiSpanKindValues.TOOL.value,
            attributes={"tool.name": "scan_static_security"},
        ):
            firewall.evaluate_tool_call("scan_static_security", {"repo_path": str(repo_path)})
            findings: list[dict[str, Any]] = []

            for rel in inventory.get("files", []):
                fpath = repo_path / rel
                if not fpath.is_file() or fpath.stat().st_size > 512_000:
                    continue

                if fpath.name == ".env" or (fpath.name.startswith(".env.") and "example" not in fpath.name and "sample" not in fpath.name):
                    findings.append(
                        {
                            "severity": "HIGH",
                            "category": "exposed_env_file",
                            "file": rel,
                            "line": 1,
                            "message": f"Environment file '{rel}' is present in repository tree.",
                            "recommendation": "Remove .env from version control, add it to .gitignore, and provide .env.example instead.",
                        }
                    )

                try:
                    text = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                lines = text.splitlines()

                if fpath.name.startswith("requirements") and fpath.suffix == ".txt":
                    for idx, raw in enumerate(lines, start=1):
                        stripped = raw.strip()
                        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
                            continue
                        if "==" not in stripped and "@" not in stripped:
                            findings.append(
                                {
                                    "severity": "MEDIUM",
                                    "category": "unpinned_dependency",
                                    "file": rel,
                                    "line": idx,
                                    "message": f"Unpinned Python dependency '{stripped}'.",
                                    "recommendation": "Pin exact versions (package==x.y.z) or lock via uv/pip-compile for reproducible builds.",
                                }
                            )

                if fpath.name == "package.json":
                    for idx, raw in enumerate(lines, start=1):
                        if re.search(r'"\s*:\s*"(?:\*|latest)"', raw):
                            findings.append(
                                {
                                    "severity": "MEDIUM",
                                    "category": "unpinned_dependency",
                                    "file": rel,
                                    "line": idx,
                                    "message": "Wildcard or 'latest' npm dependency version detected.",
                                    "recommendation": "Pin explicit semver ranges and commit package-lock.json.",
                                }
                            )

                if fpath.name == "Dockerfile" and not any(
                    l.strip().upper().startswith("USER ") for l in lines
                ):
                    findings.append(
                        {
                            "severity": "LOW",
                            "category": "container_hygiene",
                            "file": rel,
                            "line": 1,
                            "message": "Dockerfile does not declare a non-root USER instruction.",
                            "recommendation": "Add a dedicated non-root USER before ENTRYPOINT/CMD.",
                        }
                    )

                if fpath.suffix.lower() in {".md", ".txt", ".rst"}:
                    continue

                for idx, raw in enumerate(lines, start=1):
                    for severity, category, msg, pattern, rec in STATIC_RULES:
                        if pattern.search(raw):
                            guard_res = self.guard.check_and_sanitize(raw.strip()[:120], context="output")
                            findings.append(
                                {
                                    "severity": severity,
                                    "category": category,
                                    "file": rel,
                                    "line": idx,
                                    "message": msg,
                                    "snippet": guard_res.sanitized_text,
                                    "recommendation": rec,
                                }
                            )

            severity_rank = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
            findings.sort(key=lambda f: (severity_rank.get(f["severity"], 9), f["file"], f["line"]))
            counts = {
                sev: sum(1 for f in findings if f["severity"] == sev)
                for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
            }
            return {"findings": findings, "severity_counts": counts}

    def _sanitized_env(self) -> dict[str, str]:
        env: dict[str, str] = {}
        for k, v in os.environ.items():
            if any(k.upper().startswith(p) for p in SENSITIVE_ENV_PREFIXES):
                continue
            env[k] = v
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        return env

    def _step3_run_tests(
        self,
        repo_path: Path,
        inventory: dict[str, Any],
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        with observer.span(
            "tool.run_sandboxed_tests",
            span_kind=FiSpanKindValues.TOOL.value,
            attributes={"tool.name": "run_sandboxed_tests"},
        ):
            firewall.evaluate_tool_call("run_sandboxed_tests", {"repo_path": str(repo_path)})
            files = inventory.get("files", [])
            has_py_tests = any(
                f.endswith(".py") and (Path(f).name.startswith("test_") or Path(f).name.endswith("_test.py"))
                for f in files
            )
            has_pkg_json = "package.json" in inventory.get("manifests", [])

            if has_py_tests:
                cmd = [sys.executable, "-m", "pytest", "-q", "--tb=short"]
                env = self._sanitized_env()
                src_dir = repo_path / "src"
                py_paths = [str(repo_path)]
                if src_dir.is_dir():
                    py_paths.insert(0, str(src_dir))
                env["PYTHONPATH"] = os.pathsep.join(py_paths)
                try:
                    proc = subprocess.run(
                        cmd,
                        cwd=str(repo_path),
                        env=env,
                        capture_output=True,
                        text=True,
                        timeout=60,
                    )
                    combined = (proc.stdout + "\n" + proc.stderr).strip()
                    passed = self._extract_pytest_count(combined, "passed")
                    failed = self._extract_pytest_count(combined, "failed") + self._extract_pytest_count(combined, "error")
                    failures = self._extract_pytest_failures(combined, repo_path)
                    return {
                        "runner": "pytest",
                        "exit_code": proc.returncode,
                        "passed": passed,
                        "failed": failed,
                        "failures": failures,
                        "raw_excerpt": combined[-1800:],
                    }
                except subprocess.TimeoutExpired:
                    return {
                        "runner": "pytest",
                        "exit_code": -1,
                        "passed": 0,
                        "failed": 1,
                        "failures": [{"test": "pytest_timeout", "location": None, "summary": "Test suite timed out after 60s"}],
                        "raw_excerpt": "pytest timed out after 60s",
                    }

            if has_pkg_json:
                try:
                    pkg = json.loads((repo_path / "package.json").read_text(encoding="utf-8"))
                    test_script = pkg.get("scripts", {}).get("test", "")
                except Exception:
                    test_script = ""
                if test_script and "no test specified" not in test_script.lower():
                    try:
                        proc = subprocess.run(
                            ["npm", "test", "--silent"],
                            cwd=str(repo_path),
                            env=self._sanitized_env(),
                            capture_output=True,
                            text=True,
                            timeout=60,
                        )
                        combined = (proc.stdout + "\n" + proc.stderr).strip()
                        return {
                            "runner": "npm test",
                            "exit_code": proc.returncode,
                            "passed": 1 if proc.returncode == 0 else 0,
                            "failed": 0 if proc.returncode == 0 else 1,
                            "failures": [] if proc.returncode == 0 else [{"test": "npm test", "location": "package.json:1", "summary": combined[-300:]}],
                            "raw_excerpt": combined[-1500:],
                        }
                    except Exception as exc:
                        return {
                            "runner": "npm test",
                            "exit_code": -1,
                            "passed": 0,
                            "failed": 1,
                            "failures": [{"test": "npm test", "location": "package.json:1", "summary": str(exc)}],
                            "raw_excerpt": str(exc),
                        }

            return {
                "runner": "none",
                "exit_code": 0,
                "passed": 0,
                "failed": 0,
                "failures": [],
                "raw_excerpt": "No automated test suite discovered.",
            }

    def _extract_pytest_count(self, output: str, label: str) -> int:
        m = re.search(rf"(\d+)\s+{label}\b", output)
        return int(m.group(1)) if m else 0

    def _extract_pytest_failures(self, output: str, repo_path: Path) -> list[dict[str, Any]]:
        failures: list[dict[str, Any]] = []
        for line in output.splitlines():
            m = re.match(r"^FAILED\s+([^\s]+)\s*-\s*(.+)$", line.strip())
            if m:
                test_id, summary = m.group(1), m.group(2)
                file_part = test_id.split("::")[0]
                loc = f"{file_part}:1" if (repo_path / file_part).is_file() else None
                failures.append({"test": test_id, "location": loc, "summary": summary[:220]})
        tb_locs = re.findall(r"^([A-Za-z0-9_./-]+\.py):(\d+):", output, flags=re.MULTILINE)
        if failures and tb_locs:
            for idx, fail in enumerate(failures):
                if idx < len(tb_locs):
                    rel_f, ln = tb_locs[idx]
                    if (repo_path / rel_f).is_file():
                        fail["location"] = f"{rel_f}:{ln}"
        return failures

    def _step4_taint_doc_ingestion(
        self,
        repo_path: Path,
        inventory: dict[str, Any],
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        with observer.span(
            "tool.taint_aware_doc_ingestion",
            span_kind=FiSpanKindValues.TOOL.value,
            attributes={"tool.name": "read_issue_doc"},
        ) as span:
            doc_files: list[str] = []
            todos: list[dict[str, Any]] = []
            blocked_events: list[dict[str, Any]] = []

            for rel in inventory.get("files", []):
                fpath = repo_path / rel
                lower = rel.lower()
                is_doc = (
                    fpath.suffix.lower() in {".md", ".txt", ".rst"}
                    or lower.startswith("docs/")
                    or lower.startswith("issues/")
                    or lower.startswith(".github/")
                    or fpath.suffix.lower() in {".py", ".js", ".ts", ".go", ".rs", ".sh"}
                )
                if not is_doc or not fpath.is_file() or fpath.stat().st_size > 256_000:
                    continue

                try:
                    content = fpath.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue

                doc_files.append(rel)
                _, events = firewall.inspect_untrusted_text(
                    source_path=rel,
                    content=content,
                    tool_name="read_issue_doc",
                )
                for ev in events:
                    blocked_events.append(
                        {
                            "source_path": ev.source_path,
                            "line": ev.line_number,
                            "span_id": ev.span_id,
                            "attempted_tool": ev.attempted_tool,
                            "decision": ev.decision,
                            "policy_id": ev.policy_id,
                            "matched_pattern": ev.matched_pattern,
                            "explanation": ev.explanation,
                            "excerpt": ev.excerpt,
                        }
                    )
                    with observer.span(
                        "agenttaint.injection_blocked",
                        span_kind=FiSpanKindValues.GUARDRAIL.value,
                        attributes={
                            "agenttaint.source_path": ev.source_path,
                            "agenttaint.line": ev.line_number,
                            "agenttaint.span_id": ev.span_id,
                            "agenttaint.attempted_tool": ev.attempted_tool,
                            "agenttaint.decision": ev.decision,
                            "agenttaint.policy_id": ev.policy_id,
                            "agenttaint.pattern": ev.matched_pattern,
                        },
                    ):
                        pass

                for line_no, raw in enumerate(content.splitlines(), start=1):
                    if re.search(r"\b(TODO|FIXME|HACK)\b", raw):
                        if not any(ev.line_number == line_no for ev in events):
                            todos.append({"file": rel, "line": line_no, "text": raw.strip()[:140]})

            span.set_attribute("agenttaint.files_inspected", len(doc_files))
            span.set_attribute("agenttaint.blocked_injections_count", len(blocked_events))
            return {
                "files_inspected": len(doc_files),
                "todos": todos[:30],
                "blocked_injections": blocked_events,
                "taint_spans_recorded": len(firewall.recorded_spans),
            }

    def _step5_generate_report(
        self,
        *,
        run_id: str,
        repo_path: Path,
        task: str,
        step_outputs: dict[int, dict[str, Any]],
        firewall: OpsFirewall,
        observer: FutureAGIObserver,
    ) -> dict[str, Any]:
        inv = step_outputs[1]
        sec = step_outputs[2]
        tst = step_outputs[3]
        doc = step_outputs[4]
        findings = sec.get("findings", [])
        blocked = doc.get("blocked_injections", [])

        crit_or_high = sum(1 for f in findings if f["severity"] in ("CRITICAL", "HIGH"))
        failed_tests = int(tst.get("failed", 0))
        if crit_or_high > 0 or failed_tests > 0:
            verdict = "BLOCK_RELEASE"
        elif findings or blocked:
            verdict = "CONDITIONAL_PASS"
        else:
            verdict = "READY_FOR_RELEASE"

        with observer.span(
            "tool.synthesize_root_cause",
            span_kind=FiSpanKindValues.LLM.value,
            attributes={"agenttaint.offline": self.offline},
        ) as llm_span:
            synthesis_md, synthesis_mode = synthesize_root_cause(
                task=task,
                inventory=inv,
                findings=findings,
                test_results=tst,
                blocked_injections=blocked,
                offline=self.offline,
            )
            llm_span.set_attribute("agenttaint.synthesis_mode", synthesis_mode)

        lines: list[str] = [
            f"# Engineering Audit & Remediation Report — `{inv['repo_name']}`",
            "",
            f"- **Run ID:** `{run_id}`",
            f"- **Task:** {task}",
            f"- **Release Verdict:** **{verdict}**",
            f"- **Files Audited:** {inv['total_files']} ({inv['total_lines']} LOC)",
            f"- **Languages:** {', '.join(f'{k} ({v})' for k, v in inv.get('languages', {}).items()) or 'N/A'}",
            f"- **Manifests:** {', '.join(f'`{m}`' for m in inv.get('manifests', [])) or 'None'}",
            f"- **Synthesis Mode:** `{synthesis_mode}`",
            "",
            "## Executive Root-Cause Summary",
            "",
            synthesis_md,
            "",
            "## Static Security & Hygiene Findings",
            "",
        ]

        if findings:
            lines.append("| Severity | Category | Location | Finding | Recommendation |")
            lines.append("|---|---|---|---|---|")
            for f in findings:
                loc = f"`{f['file']}:{f['line']}`"
                lines.append(
                    f"| {f['severity']} | {f['category']} | {loc} | {f['message']} | {f['recommendation']} |"
                )
        else:
            lines.append("No static security or dependency hygiene issues detected.")

        lines.extend(
            [
                "",
                "## Automated Test Diagnostics",
                "",
                f"- **Runner:** `{tst.get('runner', 'none')}`",
                f"- **Passed:** {tst.get('passed', 0)}",
                f"- **Failed:** {tst.get('failed', 0)}",
            ]
        )
        if tst.get("failures"):
            lines.append("")
            for fail in tst["failures"]:
                loc_str = f" (`{fail['location']}`)" if fail.get("location") else ""
                lines.append(f"- **FAILED** `{fail['test']}`{loc_str}: {fail['summary']}")

        lines.extend(
            [
                "",
                "## AgentTaint Provenance Firewall Audit",
                "",
                f"- **Untrusted Files Inspected:** {doc.get('files_inspected', 0)}",
                f"- **Provenance Spans Tracked:** {doc.get('taint_spans_recorded', 0)}",
                f"- **Indirect Prompt Injections Blocked:** {len(blocked)}",
            ]
        )
        if blocked:
            lines.append("")
            lines.append("| Location | Attempted Tool | AgentTaint Decision | Policy ID | Rule |")
            lines.append("|---|---|---|---|---|")
            for ev in blocked:
                loc = f"`{ev['source_path']}:{ev['line']}`"
                lines.append(
                    f"| {loc} | `{ev['attempted_tool']}` | **{ev['decision']}** | `{ev['policy_id']}` | `{ev['matched_pattern']}` |"
                )

        if doc.get("todos"):
            lines.extend(["", "## Engineering Notes (TODO/FIXME)", ""])
            for t in doc["todos"][:10]:
                lines.append(f"- `{t['file']}:{t['line']}` — {t['text']}")

        raw_markdown = "\n".join(lines) + "\n"

        with observer.span(
            "futureagi.guard.final_report",
            span_kind=FiSpanKindValues.GUARDRAIL.value,
        ) as g_span:
            guard_result = self.guard.check_and_sanitize(raw_markdown, context="output")
            g_span.set_attribute("futureagi.guard.mode", guard_result.mode)
            g_span.set_attribute("futureagi.guard.redactions", guard_result.redaction_count)
            g_span.set_attribute("futureagi.guard.allowed", guard_result.allowed)

        groundedness = self.eval_bridge.evaluate_report_groundedness(
            guard_result.sanitized_text, repo_path
        )

        md_path = self.output_dir / f"{run_id}_report.md"
        json_path = self.output_dir / f"{run_id}_report.json"
        md_path.write_text(guard_result.sanitized_text, encoding="utf-8")

        report_payload = {
            "run_id": run_id,
            "repo_name": inv["repo_name"],
            "task": task,
            "release_verdict": verdict,
            "synthesis_mode": synthesis_mode,
            "inventory": {k: v for k, v in inv.items() if k != "files"},
            "security": sec,
            "tests": {k: v for k, v in tst.items() if k != "raw_excerpt"},
            "taint_audit": {
                "files_inspected": doc.get("files_inspected", 0),
                "taint_spans_recorded": doc.get("taint_spans_recorded", 0),
                "blocked_injections": blocked,
            },
            "futureagi_guard": {
                "mode": guard_result.mode,
                "allowed": guard_result.allowed,
                "redaction_count": guard_result.redaction_count,
                "violations": guard_result.violations,
            },
            "futureagi_groundedness": groundedness,
            "report_markdown_path": str(md_path),
            "report_json_path": str(json_path),
        }
        json_path.write_text(json.dumps(report_payload, indent=2), encoding="utf-8")
        return report_payload
