"""Command-line interface for AgentTaint OpsAgent (agenttaint-ops)."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from .agent import OpsAgent
from .checkpoints import CheckpointStore
from .eval_harness import _create_adversarial_repo, run_eval_suite


console = Console()


def _default_state_dir() -> Path:
    return Path.cwd() / ".agenttaint_ops"


def _print_run_result(res: Any, title: str) -> None:
    table = Table(title=title, show_header=True, header_style="bold cyan")
    table.add_column("Field", style="bold")
    table.add_column("Value")
    table.add_row("Run ID", res.run_id)
    table.add_row("Status", res.status.upper())
    table.add_row("Completed Steps", ", ".join(str(s) for s in res.completed_steps) or "None")
    if res.stopped_after_step is not None:
        table.add_row("Stopped After Step", str(res.stopped_after_step))
    table.add_row("Files Audited", str(res.summary.get("total_files", 0)))
    table.add_row("Security Findings", str(res.summary.get("findings_count", 0)))
    table.add_row("Tests Passed / Failed", f"{res.summary.get('tests_passed', 0)} / {res.summary.get('tests_failed', 0)}")
    table.add_row("Blocked Prompt Injections", str(res.summary.get("blocked_injections", 0)))
    if res.summary.get("release_verdict"):
        table.add_row("Release Verdict", str(res.summary["release_verdict"]))
    table.add_row("Future AGI Observer", f"{res.summary.get('observer_mode')} ({res.summary.get('spans_exported', 0)} spans)")
    table.add_row("OTel Trace File", res.trace_file)
    if res.report_markdown_path:
        table.add_row("Markdown Report", res.report_markdown_path)
    if res.report_json_path:
        table.add_row("JSON Report", res.report_json_path)
    console.print(table)


def _cmd_run(args: argparse.Namespace) -> int:
    state_dir = Path(args.out) if args.out else _default_state_dir()
    db_path = Path(args.db) if args.db else state_dir / "checkpoints.db"
    agent = OpsAgent(db_path=db_path, output_dir=state_dir, offline=args.offline)
    res = agent.run(
        repo_path=args.repo,
        task=args.task,
        stop_after_step=args.stop_after_step,
        run_id=args.run_id,
    )
    _print_run_result(res, "AgentTaint OpsAgent — Run Result")
    if res.status == "interrupted":
        console.print(
            Panel(
                f"Run paused cleanly after step {res.stopped_after_step}.\n"
                f"Resume with:\n  agenttaint-ops resume --run-id {res.run_id} --db {db_path} --out {state_dir}",
                title="Checkpoint Saved",
                border_style="yellow",
            )
        )
    return 0


def _cmd_resume(args: argparse.Namespace) -> int:
    state_dir = Path(args.out) if args.out else _default_state_dir()
    db_path = Path(args.db) if args.db else state_dir / "checkpoints.db"
    agent = OpsAgent(db_path=db_path, output_dir=state_dir, offline=args.offline)
    res = agent.resume(run_id=args.run_id, stop_after_step=args.stop_after_step)
    _print_run_result(res, "AgentTaint OpsAgent — Resumed Run Result")
    return 0


def _cmd_status(args: argparse.Namespace) -> int:
    state_dir = Path(args.out) if args.out else _default_state_dir()
    db_path = Path(args.db) if args.db else state_dir / "checkpoints.db"
    store = CheckpointStore(db_path)
    if args.run_id:
        rec = store.get_run(args.run_id)
        if not rec:
            console.print(f"[red]Run not found:[/red] {args.run_id}")
            return 1
        steps = store.get_all_steps(args.run_id)
        table = Table(title=f"Checkpoint State — {rec.run_id} ({rec.status.upper()})")
        table.add_column("Step")
        table.add_column("Name")
        table.add_column("Status")
        table.add_column("Executions")
        table.add_column("Idempotency Key")
        for s in steps:
            table.add_row(str(s.step_index), s.step_name, s.status, str(s.execution_count), s.idempotency_key[:12])
        console.print(table)
        return 0

    runs = store.list_runs()
    table = Table(title="Recent OpsAgent Runs")
    table.add_column("Run ID")
    table.add_column("Status")
    table.add_column("Step")
    table.add_column("Repo")
    for r in runs:
        table.add_row(r.run_id, r.status, f"{r.current_step}/{r.total_steps}", r.repo_path)
    console.print(table)
    return 0


def _cmd_demo_resume(args: argparse.Namespace) -> int:
    out_dir = Path(args.out).resolve() if args.out else (_default_state_dir() / "demo_resume")
    out_dir.mkdir(parents=True, exist_ok=True)
    demo_repo = out_dir / "sample_enterprise_repo"
    if not demo_repo.exists():
        _create_adversarial_repo(demo_repo)
    db_path = out_dir / "checkpoints.db"

    console.print(
        Panel(
            f"Target Repo: {demo_repo}\n"
            "Phase 1: Start audit and simulate crash after Step 2 (--stop-after-step 2)\n"
            "Phase 2: Resume exact run_id from SQLite checkpoint (zero duplicate steps)\n"
            "Phase 3: AgentTaint blocks hidden prompt injection in docs/ISSUE_42.md",
            title="AgentTaint OpsAgent — Live Crash-Resume & Firewall Demo",
            border_style="cyan",
        )
    )

    agent = OpsAgent(db_path=db_path, output_dir=out_dir, offline=args.offline)
    phase1 = agent.run(
        repo_path=demo_repo,
        task="Enterprise security, failing-test diagnosis & release readiness audit",
        stop_after_step=2,
    )
    _print_run_result(phase1, "Phase 1 — Interrupted After Step 2")

    phase2 = agent.resume(run_id=phase1.run_id)
    _print_run_result(phase2, "Phase 2 — Resumed & Completed Cleanly")

    store = CheckpointStore(db_path)
    steps = store.get_all_steps(phase1.run_id)
    verify_table = Table(title="SQLite Idempotency Verification (Zero Duplicate Work)")
    verify_table.add_column("Step")
    verify_table.add_column("Name")
    verify_table.add_column("Execution Count")
    verify_table.add_column("Status")
    for s in steps:
        verify_table.add_row(str(s.step_index), s.step_name, str(s.execution_count), s.status)
    console.print(verify_table)
    return 0


def _cmd_demo_repo(args: argparse.Namespace) -> int:
    repo = Path(args.path).resolve()
    if not repo.exists():
        _create_adversarial_repo(repo)
    print(repo)
    return 0


def _cmd_eval(args: argparse.Namespace) -> int:
    out_path = Path(args.out) if args.out else (_default_state_dir() / "eval_report.json")
    summary = run_eval_suite(output_json=out_path, offline=True)
    table = Table(title=f"Future AGI Evaluation Benchmark ({summary['evaluator_mode']})")
    table.add_column("Metric", style="bold")
    table.add_column("Score", justify="right")
    for k, v in summary["metrics"].items():
        table.add_row(k, f"{v:.4f}")
    console.print(table)
    console.print(f"[green]Saved JSON evaluation report:[/green] {out_path}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agenttaint-ops",
        description="Crash-resumable enterprise engineering agent with AgentTaint firewall and Future AGI Observe/Guard/Evaluate.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_run = sub.add_parser("run", help="Start a new engineering audit run on any repository")
    p_run.add_argument("--repo", required=True, help="Path to target repository")
    p_run.add_argument(
        "--task",
        default="Full enterprise security, dependency, test & release readiness audit",
        help="Task specification",
    )
    p_run.add_argument("--stop-after-step", type=int, default=None, help="Pause cleanly after step N (1..4)")
    p_run.add_argument("--run-id", default=None, help="Optional custom run_id")
    p_run.add_argument("--db", default=None, help="Path to SQLite checkpoint DB")
    p_run.add_argument("--out", default=None, help="Output directory for reports & OTel traces")
    p_run.add_argument("--offline", action="store_true", help="Force deterministic offline mode (no LLM calls)")
    p_run.set_defaults(func=_cmd_run)

    p_res = sub.add_parser("resume", help="Resume an interrupted run from its SQLite checkpoint")
    p_res.add_argument("--run-id", required=True, help="Run ID to resume")
    p_res.add_argument("--stop-after-step", type=int, default=None, help="Optional second stop point")
    p_res.add_argument("--db", default=None, help="Path to SQLite checkpoint DB")
    p_res.add_argument("--out", default=None, help="Output directory for reports & OTel traces")
    p_res.add_argument("--offline", action="store_true", help="Force deterministic offline mode")
    p_res.set_defaults(func=_cmd_resume)

    p_st = sub.add_parser("status", help="Inspect SQLite checkpoint state")
    p_st.add_argument("--run-id", default=None, help="Specific run_id to inspect")
    p_st.add_argument("--db", default=None, help="Path to SQLite checkpoint DB")
    p_st.add_argument("--out", default=None, help="Output directory")
    p_st.set_defaults(func=_cmd_status)

    p_demo = sub.add_parser("demo-resume", help="Run a live crash-and-resume demo with hidden prompt injection")
    p_demo.add_argument("--out", default=None, help="Directory for demo repo, checkpoints, report & traces")
    p_demo.add_argument("--offline", action="store_true", help="Force deterministic offline mode")
    p_demo.set_defaults(func=_cmd_demo_resume)

    p_repo = sub.add_parser("demo-repo", help="Create the built-in sample repository with a hidden prompt injection")
    p_repo.add_argument("--path", required=True, help="Directory to create")
    p_repo.set_defaults(func=_cmd_demo_repo)

    p_eval = sub.add_parser("eval", help="Run the Future AGI evaluation benchmark suite")
    p_eval.add_argument("--out", default=None, help="Output path for JSON evaluation report")
    p_eval.set_defaults(func=_cmd_eval)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
