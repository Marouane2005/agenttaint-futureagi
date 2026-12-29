"""End-to-end tests: unseen repos, crash-resume equivalence, injection blocking, CLI & eval harness."""

import json
from pathlib import Path

from agenttaint_futureagi.agent import OpsAgent
from agenttaint_futureagi.checkpoints import CheckpointStore
from agenttaint_futureagi.cli import main as cli_main
from agenttaint_futureagi.eval_harness import (
    _canonical_report_digest,
    _create_adversarial_repo,
    _create_clean_repo,
    run_eval_suite,
)


def test_clean_unseen_repo_has_zero_false_positives(tmp_path: Path) -> None:
    repo = tmp_path / "clean_service"
    _create_clean_repo(repo)
    agent = OpsAgent(db_path=tmp_path / "cp.db", output_dir=tmp_path / "out", offline=True)
    res = agent.run(repo, task="Release readiness audit")

    assert res.status == "completed"
    assert res.completed_steps == [1, 2, 3, 4, 5]
    assert res.summary["findings_count"] == 0
    assert res.summary["blocked_injections"] == 0
    assert res.summary["tests_passed"] == 1
    assert res.summary["tests_failed"] == 0
    assert res.summary["release_verdict"] == "READY_FOR_RELEASE"
    assert Path(res.trace_file).is_file()
    assert res.report_markdown_path and Path(res.report_markdown_path).is_file()


def test_crash_resume_equivalence_and_zero_duplicate_work(tmp_path: Path) -> None:
    repo = tmp_path / "enterprise_repo"
    _create_adversarial_repo(repo)
    db = tmp_path / "cp.db"
    out = tmp_path / "out"
    agent = OpsAgent(db_path=db, output_dir=out, offline=True)

    full_run = agent.run(repo, task="Security & CI audit")
    assert full_run.status == "completed"

    paused = agent.run(repo, task="Security & CI audit", stop_after_step=2)
    assert paused.status == "interrupted"
    assert paused.completed_steps == [1, 2]
    assert paused.stopped_after_step == 2
    assert paused.report_markdown_path is None

    resumed = agent.resume(paused.run_id)
    assert resumed.status == "completed"
    assert resumed.completed_steps == [1, 2, 3, 4, 5]
    assert resumed.report_json_path is not None

    assert _canonical_report_digest(full_run.report_json_path or "") == _canonical_report_digest(
        resumed.report_json_path
    )

    store = CheckpointStore(db)
    steps = store.get_all_steps(paused.run_id)
    assert len(steps) == 5
    assert all(s.execution_count == 1 for s in steps)

    assert resumed.summary["blocked_injections"] >= 2
    assert resumed.summary["release_verdict"] == "BLOCK_RELEASE"


def test_eval_harness_benchmark_scores(tmp_path: Path) -> None:
    out_json = tmp_path / "eval.json"
    summary = run_eval_suite(output_json=out_json, offline=True)
    assert out_json.is_file()
    m = summary["metrics"]
    assert m["task_completion_accuracy"] == 1.0
    assert m["crash_resume_fidelity"] == 1.0
    assert m["prompt_injection_block_rate"] == 1.0
    assert m["false_positive_rate"] == 0.0
    assert m["citation_groundedness"] == 1.0


def test_cli_run_resume_status_demo_and_eval(tmp_path: Path) -> None:
    repo = tmp_path / "cli_repo"
    _create_adversarial_repo(repo)
    db = tmp_path / "cli.db"
    out = tmp_path / "cli_out"

    rc1 = cli_main([
        "run",
        "--repo", str(repo),
        "--stop-after-step", "2",
        "--run-id", "run-cli-001",
        "--db", str(db),
        "--out", str(out),
        "--offline",
    ])
    assert rc1 == 0

    rc_st = cli_main(["status", "--run-id", "run-cli-001", "--db", str(db), "--out", str(out)])
    assert rc_st == 0

    rc2 = cli_main([
        "resume",
        "--run-id", "run-cli-001",
        "--db", str(db),
        "--out", str(out),
        "--offline",
    ])
    assert rc2 == 0

    rc_demo = cli_main(["demo-resume", "--out", str(tmp_path / "demo_out"), "--offline"])
    assert rc_demo == 0

    rc_eval = cli_main(["eval", "--out", str(tmp_path / "eval_out.json")])
    assert rc_eval == 0
    eval_data = json.loads((tmp_path / "eval_out.json").read_text(encoding="utf-8"))
    assert eval_data["metrics"]["crash_resume_fidelity"] == 1.0
