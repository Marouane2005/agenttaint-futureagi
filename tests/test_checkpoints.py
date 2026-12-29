"""Tests for the SQLite crash-resumable checkpoint engine."""

from pathlib import Path

from agenttaint_futureagi.checkpoints import CheckpointStore, make_idempotency_key


def test_checkpoint_lifecycle_and_taint_snapshot(tmp_path: Path) -> None:
    db = tmp_path / "state.db"
    store = CheckpointStore(db)
    rec = store.create_run(repo_path=tmp_path, task="Audit repo", total_steps=5)
    assert rec.status == "running"
    assert store.get_run(rec.run_id) is not None

    k1 = store.mark_step_started(rec.run_id, 1, "inventory_repository")
    assert k1 == make_idempotency_key(rec.run_id, 1, "inventory_repository")
    store.save_step_completed(
        rec.run_id,
        1,
        "inventory_repository",
        output={"total_files": 4},
        taint_snapshot={"session_untrusted_seen": True, "blocked_injections": []},
    )

    store.mark_step_started(rec.run_id, 1, "inventory_repository")
    completed = store.get_completed_steps(rec.run_id)
    assert 1 in completed
    assert completed[1].execution_count == 1
    assert completed[1].output["total_files"] == 4

    snap = store.load_latest_taint_snapshot(rec.run_id)
    assert snap is not None
    assert snap["session_untrusted_seen"] is True

    store.update_run_status(rec.run_id, "interrupted", current_step=1)
    updated = store.get_run(rec.run_id)
    assert updated is not None
    assert updated.status == "interrupted"
    assert updated.current_step == 1
