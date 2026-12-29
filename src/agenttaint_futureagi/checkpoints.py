"""SQLite-backed crash-resumable checkpoint engine for OpsAgent."""

from __future__ import annotations

import hashlib
import json
import signal
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def make_idempotency_key(run_id: str, step_index: int, step_name: str) -> str:
    raw = f"{run_id}:{step_index}:{step_name}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


@dataclass(frozen=True)
class RunRecord:
    run_id: str
    repo_path: str
    task: str
    status: str
    current_step: int
    total_steps: int
    created_at: str
    updated_at: str
    metadata: dict[str, Any]


@dataclass(frozen=True)
class StepCheckpoint:
    run_id: str
    step_index: int
    step_name: str
    idempotency_key: str
    status: str
    started_at: str
    completed_at: str | None
    output: dict[str, Any]
    execution_count: int


class GracefulStopController:
    """Captures SIGINT/SIGTERM so an interrupted run checkpoints cleanly."""

    def __init__(self) -> None:
        self.stop_requested = False
        self.signal_name: str | None = None

    def _handler(self, signum: int, _frame: Any) -> None:
        self.stop_requested = True
        try:
            self.signal_name = signal.Signals(signum).name
        except ValueError:
            self.signal_name = str(signum)

    @contextmanager
    def install(self) -> Iterator["GracefulStopController"]:
        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)
        try:
            signal.signal(signal.SIGINT, self._handler)
            signal.signal(signal.SIGTERM, self._handler)
            yield self
        finally:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)


class CheckpointStore:
    """Durable SQLite state machine for runs, step outputs, and taint snapshots."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS runs (
                    run_id TEXT PRIMARY KEY,
                    repo_path TEXT NOT NULL,
                    task TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_step INTEGER NOT NULL DEFAULT 0,
                    total_steps INTEGER NOT NULL DEFAULT 5,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    metadata_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE TABLE IF NOT EXISTS step_checkpoints (
                    run_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    step_name TEXT NOT NULL,
                    idempotency_key TEXT NOT NULL UNIQUE,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    output_json TEXT NOT NULL DEFAULT '{}',
                    execution_count INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (run_id, step_index),
                    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS taint_snapshots (
                    run_id TEXT NOT NULL,
                    step_index INTEGER NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY (run_id, step_index),
                    FOREIGN KEY (run_id) REFERENCES runs(run_id) ON DELETE CASCADE
                );
                """
            )

    def create_run(
        self,
        repo_path: str | Path,
        task: str,
        total_steps: int = 5,
        metadata: dict[str, Any] | None = None,
        run_id: str | None = None,
    ) -> RunRecord:
        rid = run_id or f"run-{uuid.uuid4().hex[:12]}"
        now = _utc_now()
        resolved_repo = str(Path(repo_path).resolve())
        meta = metadata or {}
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO runs (run_id, repo_path, task, status, current_step, total_steps, created_at, updated_at, metadata_json)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?)
                """,
                (rid, resolved_repo, task, "running", total_steps, now, now, json.dumps(meta)),
            )
        return RunRecord(
            run_id=rid,
            repo_path=resolved_repo,
            task=task,
            status="running",
            current_step=0,
            total_steps=total_steps,
            created_at=now,
            updated_at=now,
            metadata=meta,
        )

    def get_run(self, run_id: str) -> RunRecord | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM runs WHERE run_id = ?", (run_id,)).fetchone()
        if not row:
            return None
        return RunRecord(
            run_id=row["run_id"],
            repo_path=row["repo_path"],
            task=row["task"],
            status=row["status"],
            current_step=row["current_step"],
            total_steps=row["total_steps"],
            created_at=row["created_at"],
            updated_at=row["updated_at"],
            metadata=json.loads(row["metadata_json"] or "{}"),
        )

    def list_runs(self, limit: int = 20) -> list[RunRecord]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM runs ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [
            RunRecord(
                run_id=row["run_id"],
                repo_path=row["repo_path"],
                task=row["task"],
                status=row["status"],
                current_step=row["current_step"],
                total_steps=row["total_steps"],
                created_at=row["created_at"],
                updated_at=row["updated_at"],
                metadata=json.loads(row["metadata_json"] or "{}"),
            )
            for row in rows
        ]

    def update_run_status(
        self,
        run_id: str,
        status: str,
        current_step: int | None = None,
        metadata_patch: dict[str, Any] | None = None,
    ) -> None:
        now = _utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT current_step, metadata_json FROM runs WHERE run_id = ?", (run_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"Unknown run_id: {run_id}")
            step_val = row["current_step"] if current_step is None else current_step
            meta = json.loads(row["metadata_json"] or "{}")
            if metadata_patch:
                meta.update(metadata_patch)
            conn.execute(
                """
                UPDATE runs
                SET status = ?, current_step = ?, updated_at = ?, metadata_json = ?
                WHERE run_id = ?
                """,
                (status, step_val, now, json.dumps(meta), run_id),
            )

    def mark_step_started(self, run_id: str, step_index: int, step_name: str) -> str:
        idem_key = make_idempotency_key(run_id, step_index, step_name)
        now = _utc_now()
        with self._connect() as conn:
            existing = conn.execute(
                "SELECT status, execution_count FROM step_checkpoints WHERE run_id = ? AND step_index = ?",
                (run_id, step_index),
            ).fetchone()
            if existing:
                if existing["status"] == "completed":
                    return idem_key
                conn.execute(
                    """
                    UPDATE step_checkpoints
                    SET status = 'running', started_at = ?, execution_count = ?
                    WHERE run_id = ? AND step_index = ?
                    """,
                    (now, existing["execution_count"] + 1, run_id, step_index),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO step_checkpoints
                    (run_id, step_index, step_name, idempotency_key, status, started_at, completed_at, output_json, execution_count)
                    VALUES (?, ?, ?, ?, 'running', ?, NULL, '{}', 1)
                    """,
                    (run_id, step_index, step_name, idem_key, now),
                )
        return idem_key

    def save_step_completed(
        self,
        run_id: str,
        step_index: int,
        step_name: str,
        output: dict[str, Any],
        taint_snapshot: dict[str, Any] | None = None,
    ) -> None:
        now = _utc_now()
        idem_key = make_idempotency_key(run_id, step_index, step_name)
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO step_checkpoints
                (run_id, step_index, step_name, idempotency_key, status, started_at, completed_at, output_json, execution_count)
                VALUES (?, ?, ?, ?, 'completed', ?, ?, ?, 1)
                ON CONFLICT(run_id, step_index) DO UPDATE SET
                    status = 'completed',
                    completed_at = excluded.completed_at,
                    output_json = excluded.output_json
                """,
                (run_id, step_index, step_name, idem_key, now, now, json.dumps(output)),
            )
            conn.execute(
                "UPDATE runs SET current_step = ?, updated_at = ? WHERE run_id = ?",
                (step_index, now, run_id),
            )
            if taint_snapshot is not None:
                conn.execute(
                    """
                    INSERT INTO taint_snapshots (run_id, step_index, snapshot_json, created_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(run_id, step_index) DO UPDATE SET
                        snapshot_json = excluded.snapshot_json,
                        created_at = excluded.created_at
                    """,
                    (run_id, step_index, json.dumps(taint_snapshot), now),
                )

    def get_completed_steps(self, run_id: str) -> dict[int, StepCheckpoint]:
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT * FROM step_checkpoints
                WHERE run_id = ? AND status = 'completed'
                ORDER BY step_index ASC
                """,
                (run_id,),
            ).fetchall()
        result: dict[int, StepCheckpoint] = {}
        for row in rows:
            result[row["step_index"]] = StepCheckpoint(
                run_id=row["run_id"],
                step_index=row["step_index"],
                step_name=row["step_name"],
                idempotency_key=row["idempotency_key"],
                status=row["status"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                output=json.loads(row["output_json"] or "{}"),
                execution_count=row["execution_count"],
            )
        return result

    def get_all_steps(self, run_id: str) -> list[StepCheckpoint]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM step_checkpoints WHERE run_id = ? ORDER BY step_index ASC",
                (run_id,),
            ).fetchall()
        return [
            StepCheckpoint(
                run_id=row["run_id"],
                step_index=row["step_index"],
                step_name=row["step_name"],
                idempotency_key=row["idempotency_key"],
                status=row["status"],
                started_at=row["started_at"],
                completed_at=row["completed_at"],
                output=json.loads(row["output_json"] or "{}"),
                execution_count=row["execution_count"],
            )
            for row in rows
        ]

    def load_latest_taint_snapshot(self, run_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT snapshot_json FROM taint_snapshots
                WHERE run_id = ?
                ORDER BY step_index DESC
                LIMIT 1
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        return json.loads(row["snapshot_json"])
