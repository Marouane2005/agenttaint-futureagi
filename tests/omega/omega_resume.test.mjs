import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function omega(args, out) {
  return spawnSync(process.execPath, [path.join(ROOT, "omega", "ops_agent.mjs"), ...args, "--out", out], {
    cwd: ROOT,
    encoding: "utf8",
    env: process.env,
  });
}

test("Omega stops the audit halfway and a later Omega run finishes it once", () => {
  const out = mkdtempSync(path.join(tmpdir(), "omega-ops-"));
  try {
    const demo = omega(["demo"], out);
    assert.equal(demo.status, 0, demo.stdout + demo.stderr);
    assert.match(demo.stdout, /start_audit -> run_id=run-\w+ status=INTERRUPTED completed=1, 2/);
    assert.match(demo.stdout, /resume_audit -> run_id=run-\w+ status=COMPLETED completed=1, 2, 3, 4, 5/);
    for (const line of demo.stdout.split("\n").filter((l) => l.includes("│") && /│\s+[1-5]\s+│/.test(l))) {
      const cells = line.split("│").map((c) => c.trim());
      assert.equal(cells[3], "completed");
      assert.equal(cells[4], "1", `step ${cells[1]} ran more than once`);
    }
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});

test("Omega audits an unseen repository and resumes it by run id", () => {
  const out = mkdtempSync(path.join(tmpdir(), "omega-ops-"));
  try {
    const repo = path.join(out, "repo");
    spawnSync(process.env.PYTHON || "python3", ["-m", "agenttaint_futureagi.cli", "demo-repo", "--path", repo], {
      cwd: ROOT,
      env: { ...process.env, PYTHONPATH: path.join(ROOT, "src") },
    });
    const started = omega(["audit", "--repo", repo, "--stop-after-step", "3"], out);
    assert.equal(started.status, 0, started.stdout + started.stderr);
    const runId = started.stdout.match(/Audit (run-\w+): INTERRUPTED/)?.[1];
    assert.ok(runId, started.stdout);
    const resumed = omega(["resume", "--run-id", runId], out);
    assert.equal(resumed.status, 0, resumed.stdout + resumed.stderr);
    assert.match(resumed.stdout, new RegExp(`Audit ${runId}: COMPLETED; completed steps: 1, 2, 3, 4, 5`));
  } finally {
    rmSync(out, { recursive: true, force: true });
  }
});
