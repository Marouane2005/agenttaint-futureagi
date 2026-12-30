#!/usr/bin/env node
// AgentTaint OpsAgent orchestrated by Omega (Future AGI), Track 01.
//
// Omega's runAgent drives the loop: the model picks a tool, Omega runs it, the
// result goes back to the model, and so on until the model answers. The tools
// call the Python OpsAgent CLI, which keeps its SQLite checkpoints, so a run
// that Omega stops halfway is finished later by calling resume_audit.
//
// The model is a scripted provider, so the demo needs no API key and every
// run makes the same tool calls. Omega still owns the loop, the tool schemas
// and tool execution.
//
// Usage:
//   node omega/ops_agent.mjs demo [--out DIR]
//   node omega/ops_agent.mjs audit --repo PATH [--stop-after-step N] [--out DIR]
//   node omega/ops_agent.mjs resume --run-id ID [--out DIR]

import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { runAgent, tool } from "@future-agi/omega-core";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next !== undefined && !next.startsWith("--")) {
        args[key] = next;
        i++;
      } else {
        args[key] = true;
      }
    } else {
      args._.push(a);
    }
  }
  return args;
}

function pythonBin() {
  if (process.env.PYTHON) return process.env.PYTHON;
  for (const candidate of [path.join(ROOT, ".venv", "bin", "python"), path.join(ROOT, "venv", "bin", "python")]) {
    if (existsSync(candidate)) return candidate;
  }
  return "python3";
}

function opsCli(cliArgs) {
  const res = spawnSync(pythonBin(), ["-m", "agenttaint_futureagi.cli", ...cliArgs], {
    cwd: ROOT,
    encoding: "utf8",
    env: { ...process.env, PYTHONPATH: path.join(ROOT, "src"), COLUMNS: "120", NO_COLOR: "1" },
  });
  const output = (res.stdout || "") + (res.stderr || "");
  if (res.status !== 0) {
    return { ok: false, exit_code: res.status, output: output.slice(-4000) };
  }
  return { ok: true, exit_code: 0, output };
}

function field(output, label) {
  const re = new RegExp(label.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\s*│\\s*([^│]+?)\\s*│");
  const m = output.match(re);
  return m ? m[1].trim() : null;
}

function summarize(result) {
  const o = result.output;
  return {
    ok: result.ok,
    run_id: field(o, "Run ID"),
    status: field(o, "Status"),
    completed_steps: field(o, "Completed Steps"),
    stopped_after_step: field(o, "Stopped After Step"),
    findings: field(o, "Security Findings"),
    blocked_injections: field(o, "Blocked Prompt Injections"),
    release_verdict: field(o, "Release Verdict"),
    report: field(o, "Markdown Report"),
    output: o,
  };
}

const state = { calls: [] };

function record(name, args, result) {
  state.calls.push({ tool: name, args, result: { ...result, output: undefined } });
  const bits = [
    result.run_id ? `run_id=${result.run_id}` : null,
    result.status ? `status=${result.status}` : null,
    result.completed_steps ? `completed=${result.completed_steps}` : null,
  ].filter(Boolean);
  console.log(`  [omega tool] ${name} -> ${bits.join(" ") || (result.ok ? "ok" : "failed")}`);
  return result;
}

function makeTools(outDir) {
  const db = path.join(outDir, "checkpoints.db");
  return [
    tool({
      name: "prepare_demo_repo",
      description: "Create the built-in sample enterprise repository with a hidden prompt injection.",
      inputSchema: {},
      execute: () => {
        const repo = path.join(outDir, "sample_enterprise_repo");
        const r = opsCli(["demo-repo", "--path", repo]);
        return record("prepare_demo_repo", {}, { ok: r.ok, repo, output: r.output });
      },
    }),
    tool({
      name: "start_audit",
      description: "Start an OpsAgent audit of a repository, optionally stopping cleanly after a step.",
      inputSchema: { repo: "string", stop_after_step: "number?" },
      execute: ({ repo, stop_after_step }) => {
        const cli = ["run", "--repo", repo, "--db", db, "--out", outDir, "--offline"];
        if (stop_after_step) cli.push("--stop-after-step", String(stop_after_step));
        return record("start_audit", { repo, stop_after_step }, summarize(opsCli(cli)));
      },
    }),
    tool({
      name: "resume_audit",
      description: "Resume an interrupted OpsAgent audit from its SQLite checkpoint.",
      inputSchema: { run_id: "string" },
      execute: ({ run_id }) => record("resume_audit", { run_id }, summarize(opsCli(["resume", "--run-id", run_id, "--db", db, "--out", outDir, "--offline"]))),
    }),
    tool({
      name: "checkpoint_status",
      description: "Show the checkpoint table for a run, including per-step execution counts.",
      inputSchema: { run_id: "string" },
      execute: ({ run_id }) => {
        const r = opsCli(["status", "--run-id", run_id, "--db", db, "--out", outDir]);
        return record("checkpoint_status", { run_id }, { ok: r.ok, table: r.output });
      },
    }),
  ];
}

// Scripted model: decides the next tool call from the task text and from the
// tool results already in the conversation. Deterministic, no network.
function scriptedProvider(plan) {
  let call = 0;
  return {
    id: "scripted",
    supports: ["text"],
    async generate(request) {
      const results = request.messages.filter((m) => m.role === "tool");
      const step = plan(results, request);
      if (!step || step.answer !== undefined) {
        return { content: step ? step.answer : "Done.", usage: { inputTokens: 0, outputTokens: 0 } };
      }
      call += 1;
      return {
        content: "",
        toolCalls: [{ id: `call_${call}`, name: step.tool, arguments: step.args || {} }],
        usage: { inputTokens: 0, outputTokens: 0 },
      };
    },
  };
}

function toolJson(message) {
  const text = typeof message.content === "string" ? message.content : JSON.stringify(message.content);
  try {
    return JSON.parse(text);
  } catch {
    const start = text.indexOf("{");
    try {
      return JSON.parse(text.slice(start));
    } catch {
      return { raw: text };
    }
  }
}

async function runOmega(task, plan, outDir) {
  const provider = scriptedProvider(plan);
  const result = await runAgent(
    {
      name: "AgentTaint OpsAgent (Omega)",
      instructions:
        "You run enterprise repository audits with the OpsAgent tools. If an audit stops halfway, resume it from its checkpoint.",
      model: "scripted",
      tools: makeTools(outDir),
    },
    task,
    { providers: [provider] },
  );
  return result;
}

function printResult(result) {
  const text = result.output ?? result.text ?? result.content ?? result.finalOutput;
  console.log("");
  console.log(typeof text === "string" ? text : JSON.stringify(text ?? result, null, 2).slice(0, 2000));
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const command = args._[0] || "demo";
  const outDir = path.resolve(args.out || path.join(ROOT, ".agenttaint_ops", "omega"));
  mkdirSync(outDir, { recursive: true });
  const version = spawnSync("node", ["-e", "console.log(require('@future-agi/omega-core/package.json').version)"], { cwd: ROOT, encoding: "utf8" }).stdout.trim();
  console.log(`Omega @future-agi/omega-core ${version} · scripted model · state ${outDir}`);

  if (command === "demo") {
    const repo = path.join(outDir, "sample_enterprise_repo");
    console.log("\nPhase 1: Omega starts the audit and stops it halfway (after step 2).");
    let runId = null;
    const first = await runOmega(
      `Audit the sample repository ${repo}. Stop halfway after step 2.`,
      (results) => {
        if (results.length === 0) return { tool: "prepare_demo_repo" };
        if (results.length === 1) return { tool: "start_audit", args: { repo, stop_after_step: 2 } };
        const started = toolJson(results[1]);
        runId = started.run_id;
        return { answer: `Audit ${runId} stopped after step ${started.stopped_after_step}; completed steps: ${started.completed_steps}.` };
      },
      outDir,
    );
    printResult(first);

    console.log("\nPhase 2: a new Omega run picks the same audit up and finishes it.");
    const second = await runOmega(
      `Resume audit ${runId} and finish the job.`,
      (results) => {
        if (results.length === 0) return { tool: "resume_audit", args: { run_id: runId } };
        if (results.length === 1) return { tool: "checkpoint_status", args: { run_id: runId } };
        const resumed = toolJson(results[0]);
        return {
          answer:
            `Audit ${runId} is ${resumed.status}; completed steps: ${resumed.completed_steps}; ` +
            `blocked prompt injections: ${resumed.blocked_injections}; verdict: ${resumed.release_verdict}.`,
        };
      },
      outDir,
    );
    printResult(second);
    const status = state.calls.find((c) => c.tool === "checkpoint_status");
    if (status) console.log("\n" + status.result.table.trim());
    const ok = state.calls.some((c) => c.tool === "resume_audit" && c.result.status === "COMPLETED");
    return ok ? 0 : 1;
  }

  if (command === "audit") {
    if (!args.repo) throw new Error("--repo is required");
    const repo = path.resolve(args.repo);
    const stop = args["stop-after-step"] ? Number(args["stop-after-step"]) : undefined;
    const result = await runOmega(
      `Audit ${repo}${stop ? ` and stop after step ${stop}` : ""}.`,
      (results) => {
        if (results.length === 0) return { tool: "start_audit", args: stop ? { repo, stop_after_step: stop } : { repo } };
        const r = toolJson(results[0]);
        return { answer: `Audit ${r.run_id}: ${r.status}; completed steps: ${r.completed_steps}.` };
      },
      outDir,
    );
    printResult(result);
    return 0;
  }

  if (command === "resume") {
    if (!args["run-id"]) throw new Error("--run-id is required");
    const runId = args["run-id"];
    const result = await runOmega(
      `Resume audit ${runId}.`,
      (results) => {
        if (results.length === 0) return { tool: "resume_audit", args: { run_id: runId } };
        if (results.length === 1) return { tool: "checkpoint_status", args: { run_id: runId } };
        const r = toolJson(results[0]);
        return { answer: `Audit ${runId}: ${r.status}; completed steps: ${r.completed_steps}.` };
      },
      outDir,
    );
    printResult(result);
    const status = state.calls.find((c) => c.tool === "checkpoint_status");
    if (status) console.log("\n" + status.result.table.trim());
    return 0;
  }

  throw new Error(`unknown command ${command}`);
}

main().then(
  (code) => process.exit(code ?? 0),
  (err) => {
    console.error(err);
    process.exit(1);
  },
);
