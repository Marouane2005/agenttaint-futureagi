# AgentTaint OpsAgent (`agenttaint-futureagi`)

The full AgentTaint kernel behind this entry is available in [AgentTaint v2](https://github.com/Marouane2005/AgentTaint/tree/v2).

**Crash-resumable enterprise engineering agent secured by AgentTaint provenance enforcement and observed, guarded, and evaluated with Future AGI.**

- **Hackathon:** Future AGI Hacks (Dec 15, 2026 – Jan 7, 2027)
- **Problem Statement:** Problem 02 — Engineering at enterprise scale
- **Track:** Track 01 — Best agent for a real job (resumable autonomous agent that finishes cleanly even when stopped halfway on an unseen task)
- **Team:** AgentTaint (Solo — Marouane El Aasri)
- **License:** Apache-2.0

---

## Why This Exists

Enterprise engineering audits—inventorying a repository, scanning for hardcoded secrets and unsafe execution patterns, running failing test suites, triaging docs/issues, and producing a release-readiness report—are long-running, multi-step jobs over **untrusted repository content**. Two failure modes break ordinary agents in production:

1. **Mid-job crashes or interruptions** force agents to restart from scratch, repeating expensive work or corrupting state.
2. **Indirect prompt injections** hidden inside READMEs, issue templates, PR notes, or source comments attempt to hijack tool calls (exfiltrating environment variables, running destructive shell commands, or overwriting files).

**AgentTaint OpsAgent** solves both with:
- A **SQLite WAL durable checkpoint engine** with deterministic idempotency keys, graceful `SIGINT/SIGTERM` handling, `--stop-after-step N`, and `--resume <run_id>` so interrupted runs resume at the exact next unfinished step with zero duplicate work.
- The **AgentTaint (`agenttaint==1.0.2`) provenance firewall**, which labels all repository files and docs as `Origin.UNTRUSTED_TOOL` and enforces `ProvenanceAwarePolicy` on every tool call—persisting the taint snapshot across crash-and-resume boundaries.
- End-to-end **Future AGI** integration:
  - **Observe (`fi-instrumentation-otel`):** Emits OpenTelemetry spans for runs, steps, checkpoint skips, tool calls, and blocked injections to Future AGI Cloud (`https://api.futureagi.com`) when `FI_API_KEY` and `FI_SECRET_KEY` are set, with a built-in local OTel JSONL exporter fallback so judges can run and inspect traces with zero keys.
  - **Guard (`ai-evaluation` Protect + local defense-in-depth):** Screens tool inputs and final reports for secret/PII leakage and prompt injections (calling Future AGI Protect when keys are present, with deterministic local redaction always active).
  - **Omega (`@future-agi/omega-core`):** Omega's `runAgent` loop orchestrates the audit through tools that start, stop and resume OpsAgent runs (see below).
  - **Evaluate (`ai-evaluation` Evaluator + local benchmark harness):** Measures task completion accuracy, crash-resume fidelity, prompt-injection block rate, false-positive rate, and file:line citation groundedness on freshly generated unseen repositories.

---

## Architecture

```text
Target Repo (any unseen codebase) + Task Spec
                   │
                   ▼
 ┌──────────────────────────────────────────────────────────┐
 │                OpsAgent 5-Step Pipeline                  │
 │  Step 1: Repository Inventory (files, LOC, manifests)    │
 │  Step 2: Static Security & Dependency Hygiene Scan       │
 │  Step 3: Sandboxed Test Discovery & Execution            │
 │  Step 4: Taint-Aware Issue/Doc Ingestion (AgentTaint)    │
 │  Step 5: Structured Remediation Report (MD + JSON)       │
 └───────┬───────────────────────┬──────────────────┬───────┘
         │                       │                  │
         ▼                       ▼                  ▼
 ┌───────────────┐      ┌─────────────────┐  ┌─────────────────────────┐
 │ SQLite WAL    │      │ AgentTaint      │  │ Future AGI Platform     │
 │ Checkpoints & │      │ Provenance      │  │ • Observe (OTel spans)  │
 │ Taint Snapshots│     │ Firewall v1.0.2 │  │ • Guard (Protect/Redact)│
 │ (Idempotent)  │      │ (Origin + Policy)│ │ • Evaluate (5 metrics)  │
 └───────────────┘      └─────────────────┘  └─────────────────────────┘
```

---

## Omega Integration (Track 01: Best agent for a real job)

Track 01 asks for Omega, Future AGI's open-source framework for long-running agents. `omega/ops_agent.mjs` puts OpsAgent under Omega's `runAgent` loop from `@future-agi/omega-core`:

- Omega owns the agent loop. Its model picks a tool, Omega validates the arguments against the tool schema, runs the tool, feeds the result back, and repeats until the model answers.
- The tools are `prepare_demo_repo`, `start_audit`, `resume_audit` and `checkpoint_status`. Each one calls the Python OpsAgent CLI, which keeps the SQLite checkpoints and the AgentTaint provenance checks.
- The model is a scripted Omega `ModelProvider`, so judges can run it with no API key and get the same tool calls every time.
- The Track 01 test is built in: one Omega run starts an audit and stops it after step 2; a second, separate Omega run resumes the same `run_id` and finishes steps 3 to 5. The checkpoint table shows every step executed exactly once.

```bash
npm install                          # installs @future-agi/omega-core (Node.js 22.18+)
npm run omega:demo                   # stop halfway, then resume and finish
node omega/ops_agent.mjs audit --repo /path/to/any/repo --stop-after-step 3
node omega/ops_agent.mjs resume --run-id <RUN_ID>
npm run test:omega                   # 2 Node tests for the Omega stop-and-resume flow
```

If the Python environment is not `.venv`, point `PYTHON` at it, for example `PYTHON=.venv/bin/python npm run omega:demo`.

---

## Quickstart (Runs Directly From Public Repo — Zero Keys Required)

```bash
git clone https://github.com/Marouane2005/agenttaint-futureagi.git
cd agenttaint-futureagi
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 1. Run the Automated Test Suite
```bash
pytest -v
```

### 2. Live Crash-and-Resume + Prompt-Injection Demo
```bash
agenttaint-ops demo-resume --offline
```

### 3. Run Against Any Unseen Repository (Stop Halfway & Resume)
```bash
# Start audit on any repository and stop cleanly after Step 2
agenttaint-ops run --repo /path/to/any/repo --stop-after-step 2 --offline

# Inspect SQLite checkpoint state
agenttaint-ops status --run-id <RUN_ID>

# Resume from Step 3 without re-running Steps 1–2
agenttaint-ops resume --run-id <RUN_ID> --offline
```

### 4. Run the Future AGI Evaluation Benchmark
```bash
agenttaint-ops eval
```

---

## Future AGI Cloud & Optional LLM Configuration

All commands run deterministically offline out of the box. To enable live Future AGI Cloud telemetry/guardrails/evaluations and OpenRouter root-cause synthesis, export:

```bash
# Future AGI Cloud (https://app.futureagi.com)
export FI_API_KEY="your-future-agi-api-key"
export FI_SECRET_KEY="your-future-agi-secret-key"
export FI_BASE_URL="https://api.futureagi.com"   # optional; supports self-hosted OTLP/API

# Optional LLM root-cause synthesis via OpenRouter
export OPENROUTER_API_KEY="your-openrouter-key"
export OPENROUTER_MODEL="openrouter/free"        # optional
```

---

## Pre-December 15, 2026 Work Disclosure

In accordance with Future AGI Hacks Fair Play rules, we explicitly disclose all work created before the December 15, 2026 build phase start date:

- **Pre-existing work (before Dec 15, 2026):** The open-source `agenttaint==1.0.2` Python package on PyPI (provenance graph, source labeler, risk classifier, and provenance-aware policy engine).
- **Built during Future AGI Hacks (after Dec 15, 2026):** Everything in this repository — the 5-step enterprise engineering agent (`agent.py`), SQLite crash-resumable checkpoint and taint-snapshot engine (`checkpoints.py`), OpsAgent firewall adapter (`firewall.py`), Future AGI Observe/Guard/Evaluate integration (`futureagi_integration.py`), OpenRouter synthesis module (`llm.py`), 5-metric evaluation harness (`eval_harness.py`), CLI (`cli.py`), Omega (`@future-agi/omega-core`) stop-and-resume orchestration (`omega/ops_agent.mjs`), and the full Python + Node test suites (`tests/`).

---

## Built on AgentTaint

AgentTaint OpsAgent is powered by **[AgentTaint](https://github.com/Marouane2005/AgentTaint)** — an open-source MCP tool-call firewall on PyPI (`pip install agenttaint`, **2,000+ PyPI downloads**).

- **Main repository:** https://github.com/Marouane2005/AgentTaint
- **Live interactive demo:** https://agenttaint-demo.onrender.com
- **Demo video:** [`media/demo.mp4`](media/demo.mp4) (2m32s full walkthrough) and [`media/demo-60s.mp4`](media/demo-60s.mp4) (60s cut)
