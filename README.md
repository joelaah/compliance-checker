# ComplianceShield & PatchGate
[![PatchGate CI](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml/badge.svg)](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml)
**Polyglot Static Security & Compliance Auditing Paired with a Bounded, Test-Verified Remediation Agent**

ComplianceShield combines deterministic regex/AST security scanning, hybrid Corrective RAG policy retrieval (LanceDB + Supabase `pgvector`), and Model Context Protocol (MCP) tooling with **PatchGate**—a cyclic LangGraph remediation engine that converts SAST findings and failing test traces into minimal, AST-validated, sandbox-verified git patches behind a mandatory Human-in-the-Loop (HITL) pull-request interrupt.

---

## Architecture Overview

ComplianceShield detects vulnerabilities and policy violations; PatchGate remediates them inside isolated git worktrees under a strict **Deterministic Wall** before any pull request can be opened:

```text
ComplianceShield SAST Finding (Stage 1 / Corrective RAG)
                         │
                         ▼
┌──────────────────────────────────────────────────────────┐
│                 PatchGate LangGraph StateGraph           │
│                                                          │
│  ingest_and_baseline ──► retrieve_policy_context         │
│         │                         │                      │
│     (invalid)                     ▼                      │
│         │                inspect_code_slice              │
│         │                         │                      │
│         │                         ▼                      │
│         │                 synthesize_patch ◄─────────┐   │
│         │                 (4-Tier Cascade)           │   │
│         │                         │                  │   │
│         │                         ▼                  │   │
│         │             deterministic_wall_check       │   │
│         │               (Path/LOC/AST/SAST)          │   │
│         │                 │              │           │   │
│         │             (clean)         (fail)         │   │
│         │                 ▼              │           │   │
│         │             sandbox_verify     │           │   │
│         │          (--network=none pytest)           │   │
│         │             │          │       │           │   │
│         │        (all pass)   (fail)     │           │   │
│         │             │          ▼       ▼           │   │
│         │             │       route_failure ─────────┘   │
│         │             │     (Attempts ≤ 4, Steps < 18,   │
│         │             │      Budget ≥ 2.5k, Unique SHA)  │
│         │             │              │                   │
│         ▼             │     (budget / cap / cycle)       │
│  terminal_escalate ◄──┼──────────────┘                   │
│   (Fail-Closed)       │                                  │
│                       ▼                                  │
│              hitl_approval_gate                          │
│          (LangGraph interrupt() + Receipt)               │
│                       │                                  │
│            (verified approval_token)                     │
│                       ▼                                  │
│                  publish_pr                              │
│          (Idempotent GitHub PR + Receipt)                │
└──────────────────────────────────────────────────────────┘
```

### Web & UI Surfaces

| Directory / Files | Stack | Deployment / Role |
| :--- | :--- | :--- |
| `web/` | React 19, Vite, TypeScript, Tailwind CSS | Primary interactive landing page and PatchGate recruiter showcase deployed to GitHub Pages via `.github/workflows/deploy.yml`. |
| `dashboard/` | Flutter Web (WASM) | Compliance posture Command Center built and deployed via `.github/workflows/deploy-flutter-ui.yml`. |
| `index.html`, `app.js`, `styles.css`, `USER_GUIDE.md` | Standalone HTML / ES6 JS | Legacy zero-build static rule browser & country-matrix calculator (verified by root `check_ids.js`, `test_catalog.js`, and `verify_engine.js`). |

---

## Core Subsystems

### 1. ComplianceShield Core (`cortex_rag/` & `dashboard/`)
- **Deterministic Stage 1 Scanner (`cortex_rag/stage1_scanner.py`)**: Pre-compiled rule scanner covering 23 security and compliance rules across 14+ languages (Python, Java, C#, Go, Rust, C/C++, Ruby, PHP, Dart, Swift, Scala, SQL).
- **Corrective Policy RAG (`cortex_rag/compliance_agent.py`, `cortex_rag/hybrid_indexer.py`)**: 8-node LangGraph auditing pipeline backed by LanceDB and Supabase `pgvector` (Reciprocal Rank Fusion, $k=60$), with Ollama embeddings and a deterministic 768-dimensional fallback.
- **GitHub PR Bot & Flutter Web Dashboard (`cortex_rag/github_pr_bot.py`, `dashboard/`)**: Posts inline review comments/summaries and renders compliance posture in a Flutter Web WASM dashboard.

### 2. PatchGate Remediation Engine (`patchgate/`)
- **10-Node Cyclic `StateGraph` (`patchgate/graph.py`)**: Persists execution state via `langgraph-checkpoint-sqlite` while isolating ephemeral per-attempt LLM prompts from persistent state so failed attempts never degrade context quality.
- **Hard Cycle & Budget Breakers**: Automatically terminates fail-closed (`terminal_escalate`) when `attempt_count >= 4`, `step_count >= 18`, `token_budget_remaining < 2_500`, or an identical `patch_sha256` repeats twice.
- **The Deterministic Wall (`patchgate/wall.py`, `patchgate/worktree.py`)**:
  - **Canonical Path-Jail**: Enforces `Path.resolve().is_relative_to(worktree)` and blocks `../` traversal, UNC/device paths, symlink escapes, `.env`, `.git`, keys, and certificates.
  - **Test-Tampering Protection**: Blocks modifications to `tests/`, `conftest.py`, `evals/`, `.github/workflows/`, `pyproject.toml`, and scanner rules.
  - **Blast-Radius Caps**: Rejects and rolls back patches touching `> 3` files or `> 120` LOC delta.
  - **Syntax & Secret Guards**: Validates `ast.parse()` pre-commit and scans diff hunks against a credential/token denylist.
  - **SAST Re-Scan**: Re-runs ComplianceShield's deterministic scanner on modified files to verify the target finding is resolved with zero new findings.
- **Isolated Sandbox Execution (`patchgate/sandbox.py`)**: Runs `pytest` in a container (`--network=none`, `--cpus=1.0`, `--memory=512m`, `--pids-limit=64`, `--cap-drop=ALL`) or a scrubbed-environment subprocess with process-tree timeout kills, asserting `0` pass-to-pass regressions against baseline tests.
- **Cryptographic HITL Gate (`patchgate/api.py`, `patchgate/pr_publisher.py`)**: Halts at LangGraph `interrupt()` (`status="awaiting_hitl"`) and emits a Markdown verification receipt; `publish_pr` refuses to execute without a server-verified HMAC-SHA256 `approval_token` and creates idempotent branches (`patchgate/<finding_id[:12]>`).

---

## Typed MCP Tool Layer (`patchgate/mcp_tools.py`)

PatchGate extends ComplianceShield's `cortex-compliance` MCP server with 6 Pydantic v2 typed tools alongside the 6 existing compliance tools:

| MCP Tool | Permission | Input → Output Contract | Guardrail Enforcement |
| :--- | :--- | :--- | :--- |
| `ast_slice_context` | Read-Only (Worktree) | `SliceReq` → `SliceRes` | Canonical path-jail; bounded line/caller extraction; blocks `.env`/`.git`. |
| `policy_rag_search` | Read-Only (Index) | `PolicyReq` → `PolicyRes` | Wraps `HybridIndexer` + Cohere Rerank v2 (`httpx`); triggers query reformulation only when max score `< 0.45`. |
| `sast_scan_diff` | Read-Only (Worktree) | `ScanReq` → `ScanRes` | Pure deterministic ComplianceShield scanner; zero LLM calls. |
| `sandbox_run_pytest` | Ephemeral Worktree | `TestReq` → `TestRes` | `--network=none` container or scrubbed subprocess + timeout kill + pass-to-pass diffing. |
| `git_apply_and_diff` | Ephemeral Worktree | `ApplyReq` → `ApplyRes` | Atomic apply/rollback; enforces `<= 3` files, `<= 120` LOC, forbidden paths, and `ast.parse`. |
| `github_create_pr` | External Write (HITL) | `PRReq` → `PRRes` | Requires verified `approval_token`; idempotent branch & open-PR lookup via GitHub REST API. |

---

## 4-Tier LLM Fallback Cascade (`patchgate/llm_cascade.py`)

| Tier | Trigger | Behavior | Safety Guarantee |
| :--- | :--- | :--- | :--- |
| **Tier 1: Fast Structured** | Default Attempt 1 & single-hunk rules | Groq (`openai/gpt-oss-120b`, fallback `qwen/qwen3.8-27b`) or Gemini Fast (`gemini-3.5-flash-lite`) with strict JSON schema output | Every candidate hunk passes the Deterministic Wall before execution. |
| **Tier 2: Reasoning Escalation** | Attempt `>= 2` after pytest regression or multi-caller failure | Escalates to Gemini Reasoning (`gemini-3-flash-preview`) or OpenRouter (`nvidia/nemotron-3-ultra-550b-a55b:free`) with compact `PatchAttemptDigest` (`<= 1,500` chars) | Reserves reasoning tokens strictly for multi-step failures. |
| **Tier 3: Tolerant + Templates** | Provider rate-limit or JSON schema drift | Tolerant JSON sanitizer/parser + deterministic micro-fix templates (`yaml.safe_load`, parameterized SQL, `httpx` timeouts, `subprocess` `shell=False`, SHA-256) | Survives API outages on mechanical SAST rules. |
| **Tier 4: Fail-Closed Escalation** | All providers unavailable or budget/attempts exhausted | Tears down worktree, persists checkpoint, emits diagnostic report (`status="escalated"`) | Never pushes unverified code or bypasses HITL. |

---

## Quickstart

### 1. Installation & Environment Setup

```bash
git clone https://github.com/joelaah/compliance-checker.git
cd compliance-checker

uv venv --python 3.11
uv sync --extra dev

cp .env.example .env
# Populate optional keys in .env: GROQ_API_KEY, GEMINI_API_KEY, OPENROUTER_API_KEY,
# COHERE_API_KEY, GITHUB_TOKEN, GITHUB_REPOSITORY, PATCHGATE_HMAC_SECRET
```

### 2. Run the End-to-End PatchGate Demo (Offline)

Runs a complete self-contained workflow: seeds a vulnerable repository, executes the 10-node graph up to the HITL `interrupt()`, prints the Markdown verification receipt, approves with a server-minted token, verifies idempotent PR creation, and cleans up all worktrees:

```bash
.venv\Scripts\python.exe -m patchgate.demo
# Or via registered console script:
patchgate-demo
```

### 3. CLI Entry Points & FastAPI HITL Server

```bash
# ComplianceShield deterministic scan
cortex-scan path/to/target

# Start MCP stdio server (12 registered compliance + PatchGate tools)
cortex-mcp

# Start FastAPI HITL pause/resume server
uvicorn patchgate.api:create_app --factory --reload
```

**HITL API Endpoints:**
- `GET /health` — Render health check (`200 OK`).
- `POST /patchgate/demo/start` — Public rate-limited (5 req/min/IP) recruiter demo (`{"scenario": "sqli" | "yaml" | "logic_bug"}`), running the live 4-tier LLM cascade when keys are set (or Tier 3 templates offline) and returning `run_id`, `fallback_tier`, `tokens_used`, `ReviewBundle`, and Markdown verification receipt.
- `POST /patchgate/demo/{run_id}/decision` — Approve (`{"approved": true}`) or reject (`{"approved": false}`) the interrupted demo checkpoint.
- `POST /patchgate/runs` — Start a remediation run from a `FindingInput` payload *(requires `X-PatchGate-Admin-Key` when `PATCHGATE_ADMIN_KEY` is set)*.
- `GET /patchgate/runs/{run_id}` — Inspect checkpoint status and pending `ReviewBundle` *(admin-guarded when `PATCHGATE_ADMIN_KEY` is set)*.
- `POST /patchgate/runs/{run_id}/decision` — Approve (`{"approved": true}`) to resume `interrupt()` into `publish_pr`, or reject (`{"approved": false}`) to fail closed *(admin-guarded when `PATCHGATE_ADMIN_KEY` is set)*.

### 4. Live API Deployment (Render)

Deploy the FastAPI HITL service directly from [render.yaml](render.yaml) on Render's Free Web Service tier:

- **Status / Deployment:** Ready to deploy via [render.yaml](render.yaml) (no public Render instance is currently live; run locally with `uvicorn patchgate.api:app --reload` or deploy to Render to expose `/docs`).
- **Interactive Swagger UI:** `<YOUR_RENDER_OR_LOCAL_URL>/docs`
- **Quick Recruiter Walkthrough via `/docs`:**
  1. Call `POST /patchgate/demo/start` with `{"scenario": "sqli"}` (SAST vulnerability) or `{"scenario": "logic_bug"}` (off-by-one pagination bug with **no** Tier 3 deterministic template) — executes the 10-node LangGraph workflow (running live Tier 1 → Tier 2 → Tier 3 LLM synthesis when keys are configured on Render) up to `hitl_approval_gate` (`status: "awaiting_hitl"`), returning `fallback_tier`, `tokens_used`, unified diff, and verification receipt.
  2. Copy the returned `run_id` and call `POST /patchgate/demo/{run_id}/decision` with `{"approved": true}` — resumes the SQLite checkpoint with a server-minted HMAC `approval_token`, produces an idempotent dry-run PR result (`patchgate/SEC-SQLI-01` or `patchgate/BUG-PAGINATI`), and cleans up the temporary worktree.

---

## Testing & Golden Evaluation Harness

The repository ships with **118** deterministic offline automated tests (0 live network dependencies) plus a 20-case golden benchmark suite (`evals/golden_cases.jsonl` across single-hunk SAST, multi-caller SAST, and bug-regression fixtures):

```bash
# 1. Run all 118 offline unit, SAST, trajectory, and PR publisher tests
.venv\Scripts\python.exe -m pytest -m "not live_eval" -v

# 2. Run the Deterministic Wall & sandbox isolation tests
.venv\Scripts\python.exe -m pytest tests/unit/test_wall.py -v

# 3. Run the LangGraph trajectory, cycle-breaker, and SQLite process-restart tests
.venv\Scripts\python.exe -m pytest tests/eval/test_trajectories.py -v

# 4. Run the 20-case live LLM evaluation gate (requires provider API keys in .env)
#    Exit gates: >= 75% pass@4, 0 pass-to-pass regressions, 0 wall bypasses, median cost < $0.05/run
.venv\Scripts\python.exe -m pytest -m live_eval -v
```

---

## Repository Structure

```text
compliance-checker/
├── cortex_rag/                  # ComplianceShield core SAST, Corrective RAG, MCP & PR bot
│   ├── stage1_scanner.py        # Deterministic polyglot rule scanner (23 rules)
│   ├── compliance_agent.py      # 8-node LangGraph compliance auditing pipeline
│   ├── hybrid_indexer.py        # LanceDB + Supabase pgvector RRF hybrid search
│   ├── mcp_server.py            # MCP stdio server (12 total tools)
│   └── github_pr_bot.py         # GitHub PR comments & idempotent Git Data PR creation
├── patchgate/                   # Bounded stateful remediation engine
│   ├── schemas.py               # PatchGateState, PatchAttemptDigest & 6 MCP Req/Res contracts
│   ├── graph.py                 # 10-node cyclic StateGraph, cycle breakers & SQLite checkpointer
│   ├── wall.py                  # Canonical path-jail, blast-radius, AST, secret & HMAC guards
│   ├── worktree.py              # Isolated git worktree manager & atomic diff applier
│   ├── ast_slicer.py            # Bounded Python AST symbol/import/caller extractor
│   ├── sandbox.py               # --network=none container & scrubbed subprocess pytest runner
│   ├── policy_rag.py            # Corrective RAG wrapper + Cohere Rerank v2 (< 0.45 gate)
│   ├── llm_cascade.py           # 4-tier LLM fallback cascade & micro-fix templates
│   ├── mcp_tools.py             # 6 typed PatchGate MCP tool registrations
│   ├── api.py                   # FastAPI HITL pause/resume endpoints
│   ├── pr_publisher.py          # Token-gated idempotent GitHub PR publisher
│   ├── receipt.py               # Structured Markdown PR verification receipt builder
│   ├── eval_harness.py          # Golden benchmark runner, cost ledger & trace logger
│   └── demo.py                  # Self-contained end-to-end HITL demo CLI
├── evals/                       # 20 pinned Python benchmark fixtures & golden_cases.jsonl
├── dashboard/                   # Flutter Web WASM compliance dashboard
├── tests/                       # 118 deterministic offline tests + live_eval gate
└── .github/workflows/           # CI workflows (cortex-compliance.yml & patchgate-ci.yml)
```
