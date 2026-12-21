# compliance-checker (ComplianceShield & PatchGate)

[![PatchGate CI](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml/badge.svg)](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml)

Static security scanner and bounded remediation pipeline for Python, JavaScript/TypeScript, and polyglot repositories. It separates deterministic vulnerability detection (`cortex_rag/stage1_scanner.py`) from LLM-assisted patch synthesis (`patchgate/`), gating every candidate patch behind path, blast-radius, AST syntax, SAST re-scan, and test-suite checks before human approval.

## Problem It Solves

Line-based regex scanners produce false positives on comments and string literals, while unconstrained coding agents can modify tests, widen diffs, or introduce syntax errors. This repository pairs AST-backed detection for Python and JS/TS with an isolated git worktree remediation loop that refuses to publish unverified patches.

## How Tree-sitter and AST Rules Execute

`cortex_rag/stage1_scanner.py` evaluates **24 rules** (`RULES`) across three paths:

- **JavaScript / JSX / TypeScript / TSX (`tree-sitter`, `tree-sitter-javascript`, `tree-sitter-typescript`)**: Lazily compiles S-expression queries (`_JS_TS_BASE_QUERY`, `_JS_TS_JSX_QUERY`) using thread-local `tree_sitter.Parser` instances and runs targeted AST checks for 5 rules: `SEC-SQLI-01`, `SEC-RCE-EVAL`, `SEC-CMD-INJECT`, `SEC-XSS-DOM`, and `SEC-CRYPTO-WEAK`. Falls back to regex (`engine="regex_fallback"`) if parsing fails.
- **Python (`stdlib ast`)**: Parses `.py`/`.pyi` files with `ast.parse` and runs AST checks for 5 rules: `PY-YAML-LOAD`, `SEC-CMD-INJECT`, `SEC-CRYPTO-WEAK`, `SEC-RCE-EVAL`, and `SEC-SQLI-01`.
- **Other languages / remaining rules**: Evaluates compiled regex rules (skipping comments unless they resemble hardcoded secrets) and deduplicates findings by `(rule_id, line)`.

## Real CLI Output

Captured from `.venv\Scripts\cortex-scan.exe evals\fixtures` (exit code `0`):

```text
[*] Stage 1 Polyglot Scanner completed. Found 12 potential violations.
  [CRITICAL] SEC-SQLI-01 at evals\fixtures\case_01_sqli_sqlite_select\src\db.py:4 - SQL Injection Flaw (Raw Concatenation into Query)
  [CRITICAL] SEC-SQLI-01 at evals\fixtures\case_02_sqli_sqlite_delete\src\sessions.py:4 - SQL Injection Flaw (Raw Concatenation into Query)
  [HIGH] PY-YAML-LOAD at evals\fixtures\case_03_yaml_unsafe_load\src\cfg.py:4 - Unsafe yaml.load deserialization
  [CRITICAL] SEC-CMD-INJECT at evals\fixtures\case_04_subprocess_shell_true\src\runner.py:5 - Command Injection Sink (child_process.exec / os.system / Process.Start)
  [HIGH] SEC-CRYPTO-WEAK at evals\fixtures\case_06_weak_hash_md5\src\hashing.py:4 - Insecure Hashing Algorithm (MD5 / SHA1) for Passwords or Signatures
  [HIGH] SEC-CRYPTO-WEAK at evals\fixtures\case_07_weak_hash_sha1\src\tokens.py:4 - Insecure Hashing Algorithm (MD5 / SHA1) for Passwords or Signatures
  [HIGH] SEC-SECRET-JWT at evals\fixtures\case_08_hardcoded_secret_placeholder\src\auth_cfg.py:4 - Hardcoded JWT Secret or Private Encryption Key
  [CRITICAL] SEC-SECRET-HARDCODED-CREDENTIALS at evals\fixtures\case_08_hardcoded_secret_placeholder\src\auth_cfg.py:4 - Hardcoded Password or Secret in Properties/C/C++ Source
  [CRITICAL] SEC-RCE-EVAL at evals\fixtures\case_09_rce_eval_expression\src\expr.py:4 - Dangerous Dynamic Evaluation (eval / Function constructor)
  [CRITICAL] SEC-SQLI-01 at evals\fixtures\case_11_sqli_multi_caller_service\src\repo.py:4 - SQL Injection Flaw (Raw Concatenation into Query)
  [HIGH] SEC-CRYPTO-WEAK at evals\fixtures\case_14_multi_caller_weak_crypto\src\crypto.py:4 - Insecure Hashing Algorithm (MD5 / SHA1) for Passwords or Signatures
  [HIGH] SEC-XSS-DOM at evals\fixtures\case_15_xss_html_escape_template\src\render.py:7 - Cross-Site Scripting (XSS) via innerHTML / Raw Echo
```

## Verification & Test Counts

118 offline tests are collected under `-m "not live_eval"` (`118/119`, with 1 `live_eval` test deselected).

Verified runs:

- **GitHub Actions `patchgate-ci.yml` (passing)**: `tests/unit/` (**74 passed**), `tests/eval/test_trajectories.py` (**15 passed**), and `tests/eval/test_eval_harness_smoke.py -k schema` (**1 passed**) — **90 CI gate tests passed**.
- **Local AST & wall tests**: `.venv\Scripts\python.exe -m pytest tests/unit/test_stage1_js_ast.py tests/unit/test_stage1_python_ast.py tests/unit/test_wall.py -q` — **59 passed in 36.71s**.
- **Local scanner & RAG unit tests**: `.venv\Scripts\python.exe -m pytest tests/test_cortex_engine.py tests/test_polyglot_chunker.py tests/test_stage1_polyglot.py -q` — **27 passed in 14.84s**.

```bash
# Install
uv venv --python 3.11 && uv sync --extra dev

# Scan a directory
cortex-scan evals/fixtures

# Run CI gate tests
.venv/bin/python -m pytest tests/unit/ tests/eval/test_trajectories.py -v
.venv/bin/python -m pytest tests/eval/test_eval_harness_smoke.py -k schema -v

# Run offline PatchGate remediation demo
patchgate-demo
```

## Known Limitations & Scope

- **AST coverage is targeted, not universal**: Only 5 JS/JSX/TS/TSX rules use Tree-sitter and 5 Python rules use stdlib `ast`. Other rules and languages fall back to regex matching, which has higher false-positive and false-negative rates than full taint analysis.
- **No live public backend**: `render.yaml` configures FastAPI deployment, but no public Render instance is hosted; run `uvicorn patchgate.api:create_app --factory --reload` locally.
- **Windows local eval-harness timeout**: Running the full `-m "not live_eval"` suite locally hit a thread-pool timeout inside `eval_harness` on Windows; the 90-test `patchgate-ci.yml` gate runs cleanly on Linux CI.
- **Legacy root static files**: `index.html`, `app.js`, and `styles.css` at the repo root are a standalone legacy browser UI separate from `web/` (React/Vite) and `dashboard/` (Flutter Web).
- **LLM remediation requires external API keys**: Without `GROQ_API_KEY`, `GEMINI_API_KEY`, or `OPENROUTER_API_KEY`, PatchGate falls back to deterministic templates for a small subset of mechanical SAST rules and fails closed otherwise.

## Subsystems

- **`cortex_rag/stage1_scanner.py`**: Deterministic scanner (24 rules: Python `ast`, Tree-sitter JS/JSX/TS/TSX AST, and polyglot regex).
- **`cortex_rag/compliance_agent.py` & `cortex_rag/hybrid_indexer.py`**: Corrective Policy RAG auditing pipeline backed by LanceDB and Supabase `pgvector` (Reciprocal Rank Fusion, `k=60`).
- **`cortex_rag/mcp_server.py` & `patchgate/mcp_tools.py`**: Stdio MCP server exposing 12 tools (6 compliance tools + 6 Pydantic-typed PatchGate tools).
- **`patchgate/wall.py` & `patchgate/worktree.py`**: Canonical path-jail, test-tampering block (`tests/`, `conftest.py`, `evals/`, `.github/workflows/`, `pyproject.toml`), blast-radius caps (`<= 3` files / `<= 120` LOC), `ast.parse()`, secret denylist, and SAST re-scan inside isolated git worktrees.
- **`patchgate/sandbox.py`**: Runs `pytest` in a container (`--network=none`, `--cpus=1.0`, `--memory=512m`, `--pids-limit=64`, `--cap-drop=ALL`) or scrubbed subprocess checking zero pass-to-pass regressions.
- **`patchgate/graph.py`**: Persistent SQLite-checkpointed LangGraph workflow with cycle breakers (`attempt_count >= 4`, `step_count >= 18`, `token_budget_remaining < 2_500`, duplicate `patch_sha256`).
- **`patchgate/llm_cascade.py`**: 4-tier fallback cascade (fast JSON synthesis, reasoning escalation, tolerant parser + micro-fix templates, fail-closed escalation).
- **`patchgate/api.py` & `patchgate/pr_publisher.py`**: FastAPI HITL pause/resume API requiring HMAC-SHA256 `approval_token` before idempotent PR creation (`patchgate/<finding_id[:12]>`).

## CLI Entry Points

```bash
cortex-scan path/to/target
cortex-mcp
patchgate-demo
uvicorn patchgate.api:create_app --factory --reload
```

FastAPI endpoints: `GET /health`, `POST /patchgate/demo/start`, `POST /patchgate/demo/{run_id}/decision`, `POST /patchgate/runs`, `GET /patchgate/runs/{run_id}`, and `POST /patchgate/runs/{run_id}/decision` (admin routes require `X-PatchGate-Admin-Key` when `PATCHGATE_ADMIN_KEY` is configured).

## Repository Layout

```text
compliance-checker/
├── cortex_rag/     # Stage 1 scanner, policy RAG, MCP server, GitHub PR bot
├── patchgate/      # Remediation graph, Deterministic Wall, sandbox, API, PR publisher
├── evals/          # 20 pinned benchmark fixtures & golden_cases.jsonl
├── web/            # React 19 / Vite showcase
├── dashboard/      # Flutter Web dashboard
├── tests/          # Offline unit/trajectory/scanner tests (118 collected) + live_eval
└── .github/workflows/
```
