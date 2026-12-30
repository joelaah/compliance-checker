# PatchGate (`compliance-checker`)

[![PatchGate CI](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml/badge.svg)](https://github.com/joelaah/compliance-checker/actions/workflows/patchgate-ci.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)

Polyglot static security scanner and bounded remediation engine (**PatchGate**; repo slug `compliance-checker`, internal `cortex_rag` + `patchgate` packages) that pairs targeted AST detection with isolated git worktree verification before human approval.

## Quickstart

```bash
uv venv --python 3.11 && uv sync --extra dev
cortex-scan evals/fixtures
patchgate-demo
```

## Sample CLI Output

Captured on Windows from `cortex-scan evals/fixtures` (exit `0`, truncated to first 10 of 12 findings):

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
```

## Rule Coverage (`cortex_rag/stage1_scanner.py`)

Directly verified against `RULES` (`len(RULES) == 24`):

| Analysis Engine | Count | Rule IDs |
| :--- | ---: | :--- |
| Tree-sitter JS/JSX/TS/TSX AST + Python `ast` | 4 | `SEC-SQLI-01`, `SEC-RCE-EVAL`, `SEC-CMD-INJECT`, `SEC-CRYPTO-WEAK` |
| Tree-sitter JS/JSX/TS/TSX AST only | 1 | `SEC-XSS-DOM` |
| Python `ast` only | 1 | `PY-YAML-LOAD` |
| Regex only (polyglot & platform rules) | 18 | `SEC-SECRET-*` (6), `SEC-PRIV-*` (3), `SEC-SUPABASE-*` (2), `SEC-C-BUFFER-OVERFLOW`, `SEC-RUST-UNSAFE-UNWRAP`, `SEC-COMM-EMAIL-COMPLIANCE`, `SEC-FLUTTER-SHARED-PREFS-PII`, `SEC-CSHARP-MISSING-AUTHORIZE`, `SEC-GO-UNCHECKED-ERROR`, `SEC-SWIFT-KEYCHAIN-INSECURE-STORAGE` |

Totals: `24` rules (`5` Tree-sitter JS/TS AST, `5` Python `ast`, `6` AST-backed union, `18` regex-only). JS/TS parsing uses lazily compiled S-expression queries with thread-local `tree_sitter.Parser` instances and falls back to regex (`engine="regex_fallback"`) on parse failure.

## How Remediation Guardrails Work

1. **Detection & policy context (`cortex_rag/`):** Runs deterministic `stage1_scanner.py` rules alongside LanceDB + Supabase `pgvector` policy retrieval (RRF, `k=60`).
2. **Isolated worktree & Deterministic Wall (`patchgate/wall.py`, `worktree.py`):** Enforces canonical path-jail, blocks edits to `tests/`, `conftest.py`, `evals/`, `.github/workflows/`, and `pyproject.toml`, caps patches at `<= 3` files / `<= 120` LOC, checks `ast.parse()`, scans for secrets, and re-runs SAST.
3. **Sandboxed tests (`patchgate/sandbox.py`):** Executes `pytest` in a container (`--network=none --cpus=1.0 --memory=512m --pids-limit=64 --cap-drop=ALL`) or scrubbed subprocess checking zero pass-to-pass regressions.
4. **Cycle breakers & HITL gate (`patchgate/graph.py`, `api.py`, `pr_publisher.py`):** SQLite-checkpointed LangGraph workflow stops at `attempt_count >= 4`, `step_count >= 18`, `token_budget_remaining < 2_500`, or duplicate `patch_sha256`, and requires a server-verified HMAC-SHA256 `approval_token` before PR creation.
5. **MCP & API surfaces (`cortex_rag/mcp_server.py`, `patchgate/mcp_tools.py`):** Exposes `12` stdio MCP tools (`6` compliance + `6` Pydantic-typed PatchGate tools) and FastAPI endpoints (`GET /health`, `/patchgate/demo/start`, `/patchgate/demo/{run_id}/decision`, `/patchgate/runs`, `/patchgate/runs/{run_id}`, `/patchgate/runs/{run_id}/decision`).

## Known Limitations

- **Targeted AST coverage:** Only `5` JS/TS rules use Tree-sitter and `5` Python rules use stdlib `ast`. The remaining `18` rules are regex-only, with higher false-positive/false-negative rates than full taint analysis.
- **No hosted public backend:** `render.yaml` defines FastAPI deployment, but no public Render instance is live; run `uvicorn patchgate.api:create_app --factory --reload` locally.
- **Windows local eval-harness timeout:** Running the full `-m "not live_eval"` suite locally hit a thread-pool timeout inside `eval_harness` on Windows; the 119-test `patchgate-ci.yml` gate runs cleanly on Linux CI.
- **LLM keys required for synthesis:** Without `GROQ_API_KEY`, `GEMINI_API_KEY`, or `OPENROUTER_API_KEY`, PatchGate falls back to deterministic templates for a narrow subset of mechanical rules and fails closed otherwise.

## Scheduled Audit Workflow (`cortex-compliance.yml`)

[`.github/workflows/cortex-compliance.yml`](.github/workflows/cortex-compliance.yml) runs `python -m cortex_rag.compliance_agent` on a weekly cron (`0 4 * * 1`, plus manual `workflow_dispatch`) to exercise the full Corrective RAG audit pipeline using a pinned, SHA-256-verified Ollama binary (`nomic-embed-text`) and least-privilege `contents: read` permissions (no `SUPABASE_SERVICE_ROLE_KEY`).

It uploads `evals/results/latest_audit.json` as a GitHub Actions artifact (`latest-compliance-audit`) instead of committing telemetry to `main`. Historical `chore(compliance): sync latest audit telemetry [skip ci]` commits (`23` commits) remain on `main` unmodified to preserve git history.

## Verification

Latest green CI run: [`PatchGate CI Verification` run `52495924359`](https://github.com/joelaah/compliance-checker/actions/runs/52495924359) (`2026-12-29`, Linux CI — **`119` gate tests passed**):

| Suite | Exact Command | Executed Result |
| :--- | :--- | ---: |
| Deterministic Wall, AST & publisher unit tests | `pytest tests/unit/ -v` | `76 passed` |
| Scanner, chunker & RAG engine tests | `pytest tests/test_cortex_engine.py tests/test_polyglot_chunker.py tests/test_stage1_polyglot.py -v` | `27 passed` |
| LangGraph trajectory & replay evals | `pytest tests/eval/test_trajectories.py -v` | `15 passed` |
| Golden benchmark schema & zero-secret gate | `pytest tests/eval/test_eval_harness_smoke.py -k schema -v` | `1 passed` (`1` deselected) |
| **CI Gate Total** | **`.github/workflows/patchgate-ci.yml`** | **`119 passed`** |

Note: Under `-m "not live_eval"` there are `120` offline collected tests (`1` additional `eval_harness` test deselected from the CI gate due to timeout behavior on Windows; `1` `live_eval` test requires live LLM keys, `121` total files collected).
