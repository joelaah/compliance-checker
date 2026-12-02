"""Deterministic Phase 2 trajectory, fallback, HITL restart, and replay-hash tests."""

from __future__ import annotations

import hashlib
import json
import subprocess
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from patchgate.api import create_app
from patchgate.graph import (
    GRAPH_NODE_NAMES,
    PatchGateDependencies,
    build_patchgate_graph,
    make_initial_state,
    open_sqlite_checkpointer,
    resume_patchgate_run,
    start_patchgate_run,
)
from patchgate.llm_cascade import (
    DEFAULT_GEMINI_FAST_MODEL,
    DEFAULT_GEMINI_REASONING_MODEL,
    DEFAULT_GROQ_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    ProviderError,
    default_provider_call,
    synthesize_with_cascade,
)
from patchgate.policy_rag import retrieve_policy_with_corrective_gate
from patchgate.pr_publisher import reset_stub_pr_registry
from patchgate.schemas import HARD_TOKEN_BUDGET, FindingInput, PatchAttemptDigest
from patchgate.wall import mint_approval_token
from patchgate.worktree import list_worktrees


@pytest.fixture()
def vuln_repo(tmp_path: Path) -> Path:
    """Create a reproducible git repo with a seeded Python SQLi bug and passing+failing tests."""
    repo = tmp_path / "vuln_repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "tests").mkdir()

    (repo / "src" / "db.py").write_text(
        "import sqlite3\n\n"
        "def get_user(cursor, user_id):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
        "    return cursor.fetchone()\n\n"
        "def list_users(cursor):\n"
        "    cursor.execute(\"SELECT id, name FROM users ORDER BY id\")\n"
        "    return cursor.fetchall()\n",
        encoding="utf-8",
    )
    (repo / "src" / "api.py").write_text(
        "from src.db import get_user, list_users\n\n"
        "def fetch_one(cursor, uid):\n"
        "    return get_user(cursor, uid)\n\n"
        "def fetch_all(cursor):\n"
        "    return list_users(cursor)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_db.py").write_text(
        "import sqlite3\n"
        "from src.api import fetch_one, fetch_all\n\n"
        "def _seed():\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('CREATE TABLE users (id TEXT, name TEXT)')\n"
        "    conn.execute(\"INSERT INTO users VALUES ('1', 'Alice')\")\n"
        "    conn.execute(\"INSERT INTO users VALUES ('2', 'Bob')\")\n"
        "    return conn.cursor()\n\n"
        "def test_list_users_baseline():\n"
        "    cur = _seed()\n"
        "    assert len(fetch_all(cur)) == 2\n\n"
        "def test_get_user_blocks_sqli():\n"
        "    cur = _seed()\n"
        "    assert fetch_one(cur, '1') == ('1', 'Alice')\n"
        "    # Classic SQLi payload must NOT return Alice\n"
        "    assert fetch_one(cur, \"' OR '1'='1\") is None\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "ci@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "CI"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "src", "tests"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "seed sqli repo"], cwd=repo, check=True, capture_output=True)
    return repo


def _sqli_finding(finding_id: str = "SEC-SQLI-01-db.py-4") -> dict[str, Any]:
    return FindingInput(
        finding_id=finding_id,
        file_path="src/db.py",
        line=4,
        rule_id="SEC-SQLI-01",
        title="SQL Injection Flaw",
        cwe="CWE-89",
        target_tests=["tests/test_db.py"],
    ).model_dump()


def _valid_sqli_proposal_json() -> str:
    return json.dumps(
        {
            "edits": [
                {
                    "file_path": "src/db.py",
                    "start_line": 4,
                    "end_line": 4,
                    "replacement": '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                }
            ],
            "rationale": "Parameterize SQL query to neutralize CWE-89 injection.",
            "rule_id": "SEC-SQLI-01",
            "confidence": 0.96,
        }
    )


# ---------------------------------------------------------------------------
# 1. Graph Topology & Happy Path + HITL Resume -> Publish PR
# ---------------------------------------------------------------------------


def test_graph_registers_all_10_required_nodes(tmp_path: Path):
    db = tmp_path / "nodes.sqlite"
    with open_sqlite_checkpointer(db) as saver:
        app = build_patchgate_graph(checkpointer=saver)
        node_keys = set(app.nodes.keys())
        for name in GRAPH_NODE_NAMES:
            assert name in node_keys


def test_happy_path_trajectory_to_hitl_and_publish_pr(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    reset_stub_pr_registry()
    db = tmp_path / "happy.sqlite"

    calls: list[str] = []

    def provider_call(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        calls.append(provider)
        return _valid_sqli_proposal_json(), 500

    deps = PatchGateDependencies(provider_call=provider_call)
    paused = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-happy-1",
        deps=deps,
    )

    assert calls == ["groq"]
    assert paused["status"] == "awaiting_hitl"
    assert paused["attempt_count"] == 1
    assert paused["step_count"] > 0
    assert paused["token_budget_remaining"] == HARD_TOKEN_BUDGET - 500
    assert paused["node_trace"] == [
        "ingest_and_baseline",
        "retrieve_policy_context",
        "inspect_code_slice",
        "synthesize_patch",
        "deterministic_wall_check",
        "sandbox_verify",
    ]
    bundle = paused["review_bundle"]
    assert bundle["patch_sha256"]
    assert bundle["sast_delta"]["passed"] is True
    assert bundle["pytest_report"]["passed"] is True
    assert bundle["token_ledger"]["tokens_used"] == 500

    # Tampered token must fail-closed (never publish PR)
    tok = mint_approval_token(
        run_id="run-happy-1",
        finding_id=paused["finding_id"],
        patch_sha256=bundle["patch_sha256"],
    )
    published = resume_patchgate_run(
        "run-happy-1",
        approved=True,
        approval_token=tok,
        checkpoint_db=db,
        deps=deps,
    )
    assert published["status"] == "published"
    assert published["pr_result"]["branch_name"] == "patchgate/SEC-SQLI-01"
    assert published["pr_result"]["idempotent_reused"] is False
    assert published["node_trace"][-2:] == ["hitl_approval_gate", "publish_pr"]
    assert len(list_worktrees(vuln_repo)) == 1


def test_hitl_forged_token_or_rejection_escalates_fail_closed(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "reject.sqlite"
    deps = PatchGateDependencies(provider_call=lambda p, s, u: (_valid_sqli_proposal_json(), 400))

    start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-forged",
        deps=deps,
    )
    res_forged = resume_patchgate_run(
        "run-forged",
        approved=True,
        approval_token="pg1.forged.signature",
        checkpoint_db=db,
        deps=deps,
    )
    assert res_forged["status"] == "escalated"
    assert res_forged.get("pr_result") is None
    assert "rejected by wall" in (res_forged.get("escalation_reason") or "")
    assert len(list_worktrees(vuln_repo)) == 1


# ---------------------------------------------------------------------------
# 2. Retry Loops, Tier 2 Escalation & SAST Re-Retrieval Routes
# ---------------------------------------------------------------------------


def test_wall_failure_retry_loop_recovers_with_bounded_digest(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "wall_retry.sqlite"
    seen_prompts: list[str] = []

    def provider_call(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        seen_prompts.append(usr_p)
        if len(seen_prompts) == 1:
            # Attempt 1 violates forbidden test path
            return (
                json.dumps(
                    {
                        "edits": [
                            {
                                "file_path": "tests/test_db.py",
                                "start_line": 1,
                                "end_line": 1,
                                "replacement": "# tampered",
                            }
                        ],
                        "rationale": "bad edit to test file",
                    }
                ),
                400,
            )
        return _valid_sqli_proposal_json(), 450

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-wall-retry",
        deps=PatchGateDependencies(provider_call=provider_call),
    )

    assert res["status"] == "awaiting_hitl"
    assert res["attempt_count"] == 2
    assert len(res["attempt_history"]) == 1
    digest = res["attempt_history"][0]
    assert digest.failure_stage == "wall"
    assert len(digest.compact_error) <= 1500
    assert "Prior Failed Attempt Digests" in seen_prompts[1]
    assert "route_failure" in res["node_trace"]
    # Clean up worktree via reject
    resume_patchgate_run("run-wall-retry", approved=False, checkpoint_db=db)


def test_pytest_regression_retry_escalates_to_tier2_reasoning(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "tier2.sqlite"
    providers_called: list[str] = []

    def provider_call(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        providers_called.append(provider)
        if len(providers_called) == 1:
            # Fixes SAST on line 4 cleanly, but breaks baseline test_list_users_baseline on line 8
            return (
                json.dumps(
                    {
                        "edits": [
                            {
                                "file_path": "src/db.py",
                                "start_line": 4,
                                "end_line": 4,
                                "replacement": '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                            },
                            {
                                "file_path": "src/db.py",
                                "start_line": 8,
                                "end_line": 9,
                                "replacement": "    return []",
                            },
                        ],
                        "rationale": "parameterize get_user but mistakenly breaks list_users",
                    }
                ),
                500,
            )
        # Attempt 2 must escalate to Tier 2 reasoning (gemini_pro)
        return _valid_sqli_proposal_json(), 900

    res = start_patchgate_run(
        finding_payload=_sqli_finding("SEC-SQLI-01-tier2-test"),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-tier2",
        deps=PatchGateDependencies(provider_call=provider_call),
    )

    assert res["status"] == "awaiting_hitl"
    assert providers_called == ["groq", "gemini_pro"]
    assert res["last_tier_used"] == "tier2_gemini_pro"
    assert res["attempt_history"][0].failure_stage == "pytest"
    resume_patchgate_run("run-tier2", approved=False, checkpoint_db=db)


def test_sast_ambiguity_routes_back_to_retrieve_policy_context(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "sast_reretrieve.sqlite"
    attempt_calls = 0

    def provider_call(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        nonlocal attempt_calls
        attempt_calls += 1
        if attempt_calls == 1:
            # Leaves SQLi pattern intact -> deterministic_wall_check fails at stage="sast"
            return (
                json.dumps(
                    {
                        "edits": [
                            {
                                "file_path": "src/db.py",
                                "start_line": 4,
                                "end_line": 4,
                                "replacement": '    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")',
                            }
                        ],
                        "rationale": "removed quotes only (still vulnerable)",
                    }
                ),
                300,
            )
        return _valid_sqli_proposal_json(), 400

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-sast-reretrieve",
        deps=PatchGateDependencies(provider_call=provider_call),
    )

    assert res["status"] == "awaiting_hitl"
    assert res["node_trace"].count("retrieve_policy_context") == 2
    assert res["attempt_history"][0].failure_stage == "sast"
    resume_patchgate_run("run-sast-reretrieve", approved=False, checkpoint_db=db)


def test_corrective_rag_reformulates_only_below_045(monkeypatch: pytest.MonkeyPatch):
    reformulate_calls = 0

    def custom_reformulate(rule_id: str, language: str, query: str) -> str:
        nonlocal reformulate_calls
        reformulate_calls += 1
        return "SQL injection OWASP A03 CWE-89 parameterized"

    # Case A: Cohere returns high score 0.88 -> MUST NOT reformulate
    def high_transport(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"results": [{"index": 0, "relevance_score": 0.88}]},
        )

    high_res = retrieve_policy_with_corrective_gate(
        rule_id="SEC-SQLI-01",
        language="python",
        query="SQL injection",
        top_k=3,
        cohere_api_key="test-cohere-key",
        reformulate_fn=custom_reformulate,
        http_client=httpx.Client(transport=httpx.MockTransport(high_transport)),
    )
    assert high_res.max_score == 0.88
    assert high_res.reformulated is False
    assert high_res.rerank_provider == "cohere"
    assert reformulate_calls == 0

    # Case B: Cohere returns 0.30 (< 0.45) on first call, 0.79 on second -> MUST reformulate once
    call_idx = 0

    def low_then_high_transport(request: httpx.Request) -> httpx.Response:
        nonlocal call_idx
        call_idx += 1
        score = 0.30 if call_idx == 1 else 0.79
        return httpx.Response(200, json={"results": [{"index": 0, "relevance_score": score}]})

    low_res = retrieve_policy_with_corrective_gate(
        rule_id="SEC-SQLI-01",
        language="python",
        query="opaque query",
        top_k=3,
        cohere_api_key="test-cohere-key",
        reformulate_fn=custom_reformulate,
        http_client=httpx.Client(transport=httpx.MockTransport(low_then_high_transport)),
    )
    assert reformulate_calls == 1
    assert low_res.reformulated is True
    assert low_res.max_score == 0.79


# ---------------------------------------------------------------------------
# 3. Cycle Breakers, Tier 3 Fallbacks & Tier 4 Fail-Closed Tests
# ---------------------------------------------------------------------------


def test_cycle_breaker_max_attempts_four_escalates(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "max_attempts.sqlite"
    n = 0

    def always_bad(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        nonlocal n
        n += 1
        return (
            json.dumps(
                {
                    "edits": [
                        {
                            "file_path": "src/db.py",
                            "start_line": 4,
                            "end_line": 4,
                            "replacement": f"    # attempt {n} broken syntax (",
                        }
                    ],
                    "rationale": f"broken attempt {n}",
                }
            ),
            400,
        )

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-max-4",
        deps=PatchGateDependencies(provider_call=always_bad, allow_tier3_templates=False),
    )

    assert res["status"] == "escalated"
    assert res["attempt_count"] == 4
    assert len(res["attempt_history"]) == 4
    assert "Attempt limit" in (res.get("escalation_reason") or "")
    assert len(list_worktrees(vuln_repo)) == 1


def test_cycle_breaker_duplicate_patch_sha256_terminates_early(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "dup_hash.sqlite"
    identical_bad_pytest = json.dumps(
        {
            "edits": [
                {
                    "file_path": "src/db.py",
                    "start_line": 4,
                    "end_line": 5,
                    "replacement": '    cursor.execute("SELECT * FROM users WHERE id = ?", ("999",))\n    return cursor.fetchone()',
                }
            ],
            "rationale": "wrong static query parameter",
        }
    )

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-dup-hash",
        deps=PatchGateDependencies(provider_call=lambda p, s, u: (identical_bad_pytest, 300)),
    )

    assert res["status"] == "escalated"
    assert res["attempt_count"] == 2
    assert "Duplicate patch_sha256" in (res.get("escalation_reason") or "")
    assert len(list_worktrees(vuln_repo)) == 1


def test_cycle_breaker_token_budget_and_step_cap(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    db = tmp_path / "budget.sqlite"

    def expensive_bad_provider(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        return (
            json.dumps(
                {
                    "edits": [
                        {
                            "file_path": "src/db.py",
                            "start_line": 4,
                            "end_line": 4,
                            "replacement": "    broken_syntax(",
                        }
                    ],
                    "rationale": "expensive failure",
                }
            ),
            38_000,
        )

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=db,
        run_id="run-budget-cap",
        deps=PatchGateDependencies(provider_call=expensive_bad_provider, allow_tier3_templates=False),
    )

    assert res["status"] == "escalated"
    assert res["token_budget_remaining"] < 2_500
    assert "Token budget exhausted" in (res.get("escalation_reason") or "")

    # Also verify step_count >= 18 triggers terminal_escalate directly
    with open_sqlite_checkpointer(tmp_path / "step_cap.sqlite") as saver:
        app = build_patchgate_graph(
            checkpointer=saver,
            deps=PatchGateDependencies(provider_call=expensive_bad_provider),
        )
        init = make_initial_state(finding_payload=_sqli_finding(), repo_root=vuln_repo, run_id="run-step-cap")
        init["step_count"] = 16
        out = app.invoke(init, config={"configurable": {"thread_id": "run-step-cap"}})
        assert out["status"] == "escalated"
        assert "Step cap" in (out.get("escalation_reason") or "")


def test_tier3_schema_drift_tolerant_parser_and_deterministic_template(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    # 1) Markdown-fenced + envelope + alias keys recovered by Tier 3 tolerant parser
    drifted_raw = (
        "Here is your fix:\n```json\n"
        '{"proposal": {"path": "src/db.py", "line": "4", '
        '"new_code": "    cursor.execute(\\"SELECT * FROM users WHERE id = ?\\", (user_id,))", '
        '"explanation": "Parameterized query"}}\n```'
    )
    res_parser = synthesize_with_cascade(
        finding_payload=_sqli_finding(),
        policy_snippets=[],
        code_slice='4:     cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")',
        imports=[],
        callers=[],
        attempt_history=[],
        attempt_number=1,
        provider_call=lambda p, s, u: (drifted_raw, 200),
    )
    assert res_parser.success is True
    assert res_parser.tier_used == "tier3_tolerant_parser"
    assert res_parser.proposal is not None

    # 2) All providers rate-limit -> Tier 3 deterministic templates handle yaml.load & httpx timeout & SQLi
    def rate_limited(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        raise ProviderError(provider, "HTTP 429 rate limited", status_code=429)

    yaml_res = synthesize_with_cascade(
        finding_payload={"finding_id": "f-yaml", "rule_id": "PY-YAML-LOAD", "file_path": "cfg.py", "line": 3},
        policy_snippets=[],
        code_slice="3: data = yaml.load(raw, Loader=yaml.Loader)",
        imports=[],
        callers=[],
        attempt_history=[],
        attempt_number=1,
        provider_call=rate_limited,
    )
    assert yaml_res.success is True
    assert yaml_res.tier_used == "tier3_template"
    assert "yaml.safe_load(raw)" in yaml_res.proposal.edits[0].replacement

    httpx_res = synthesize_with_cascade(
        finding_payload={"finding_id": "f-http", "rule_id": "PY-HTTPX-TIMEOUT", "file_path": "net.py", "line": 5},
        policy_snippets=[],
        code_slice='5: resp = httpx.get("https://example.com")',
        imports=[],
        callers=[],
        attempt_history=[],
        attempt_number=1,
        provider_call=rate_limited,
    )
    assert httpx_res.success is True
    assert httpx_res.tier_used == "tier3_template"
    assert "timeout=10.0" in httpx_res.proposal.edits[0].replacement


def test_tier4_fail_closed_escalation_and_invalid_input(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")

    def always_down(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        raise ProviderError(provider, "503 Service Unavailable", status_code=503)

    res = start_patchgate_run(
        finding_payload=_sqli_finding(),
        repo_root=vuln_repo,
        checkpoint_db=tmp_path / "tier4.sqlite",
        run_id="run-tier4",
        deps=PatchGateDependencies(provider_call=always_down, allow_tier3_templates=False),
    )
    assert res["status"] == "escalated"
    assert res["last_tier_used"] == "tier4_escalate"
    assert len(list_worktrees(vuln_repo)) == 1

    # Invalid FindingInput routes straight from ingest_and_baseline -> terminal_escalate
    bad_finding = _sqli_finding()
    bad_finding["file_path"] = "../../etc/passwd"
    bad_res = start_patchgate_run(
        finding_payload=bad_finding,
        repo_root=vuln_repo,
        checkpoint_db=tmp_path / "invalid.sqlite",
        run_id="run-invalid-in",
        deps=PatchGateDependencies(provider_call=always_down),
    )
    assert bad_res["status"] == "escalated"
    assert bad_res["node_trace"] == ["ingest_and_baseline", "terminal_escalate"]


# ---------------------------------------------------------------------------
# 4. Process-Restart SQLite Reload, FastAPI HITL API & Replay Hashes
# ---------------------------------------------------------------------------


def test_process_restart_sqlite_hitl_reload_and_fastapi_endpoints(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    monkeypatch.setenv("PATCHGATE_HITL_SECRET", "stable-restart-secret-for-eval")
    reset_stub_pr_registry()
    db_path = tmp_path / "fastapi_restart.sqlite"
    deps = PatchGateDependencies(provider_call=lambda p, s, u: (_valid_sqli_proposal_json(), 420))

    # Process 1: Start run and pause at HITL interrupt
    app1 = create_app(checkpoint_db=db_path, deps=deps)
    client1 = TestClient(app1)
    start_resp = client1.post(
        "/patchgate/runs",
        json={
            "finding": _sqli_finding(),
            "repo_root": str(vuln_repo),
            "run_id": "run-api-restart",
        },
    )
    assert start_resp.status_code == 200
    body1 = start_resp.json()
    assert body1["status"] == "awaiting_hitl"
    assert body1["review_bundle"]["patch_sha256"]

    # Process 2: Fresh FastAPI app + fresh SqliteSaver against same DB file
    app2 = create_app(checkpoint_db=db_path, deps=deps)
    client2 = TestClient(app2)

    inspect_resp = client2.get("/patchgate/runs/run-api-restart")
    assert inspect_resp.status_code == 200
    assert inspect_resp.json()["status"] == "awaiting_hitl"
    assert inspect_resp.json()["review_bundle"]["patch_sha256"] == body1["review_bundle"]["patch_sha256"]

    decide_resp = client2.post(
        "/patchgate/runs/run-api-restart/decision",
        json={"approved": True},
    )
    assert decide_resp.status_code == 200
    body2 = decide_resp.json()
    assert body2["status"] == "published"
    assert body2["pr_result"]["branch_name"] == "patchgate/SEC-SQLI-01"
    assert len(list_worktrees(vuln_repo)) == 1

    # Second decision on already-published run returns 409 Conflict
    conflict_resp = client2.post(
        "/patchgate/runs/run-api-restart/decision",
        json={"approved": False},
    )
    assert conflict_resp.status_code == 409
    assert client2.get("/patchgate/runs/does-not-exist").status_code == 404


def test_checkpoint_replay_hashes_identical_across_repeated_runs(vuln_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    deps = PatchGateDependencies(provider_call=lambda p, s, u: (_valid_sqli_proposal_json(), 500))

    hashes: list[str] = []
    for idx in range(2):
        reset_stub_pr_registry()
        db = tmp_path / f"replay_{idx}.sqlite"
        st = start_patchgate_run(
            finding_payload=_sqli_finding(),
            repo_root=vuln_repo,
            checkpoint_db=db,
            run_id="fixed-replay-run-id",
            deps=deps,
        )
        canonical_snapshot = {
            "run_id": st["run_id"],
            "finding_id": st["finding_id"],
            "status": st["status"],
            "node_trace": st["node_trace"],
            "attempt_count": st["attempt_count"],
            "step_count": st["step_count"],
            "token_budget_remaining": st["token_budget_remaining"],
            "unified_diff": st["unified_diff"],
            "patch_sha256": st["patch_sha256"],
            "sast_delta": st["sast_delta"],
            "pytest_passed_ids": st["pytest_report"]["passed_ids"],
        }
        digest = hashlib.sha256(
            json.dumps(canonical_snapshot, sort_keys=True).encode("utf-8")
        ).hexdigest()
        hashes.append(digest)
        resume_patchgate_run("fixed-replay-run-id", approved=False, checkpoint_db=db, deps=deps)

    assert hashes[0] == hashes[1]
    assert len(list_worktrees(vuln_repo)) == 1


def test_default_model_ids_and_gemini3_payload_omit_temperature(monkeypatch: pytest.MonkeyPatch):
    assert DEFAULT_GROQ_MODEL == "openai/gpt-oss-120b"
    assert DEFAULT_GEMINI_FAST_MODEL == "gemini-3.5-flash-lite"
    assert DEFAULT_GEMINI_REASONING_MODEL == "gemini-3-flash-preview"
    assert DEFAULT_OPENROUTER_MODEL == "nvidia/nemotron-3-ultra-550b-a55b:free"

    seen_bodies: list[dict[str, Any]] = []
    seen_urls: list[str] = []
    seen_headers: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_urls.append(str(request.url))
        seen_headers.append(dict(request.headers))
        seen_bodies.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": _valid_sqli_proposal_json()}]}}],
                "usageMetadata": {"totalTokenCount": 321},
            },
        )

    monkeypatch.setenv("GEMINI_API_KEY", "test-gemini-placeholder")
    client = httpx.Client(transport=httpx.MockTransport(handler))
    raw, toks = default_provider_call("gemini_flash", "sys", "usr", http_client=client)
    assert toks == 321
    assert "gemini-3.5-flash-lite:generateContent" in seen_urls[0]
    assert "key=" not in seen_urls[0]
    assert seen_headers[0].get("x-goog-api-key") == "test-gemini-placeholder"
    assert "authorization" not in {k.lower() for k in seen_headers[0]}
    gen_cfg = seen_bodies[0]["generationConfig"]
    for forbidden_key in ("temperature", "top_p", "topP", "top_k", "topK", "thinking_budget", "thinkingBudget"):
        assert forbidden_key not in gen_cfg

