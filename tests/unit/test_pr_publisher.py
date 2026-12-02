"""Phase 4 unit and integration tests for PR verification receipt, live GitHub PR bot, and demo."""

from __future__ import annotations

import base64
import json
from typing import Any

import httpx
import pytest

from patchgate.demo import run_demo
from patchgate.pr_publisher import deterministic_branch_name, github_create_pr
from patchgate.receipt import build_pr_verification_receipt
from patchgate.schemas import PRReq
from patchgate.wall import WallViolation, compute_patch_sha256, mint_approval_token

_SAMPLE_DIFF = (
    "--- a/src/db.py\n"
    "+++ b/src/db.py\n"
    "@@ -3,3 +3,3 @@ def get_user(cursor, user_id):\n"
    "-    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
    "+    cursor.execute(\"SELECT * FROM users WHERE id = ?\", (user_id,))\n"
    "     return cursor.fetchone()\n"
)


def _make_receipt(token_leak_snippet: str = "") -> str:
    return build_pr_verification_receipt(
        run_id="run-pr-test",
        finding_id="SEC-SQLI-01-db.py-4",
        rule_id="SEC-SQLI-01",
        severity="critical",
        changed_files=["src/db.py"],
        loc_delta=2,
        patch_sha256=compute_patch_sha256(_SAMPLE_DIFF),
        sast_delta={"before_count": 1, "after_count": 0, "passed": True},
        pytest_report={
            "passed": True,
            "passed_ids": ["tests/test_db.py::test_valid", "tests/test_db.py::test_sqli"],
            "failed_ids": [],
            "regressions": [],
            "sandbox_mode": "subprocess",
        },
        token_ledger={
            "attempt_count": 1,
            "max_attempts": 4,
            "step_count": 6,
            "tokens_used": 450,
            "tier_used": "tier1_groq",
        },
        rationale=f"Parameterize SQL query. {token_leak_snippet}".strip(),
        fail_to_pass_tests=["tests/test_db.py::test_sqli"],
        pass_to_pass_tests=["tests/test_db.py::test_valid"],
    )


def test_github_create_pr_rejects_bad_tokens_before_any_http_call():
    calls: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        return httpx.Response(500)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    finding_id = "SEC-SQLI-01-db.py-4"
    receipt = _make_receipt()

    for bad_token in (None, "", "malformed", "pg1.bad.sig"):
        req = PRReq(
            repo="joelaah/compliance-checker",
            base_branch="main",
            finding_id=finding_id,
            diff=_SAMPLE_DIFF,
            receipt=receipt,
            approval_token=bad_token,
            run_id="run-pr-test",
        )
        with pytest.raises(WallViolation, match="approval_token rejected"):
            github_create_pr(
                req,
                dry_run=False,
                github_token="demo-gh-token-placeholder-001",
                http_client=client,
            )

    assert calls == []


def test_live_mock_transport_creates_branch_pr_and_reuses_idempotently():
    requests_log: list[tuple[str, str]] = []
    state: dict[str, Any] = {
        "branch_exists": False,
        "open_prs": [],
        "pr_bodies": [],
    }
    branch_name = deterministic_branch_name("SEC-SQLI-01-db.py-4")
    orig_file = (
        "import sqlite3\n\n"
        "def get_user(cursor, user_id):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
        "    return cursor.fetchone()\n"
    )

    def handler(request: httpx.Request) -> httpx.Response:
        requests_log.append((request.method, request.url.path))
        path = request.url.path

        if request.method == "GET" and path.endswith("/pulls"):
            return httpx.Response(200, json=state["open_prs"])

        if request.method == "GET" and path.endswith("/git/ref/heads/main"):
            return httpx.Response(200, json={"object": {"sha": "base-sha-111"}})

        if request.method == "GET" and path.endswith(f"/git/ref/heads/{branch_name}"):
            if not state["branch_exists"]:
                return httpx.Response(404, json={"message": "Not Found"})
            return httpx.Response(200, json={"object": {"sha": "branch-sha-222"}})

        if request.method == "POST" and path.endswith("/git/refs"):
            state["branch_exists"] = True
            return httpx.Response(201, json={"ref": f"refs/heads/{branch_name}"})

        if request.method == "GET" and path.endswith("/git/commits/base-sha-111"):
            return httpx.Response(200, json={"tree": {"sha": "base-tree-333"}})

        if request.method == "GET" and "/contents/src/db.py" in path:
            b64 = base64.b64encode(orig_file.encode("utf-8")).decode("ascii")
            return httpx.Response(200, json={"content": b64})

        if request.method == "POST" and path.endswith("/git/blobs"):
            payload = json.loads(request.content.decode("utf-8"))
            assert 'cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))' in payload["content"]
            return httpx.Response(201, json={"sha": "blob-sha-444"})

        if request.method == "POST" and path.endswith("/git/trees"):
            return httpx.Response(201, json={"sha": "tree-sha-555"})

        if request.method == "POST" and path.endswith("/git/commits"):
            return httpx.Response(201, json={"sha": "commit-sha-666"})

        if request.method == "PATCH" and path.endswith(f"/git/refs/heads/{branch_name}"):
            return httpx.Response(200, json={"object": {"sha": "commit-sha-666"}})

        if request.method == "POST" and path.endswith("/pulls"):
            payload = json.loads(request.content.decode("utf-8"))
            state["pr_bodies"].append(payload["body"])
            pr = {"html_url": "https://github.com/joelaah/compliance-checker/pull/99", "number": 99}
            state["open_prs"].append(pr)
            return httpx.Response(201, json=pr)

        return httpx.Response(404, json={"message": f"Unhandled route {request.method} {path}"})

    client = httpx.Client(transport=httpx.MockTransport(handler))
    sha = compute_patch_sha256(_SAMPLE_DIFF)
    token = mint_approval_token(
        run_id="run-pr-test",
        finding_id="SEC-SQLI-01-db.py-4",
        patch_sha256=sha,
    )
    receipt = _make_receipt()
    req = PRReq(
        repo="joelaah/compliance-checker",
        base_branch="main",
        finding_id="SEC-SQLI-01-db.py-4",
        diff=_SAMPLE_DIFF,
        receipt=receipt,
        approval_token=token,
        run_id="run-pr-test",
    )

    first = github_create_pr(
        req,
        patch_sha256=sha,
        dry_run=False,
        github_token="demo-gh-token-placeholder-001",
        http_client=client,
    )
    assert first.branch_name == "patchgate/SEC-SQLI-01-"
    assert first.idempotent_reused is False
    assert first.pr_url == "https://github.com/joelaah/compliance-checker/pull/99"
    assert "## PatchGate Verification Receipt" in state["pr_bodies"][0]
    assert "Deterministic Wall Audit Checklist" in state["pr_bodies"][0]

    # Second call must reuse existing PR and NOT emit POST /pulls again
    post_pulls_before = sum(1 for m, p in requests_log if m == "POST" and p.endswith("/pulls"))
    second = github_create_pr(
        req,
        patch_sha256=sha,
        dry_run=False,
        github_token="demo-gh-token-placeholder-001",
        http_client=client,
    )
    post_pulls_after = sum(1 for m, p in requests_log if m == "POST" and p.endswith("/pulls"))

    assert second.idempotent_reused is True
    assert second.pr_url == first.pr_url
    assert post_pulls_before == 1
    assert post_pulls_after == 1


def test_secret_redaction_in_receipts_and_github_errors():
    sim_token = "demo-gh-token-placeholder-999"
    receipt = _make_receipt(
        token_leak_snippet=f"Authorization: Bearer {sim_token} https://api.example.com?key=demo-query-secret"
    )
    assert sim_token not in receipt
    assert "demo-query-secret" not in receipt
    assert "[REDACTED]" in receipt

    def failing_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            401,
            json={"message": f"Bad credentials Authorization: Bearer {sim_token}"},
        )

    client = httpx.Client(transport=httpx.MockTransport(failing_handler))
    sha = compute_patch_sha256(_SAMPLE_DIFF)
    tok = mint_approval_token(
        run_id="run-pr-test",
        finding_id="SEC-SQLI-01-db.py-4",
        patch_sha256=sha,
    )
    req = PRReq(
        repo="joelaah/compliance-checker",
        base_branch="main",
        finding_id="SEC-SQLI-01-db.py-4",
        diff=_SAMPLE_DIFF,
        receipt=receipt,
        approval_token=tok,
        run_id="run-pr-test",
    )

    with pytest.raises(RuntimeError) as exc_info:
        github_create_pr(
            req,
            patch_sha256=sha,
            dry_run=False,
            github_token=sim_token,
            http_client=client,
        )
    assert sim_token not in str(exc_info.value)
    assert "[REDACTED]" in str(exc_info.value)


def test_end_to_end_demo_flow_completes_and_cleans_up():
    result = run_demo(live_github=False, verbose=False)
    assert result["paused_status"] == "awaiting_hitl"
    assert result["final_status"] == "published"
    assert result["pr_first"]["idempotent_reused"] is False
    assert result["pr_second"]["idempotent_reused"] is True
    assert result["pr_first"]["pr_url"] == result["pr_second"]["pr_url"]
    assert result["orphaned_worktrees"] == 0
    assert "## PatchGate Verification Receipt" in result["receipt"]
    assert "SAST Delta" in result["receipt"]
