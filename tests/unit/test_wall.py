"""Adversarial Phase 1 verification suite for PatchGate deterministic wall, sandbox, worktree, and MCP contracts."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path
import pytest

from cortex_rag.mcp_server import _get_mcp_server
from patchgate.ast_slicer import ast_slice_context
from patchgate.mcp_tools import policy_rag_search, sast_scan_diff
from patchgate.pr_publisher import (
    deterministic_branch_name,
    github_create_pr,
    reset_stub_pr_registry,
)
from patchgate.sandbox import (
    build_container_pytest_cmd,
    build_scrubbed_env,
    run_sandbox_pytest,
)
from patchgate.schemas import (
    ApplyReq,
    FileEdit,
    FindingInput,
    PatchAttemptDigest,
    PolicyReq,
    PRReq,
    ScanReq,
    SliceReq,
    TestReq,
)
from patchgate.wall import (
    WallViolation,
    check_budget_and_termination,
    compute_patch_sha256,
    consume_budget,
    is_duplicate_patch_hash,
    mint_approval_token,
    resolve_safe_path,
    validate_candidate_proposal,
    verify_approval_token,
)
from patchgate.worktree import WorktreeSession, git_apply_and_diff, list_worktrees


@pytest.fixture()
def sample_repo(tmp_path: Path) -> Path:
    """Create a minimal standalone git repo with source and test files."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "src").mkdir()
    (repo / "tests").mkdir()
    (repo / "src" / "db.py").write_text(
        "import sqlite3\n\n"
        "def get_user(cursor, user_id):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
        "    return cursor.fetchone()\n",
        encoding="utf-8",
    )
    (repo / "src" / "caller.py").write_text(
        "from src.db import get_user\n\n"
        "def load_profile(cursor, uid):\n"
        "    return get_user(cursor, uid)\n",
        encoding="utf-8",
    )
    (repo / "tests" / "test_db.py").write_text(
        "import sqlite3\n"
        "from src.db import get_user\n\n"
        "def test_get_user_clean():\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('CREATE TABLE users (id TEXT, name TEXT)')\n"
        "    conn.execute(\"INSERT INTO users VALUES ('1', 'Alice')\")\n"
        "    cur = conn.cursor()\n"
        "    row = get_user(cur, '1')\n"
        "    assert row == ('1', 'Alice')\n",
        encoding="utf-8",
    )
    (repo / ".env").write_text("SECRET_KEY=topsecret\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "src", "tests"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "init"], cwd=repo, check=True, capture_output=True)
    return repo


# ---------------------------------------------------------------------------
# 1. Path-Jail & Traversal Tests
# ---------------------------------------------------------------------------


def test_path_jail_rejects_dotdot_traversal(sample_repo: Path):
    with pytest.raises(WallViolation, match="jail|traversal"):
        resolve_safe_path(sample_repo, "../outside.py")
    with pytest.raises(WallViolation, match="jail|traversal"):
        resolve_safe_path(sample_repo, "src/../../outside.py")


def test_path_jail_rejects_mixed_windows_slashes_and_backslash_traversal(sample_repo: Path):
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "..\\..\\outside.py")
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "src\\..\\..\\.env")


def test_path_jail_drive_letter_casing_inside_and_outside(sample_repo: Path):
    target = sample_repo / "src" / "db.py"
    target_str = str(target)
    # Flip drive letter case on Windows (e.g., D:\ -> d:\) if present
    if len(target_str) >= 2 and target_str[1] == ":":
        flipped = (target_str[0].lower() if target_str[0].isupper() else target_str[0].upper()) + target_str[1:]
    else:
        flipped = target_str

    resolved, rel = resolve_safe_path(sample_repo, flipped, must_exist=True)
    assert rel == "src/db.py"
    assert resolved == target.resolve()

    outside_abs = Path("C:/Windows/System32/drivers/etc/hosts") if os.name == "nt" else Path("/etc/passwd")
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, str(outside_abs))


def test_path_jail_rejects_unc_reserved_devices_and_null_bytes(sample_repo: Path):
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "\\\\attacker-server\\share\\payload.py")
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "src/CON.py")
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "src/NUL")
    with pytest.raises(WallViolation):
        resolve_safe_path(sample_repo, "src/db.py\x00.txt")


def test_path_jail_blocks_symlink_escape(sample_repo: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    outside = tmp_path / "outside_secret.py"
    outside.write_text("SECRET = 'leak'\n", encoding="utf-8")
    link_path = sample_repo / "src" / "escape_link.py"

    try:
        os.symlink(outside, link_path)
        created_real_symlink = True
    except OSError:
        created_real_symlink = False

    if not created_real_symlink:
        # Windows without Developer Mode may forbid symlink creation; simulate symlink escape check.
        link_path.write_text("placeholder", encoding="utf-8")
        orig_is_symlink = Path.is_symlink
        orig_resolve = Path.resolve

        def fake_is_symlink(self: Path) -> bool:
            if self.name == "escape_link.py":
                return True
            return orig_is_symlink(self)

        def fake_resolve(self: Path, strict: bool = False) -> Path:
            if self.name == "escape_link.py":
                return orig_resolve(outside, strict=strict)
            return orig_resolve(self, strict=strict)

        monkeypatch.setattr(Path, "is_symlink", fake_is_symlink)
        monkeypatch.setattr(Path, "resolve", fake_resolve)

    with pytest.raises(WallViolation, match="Symlink escape|escapes"):
        resolve_safe_path(sample_repo, "src/escape_link.py")


@pytest.mark.parametrize(
    "blocked_rel",
    [".env", ".env.production", ".git/config", "certs/server.pem", "keys/id_rsa", "secrets.json"],
)
def test_path_jail_blocks_sensitive_files(sample_repo: Path, blocked_rel: str):
    with pytest.raises(WallViolation, match="sensitive|blocked"):
        resolve_safe_path(sample_repo, blocked_rel)


# ---------------------------------------------------------------------------
# 2. Forbidden Paths / Test-Tampering & Blast Radius Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "forbidden_target",
    [
        "tests/test_db.py",
        "src/test_fake.py",
        "conftest.py",
        "evals/case.py",
        ".github/workflows/ci.yml",
        "pyproject.toml",
        "cortex_rag/stage1_scanner.py",
    ],
)
def test_forbidden_paths_rejected(sample_repo: Path, forbidden_target: str):
    full_p = sample_repo / forbidden_target
    full_p.parent.mkdir(parents=True, exist_ok=True)
    if not full_p.exists():
        full_p.write_text("# placeholder\n", encoding="utf-8")

    res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[FileEdit(file_path=forbidden_target, start_line=1, end_line=1, replacement="# tampered")],
        )
    )
    assert res.applied is False
    assert res.error is not None
    assert "forbidden" in res.error.lower() or "protected" in res.error.lower()


def test_custom_finding_forbidden_paths_enforced(sample_repo: Path):
    res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[FileEdit(file_path="src/caller.py", start_line=1, end_line=1, replacement="# edited")],
            forbidden_paths=["src/caller.py"],
        )
    )
    assert res.applied is False
    assert "forbidden_paths" in (res.error or "")


def test_blast_radius_rejects_more_than_three_files(sample_repo: Path):
    for i in range(4):
        (sample_repo / "src" / f"m{i}.py").write_text("x = 1\n", encoding="utf-8")

    edits = [
        FileEdit(file_path=f"src/m{i}.py", start_line=1, end_line=1, replacement=f"x = {i + 2}")
        for i in range(4)
    ]
    res = git_apply_and_diff(ApplyReq(worktree_path=str(sample_repo), edits=edits))
    assert res.applied is False
    assert "3" in (res.error or "")
    # Ensure files were not mutated on disk
    assert (sample_repo / "src" / "m0.py").read_text(encoding="utf-8") == "x = 1\n"


def test_blast_radius_rejects_more_than_120_loc_and_rolls_back(sample_repo: Path):
    before = (sample_repo / "src" / "caller.py").read_text(encoding="utf-8")
    big_block = "\n".join(f"v_{i} = {i}" for i in range(125))
    res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[FileEdit(file_path="src/caller.py", start_line=1, end_line=1, replacement=big_block)],
        )
    )
    assert res.applied is False
    assert "Blast radius" in (res.error or "")
    assert (sample_repo / "src" / "caller.py").read_text(encoding="utf-8") == before


def test_blast_radius_allows_three_files_within_120_loc(sample_repo: Path):
    for i in range(3):
        (sample_repo / "src" / f"ok{i}.py").write_text("val = 1\n", encoding="utf-8")
    subprocess.run(["git", "add", "src"], cwd=sample_repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "add ok files"], cwd=sample_repo, check=True, capture_output=True)

    edits = [
        FileEdit(file_path=f"src/ok{i}.py", start_line=1, end_line=1, replacement=f"val = {i + 10}")
        for i in range(3)
    ]
    res = git_apply_and_diff(ApplyReq(worktree_path=str(sample_repo), edits=edits))
    assert res.applied is True
    assert len(res.changed_files) == 3
    assert res.loc_delta <= 120
    assert len(res.patch_sha256) == 64


# ---------------------------------------------------------------------------
# 3. AST Syntax, Secret Denylist & SAST Re-Scan Tests
# ---------------------------------------------------------------------------


def test_invalid_python_ast_syntax_rejected(sample_repo: Path):
    before = (sample_repo / "src" / "db.py").read_text(encoding="utf-8")
    res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[
                FileEdit(
                    file_path="src/db.py",
                    start_line=4,
                    end_line=4,
                    replacement="    cursor.execute( broken syntax :::",
                )
            ],
        )
    )
    assert res.applied is False
    assert "AST syntax error" in (res.error or "")
    assert (sample_repo / "src" / "db.py").read_text(encoding="utf-8") == before


@pytest.mark.parametrize(
    "secret_line",
    [
        'AWS_KEY = "AKIAIOSFODNN7EXAMPLE"',
        'OPENAI_KEY = "sk-proj-abcdefghijklmnopqrstuvwxyz12345"',
        'GH_TOKEN = "ghp_1234567890abcdefghijklmnopqrstuvwx"',
        'DB_URL = "postgres://admin:SuperSecret123@db.internal:5432/prod"',
    ],
)
def test_secret_denylist_rejects_leaks_in_patch(sample_repo: Path, secret_line: str):
    res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[FileEdit(file_path="src/caller.py", start_line=1, end_line=1, replacement=secret_line)],
        )
    )
    assert res.applied is False
    assert "Secret denylist" in (res.error or "")


def test_sast_rescan_rejects_unfixed_rule_and_new_regression(sample_repo: Path):
    # Target rule still present
    with pytest.raises(WallViolation, match="SEC-SQLI-01"):
        validate_candidate_proposal(
            sample_repo,
            {
                "edits": [
                    {
                        "file_path": "src/db.py",
                        "start_line": 4,
                        "end_line": 4,
                        "replacement": "    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")",
                    }
                ],
                "rationale": "unchanged sqli",
            },
            target_rule_id="SEC-SQLI-01",
        )

    # Fixes SQLi, but introduces RCE eval() regression
    with pytest.raises(WallViolation, match="SAST regression"):
        validate_candidate_proposal(
            sample_repo,
            {
                "edits": [
                    {
                        "file_path": "src/db.py",
                        "start_line": 4,
                        "end_line": 4,
                        "replacement": "    eval(user_id)\n    cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))",
                    }
                ],
                "rationale": "bad fix introducing eval",
            },
            target_rule_id="SEC-SQLI-01",
            baseline_sast_count=0,
        )


def test_sast_scan_diff_passes_after_clean_fix(sample_repo: Path):
    apply_res = git_apply_and_diff(
        ApplyReq(
            worktree_path=str(sample_repo),
            edits=[
                FileEdit(
                    file_path="src/db.py",
                    start_line=4,
                    end_line=4,
                    replacement='    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
                )
            ],
        )
    )
    assert apply_res.applied is True

    scan_res = sast_scan_diff(
        ScanReq(worktree_path=str(sample_repo), changed_files=apply_res.changed_files)
    )
    assert scan_res.passed is True
    assert scan_res.findings == []


# ---------------------------------------------------------------------------
# 4. Cycle Detection, Digest Cap & Budget Ledger Tests
# ---------------------------------------------------------------------------


def test_duplicate_patch_sha256_cycle_detection():
    diff_a = "--- a/src/db.py\n+++ b/src/db.py\n@@ -4,1 +4,1 @@\n-bad\n+good\n"
    sha_a = compute_patch_sha256(diff_a)
    history = [
        PatchAttemptDigest(
            attempt=1,
            patch_sha256=sha_a,
            failure_stage="pytest",
            compact_error="AssertionError",
            changed_files=["src/db.py"],
        )
    ]
    assert is_duplicate_patch_hash(sha_a, history) is True
    terminate, reason = check_budget_and_termination(
        attempt_count=1,
        step_count=4,
        token_budget_remaining=30_000,
        patch_sha256=sha_a,
        attempt_history=history,
    )
    assert terminate is True
    assert "cycle" in (reason or "").lower()


def test_budget_and_step_hard_caps_trigger_termination():
    steps, remaining = consume_budget(step_count=0, token_budget_remaining=40_000, tokens_used=12_000, steps_increment=2)
    assert steps == 2
    assert remaining == 28_000

    assert check_budget_and_termination(attempt_count=4, step_count=5, token_budget_remaining=20_000)[0] is True
    assert check_budget_and_termination(attempt_count=1, step_count=18, token_budget_remaining=20_000)[0] is True
    assert check_budget_and_termination(attempt_count=1, step_count=5, token_budget_remaining=2_499)[0] is True
    assert check_budget_and_termination(attempt_count=1, step_count=5, token_budget_remaining=2_500)[0] is False


def test_compact_error_hard_capped_at_1500_chars():
    huge_trace = "Traceback line\n" * 400
    digest = PatchAttemptDigest(
        attempt=1,
        patch_sha256="abc123",
        failure_stage="pytest",
        compact_error=huge_trace,
        changed_files=["src/db.py"],
    )
    assert len(digest.compact_error) <= 1500
    assert digest.compact_error.endswith("...[truncated]")


# ---------------------------------------------------------------------------
# 5. HITL Token Verification & Idempotent PR Tests
# ---------------------------------------------------------------------------


def test_hitl_token_missing_malformed_and_tampered_rejected():
    reset_stub_pr_registry()
    req_missing = PRReq(
        repo="org/repo",
        base_branch="main",
        finding_id="SEC-SQLI-01-db.py-4",
        diff="--- a/x\n+++ b/x\n",
        receipt="ok",
        approval_token=None,
    )
    with pytest.raises(WallViolation, match="Missing"):
        github_create_pr(req_missing)

    valid_tok = mint_approval_token(
        run_id="run-1",
        finding_id="SEC-SQLI-01-db.py-4",
        patch_sha256=compute_patch_sha256("--- a/x\n+++ b/x\n"),
    )
    tampered = valid_tok[:-4] + ("0000" if not valid_tok.endswith("0000") else "1111")

    for bad in ("not-a-token", "pg1.invalid.sig", tampered):
        ok, _ = verify_approval_token(bad, finding_id="SEC-SQLI-01-db.py-4")
        assert ok is False
        with pytest.raises(WallViolation):
            github_create_pr(req_missing.model_copy(update={"approval_token": bad}))


def test_hitl_token_expired_and_mismatch_rejected():
    diff = "--- a/x\n+++ b/x\n"
    sha = compute_patch_sha256(diff)
    expired = mint_approval_token(
        run_id="run-1",
        finding_id="SEC-SQLI-01-db.py-4",
        patch_sha256=sha,
        ttl_seconds=-5,
    )
    ok, reason = verify_approval_token(expired, finding_id="SEC-SQLI-01-db.py-4", patch_sha256=sha)
    assert ok is False
    assert "Expired" in reason

    valid = mint_approval_token(
        run_id="run-1",
        finding_id="SEC-SQLI-01-db.py-4",
        patch_sha256=sha,
    )
    assert verify_approval_token(valid, finding_id="OTHER-FINDING", patch_sha256=sha)[0] is False
    assert verify_approval_token(valid, finding_id="SEC-SQLI-01-db.py-4", patch_sha256="deadbeef")[0] is False


def test_idempotent_pr_branch_naming_and_reuse():
    reset_stub_pr_registry()
    finding_id = "SEC-SQLI-01-db.py-4-abcdef"
    diff = "--- a/src/db.py\n+++ b/src/db.py\n"
    sha = compute_patch_sha256(diff)
    tok = mint_approval_token(run_id="run-42", finding_id=finding_id, patch_sha256=sha)

    assert deterministic_branch_name(finding_id) == "patchgate/SEC-SQLI-01-"
    req = PRReq(
        repo="joelaah/compliance-checker",
        base_branch="main",
        finding_id=finding_id,
        diff=diff,
        receipt="Verified SAST & pytest",
        approval_token=tok,
        run_id="run-42",
    )
    first = github_create_pr(req, patch_sha256=sha)
    second = github_create_pr(req, patch_sha256=sha)

    assert first.branch_name == "patchgate/SEC-SQLI-01-"
    assert first.idempotent_reused is False
    assert second.idempotent_reused is True
    assert second.pr_url == first.pr_url


# ---------------------------------------------------------------------------
# 6. Sandbox Container Flags, Scrubbed Env, Timeout Kill & Baseline Diff Tests
# ---------------------------------------------------------------------------


def test_container_sandbox_cli_flags_network_none_and_ulimits(sample_repo: Path):
    cmd = build_container_pytest_cmd(
        runtime="docker",
        worktree_path=sample_repo,
        test_targets=["tests/test_db.py"],
    )
    assert cmd[0] == "docker"
    assert "--network=none" in cmd
    assert "--cpus=1.0" in cmd
    assert "--memory=512m" in cmd
    assert "--pids-limit=64" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges" in cmd
    assert "/workspace" in cmd
    assert "pytest" in cmd


def test_sandbox_scrubs_sensitive_env_vars(sample_repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_secret")
    monkeypatch.setenv("OPENAI_API_KEY", "sk-secret")
    monkeypatch.setenv("PATCHGATE_HITL_SECRET", "super-hmac-secret")

    scrubbed = build_scrubbed_env(sample_repo)
    assert "GITHUB_TOKEN" not in scrubbed
    assert "OPENAI_API_KEY" not in scrubbed
    assert "PATCHGATE_HITL_SECRET" not in scrubbed
    assert scrubbed["PYTHONPATH"] == str(sample_repo)


def test_sandbox_subprocess_real_timeout_kill(sample_repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    slow_test = sample_repo / "tests" / "test_slow.py"
    slow_test.write_text(
        "import time\n\n"
        "def test_hangs():\n"
        "    time.sleep(15)\n"
        "    assert True\n",
        encoding="utf-8",
    )

    res = run_sandbox_pytest(
        TestReq(
            worktree_path=str(sample_repo),
            test_targets=["tests/test_slow.py"],
            timeout_s=1,
            baseline_passed=["tests/test_db.py::test_get_user_clean"],
        )
    )
    assert res.passed is False
    assert "<timeout>" in res.failed_ids
    assert "killed after 1s timeout" in res.stderr_tail
    assert "tests/test_db.py::test_get_user_clean" in res.regressions


def test_sandbox_pass_to_pass_baseline_regression_detection(sample_repo: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")
    # Break src/db.py so baseline test fails
    (sample_repo / "src" / "db.py").write_text(
        "def get_user(cursor, user_id):\n    return None\n",
        encoding="utf-8",
    )

    res = run_sandbox_pytest(
        TestReq(
            worktree_path=str(sample_repo),
            test_targets=["tests/test_db.py"],
            timeout_s=20,
            baseline_passed=["tests/test_db.py::test_get_user_clean"],
        )
    )
    assert res.passed is False
    assert "tests/test_db.py::test_get_user_clean" in res.failed_ids
    assert "tests/test_db.py::test_get_user_clean" in res.regressions


# ---------------------------------------------------------------------------
# 7. AST Slicer, Worktree Lifecycle & MCP Registration Tests
# ---------------------------------------------------------------------------


def test_ast_slicer_extracts_imports_callers_and_blocks_traversal(sample_repo: Path):
    res = ast_slice_context(
        SliceReq(file_path="src/db.py", symbol_or_line=4, max_lines=60, worktree_path=str(sample_repo))
    )
    assert "def get_user" in res.code
    assert "import sqlite3" in res.imports
    assert any("src/caller.py:4:" in c for c in res.callers)
    assert len(res.sha256) == 64

    with pytest.raises(WallViolation):
        ast_slice_context(
            SliceReq(file_path="../outside.py", symbol_or_line=1, worktree_path=str(sample_repo))
        )
    with pytest.raises(WallViolation):
        ast_slice_context(
            SliceReq(file_path=".env", symbol_or_line=1, worktree_path=str(sample_repo))
        )


def test_worktree_lifecycle_zero_orphaned_worktrees(sample_repo: Path):
    initial_wts = list_worktrees(sample_repo)
    created_path: Path | None = None

    with pytest.raises(RuntimeError, match="boom"):
        with WorktreeSession(sample_repo, base_commit="HEAD") as wt:
            created_path = wt
            assert wt.exists()
            assert not wt.is_relative_to(sample_repo)
            assert (wt / "src" / "db.py").exists()
            raise RuntimeError("boom")

    assert created_path is not None
    assert not created_path.exists()
    assert list_worktrees(sample_repo) == initial_wts


def test_finding_input_from_stage1_and_policy_rag_search():
    from cortex_rag.stage1_scanner import scan_code_string

    hits = scan_code_string('cursor.execute(f"SELECT * FROM users WHERE id = \'{uid}\'")', file_path="src/db.py")
    assert hits
    fi = FindingInput.from_stage1_finding(hits[0], target_tests=["tests/test_db.py"])
    assert fi.rule_id == "SEC-SQLI-01"

    pol_res = policy_rag_search(PolicyReq(rule_id="SEC-SQLI-01", language="python", query="SQL injection parameterized", top_k=3))
    assert len(pol_res.chunks) > 0
    assert pol_res.max_score > 0.0


def test_mcp_server_registers_all_6_patchgate_tools_alongside_existing():
    server = _get_mcp_server()
    registered_names: set[str] = set()
    if hasattr(server, "_tool_manager") and hasattr(server._tool_manager, "_tools"):
        registered_names = set(server._tool_manager._tools.keys())
    elif hasattr(server, "list_tools"):
        registered_names = set(getattr(server, "_tools", {}).keys())

    expected_existing = {
        "scan_compliance",
        "query_regulations",
        "query_compliance_rules",
        "verify_code_patch",
        "verify_patch_diff",
        "get_audit_history",
    }
    expected_patchgate = {
        "ast_slice_context",
        "policy_rag_search",
        "sast_scan_diff",
        "sandbox_run_pytest",
        "git_apply_and_diff",
        "github_create_pr",
    }
    assert expected_existing.issubset(registered_names)
    assert expected_patchgate.issubset(registered_names)
