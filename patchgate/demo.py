"""Self-contained reproducible PatchGate end-to-end HITL & idempotent PR demo."""

from __future__ import annotations

import argparse
import os
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Optional

import httpx

from cortex_rag.stage1_scanner import scan_file
from patchgate.graph import (
    PatchGateDependencies,
    resume_patchgate_run,
    start_patchgate_run,
)
from patchgate.llm_cascade import ProviderError
from patchgate.pr_publisher import github_create_pr, reset_stub_pr_registry
from patchgate.receipt import build_pr_verification_receipt
from patchgate.schemas import FindingInput, PRReq
from patchgate.wall import mint_approval_token
from patchgate.worktree import _rmtree_windows_safe, list_worktrees


def _offline_template_provider(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
    """Trigger Tier 3 deterministic micro-fix templates offline with zero external keys."""
    raise ProviderError(provider, "Offline demo mode: falling back to Tier 3 deterministic template")


def _seed_demo_repo(repo_dir: Path) -> None:
    (repo_dir / "src").mkdir(parents=True, exist_ok=True)
    (repo_dir / "tests").mkdir(parents=True, exist_ok=True)

    (repo_dir / "src" / "db.py").write_text(
        "import sqlite3\n\n"
        "def get_user(cursor, user_id):\n"
        "    cursor.execute(f\"SELECT * FROM users WHERE id = '{user_id}'\")\n"
        "    return cursor.fetchone()\n",
        encoding="utf-8",
    )
    (repo_dir / "tests" / "test_db.py").write_text(
        "import sqlite3\n"
        "from src.db import get_user\n\n"
        "def _seed():\n"
        "    conn = sqlite3.connect(':memory:')\n"
        "    conn.execute('CREATE TABLE users (id TEXT, name TEXT)')\n"
        "    conn.execute(\"INSERT INTO users VALUES ('1', 'Alice')\")\n"
        "    return conn.cursor()\n\n"
        "def test_get_user_valid():\n"
        "    assert get_user(_seed(), '1') == ('1', 'Alice')\n\n"
        "def test_get_user_blocks_sqli():\n"
        "    assert get_user(_seed(), \"' OR '1'='1\") is None\n",
        encoding="utf-8",
    )

    subprocess.run(["git", "init", "-b", "main"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "demo@patchgate.local"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "PatchGate Demo"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "add", "src", "tests"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "seed sqli vulnerability"], cwd=repo_dir, check=True, capture_output=True)


def run_demo(
    *,
    live_github: bool = False,
    http_client: Optional[httpx.Client] = None,
    verbose: bool = True,
) -> dict[str, Any]:
    """Execute end-to-end PatchGate demo: seed SAST -> HITL pause -> approve -> idempotent PR."""
    prev_sandbox = os.environ.get("PATCHGATE_SANDBOX_MODE")
    os.environ["PATCHGATE_SANDBOX_MODE"] = "subprocess"
    if not live_github:
        reset_stub_pr_registry()

    repo_slug = os.environ.get("GITHUB_REPOSITORY", "joelaah/compliance-checker")

    with tempfile.TemporaryDirectory(prefix="patchgate_demo_", ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        repo_dir = tmp_root / "demo_repo"
        ckpt_db = tmp_root / "demo_checkpoints.sqlite"
        _seed_demo_repo(repo_dir)

        try:
            # 1. Detect real ComplianceShield Stage 1 SAST finding
            findings = scan_file(repo_dir / "src" / "db.py")
            if not findings:
                raise RuntimeError("Expected Stage 1 SAST finding in demo repo.")
            st1 = findings[0]
            st1_rel = st1.model_copy(update={"file_path": "src/db.py"})
            finding_input = FindingInput.from_stage1_finding(
                st1_rel,
                target_tests=["tests/test_db.py"],
                forbidden_paths=["tests/*", "conftest.py"],
            )

            deps = PatchGateDependencies(
                provider_call=_offline_template_provider,
                allow_tier3_templates=True,
                sandbox_timeout_s=45,
            )

            # 2. Run 10-node graph up to HITL interrupt
            run_id = f"demo-{finding_input.finding_id[:16]}"
            paused = start_patchgate_run(
                finding_payload=finding_input.model_dump(),
                repo_root=repo_dir,
                checkpoint_db=ckpt_db,
                run_id=run_id,
                deps=deps,
                repo_slug=repo_slug,
                base_branch="main",
            )
            if paused.get("status") != "awaiting_hitl":
                raise RuntimeError(
                    f"Expected awaiting_hitl, got {paused.get('status')}: {paused.get('escalation_reason')}"
                )

            bundle = paused["review_bundle"]
            receipt = build_pr_verification_receipt(
                run_id=run_id,
                finding_id=finding_input.finding_id,
                rule_id=finding_input.rule_id,
                severity=finding_input.severity,
                changed_files=bundle["changed_files"],
                loc_delta=bundle["loc_delta"],
                patch_sha256=bundle["patch_sha256"],
                sast_delta=bundle["sast_delta"],
                pytest_report=bundle["pytest_report"],
                token_ledger=bundle["token_ledger"],
                rationale=bundle["rationale"],
                fail_to_pass_tests=["tests/test_db.py::test_get_user_blocks_sqli"],
                pass_to_pass_tests=["tests/test_db.py::test_get_user_valid"],
            )

            if verbose:
                print("=== [1] HITL Interrupt Reached ===")
                print(f"Run ID: {run_id} | Status: {paused['status']} | Patch SHA: {bundle['patch_sha256'][:12]}")
                print("\n=== [2] Verification Receipt ===")
                print(receipt)

            # 3. Mint verified approval_token and resume -> publish_pr
            approval_token = mint_approval_token(
                run_id=run_id,
                finding_id=finding_input.finding_id,
                patch_sha256=bundle["patch_sha256"],
            )

            prev_live = os.environ.get("PATCHGATE_LIVE_GITHUB")
            if live_github:
                os.environ["PATCHGATE_LIVE_GITHUB"] = "1"
            try:
                published = resume_patchgate_run(
                    run_id,
                    approved=True,
                    approval_token=approval_token,
                    checkpoint_db=ckpt_db,
                    deps=deps,
                )
            finally:
                if prev_live is None:
                    os.environ.pop("PATCHGATE_LIVE_GITHUB", None)
                else:
                    os.environ["PATCHGATE_LIVE_GITHUB"] = prev_live

            if published.get("status") != "published":
                raise RuntimeError(
                    f"Expected published, got {published.get('status')}: {published.get('escalation_reason')}"
                )

            pr_first = published["pr_result"]
            # 4. Demonstrate idempotency on second publish attempt
            pr_second = github_create_pr(
                PRReq(
                    repo=repo_slug,
                    base_branch="main",
                    finding_id=finding_input.finding_id,
                    diff=bundle["unified_diff"],
                    receipt=receipt,
                    approval_token=approval_token,
                    run_id=run_id,
                ),
                patch_sha256=bundle["patch_sha256"],
                dry_run=not live_github,
                http_client=http_client,
            ).model_dump()

            orphaned_worktrees = len(list_worktrees(repo_dir)) - 1
            if verbose:
                print("\n=== [3] PR Published & Idempotency Verified ===")
                print(f"First call : {pr_first}")
                print(f"Second call: {pr_second}")
                print(f"Orphaned worktrees: {orphaned_worktrees}")

            return {
                "run_id": run_id,
                "finding_id": finding_input.finding_id,
                "paused_status": paused["status"],
                "final_status": published["status"],
                "receipt": receipt,
                "pr_first": pr_first,
                "pr_second": pr_second,
                "orphaned_worktrees": orphaned_worktrees,
            }
        finally:
            _rmtree_windows_safe(repo_dir)
            if prev_sandbox is None:
                os.environ.pop("PATCHGATE_SANDBOX_MODE", None)
            else:
                os.environ["PATCHGATE_SANDBOX_MODE"] = prev_sandbox


def main() -> None:
    """CLI entrypoint for `patchgate-demo` / `python -m patchgate.demo`."""
    parser = argparse.ArgumentParser(description="Run PatchGate end-to-end HITL & PR demo.")
    parser.add_argument(
        "--live-github",
        action="store_true",
        help="Publish a live GitHub PR using GITHUB_TOKEN and GITHUB_REPOSITORY.",
    )
    args = parser.parse_args()
    run_demo(live_github=args.live_github, verbose=True)


if __name__ == "__main__":
    main()
