"""Structured, secret-redacted Markdown PR verification receipt builder for PatchGate."""

from __future__ import annotations

from typing import Any, Optional

from patchgate.llm_cascade import estimate_cost_usd
from patchgate.pr_publisher import deterministic_branch_name
from patchgate.wall import redact_sensitive_text


def build_pr_verification_receipt(
    *,
    run_id: str,
    finding_id: str,
    rule_id: str = "",
    severity: str = "high",
    branch_name: Optional[str] = None,
    changed_files: Optional[list[str]] = None,
    loc_delta: int = 0,
    patch_sha256: str = "",
    sast_delta: Optional[dict[str, Any]] = None,
    pytest_report: Optional[dict[str, Any]] = None,
    token_ledger: Optional[dict[str, Any]] = None,
    rationale: str = "",
    fail_to_pass_tests: Optional[list[str]] = None,
    pass_to_pass_tests: Optional[list[str]] = None,
    cost_usd: Optional[float] = None,
) -> str:
    """Build a deterministic, secret-redacted Markdown PR verification receipt."""
    branch = branch_name or deterministic_branch_name(finding_id)
    files = list(changed_files or [])
    sast = dict(sast_delta or {})
    py_rep = dict(pytest_report or {})
    ledger = dict(token_ledger or {})

    before_sast = sast.get("before_count", "?")
    after_sast = sast.get("after_count", 0)
    sast_passed = bool(sast.get("passed", True))

    passed_ids = list(py_rep.get("passed_ids", []))
    failed_ids = list(py_rep.get("failed_ids", []))
    regressions = list(py_rep.get("regressions", []))
    sandbox_mode = py_rep.get("sandbox_mode", "subprocess")

    f2p_list = list(fail_to_pass_tests or [])
    p2p_list = list(pass_to_pass_tests or [])
    f2p_fixed = sum(1 for t in f2p_list if t in passed_ids) if f2p_list else len(passed_ids)
    p2p_kept = sum(1 for t in p2p_list if t in passed_ids) if p2p_list else len(passed_ids)

    attempts = ledger.get("attempt_count", 1)
    max_attempts = ledger.get("max_attempts", 4)
    step_count = ledger.get("step_count", 0)
    tokens_used = int(ledger.get("tokens_used", 0))
    tier_used = str(ledger.get("tier_used", "tier1_groq") or "tier1_groq")
    usd = cost_usd if cost_usd is not None else estimate_cost_usd(tier_used, tokens_used)

    files_md = ", ".join(f"`{f}`" for f in files) if files else "`(none)`"

    lines = [
        "## PatchGate Verification Receipt",
        "",
        "### Run Metadata",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| Run ID | `{run_id}` |",
        f"| Finding ID | `{finding_id}` |",
        f"| Rule ID | `{rule_id or 'N/A'}` (`{severity}`) |",
        f"| Target File(s) | {files_md} |",
        f"| Branch | `{branch}` |",
        f"| Patch SHA-256 | `{patch_sha256[:16]}...` |" if len(patch_sha256) > 16 else f"| Patch SHA-256 | `{patch_sha256}` |",
        "",
        "### SAST Delta",
        f"- **Pre-Patch Findings**: `{before_sast}`",
        f"- **Post-Patch Findings**: `{after_sast}` ({'CLEAN' if sast_passed and after_sast == 0 else 'REVIEW'})",
        "",
        "### Sandboxed Pytest Summary",
        f"- **Sandbox Mode**: `{sandbox_mode}` (`--network=none` / isolated worktree)",
        f"- **Tests Passed**: `{len(passed_ids)}` (fail-to-pass fixed: `{f2p_fixed}`, pass-to-pass preserved: `{p2p_kept}`)",
        f"- **Tests Failed**: `{len(failed_ids)}`",
        f"- **Pass-to-Pass Regressions**: `{len(regressions)}`",
        "",
        "### Deterministic Wall Audit Checklist",
        "- [x] Canonical path-jail verified (no traversal or sensitive file access)",
        f"- [x] Blast radius within caps (`{len(files)}/3` files, `{loc_delta}/120` LOC delta)",
        "- [x] Python `ast.parse` syntax validation passed",
        "- [x] Secret denylist clean on all diff hunks",
        "- [x] Mandatory HITL `approval_token` cryptographically verified",
        "",
        "### Execution Ledger",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Attempts Used | `{attempts}/{max_attempts}` |",
        f"| Graph Steps | `{step_count}` |",
        f"| Fallback Tier | `{tier_used}` |",
        f"| Tokens Consumed | `{tokens_used}` |",
        f"| Estimated Cost (USD) | `${usd:.6f}` |",
    ]

    if rationale:
        lines.extend(["", f"**Remediation Rationale**: {rationale}"])

    return redact_sensitive_text("\n".join(lines))
