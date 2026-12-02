"""Idempotent GitHub PR publisher gated by mandatory HITL approval_token verification."""

from __future__ import annotations

import os
import re
from typing import Optional

import httpx

from cortex_rag.github_pr_bot import GitHubPRBot
from patchgate.schemas import PRReq, PRRes
from patchgate.wall import (
    WallViolation,
    compute_patch_sha256,
    redact_sensitive_text,
    verify_approval_token,
)

# Local idempotency registry for stub/offline verification: (repo, branch_name) -> PRRes
_STUB_PR_REGISTRY: dict[tuple[str, str], PRRes] = {}


def deterministic_branch_name(finding_id: str) -> str:
    """Build deterministic idempotent branch name `patchgate/<finding_id[:12]>`."""
    raw_prefix = finding_id[:12]
    safe_prefix = re.sub(r"[^A-Za-z0-9._-]", "-", raw_prefix).strip(".").rstrip("-/")
    if not safe_prefix:
        safe_prefix = "finding"
    return f"patchgate/{safe_prefix}"


def reset_stub_pr_registry() -> None:
    """Clear the local stub PR registry (test helper)."""
    _STUB_PR_REGISTRY.clear()


def github_create_pr(
    req: PRReq,
    *,
    patch_sha256: Optional[str] = None,
    secret: Optional[str] = None,
    registry: Optional[dict[tuple[str, str], PRRes]] = None,
    dry_run: Optional[bool] = None,
    github_token: Optional[str] = None,
    http_client: Optional[httpx.Client] = None,
) -> PRRes:
    """Publish or idempotently reuse a PR after mandatory HITL approval_token verification.

    Strictly verifies `approval_token` BEFORE any network call or GitHub API client setup.
    """
    expected_sha = patch_sha256 if patch_sha256 is not None else compute_patch_sha256(req.diff)
    ok, reason = verify_approval_token(
        req.approval_token,
        finding_id=req.finding_id,
        patch_sha256=expected_sha,
        run_id=req.run_id,
        secret=secret,
    )
    if not ok:
        raise WallViolation(f"HITL approval_token rejected: {reason}", stage="wall")

    branch_name = deterministic_branch_name(req.finding_id)
    token = github_token or os.environ.get("GITHUB_TOKEN")

    use_live = (
        http_client is not None
        or (dry_run is False)
        or (dry_run is None and os.environ.get("PATCHGATE_LIVE_GITHUB") == "1" and bool(token))
    )

    if use_live:
        if not token:
            raise RuntimeError("Missing GITHUB_TOKEN for live GitHub PR creation.")
        safe_receipt = redact_sensitive_text(req.receipt).replace(token, "[REDACTED]")
        bot = GitHubPRBot(token=token, repo=req.repo)
        title = f"PatchGate: remediate {req.finding_id}"
        try:
            res_dict = bot.create_idempotent_pr(
                repo=req.repo,
                base_branch=req.base_branch,
                branch_name=branch_name,
                title=title,
                body=safe_receipt,
                diff_text=req.diff,
                http_client=http_client,
            )
        except Exception as exc:
            msg = redact_sensitive_text(str(exc)).replace(token, "[REDACTED]")
            raise RuntimeError(msg) from None

        return PRRes(
            pr_url=str(res_dict["pr_url"]),
            branch_name=str(res_dict["branch_name"]),
            idempotent_reused=bool(res_dict["idempotent_reused"]),
        )

    store = registry if registry is not None else _STUB_PR_REGISTRY
    key = (req.repo, branch_name)
    if key in store:
        existing = store[key]
        return PRRes(
            pr_url=existing.pr_url,
            branch_name=existing.branch_name,
            idempotent_reused=True,
        )

    pr_number = len(store) + 1
    created = PRRes(
        pr_url=f"https://github.com/{req.repo}/pull/{pr_number}",
        branch_name=branch_name,
        idempotent_reused=False,
    )
    store[key] = created
    return created
