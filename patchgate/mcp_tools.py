"""Typed MCP tool implementations and registration for PatchGate on ComplianceShield's MCP server."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Optional

from cortex_rag.config import settings
from cortex_rag.hybrid_indexer import HybridIndexer
from patchgate.ast_slicer import ast_slice_context
from patchgate.policy_rag import retrieve_policy_with_corrective_gate
from patchgate.pr_publisher import github_create_pr
from patchgate.sandbox import run_sandbox_pytest
from patchgate.schemas import (
    ApplyReq,
    ApplyRes,
    FileEdit,
    PolicyReq,
    PolicyRes,
    PRReq,
    PRRes,
    ScanReq,
    ScanRes,
    SliceReq,
    SliceRes,
    TestReq,
    TestRes,
)
from patchgate.wall import run_sast_wall_scan
from patchgate.worktree import git_apply_and_diff


def policy_rag_search(
    req: PolicyReq,
    indexer: Optional[HybridIndexer] = None,
) -> PolicyRes:
    """Query ComplianceShield's HybridIndexer + Cohere Rerank with corrective query bounds."""
    res = retrieve_policy_with_corrective_gate(
        rule_id=req.rule_id,
        language=req.language,
        query=req.query,
        top_k=req.top_k,
        indexer=indexer,
    )
    return PolicyRes(chunks=res.chunks, max_score=res.max_score)


def sast_scan_diff(req: ScanReq) -> ScanRes:
    """Run ComplianceShield's deterministic Stage 1 SAST engine on changed worktree files."""
    passed, findings = run_sast_wall_scan(
        req.worktree_path,
        req.changed_files,
        rule_ids=req.rule_ids or None,
    )
    return ScanRes(passed=passed, findings=findings)


def register_patchgate_tools(
    mcp: Any,
    indexer: Optional[HybridIndexer] = None,
    default_worktree: Optional[str | Path] = None,
) -> None:
    """Register the 6 typed PatchGate MCP tools onto an existing FastMCP/MCPServer instance."""
    shared_indexer = indexer or HybridIndexer()
    if not shared_indexer.fallback.policy_docs:
        shared_indexer.index_policies()
    fallback_root = str(default_worktree or settings.workspace_root)

    @mcp.tool(name="ast_slice_context")
    def tool_ast_slice_context(
        file_path: str,
        symbol_or_line: str | int,
        max_lines: int = 120,
        worktree_path: Optional[str] = None,
    ) -> dict[str, Any]:
        """Read-only bounded AST slice, imports, and callers within the worktree jail."""
        req = SliceReq(
            file_path=file_path,
            symbol_or_line=symbol_or_line,
            max_lines=max_lines,
            worktree_path=worktree_path or fallback_root,
        )
        res: SliceRes = ast_slice_context(req, default_worktree=fallback_root)
        return res.model_dump()

    @mcp.tool(name="policy_rag_search")
    def tool_policy_rag_search(
        rule_id: str,
        language: str = "python",
        query: str = "",
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Read-only policy search over ComplianceShield's LanceDB/pgvector index."""
        req = PolicyReq(
            rule_id=rule_id,
            language=language,
            query=query or rule_id,
            top_k=top_k,
        )
        res: PolicyRes = policy_rag_search(req, indexer=shared_indexer)
        return res.model_dump()

    @mcp.tool(name="sast_scan_diff")
    def tool_sast_scan_diff(
        worktree_path: str,
        changed_files: list[str],
        rule_ids: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Read-only deterministic ComplianceShield SAST re-scan of changed worktree files."""
        req = ScanReq(
            worktree_path=worktree_path,
            changed_files=changed_files,
            rule_ids=rule_ids or [],
        )
        res: ScanRes = sast_scan_diff(req)
        return res.model_dump()

    @mcp.tool(name="sandbox_run_pytest")
    def tool_sandbox_run_pytest(
        worktree_path: str,
        test_targets: list[str],
        timeout_s: int = 45,
        baseline_passed: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Execute isolated pytest in an ephemeral worktree with pass-to-pass baseline diffing."""
        req = TestReq(
            worktree_path=worktree_path,
            test_targets=test_targets,
            timeout_s=timeout_s,
            baseline_passed=baseline_passed or [],
        )
        res: TestRes = run_sandbox_pytest(req)
        return res.model_dump()

    @mcp.tool(name="git_apply_and_diff")
    def tool_git_apply_and_diff(
        worktree_path: str,
        edits: list[dict[str, Any]],
        forbidden_paths: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        """Apply bounded, AST-validated edits inside an ephemeral worktree and return unified diff."""
        req = ApplyReq(
            worktree_path=worktree_path,
            edits=[FileEdit.model_validate(e) for e in edits],
            forbidden_paths=forbidden_paths or [],
        )
        res: ApplyRes = git_apply_and_diff(req)
        return res.model_dump()

    @mcp.tool(name="github_create_pr")
    def tool_github_create_pr(
        repo: str,
        base_branch: str,
        finding_id: str,
        diff: str,
        receipt: str,
        approval_token: Optional[str] = None,
        run_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Create an idempotent PR after verifying a server-signed HITL approval_token."""
        req = PRReq(
            repo=repo,
            base_branch=base_branch,
            finding_id=finding_id,
            diff=diff,
            receipt=receipt,
            approval_token=approval_token,
            run_id=run_id,
        )
        res: PRRes = github_create_pr(req)
        return res.model_dump()
