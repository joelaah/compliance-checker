"""10-node bounded LangGraph StateGraph for PatchGate with persistent SQLite checkpointing."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Iterator, Optional

from langgraph.checkpoint.serde.jsonplus import JsonPlusSerializer
from langgraph.checkpoint.sqlite import SqliteSaver
from langgraph.graph import END, StateGraph
from langgraph.types import Command, interrupt

from cortex_rag.hybrid_indexer import HybridIndexer
from patchgate.ast_slicer import ast_slice_context
from patchgate.llm_cascade import ProviderCallFn, synthesize_with_cascade
from patchgate.policy_rag import retrieve_policy_with_corrective_gate
from patchgate.pr_publisher import deterministic_branch_name, github_create_pr
from patchgate.receipt import build_pr_verification_receipt
from patchgate.sandbox import run_sandbox_pytest
from patchgate.schemas import (
    DEFAULT_MAX_ATTEMPTS,
    HARD_TOKEN_BUDGET,
    ApplyReq,
    FindingInput,
    PatchAttemptDigest,
    PatchGateState,
    PatchProposal,
    PRReq,
    ReviewBundle,
    ScanReq,
    SliceReq,
    TestReq,
)
from patchgate.mcp_tools import sast_scan_diff
from patchgate.wall import (
    WallViolation,
    check_budget_and_termination,
    compute_patch_sha256,
    consume_budget,
    is_duplicate_patch_hash,
    redact_sensitive_text,
    resolve_safe_path,
    run_sast_wall_scan,
    validate_candidate_proposal,
    verify_approval_token,
)
from patchgate.worktree import create_worktree, git_apply_and_diff, remove_worktree

GRAPH_NODE_NAMES: tuple[str, ...] = (
    "ingest_and_baseline",
    "retrieve_policy_context",
    "inspect_code_slice",
    "synthesize_patch",
    "deterministic_wall_check",
    "sandbox_verify",
    "route_failure",
    "hitl_approval_gate",
    "publish_pr",
    "terminal_escalate",
)


@dataclass
class PatchGateDependencies:
    """Injectable runtime dependencies for deterministic evaluation and live execution."""

    indexer: Optional[HybridIndexer] = None
    provider_call: Optional[ProviderCallFn] = None
    reformulate_fn: Optional[Callable[[str, str, str], str]] = None
    cohere_api_key: Optional[str] = None
    allow_tier3_templates: bool = True
    sandbox_timeout_s: int = 45


def default_checkpoint_db_path() -> Path:
    env_path = os.environ.get("PATCHGATE_CHECKPOINT_DB")
    if env_path:
        return Path(env_path)
    if os.name == "nt":
        return Path(tempfile.gettempdir()) / "patchgate_checkpoints.sqlite"
    return Path("/tmp/patchgate_checkpoints.sqlite")


@contextmanager
def open_sqlite_checkpointer(db_path: str | Path) -> Iterator[SqliteSaver]:
    """Open a SqliteSaver whose underlying sqlite3 connection closes deterministically on exit."""
    path_str = str(db_path)
    if path_str != ":memory:":
        Path(path_str).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path_str, check_same_thread=False)
    serde = JsonPlusSerializer(
        allowed_msgpack_modules=[
            ("patchgate.schemas", "PatchAttemptDigest"),
            ("patchgate.schemas", "ReviewBundle"),
        ]
    )
    saver = SqliteSaver(conn, serde=serde)
    saver.setup()
    try:
        yield saver
    finally:
        conn.close()


def _reset_worktree_files(worktree_path: Path) -> None:
    subprocess.run(
        ["git", "-C", str(worktree_path), "checkout", "--", "."],
        capture_output=True,
        text=True,
        check=False,
    )
    subprocess.run(
        ["git", "-C", str(worktree_path), "clean", "-fd"],
        capture_output=True,
        text=True,
        check=False,
    )


def _build_review_bundle(state: PatchGateState, status: str = "awaiting_hitl") -> ReviewBundle:
    proposal_dict = state.get("candidate_proposal") or {}
    finding_dict = state.get("finding_payload") or {}
    raw_engine = str(finding_dict.get("engine", "regex"))
    engine_val = raw_engine if raw_engine in {"ast", "regex", "regex_fallback"} else "regex"
    step_count = int(state.get("step_count", 0))
    attempt_count = int(state.get("attempt_count", 0))
    remaining = int(state.get("token_budget_remaining", HARD_TOKEN_BUDGET))
    return ReviewBundle(
        run_id=state["run_id"],
        finding_id=state["finding_id"],
        status=status,  # type: ignore[arg-type]
        engine=engine_val,  # type: ignore[arg-type]
        unified_diff=state.get("unified_diff", ""),
        patch_sha256=state.get("patch_sha256", ""),
        changed_files=list(state.get("changed_files", [])),
        loc_delta=int(state.get("loc_delta", 0)),
        sast_delta=dict(state.get("sast_delta", {})),
        pytest_report=dict(state.get("pytest_report", {})),
        token_ledger={
            "attempt_count": attempt_count,
            "max_attempts": int(state.get("max_attempts", DEFAULT_MAX_ATTEMPTS)),
            "step_count": step_count,
            "token_budget_remaining": remaining,
            "tokens_used": HARD_TOKEN_BUDGET - remaining,
            "tier_used": state.get("last_tier_used", ""),
        },
        rationale=str(proposal_dict.get("rationale", "")),
    )


def _format_verification_receipt(
    bundle: ReviewBundle,
    finding_payload: Optional[dict[str, Any]] = None,
) -> str:
    fp = finding_payload or {}
    return build_pr_verification_receipt(
        run_id=bundle.run_id,
        finding_id=bundle.finding_id,
        rule_id=str(fp.get("rule_id", "")),
        severity=str(fp.get("severity", "high")),
        branch_name=deterministic_branch_name(bundle.finding_id),
        changed_files=bundle.changed_files,
        loc_delta=bundle.loc_delta,
        patch_sha256=bundle.patch_sha256,
        sast_delta=bundle.sast_delta,
        pytest_report=bundle.pytest_report,
        token_ledger=bundle.token_ledger,
        rationale=bundle.rationale,
    )


def build_patchgate_graph(
    *,
    checkpointer: Any,
    deps: Optional[PatchGateDependencies] = None,
):
    """Compile the 10-node PatchGate `StateGraph` with mandatory checkpointer."""
    runtime_deps = deps or PatchGateDependencies()
    shared_indexer = runtime_deps.indexer or HybridIndexer()
    if not shared_indexer.fallback.policy_docs:
        shared_indexer.index_policies()

    # ------------------------------------------------------------------
    # Node 1: ingest_and_baseline
    # ------------------------------------------------------------------
    def ingest_and_baseline(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "ingest_and_baseline"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        try:
            finding = FindingInput.model_validate(state["finding_payload"])
            repo_root = Path(state["repo_root"]).resolve()
            if not repo_root.exists() or not repo_root.is_dir():
                raise ValueError(f"Repository root does not exist: {repo_root}")
            resolve_safe_path(repo_root, finding.file_path, must_exist=True)
        except Exception as exc:
            return {
                "step_count": step_count,
                "token_budget_remaining": budget,
                "invalid_input_error": str(exc),
                "escalation_reason": f"Invalid FindingInput or repo target: {exc}",
                "status": "escalated",
                "node_trace": trace,
            }

        existing_wt = state.get("worktree_path", "")
        if existing_wt and Path(existing_wt).exists():
            wt_path = Path(existing_wt).resolve()
        else:
            wt_path = create_worktree(state["repo_root"], finding.base_commit)

        targets = list(state.get("target_tests") or finding.target_tests)
        baseline_passed: list[str] = []
        if targets:
            base_res = run_sandbox_pytest(
                TestReq(
                    worktree_path=str(wt_path),
                    test_targets=targets,
                    timeout_s=runtime_deps.sandbox_timeout_s,
                )
            )
            baseline_passed = list(base_res.passed_ids)

        _, baseline_sast = run_sast_wall_scan(wt_path, [finding.file_path])

        return {
            "worktree_path": str(wt_path),
            "finding_id": finding.finding_id,
            "finding_payload": finding.model_dump(),
            "target_tests": targets,
            "baseline_passed": baseline_passed,
            "baseline_sast_count": len(baseline_sast),
            "step_count": step_count,
            "token_budget_remaining": budget,
            "invalid_input_error": None,
            "status": "running",
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 2: retrieve_policy_context
    # ------------------------------------------------------------------
    def retrieve_policy_context(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "retrieve_policy_context"]
        finding = state["finding_payload"]
        extra_hint = ""
        if state.get("last_failure_stage") == "sast":
            extra_hint = f" {state.get('last_failure_error', '')[:120]}"

        query = f"{finding.get('rule_id', '')} {finding.get('title', '')} {finding.get('cwe', '')}{extra_hint}".strip()
        res = retrieve_policy_with_corrective_gate(
            rule_id=str(finding.get("rule_id", "")),
            language="python",
            query=query,
            top_k=5,
            indexer=shared_indexer,
            cohere_api_key=runtime_deps.cohere_api_key,
            reformulate_fn=runtime_deps.reformulate_fn,
        )
        tokens_cost = 150 if res.reformulated else 0
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=tokens_cost,
            steps_increment=1,
        )
        snippets = [
            f"[{c.policy_id}] {c.section_or_article} (score={c.score}): {c.text[:400]}"
            for c in res.chunks
        ]
        return {
            "policy_snippets": snippets,
            "policy_max_score": res.max_score,
            "policy_reformulated": res.reformulated,
            "reretrieve_policy_next": False,
            "step_count": step_count,
            "token_budget_remaining": budget,
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 3: inspect_code_slice
    # ------------------------------------------------------------------
    def inspect_code_slice(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "inspect_code_slice"]
        finding = state["finding_payload"]
        slice_res = ast_slice_context(
            SliceReq(
                file_path=finding["file_path"],
                symbol_or_line=finding.get("symbol_or_line") or finding["line"],
                max_lines=120,
                worktree_path=state["worktree_path"],
            )
        )
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        return {
            "code_slice": slice_res.code,
            "code_imports": slice_res.imports,
            "code_callers": slice_res.callers,
            "step_count": step_count,
            "token_budget_remaining": budget,
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 4: synthesize_patch
    # ------------------------------------------------------------------
    def synthesize_patch(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "synthesize_patch"]
        next_attempt = int(state.get("attempt_count", 0)) + 1

        cascade_res = synthesize_with_cascade(
            finding_payload=state["finding_payload"],
            policy_snippets=list(state.get("policy_snippets", [])),
            code_slice=state.get("code_slice", ""),
            imports=list(state.get("code_imports", [])),
            callers=list(state.get("code_callers", [])),
            attempt_history=list(state.get("attempt_history", [])),
            attempt_number=next_attempt,
            provider_call=runtime_deps.provider_call,
            allow_tier3_templates=runtime_deps.allow_tier3_templates,
        )
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=cascade_res.tokens_used,
            steps_increment=1,
        )

        if cascade_res.success and cascade_res.proposal is not None:
            return {
                "attempt_count": next_attempt,
                "step_count": step_count,
                "token_budget_remaining": budget,
                "candidate_proposal": cascade_res.proposal.model_dump(),
                "last_tier_used": cascade_res.tier_used,
                "all_providers_failed": False,
                "node_trace": trace,
            }

        fallback_hash = hashlib.sha256(
            f"tier4-fail:{next_attempt}:{cascade_res.error}".encode("utf-8")
        ).hexdigest()
        return {
            "attempt_count": next_attempt,
            "step_count": step_count,
            "token_budget_remaining": budget,
            "candidate_proposal": None,
            "last_tier_used": "tier4_escalate",
            "all_providers_failed": True,
            "last_failure_stage": "schema",
            "last_failure_error": cascade_res.error or "All LLM tiers failed.",
            "last_patch_sha256": fallback_hash,
            "last_changed_files": [state["finding_payload"].get("file_path", "")],
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 5: deterministic_wall_check
    # ------------------------------------------------------------------
    def deterministic_wall_check(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "deterministic_wall_check"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        wt_path = Path(state["worktree_path"]).resolve()
        finding = state["finding_payload"]
        proposal_dict = state.get("candidate_proposal")
        fallback_sha = hashlib.sha256(
            json.dumps(proposal_dict or {}, sort_keys=True).encode("utf-8")
        ).hexdigest()

        _reset_worktree_files(wt_path)

        try:
            if not proposal_dict:
                raise WallViolation("Missing candidate_proposal.", stage="schema")
            proposal, _ = validate_candidate_proposal(
                wt_path,
                proposal_dict,
                target_rule_id=finding.get("rule_id"),
                forbidden_paths=finding.get("forbidden_paths"),
                baseline_sast_count=state.get("baseline_sast_count"),
            )
            apply_res = git_apply_and_diff(
                ApplyReq(
                    worktree_path=str(wt_path),
                    edits=proposal.edits,
                    forbidden_paths=finding.get("forbidden_paths", []),
                )
            )
            if not apply_res.applied:
                raise WallViolation(apply_res.error or "git_apply_and_diff failed", stage="wall")

            if is_duplicate_patch_hash(apply_res.patch_sha256, state.get("attempt_history", [])):
                return {
                    "step_count": step_count,
                    "token_budget_remaining": budget,
                    "last_failure_stage": "wall",
                    "last_failure_error": f"Duplicate patch_sha256 repeated: {apply_res.patch_sha256[:12]}",
                    "last_patch_sha256": apply_res.patch_sha256,
                    "last_changed_files": apply_res.changed_files,
                    "node_trace": trace,
                }

            scan_res = sast_scan_diff(
                ScanReq(
                    worktree_path=str(wt_path),
                    changed_files=apply_res.changed_files,
                )
            )
            if not scan_res.passed:
                first_hit = scan_res.findings[0] if scan_res.findings else {}
                raise WallViolation(
                    f"SAST finding remains ({first_hit.get('rule_id', 'SAST')} line {first_hit.get('line', '?')}): {first_hit.get('title', '')}",
                    stage="sast",
                )

            return {
                "step_count": step_count,
                "token_budget_remaining": budget,
                "unified_diff": apply_res.unified_diff,
                "patch_sha256": apply_res.patch_sha256,
                "changed_files": apply_res.changed_files,
                "loc_delta": apply_res.loc_delta,
                "sast_delta": {
                    "passed": True,
                    "before_count": state.get("baseline_sast_count", 0),
                    "after_count": len(scan_res.findings),
                    "findings": [],
                },
                "last_failure_stage": None,
                "last_failure_error": "",
                "last_patch_sha256": apply_res.patch_sha256,
                "last_changed_files": apply_res.changed_files,
                "node_trace": trace,
            }
        except WallViolation as exc:
            _reset_worktree_files(wt_path)
            return {
                "step_count": step_count,
                "token_budget_remaining": budget,
                "last_failure_stage": exc.stage if exc.stage in ("wall", "sast", "schema") else "wall",
                "last_failure_error": exc.reason,
                "last_patch_sha256": fallback_sha,
                "last_changed_files": [
                    e.get("file_path", "") for e in (proposal_dict or {}).get("edits", [])
                ]
                or [finding.get("file_path", "")],
                "node_trace": trace,
            }
        except Exception as exc:
            _reset_worktree_files(wt_path)
            return {
                "step_count": step_count,
                "token_budget_remaining": budget,
                "last_failure_stage": "wall",
                "last_failure_error": str(exc),
                "last_patch_sha256": fallback_sha,
                "last_changed_files": [finding.get("file_path", "")],
                "node_trace": trace,
            }

    # ------------------------------------------------------------------
    # Node 6: sandbox_verify
    # ------------------------------------------------------------------
    def sandbox_verify(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "sandbox_verify"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        test_res = run_sandbox_pytest(
            TestReq(
                worktree_path=state["worktree_path"],
                test_targets=list(state.get("target_tests", [])),
                timeout_s=runtime_deps.sandbox_timeout_s,
                baseline_passed=list(state.get("baseline_passed", [])),
            )
        )
        if test_res.passed:
            return {
                "step_count": step_count,
                "token_budget_remaining": budget,
                "pytest_report": test_res.model_dump(),
                "last_failure_stage": None,
                "last_failure_error": "",
                "status": "awaiting_hitl",
                "node_trace": trace,
            }

        err_msg = test_res.stderr_tail or (
            f"pytest failed={test_res.failed_ids}, regressions={test_res.regressions}"
        )
        return {
            "step_count": step_count,
            "token_budget_remaining": budget,
            "pytest_report": test_res.model_dump(),
            "last_failure_stage": "pytest",
            "last_failure_error": err_msg,
            "last_patch_sha256": state.get("patch_sha256", ""),
            "last_changed_files": list(state.get("changed_files", [])),
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 7: route_failure
    # ------------------------------------------------------------------
    def route_failure(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "route_failure"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        prior_history = list(state.get("attempt_history", []))
        current_sha = state.get("last_patch_sha256") or hashlib.sha256(
            f"attempt-{state.get('attempt_count', 1)}".encode("utf-8")
        ).hexdigest()
        failure_stage = state.get("last_failure_stage") or "wall"
        digest = PatchAttemptDigest(
            attempt=max(1, int(state.get("attempt_count", 1))),
            patch_sha256=current_sha,
            failure_stage=failure_stage,  # type: ignore[arg-type]
            compact_error=redact_sensitive_text(state.get("last_failure_error", "Unknown failure")),
            changed_files=list(state.get("last_changed_files", [])),
        )
        updated_history = [*prior_history, digest]

        terminate, term_reason = check_budget_and_termination(
            attempt_count=int(state.get("attempt_count", 0)),
            step_count=step_count,
            token_budget_remaining=budget,
            max_attempts=int(state.get("max_attempts", DEFAULT_MAX_ATTEMPTS)),
            patch_sha256=current_sha,
            attempt_history=prior_history,
        )
        if state.get("all_providers_failed"):
            terminate = True
            term_reason = f"Tier 4 fail-closed escalation: {state.get('last_failure_error', '')}"

        updates: dict[str, Any] = {
            "attempt_history": updated_history,
            "step_count": step_count,
            "token_budget_remaining": budget,
            "node_trace": trace,
        }
        if terminate:
            updates["escalation_reason"] = term_reason
            updates["reretrieve_policy_next"] = False
        elif failure_stage == "sast" and not state.get("policy_reretrieved_after_fail", False):
            updates["policy_reretrieved_after_fail"] = True
            updates["reretrieve_policy_next"] = True
        else:
            updates["reretrieve_policy_next"] = False
        return updates

    # ------------------------------------------------------------------
    # Node 8: hitl_approval_gate
    # ------------------------------------------------------------------
    def hitl_approval_gate(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "hitl_approval_gate"]
        bundle = _build_review_bundle(state, status="awaiting_hitl")
        decision = interrupt(bundle.model_dump())

        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )

        approved = isinstance(decision, dict) and decision.get("approved") is True
        token = decision.get("approval_token") if isinstance(decision, dict) else None
        if approved:
            ok, reason = verify_approval_token(
                token,
                finding_id=state["finding_id"],
                patch_sha256=state.get("patch_sha256"),
                run_id=state["run_id"],
            )
            if ok:
                return {
                    "approval_token": token,
                    "review_bundle": bundle.model_dump(),
                    "step_count": step_count,
                    "token_budget_remaining": budget,
                    "escalation_reason": None,
                    "node_trace": trace,
                }
            esc_msg = f"HITL approval rejected by wall: {reason}"
        else:
            esc_msg = (
                str(decision.get("reason"))
                if isinstance(decision, dict) and decision.get("reason")
                else "Human reviewer rejected patch at HITL gate."
            )

        return {
            "approval_token": None,
            "review_bundle": bundle.model_dump(),
            "step_count": step_count,
            "token_budget_remaining": budget,
            "escalation_reason": esc_msg,
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 9: publish_pr
    # ------------------------------------------------------------------
    def publish_pr(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "publish_pr"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        bundle = _build_review_bundle(state, status="published")
        receipt = _format_verification_receipt(bundle, state.get("finding_payload"))

        pr_res = github_create_pr(
            PRReq(
                repo=state.get("repo_slug", "joelaah/compliance-checker"),
                base_branch=state.get("base_branch", "main"),
                finding_id=state["finding_id"],
                diff=state.get("unified_diff", ""),
                receipt=receipt,
                approval_token=state.get("approval_token"),
                run_id=state["run_id"],
            ),
            patch_sha256=state.get("patch_sha256"),
        )

        wt = state.get("worktree_path", "")
        if wt and Path(wt).exists():
            remove_worktree(state["repo_root"], wt)

        return {
            "status": "published",
            "pr_result": pr_res.model_dump(),
            "review_bundle": bundle.model_dump(),
            "step_count": step_count,
            "token_budget_remaining": budget,
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Node 10: terminal_escalate
    # ------------------------------------------------------------------
    def terminal_escalate(state: PatchGateState) -> dict[str, Any]:
        trace = [*state.get("node_trace", []), "terminal_escalate"]
        step_count, budget = consume_budget(
            step_count=state.get("step_count", 0),
            token_budget_remaining=state.get("token_budget_remaining", HARD_TOKEN_BUDGET),
            tokens_used=0,
            steps_increment=1,
        )
        wt = state.get("worktree_path", "")
        if wt and state.get("repo_root") and Path(wt).exists():
            remove_worktree(state["repo_root"], wt)

        reason = (
            state.get("escalation_reason")
            or state.get("invalid_input_error")
            or state.get("last_failure_error")
            or "Remediation escalated fail-closed."
        )
        bundle = _build_review_bundle(state, status="escalated")
        return {
            "status": "escalated",
            "escalation_reason": reason,
            "review_bundle": bundle.model_dump(),
            "step_count": step_count,
            "token_budget_remaining": budget,
            "node_trace": trace,
        }

    # ------------------------------------------------------------------
    # Conditional Edge Routers
    # ------------------------------------------------------------------
    def route_after_ingest(state: PatchGateState) -> str:
        if state.get("invalid_input_error"):
            return "terminal_escalate"
        return "retrieve_policy_context"

    def route_after_retrieve(state: PatchGateState) -> str:
        if state.get("code_slice"):
            return "synthesize_patch"
        return "inspect_code_slice"

    def route_after_synthesize(state: PatchGateState) -> str:
        if state.get("all_providers_failed") or not state.get("candidate_proposal"):
            return "route_failure"
        return "deterministic_wall_check"

    def route_after_wall(state: PatchGateState) -> str:
        if state.get("last_failure_stage") is not None:
            return "route_failure"
        return "sandbox_verify"

    def route_after_sandbox(state: PatchGateState) -> str:
        if state.get("last_failure_stage") is not None:
            return "route_failure"
        return "hitl_approval_gate"

    def route_after_failure(state: PatchGateState) -> str:
        if state.get("escalation_reason"):
            return "terminal_escalate"
        if state.get("reretrieve_policy_next", False):
            return "retrieve_policy_context"
        return "synthesize_patch"

    def route_after_hitl(state: PatchGateState) -> str:
        if state.get("approval_token") and not state.get("escalation_reason"):
            return "publish_pr"
        return "terminal_escalate"

    graph = StateGraph(PatchGateState)
    graph.add_node("ingest_and_baseline", ingest_and_baseline)
    graph.add_node("retrieve_policy_context", retrieve_policy_context)
    graph.add_node("inspect_code_slice", inspect_code_slice)
    graph.add_node("synthesize_patch", synthesize_patch)
    graph.add_node("deterministic_wall_check", deterministic_wall_check)
    graph.add_node("sandbox_verify", sandbox_verify)
    graph.add_node("route_failure", route_failure)
    graph.add_node("hitl_approval_gate", hitl_approval_gate)
    graph.add_node("publish_pr", publish_pr)
    graph.add_node("terminal_escalate", terminal_escalate)

    graph.set_entry_point("ingest_and_baseline")
    graph.add_conditional_edges(
        "ingest_and_baseline",
        route_after_ingest,
        {
            "terminal_escalate": "terminal_escalate",
            "retrieve_policy_context": "retrieve_policy_context",
        },
    )
    graph.add_conditional_edges(
        "retrieve_policy_context",
        route_after_retrieve,
        {
            "inspect_code_slice": "inspect_code_slice",
            "synthesize_patch": "synthesize_patch",
        },
    )
    graph.add_edge("inspect_code_slice", "synthesize_patch")
    graph.add_conditional_edges(
        "synthesize_patch",
        route_after_synthesize,
        {
            "deterministic_wall_check": "deterministic_wall_check",
            "route_failure": "route_failure",
        },
    )
    graph.add_conditional_edges(
        "deterministic_wall_check",
        route_after_wall,
        {
            "sandbox_verify": "sandbox_verify",
            "route_failure": "route_failure",
        },
    )
    graph.add_conditional_edges(
        "sandbox_verify",
        route_after_sandbox,
        {
            "hitl_approval_gate": "hitl_approval_gate",
            "route_failure": "route_failure",
        },
    )
    graph.add_conditional_edges(
        "route_failure",
        route_after_failure,
        {
            "terminal_escalate": "terminal_escalate",
            "retrieve_policy_context": "retrieve_policy_context",
            "synthesize_patch": "synthesize_patch",
        },
    )
    graph.add_conditional_edges(
        "hitl_approval_gate",
        route_after_hitl,
        {
            "publish_pr": "publish_pr",
            "terminal_escalate": "terminal_escalate",
        },
    )
    graph.add_edge("publish_pr", END)
    graph.add_edge("terminal_escalate", END)

    return graph.compile(checkpointer=checkpointer)


def make_initial_state(
    *,
    finding_payload: dict[str, Any],
    repo_root: str | Path,
    run_id: Optional[str] = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    token_budget: int = HARD_TOKEN_BUDGET,
    repo_slug: str = "joelaah/compliance-checker",
    base_branch: str = "main",
) -> PatchGateState:
    """Create a fresh initial `PatchGateState`."""
    rid = run_id or f"pg-{uuid.uuid4().hex[:12]}"
    fid = str(finding_payload.get("finding_id", "unknown"))
    targets = list(finding_payload.get("target_tests", []))
    return {
        "run_id": rid,
        "repo_root": str(Path(repo_root).resolve()),
        "worktree_path": "",
        "finding_id": fid,
        "finding_payload": finding_payload,
        "baseline_passed": [],
        "target_tests": targets,
        "max_attempts": max_attempts,
        "attempt_count": 0,
        "step_count": 0,
        "token_budget_remaining": token_budget,
        "approval_token": None,
        "policy_snippets": [],
        "code_slice": "",
        "candidate_proposal": None,
        "attempt_history": [],
        "status": "running",
        "repo_slug": repo_slug,
        "base_branch": base_branch,
        "node_trace": [],
    }


def _extract_interrupt_bundle(app: Any, config: dict[str, Any]) -> Optional[dict[str, Any]]:
    snapshot = app.get_state(config)
    for task in getattr(snapshot, "tasks", ()) or ():
        for intr in getattr(task, "interrupts", ()) or ():
            val = getattr(intr, "value", None)
            if isinstance(val, dict):
                return val
    return snapshot.values.get("review_bundle") if isinstance(snapshot.values, dict) else None


def start_patchgate_run(
    *,
    finding_payload: dict[str, Any],
    repo_root: str | Path,
    checkpoint_db: str | Path | None = None,
    run_id: Optional[str] = None,
    deps: Optional[PatchGateDependencies] = None,
    max_attempts: int = DEFAULT_MAX_ATTEMPTS,
    repo_slug: str = "joelaah/compliance-checker",
    base_branch: str = "main",
) -> dict[str, Any]:
    """Start a new PatchGate run until HITL interrupt or terminal escalation."""
    db = checkpoint_db or default_checkpoint_db_path()
    initial = make_initial_state(
        finding_payload=finding_payload,
        repo_root=repo_root,
        run_id=run_id,
        max_attempts=max_attempts,
        repo_slug=repo_slug,
        base_branch=base_branch,
    )
    config = {"configurable": {"thread_id": initial["run_id"]}}

    with open_sqlite_checkpointer(db) as saver:
        app = build_patchgate_graph(checkpointer=saver, deps=deps)
        result = app.invoke(initial, config=config)
        bundle = _extract_interrupt_bundle(app, config)
        snapshot = app.get_state(config)
        vals = dict(snapshot.values) if isinstance(snapshot.values, dict) else dict(result)
        if bundle and vals.get("status") == "awaiting_hitl":
            vals["review_bundle"] = bundle
        return vals


def get_patchgate_run_state(
    run_id: str,
    *,
    checkpoint_db: str | Path | None = None,
    deps: Optional[PatchGateDependencies] = None,
) -> Optional[dict[str, Any]]:
    """Reload persisted checkpoint state and pending HITL ReviewBundle by `run_id`."""
    db = checkpoint_db or default_checkpoint_db_path()
    config = {"configurable": {"thread_id": run_id}}
    with open_sqlite_checkpointer(db) as saver:
        app = build_patchgate_graph(checkpointer=saver, deps=deps)
        snapshot = app.get_state(config)
        if not snapshot or not snapshot.values:
            return None
        vals = dict(snapshot.values)
        bundle = _extract_interrupt_bundle(app, config)
        if bundle:
            vals["review_bundle"] = bundle
        return vals


def resume_patchgate_run(
    run_id: str,
    *,
    approved: bool,
    approval_token: Optional[str] = None,
    reason: Optional[str] = None,
    checkpoint_db: str | Path | None = None,
    deps: Optional[PatchGateDependencies] = None,
) -> dict[str, Any]:
    """Resume an interrupted PatchGate checkpoint via HITL approve or reject."""
    db = checkpoint_db or default_checkpoint_db_path()
    config = {"configurable": {"thread_id": run_id}}
    resume_payload: dict[str, Any] = {
        "approved": approved,
        "approval_token": approval_token,
    }
    if reason:
        resume_payload["reason"] = reason

    with open_sqlite_checkpointer(db) as saver:
        app = build_patchgate_graph(checkpointer=saver, deps=deps)
        result = app.invoke(Command(resume=resume_payload), config=config)
        snapshot = app.get_state(config)
        return dict(snapshot.values) if isinstance(snapshot.values, dict) else dict(result)
