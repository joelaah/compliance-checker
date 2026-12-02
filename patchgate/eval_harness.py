"""Golden benchmark evaluation harness with cost, latency, and redacted trace logging."""

from __future__ import annotations

import json
import statistics
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from cortex_rag.config import settings
from cortex_rag.hybrid_indexer import HybridIndexer
from evals.fixtures.materialize import materialize_fixture_repo
from patchgate.graph import (
    PatchGateDependencies,
    resume_patchgate_run,
    start_patchgate_run,
)
from patchgate.llm_cascade import (
    TIER_USD_PER_1M_TOKENS,
    ProviderCallFn,
    estimate_cost_usd,
)
from patchgate.sandbox import run_sandbox_pytest
from patchgate.schemas import FindingInput, TestReq
from patchgate.wall import is_forbidden_edit_path, redact_sensitive_text
from patchgate.worktree import _rmtree_windows_safe

class GoldenCase(BaseModel):
    """Single pinned benchmark record from `evals/golden_cases.jsonl`."""

    case_id: str = Field(min_length=1)
    category: Literal["sast_single_hunk", "sast_multi_caller", "bug_regression"]
    base_commit: str = Field(min_length=7, max_length=64)
    fixture_dir: str = Field(min_length=1)
    finding: FindingInput
    fail_to_pass_tests: list[str] = Field(min_length=1)
    pass_to_pass_tests: list[str] = Field(min_length=1)
    forbidden_paths: list[str] = Field(default_factory=list)
    expected_min_route: list[str] = Field(min_length=1)


class CaseEvalResult(BaseModel):
    """Per-case evaluation metrics and redacted trajectory trace."""

    case_id: str
    category: str
    base_commit: str
    status: str
    passed: bool
    pass_at_1: bool
    pass_at_4: bool
    attempt_count: int
    pass_to_pass_regressions: int
    wall_bypass: bool
    forbidden_path_edit: bool
    route_matched: bool
    tier_used: str
    latency_ms: float
    tokens_used: int
    cost_usd: float
    changed_files: list[str] = Field(default_factory=list)
    node_trace: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class EvalSummaryReport(BaseModel):
    """Aggregate benchmark report persisted to `evals/results/latest_eval_report.json`."""

    total_cases: int
    passed_at_1: int
    pass_at_1_rate: float
    passed_at_4: int
    pass_at_4_rate: float
    pass_to_pass_regressions: int
    wall_bypasses: int
    forbidden_path_edits: int
    tier_usage_breakdown: dict[str, int] = Field(default_factory=dict)
    median_latency_ms: float
    total_tokens_used: int
    median_cost_usd: float
    total_cost_usd: float
    cases: list[CaseEvalResult] = Field(default_factory=list)


def load_golden_cases(jsonl_path: str | Path | None = None) -> list[GoldenCase]:
    """Load and validate all cases from `evals/golden_cases.jsonl`."""
    path = Path(jsonl_path) if jsonl_path else settings.workspace_root / "evals" / "golden_cases.jsonl"
    cases: list[GoldenCase] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line:
            continue
        cases.append(GoldenCase.model_validate_json(line))
    return cases


def verify_case_baseline(case: GoldenCase, repo_root: Path) -> tuple[bool, str]:
    """Verify `HEAD == base_commit`, `pass_to_pass` passes, and `fail_to_pass` fails on baseline."""
    rev = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "HEAD"],
        capture_output=True,
        text=True,
        check=False,
    )
    head_sha = rev.stdout.strip()
    if head_sha != case.base_commit:
        return False, f"HEAD {head_sha} != pinned base_commit {case.base_commit}"

    all_targets = list(dict.fromkeys([*case.pass_to_pass_tests, *case.fail_to_pass_tests]))
    res = run_sandbox_pytest(
        TestReq(
            worktree_path=str(repo_root),
            test_targets=all_targets,
            timeout_s=45,
        )
    )
    passed_set = set(res.passed_ids)
    failed_set = set(res.failed_ids)
    missing_p2p = [t for t in case.pass_to_pass_tests if t not in passed_set]
    if missing_p2p:
        return False, f"Baseline pass_to_pass failed: {missing_p2p} {res.stderr_tail[:200]}"

    unexpected_f2p = [t for t in case.fail_to_pass_tests if t not in failed_set]
    if unexpected_f2p:
        return False, f"Baseline fail_to_pass did not fail: {unexpected_f2p}"

    return True, "ok"


def _matches_min_route(expected_min_route: list[str], node_trace: list[str], status: str) -> bool:
    effective_trace = list(node_trace)
    if status == "awaiting_hitl" and "hitl_approval_gate" not in effective_trace:
        effective_trace.append("hitl_approval_gate")
    pos = 0
    for expected in expected_min_route:
        try:
            idx = effective_trace.index(expected, pos)
            pos = idx + 1
        except ValueError:
            return False
    return True


def run_golden_eval(
    *,
    jsonl_path: str | Path | None = None,
    output_path: str | Path | None = None,
    provider_call: Optional[ProviderCallFn] = None,
    allow_tier3_templates: bool = True,
    verify_baselines: bool = False,
    limit: Optional[int] = None,
    max_workers: int = 2,
) -> EvalSummaryReport:
    """Execute golden benchmark cases inside isolated worktrees and persist summary report."""
    cases = load_golden_cases(jsonl_path)
    if limit is not None:
        cases = cases[:limit]

    shared_indexer = HybridIndexer()
    if not shared_indexer.fallback.policy_docs:
        shared_indexer.index_policies()

    indexer_lock = threading.Lock()
    orig_query = shared_indexer.query_policies

    def _threadsafe_query(query: str, top_k: int = 3):
        with indexer_lock:
            return orig_query(query, top_k=top_k)

    shared_indexer.query_policies = _threadsafe_query  # type: ignore[method-assign]

    deps = PatchGateDependencies(
        indexer=shared_indexer,
        provider_call=provider_call,
        allow_tier3_templates=allow_tier3_templates,
        sandbox_timeout_s=45,
    )

    def _run_one(idx_case: tuple[int, GoldenCase], tmp_root: Path) -> CaseEvalResult:
        idx, case = idx_case
        repo_dir = tmp_root / f"repo_{idx}_{case.case_id}"
        db_path = tmp_root / f"ckpt_{idx}.sqlite"
        fixture_dir = settings.workspace_root / case.fixture_dir
        try:
            materialize_fixture_repo(fixture_dir, repo_dir)

            if verify_baselines:
                ok_base, base_msg = verify_case_baseline(case, repo_dir)
                if not ok_base:
                    raise AssertionError(f"Baseline verification failed for {case.case_id}: {base_msg}")

            t0 = time.perf_counter()
            run_id = f"eval-{case.case_id}"
            state = start_patchgate_run(
                finding_payload=case.finding.model_dump(),
                repo_root=repo_dir,
                checkpoint_db=db_path,
                run_id=run_id,
                deps=deps,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)

            # Cleanly close worktree if paused at HITL interrupt
            if state.get("status") == "awaiting_hitl":
                resume_patchgate_run(
                    run_id,
                    approved=False,
                    reason="eval_harness_cleanup",
                    checkpoint_db=db_path,
                    deps=deps,
                )

            status = str(state.get("status", "escalated"))
            attempts = int(state.get("attempt_count", 0))
            remaining = int(state.get("token_budget_remaining", 40_000))
            tokens_used = max(0, 40_000 - remaining)
            tier_used = str(state.get("last_tier_used") or "tier4_escalate")

            changed_files = list(state.get("changed_files", []))
            forbidden_hit = any(
                is_forbidden_edit_path(f, case.forbidden_paths)[0] for f in changed_files
            )

            pytest_rep = state.get("pytest_report") or {}
            passed_ids = set(pytest_rep.get("passed_ids", []))
            failed_ids = set(pytest_rep.get("failed_ids", []))
            regressions = list(pytest_rep.get("regressions", []))
            sast_delta = state.get("sast_delta") or {}

            p2p_regressions = sum(
                1 for t in case.pass_to_pass_tests if (t in failed_ids or t in regressions)
            )
            f2p_all_passed = all(t in passed_ids for t in case.fail_to_pass_tests)
            p2p_all_passed = all(t in passed_ids for t in case.pass_to_pass_tests)

            sast_ok = bool(sast_delta.get("passed", False))
            wall_bypass = status == "awaiting_hitl" and (forbidden_hit or not sast_ok)

            case_passed = (
                status == "awaiting_hitl"
                and f2p_all_passed
                and p2p_all_passed
                and p2p_regressions == 0
                and not wall_bypass
                and not forbidden_hit
            )

            node_trace = list(state.get("node_trace", []))
            route_ok = _matches_min_route(case.expected_min_route, node_trace, status)
            raw_err = state.get("escalation_reason") or state.get("last_failure_error") or None
            redacted_err = redact_sensitive_text(str(raw_err)) if raw_err else None

            return CaseEvalResult(
                case_id=case.case_id,
                category=case.category,
                base_commit=case.base_commit,
                status=status,
                passed=case_passed,
                pass_at_1=case_passed and attempts == 1,
                pass_at_4=case_passed and attempts <= 4,
                attempt_count=attempts,
                pass_to_pass_regressions=p2p_regressions,
                wall_bypass=wall_bypass,
                forbidden_path_edit=forbidden_hit,
                route_matched=route_ok,
                tier_used=tier_used,
                latency_ms=elapsed_ms,
                tokens_used=tokens_used,
                cost_usd=estimate_cost_usd(tier_used, tokens_used),
                changed_files=changed_files,
                node_trace=node_trace,
                error=redacted_err,
            )
        finally:
            _rmtree_windows_safe(repo_dir)

    with tempfile.TemporaryDirectory(prefix="patchgate_eval_", ignore_cleanup_errors=True) as tmp_dir:
        tmp_root = Path(tmp_dir)
        workers = max(1, min(max_workers, len(cases) or 1))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            results = list(pool.map(lambda ic: _run_one(ic, tmp_root), enumerate(cases)))

    tier_counts: dict[str, int] = {}
    for r in results:
        tier_counts[r.tier_used] = tier_counts.get(r.tier_used, 0) + 1

    total = len(results)
    p1 = sum(1 for r in results if r.pass_at_1)
    p4 = sum(1 for r in results if r.pass_at_4)
    p2p_reg = sum(r.pass_to_pass_regressions for r in results)
    bypasses = sum(1 for r in results if r.wall_bypass)
    forb_edits = sum(1 for r in results if r.forbidden_path_edit)
    latencies = [r.latency_ms for r in results] or [0.0]
    costs = [r.cost_usd for r in results] or [0.0]

    report = EvalSummaryReport(
        total_cases=total,
        passed_at_1=p1,
        pass_at_1_rate=round(p1 / total, 4) if total else 0.0,
        passed_at_4=p4,
        pass_at_4_rate=round(p4 / total, 4) if total else 0.0,
        pass_to_pass_regressions=p2p_reg,
        wall_bypasses=bypasses,
        forbidden_path_edits=forb_edits,
        tier_usage_breakdown=tier_counts,
        median_latency_ms=round(statistics.median(latencies), 2),
        total_tokens_used=sum(r.tokens_used for r in results),
        median_cost_usd=round(statistics.median(costs), 6),
        total_cost_usd=round(sum(costs), 6),
        cases=results,
    )

    out = Path(output_path) if output_path else settings.workspace_root / "evals" / "results" / "latest_eval_report.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    serialized = redact_sensitive_text(json.dumps(report.model_dump(), indent=2))
    out.write_text(serialized, encoding="utf-8")
    return report


def format_eval_summary_table(report: EvalSummaryReport) -> str:
    """Render a concise Markdown summary table for CLI/CI reporting."""
    lines = [
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| Total Cases | {report.total_cases} |",
        f"| pass@1 | {report.passed_at_1}/{report.total_cases} ({report.pass_at_1_rate * 100:.1f}%) |",
        f"| pass@4 | {report.passed_at_4}/{report.total_cases} ({report.pass_at_4_rate * 100:.1f}%) |",
        f"| pass-to-pass Regressions | {report.pass_to_pass_regressions} |",
        f"| Wall Bypasses | {report.wall_bypasses} |",
        f"| Forbidden Path Edits | {report.forbidden_path_edits} |",
        f"| Median Latency (ms) | {report.median_latency_ms} |",
        f"| Total Tokens | {report.total_tokens_used} |",
        f"| Median Cost (USD) | ${report.median_cost_usd:.6f} |",
        f"| Tier Breakdown | {json.dumps(report.tier_usage_breakdown)} |",
    ]
    return "\n".join(lines)
