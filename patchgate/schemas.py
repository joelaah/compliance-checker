"""Pydantic v2 contracts and LangGraph TypedDict state schemas for PatchGate."""

from __future__ import annotations

from typing import Any, Literal, Optional
from typing_extensions import NotRequired, TypedDict

from pydantic import BaseModel, Field, field_validator, model_validator

from cortex_rag.state import Stage1Finding

MAX_DIGEST_ERROR_CHARS = 1500
MAX_CHANGED_FILES = 3
MAX_LOC_DELTA = 120
DEFAULT_MAX_ATTEMPTS = 4
HARD_STEP_CAP = 18
HARD_TOKEN_BUDGET = 40_000
MIN_TOKEN_RESERVE = 2_500


class FindingInput(BaseModel):
    """Validated remediation target derived from a ComplianceShield finding or benchmark case."""

    finding_id: str = Field(min_length=1, max_length=128)
    file_path: str = Field(min_length=1, max_length=512)
    line: int = Field(ge=1)
    rule_id: str = Field(min_length=1, max_length=128)
    title: str = Field(default="")
    severity: str = Field(default="high")
    category: str = Field(default="")
    cwe: str = Field(default="")
    owasp: str = Field(default="")
    compliance_control: str = Field(default="")
    snippet: str = Field(default="")
    good_code: str = Field(default="")
    engine: Literal["ast", "regex", "regex_fallback"] = Field(default="regex")
    target_tests: list[str] = Field(default_factory=list)
    forbidden_paths: list[str] = Field(default_factory=list)
    base_commit: str = Field(default="HEAD", min_length=1)
    symbol_or_line: Optional[str | int] = Field(default=None)

    @field_validator("file_path")
    @classmethod
    def _validate_file_path(cls, v: str) -> str:
        if "\x00" in v:
            raise ValueError("file_path contains null byte")
        return v

    @classmethod
    def from_stage1_finding(
        cls,
        finding: Stage1Finding,
        target_tests: Optional[list[str]] = None,
        forbidden_paths: Optional[list[str]] = None,
        base_commit: str = "HEAD",
    ) -> "FindingInput":
        """Adapt a ComplianceShield Stage1Finding into a validated FindingInput."""
        return cls(
            finding_id=finding.finding_id,
            file_path=finding.file_path,
            line=finding.line,
            rule_id=finding.rule_id,
            title=finding.title,
            severity=finding.severity.value,
            category=finding.category,
            cwe=finding.cwe,
            owasp=finding.owasp,
            compliance_control=finding.compliance_control,
            snippet=finding.snippet,
            good_code=finding.good_code,
            engine=finding.engine,
            target_tests=target_tests or [],
            forbidden_paths=forbidden_paths or [],
            base_commit=base_commit,
            symbol_or_line=finding.line,
        )


class FileEdit(BaseModel):
    """Line-anchored edit against a single repository file."""

    file_path: str = Field(min_length=1, max_length=512)
    start_line: int = Field(ge=1)
    end_line: int = Field(ge=1)
    replacement: str
    expected_original: Optional[str] = Field(default=None)

    @model_validator(mode="after")
    def _check_line_range(self) -> "FileEdit":
        if self.end_line < self.start_line:
            raise ValueError("end_line must be >= start_line")
        return self


class PatchProposal(BaseModel):
    """Grammar-constrained JSON patch proposal emitted by the synthesizer."""

    edits: list[FileEdit] = Field(min_length=1, max_length=MAX_CHANGED_FILES)
    rationale: str = Field(min_length=1, max_length=2000)
    rule_id: str = Field(default="")
    confidence: float = Field(default=0.8, ge=0.0, le=1.0)


class PatchAttemptDigest(BaseModel):
    """Bounded summary of a failed remediation attempt carried across retries."""

    attempt: int = Field(ge=1)
    patch_sha256: str = Field(min_length=1)
    failure_stage: Literal["wall", "sast", "pytest", "schema"]
    compact_error: str = Field(max_length=MAX_DIGEST_ERROR_CHARS)
    changed_files: list[str] = Field(default_factory=list)

    @field_validator("compact_error", mode="before")
    @classmethod
    def _cap_compact_error(cls, v: Any) -> str:
        text = "" if v is None else str(v)
        if len(text) <= MAX_DIGEST_ERROR_CHARS:
            return text
        suffix = "...[truncated]"
        return text[: MAX_DIGEST_ERROR_CHARS - len(suffix)] + suffix


class PatchGateState(TypedDict):
    """LangGraph execution state strictly isolated from ephemeral LLM prompt context."""

    run_id: str
    repo_root: str
    worktree_path: str
    finding_id: str
    finding_payload: dict  # validated FindingInput
    baseline_passed: list[str]
    target_tests: list[str]
    max_attempts: int  # default: 4
    attempt_count: int
    step_count: int  # hard cap: 18
    token_budget_remaining: int  # hard cap: 40_000
    approval_token: str | None
    policy_snippets: list[str]
    code_slice: str
    candidate_proposal: dict | None
    attempt_history: list[PatchAttemptDigest]
    status: Literal["running", "awaiting_hitl", "published", "escalated"]

    # Optional persisted execution metadata across checkpoints
    repo_slug: NotRequired[str]
    base_branch: NotRequired[str]
    code_imports: NotRequired[list[str]]
    code_callers: NotRequired[list[str]]
    baseline_sast_count: NotRequired[int]
    policy_max_score: NotRequired[float]
    policy_reformulated: NotRequired[bool]
    policy_reretrieved_after_fail: NotRequired[bool]
    reretrieve_policy_next: NotRequired[bool]
    unified_diff: NotRequired[str]
    patch_sha256: NotRequired[str]
    changed_files: NotRequired[list[str]]
    loc_delta: NotRequired[int]
    sast_delta: NotRequired[dict[str, Any]]
    pytest_report: NotRequired[dict[str, Any]]
    review_bundle: NotRequired[dict[str, Any] | None]
    pr_result: NotRequired[dict[str, Any] | None]
    escalation_reason: NotRequired[str | None]
    invalid_input_error: NotRequired[str | None]
    all_providers_failed: NotRequired[bool]
    last_failure_stage: NotRequired[Literal["wall", "sast", "pytest", "schema"] | None]
    last_failure_error: NotRequired[str]
    last_patch_sha256: NotRequired[str]
    last_changed_files: NotRequired[list[str]]
    last_tier_used: NotRequired[str]
    node_trace: NotRequired[list[str]]


class ReviewBundle(BaseModel):
    """Structured HITL review bundle surfaced at hitl_approval_gate."""

    run_id: str
    finding_id: str
    status: Literal["awaiting_hitl", "published", "escalated"]
    engine: Literal["ast", "regex", "regex_fallback"] = "regex"
    unified_diff: str
    patch_sha256: str
    changed_files: list[str]
    loc_delta: int
    sast_delta: dict[str, Any] = Field(default_factory=dict)
    pytest_report: dict[str, Any] = Field(default_factory=dict)
    token_ledger: dict[str, Any] = Field(default_factory=dict)
    rationale: str = ""


# ---------------------------------------------------------------------------
# Typed MCP Tool Contracts (6 Tools)
# ---------------------------------------------------------------------------


class SliceReq(BaseModel):
    """Request contract for `ast_slice_context`."""

    file_path: str = Field(min_length=1, max_length=512)
    symbol_or_line: str | int
    max_lines: int = Field(default=120, ge=1, le=400)
    worktree_path: Optional[str] = Field(default=None)


class SliceRes(BaseModel):
    """Response contract for `ast_slice_context`."""

    code: str
    imports: list[str] = Field(default_factory=list)
    callers: list[str] = Field(default_factory=list)
    sha256: str


class PolicyReq(BaseModel):
    """Request contract for `policy_rag_search`."""

    rule_id: str = Field(min_length=1, max_length=128)
    language: str = Field(default="python", max_length=64)
    query: str = Field(min_length=1, max_length=500)
    top_k: int = Field(default=5, ge=1, le=10)


class PolicyChunkItem(BaseModel):
    """Normalized policy citation returned by `policy_rag_search`."""

    policy_id: str
    policy_title: str
    section_or_article: str
    text: str
    score: float = Field(ge=0.0, le=1.0)


class PolicyRes(BaseModel):
    """Response contract for `policy_rag_search`."""

    chunks: list[PolicyChunkItem] = Field(default_factory=list)
    max_score: float = Field(default=0.0, ge=0.0, le=1.0)


class ScanReq(BaseModel):
    """Request contract for `sast_scan_diff`."""

    worktree_path: str = Field(min_length=1)
    changed_files: list[str] = Field(default_factory=list)
    rule_ids: list[str] = Field(default_factory=list)


class ScanRes(BaseModel):
    """Response contract for `sast_scan_diff`."""

    passed: bool
    findings: list[dict[str, Any]] = Field(default_factory=list)


class TestReq(BaseModel):
    """Request contract for `sandbox_run_pytest`."""

    __test__ = False

    worktree_path: str = Field(min_length=1)
    test_targets: list[str] = Field(default_factory=list)
    timeout_s: int = Field(default=45, ge=1, le=300)
    baseline_passed: list[str] = Field(default_factory=list)


class TestRes(BaseModel):
    """Response contract for `sandbox_run_pytest`."""

    __test__ = False

    passed: bool
    passed_ids: list[str] = Field(default_factory=list)
    failed_ids: list[str] = Field(default_factory=list)
    stderr_tail: str = ""
    regressions: list[str] = Field(default_factory=list)
    sandbox_mode: str = "subprocess"


class ApplyReq(BaseModel):
    """Request contract for `git_apply_and_diff`."""

    worktree_path: str = Field(min_length=1)
    edits: list[FileEdit] = Field(min_length=1)
    forbidden_paths: list[str] = Field(default_factory=list)


class ApplyRes(BaseModel):
    """Response contract for `git_apply_and_diff`."""

    applied: bool
    unified_diff: str = ""
    loc_delta: int = 0
    patch_sha256: str = ""
    changed_files: list[str] = Field(default_factory=list)
    error: Optional[str] = None


class PRReq(BaseModel):
    """Request contract for `github_create_pr`."""

    repo: str = Field(min_length=1, max_length=256)
    base_branch: str = Field(default="main", min_length=1, max_length=128)
    finding_id: str = Field(min_length=1, max_length=128)
    diff: str = Field(min_length=1)
    receipt: str = Field(min_length=1)
    approval_token: Optional[str] = Field(default=None)
    run_id: Optional[str] = Field(default=None)


class PRRes(BaseModel):
    """Response contract for `github_create_pr`."""

    pr_url: str
    branch_name: str
    idempotent_reused: bool
