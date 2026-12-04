"""Production-safe FastAPI HITL and rate-limited recruiter demo server for PatchGate."""

from __future__ import annotations

import hmac
import inspect
import os
import tempfile
import threading
import time
import uuid
from collections import defaultdict, deque
from pathlib import Path
from typing import Any, Deque, Literal, Optional

from fastapi import APIRouter, Body, Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from cortex_rag.config import settings
from patchgate.demo import has_live_llm_keys, offline_template_provider, seed_demo_scenario
from patchgate.graph import (
    PatchGateDependencies,
    default_checkpoint_db_path,
    get_patchgate_run_state,
    resume_patchgate_run,
    start_patchgate_run,
)
from patchgate.pr_publisher import reset_stub_pr_registry
from patchgate.receipt import build_pr_verification_receipt
from patchgate.schemas import DEFAULT_MAX_ATTEMPTS, FindingInput, ReviewBundle
from patchgate.wall import mint_approval_token, redact_sensitive_text
from patchgate.worktree import _rmtree_windows_safe

DEFAULT_CORS_ORIGINS: list[str] = [
    "https://joelaah.github.io",
    "http://localhost:3000",
    "http://127.0.0.1:3000",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:5500",
    "http://127.0.0.1:5500",
    "http://localhost:8000",
    "http://127.0.0.1:8000",
]


class SlidingWindowRateLimiter:
    """Thread-safe pure-Python per-IP sliding-window rate limiter."""

    def __init__(self, max_requests: int = 5, window_seconds: float = 60.0):
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def allow(self, key: str, now: Optional[float] = None) -> bool:
        ts = now if now is not None else time.monotonic()
        cutoff = ts - self.window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= self.max_requests:
                return False
            q.append(ts)
            return True


class StartRunRequest(BaseModel):
    """Payload to start a bounded PatchGate remediation run."""

    finding: FindingInput
    repo_root: Optional[str] = None
    repo_slug: str = "joelaah/compliance-checker"
    base_branch: str = "main"
    max_attempts: int = Field(default=DEFAULT_MAX_ATTEMPTS, ge=1, le=4)
    run_id: Optional[str] = None


class DecisionRequest(BaseModel):
    """Human-in-the-loop approval or rejection decision."""

    approved: bool
    approval_token: Optional[str] = None
    reason: Optional[str] = None


class DemoStartRequest(BaseModel):
    """Optional scenario selector for the public recruiter demo endpoint."""

    scenario: Literal["sqli", "yaml", "logic_bug"] = "sqli"


class DemoDecisionRequest(BaseModel):
    """Public demo HITL decision request."""

    approved: bool
    reason: Optional[str] = None


class RunStatusResponse(BaseModel):
    """Persisted checkpoint status and HITL review bundle response."""

    run_id: str
    finding_id: str
    status: Literal["running", "awaiting_hitl", "published", "escalated"]
    engine: Literal["ast", "regex", "regex_fallback"] = "regex"
    review_bundle: Optional[ReviewBundle] = None
    pr_result: Optional[dict[str, Any]] = None
    escalation_reason: Optional[str] = None
    node_trace: list[str] = Field(default_factory=list)


class DemoStartResponse(BaseModel):
    """Response from `POST /patchgate/demo/start` including review bundle and receipt."""

    run_id: str
    finding_id: str
    scenario: Literal["sqli", "yaml", "logic_bug"]
    status: Literal["running", "awaiting_hitl", "published", "escalated"]
    engine: Literal["ast", "regex", "regex_fallback"] = "regex"
    fallback_tier: str = ""
    tokens_used: int = 0
    review_bundle: Optional[ReviewBundle] = None
    receipt: str = ""
    node_trace: list[str] = Field(default_factory=list)


router = APIRouter(prefix="/patchgate", tags=["patchgate"])


def _verify_admin_key(request: Request) -> None:
    """Enforce `X-PatchGate-Admin-Key` when `PATCHGATE_ADMIN_KEY` is configured."""
    expected = os.environ.get("PATCHGATE_ADMIN_KEY")
    if not expected:
        return
    provided = request.headers.get("X-PatchGate-Admin-Key") or ""
    if not provided or not hmac.compare_digest(provided, expected):
        raise HTTPException(
            status_code=401,
            detail="Unauthorized: missing or invalid X-PatchGate-Admin-Key header.",
        )


def _get_runtime_context(request: Request) -> tuple[Path, Optional[PatchGateDependencies]]:
    db = getattr(request.app.state, "checkpoint_db", None) or default_checkpoint_db_path()
    deps = getattr(request.app.state, "patchgate_deps", None)
    return Path(db), deps


def _get_client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    if fwd:
        first = fwd.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _to_response(state: dict[str, Any]) -> RunStatusResponse:
    bundle_data = state.get("review_bundle")
    bundle = ReviewBundle.model_validate(bundle_data) if isinstance(bundle_data, dict) else None
    esc = state.get("escalation_reason")
    raw_engine = str((state.get("finding_payload") or {}).get("engine") or (bundle.engine if bundle else "regex"))
    engine_val = raw_engine if raw_engine in {"ast", "regex", "regex_fallback"} else "regex"
    return RunStatusResponse(
        run_id=state["run_id"],
        finding_id=state.get("finding_id", ""),
        status=state["status"],
        engine=engine_val,  # type: ignore[arg-type]
        review_bundle=bundle,
        pr_result=state.get("pr_result"),
        escalation_reason=redact_sensitive_text(str(esc)) if esc else None,
        node_trace=list(state.get("node_trace", [])),
    )


@router.post(
    "/runs",
    response_model=RunStatusResponse,
    dependencies=[Depends(_verify_admin_key)],
)
def create_patchgate_run(payload: StartRunRequest, request: Request) -> RunStatusResponse:
    """Start a PatchGate run up to HITL interrupt or fail-closed escalation."""
    db, deps = _get_runtime_context(request)
    repo_root = Path(payload.repo_root) if payload.repo_root else settings.workspace_root
    state = start_patchgate_run(
        finding_payload=payload.finding.model_dump(),
        repo_root=repo_root,
        checkpoint_db=db,
        run_id=payload.run_id,
        deps=deps,
        max_attempts=payload.max_attempts,
        repo_slug=payload.repo_slug,
        base_branch=payload.base_branch,
    )
    return _to_response(state)


@router.get(
    "/runs/{run_id}",
    response_model=RunStatusResponse,
    dependencies=[Depends(_verify_admin_key)],
)
def get_patchgate_run(run_id: str, request: Request) -> RunStatusResponse:
    """Inspect persisted checkpoint state and pending HITL ReviewBundle."""
    db, deps = _get_runtime_context(request)
    state = get_patchgate_run_state(run_id, checkpoint_db=db, deps=deps)
    if state is None:
        raise HTTPException(status_code=404, detail=f"PatchGate run '{run_id}' not found.")
    return _to_response(state)


@router.post(
    "/runs/{run_id}/decision",
    response_model=RunStatusResponse,
    dependencies=[Depends(_verify_admin_key)],
)
def decide_patchgate_run(
    run_id: str,
    payload: DecisionRequest,
    request: Request,
) -> RunStatusResponse:
    """Approve or reject an interrupted PatchGate checkpoint at the HITL gate."""
    db, deps = _get_runtime_context(request)
    current = get_patchgate_run_state(run_id, checkpoint_db=db, deps=deps)
    if current is None:
        raise HTTPException(status_code=404, detail=f"PatchGate run '{run_id}' not found.")
    if current.get("status") != "awaiting_hitl":
        raise HTTPException(
            status_code=409,
            detail=f"PatchGate run '{run_id}' is in status '{current.get('status')}', not awaiting_hitl.",
        )

    token = payload.approval_token
    if payload.approved and token is None:
        token = mint_approval_token(
            run_id=run_id,
            finding_id=current["finding_id"],
            patch_sha256=current.get("patch_sha256", ""),
        )

    updated = resume_patchgate_run(
        run_id,
        approved=payload.approved,
        approval_token=token,
        reason=payload.reason,
        checkpoint_db=db,
        deps=deps,
    )
    return _to_response(updated)


# ---------------------------------------------------------------------------
# Public Rate-Limited Recruiter Demo Endpoints (Zero LLM API Key Burn)
# ---------------------------------------------------------------------------


@router.post("/demo/start", response_model=DemoStartResponse)
def start_public_demo(
    request: Request,
    payload: DemoStartRequest = Body(default_factory=DemoStartRequest),
) -> DemoStartResponse:
    """Run a seeded vulnerability through the 10-node PatchGate graph up to HITL interrupt."""
    limiter: SlidingWindowRateLimiter = request.app.state.demo_limiter
    client_ip = _get_client_ip(request)
    if not limiter.allow(client_ip):
        raise HTTPException(
            status_code=429,
            detail="Rate limit exceeded: max 5 demo starts per minute per IP.",
        )

    db, injected_deps = _get_runtime_context(request)
    demo_dir = Path(tempfile.mkdtemp(prefix="patchgate_api_demo_")).resolve()
    repo_dir = demo_dir / "repo"
    run_id = f"demo-{uuid.uuid4().hex[:12]}"

    prev_sandbox = os.environ.get("PATCHGATE_SANDBOX_MODE")
    os.environ["PATCHGATE_SANDBOX_MODE"] = "subprocess"
    try:
        finding_input, fail_to_pass, pass_to_pass = seed_demo_scenario(
            repo_dir, scenario=payload.scenario
        )
        if injected_deps is not None:
            demo_deps = injected_deps
        elif has_live_llm_keys():
            # Live 4-tier cascade (Tier 1 -> Tier 2 -> Tier 3 -> Tier 4)
            demo_deps = PatchGateDependencies(
                provider_call=None,
                allow_tier3_templates=True,
                sandbox_timeout_s=45,
            )
        else:
            demo_deps = PatchGateDependencies(
                provider_call=offline_template_provider,
                allow_tier3_templates=True,
                sandbox_timeout_s=45,
            )
        state = start_patchgate_run(
            finding_payload=finding_input.model_dump(),
            repo_root=repo_dir,
            checkpoint_db=db,
            run_id=run_id,
            deps=demo_deps,
            repo_slug=os.environ.get("GITHUB_REPOSITORY", "joelaah/compliance-checker"),
            base_branch="main",
        )
        if state.get("status") != "awaiting_hitl":
            _rmtree_windows_safe(demo_dir)
            raise HTTPException(
                status_code=500,
                detail=redact_sensitive_text(
                    f"Demo failed before HITL gate: {state.get('escalation_reason')}"
                ),
            )

        request.app.state.demo_dirs[run_id] = demo_dir
        bundle_dict = state["review_bundle"]
        bundle = ReviewBundle.model_validate(bundle_dict)
        receipt = build_pr_verification_receipt(
            run_id=run_id,
            finding_id=finding_input.finding_id,
            rule_id=finding_input.rule_id,
            severity=finding_input.severity,
            changed_files=bundle.changed_files,
            loc_delta=bundle.loc_delta,
            patch_sha256=bundle.patch_sha256,
            sast_delta=bundle.sast_delta,
            pytest_report=bundle.pytest_report,
            token_ledger=bundle.token_ledger,
            rationale=bundle.rationale,
            fail_to_pass_tests=fail_to_pass,
            pass_to_pass_tests=pass_to_pass,
        )
        return DemoStartResponse(
            run_id=run_id,
            finding_id=finding_input.finding_id,
            scenario=payload.scenario,
            status=state["status"],
            engine=finding_input.engine,
            fallback_tier=str(bundle.token_ledger.get("tier_used", "")),
            tokens_used=int(bundle.token_ledger.get("tokens_used", 0)),
            review_bundle=bundle,
            receipt=receipt,
            node_trace=list(state.get("node_trace", [])),
        )
    except HTTPException:
        raise
    except Exception as exc:
        _rmtree_windows_safe(demo_dir)
        raise HTTPException(status_code=500, detail=redact_sensitive_text(str(exc))) from exc
    finally:
        if prev_sandbox is None:
            os.environ.pop("PATCHGATE_SANDBOX_MODE", None)
        else:
            os.environ["PATCHGATE_SANDBOX_MODE"] = prev_sandbox


@router.post("/demo/{run_id}/decision", response_model=RunStatusResponse)
def decide_public_demo(
    run_id: str,
    payload: DemoDecisionRequest,
    request: Request,
) -> RunStatusResponse:
    """Resume an interrupted demo checkpoint via HITL approve/reject and clean up temp repo."""
    if not run_id.startswith("demo-"):
        raise HTTPException(status_code=400, detail="Invalid demo run_id.")

    db, injected_deps = _get_runtime_context(request)
    demo_deps = injected_deps or PatchGateDependencies(
        provider_call=None if has_live_llm_keys() else offline_template_provider,
        allow_tier3_templates=True,
        sandbox_timeout_s=45,
    )
    current = get_patchgate_run_state(run_id, checkpoint_db=db, deps=demo_deps)
    if current is None:
        raise HTTPException(status_code=404, detail=f"Demo run '{run_id}' not found.")
    if current.get("status") != "awaiting_hitl":
        raise HTTPException(
            status_code=409,
            detail=f"Demo run '{run_id}' is in status '{current.get('status')}', not awaiting_hitl.",
        )

    reset_stub_pr_registry()
    token = None
    if payload.approved:
        token = mint_approval_token(
            run_id=run_id,
            finding_id=current["finding_id"],
            patch_sha256=current.get("patch_sha256", ""),
        )

    # Keep GitHub PR publishing in safe dry-run mode unless PATCHGATE_LIVE_GITHUB=1
    try:
        updated = resume_patchgate_run(
            run_id,
            approved=payload.approved,
            approval_token=token,
            reason=payload.reason,
            checkpoint_db=db,
            deps=demo_deps,
        )
        return _to_response(updated)
    finally:
        demo_dir = request.app.state.demo_dirs.pop(run_id, None)
        if demo_dir is not None:
            _rmtree_windows_safe(Path(demo_dir))


def _resolve_cors_origins() -> list[str]:
    raw = os.environ.get("PATCHGATE_CORS_ORIGINS")
    if not raw:
        return list(DEFAULT_CORS_ORIGINS)
    return [o.strip() for o in raw.split(",") if o.strip()]


def create_app(
    *,
    checkpoint_db: str | Path | None = None,
    deps: Optional[PatchGateDependencies] = None,
    demo_rate_limit: int = 5,
    demo_rate_window_s: float = 60.0,
) -> FastAPI:
    """Create a production-safe FastAPI app hosting PatchGate's HITL & demo routes."""
    # Disable FastAPI >=0.142 native OpenTelemetry hooks so an incompatible
    # opentelemetry-api._logs.get_logger signature cannot break ASGI requests.
    fastapi_kwargs: dict[str, Any] = {}
    if "telemetry" in inspect.signature(FastAPI.__init__).parameters:
        fastapi_kwargs["telemetry"] = {
            "tracing": False,
            "metrics": False,
            "logs": False,
            "auto_configure": False,
        }
    app = FastAPI(
        title="ComplianceShield PatchGate API",
        version="0.1.0",
        description="Bounded LangGraph remediation agent behind a mandatory HITL PR interrupt.",
        **fastapi_kwargs,
    )
    db_path = Path(checkpoint_db) if checkpoint_db else default_checkpoint_db_path()
    app.state.checkpoint_db = db_path
    app.state.patchgate_deps = deps
    app.state.demo_limiter = SlidingWindowRateLimiter(
        max_requests=demo_rate_limit,
        window_seconds=demo_rate_window_s,
    )
    app.state.demo_dirs = {}

    app.add_middleware(
        CORSMiddleware,
        allow_origins=_resolve_cors_origins(),
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["*"],
    )

    @app.get("/health", tags=["system"])
    def health_check() -> dict[str, Any]:
        """Render liveness and configuration check."""
        return {
            "status": "ok",
            "service": "patchgate",
            "live_llm_configured": has_live_llm_keys(),
            "live_github_enabled": os.environ.get("PATCHGATE_LIVE_GITHUB") == "1",
            "checkpoint_db": Path(app.state.checkpoint_db).name,
        }

    @app.get("/", tags=["system"])
    def landing() -> dict[str, Any]:
        """Service overview pointing recruiters to Swagger UI and interactive demo routes."""
        return {
            "service": "ComplianceShield PatchGate API",
            "docs": "/docs",
            "health": "/health",
            "demo_start": "/patchgate/demo/start",
            "live_llm_configured": has_live_llm_keys(),
        }

    app.include_router(router)
    return app


app = create_app()
