"""FastAPI HITL pause/resume endpoints for PatchGate."""

from __future__ import annotations

from pathlib import Path
from typing import Any, Literal, Optional

from fastapi import APIRouter, FastAPI, HTTPException, Request
from pydantic import BaseModel, Field

from cortex_rag.config import settings
from patchgate.graph import (
    PatchGateDependencies,
    default_checkpoint_db_path,
    get_patchgate_run_state,
    resume_patchgate_run,
    start_patchgate_run,
)
from patchgate.schemas import DEFAULT_MAX_ATTEMPTS, FindingInput, ReviewBundle
from patchgate.wall import mint_approval_token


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


class RunStatusResponse(BaseModel):
    """Persisted checkpoint status and HITL review bundle response."""

    run_id: str
    finding_id: str
    status: Literal["running", "awaiting_hitl", "published", "escalated"]
    review_bundle: Optional[ReviewBundle] = None
    pr_result: Optional[dict[str, Any]] = None
    escalation_reason: Optional[str] = None
    node_trace: list[str] = Field(default_factory=list)


router = APIRouter(prefix="/patchgate", tags=["patchgate"])


def _get_runtime_context(request: Request) -> tuple[Path, Optional[PatchGateDependencies]]:
    db = getattr(request.app.state, "checkpoint_db", None) or default_checkpoint_db_path()
    deps = getattr(request.app.state, "patchgate_deps", None)
    return Path(db), deps


def _to_response(state: dict[str, Any]) -> RunStatusResponse:
    bundle_data = state.get("review_bundle")
    bundle = ReviewBundle.model_validate(bundle_data) if isinstance(bundle_data, dict) else None
    return RunStatusResponse(
        run_id=state["run_id"],
        finding_id=state.get("finding_id", ""),
        status=state["status"],
        review_bundle=bundle,
        pr_result=state.get("pr_result"),
        escalation_reason=state.get("escalation_reason"),
        node_trace=list(state.get("node_trace", [])),
    )


@router.post("/runs", response_model=RunStatusResponse)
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


@router.get("/runs/{run_id}", response_model=RunStatusResponse)
def get_patchgate_run(run_id: str, request: Request) -> RunStatusResponse:
    """Inspect persisted checkpoint state and pending HITL ReviewBundle."""
    db, deps = _get_runtime_context(request)
    state = get_patchgate_run_state(run_id, checkpoint_db=db, deps=deps)
    if state is None:
        raise HTTPException(status_code=404, detail=f"PatchGate run '{run_id}' not found.")
    return _to_response(state)


@router.post("/runs/{run_id}/decision", response_model=RunStatusResponse)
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


def create_app(
    *,
    checkpoint_db: str | Path | None = None,
    deps: Optional[PatchGateDependencies] = None,
) -> FastAPI:
    """Create a FastAPI app hosting PatchGate's HITL pause/resume routes."""
    app = FastAPI(title="PatchGate HITL API", version="0.1.0")
    app.state.checkpoint_db = Path(checkpoint_db) if checkpoint_db else default_checkpoint_db_path()
    app.state.patchgate_deps = deps
    app.include_router(router)
    return app


app = create_app()
