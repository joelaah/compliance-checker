"""Isolated git worktree lifecycle manager and diff applicator for PatchGate."""

from __future__ import annotations

import difflib
import gc
import logging
import os
import shutil
import stat
import subprocess
import tempfile
import time
from pathlib import Path
from typing import Callable, Optional

from patchgate.schemas import ApplyReq, ApplyRes
from patchgate.wall import (
    WallViolation,
    check_blast_radius,
    compute_diff_stats,
    compute_patch_sha256,
    resolve_safe_path,
    scan_secrets_in_diff,
    validate_candidate_proposal,
)


def _handle_remove_readonly(func: Callable[..., object], path: str, exc: BaseException) -> None:
    """Clear read-only attributes on Windows before retrying file/dir deletion."""
    try:
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        func(path)
    except OSError:
        pass


def _rmtree_windows_safe(path: Path, retries: int = 5, delay_s: float = 0.15) -> None:
    """Remove a directory tree safely even under transient Windows file locks."""
    if not path.exists():
        return
    for attempt in range(retries):
        try:
            shutil.rmtree(path, onerror=_handle_remove_readonly)  # type: ignore[arg-type]
            if not path.exists():
                return
        except OSError:
            gc.collect()
            time.sleep(delay_s * (attempt + 1))
    if path.exists():
        shutil.rmtree(path, ignore_errors=True)


def git_commit_local(repo_dir: str | Path, message: str) -> None:
    """Commit staged changes with explicit local identity (safe without global ~/.gitconfig)."""
    repo = Path(repo_dir).resolve()
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "-c",
            "user.name=PatchGate Bot",
            "-c",
            "user.email=patchgate@local",
            "commit",
            "-m",
            message,
        ],
        check=True,
        capture_output=True,
        text=True,
    )


def create_worktree(repo_root: str | Path, base_commit: str = "HEAD") -> Path:
    """Create a detached ephemeral git worktree outside `repo_root`."""
    repo = Path(repo_root).resolve()
    wt_dir = Path(tempfile.mkdtemp(prefix="patchgate_wt_")).resolve()

    proc = subprocess.run(
        ["git", "-C", str(repo), "worktree", "add", "--detach", str(wt_dir), base_commit],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        _rmtree_windows_safe(wt_dir)
        raise RuntimeError(
            f"Failed to create git worktree at {wt_dir} from {base_commit}: {proc.stderr.strip()}"
        )
    return wt_dir


def remove_worktree(repo_root: str | Path, worktree_path: str | Path) -> None:
    """Force-remove an ephemeral git worktree and prune git administrative records."""
    repo = Path(repo_root).resolve()
    wt = Path(worktree_path).resolve()

    subprocess.run(
        ["git", "-C", str(repo), "worktree", "remove", "--force", str(wt)],
        capture_output=True,
        text=True,
        check=False,
    )
    if wt.exists():
        _rmtree_windows_safe(wt)
    subprocess.run(
        ["git", "-C", str(repo), "worktree", "prune"],
        capture_output=True,
        text=True,
        check=False,
    )


def list_worktrees(repo_root: str | Path) -> list[Path]:
    """Return all registered git worktree paths for `repo_root`."""
    repo = Path(repo_root).resolve()
    proc = subprocess.run(
        ["git", "-C", str(repo), "worktree", "list", "--porcelain"],
        capture_output=True,
        text=True,
        check=False,
    )
    paths: list[Path] = []
    for line in proc.stdout.splitlines():
        if line.startswith("worktree "):
            paths.append(Path(line[len("worktree ") :].strip()).resolve())
    return paths


class WorktreeSession:
    """Context manager guaranteeing ephemeral worktree cleanup on exit."""

    def __init__(self, repo_root: str | Path, base_commit: str = "HEAD"):
        self.repo_root = Path(repo_root).resolve()
        self.base_commit = base_commit
        self.worktree_path: Optional[Path] = None

    def __enter__(self) -> Path:
        self.worktree_path = create_worktree(self.repo_root, self.base_commit)
        return self.worktree_path

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        if self.worktree_path is not None:
            remove_worktree(self.repo_root, self.worktree_path)
            self.worktree_path = None


def _compute_fallback_diff(rel_posix: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{rel_posix}",
            tofile=f"b/{rel_posix}",
            n=3,
        )
    )


def git_apply_and_diff(req: ApplyReq) -> ApplyRes:
    """Apply validated FileEdits inside `worktree_path` and produce a guarded unified diff."""
    wt_root = Path(req.worktree_path).resolve()
    if not wt_root.exists() or not wt_root.is_dir():
        return ApplyRes(applied=False, error=f"Worktree does not exist: {wt_root}")

    try:
        proposal, proposed_contents = validate_candidate_proposal(
            wt_root,
            {"edits": [e.model_dump() for e in req.edits], "rationale": "apply_edits"},
            forbidden_paths=req.forbidden_paths,
        )
    except (WallViolation, ValueError) as exc:
        return ApplyRes(applied=False, error=str(exc))

    # Snapshot originals so any downstream blast-radius or secret failure rolls back cleanly.
    originals: dict[Path, str] = {}
    try:
        for rel_posix, new_text in proposed_contents.items():
            safe_path, _ = resolve_safe_path(wt_root, rel_posix, must_exist=True)
            originals[safe_path] = safe_path.read_text(encoding="utf-8", errors="replace")
            safe_path.write_text(new_text, encoding="utf-8")

        diff_proc = subprocess.run(
            ["git", "-C", str(wt_root), "diff", "--no-ext-diff", "--unified=3", "--", *proposed_contents.keys()],
            capture_output=True,
            text=True,
            check=False,
        )
        unified_diff = diff_proc.stdout
        if not unified_diff.strip():
            # File may be untracked in a synthetic test worktree; build deterministic diff.
            chunks = [
                _compute_fallback_diff(rel_posix, originals[wt_root / rel_posix], new_text)
                for rel_posix, new_text in proposed_contents.items()
            ]
            unified_diff = "".join(chunks)

        if not unified_diff.strip():
            raise WallViolation("Edits produced an empty diff (no-op).")

        loc_delta, diff_files = compute_diff_stats(unified_diff)
        changed_files = diff_files or list(proposed_contents.keys())
        check_blast_radius(changed_files, loc_delta)

        secret_hits = scan_secrets_in_diff(unified_diff)
        if secret_hits:
            raise WallViolation(f"Secret denylist triggered in diff: {'; '.join(secret_hits)}")

        patch_sha256 = compute_patch_sha256(unified_diff)
        return ApplyRes(
            applied=True,
            unified_diff=unified_diff,
            loc_delta=loc_delta,
            patch_sha256=patch_sha256,
            changed_files=changed_files,
        )
    except Exception as exc:
        for path_obj, orig_text in originals.items():
            try:
                path_obj.write_text(orig_text, encoding="utf-8")
            except OSError as restore_exc:
                logging.getLogger(__name__).warning(
                    "Failed to roll back %s during patch error recovery: %s", path_obj, restore_exc
                )
        return ApplyRes(applied=False, error=str(exc))
