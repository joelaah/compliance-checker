"""Deterministic git repository materializer for PatchGate golden benchmark fixtures."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

FIXED_GIT_DATE = "2026-01-01T00:00:00Z"


def materialize_fixture_repo(fixture_dir: str | Path, dest_dir: str | Path) -> str:
    """Copy a benchmark fixture directory into `dest_dir` and commit deterministically.

    Normalizes LF line endings and fixes author/committer timestamps so the resulting
    root `base_commit` SHA-1 is identical across Windows, Linux, and macOS.
    """
    src_root = Path(fixture_dir).resolve()
    dst_root = Path(dest_dir).resolve()
    if not src_root.exists() or not src_root.is_dir():
        raise FileNotFoundError(f"Fixture directory not found: {src_root}")

    if dst_root.exists():
        shutil.rmtree(dst_root, ignore_errors=True)
    dst_root.mkdir(parents=True, exist_ok=True)

    for item in sorted(src_root.rglob("*")):
        if item.name == "__pycache__" or "__pycache__" in item.parts:
            continue
        rel = item.relative_to(src_root)
        target = dst_root / rel
        if item.is_dir():
            target.mkdir(parents=True, exist_ok=True)
        else:
            target.parent.mkdir(parents=True, exist_ok=True)
            raw_text = item.read_text(encoding="utf-8")
            with open(target, "w", encoding="utf-8", newline="\n") as fh:
                fh.write(raw_text.replace("\r\n", "\n"))

    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "PatchGate Benchmark",
        "GIT_AUTHOR_EMAIL": "benchmark@patchgate.local",
        "GIT_AUTHOR_DATE": FIXED_GIT_DATE,
        "GIT_COMMITTER_NAME": "PatchGate Benchmark",
        "GIT_COMMITTER_EMAIL": "benchmark@patchgate.local",
        "GIT_COMMITTER_DATE": FIXED_GIT_DATE,
    }

    subprocess.run(["git", "init", "-b", "main"], cwd=dst_root, env=git_env, check=True, capture_output=True)
    subprocess.run(["git", "add", "-A"], cwd=dst_root, env=git_env, check=True, capture_output=True)
    subprocess.run(
        [
            "git",
            "-c",
            "core.autocrlf=false",
            "-c",
            "user.name=PatchGate Benchmark",
            "-c",
            "user.email=benchmark@patchgate.local",
            "commit",
            "-m",
            "seed benchmark case",
        ],
        cwd=dst_root,
        env=git_env,
        check=True,
        capture_output=True,
    )

    rev = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=dst_root,
        env=git_env,
        check=True,
        capture_output=True,
        text=True,
    )
    return rev.stdout.strip()
