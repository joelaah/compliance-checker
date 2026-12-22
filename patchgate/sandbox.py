"""Sandboxed pytest execution with container --network=none support and Windows fallback."""

from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Optional

from patchgate.schemas import TestReq, TestRes
from patchgate.wall import WallViolation, resolve_safe_path

logger = logging.getLogger(__name__)

DEFAULT_CONTAINER_IMAGE = os.environ.get("PATCHGATE_SANDBOX_IMAGE", "python:3.11-slim")

# Sensitive host variables that must never enter the test sandbox.
_SAFE_ENV_KEYS = (
    "PATH",
    "SYSTEMROOT",
    "COMSPEC",
    "PATHEXT",
    "WINDIR",
    "TEMP",
    "TMP",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
)

_PYTEST_LINE_RE = re.compile(r"^([^\s]+::[^\s]+)\s+(PASSED|FAILED|ERROR|SKIPPED)\b")


def build_scrubbed_env(worktree_path: Path) -> dict[str, str]:
    """Build a minimal environment stripped of all API tokens and cloud credentials."""
    env: dict[str, str] = {}
    for key in _SAFE_ENV_KEYS:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONUTF8"] = "1"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONPATH"] = str(worktree_path)
    return env


def build_container_pytest_cmd(
    *,
    runtime: str,
    worktree_path: str | Path,
    test_targets: list[str],
    image: str = DEFAULT_CONTAINER_IMAGE,
    cpus: str = "1.0",
    memory: str = "512m",
    pids_limit: int = 64,
) -> list[str]:
    """Construct strict `--network=none` container CLI args for `docker` or `podman`."""
    wt = str(Path(worktree_path).resolve())
    targets = test_targets or ["tests"]
    return [
        runtime,
        "run",
        "--rm",
        "--network=none",
        f"--cpus={cpus}",
        f"--memory={memory}",
        f"--pids-limit={pids_limit}",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "-e",
        "PYTHONUTF8=1",
        "-e",
        "PYTHONDONTWRITEBYTECODE=1",
        "-e",
        "PYTHONPATH=/workspace",
        "-v",
        f"{wt}:/workspace:rw",
        "-w",
        "/workspace",
        image,
        "python",
        "-m",
        "pytest",
        "-v",
        "--tb=short",
        *targets,
    ]


def detect_container_runtime() -> Optional[str]:
    """Return an active container runtime (`docker` or `podman`) if its daemon is running."""
    mode = os.environ.get("PATCHGATE_SANDBOX_MODE", "auto").lower()
    if mode == "subprocess":
        return None

    for candidate in ("docker", "podman"):
        if not shutil.which(candidate):
            continue
        try:
            probe = subprocess.run(
                [candidate, "info"],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            if probe.returncode == 0:
                return candidate
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Container runtime probe failed for %s: %s", candidate, exc)
            continue
    return None


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Kill timed-out process and all descendants cleanly on Windows or POSIX."""
    try:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                capture_output=True,
                text=True,
                check=False,
            )
        else:
            import signal

            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)  # type: ignore[attr-defined]
    except (OSError, subprocess.SubprocessError) as exc:
        try:
            proc.kill()
        except OSError as kill_exc:
            logger.debug("Fallback proc.kill failed (%s): %s", exc, kill_exc)


def _parse_pytest_output(stdout: str) -> tuple[list[str], list[str]]:
    passed_ids: list[str] = []
    failed_ids: list[str] = []
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        m = _PYTEST_LINE_RE.match(line)
        if m:
            node_id, outcome = m.group(1), m.group(2)
            if outcome == "PASSED":
                passed_ids.append(node_id)
            elif outcome in ("FAILED", "ERROR"):
                failed_ids.append(node_id)
        elif line.startswith("FAILED "):
            node_id = line[len("FAILED ") :].split(" - ", 1)[0].strip()
            if node_id and node_id not in failed_ids:
                failed_ids.append(node_id)
        elif line.startswith("ERROR "):
            node_id = line[len("ERROR ") :].split(" - ", 1)[0].strip()
            if node_id and node_id not in failed_ids:
                failed_ids.append(node_id)
    return passed_ids, failed_ids


def _compute_regressions(
    baseline_passed: list[str],
    passed_ids: list[str],
    failed_ids: list[str],
    returncode: int,
) -> list[str]:
    if not baseline_passed:
        return []
    regressions: list[str] = []
    passed_set = set(passed_ids)
    failed_set = set(failed_ids)
    for test_id in baseline_passed:
        if test_id in failed_set or returncode != 0 and test_id not in passed_set:
            regressions.append(test_id)
    return regressions


def _validate_test_targets(worktree_root: Path, test_targets: list[str]) -> list[str]:
    if not test_targets:
        return ["tests"]
    safe_targets: list[str] = []
    for raw_target in test_targets:
        # Support pytest node IDs like `tests/test_app.py::test_fn`
        path_part, sep, node_suffix = raw_target.partition("::")
        _, rel_posix = resolve_safe_path(
            worktree_root,
            path_part,
            must_exist=True,
            allow_dir=True,
        )
        safe_targets.append(f"{rel_posix}{sep}{node_suffix}" if sep else rel_posix)
    return safe_targets


def run_sandbox_pytest(req: TestReq) -> TestRes:
    """Execute pytest inside an isolated worktree sandbox and diff against `baseline_passed`."""
    wt_root = Path(req.worktree_path).resolve()
    if not wt_root.exists() or not wt_root.is_dir():
        return TestRes(
            passed=False,
            stderr_tail=f"Worktree does not exist: {wt_root}",
            sandbox_mode="error",
        )

    try:
        safe_targets = _validate_test_targets(wt_root, req.test_targets)
    except WallViolation as exc:
        return TestRes(passed=False, stderr_tail=str(exc), sandbox_mode="wall_rejected")

    runtime = detect_container_runtime()
    if runtime:
        cmd = build_container_pytest_cmd(
            runtime=runtime,
            worktree_path=wt_root,
            test_targets=safe_targets,
        )
        env = build_scrubbed_env(wt_root)
        sandbox_mode = f"container:{runtime}"
    else:
        cmd = [sys.executable, "-m", "pytest", "-v", "--tb=short", *safe_targets]
        env = build_scrubbed_env(wt_root)
        sandbox_mode = "subprocess"

    popen_kwargs: dict = {
        "cwd": str(wt_root),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    else:
        popen_kwargs["start_new_session"] = True

    proc = subprocess.Popen(cmd, **popen_kwargs)
    try:
        stdout, stderr = proc.communicate(timeout=req.timeout_s)
    except subprocess.TimeoutExpired:
        _kill_process_tree(proc)
        try:
            stdout, stderr = proc.communicate(timeout=3)
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("Post-timeout sandbox communicate failed: %s", exc)
            stdout, stderr = "", ""
        tail = (stderr or stdout or "")[-1500:]
        return TestRes(
            passed=False,
            failed_ids=["<timeout>"],
            stderr_tail=f"Sandbox pytest killed after {req.timeout_s}s timeout.\n{tail}".strip(),
            regressions=list(req.baseline_passed),
            sandbox_mode=sandbox_mode,
        )

    passed_ids, failed_ids = _parse_pytest_output(stdout)
    regressions = _compute_regressions(
        req.baseline_passed, passed_ids, failed_ids, proc.returncode
    )
    combined_tail = (stderr.strip() or stdout.strip())[-1500:]
    passed = proc.returncode == 0 and len(failed_ids) == 0 and len(regressions) == 0

    return TestRes(
        passed=passed,
        passed_ids=passed_ids,
        failed_ids=failed_ids,
        stderr_tail="" if passed else combined_tail,
        regressions=regressions,
        sandbox_mode=sandbox_mode,
    )
