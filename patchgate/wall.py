"""Pure-Python deterministic security wall and guardrail enforcement for PatchGate.

Zero LLM trust: enforces path-jail, Windows/POSIX canonicalization, symlink escape
prevention, forbidden/test-tampering paths, blast-radius caps, ast.parse syntax checks,
secret denylist, ComplianceShield SAST re-scan, patch_sha256 cycle detection,
step/token budget accounting, and HMAC-SHA256 HITL approval token verification.
"""

from __future__ import annotations

import ast
import fnmatch
import hashlib
import hmac
import json
import os
import re
import secrets
import time
from base64 import urlsafe_b64decode, urlsafe_b64encode
from pathlib import Path, PurePosixPath
from typing import Any, Iterable, Optional

from cortex_rag.stage1_scanner import scan_code_string
from patchgate.schemas import (
    HARD_STEP_CAP,
    HARD_TOKEN_BUDGET,
    MAX_CHANGED_FILES,
    MAX_LOC_DELTA,
    MIN_TOKEN_RESERVE,
    PatchAttemptDigest,
    PatchProposal,
)

# Ephemeral process-local fallback secret when PATCHGATE_HMAC_SECRET is unset.
_PROCESS_HITL_SECRET_BYTES: bytes = secrets.token_bytes(32)

# Sensitive paths permanently blocked from read or write inside any worktree.
BLOCKED_SENSITIVE_NAMES = {
    ".git",
    ".env",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "id_rsa",
    "id_ed25519",
}
BLOCKED_SENSITIVE_SUFFIXES = (".pem", ".key", ".p12", ".pfx")

# Windows reserved DOS device names (case-insensitive, with or without extension).
_WINDOWS_RESERVED_DEVICES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}

# Default paths protected from LLM patch edits (anti-test-tampering & wall integrity).
DEFAULT_FORBIDDEN_GLOBS = (
    "tests/*",
    "tests/**",
    "test/*",
    "test/**",
    "evals/*",
    "evals/**",
    "__tests__/*",
    "__tests__/**",
    "**/test_*.py",
    "**/*_test.py",
    "**/conftest.py",
    ".github/*",
    ".github/**",
    "pyproject.toml",
    "setup.py",
    "setup.cfg",
    "pytest.ini",
    "tox.ini",
    "cortex_rag/stage1_scanner.py",
    "patchgate/wall.py",
)

# High-confidence secret patterns blocked on any added/modified diff lines.
SECRET_DENYLIST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS Access Key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("OpenAI / LLM Key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b")),
    ("GitHub Token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("Groq API Key", re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b")),
    ("Google API Key", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----")),
    ("Embedded DB Credential", re.compile(r"(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]+@")),
    ("Slack Token", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
)


class WallViolation(ValueError):
    """Raised when a deterministic wall guardrail rejects an input or patch."""

    def __init__(self, reason: str, stage: str = "wall"):
        super().__init__(reason)
        self.reason = reason
        self.stage = stage


def _get_hitl_secret(secret: Optional[str] = None) -> bytes:
    raw = secret or os.environ.get("PATCHGATE_HMAC_SECRET") or os.environ.get("PATCHGATE_HITL_SECRET")
    if raw:
        return raw.encode("utf-8")
    return _PROCESS_HITL_SECRET_BYTES


def redact_sensitive_text(text: str) -> str:
    """Redact HTTP auth headers, query keys, and token-shaped strings from logs/traces."""
    if not text:
        return text
    cleaned = re.sub(r"(?i)(authorization\s*:\s*bearer\s+)[^\s,;\"']+", r"\1[REDACTED]", text)
    cleaned = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._\-]{12,}", r"\1[REDACTED]", cleaned)
    cleaned = re.sub(r"(?i)([?&](?:key|api_key|token|access_token)=)[^&\s\"']+", r"\1[REDACTED]", cleaned)
    for _, pat in SECRET_DENYLIST_PATTERNS:
        cleaned = pat.sub("[REDACTED_SECRET]", cleaned)
    return cleaned


def normalize_rel_posix(path_str: str) -> str:
    """Normalize slash separators into a clean relative POSIX path string."""
    cleaned = path_str.replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _validate_raw_path_tokens(raw_path: str) -> None:
    if not raw_path or not raw_path.strip():
        raise WallViolation("Path must be non-empty.")
    if "\x00" in raw_path:
        raise WallViolation("Path contains null byte.")
    normalized = raw_path.replace("\\", "/")
    if normalized.startswith("//"):
        raise WallViolation("UNC or network share paths are forbidden.")
    for part in PurePosixPath(normalized).parts:
        stem = part.split(".")[0].upper()
        if stem in _WINDOWS_RESERVED_DEVICES:
            raise WallViolation(f"Reserved device name '{part}' is forbidden.")


def _check_sensitive_parts(rel_posix: str) -> None:
    parts = [p.lower() for p in PurePosixPath(rel_posix).parts if p not in ("", ".")]
    for part in parts:
        if part in BLOCKED_SENSITIVE_NAMES or part.startswith(".env."):
            raise WallViolation(f"Access to sensitive path component '{part}' is blocked.")
    if parts:
        last = parts[-1]
        if last.endswith(BLOCKED_SENSITIVE_SUFFIXES) or last.startswith("secrets."):
            raise WallViolation(f"Access to sensitive credential file '{last}' is blocked.")


def _check_symlink_components(worktree_root: Path, candidate: Path) -> None:
    """Verify no intermediate or final path segment inside worktree is a symlink escaping the jail."""
    root_real = worktree_root.resolve(strict=False)
    try:
        rel_parts = candidate.relative_to(worktree_root).parts
    except ValueError:
        rel_parts = ()

    cur = worktree_root
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            resolved = cur.resolve(strict=False)
            if not resolved.is_relative_to(root_real):
                raise WallViolation(f"Symlink escape detected at '{cur}' -> '{resolved}'.")
    if candidate.exists() and candidate.is_symlink():
        resolved = candidate.resolve(strict=False)
        if not resolved.is_relative_to(root_real):
            raise WallViolation(f"Symlink escape detected at '{candidate}' -> '{resolved}'.")


def resolve_safe_path(
    worktree_root: str | Path,
    target_path: str,
    *,
    must_exist: bool = False,
    allow_dir: bool = False,
) -> tuple[Path, str]:
    """Canonicalize and enforce strict path-jail inside `worktree_root`.

    Returns `(resolved_target_path, relative_posix_path)`.
    """
    _validate_raw_path_tokens(target_path)

    root_input = Path(worktree_root)
    root_real = root_input.resolve(strict=False)

    raw_norm = target_path.replace("\\", "/")
    candidate_input = Path(raw_norm)

    # Handle explicit absolute paths (including Windows drive letters with different casing)
    if candidate_input.is_absolute() or re.match(r"^[A-Za-z]:", raw_norm):
        cand_resolved = candidate_input.resolve(strict=False)
        if not cand_resolved.is_relative_to(root_real):
            raise WallViolation(f"Path '{target_path}' escapes worktree jail '{root_real}'.")
        rel_from_root = cand_resolved.relative_to(root_real)
        candidate_for_symlink = root_input / rel_from_root
        _check_symlink_components(root_input, candidate_for_symlink)
        target_real = cand_resolved
    else:
        if ".." in PurePosixPath(raw_norm).parts:
            # Resolve and still validate jail; explicit '..' escapes immediately if outside.
            pass
        joined = root_input / raw_norm
        _check_symlink_components(root_input, joined)
        target_real = joined.resolve(strict=False)

    if not target_real.is_relative_to(root_real):
        raise WallViolation(f"Path traversal outside worktree jail rejected: '{target_path}'.")

    if target_real == root_real and not allow_dir:
        raise WallViolation("Target path cannot refer to the worktree root directory itself.")

    rel_posix = target_real.relative_to(root_real).as_posix()
    _check_sensitive_parts(rel_posix)

    if must_exist and not target_real.exists():
        raise WallViolation(f"Target path does not exist inside worktree: '{rel_posix}'.")
    if target_real.exists() and target_real.is_dir() and not allow_dir:
        raise WallViolation(f"Target path is a directory, expected a file: '{rel_posix}'.")

    return target_real, rel_posix


def is_forbidden_edit_path(
    rel_posix: str,
    extra_forbidden_paths: Optional[Iterable[str]] = None,
) -> tuple[bool, str]:
    """Check whether a relative POSIX path is protected against LLM modification."""
    norm = normalize_rel_posix(rel_posix)
    norm_lower = norm.lower()
    posix_obj = PurePosixPath(norm_lower)
    parts = posix_obj.parts

    # Test directories and test file naming conventions
    if parts and parts[0] in ("tests", "test", "evals", "__tests__"):
        return True, f"Modifications to test/eval directory '{parts[0]}' are forbidden."
    if parts and (
        parts[-1].startswith("test_")
        or parts[-1].endswith("_test.py")
        or parts[-1] == "conftest.py"
    ):
        return True, f"Modifications to test file '{norm}' are forbidden."

    for pattern in DEFAULT_FORBIDDEN_GLOBS:
        pat = normalize_rel_posix(pattern).lower()
        if fnmatch.fnmatch(norm_lower, pat) or posix_obj.match(pat):
            return True, f"Path '{norm}' matches protected pattern '{pattern}'."

    for extra in extra_forbidden_paths or ():
        ex_norm = normalize_rel_posix(extra).lower().rstrip("/")
        if not ex_norm:
            continue
        if (
            norm_lower == ex_norm
            or norm_lower.startswith(f"{ex_norm}/")
            or fnmatch.fnmatch(norm_lower, ex_norm)
        ):
            return True, f"Path '{norm}' is listed in finding forbidden_paths ('{extra}')."

    return False, ""


def compute_diff_stats(unified_diff: str) -> tuple[int, list[str]]:
    """Return `(loc_delta, changed_files)` from a git unified diff."""
    changed_files: list[str] = []
    seen: set[str] = set()
    loc_delta = 0

    for line in unified_diff.splitlines():
        if line.startswith("+++ b/"):
            fpath = line[6:].strip()
            if fpath and fpath != "/dev/null" and fpath not in seen:
                seen.add(fpath)
                changed_files.append(fpath)
        elif line.startswith("--- a/"):
            fpath = line[6:].strip()
            if fpath and fpath != "/dev/null" and fpath not in seen:
                # Handles pure deletions if +++ is /dev/null
                pass
        elif (line.startswith("+") and not line.startswith("+++")) or (
            line.startswith("-") and not line.startswith("---")
        ):
            loc_delta += 1

    return loc_delta, changed_files


def check_blast_radius(
    changed_files: list[str],
    loc_delta: int,
    max_files: int = MAX_CHANGED_FILES,
    max_loc: int = MAX_LOC_DELTA,
) -> None:
    """Enforce hard diff blast-radius caps (<= 3 files, <= 120 LOC)."""
    unique_files = list(dict.fromkeys(changed_files))
    if len(unique_files) > max_files:
        raise WallViolation(
            f"Blast radius exceeded: {len(unique_files)} files changed (limit: {max_files})."
        )
    if loc_delta > max_loc:
        raise WallViolation(
            f"Blast radius exceeded: {loc_delta} LOC delta (limit: {max_loc})."
        )


def validate_python_ast(source: str, file_path: str) -> None:
    """Parse Python source with stdlib `ast.parse` to reject syntax errors before verification."""
    suffix = Path(file_path).suffix.lower()
    if suffix not in (".py", ".pyi"):
        return
    try:
        ast.parse(source, filename=file_path)
    except SyntaxError as exc:
        raise WallViolation(
            f"Python AST syntax error in '{file_path}' at line {exc.lineno}: {exc.msg}"
        ) from exc


def scan_secrets_in_text(text: str, file_path: str = "diff.py") -> list[str]:
    """Return list of secret-denylist matches found in added lines or code text."""
    hits: list[str] = []
    for label, pattern in SECRET_DENYLIST_PATTERNS:
        if pattern.search(text):
            hits.append(f"{label} matched in {file_path}")

    for finding in scan_code_string(text, file_path=file_path):
        if finding.rule_id.startswith("SEC-SECRET-"):
            hits.append(f"{finding.rule_id} at line {finding.line}: {finding.title}")
    return hits


def scan_secrets_in_diff(unified_diff: str) -> list[str]:
    """Scan only added lines in a unified diff against secret denylists."""
    hits: list[str] = []
    current_file = "patch.py"
    added_lines: list[str] = []

    def _flush() -> None:
        if added_lines:
            hits.extend(scan_secrets_in_text("\n".join(added_lines), file_path=current_file))

    for line in unified_diff.splitlines():
        if line.startswith("+++ b/"):
            _flush()
            added_lines = []
            current_file = line[6:].strip() or "patch.py"
        elif line.startswith("+") and not line.startswith("+++"):
            added_lines.append(line[1:])
    _flush()
    return hits


def run_sast_wall_scan(
    worktree_root: str | Path,
    changed_files: list[str],
    rule_ids: Optional[list[str]] = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Run ComplianceShield's deterministic Stage 1 SAST engine on changed worktree files."""
    all_findings: list[dict[str, Any]] = []
    rule_filter = set(rule_ids or [])

    for rel_path in changed_files:
        safe_path, rel_posix = resolve_safe_path(worktree_root, rel_path, must_exist=True)
        content = safe_path.read_text(encoding="utf-8", errors="replace")
        raw_findings = scan_code_string(content, file_path=rel_posix)
        for f in raw_findings:
            if rule_filter and f.rule_id not in rule_filter:
                continue
            all_findings.append(f.model_dump())

    return len(all_findings) == 0, all_findings


def compute_patch_sha256(unified_diff: str) -> str:
    """Compute canonical SHA-256 hex digest of a unified diff."""
    normalized = unified_diff.replace("\r\n", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def is_duplicate_patch_hash(
    patch_sha256: str,
    attempt_history: Iterable[PatchAttemptDigest | dict[str, Any]],
) -> bool:
    """Return True if `patch_sha256` already occurred in prior failed attempts (cycle detected)."""
    if not patch_sha256:
        return False
    for entry in attempt_history:
        existing = entry["patch_sha256"] if isinstance(entry, dict) else entry.patch_sha256
        if existing == patch_sha256:
            return True
    return False


def check_budget_and_termination(
    *,
    attempt_count: int,
    step_count: int,
    token_budget_remaining: int,
    max_attempts: int = 4,
    patch_sha256: Optional[str] = None,
    attempt_history: Optional[Iterable[PatchAttemptDigest | dict[str, Any]]] = None,
) -> tuple[bool, Optional[str]]:
    """Return `(should_terminate, reason)` according to hard PatchGate bounds."""
    if attempt_count >= max_attempts:
        return True, f"Attempt limit reached ({attempt_count}/{max_attempts})."
    if step_count >= HARD_STEP_CAP:
        return True, f"Step cap reached ({step_count}/{HARD_STEP_CAP})."
    if token_budget_remaining < MIN_TOKEN_RESERVE:
        return True, f"Token budget exhausted ({token_budget_remaining} < {MIN_TOKEN_RESERVE})."
    if patch_sha256 and attempt_history and is_duplicate_patch_hash(patch_sha256, attempt_history):
        return True, f"Duplicate patch_sha256 cycle detected ({patch_sha256[:12]})."
    return False, None


def consume_budget(
    *,
    step_count: int,
    token_budget_remaining: int,
    tokens_used: int = 0,
    steps_increment: int = 1,
) -> tuple[int, int]:
    """Monotonically advance step_count and decrement token_budget_remaining."""
    if tokens_used < 0 or steps_increment < 0:
        raise ValueError("Budget consumption increments must be non-negative.")
    new_steps = step_count + steps_increment
    new_budget = max(0, min(HARD_TOKEN_BUDGET, token_budget_remaining - tokens_used))
    return new_steps, new_budget


def validate_candidate_proposal(
    worktree_root: str | Path,
    proposal_data: dict[str, Any] | PatchProposal,
    *,
    target_rule_id: Optional[str] = None,
    forbidden_paths: Optional[list[str]] = None,
    baseline_sast_count: Optional[int] = None,
) -> tuple[PatchProposal, dict[str, str]]:
    """Validate PatchProposal schema, path-jail, forbidden paths, AST syntax, and secrets.

    Does NOT mutate git; returns `(validated_proposal, proposed_file_contents_by_rel_posix)`.
    """
    proposal = (
        proposal_data
        if isinstance(proposal_data, PatchProposal)
        else PatchProposal.model_validate(proposal_data)
    )

    edits_by_file: dict[str, list[Any]] = {}
    for edit in proposal.edits:
        safe_path, rel_posix = resolve_safe_path(worktree_root, edit.file_path, must_exist=True)
        forbidden, reason = is_forbidden_edit_path(rel_posix, forbidden_paths)
        if forbidden:
            raise WallViolation(reason, stage="wall")
        edits_by_file.setdefault(rel_posix, []).append((safe_path, edit))

    if len(edits_by_file) > MAX_CHANGED_FILES:
        raise WallViolation(
            f"Too many changed files: {len(edits_by_file)} (max {MAX_CHANGED_FILES}).",
            stage="wall",
        )

    proposed_contents: dict[str, str] = {}
    for rel_posix, items in edits_by_file.items():
        safe_path = items[0][0]
        orig_text = safe_path.read_text(encoding="utf-8", errors="replace")
        lines = orig_text.splitlines(keepends=True)

        # Apply edits from bottom to top so line numbers remain stable across multiple hunks.
        sorted_edits = sorted((it[1] for it in items), key=lambda e: e.start_line, reverse=True)
        prev_start: Optional[int] = None
        for ed in sorted_edits:
            if prev_start is not None and ed.end_line >= prev_start:
                raise WallViolation(f"Overlapping edits in '{rel_posix}'.", stage="wall")
            if ed.start_line > len(lines) + 1 or ed.end_line > len(lines):
                raise WallViolation(
                    f"Edit line range {ed.start_line}-{ed.end_line} out of bounds for '{rel_posix}' ({len(lines)} lines).",
                    stage="wall",
                )
            prev_start = ed.start_line
            rep = ed.replacement
            if rep and not rep.endswith("\n") and (
                ed.end_line < len(lines) or (lines and lines[ed.end_line - 1].endswith("\n"))
            ):
                rep += "\n"
            lines[ed.start_line - 1 : ed.end_line] = [rep] if rep else []

        new_text = "".join(lines)
        validate_python_ast(new_text, rel_posix)
        secret_hits = scan_secrets_in_text(new_text, file_path=rel_posix)
        if secret_hits:
            raise WallViolation(f"Secret denylist triggered: {'; '.join(secret_hits)}", stage="wall")

        if target_rule_id:
            sast_hits = [
                f for f in scan_code_string(new_text, file_path=rel_posix) if f.rule_id == target_rule_id
            ]
            if sast_hits:
                raise WallViolation(
                    f"Target rule {target_rule_id} still triggers in '{rel_posix}' line {sast_hits[0].line}.",
                    stage="sast",
                )

        if baseline_sast_count is not None:
            all_hits = scan_code_string(new_text, file_path=rel_posix)
            if len(all_hits) > baseline_sast_count:
                raise WallViolation(
                    f"SAST regression in '{rel_posix}': {len(all_hits)} findings > baseline {baseline_sast_count}.",
                    stage="sast",
                )

        proposed_contents[rel_posix] = new_text

    return proposal, proposed_contents


# ---------------------------------------------------------------------------
# HITL Cryptographic Approval Tokens (HMAC-SHA256)
# ---------------------------------------------------------------------------


def mint_approval_token(
    *,
    run_id: str,
    finding_id: str,
    patch_sha256: str,
    ttl_seconds: int = 3600,
    secret: Optional[str] = None,
) -> str:
    """Mint a signed, time-bounded HITL approval token bound to run/finding/patch."""
    payload = {
        "run_id": run_id,
        "finding_id": finding_id,
        "patch_sha256": patch_sha256,
        "exp": int(time.time()) + ttl_seconds,
        "nonce": secrets.token_hex(8),
    }
    raw_bytes = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    b64_payload = urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
    sig = hmac.new(_get_hitl_secret(secret), b64_payload.encode("ascii"), hashlib.sha256).hexdigest()
    return f"pg1.{b64_payload}.{sig}"


def verify_approval_token(
    token: Optional[str],
    *,
    finding_id: str,
    patch_sha256: Optional[str] = None,
    run_id: Optional[str] = None,
    secret: Optional[str] = None,
) -> tuple[bool, str]:
    """Verify HMAC signature, expiration, and finding/patch binding of an HITL token."""
    if not token or not isinstance(token, str):
        return False, "Missing HITL approval_token."

    parts = token.split(".")
    if len(parts) != 3 or parts[0] != "pg1":
        return False, "Malformed approval_token format."

    _, b64_payload, provided_sig = parts
    expected_sig = hmac.new(
        _get_hitl_secret(secret), b64_payload.encode("ascii"), hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(provided_sig, expected_sig):
        return False, "Invalid approval_token signature."

    try:
        padded = b64_payload + "=" * (-len(b64_payload) % 4)
        payload = json.loads(urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        return False, "Corrupted approval_token payload."

    if int(payload.get("exp", 0)) < int(time.time()):
        return False, "Expired approval_token."
    if payload.get("finding_id") != finding_id:
        return False, "approval_token finding_id mismatch."
    if run_id is not None and payload.get("run_id") != run_id:
        return False, "approval_token run_id mismatch."
    if patch_sha256 is not None and payload.get("patch_sha256") != patch_sha256:
        return False, "approval_token patch_sha256 mismatch."

    return True, "ok"
