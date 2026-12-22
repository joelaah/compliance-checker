"""Bounded AST code slicer and caller locator protected by PatchGate's path-jail."""

from __future__ import annotations

import ast
import hashlib
import logging
import os
from pathlib import Path
from typing import Optional

from patchgate.schemas import SliceReq, SliceRes
from patchgate.wall import BLOCKED_SENSITIVE_NAMES, resolve_safe_path

logger = logging.getLogger(__name__)

_IGNORED_CALLER_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".lancedb",
    ".pytest_cache",
    "build",
    "dist",
    *BLOCKED_SENSITIVE_NAMES,
}


def _extract_python_imports(tree: ast.AST, lines: list[str]) -> list[str]:
    imports: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            lineno = getattr(node, "lineno", None)
            if lineno and 1 <= lineno <= len(lines):
                imports.append(lines[lineno - 1].strip())
    return list(dict.fromkeys(imports))


def _find_target_span(
    tree: ast.AST,
    total_lines: int,
    symbol_or_line: str | int,
    max_lines: int,
) -> tuple[int, int, Optional[str]]:
    """Return 1-based `(start_line, end_line, symbol_name)` bounded by `max_lines`."""
    candidates: list[ast.AST] = [
        n
        for n in ast.walk(tree)
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        and hasattr(n, "lineno")
        and hasattr(n, "end_lineno")
    ]

    target_line: Optional[int] = None
    target_symbol: Optional[str] = None
    if isinstance(symbol_or_line, int):
        target_line = symbol_or_line
    else:
        s = str(symbol_or_line).strip()
        if s.isdigit():
            target_line = int(s)
        else:
            target_symbol = s

    if target_symbol:
        for node in candidates:
            if getattr(node, "name", None) == target_symbol:
                n_start = int(getattr(node, "lineno", 1))
                n_end = int(getattr(node, "end_lineno", None) or n_start)
                start = max(1, n_start)
                end = min(total_lines, n_end)
                if end - start + 1 > max_lines:
                    end = start + max_lines - 1
                return start, end, target_symbol

    if target_line is not None:
        # Pick the innermost enclosing function/class if available.
        enclosing = [
            n
            for n in candidates
            if int(getattr(n, "lineno", 0))
            <= target_line
            <= int(getattr(n, "end_lineno", None) or getattr(n, "lineno", 0))
        ]
        if enclosing:
            best = min(
                enclosing,
                key=lambda n: int(getattr(n, "end_lineno", None) or getattr(n, "lineno", 0))
                - int(getattr(n, "lineno", 0)),
            )
            b_start = int(getattr(best, "lineno", 1))
            b_end = int(getattr(best, "end_lineno", None) or b_start)
            start = max(1, b_start)
            end = min(total_lines, b_end)
            if end - start + 1 > max_lines:
                half = max_lines // 2
                start = max(start, target_line - half)
                end = min(end, start + max_lines - 1)
            return start, end, getattr(best, "name", None)

        half = max_lines // 2
        start = max(1, target_line - half)
        end = min(total_lines, start + max_lines - 1)
        return start, end, None

    return 1, min(total_lines, max_lines), None


def _find_python_callers(
    worktree_root: Path,
    symbol_name: Optional[str],
    limit: int = 15,
) -> list[str]:
    if not symbol_name:
        return []
    callers: list[str] = []
    for root, dirs, files in os.walk(worktree_root):
        dirs[:] = [d for d in dirs if d not in _IGNORED_CALLER_DIRS and not d.startswith(".")]
        for fname in sorted(files):
            if not fname.endswith(".py"):
                continue
            fpath = Path(root) / fname
            try:
                rel = fpath.resolve().relative_to(worktree_root.resolve()).as_posix()
                src = fpath.read_text(encoding="utf-8", errors="replace")
                tree = ast.parse(src, filename=rel)
            except (OSError, SyntaxError, ValueError) as exc:
                logger.debug("Skipping unparseable file %s during caller scan: %s", fpath, exc)
                continue
            src_lines = src.splitlines()
            for node in ast.walk(tree):
                if isinstance(node, ast.Call):
                    called = None
                    if isinstance(node.func, ast.Name):
                        called = node.func.id
                    elif isinstance(node.func, ast.Attribute):
                        called = node.func.attr
                    if called == symbol_name and hasattr(node, "lineno"):
                        ln = int(node.lineno)
                        snippet = src_lines[ln - 1].strip() if 1 <= ln <= len(src_lines) else ""
                        callers.append(f"{rel}:{ln}: {snippet}")
                        if len(callers) >= limit:
                            return callers
    return callers


def ast_slice_context(req: SliceReq, default_worktree: Optional[str | Path] = None) -> SliceRes:
    """Extract bounded AST code slice, imports, callers, and SHA-256 inside the worktree jail."""
    wt = req.worktree_path or default_worktree
    if not wt:
        raise ValueError("worktree_path is required for ast_slice_context.")

    wt_root = Path(wt).resolve()
    safe_path, rel_posix = resolve_safe_path(wt_root, req.file_path, must_exist=True)
    source = safe_path.read_text(encoding="utf-8", errors="replace")
    lines = source.splitlines()
    total_lines = len(lines)

    if total_lines == 0:
        empty_hash = hashlib.sha256(b"").hexdigest()
        return SliceRes(code="", imports=[], callers=[], sha256=empty_hash)

    imports: list[str] = []
    callers: list[str] = []
    start_line = 1
    end_line = min(total_lines, req.max_lines)

    if safe_path.suffix.lower() in (".py", ".pyi"):
        try:
            tree = ast.parse(source, filename=rel_posix)
            imports = _extract_python_imports(tree, lines)
            start_line, end_line, sym_name = _find_target_span(
                tree, total_lines, req.symbol_or_line, req.max_lines
            )
            callers = _find_python_callers(wt_root, sym_name)
        except SyntaxError:
            if isinstance(req.symbol_or_line, int) or str(req.symbol_or_line).isdigit():
                ln = int(req.symbol_or_line)
                half = req.max_lines // 2
                start_line = max(1, ln - half)
                end_line = min(total_lines, start_line + req.max_lines - 1)
    else:
        if isinstance(req.symbol_or_line, int) or str(req.symbol_or_line).isdigit():
            ln = int(req.symbol_or_line)
            half = req.max_lines // 2
            start_line = max(1, ln - half)
            end_line = min(total_lines, start_line + req.max_lines - 1)

    numbered_lines = [
        f"{idx}: {lines[idx - 1]}" for idx in range(start_line, end_line + 1)
    ]
    code_slice = "\n".join(numbered_lines)
    digest = hashlib.sha256(code_slice.encode("utf-8")).hexdigest()

    return SliceRes(
        code=code_slice,
        imports=imports,
        callers=callers,
        sha256=digest,
    )
