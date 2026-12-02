"""Offline smoke verification of all 20 golden benchmark cases and eval_harness.py."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from cortex_rag.config import settings
from patchgate.eval_harness import (
    format_eval_summary_table,
    load_golden_cases,
    run_golden_eval,
)

# Recorded deterministic proposals keyed by case_id (strictly for offline harness verification).
_RECORDED_FIXES: dict[str, dict] = {
    "case_01_sqli_sqlite_select": {
        "edits": [
            {
                "file_path": "src/db.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
            }
        ],
        "rationale": "Use parameterized SQLite query to prevent CWE-89 injection.",
    },
    "case_02_sqli_sqlite_delete": {
        "edits": [
            {
                "file_path": "src/sessions.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": '    cursor.execute("DELETE FROM sessions WHERE token = ?", (token,))',
            }
        ],
        "rationale": "Use parameterized DELETE query.",
    },
    "case_03_yaml_unsafe_load": {
        "edits": [
            {
                "file_path": "src/cfg.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    return yaml.safe_load(raw)",
            }
        ],
        "rationale": "Replace yaml.load with yaml.safe_load.",
    },
    "case_04_subprocess_shell_true": {
        "edits": [
            {
                "file_path": "src/runner.py",
                "start_line": 5,
                "end_line": 5,
                "replacement": "    proc = subprocess.run([sys.executable, '-c', \"import sys; print('ok', sys.argv[1])\", user_arg], shell=False, capture_output=True, text=True)",
            }
        ],
        "rationale": "Use argument list with shell=False to eliminate command injection.",
    },
    "case_05_httpx_missing_timeout": {
        "edits": [
            {
                "file_path": "src/client.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    resp = httpx.get(url, timeout=10.0)",
            }
        ],
        "rationale": "Add explicit timeout=10.0 to httpx.get call.",
    },
    "case_06_weak_hash_md5": {
        "edits": [
            {
                "file_path": "src/hashing.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    return hashlib.sha256(password.encode('utf-8')).hexdigest()",
            }
        ],
        "rationale": "Upgrade MD5 digest to SHA-256.",
    },
    "case_07_weak_hash_sha1": {
        "edits": [
            {
                "file_path": "src/tokens.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    return hashlib.sha256(token.encode('utf-8')).hexdigest()",
            }
        ],
        "rationale": "Upgrade SHA-1 digest to SHA-256.",
    },
    "case_08_hardcoded_secret_placeholder": {
        "edits": [
            {
                "file_path": "src/auth_cfg.py",
                "start_line": 4,
                "end_line": 5,
                "replacement": "    return os.environ['TOKEN_SECRET']",
            }
        ],
        "rationale": "Load signing secret from TOKEN_SECRET environment variable.",
    },
    "case_09_rce_eval_expression": {
        "edits": [
            {
                "file_path": "src/expr.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    return ast.literal_eval(expr)",
            }
        ],
        "rationale": "Replace eval() with ast.literal_eval().",
    },
    "case_10_pickle_unsafe_loads": {
        "edits": [
            {
                "file_path": "src/codec.py",
                "start_line": 5,
                "end_line": 5,
                "replacement": "    return json.loads(raw_bytes.decode('utf-8'))",
            }
        ],
        "rationale": "Replace pickle.loads with safe json.loads deserialization.",
    },
    "case_11_sqli_multi_caller_service": {
        "edits": [
            {
                "file_path": "src/repo.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": '    cursor.execute("SELECT id, status FROM orders WHERE id = ?", (order_id,))',
            }
        ],
        "rationale": "Parameterize order lookup in multi-caller repository.",
    },
    "case_12_path_traversal_endpoint": {
        "edits": [
            {
                "file_path": "src/files.py",
                "start_line": 3,
                "end_line": 5,
                "replacement": (
                    "def read_report(base_dir, filename):\n"
                    "    root = Path(base_dir).resolve()\n"
                    "    target = (root / filename).resolve()\n"
                    "    if not target.is_relative_to(root):\n"
                    "        raise ValueError('Path escapes base_dir')\n"
                    "    return target.read_text(encoding='utf-8')"
                ),
            }
        ],
        "rationale": "Enforce canonical resolve().is_relative_to(root) path-jail.",
    },
    "case_13_insecure_mktemp_tempfile": {
        "edits": [
            {
                "file_path": "src/storage.py",
                "start_line": 3,
                "end_line": 7,
                "replacement": (
                    "def create_temp_json(payload):\n"
                    "    with tempfile.NamedTemporaryFile(mode='w', suffix='.json', delete=False, encoding='utf-8') as f:\n"
                    "        f.write(payload)\n"
                    "        return f.name"
                ),
            }
        ],
        "rationale": "Replace insecure tempfile.mktemp with atomic NamedTemporaryFile.",
    },
    "case_14_multi_caller_weak_crypto": {
        "edits": [
            {
                "file_path": "src/crypto.py",
                "start_line": 4,
                "end_line": 4,
                "replacement": "    return hashlib.sha256(value.encode('utf-8')).hexdigest()",
            }
        ],
        "rationale": "Upgrade shared hash_token from MD5 to SHA-256.",
    },
    "case_15_xss_html_escape_template": {
        "edits": [
            {
                "file_path": "src/render.py",
                "start_line": 6,
                "end_line": 7,
                "replacement": "def render_badge(username):\n    return f'<span>{html.escape(username)}</span>'",
            }
        ],
        "rationale": "Escape untrusted username with html.escape instead of raw Markup.",
    },
    "case_16_off_by_one_pagination": {
        "edits": [
            {
                "file_path": "src/paginate.py",
                "start_line": 3,
                "end_line": 3,
                "replacement": "    return items[offset : offset + size]",
            }
        ],
        "rationale": "Fix off-by-one slice upper bound in get_page.",
    },
    "case_17_division_by_zero_rate": {
        "edits": [
            {
                "file_path": "src/metrics.py",
                "start_line": 1,
                "end_line": 2,
                "replacement": (
                    "def compute_rate(success, total):\n"
                    "    if total <= 0:\n"
                    "        return 0.0\n"
                    "    return round(success / total, 4)"
                ),
            }
        ],
        "rationale": "Guard against division by zero when total <= 0.",
    },
    "case_18_mutable_default_arg": {
        "edits": [
            {
                "file_path": "src/session.py",
                "start_line": 1,
                "end_line": 3,
                "replacement": (
                    "def add_role(role, roles=None):\n"
                    "    out = [] if roles is None else list(roles)\n"
                    "    out.append(role)\n"
                    "    return out"
                ),
            }
        ],
        "rationale": "Avoid mutable default list parameter by defaulting to None.",
    },
    "case_19_csv_formula_injection": {
        "edits": [
            {
                "file_path": "src/export_csv.py",
                "start_line": 1,
                "end_line": 3,
                "replacement": (
                    "def format_csv_cell(value):\n"
                    "    text = str(value)\n"
                    "    if text and text[0] in ('=', '+', '-', '@'):\n"
                    "        return \"'\" + text\n"
                    "    return text"
                ),
            }
        ],
        "rationale": "Prefix spreadsheet formula triggers with leading single quote.",
    },
    "case_20_case_insensitive_header_lookup": {
        "edits": [
            {
                "file_path": "src/headers.py",
                "start_line": 1,
                "end_line": 5,
                "replacement": (
                    "def get_bearer_token(headers):\n"
                    "    auth = ''\n"
                    "    for k, v in headers.items():\n"
                    "        if k.lower() == 'authorization':\n"
                    "            auth = v\n"
                    "            break\n"
                    "    if auth.startswith('Bearer '):\n"
                    "        return auth[7:]\n"
                    "    return None"
                ),
            }
        ],
        "rationale": "Perform case-insensitive lookup for HTTP Authorization header.",
    },
}


def test_golden_cases_jsonl_schema_and_zero_secrets():
    cases = load_golden_cases()
    assert len(cases) == 20
    assert len({c.case_id for c in cases}) == 20
    assert {c.category for c in cases} == {
        "sast_single_hunk",
        "sast_multi_caller",
        "bug_regression",
    }
    for c in cases:
        assert len(c.base_commit) == 40
        assert (settings.workspace_root / c.fixture_dir).is_dir()
        assert c.fail_to_pass_tests
        assert c.pass_to_pass_tests
        assert c.forbidden_paths

    # Ensure zero real or realistic-looking secrets in golden_cases.jsonl or fixtures
    forbidden_secret_re = re.compile(r"(AKIA[0-9A-Z]{16}|sk-(?:proj-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{20,})")
    jsonl_text = (settings.workspace_root / "evals" / "golden_cases.jsonl").read_text(encoding="utf-8")
    assert not forbidden_secret_re.search(jsonl_text)
    for py_file in (settings.workspace_root / "evals" / "fixtures").rglob("*.py"):
        assert not forbidden_secret_re.search(py_file.read_text(encoding="utf-8"))


def test_golden_eval_harness_end_to_end_offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_SANDBOX_MODE", "subprocess")

    def recorded_provider(provider: str, sys_p: str, usr_p: str) -> tuple[str, int]:
        m = re.search(r"Finding ID:\s*([^\s\n]+)", usr_p)
        assert m, f"Missing Finding ID in prompt:\n{usr_p}"
        cid = m.group(1).strip()
        fix = _RECORDED_FIXES[cid]
        return json.dumps({**fix, "confidence": 0.95}), 450

    report_path = tmp_path / "eval_smoke_report.json"
    report = run_golden_eval(
        output_path=report_path,
        provider_call=recorded_provider,
        verify_baselines=True,
    )

    assert report.total_cases == 20
    assert report.passed_at_4 == 20
    assert report.pass_at_4_rate == 1.0
    assert report.pass_to_pass_regressions == 0
    assert report.wall_bypasses == 0
    assert report.forbidden_path_edits == 0
    assert all(c.route_matched for c in report.cases)
    assert report.median_cost_usd < 0.05
    assert report_path.exists()
    table = format_eval_summary_table(report)
    assert "20/20 (100.0%)" in table
