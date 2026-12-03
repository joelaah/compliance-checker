"""Tests for Phase 1 Hybrid Regex + Python AST Stage 1 SAST engine."""

from pathlib import Path

import pytest

from cortex_rag.stage1_scanner import scan_code_string
from patchgate.wall import WallViolation, validate_candidate_proposal


def test_python_ast_suppresses_docstrings_comments_and_string_literals():
    code = '''
"""Module docstring mentioning dangerous examples:
eval(user_input)
exec(payload)
cursor.execute(f"SELECT * FROM users WHERE id = '{uid}'")
subprocess.run(cmd, shell=True)
yaml.load(raw)
hashlib.md5(password.encode())
"""

import re
import ast
import yaml
import hashlib
import subprocess

# Comment: eval(x), yaml.load(raw), subprocess.run(cmd, shell=True)
DOC_NOTE = "Avoid eval(x), exec(y), yaml.load(raw), hashlib.md5(z), and SELECT * FROM users"

def safe_helpers(pattern: str, literal: str, data: bytes, raw_yaml: str, cursor, uid: str):
    compiled = re.compile(pattern)
    parsed = ast.literal_eval(literal)
    digest = hashlib.md5(
        data,
        usedforsecurity=False,
    ).hexdigest()
    digest_new = hashlib.new(
        "sha1",
        data,
        usedforsecurity=False,
    ).hexdigest()
    cfg1 = yaml.safe_load(raw_yaml)
    cfg2 = yaml.load(
        raw_yaml,
        Loader=yaml.SafeLoader,
    )
    cfg3 = yaml.load(raw_yaml, yaml.CSafeLoader)
    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))
    q = "SELECT * FROM users WHERE id = ?"
    cursor.execute(q, (uid,))
    proc = subprocess.run(["echo", uid], shell=False, check=True)
    return compiled, parsed, digest, digest_new, cfg1, cfg2, cfg3, proc
'''
    findings = scan_code_string(code, file_path="src/safe_module.py")
    assert findings == []


def test_python_ast_allows_benign_attribute_eval_and_compile():
    code = """
import re

class Model:
    def eval(self):
        return "eval_mode"

def run(m: Model, text: str):
    m.eval()
    rx = re.compile(r"^hello$")
    return rx.match(text)
"""
    findings = scan_code_string(code, file_path="src/model.pyi")
    assert not any(f.rule_id == "SEC-RCE-EVAL" for f in findings)


def test_python_ast_multiline_and_alias_true_positives():
    code = """
import hashlib as hl
import subprocess as sp
import yaml as y
from os import system

def dangerous(cursor, user_id, cmd, raw_yaml, token):
    # Multi-line SQL concatenation
    cursor.execute(
        "SELECT * FROM users WHERE id = "
        + user_id
    )

    # Multi-line subprocess shell=True
    sp.run(
        cmd,
        shell=True,
        check=True,
    )

    # Dynamic os.system imported directly
    system(f"ping -c 1 {cmd}")

    # Multi-line yaml.load with unsafe Loader
    cfg = y.load(
        raw_yaml,
        Loader=y.Loader,
    )

    # Multi-line weak hash without usedforsecurity=False
    h = hl.md5(
        token.encode("utf-8"),
    ).hexdigest()

    # Builtin RCE sinks
    out = eval(cmd)
    exec(cmd)
    return cfg, h, out
"""
    findings = scan_code_string(code, file_path="src/vuln.py")
    rules = [f.rule_id for f in findings]
    assert "SEC-SQLI-01" in rules
    assert "PY-YAML-LOAD" in rules
    assert "SEC-CRYPTO-WEAK" in rules
    assert rules.count("SEC-CMD-INJECT") == 2
    assert rules.count("SEC-RCE-EVAL") == 2
    # Zero duplicate (rule_id, line) pairs
    assert len(findings) == len({(f.rule_id, f.line) for f in findings})


def test_python_ast_sqli_intra_function_variable_tracking():
    code = """
def fetch_by_fstring(cursor, uid):
    q = f"SELECT * FROM users WHERE id = '{uid}'"
    cursor.execute(q)

def fetch_by_percent(cursor, uid):
    q = "SELECT * FROM users WHERE id = '%s'" % uid
    cursor.execute(q)

def fetch_by_format(cursor, uid):
    q = "SELECT * FROM users WHERE id = '{}'".format(uid)
    cursor.execute(q)

def fetch_by_augassign(cursor, uid):
    q = "SELECT * FROM users "
    q += "WHERE id = " + uid
    cursor.execute(q)

def fetch_reassigned_safe(cursor, uid):
    q = f"SELECT * FROM users WHERE id = '{uid}'"
    q = "SELECT * FROM users WHERE id = ?"
    cursor.execute(q, (uid,))

def sibling_clean(cursor, q):
    # q in sibling function must not inherit taint from earlier functions
    cursor.execute(q)
"""
    findings = scan_code_string(code, file_path="src/db.py")
    sqli_lines = sorted(f.line for f in findings if f.rule_id == "SEC-SQLI-01")
    assert len(sqli_lines) == 4
    # Lines of cursor.execute(q) in the first four functions
    assert sqli_lines == [4, 8, 12, 17]


def test_python_yaml_load_variants():
    vuln_code = """
import yaml
from yaml import load, load_all, unsafe_load

def parse_variants(raw):
    a = yaml.load(raw)
    b = yaml.load(raw, Loader=yaml.FullLoader)
    c = list(load_all(raw, Loader=yaml.Loader))
    d = unsafe_load(raw)
    return a, b, c, d
"""
    findings = scan_code_string(vuln_code, file_path="src/cfg.py")
    yaml_hits = [f for f in findings if f.rule_id == "PY-YAML-LOAD"]
    assert len(yaml_hits) == 4
    assert yaml_hits[0].cwe.startswith("CWE-502")
    assert yaml_hits[0].severity.value == "high"

    safe_code = """
from yaml import load, safe_load, safe_load_all, SafeLoader, CSafeLoader

def parse_safe(raw):
    a = safe_load(raw)
    b = list(safe_load_all(raw))
    c = load(raw, Loader=SafeLoader)
    d = load(raw, CSafeLoader)
    return a, b, c, d
"""
    assert scan_code_string(safe_code, file_path="src/cfg_safe.py") == []


def test_python_syntax_error_falls_back_to_regex():
    broken_py = """
def broken_fn(:
    eval(user_input)
    yaml.load(raw)
    AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
"""
    findings = scan_code_string(broken_py, file_path="src/broken.py")
    by_rule = {f.rule_id: f for f in findings}
    assert "SEC-RCE-EVAL" in by_rule
    assert "PY-YAML-LOAD" in by_rule
    assert by_rule["SEC-RCE-EVAL"].engine == "regex_fallback"
    assert by_rule["PY-YAML-LOAD"].engine == "regex_fallback"
    assert by_rule["SEC-SECRET-AWS"].engine == "regex"


def test_inline_code_preserves_polyglot_rules_without_duplicates():
    js_eval = "eval(req.query.expr)"
    hits = scan_code_string(js_eval)  # default file_path="inline_code"
    assert [f.rule_id for f in hits] == ["SEC-RCE-EVAL"]
    assert hits[0].engine == "ast"

    js_dom = 'container.innerHTML = "<div>" + userInput + "</div>";'
    dom_hits = scan_code_string(js_dom)
    dom = [f for f in dom_hits if f.rule_id == "SEC-XSS-DOM"]
    assert dom and dom[0].engine == "ast"

    php_dom = 'echo $_POST["user_comment"];'
    php_hits = scan_code_string(php_dom)
    php_dom_hits = [f for f in php_hits if f.rule_id == "SEC-XSS-DOM"]
    assert php_dom_hits and php_dom_hits[0].engine == "regex"

    secret_py = 'AWS_ACCESS_KEY = "AKIAIOSFODNN7EXAMPLE"\n'
    secret_hits = scan_code_string(secret_py, file_path="src/config.py")
    aws = [f for f in secret_hits if f.rule_id == "SEC-SECRET-AWS"]
    assert aws and aws[0].engine == "regex"


def test_wall_validate_proposal_with_py_yaml_load(tmp_path: Path):
    import subprocess

    repo = tmp_path / "yaml_repo"
    (repo / "src").mkdir(parents=True)
    cfg = repo / "src" / "cfg.py"
    cfg.write_text(
        "import yaml\n\ndef parse_config(raw):\n    return yaml.load(raw, Loader=yaml.Loader)\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "init", "-b", "main"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test User"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "add", "src"], cwd=repo, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "seed yaml bug"], cwd=repo, check=True, capture_output=True)

    baseline_hits = scan_code_string(cfg.read_text(encoding="utf-8"), file_path="src/cfg.py")
    assert [h.rule_id for h in baseline_hits] == ["PY-YAML-LOAD"]
    assert baseline_hits[0].engine == "ast"

    # Unfixed code rejected by Wall
    with pytest.raises(WallViolation, match="PY-YAML-LOAD"):
        validate_candidate_proposal(
            repo,
            {
                "edits": [
                    {
                        "file_path": "src/cfg.py",
                        "start_line": 4,
                        "end_line": 4,
                        "replacement": "    return yaml.load(raw, Loader=yaml.Loader)",
                    }
                ],
                "rationale": "unchanged yaml load",
            },
            target_rule_id="PY-YAML-LOAD",
            baseline_sast_count=len(baseline_hits),
        )

    # Safe fix accepted by Wall
    _, contents = validate_candidate_proposal(
        repo,
        {
            "edits": [
                {
                    "file_path": "src/cfg.py",
                    "start_line": 4,
                    "end_line": 4,
                    "replacement": "    return yaml.safe_load(raw)",
                }
            ],
            "rationale": "replace yaml.load with yaml.safe_load",
        },
        target_rule_id="PY-YAML-LOAD",
        baseline_sast_count=len(baseline_hits),
    )
    assert "yaml.safe_load(raw)" in contents["src/cfg.py"]
