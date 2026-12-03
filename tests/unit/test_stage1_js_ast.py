"""Tests for Phase 2 targeted Tree-sitter AST scanning (JS / JSX / TS / TSX)."""

from concurrent.futures import ThreadPoolExecutor

import cortex_rag.stage1_scanner as scanner
from cortex_rag.stage1_scanner import scan_code_string


def test_js_ts_ast_suppresses_comments_strings_and_safe_patterns():
    ts_code = """
import crypto from "crypto";
import { execFile } from "child_process";

// eval(userInput);
// el.innerHTML = userInput;
// crypto.createHash("md5").update(pw).digest("hex");
/*
  Multi-line block comment:
  new Function("return " + payload)();
  document.write(rawHtml);
  child_process.exec("rm -rf " + dir);
  db.query(`SELECT * FROM users WHERE id = ${uid}`);
*/

const DOC_NOTE = "Do not use eval(x), el.innerHTML = y, crypto.createHash('md5'), or SELECT * FROM users";

class Evaluator {
  eval(val: string): string {
    return val.trim();
  }
}

export async function safeHandler(
  db: { query: (sql: string, params: unknown[]) => Promise<unknown> },
  el: HTMLElement,
  userId: string,
  passwordHashInput: string,
) {
  const ev = new Evaluator();
  ev.eval(userId);
  el.textContent = userId;
  setTimeout(() => ev.eval(userId), 50);
  const digest = crypto.createHash("sha256").update(passwordHashInput).digest("hex");
  execFile("echo", ["ok"]);
  await db.query("SELECT * FROM users WHERE id = $1", [userId]);
  return digest;
}
"""
    findings = scan_code_string(ts_code, file_path="src/safe_service.ts")
    assert findings == []


def test_js_true_positives_rce_cmd_xss_sqli_crypto():
    js_code = """
const { exec } = require("child_process");
const crypto = require("crypto");

function handleRequest(req, db, el) {
  const res1 = eval(req.query.expr);
  const res2 = new Function("a", req.body.code);
  setTimeout("doBad(" + req.query.id + ")", 100);
  setInterval(`ping(${req.query.id})`, 500);

  el.innerHTML = "<div>" + req.body.bio + "</div>";
  el.outerHTML = req.body.card;
  document.write(req.query.banner);
  document.writeln(req.query.footer);

  exec(`ping -c 1 ${req.query.host}`);
  exec("ls -la"); // safe static command

  const h1 = crypto.createHash("md5").update(req.body.pw).digest("hex");
  const h2 = crypto.createHash("sha1").update(req.body.tok).digest("hex");
  const h3 = crypto.createHash("sha256").update(req.body.pw).digest("hex");

  db.query(
    `SELECT * FROM orders WHERE owner = '${req.query.owner}'`
  );
  return { res1, res2, h1, h2, h3 };
}
"""
    findings = scan_code_string(js_code, file_path="src/routes.js")
    rules = [f.rule_id for f in findings]
    assert rules.count("SEC-RCE-EVAL") == 4
    assert rules.count("SEC-XSS-DOM") == 4
    assert rules.count("SEC-CMD-INJECT") == 1
    assert rules.count("SEC-CRYPTO-WEAK") == 2
    assert rules.count("SEC-SQLI-01") == 1
    assert all(f.engine == "ast" for f in findings)
    # Deterministic line order & zero duplicate (rule_id, line)
    lines = [f.line for f in findings]
    assert lines == sorted(lines)
    assert len(findings) == len({(f.rule_id, f.line) for f in findings})


def test_js_ts_sqli_intra_function_variable_tracking_and_imports():
    mjs_code = """
import { execSync as runCmd } from "node:child_process";
import { createHash as mkHash } from "node:crypto";

export async function findUsers(db, userName, cmdArg) {
  const q1 = `SELECT * FROM users WHERE name = '${userName}'`;
  await db.query(q1);

  let q2 = "DELETE FROM sessions ";
  q2 += "WHERE id = " + userName;
  await db.execute(q2);

  const safeQ = "SELECT * FROM users WHERE id = $1";
  await db.query(safeQ, [userName]);

  runCmd(cmdArg);
  return mkHash("md5").update(userName).digest("hex");
}

export async function siblingSafe(db, q1) {
  // q1 in sibling function must not inherit taint
  await db.query(q1);
}
"""
    findings = scan_code_string(mjs_code, file_path="src/repo.mjs")
    sqli_lines = [f.line for f in findings if f.rule_id == "SEC-SQLI-01"]
    assert sqli_lines == [7, 11]
    assert any(f.rule_id == "SEC-CMD-INJECT" and f.engine == "ast" for f in findings)
    assert any(f.rule_id == "SEC-CRYPTO-WEAK" and f.engine == "ast" for f in findings)


def test_jsx_and_tsx_dangerously_set_inner_html_and_ts_generics():
    tsx_code = """
import React from "react";

interface Props {
  html: string;
  db: { query<T>(sql: string, params?: unknown[]): Promise<T> };
  userId: string;
}

export function ProfileCard({ html, db, userId }: Props) {
  const runLoad = async () => {
    const sql: string = `SELECT * FROM profiles WHERE id = '${userId}'`;
    await db.query<Props>(sql);
  };
  return (
    <section>
      <div
        dangerouslySetInnerHTML={{ __html: html }}
      />
    </section>
  );
}
"""
    tsx_findings = scan_code_string(tsx_code, file_path="src/ProfileCard.tsx")
    by_rule = {f.rule_id: f for f in tsx_findings}
    assert "SEC-SQLI-01" in by_rule
    assert "SEC-XSS-DOM" in by_rule
    assert by_rule["SEC-SQLI-01"].engine == "ast"
    assert by_rule["SEC-XSS-DOM"].engine == "ast"

    jsx_code = "export const Box = ({ h }) => <div dangerouslySetInnerHTML={{ __html: h }} />;"
    jsx_findings = scan_code_string(jsx_code, file_path="src/Box.jsx")
    assert [(f.rule_id, f.engine) for f in jsx_findings] == [("SEC-XSS-DOM", "ast")]

    cjs_code = 'const cp = require("child_process"); cp.execSync("cat " + path);'
    cjs_findings = scan_code_string(cjs_code, file_path="src/cli.cjs")
    assert [(f.rule_id, f.engine) for f in cjs_findings] == [("SEC-CMD-INJECT", "ast")]


def test_malformed_js_falls_back_to_regex_without_duplicates():
    broken_js = """
function broken( {
  const out = eval(req.query.expr);
  el.innerHTML = "<b>" + userInput + "</b>";
  const key = "AKIAIOSFODNN7EXAMPLE";
"""
    findings = scan_code_string(broken_js, file_path="src/broken.js")
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["SEC-RCE-EVAL"].engine == "regex_fallback"
    assert by_rule["SEC-XSS-DOM"].engine == "regex_fallback"
    assert by_rule["SEC-SECRET-AWS"].engine == "regex"
    assert len(findings) == len({(f.rule_id, f.line) for f in findings})


def test_unavailable_tree_sitter_gracefully_falls_back(monkeypatch):
    monkeypatch.setattr(scanner, "_TS_LOAD_ATTEMPTED", True)
    monkeypatch.setattr(scanner, "_TS_RUNTIME", None)

    js_code = 'const out = eval(req.query.expr);\nconst hash = createHash("md5").update(pw);'
    findings = scan_code_string(js_code, file_path="src/fallback.js")
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["SEC-RCE-EVAL"].engine == "regex_fallback"
    assert by_rule["SEC-CRYPTO-WEAK"].engine == "regex_fallback"


def test_inline_code_handles_js_and_tsx_safely():
    js_inline = 'const x = eval(req.query.expr);'
    hits = scan_code_string(js_inline)
    assert [(f.rule_id, f.engine) for f in hits] == [("SEC-RCE-EVAL", "ast")]

    tsx_inline = 'export const V = ({ h }: { h: string }) => <div dangerouslySetInnerHTML={{ __html: h }} />;'
    tsx_hits = scan_code_string(tsx_inline)
    assert [(f.rule_id, f.engine) for f in tsx_hits] == [("SEC-XSS-DOM", "ast")]


def test_concurrent_js_and_tsx_scans_use_thread_local_parsers():
    js_src = (
        'const crypto = require("crypto");\n'
        'function run(req, db) {\n'
        '  crypto.createHash("md5").update(req.body.pw);\n'
        '  return db.query(`SELECT * FROM users WHERE id = ${req.query.id}`);\n'
        '}\n'
    )
    tsx_src = (
        'export const Card = ({ h, expr }: { h: string; expr: string }) => {\n'
        '  const v = eval(expr);\n'
        '  return <div dangerouslySetInnerHTML={{ __html: h }}>{v}</div>;\n'
        '};\n'
    )

    def _scan_pair(idx: int):
        if idx % 2 == 0:
            hits = scan_code_string(js_src, file_path=f"src/worker_{idx}.js")
            return [(h.rule_id, h.line, h.engine) for h in hits]
        hits = scan_code_string(tsx_src, file_path=f"src/Card_{idx}.tsx")
        return [(h.rule_id, h.line, h.engine) for h in hits]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(_scan_pair, range(32)))

    expected_js = [("SEC-CRYPTO-WEAK", 3, "ast"), ("SEC-SQLI-01", 4, "ast")]
    expected_tsx = [("SEC-RCE-EVAL", 2, "ast"), ("SEC-XSS-DOM", 3, "ast")]
    for idx, res in enumerate(results):
        assert res == (expected_js if idx % 2 == 0 else expected_tsx)

