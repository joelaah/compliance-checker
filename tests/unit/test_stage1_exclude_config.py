"""Regression tests for configurable excludes and removing hardcoded app.js skips."""

from pathlib import Path

from cortex_rag.stage1_scanner import scan_directory, scan_file


def test_vulnerable_app_js_is_scanned_by_default(tmp_path: Path) -> None:
    app_js = tmp_path / "app.js"
    app_js.write_text('const out = eval(userInput);\n', encoding="utf-8")

    file_findings = scan_file(app_js)
    dir_findings = scan_directory(tmp_path)

    assert any(f.rule_id == "SEC-RCE-EVAL" for f in file_findings)
    assert any(f.rule_id == "SEC-RCE-EVAL" for f in dir_findings)


def test_explicit_exclude_glob_and_cortexignore(tmp_path: Path) -> None:
    ignored = tmp_path / "vendor" / "legacy.js"
    ignored.parent.mkdir(parents=True)
    ignored.write_text('const x = eval(userInput);\n', encoding="utf-8")

    kept = tmp_path / "src" / "app.js"
    kept.parent.mkdir(parents=True)
    kept.write_text('const y = eval(userInput);\n', encoding="utf-8")

    (tmp_path / ".cortexignore").write_text("# Ignore vendor dir\nvendor/*.js\n", encoding="utf-8")

    findings = scan_directory(tmp_path)
    matched_paths = {Path(f.file_path).name for f in findings}
    assert "app.js" in matched_paths
    assert "legacy.js" not in matched_paths

    # Explicit --exclude glob skips app.js too
    excluded_findings = scan_directory(tmp_path, exclude=["src/app.js"])
    assert not any(Path(f.file_path).name == "app.js" for f in excluded_findings)
