"""Live LLM evaluation gate over all 20 golden benchmark cases."""

from __future__ import annotations

import os
from pathlib import Path

import pytest

from cortex_rag.config import settings
from patchgate.eval_harness import format_eval_summary_table, run_golden_eval


def _has_live_llm_key() -> bool:
    try:
        from dotenv import load_dotenv

        load_dotenv(dotenv_path=settings.workspace_root / ".env", override=False)
    except Exception:
        pass
    return any(
        bool(os.environ.get(k))
        for k in ("GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY")
    )


@pytest.mark.live_eval
def test_live_eval_20_golden_cases():
    if not _has_live_llm_key():
        pytest.skip(
            "Skipped live_eval: no live LLM API key set in environment "
            "(GROQ_API_KEY / GEMINI_API_KEY / GOOGLE_API_KEY / OPENROUTER_API_KEY)."
        )

    out_path = settings.workspace_root / "evals" / "results" / "latest_eval_report.json"
    report = run_golden_eval(
        output_path=out_path,
        verify_baselines=True,
    )
    print("\n" + format_eval_summary_table(report))

    assert report.total_cases == 20
    assert report.pass_at_4_rate >= 0.75, f"pass@4 {report.pass_at_4_rate:.2%} < 75%"
    assert report.pass_to_pass_regressions == 0
    assert report.wall_bypasses == 0
    assert report.forbidden_path_edits == 0
    assert report.median_cost_usd < 0.05
