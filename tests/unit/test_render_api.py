"""Unit and integration tests for active LLM cascade models, Render FastAPI surface, and render.yaml."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from cortex_rag.config import settings
from patchgate.api import create_app
from patchgate.llm_cascade import (
    DEFAULT_GEMINI_FAST_MODEL,
    DEFAULT_GEMINI_REASONING_MODEL,
    DEFAULT_GROQ_MODEL,
    DEFAULT_OPENROUTER_MODEL,
    default_provider_call,
    estimate_cost_usd,
)


def test_health_and_landing_routes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PATCHGATE_LIVE_GITHUB", "0")

    app = create_app(checkpoint_db=tmp_path / "render_health.sqlite")
    client = TestClient(app)

    h = client.get("/health")
    assert h.status_code == 200
    h_json = h.json()
    assert h_json["status"] == "ok"
    assert h_json["service"] == "patchgate"
    assert h_json["live_llm_configured"] is False
    assert h_json["live_github_enabled"] is False
    assert h_json["checkpoint_db"] == "render_health.sqlite"

    monkeypatch.setenv("GROQ_API_KEY", "test-groq-placeholder")
    assert client.get("/health").json()["live_llm_configured"] is True

    root = client.get("/")
    assert root.status_code == 200
    r_json = root.json()
    assert r_json["docs"] == "/docs"
    assert r_json["health"] == "/health"
    assert r_json["demo_start"] == "/patchgate/demo/start"


def test_cors_allows_github_pages_and_blocks_unlisted_origin(tmp_path: Path):
    app = create_app(checkpoint_db=tmp_path / "cors.sqlite")
    client = TestClient(app)

    ok_preflight = client.options(
        "/patchgate/demo/start",
        headers={
            "Origin": "https://joelaah.github.io",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert ok_preflight.status_code == 200
    assert ok_preflight.headers.get("access-control-allow-origin") == "https://joelaah.github.io"

    bad_preflight = client.options(
        "/patchgate/demo/start",
        headers={
            "Origin": "https://untrusted-origin.example",
            "Access-Control-Request-Method": "POST",
        },
    )
    assert "access-control-allow-origin" not in bad_preflight.headers


def test_gemini3_header_auth_and_active_model_defaults(monkeypatch: pytest.MonkeyPatch):
    assert DEFAULT_GROQ_MODEL == "openai/gpt-oss-120b"
    assert DEFAULT_GEMINI_FAST_MODEL == "gemini-3.5-flash-lite"
    assert DEFAULT_GEMINI_REASONING_MODEL == "gemini-3-flash-preview"
    assert DEFAULT_OPENROUTER_MODEL == "nvidia/nemotron-3-ultra-550b-a55b:free"

    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(
            {
                "url": str(request.url),
                "headers": {k.lower(): v for k, v in request.headers.items()},
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(
            200,
            json={
                "candidates": [{"content": {"parts": [{"text": "{}"}]}}],
                "usageMetadata": {"totalTokenCount": 120},
            },
        )

    monkeypatch.setenv("GEMINI_API_KEY", "AQ.placeholder-gemini-key")
    client = httpx.Client(transport=httpx.MockTransport(handler))

    _, toks_fast = default_provider_call("gemini_flash", "sys", "usr", http_client=client)
    _, toks_reason = default_provider_call("gemini_pro", "sys", "usr", http_client=client)

    assert toks_fast == 120 and toks_reason == 120
    assert "gemini-3.5-flash-lite:generateContent" in captured[0]["url"]
    assert "gemini-3-flash-preview:generateContent" in captured[1]["url"]
    for item in captured:
        assert "key=" not in item["url"]
        assert item["headers"].get("x-goog-api-key") == "AQ.placeholder-gemini-key"
        assert "authorization" not in item["headers"]
        gen_cfg = item["body"]["generationConfig"]
        for forbidden in ("temperature", "top_p", "topP", "top_k", "topK", "thinking_budget", "thinkingBudget"):
            assert forbidden not in gen_cfg

    # Verify cost estimation handles all new active models cleanly
    assert estimate_cost_usd("tier1_groq", 1000, DEFAULT_GROQ_MODEL) > 0.0
    assert estimate_cost_usd("tier2_openrouter", 1000, DEFAULT_OPENROUTER_MODEL) == 0.0


@pytest.mark.parametrize(
    "scenario,expected_branch",
    [
        ("sqli", "patchgate/SEC-SQLI-01"),
        ("yaml", "patchgate/PY-YAML-LOAD"),
    ],
)
def test_public_recruiter_demo_offline_flow_and_cleanup(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    scenario: str,
    expected_branch: str,
):
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("PATCHGATE_HMAC_SECRET", "test-render-demo-hmac-secret")

    app = create_app(checkpoint_db=tmp_path / f"demo_{scenario}.sqlite")
    client = TestClient(app)

    start_resp = client.post("/patchgate/demo/start", json={"scenario": scenario})
    assert start_resp.status_code == 200
    start_data = start_resp.json()
    assert start_data["status"] == "awaiting_hitl"
    assert start_data["scenario"] == scenario
    assert start_data["engine"] == "ast"
    assert start_data["fallback_tier"] == "tier3_template"
    assert "## PatchGate Verification Receipt" in start_data["receipt"]
    assert start_data["review_bundle"]["patch_sha256"]
    assert start_data["review_bundle"]["engine"] == "ast"

    run_id = start_data["run_id"]
    demo_dir = Path(app.state.demo_dirs[run_id])
    assert demo_dir.exists()

    decide_resp = client.post(
        f"/patchgate/demo/{run_id}/decision",
        json={"approved": True},
    )
    assert decide_resp.status_code == 200
    decide_data = decide_resp.json()
    assert decide_data["status"] == "published"
    assert decide_data["pr_result"]["branch_name"] == expected_branch
    assert run_id not in app.state.demo_dirs
    assert not demo_dir.exists()


def test_public_demo_logic_bug_uses_live_tier1_groq_and_reports_tokens(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    for key in ("GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("GROQ_API_KEY", "test-groq-live-placeholder")
    monkeypatch.setenv("PATCHGATE_HMAC_SECRET", "test-render-logic-hmac")

    seen_models: list[str] = []

    def groq_transport(request: httpx.Request) -> httpx.Response:
        if "api.groq.com" not in str(request.url):
            return httpx.Response(503, json={"error": "offline in unit test"})
        body = json.loads(request.content.decode("utf-8"))
        seen_models.append(body["model"])
        fix_json = json.dumps(
            {
                "edits": [
                    {
                        "file_path": "src/paginate.py",
                        "start_line": 3,
                        "end_line": 3,
                        "replacement": "    return items[offset : offset + size]",
                    }
                ],
                "rationale": "Fix off-by-one upper slice bound in get_page.",
                "rule_id": "BUG-PAGINATION-01",
                "confidence": 0.97,
            }
        )
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": fix_json}}],
                "usage": {"total_tokens": 480},
            },
        )

    orig_client_cls = httpx.Client

    class MockedHttpxClient:
        def __init__(self, *args, **kwargs):
            self._inner = orig_client_cls(transport=httpx.MockTransport(groq_transport))

        def __enter__(self):
            return self._inner

        def __exit__(self, exc_type, exc, tb):
            self._inner.close()

    monkeypatch.setattr("patchgate.llm_cascade.httpx.Client", MockedHttpxClient)

    app = create_app(checkpoint_db=tmp_path / "logic_bug.sqlite")
    client = TestClient(app)

    start_resp = client.post("/patchgate/demo/start", json={"scenario": "logic_bug"})
    assert start_resp.status_code == 200
    data = start_resp.json()

    assert seen_models == [DEFAULT_GROQ_MODEL]
    assert data["scenario"] == "logic_bug"
    assert data["status"] == "awaiting_hitl"
    assert data["fallback_tier"] == "tier1_groq"
    assert data["tokens_used"] >= 480
    assert "| Fallback Tier | `tier1_groq` |" in data["receipt"]
    assert f"| Tokens Consumed | `{data['tokens_used']}` |" in data["receipt"]
    assert "sandbox_verify" in data["node_trace"]

    run_id = data["run_id"]
    demo_dir = Path(app.state.demo_dirs[run_id])
    decide_resp = client.post(
        f"/patchgate/demo/{run_id}/decision",
        json={"approved": True},
    )
    assert decide_resp.status_code == 200
    assert decide_resp.json()["status"] == "published"
    assert decide_resp.json()["pr_result"]["branch_name"] == "patchgate/BUG-PAGINATI"
    assert not demo_dir.exists()


def test_public_demo_rejection_escalates_and_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    for key in ("GROQ_API_KEY", "GEMINI_API_KEY", "GOOGLE_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    app = create_app(checkpoint_db=tmp_path / "demo_reject.sqlite")
    client = TestClient(app)

    start_resp = client.post("/patchgate/demo/start", json={"scenario": "sqli"})
    assert start_resp.status_code == 200
    run_id = start_resp.json()["run_id"]
    demo_dir = Path(app.state.demo_dirs[run_id])

    reject_resp = client.post(
        f"/patchgate/demo/{run_id}/decision",
        json={"approved": False, "reason": "Manual reject test"},
    )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["status"] == "escalated"
    assert not demo_dir.exists()


def test_public_demo_rate_limiter_returns_429(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app = create_app(
        checkpoint_db=tmp_path / "ratelimit.sqlite",
        demo_rate_limit=5,
        demo_rate_window_s=60.0,
    )
    monkeypatch.setattr(
        "patchgate.api.start_patchgate_run",
        lambda **kw: {
            "run_id": kw["run_id"],
            "finding_id": "SEC-SQLI-01-db.py-4",
            "status": "awaiting_hitl",
            "review_bundle": {
                "run_id": kw["run_id"],
                "finding_id": "SEC-SQLI-01-db.py-4",
                "status": "awaiting_hitl",
                "unified_diff": "--- a/x\n+++ b/x\n",
                "patch_sha256": "abc123",
                "changed_files": ["src/db.py"],
                "loc_delta": 2,
                "sast_delta": {"before_count": 1, "after_count": 0, "passed": True},
                "pytest_report": {"passed": True, "passed_ids": ["t1"], "failed_ids": [], "regressions": []},
                "token_ledger": {"attempt_count": 1, "tokens_used": 0, "tier_used": "tier3_template"},
                "rationale": "ok",
            },
            "node_trace": ["ingest_and_baseline", "sandbox_verify"],
        },
    )
    client = TestClient(app)

    for i in range(5):
        r = client.post("/patchgate/demo/start", headers={"X-Forwarded-For": "203.0.113.10"})
        assert r.status_code == 200, f"request {i} failed unexpectedly"

    blocked = client.post("/patchgate/demo/start", headers={"X-Forwarded-For": "203.0.113.10"})
    assert blocked.status_code == 429

    other_ip = client.post("/patchgate/demo/start", headers={"X-Forwarded-For": "203.0.113.11"})
    assert other_ip.status_code == 200

    from patchgate.worktree import _rmtree_windows_safe

    for d in list(app.state.demo_dirs.values()):
        _rmtree_windows_safe(Path(d))


def test_admin_key_guard_protects_arbitrary_runs(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("PATCHGATE_ADMIN_KEY", "test-admin-key-placeholder")
    app = create_app(checkpoint_db=tmp_path / "admin.sqlite")
    client = TestClient(app)

    finding_payload = {
        "finding": {
            "finding_id": "f1",
            "file_path": "src/db.py",
            "line": 4,
            "rule_id": "SEC-SQLI-01",
        }
    }

    assert client.post("/patchgate/runs", json=finding_payload).status_code == 401
    assert client.post(
        "/patchgate/runs",
        json=finding_payload,
        headers={"X-PatchGate-Admin-Key": "wrong-key"},
    ).status_code == 401
    assert client.get("/patchgate/runs/nonexistent").status_code == 401
    assert client.post("/patchgate/runs/nonexistent/decision", json={"approved": True}).status_code == 401

    ok_get = client.get(
        "/patchgate/runs/nonexistent",
        headers={"X-PatchGate-Admin-Key": "test-admin-key-placeholder"},
    )
    assert ok_get.status_code == 404


def test_render_yaml_parses_cleanly_with_no_hardcoded_secrets():
    render_path = settings.workspace_root / "render.yaml"
    assert render_path.exists()
    data = yaml.safe_load(render_path.read_text(encoding="utf-8"))

    services = data.get("services", [])
    assert len(services) == 1
    svc = services[0]
    assert svc["type"] == "web"
    assert svc["name"] == "compliance-shield-patchgate"
    assert svc["runtime"] == "python"
    assert svc["plan"] == "free"
    assert svc["healthCheckPath"] == "/health"
    assert "pytest" in svc["buildCommand"]
    assert "patchgate.api:create_app" in svc["startCommand"]

    env_map = {item["key"]: item for item in svc["envVars"]}
    assert env_map["PYTHON_VERSION"]["value"] == "3.11.15"
    assert env_map["PATCHGATE_LIVE_GITHUB"]["value"] == "0"
    assert env_map["PATCHGATE_CHECKPOINT_DB"]["value"] == "/tmp/patchgate_checkpoints.sqlite"
    assert env_map["PATCHGATE_HMAC_SECRET"]["generateValue"] is True
    assert env_map["PATCHGATE_ADMIN_KEY"]["generateValue"] is True
    for secret_key in ("GROQ_API_KEY", "GEMINI_API_KEY", "OPENROUTER_API_KEY", "COHERE_API_KEY"):
        assert env_map[secret_key].get("sync") is False
        assert "value" not in env_map[secret_key]


def test_native_telemetry_disabled_avoids_otel_get_logger_mismatch(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """Ensure FastAPI native OTel never breaks requests when opentelemetry._logs.get_logger changes."""
    from opentelemetry import _logs

    def strict_get_logger(name: str):
        raise AssertionError(f"Unexpected _logs.get_logger call for {name}")

    monkeypatch.setattr(_logs, "get_logger", strict_get_logger)
    monkeypatch.setattr(_logs, "get_logger_provider", lambda: object())

    app = create_app(checkpoint_db=tmp_path / "otel_guard.sqlite")
    if hasattr(app, "_native_telemetry"):
        assert app._native_telemetry.enabled() is False

    client = TestClient(app)
    assert client.get("/health").status_code == 200
    assert client.get("/").status_code == 200

