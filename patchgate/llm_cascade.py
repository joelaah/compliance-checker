"""4-Tier LLM Fallback Cascade with strict Pydantic v2 JSON output and ephemeral prompt isolation."""

from __future__ import annotations

import json
import logging
import os
import re
import shlex
from typing import Any, Callable, Literal, Optional

import httpx
from pydantic import BaseModel, Field, ValidationError

from patchgate.schemas import FileEdit, PatchAttemptDigest, PatchProposal
from patchgate.wall import redact_sensitive_text

logger = logging.getLogger(__name__)

ProviderCallFn = Callable[[str, str, str], tuple[str, int]]
# Signature: (provider_name, system_prompt, user_prompt) -> (raw_text, tokens_used)

GROQ_API_URL = "https://api.groq.com/openai/v1/chat/completions"
GEMINI_API_BASE = "https://generativelanguage.googleapis.com/v1beta/models"
OPENROUTER_API_URL = "https://openrouter.ai/api/v1/chat/completions"

DEFAULT_GROQ_MODEL = "openai/gpt-oss-120b"
DEFAULT_GROQ_FALLBACK_MODEL = "qwen/qwen3.8-27b"
DEFAULT_GEMINI_FAST_MODEL = "gemini-3.5-flash-lite"
DEFAULT_GEMINI_REASONING_MODEL = "gemini-3-flash-preview"
DEFAULT_OPENROUTER_MODEL = "nvidia/nemotron-3-ultra-550b-a55b:free"

# Backwards-compatible aliases
DEFAULT_GEMINI_FLASH_MODEL = DEFAULT_GEMINI_FAST_MODEL
DEFAULT_GEMINI_PRO_MODEL = DEFAULT_GEMINI_REASONING_MODEL

# Blended USD cost per 1M tokens by synthesis tier and model ID
TIER_USD_PER_1M_TOKENS: dict[str, float] = {
    "tier1_groq": 0.69,
    "tier1_gemini_flash": 0.30,
    "tier2_gemini_pro": 1.25,
    "tier2_openrouter": 0.00,
    "tier3_tolerant_parser": 0.69,
    "tier3_template": 0.69,
    "tier4_escalate": 0.69,
}

MODEL_USD_PER_1M_TOKENS: dict[str, float] = {
    "openai/gpt-oss-120b": 0.69,
    "qwen/qwen3.8-27b": 0.35,
    "gemini-3.5-flash-lite": 0.30,
    "gemini-3-flash-preview": 1.25,
    "nvidia/nemotron-3-ultra-550b-a55b:free": 0.0,
}


def estimate_cost_usd(
    tier_used: str,
    tokens_used: int,
    model_id: Optional[str] = None,
) -> float:
    """Estimate USD cost for a single run from token consumption and active model/tier."""
    if tokens_used <= 0:
        return 0.0
    if model_id and model_id in MODEL_USD_PER_1M_TOKENS:
        rate = MODEL_USD_PER_1M_TOKENS[model_id]
    else:
        rate = TIER_USD_PER_1M_TOKENS.get(tier_used, 0.69)
    return round((tokens_used / 1_000_000.0) * rate, 6)


class ProviderError(RuntimeError):
    """Raised when an upstream LLM provider fails, times out, or rate-limits."""

    def __init__(self, provider: str, message: str, status_code: Optional[int] = None):
        super().__init__(f"[{provider}] {message}")
        self.provider = provider
        self.status_code = status_code


class CascadeResult(BaseModel):
    """Result from the 4-tier synthesis cascade."""

    success: bool
    proposal: Optional[PatchProposal] = None
    tier_used: Literal[
        "tier1_groq",
        "tier1_gemini_flash",
        "tier2_gemini_pro",
        "tier2_openrouter",
        "tier3_tolerant_parser",
        "tier3_template",
        "tier4_escalate",
    ]
    tokens_used: int = 0
    error: Optional[str] = None
    raw_outputs: list[str] = Field(default_factory=list)


def build_attempt_prompt(
    *,
    finding_payload: dict[str, Any],
    policy_snippets: list[str],
    code_slice: str,
    imports: list[str],
    callers: list[str],
    attempt_history: list[PatchAttemptDigest | dict[str, Any]],
) -> tuple[str, str]:
    """Build an isolated ephemeral per-attempt `(system_prompt, user_prompt)` pair.

    Only compact `PatchAttemptDigest` entries (<= 1,500 chars) are included on retries
    so failed attempts never pollute prompt quality or explode token usage.
    """
    system_prompt = (
        "You are PatchGate, a precision security remediation synthesizer. "
        "Return ONLY valid JSON matching the PatchProposal schema: "
        '{"edits":[{"file_path":str,"start_line":int,"end_line":int,"replacement":str}],'
        '"rationale":str,"rule_id":str,"confidence":float}. '
        "Anchor edits to exact 1-based line numbers from code_slice. "
        "Do NOT touch test files, CI configs, or secrets. Keep edits minimal (<=3 files, <=120 LOC)."
    )

    compact_digests: list[dict[str, Any]] = []
    for item in attempt_history[-4:]:
        d = (
            item
            if isinstance(item, PatchAttemptDigest)
            else PatchAttemptDigest.model_validate(item)
        )
        compact_digests.append(
            {
                "attempt": d.attempt,
                "patch_sha256": d.patch_sha256[:12],
                "failure_stage": d.failure_stage,
                "compact_error": d.compact_error,
                "changed_files": d.changed_files,
            }
        )

    user_sections = [
        f"Finding ID: {finding_payload.get('finding_id', '')}",
        f"Rule ID: {finding_payload.get('rule_id', '')} ({finding_payload.get('cwe', '')})",
        f"File: {finding_payload.get('file_path', '')}:{finding_payload.get('line', 1)}",
        f"Title: {finding_payload.get('title', '')}",
        "",
        "Policy Context:",
        "\n---\n".join(policy_snippets[:3]) if policy_snippets else "(none)",
        "",
        f"Imports: {', '.join(imports[:15]) if imports else '(none)'}",
        f"Callers: {', '.join(callers[:10]) if callers else '(none)'}",
        "",
        "Target Code Slice (1-based line numbers):",
        code_slice,
    ]
    if compact_digests:
        user_sections.extend(
            [
                "",
                "Prior Failed Attempt Digests (avoid repeating these failures or hashes):",
                json.dumps(compact_digests, indent=2),
            ]
        )

    return system_prompt, "\n".join(user_sections)


# ---------------------------------------------------------------------------
# Live HTTP Provider Transport (httpx, zero extra SDK bloat)
# ---------------------------------------------------------------------------


def _call_openai_compatible(
    *,
    provider: str,
    url: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    http_client: Optional[httpx.Client] = None,
) -> tuple[str, int]:
    payload = {
        "model": model,
        "temperature": 0.0,
        "response_format": {"type": "json_object"},
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
    }
    try:
        if http_client is not None:
            resp = http_client.post(url, json=payload, headers=headers, timeout=30.0)
        else:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(url, json=payload, headers=headers)
    except Exception as exc:
        raise ProviderError(provider, redact_sensitive_text(f"Network error: {exc}")) from exc

    if resp.status_code != 200:
        raise ProviderError(provider, redact_sensitive_text(f"HTTP {resp.status_code}"), resp.status_code)

    data = resp.json()
    content = data["choices"][0]["message"]["content"]
    usage = data.get("usage", {})
    tokens = int(usage.get("total_tokens") or (len(system_prompt) + len(user_prompt) + len(content)) // 4)
    return content, tokens


def _call_gemini(
    *,
    provider: str,
    api_key: str,
    model: str,
    system_prompt: str,
    user_prompt: str,
    http_client: Optional[httpx.Client] = None,
) -> tuple[str, int]:
    url = f"{GEMINI_API_BASE}/{model}:generateContent"
    headers = {
        "x-goog-api-key": api_key,
        "Content-Type": "application/json",
    }
    payload = {
        "systemInstruction": {"parts": [{"text": system_prompt}]},
        "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
        "generationConfig": {
            "responseMimeType": "application/json",
        },
    }
    try:
        if http_client is not None:
            resp = http_client.post(url, json=payload, headers=headers, timeout=30.0)
        else:
            with httpx.Client(timeout=30.0) as client:
                resp = client.post(url, json=payload, headers=headers, timeout=30.0)
    except Exception as exc:
        raise ProviderError(provider, redact_sensitive_text(f"Network error: {exc}")) from exc

    if resp.status_code != 200:
        raise ProviderError(provider, redact_sensitive_text(f"HTTP {resp.status_code}"), resp.status_code)

    data = resp.json()
    parts = data["candidates"][0]["content"]["parts"]
    content = "".join(p.get("text", "") for p in parts)
    meta = data.get("usageMetadata", {})
    tokens = int(meta.get("totalTokenCount") or (len(system_prompt) + len(user_prompt) + len(content)) // 4)
    return content, tokens


def default_provider_call(
    provider: str,
    system_prompt: str,
    user_prompt: str,
    http_client: Optional[httpx.Client] = None,
) -> tuple[str, int]:
    """Dispatch an LLM request to Groq, Gemini Flash/Reasoning, or OpenRouter over httpx."""
    if provider == "groq":
        key = os.environ.get("GROQ_API_KEY")
        if not key:
            raise ProviderError("groq", "GROQ_API_KEY is not configured")
        primary = os.environ.get("PATCHGATE_GROQ_MODEL") or DEFAULT_GROQ_MODEL
        candidates = [primary]
        if primary == DEFAULT_GROQ_MODEL and DEFAULT_GROQ_FALLBACK_MODEL not in candidates:
            candidates.append(DEFAULT_GROQ_FALLBACK_MODEL)
        last_exc: Optional[Exception] = None
        for model_id in candidates:
            try:
                return _call_openai_compatible(
                    provider="groq",
                    url=GROQ_API_URL,
                    api_key=key,
                    model=model_id,
                    system_prompt=system_prompt,
                    user_prompt=user_prompt,
                    http_client=http_client,
                )
            except ProviderError as exc:
                last_exc = exc
                if exc.status_code in (401, 403):
                    raise
        assert last_exc is not None
        raise last_exc
    if provider == "gemini_flash":
        key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not key:
            raise ProviderError("gemini_flash", "GEMINI_API_KEY is not configured")
        model_id = (
            os.environ.get("PATCHGATE_GEMINI_FAST_MODEL")
            or os.environ.get("PATCHGATE_GEMINI_FLASH_MODEL")
            or DEFAULT_GEMINI_FAST_MODEL
        )
        return _call_gemini(
            provider="gemini_flash",
            api_key=key,
            model=model_id,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            http_client=http_client,
        )
    if provider == "gemini_pro":
        key = os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY")
        if not key:
            raise ProviderError("gemini_pro", "GEMINI_API_KEY is not configured")
        model_id = (
            os.environ.get("PATCHGATE_GEMINI_REASONING_MODEL")
            or os.environ.get("PATCHGATE_GEMINI_PRO_MODEL")
            or DEFAULT_GEMINI_REASONING_MODEL
        )
        return _call_gemini(
            provider="gemini_pro",
            api_key=key,
            model=model_id,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            http_client=http_client,
        )
    if provider == "openrouter":
        key = os.environ.get("OPENROUTER_API_KEY")
        if not key:
            raise ProviderError("openrouter", "OPENROUTER_API_KEY is not configured")
        return _call_openai_compatible(
            provider="openrouter",
            url=OPENROUTER_API_URL,
            api_key=key,
            model=os.environ.get("PATCHGATE_OPENROUTER_MODEL") or DEFAULT_OPENROUTER_MODEL,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            http_client=http_client,
        )
    raise ProviderError(provider, f"Unknown provider '{provider}'")


# ---------------------------------------------------------------------------
# Tier 3: Tolerant JSON Sanitizer + Deterministic Micro-Fix Templates
# ---------------------------------------------------------------------------


def _strip_code_fences(raw_text: str) -> str:
    cleaned = raw_text.strip()
    fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)```", cleaned, re.IGNORECASE)
    if fence_match:
        cleaned = fence_match.group(1).strip()
    first_brace = cleaned.find("{")
    last_brace = cleaned.rfind("}")
    if first_brace != -1 and last_brace > first_brace:
        cleaned = cleaned[first_brace : last_brace + 1]
    return cleaned


def parse_tolerant_patch_proposal(
    raw_text: str,
    *,
    fallback_file_path: str,
    fallback_line: int,
    rule_id: str = "",
) -> Optional[PatchProposal]:
    """Sanitize and coerce drifted LLM JSON responses into a strict `PatchProposal`."""
    if not raw_text or not raw_text.strip():
        return None
    candidate = _strip_code_fences(raw_text)
    try:
        obj = json.loads(candidate)
    except json.JSONDecodeError as exc:
        logger.debug("Tolerant parser could not decode JSON: %s", exc)
        return None

    if not isinstance(obj, dict):
        return None

    for envelope_key in ("proposal", "patch", "data", "result", "response"):
        if envelope_key in obj and isinstance(obj[envelope_key], dict):
            obj = obj[envelope_key]
            break

    raw_edits = obj.get("edits")
    if raw_edits is None and any(k in obj for k in ("replacement", "new_code", "code", "file_path")):
        raw_edits = [obj]
    elif isinstance(raw_edits, dict):
        raw_edits = [raw_edits]

    if not isinstance(raw_edits, list) or not raw_edits:
        return None

    normalized_edits: list[dict[str, Any]] = []
    for item in raw_edits:
        if not isinstance(item, dict):
            continue
        fpath = item.get("file_path") or item.get("path") or item.get("file") or fallback_file_path
        start_val = item.get("start_line") or item.get("line") or fallback_line
        end_val = item.get("end_line") or start_val
        rep_val = (
            item.get("replacement")
            if item.get("replacement") is not None
            else item.get("new_code")
            if item.get("new_code") is not None
            else item.get("code")
        )
        if rep_val is None:
            continue
        try:
            start_int = int(start_val)
            end_int = max(start_int, int(end_val))
        except (TypeError, ValueError) as exc:
            logger.debug("Skipping edit with invalid line bounds (%r, %r): %s", start_val, end_val, exc)
            continue
        normalized_edits.append(
            {
                "file_path": str(fpath),
                "start_line": start_int,
                "end_line": end_int,
                "replacement": str(rep_val),
            }
        )

    if not normalized_edits:
        return None

    rationale = str(
        obj.get("rationale")
        or obj.get("explanation")
        or obj.get("reason")
        or f"Sanitized remediation for {rule_id or 'finding'}."
    )
    try:
        confidence = float(obj.get("confidence", 0.7))
    except (TypeError, ValueError) as exc:
        logger.debug("Defaulting invalid confidence value %r: %s", obj.get("confidence"), exc)
        confidence = 0.7
    confidence = max(0.0, min(1.0, confidence))

    try:
        return PatchProposal(
            edits=[FileEdit.model_validate(e) for e in normalized_edits],
            rationale=rationale,
            rule_id=str(obj.get("rule_id") or rule_id),
            confidence=confidence,
        )
    except (ValidationError, TypeError, ValueError) as exc:
        logger.debug("Tolerant parser failed PatchProposal validation: %s", exc)
        return None


def _extract_numbered_line(code_slice: str, target_line: int) -> Optional[str]:
    prefix = f"{target_line}: "
    for row in code_slice.splitlines():
        if row.startswith(prefix):
            return row[len(prefix) :]
    return None


def apply_deterministic_template(
    *,
    rule_id: str,
    file_path: str,
    line: int,
    code_slice: str,
) -> Optional[PatchProposal]:
    """Apply deterministic micro-fix templates for mechanical SAST rules (Tier 3 fallback)."""
    raw_line = _extract_numbered_line(code_slice, line)
    if raw_line is None:
        return None

    indent = raw_line[: len(raw_line) - len(raw_line.lstrip())]
    stripped = raw_line.strip()

    # 1. yaml.load -> yaml.safe_load
    if "yaml.load(" in stripped:
        fixed = re.sub(
            r"yaml\.load\s*\(\s*([^,)]+)(?:\s*,\s*Loader\s*=\s*[^)]+)?\s*\)",
            r"yaml.safe_load(\1)",
            raw_line,
        )
        if fixed != raw_line:
            return PatchProposal(
                edits=[FileEdit(file_path=file_path, start_line=line, end_line=line, replacement=fixed)],
                rationale="Tier 3 template: replaced unsafe yaml.load with yaml.safe_load.",
                rule_id=rule_id,
                confidence=0.85,
            )

    # 2. httpx explicit timeout
    httpx_m = re.search(r"(httpx\.(?:get|post|put|delete|patch|request|Client)\s*\([^)]*)\)", raw_line)
    if httpx_m and "timeout=" not in raw_line:
        inner = httpx_m.group(1)
        sep = ", " if not inner.rstrip().endswith("(") else ""
        fixed = raw_line[: httpx_m.start()] + f"{inner}{sep}timeout=10.0)" + raw_line[httpx_m.end() :]
        return PatchProposal(
            edits=[FileEdit(file_path=file_path, start_line=line, end_line=line, replacement=fixed)],
            rationale="Tier 3 template: added explicit timeout=10.0 to httpx call.",
            rule_id=rule_id,
            confidence=0.85,
        )

    # 3. subprocess shell=True -> shell=False with shlex.split for literal command
    sub_m = re.search(
        r"(subprocess\.(?:run|call|Popen|check_output))\s*\(\s*([\"'])(.+?)\2\s*,\s*shell\s*=\s*True(.*?)\)",
        raw_line,
    )
    if sub_m:
        fn_name, _, cmd_str, tail = sub_m.groups()
        parts = shlex.split(cmd_str)
        fixed = f"{indent}{fn_name}({parts!r}, shell=False{tail})"
        return PatchProposal(
            edits=[FileEdit(file_path=file_path, start_line=line, end_line=line, replacement=fixed)],
            rationale="Tier 3 template: eliminated shell=True by passing explicit argument list.",
            rule_id=rule_id,
            confidence=0.85,
        )

    # 4. Weak crypto MD5/SHA1 -> SHA256
    if "hashlib.md5(" in raw_line or "hashlib.sha1(" in raw_line:
        fixed = raw_line.replace("hashlib.md5(", "hashlib.sha256(").replace(
            "hashlib.sha1(", "hashlib.sha256("
        )
        return PatchProposal(
            edits=[FileEdit(file_path=file_path, start_line=line, end_line=line, replacement=fixed)],
            rationale="Tier 3 template: upgraded weak MD5/SHA1 digest to SHA-256.",
            rule_id=rule_id,
            confidence=0.82,
        )

    # 5. Simple Python f-string SQLi -> parameterized query
    sqli_m = re.search(
        r"(\w+\.execute)\s*\(\s*f([\"'])(SELECT|DELETE|UPDATE|INSERT)\b(.*?)\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}(.*?)\2\s*\)",
        raw_line,
        re.IGNORECASE,
    )
    if sqli_m:
        call_prefix, quote, verb, mid1, var_name, mid2 = sqli_m.groups()
        # Strip surrounding single quotes around {var} if present in SQL template
        if mid1.endswith("'") and mid2.startswith("'"):
            mid1 = mid1[:-1]
            mid2 = mid2[1:]
        sql_param = f"{verb}{mid1}?{mid2}"
        tail_after = raw_line[sqli_m.end() :]
        prefix_before = raw_line[: sqli_m.start()]
        fixed = f"{prefix_before}{call_prefix}({quote}{sql_param}{quote}, ({var_name},)){tail_after}"
        return PatchProposal(
            edits=[FileEdit(file_path=file_path, start_line=line, end_line=line, replacement=fixed)],
            rationale="Tier 3 template: converted interpolated SQL f-string into parameterized query.",
            rule_id=rule_id,
            confidence=0.85,
        )

    return None


# ---------------------------------------------------------------------------
# 4-Tier Cascade Orchestrator
# ---------------------------------------------------------------------------


def should_escalate_to_tier2(
    attempt_number: int,
    attempt_history: list[PatchAttemptDigest | dict[str, Any]],
    callers: list[str],
) -> bool:
    """Escalate to Tier 2 reasoning model on attempt >= 2 after pytest regression or multi-caller failure."""
    if attempt_number < 2:
        return False
    if len(callers) > 1:
        return True
    for entry in attempt_history:
        stage = entry["failure_stage"] if isinstance(entry, dict) else entry.failure_stage
        if stage == "pytest":
            return True
    return False


def synthesize_with_cascade(
    *,
    finding_payload: dict[str, Any],
    policy_snippets: list[str],
    code_slice: str,
    imports: list[str],
    callers: list[str],
    attempt_history: list[PatchAttemptDigest | dict[str, Any]],
    attempt_number: int,
    provider_call: Optional[ProviderCallFn] = None,
    allow_tier3_templates: bool = True,
) -> CascadeResult:
    """Execute the 4-tier LLM fallback cascade and return a validated `PatchProposal` or fail closed."""
    caller = provider_call or default_provider_call
    sys_prompt, usr_prompt = build_attempt_prompt(
        finding_payload=finding_payload,
        policy_snippets=policy_snippets,
        code_slice=code_slice,
        imports=imports,
        callers=callers,
        attempt_history=attempt_history,
    )

    rule_id = str(finding_payload.get("rule_id", ""))
    file_path = str(finding_payload.get("file_path", ""))
    line = int(finding_payload.get("line", 1))

    use_tier2 = should_escalate_to_tier2(attempt_number, attempt_history, callers)
    provider_sequence: list[tuple[str, str]] = (
        [("gemini_pro", "tier2_gemini_pro"), ("openrouter", "tier2_openrouter")]
        if use_tier2
        else [
            ("groq", "tier1_groq"),
            ("gemini_flash", "tier1_gemini_flash"),
            ("gemini_pro", "tier2_gemini_pro"),
            ("openrouter", "tier2_openrouter"),
        ]
    )

    total_tokens = 0
    raw_outputs: list[str] = []
    errors: list[str] = []

    for prov_name, tier_label in provider_sequence:
        try:
            raw_text, tokens = caller(prov_name, sys_prompt, usr_prompt)
            total_tokens += max(0, int(tokens))
            raw_outputs.append(raw_text)
        except Exception as exc:
            errors.append(f"{prov_name}: {exc}")
            continue

        # Strict Pydantic JSON parse first (Tier 1 / Tier 2)
        try:
            proposal = PatchProposal.model_validate_json(raw_text)
            return CascadeResult(
                success=True,
                proposal=proposal,
                tier_used=tier_label,  # type: ignore[arg-type]
                tokens_used=total_tokens,
                raw_outputs=raw_outputs,
            )
        except Exception as exc:
            errors.append(f"{prov_name} schema_drift: {exc}")
            # Tier 3a: Tolerant JSON sanitizer/parser on drifted provider output
            sanitized = parse_tolerant_patch_proposal(
                raw_text,
                fallback_file_path=file_path,
                fallback_line=line,
                rule_id=rule_id,
            )
            if sanitized is not None:
                return CascadeResult(
                    success=True,
                    proposal=sanitized,
                    tier_used="tier3_tolerant_parser",
                    tokens_used=total_tokens,
                    raw_outputs=raw_outputs,
                )

    # Tier 3b: Deterministic micro-fix templates for mechanical rules
    if allow_tier3_templates:
        tmpl = apply_deterministic_template(
            rule_id=rule_id,
            file_path=file_path,
            line=line,
            code_slice=code_slice,
        )
        if tmpl is not None:
            return CascadeResult(
                success=True,
                proposal=tmpl,
                tier_used="tier3_template",
                tokens_used=total_tokens,
                raw_outputs=raw_outputs,
            )

    # Tier 4: Fail-closed escalation
    err_summary = "; ".join(errors)[:1200] if errors else "All LLM tiers unavailable."
    return CascadeResult(
        success=False,
        proposal=None,
        tier_used="tier4_escalate",
        tokens_used=total_tokens,
        error=err_summary,
        raw_outputs=raw_outputs,
    )
