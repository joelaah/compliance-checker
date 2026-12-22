"""Corrective Policy RAG wrapper around ComplianceShield's HybridIndexer with Cohere Rerank v2."""

from __future__ import annotations

import logging
import os
import re
from typing import Callable, Optional

import httpx
from pydantic import BaseModel, Field

from cortex_rag.hybrid_indexer import HybridIndexer
from cortex_rag.state import PolicyCitation
from patchgate.schemas import PolicyChunkItem

MAX_QUERY_CHARS = 500
MAX_TOP_K = 10
POLICY_REFORMULATE_THRESHOLD = 0.45
DEFAULT_COHERE_RERANK_MODEL = "rerank-v3.5"
COHERE_RERANK_URL = "https://api.cohere.com/v2/rerank"


class PolicyRetrievalResult(BaseModel):
    """Structured result from corrective policy retrieval + reranking."""

    chunks: list[PolicyChunkItem] = Field(default_factory=list)
    max_score: float = Field(default=0.0, ge=0.0, le=1.0)
    reformulated: bool = False
    effective_query: str = ""
    rerank_provider: str = "deterministic"


def _deterministic_rerank_score(
    query: str,
    rule_id: str,
    citation: PolicyCitation,
) -> float:
    """Compute a bounded deterministic relevance score in [0.0, 1.0] when Cohere is offline."""
    base = float(citation.relevance_score)
    haystack = (
        f"{citation.policy_id} {citation.policy_title} "
        f"{citation.section_or_article} {citation.text}"
    ).lower()

    q_tokens = set(re.findall(r"[a-z0-9_]{3,}", query.lower()))
    if not q_tokens:
        return round(min(1.0, max(0.0, base)), 4)

    matched = sum(1 for tok in q_tokens if tok in haystack)
    overlap = matched / max(1, len(q_tokens))
    rule_boost = 0.25 if rule_id and rule_id.lower() in haystack else 0.0
    combined = 0.55 * base + 0.45 * overlap + rule_boost
    return round(min(1.0, max(0.0, combined)), 4)


def cohere_rerank(
    *,
    query: str,
    citations: list[PolicyCitation],
    rule_id: str,
    top_k: int,
    api_key: Optional[str] = None,
    model: str = DEFAULT_COHERE_RERANK_MODEL,
    http_client: Optional[httpx.Client] = None,
) -> tuple[list[PolicyChunkItem], str]:
    """Rerank retrieved policy citations via Cohere Rerank v2 over httpx, or deterministic fallback."""
    if not citations:
        return [], "deterministic"

    key = api_key if api_key is not None else os.environ.get("COHERE_API_KEY")
    bounded_top_k = max(1, min(MAX_TOP_K, top_k))

    if key:
        docs = [
            f"{c.policy_id} | {c.policy_title} | {c.section_or_article}\n{c.text}"
            for c in citations
        ]
        payload = {
            "model": model,
            "query": query[:MAX_QUERY_CHARS],
            "documents": docs,
            "top_n": min(bounded_top_k, len(docs)),
        }
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }
        try:
            if http_client is not None:
                resp = http_client.post(COHERE_RERANK_URL, json=payload, headers=headers, timeout=8.0)
            else:
                with httpx.Client(timeout=8.0) as client:
                    resp = client.post(COHERE_RERANK_URL, json=payload, headers=headers)
            if resp.status_code == 200:
                data = resp.json()
                items: list[PolicyChunkItem] = []
                for hit in data.get("results", []):
                    idx = int(hit["index"])
                    if 0 <= idx < len(citations):
                        c = citations[idx]
                        score = round(min(1.0, max(0.0, float(hit.get("relevance_score", 0.0)))), 4)
                        items.append(
                            PolicyChunkItem(
                                policy_id=c.policy_id,
                                policy_title=c.policy_title,
                                section_or_article=c.section_or_article,
                                text=c.text,
                                score=score,
                            )
                        )
                if items:
                    items.sort(key=lambda x: x.score, reverse=True)
                    return items[:bounded_top_k], "cohere"
        except (OSError, RuntimeError, ValueError, TypeError, httpx.HTTPError) as exc:
            logging.getLogger(__name__).warning(
                "Cohere rerank failed; falling back to local policy scoring: %s", exc
            )

    scored_items = [
        PolicyChunkItem(
            policy_id=c.policy_id,
            policy_title=c.policy_title,
            section_or_article=c.section_or_article,
            text=c.text,
            score=_deterministic_rerank_score(query, rule_id, c),
        )
        for c in citations
    ]
    scored_items.sort(key=lambda x: x.score, reverse=True)
    return scored_items[:bounded_top_k], "deterministic"


def deterministic_reformulate_query(rule_id: str, language: str, query: str) -> str:
    """Expand sparse or low-scoring queries using ComplianceShield's regulatory taxonomy."""
    terms = [rule_id, language, query]
    upper = f"{rule_id} {query}".upper()
    if "SQL" in upper:
        terms.extend(["SQL injection", "CWE-89", "OWASP A03", "parameterized query"])
    elif "CMD" in upper or "SUBPROCESS" in upper or "SHELL" in upper:
        terms.extend(["command injection", "CWE-78", "shell=False", "argument list"])
    elif "EVAL" in upper or "RCE" in upper or "YAML" in upper:
        terms.extend(["code execution", "safe_load", "CWE-95", "deserialization"])
    elif "SECRET" in upper or "KEY" in upper or "JWT" in upper:
        terms.extend(["hardcoded credentials", "CWE-798", "OWASP A07", "environment variables"])
    elif "CRYPTO" in upper or "MD5" in upper or "SHA1" in upper:
        terms.extend(["weak hash", "CWE-328", "SHA-256", "bcrypt"])
    elif "TIMEOUT" in upper or "HTTPX" in upper:
        terms.extend(["timeout", "denial of service", "CWE-400", "resilience"])
    else:
        terms.extend(["OWASP Top 10", "SOC2", "GDPR", "remediation"])
    return " ".join(dict.fromkeys(t for t in terms if t))[:MAX_QUERY_CHARS]


def retrieve_policy_with_corrective_gate(
    *,
    rule_id: str,
    language: str = "python",
    query: str = "",
    top_k: int = 5,
    indexer: Optional[HybridIndexer] = None,
    cohere_api_key: Optional[str] = None,
    reformulate_fn: Optional[Callable[[str, str, str], str]] = None,
    http_client: Optional[httpx.Client] = None,
) -> PolicyRetrievalResult:
    """Retrieve and rerank policies; reformulate ONLY when max rerank score < 0.45."""
    bounded_top_k = max(1, min(MAX_TOP_K, top_k))
    idx = indexer or HybridIndexer()
    if not idx.fallback.policy_docs:
        idx.index_policies()

    base_query = f"{rule_id} {language} {query}".strip()[:MAX_QUERY_CHARS]
    if not base_query:
        base_query = rule_id[:MAX_QUERY_CHARS]

    initial_citations = idx.query_policies(base_query, top_k=min(MAX_TOP_K, bounded_top_k * 2))
    chunks, provider = cohere_rerank(
        query=base_query,
        citations=initial_citations,
        rule_id=rule_id,
        top_k=bounded_top_k,
        api_key=cohere_api_key,
        http_client=http_client,
    )
    max_score = max((c.score for c in chunks), default=0.0)

    if max_score >= POLICY_REFORMULATE_THRESHOLD:
        return PolicyRetrievalResult(
            chunks=chunks,
            max_score=max_score,
            reformulated=False,
            effective_query=base_query,
            rerank_provider=provider,
        )

    # Corrective RAG gate: max_score < 0.45 -> single bounded query reformulation.
    rewriter = reformulate_fn or deterministic_reformulate_query
    expanded_query = rewriter(rule_id, language, query or rule_id)[:MAX_QUERY_CHARS]
    retry_citations = idx.query_policies(expanded_query, top_k=min(MAX_TOP_K, bounded_top_k * 2))
    retry_chunks, retry_provider = cohere_rerank(
        query=expanded_query,
        citations=retry_citations,
        rule_id=rule_id,
        top_k=bounded_top_k,
        api_key=cohere_api_key,
        http_client=http_client,
    )
    retry_max = max((c.score for c in retry_chunks), default=0.0)
    if retry_max >= max_score and retry_chunks:
        return PolicyRetrievalResult(
            chunks=retry_chunks,
            max_score=retry_max,
            reformulated=True,
            effective_query=expanded_query,
            rerank_provider=retry_provider,
        )

    return PolicyRetrievalResult(
        chunks=chunks,
        max_score=max_score,
        reformulated=True,
        effective_query=expanded_query,
        rerank_provider=provider,
    )
