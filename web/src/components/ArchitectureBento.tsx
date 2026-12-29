import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowDown,
  Check,
  Copy,
  GitPullRequest,
  Search,
  ShieldAlert,
  Terminal,
} from 'lucide-react';
import {
  CASCADE_TIERS,
  ENGINEERING_TRADEOFFS,
  POLICY_CITATIONS,
  POLYGLOT_LANGUAGES,
  PR_PREVIEW_FINDINGS,
  STAGE1_POLYGLOT_RULES,
} from '../data/repoFacts';

const MCP_CONFIG_SNIPPET = `{
  "mcpServers": {
    "cortex-compliance": {
      "command": "cortex-mcp",
      "args": []
    }
  }
}`;

const CLI_QUICKSTART_SNIPPET = `cortex-scan path/to/target
patchgate-demo --scenario logic_bug
uvicorn patchgate.api:create_app --factory --reload --port 8000`;

export function ArchitectureBento() {
  const [prTab, setPrTab] = useState<'security' | 'compliance' | 'logic'>('security');
  const [selectedLang, setSelectedLang] = useState<string>('all');
  const [activeTierId, setActiveTierId] = useState<'tier1' | 'tier2' | 'tier3' | 'tier4'>('tier1');
  const [ragTab, setRagTab] = useState<'lookup' | 'mcp' | 'tradeoffs'>('lookup');
  const [ragQuery, setRagQuery] = useState('');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const prFixture = PR_PREVIEW_FINDINGS[prTab];

  const filteredRules = useMemo(() => {
    if (selectedLang === 'all') return STAGE1_POLYGLOT_RULES;
    return STAGE1_POLYGLOT_RULES.filter(
      (r) => r.langs.includes(selectedLang) || r.langs.includes('polyglot')
    );
  }, [selectedLang]);

  const filteredCitations = useMemo(() => {
    const q = ragQuery.trim().toLowerCase();
    if (!q) return POLICY_CITATIONS;
    return POLICY_CITATIONS.filter(
      (c) =>
        c.file.toLowerCase().includes(q) ||
        c.identifier.toLowerCase().includes(q) ||
        c.section.toLowerCase().includes(q) ||
        c.text.toLowerCase().includes(q) ||
        c.rules.some((r) => r.toLowerCase().includes(q))
    );
  }, [ragQuery]);

  const activeTier =
    CASCADE_TIERS.find((t) => t.id === activeTierId) ?? CASCADE_TIERS[0];

  const copyText = async (key: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(key);
      window.setTimeout(() => setCopiedKey(null), 1500);
    } catch {
      // Ignore clipboard failure
    }
  };

  return (
    <section
      id="architecture"
      className="reveal-on-scroll mx-auto max-w-7xl px-4 py-14 sm:px-6"
    >
      <div className="mb-8 flex flex-col justify-between gap-4 lg:flex-row lg:items-end">
        <div>
          <div className="mb-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">
            Architecture &amp; Guardrails
          </div>
          <h2 className="text-2xl font-semibold tracking-[-0.02em] text-ink-primary sm:text-3xl">
            Under the Hood
          </h2>
        </div>
        <p className="max-w-xl text-sm text-ink-secondary">
          Every rule ID, language target, model identifier, and policy citation is grounded in{' '}
          <code>cortex_rag/</code>, <code>patchgate/</code>, and <code>policies/</code>.
        </p>
      </div>

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Anchor Tile (Wide, 7 cols): GitHub PR Review Bot Preview */}
        <article
          id="bentoPrPreview"
          className="flex flex-col gap-4 rounded-lg border border-border-default bg-surface-1 p-5 transition-colors hover:border-border-hover hover:bg-surface-2/40 lg:col-span-7"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <div className="font-mono text-[11px] text-ink-muted">
                cortex_rag/github_pr_bot.py
              </div>
              <h3 className="mt-0.5 flex items-center gap-2 text-base font-semibold text-ink-primary">
                <GitPullRequest className="h-4 w-4 text-brand" aria-hidden="true" />
                <span>Interactive GitHub PR Comment Preview</span>
              </h3>
            </div>

            <div
              role="tablist"
              aria-label="PR Finding Category"
              className="inline-flex flex-wrap gap-1 rounded-md border border-border-default bg-canvas p-0.5"
            >
              {(['security', 'compliance', 'logic'] as const).map((key) => {
                const active = prTab === key;
                return (
                  <button
                    key={key}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setPrTab(key)}
                    className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                      active
                        ? 'bg-surface-2 text-ink-primary'
                        : 'text-ink-muted hover:text-ink-primary'
                    }`}
                  >
                    {PR_PREVIEW_FINDINGS[key].label}
                  </button>
                );
              })}
            </div>
          </div>

          <div className="overflow-hidden rounded-md border border-border-default bg-canvas">
            <div className="flex items-center justify-between border-b border-border-default bg-surface-2 px-3.5 py-2 font-mono text-xs">
              <span className="font-semibold text-ink-primary">{prFixture.filePath}</span>
              <span className="text-accent-sky">{prFixture.hunk}</span>
            </div>

            <div className="space-y-3 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="flex h-6 w-6 items-center justify-center rounded-full border border-brand/40 bg-surface-2 font-mono text-[10px] font-semibold text-brand">
                  CS
                </span>
                <span className="text-xs font-semibold text-ink-primary">
                  compliance-checker
                </span>
                <span className="rounded border border-border-default px-1.5 py-0.5 font-mono text-[10px] text-ink-muted">
                  bot
                </span>
                <span
                  className={`ml-auto inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    prFixture.severity === 'CRITICAL'
                      ? 'border-status-critical/40 bg-surface-2 text-status-critical'
                      : prFixture.severity === 'HIGH'
                      ? 'border-status-review/40 bg-surface-2 text-status-review'
                      : 'border-accent-sky/40 bg-surface-2 text-accent-sky'
                  }`}
                >
                  {prFixture.severity === 'CRITICAL' ? (
                    <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>{prFixture.severity}</span>
                </span>
                <span className="rounded border border-border-default bg-surface-1 px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary">
                  {prFixture.ruleId}
                </span>
              </div>

              <div>
                <h4 className="text-sm font-semibold text-ink-primary">{prFixture.title}</h4>
                <p className="mt-1 font-mono text-[11px] text-ink-muted">
                  {prFixture.standards}
                </p>
                <p className="mt-2 text-xs leading-relaxed text-ink-secondary">
                  {prFixture.cause}
                </p>
              </div>

              <div className="rounded border border-border-default border-l-2 border-l-status-review bg-surface-1 px-3 py-2">
                <div className="font-mono text-[11px] font-semibold text-status-review">
                  {prFixture.policyRef}
                </div>
                <div className="mt-0.5 text-xs text-ink-secondary">{prFixture.risk}</div>
              </div>

              <div className="overflow-hidden rounded-md border border-status-verified/35 bg-surface-1">
                <div className="flex items-center justify-between border-b border-status-verified/25 bg-surface-2 px-3 py-1.5 text-[11px] text-status-verified">
                  <span className="font-mono">Suggested change (1-Click Apply)</span>
                  <button
                    type="button"
                    onClick={() => copyText('pr-sug', prFixture.suggestion)}
                    className="inline-flex items-center gap-1 rounded border border-border-default bg-surface-1 px-2 py-0.5 font-sans text-[11px] font-medium text-ink-primary transition hover:border-border-hover"
                  >
                    {copiedKey === 'pr-sug' ? (
                      <>
                        <Check className="h-3 w-3 text-status-verified" aria-hidden="true" />
                        <span>Copied ✓</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>Copy Fix</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto p-3 font-mono text-xs leading-6 text-ink-primary">
                  {prFixture.suggestion}
                </pre>
              </div>
            </div>
          </div>
        </article>

        {/* Satellite Tile 1 (5 cols): Polyglot Deterministic SAST */}
        <article
          id="bentoPolyglot"
          className="flex flex-col gap-3.5 rounded-lg border border-border-default bg-surface-1 p-5 transition-colors hover:border-border-hover hover:bg-surface-2/40 lg:col-span-5"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="font-mono text-[11px] text-ink-muted">
                cortex_rag/stage1_scanner.py &bull; 24 RULES
              </div>
              <h3 className="mt-0.5 text-base font-semibold text-ink-primary">
                Polyglot Deterministic SAST
              </h3>
            </div>
            <span className="rounded border border-border-default bg-canvas px-2 py-1 font-mono text-[11px] tabular-metrics text-ink-secondary">
              {filteredRules.length} rules
            </span>
          </div>

          <div className="flex flex-wrap gap-1.5" role="group" aria-label="Language Filter">
            {POLYGLOT_LANGUAGES.map((lang) => {
              const active = selectedLang === lang.id;
              return (
                <button
                  key={lang.id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => setSelectedLang(lang.id)}
                  className={`rounded border px-2 py-1 font-mono text-[11px] transition ${
                    active
                      ? 'border-brand bg-surface-2 text-brand'
                      : 'border-border-default bg-canvas text-ink-muted hover:border-border-hover hover:text-ink-primary'
                  }`}
                >
                  {lang.label}
                </button>
              );
            })}
          </div>

          <div className="flex max-h-[340px] flex-col gap-2 overflow-y-auto pr-1">
            {filteredRules.map((rule) => (
              <div
                key={rule.id}
                className="rounded-md border border-border-default bg-canvas p-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-mono text-xs font-semibold text-accent-sky">
                    {rule.id}
                  </span>
                  <div className="flex items-center gap-1.5">
                    <span className="font-mono text-[10px] text-ink-muted">{rule.cwe}</span>
                    <span
                      className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                        rule.sev === 'CRITICAL'
                          ? 'border-status-critical/40 bg-surface-2 text-status-critical'
                          : rule.sev === 'HIGH'
                          ? 'border-status-review/40 bg-surface-2 text-status-review'
                          : 'border-accent-sky/40 bg-surface-2 text-accent-sky'
                      }`}
                    >
                      {rule.sev}
                    </span>
                  </div>
                </div>
                <div className="mt-1 text-xs font-medium text-ink-primary">
                  {rule.title}
                </div>
                <code className="mt-1.5 block overflow-x-auto whitespace-pre rounded border border-border-default bg-surface-1 px-2 py-1 font-mono text-[11px] text-syn-string">
                  {rule.sample}
                </code>
              </div>
            ))}
          </div>
        </article>

        {/* Satellite Tile 2 (6 cols): 4-Tier LLM Failover Cascade (Static CSS Nodes) */}
        <article
          id="bentoCascade"
          className="flex flex-col gap-3.5 rounded-lg border border-border-default bg-surface-1 p-5 transition-colors hover:border-border-hover hover:bg-surface-2/40 lg:col-span-6"
        >
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="font-mono text-[11px] text-ink-muted">
                patchgate/llm_cascade.py
              </div>
              <h3 className="mt-0.5 text-base font-semibold text-ink-primary">
                4-Tier LLM Failover Cascade
              </h3>
            </div>
            <span className="rounded border border-border-default bg-canvas px-2 py-1 font-mono text-[11px] tabular-metrics text-ink-secondary">
              40,000 token cap
            </span>
          </div>

          <div className="flex flex-col">
            {CASCADE_TIERS.map((tier, index) => {
              const active = activeTierId === tier.id;
              const badgeCls =
                tier.role === 'verified'
                  ? 'border-status-verified/40 text-status-verified'
                  : tier.role === 'sky'
                  ? 'border-accent-sky/40 text-accent-sky'
                  : tier.role === 'review'
                  ? 'border-status-review/40 text-status-review'
                  : 'border-status-critical/40 text-status-critical';

              return (
                <div key={tier.id}>
                  <button
                    type="button"
                    onMouseEnter={() => setActiveTierId(tier.id)}
                    onFocus={() => setActiveTierId(tier.id)}
                    onClick={() => setActiveTierId(tier.id)}
                    className={`w-full rounded-md border p-3 text-left transition ${
                      active
                        ? 'border-brand bg-surface-2'
                        : 'border-border-default bg-canvas hover:border-border-hover'
                    }`}
                  >
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded border bg-surface-1 px-1.5 py-0.5 font-mono text-[10px] font-semibold ${badgeCls}`}
                      >
                        {tier.badge}
                      </span>
                      <span className="text-xs font-semibold text-ink-primary">
                        {tier.title}
                      </span>
                      <span className="ml-auto font-mono text-[11px] text-ink-muted">
                        {tier.trigger}
                      </span>
                    </div>
                    <div className="mt-1.5 space-y-0.5 font-mono text-[11px] text-ink-secondary">
                      {tier.models.map((m) => (
                        <div key={m}>{m}</div>
                      ))}
                    </div>
                  </button>

                  {index < CASCADE_TIERS.length - 1 && (
                    <div className="flex justify-center py-1" aria-hidden="true">
                      <ArrowDown
                        className={`h-3.5 w-3.5 ${
                          active ? 'text-brand' : 'text-ink-muted'
                        }`}
                      />
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          <div className="mt-auto rounded-md border border-border-default border-l-2 border-l-brand bg-canvas p-3 text-xs">
            <div className="font-semibold text-ink-primary">
              {activeTier.badge}: {activeTier.title}
            </div>
            <p className="mt-1 leading-relaxed text-ink-secondary">
              {activeTier.detail}
            </p>
          </div>
        </article>

        {/* Satellite Tile 3 (6 cols): Corrective RAG, MCP & Engineering Trade-Offs */}
        <article
          id="bentoRagMcp"
          className="flex flex-col gap-3.5 rounded-lg border border-border-default bg-surface-1 p-5 transition-colors hover:border-border-hover hover:bg-surface-2/40 lg:col-span-6"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="font-mono text-[11px] text-ink-muted">
                patchgate/policy_rag.py &amp; cortex_rag/mcp_server.py
              </div>
              <h3 className="mt-0.5 text-base font-semibold text-ink-primary">
                Corrective RAG, MCP &amp; Trade-Offs
              </h3>
            </div>

            <div
              role="tablist"
              aria-label="Corrective RAG and MCP Tabs"
              className="inline-flex flex-wrap gap-1 rounded-md border border-border-default bg-canvas p-0.5"
            >
              <button
                type="button"
                role="tab"
                aria-selected={ragTab === 'lookup'}
                onClick={() => setRagTab('lookup')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                  ragTab === 'lookup'
                    ? 'bg-surface-2 text-ink-primary'
                    : 'text-ink-muted hover:text-ink-primary'
                }`}
              >
                Policy Citations
              </button>
              <button
                type="button"
                id="btnTabMcpQuickstart"
                role="tab"
                aria-selected={ragTab === 'mcp'}
                onClick={() => setRagTab('mcp')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                  ragTab === 'mcp'
                    ? 'bg-surface-2 text-ink-primary'
                    : 'text-ink-muted hover:text-ink-primary'
                }`}
              >
                MCP / CLI
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={ragTab === 'tradeoffs'}
                onClick={() => setRagTab('tradeoffs')}
                className={`rounded px-2.5 py-1 text-xs font-medium transition ${
                  ragTab === 'tradeoffs'
                    ? 'bg-surface-2 text-ink-primary'
                    : 'text-ink-muted hover:text-ink-primary'
                }`}
              >
                Trade-Offs
              </button>
            </div>
          </div>

          {ragTab === 'lookup' && (
            <div className="flex flex-1 flex-col gap-3">
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative min-w-[200px] flex-1">
                  <Search
                    className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-ink-muted"
                    aria-hidden="true"
                  />
                  <input
                    type="text"
                    value={ragQuery}
                    onChange={(e) => setRagQuery(e.target.value)}
                    placeholder="Filter policies/*.md (GDPR, CWE-89, HIPAA, RLS...)"
                    className="w-full rounded-md border border-border-default bg-canvas py-1.5 pl-8 pr-3 font-mono text-xs text-ink-primary placeholder:text-ink-muted focus:border-accent-sky"
                  />
                </div>
                <span className="rounded border border-status-verified/35 bg-canvas px-2 py-1.5 font-mono text-[11px] tabular-metrics text-status-verified">
                  Reformulate &lt; 0.45 &bull; RRF k=60
                </span>
              </div>

              <div className="flex max-h-[340px] flex-col gap-2 overflow-y-auto pr-1">
                {filteredCitations.map((c) => (
                  <div
                    key={c.identifier}
                    className="rounded-md border border-border-default bg-canvas p-3"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-1.5 font-mono text-[11px]">
                      <span className="font-semibold text-accent-sky">
                        {c.file} ({c.identifier})
                      </span>
                      <span className="text-ink-muted">{c.section}</span>
                    </div>
                    <p className="mt-1 text-xs leading-relaxed text-ink-secondary">
                      {c.text}
                    </p>
                  </div>
                ))}
                {filteredCitations.length === 0 && (
                  <div className="rounded-md border border-border-default bg-canvas p-4 text-xs text-ink-muted">
                    No matching policy clauses found in <code>policies/*.md</code>.
                  </div>
                )}
              </div>
            </div>
          )}

          {ragTab === 'mcp' && (
            <div className="flex flex-1 flex-col gap-3">
              <div className="overflow-hidden rounded-md border border-border-default bg-canvas">
                <div className="flex items-center justify-between border-b border-border-default bg-surface-2 px-3 py-2 text-xs text-ink-secondary">
                  <span className="inline-flex items-center gap-1.5 font-mono text-[11px]">
                    <Terminal className="h-3.5 w-3.5 text-brand" aria-hidden="true" />
                    MCP Client Config (12 tools via cortex-mcp)
                  </span>
                  <button
                    type="button"
                    id="btnCopyMcpConfig"
                    onClick={() => copyText('mcp', MCP_CONFIG_SNIPPET)}
                    className="inline-flex items-center gap-1 rounded border border-border-default bg-surface-1 px-2 py-0.5 text-[11px] font-medium text-ink-primary transition hover:border-border-hover"
                  >
                    {copiedKey === 'mcp' ? (
                      <>
                        <Check className="h-3 w-3 text-status-verified" aria-hidden="true" />
                        <span className="text-status-verified">Copied ✓</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed text-ink-primary">
                  {MCP_CONFIG_SNIPPET}
                </pre>
              </div>

              <div className="overflow-hidden rounded-md border border-border-default bg-canvas">
                <div className="flex items-center justify-between border-b border-border-default bg-surface-2 px-3 py-2 text-xs text-ink-secondary">
                  <span className="font-mono text-[11px]">
                    CLI &amp; Local FastAPI HITL Server
                  </span>
                  <button
                    type="button"
                    onClick={() => copyText('cli', CLI_QUICKSTART_SNIPPET)}
                    className="inline-flex items-center gap-1 rounded border border-border-default bg-surface-1 px-2 py-0.5 text-[11px] font-medium text-ink-primary transition hover:border-border-hover"
                  >
                    {copiedKey === 'cli' ? (
                      <>
                        <Check className="h-3 w-3 text-status-verified" aria-hidden="true" />
                        <span className="text-status-verified">Copied ✓</span>
                      </>
                    ) : (
                      <>
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>Copy</span>
                      </>
                    )}
                  </button>
                </div>
                <pre className="overflow-x-auto p-3 font-mono text-xs leading-relaxed text-ink-primary">
                  {CLI_QUICKSTART_SNIPPET}
                </pre>
              </div>
            </div>
          )}

          {ragTab === 'tradeoffs' && (
            <div className="flex flex-1 flex-col gap-2.5">
              {ENGINEERING_TRADEOFFS.map((item) => (
                <div
                  key={item.title}
                  className="rounded-md border border-border-default bg-canvas p-3.5"
                >
                  <h4 className="text-xs font-semibold text-ink-primary">
                    {item.title}
                  </h4>
                  <p className="mt-1 text-xs leading-relaxed text-ink-secondary">
                    {item.detail}
                  </p>
                </div>
              ))}
            </div>
          )}
        </article>
      </div>
    </section>
  );
}
