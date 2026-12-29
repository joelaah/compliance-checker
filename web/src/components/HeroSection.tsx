import { PatchGateSandbox } from './PatchGateSandbox';
import type { HealthState } from './TopNav';

interface HeroSectionProps {
  apiBaseUrl: string;
  onChangeApiBaseUrl: (url: string) => void;
  onHealthUpdate: (state: HealthState, detail: string) => void;
  cvdSafe: boolean;
  onToggleCvdSafe: () => void;
}

export function HeroSection({
  apiBaseUrl,
  onChangeApiBaseUrl,
  onHealthUpdate,
  cvdSafe,
  onToggleCvdSafe,
}: HeroSectionProps) {
  return (
    <section
      id="live-sandbox"
      className="relative overflow-hidden border-b border-border-default pb-12 pt-8 sm:pt-12"
    >
      {/* Pure CSS Masked Architectural Blueprint Grid + Single Static Hero Halo */}
      <div className="blueprint-grid-layer" aria-hidden="true" />
      <div className="hero-ambient-halo" aria-hidden="true" />

      <div className="relative z-10 mx-auto max-w-7xl px-4 sm:px-6">
        <div className="mb-8 flex flex-col justify-between gap-6 lg:flex-row lg:items-end">
          <div className="max-w-3xl">
            <div className="mb-3 inline-flex items-center gap-2 rounded-md border border-border-default bg-surface-1 px-2.5 py-1 font-mono text-[11px] font-medium text-brand">
              <span>POLYGLOT SAST + CORRECTIVE RAG + BOUNDED PATCHGATE HITL</span>
            </div>
            <h1 className="text-3xl font-semibold tracking-[-0.025em] text-ink-primary sm:text-4xl lg:text-[42px] lg:leading-[1.12]">
              Verify Vulnerabilities. Enforce Policy. Gate Every AI Patch.
            </h1>
            <p className="mt-3 max-w-2xl text-sm leading-relaxed text-ink-secondary sm:text-base">
              compliance-checker pairs a 24-rule deterministic SAST scanner and hybrid LanceDB/pgvector
              Corrective RAG with <strong className="font-semibold text-ink-primary">PatchGate engine</strong>—a
              10-node LangGraph remediation agent running in isolated git worktrees behind a mandatory
              HMAC-SHA256 Human-in-the-Loop interrupt.
            </p>
          </div>

          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 lg:flex lg:flex-wrap">
            <div className="rounded-md border border-border-default bg-surface-1 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                Stage 1 Rules
              </div>
              <div className="font-mono text-sm font-semibold tabular-metrics text-ink-primary">
                24 / 14+ Langs
              </div>
            </div>
            <div className="rounded-md border border-border-default bg-surface-1 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                Blast Radius
              </div>
              <div className="font-mono text-sm font-semibold tabular-metrics text-ink-primary">
                &le;3 Files &bull; &le;120 LOC
              </div>
            </div>
            <div className="rounded-md border border-border-default bg-surface-1 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                LLM Cascade
              </div>
              <div className="font-mono text-sm font-semibold text-ink-primary">
                4-Tier Failover
              </div>
            </div>
            <div className="rounded-md border border-border-default bg-surface-1 px-3 py-2">
              <div className="font-mono text-[10px] uppercase tracking-wider text-ink-muted">
                MCP Server
              </div>
              <div className="font-mono text-sm font-semibold tabular-metrics text-ink-primary">
                12 Typed Tools
              </div>
            </div>
          </div>
        </div>

        <PatchGateSandbox
          apiBaseUrl={apiBaseUrl}
          onChangeApiBaseUrl={onChangeApiBaseUrl}
          onHealthUpdate={onHealthUpdate}
          cvdSafe={cvdSafe}
          onToggleCvdSafe={onToggleCvdSafe}
        />
      </div>
    </section>
  );
}
