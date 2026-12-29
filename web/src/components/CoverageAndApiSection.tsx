import { ExternalLink } from 'lucide-react';
import { API_ENDPOINTS, POLICY_CITATIONS } from '../data/repoFacts';

interface CoverageAndApiSectionProps {
  apiBaseUrl: string;
}

export function CoverageAndApiSection({ apiBaseUrl }: CoverageAndApiSectionProps) {
  return (
    <div className="reveal-on-scroll mx-auto max-w-7xl space-y-14 px-4 pb-16 sm:px-6">
      {/* Policy & Ruleset Matrix */}
      <section id="coverage">
        <div className="mb-6 flex flex-col justify-between gap-3 sm:flex-row sm:items-end">
          <div>
            <div className="mb-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">
              Policy Coverage
            </div>
            <h2 className="text-2xl font-semibold tracking-[-0.02em] text-ink-primary">
              Policy &amp; Ruleset Matrix
            </h2>
          </div>
          <p className="text-xs text-ink-muted">
            7 regulatory markdown rulebooks indexed into LanceDB &amp; Supabase <code>pgvector</code> (RRF <code>k=60</code>).
          </p>
        </div>

        <div className="overflow-x-auto rounded-lg border border-border-default bg-surface-1">
          <table className="w-full min-w-[720px] border-collapse text-left text-xs">
            <thead className="border-b border-border-default bg-surface-2 text-[11px] uppercase tracking-wider text-ink-muted">
              <tr>
                <th className="px-4 py-3 font-mono font-semibold">Rulebook</th>
                <th className="px-4 py-3 font-mono font-semibold">Identifier</th>
                <th className="px-4 py-3 font-semibold">Standard &amp; Scope</th>
                <th className="px-4 py-3 font-semibold">Mapped Stage 1 Rules</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border-default">
              {POLICY_CITATIONS.map((row) => (
                <tr
                  key={row.identifier}
                  className="transition-colors hover:bg-surface-2/60"
                >
                  <td className="px-4 py-3 font-mono text-accent-sky">{row.file}</td>
                  <td className="px-4 py-3 font-mono text-ink-primary">
                    {row.identifier}
                  </td>
                  <td className="px-4 py-3 text-ink-secondary">{row.standard}</td>
                  <td className="px-4 py-3">
                    <div className="flex flex-wrap gap-1">
                      {row.rules.map((r) => (
                        <span
                          key={r}
                          className="rounded border border-border-default bg-canvas px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary"
                        >
                          {r}
                        </span>
                      ))}
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* API Reference Cards */}
      <section id="api-docs">
        <div className="mb-6 flex flex-wrap items-end justify-between gap-4">
          <div>
            <div className="mb-1.5 font-mono text-[11px] font-semibold uppercase tracking-wider text-brand">
              FastAPI HITL Surface
            </div>
            <h2 className="text-2xl font-semibold tracking-[-0.02em] text-ink-primary">
              PatchGate API Endpoints
            </h2>
          </div>

          {apiBaseUrl ? (
            <a
              href={`${apiBaseUrl}/docs`}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-2 rounded-md border border-border-default bg-surface-1 px-3.5 py-2 text-xs font-semibold text-ink-primary transition hover:border-border-hover hover:bg-surface-2"
            >
              <span>Open Swagger /docs</span>
              <ExternalLink className="h-3.5 w-3.5 text-brand" aria-hidden="true" />
            </a>
          ) : (
            <code className="rounded-md border border-border-default bg-surface-1 px-3 py-2 text-[11px] text-ink-secondary">
              uvicorn patchgate.api:create_app --factory --port 8000
            </code>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {API_ENDPOINTS.map((ep) => (
            <div
              key={ep.path}
              className="rounded-lg border border-border-default bg-surface-1 p-4 transition-colors hover:border-border-hover hover:bg-surface-2/60"
            >
              <div className="mb-2 flex flex-wrap items-center gap-2 font-mono text-xs">
                <span
                  className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold ${
                    ep.method === 'GET'
                      ? 'border-status-verified/40 bg-surface-2 text-status-verified'
                      : 'border-accent-sky/40 bg-surface-2 text-accent-sky'
                  }`}
                >
                  {ep.method}
                </span>
                <code className="break-all text-ink-primary">{ep.path}</code>
              </div>
              <p className="text-xs leading-relaxed text-ink-secondary">{ep.desc}</p>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
