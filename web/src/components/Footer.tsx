import { Eye, Monitor, Moon, Sun } from 'lucide-react';
import { GITHUB_REPO_URL } from '../data/repoFacts';

export type ThemePreference = 'dark' | 'light' | 'system';

interface FooterProps {
  apiBaseUrl: string;
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  cvdSafe: boolean;
  onToggleCvdSafe: () => void;
}

export function Footer({
  apiBaseUrl,
  themePref,
  onChangeTheme,
  cvdSafe,
  onToggleCvdSafe,
}: FooterProps) {
  return (
    <footer className="border-t border-border-default bg-surface-1/60">
      <div className="mx-auto flex max-w-7xl flex-col gap-6 px-4 py-8 sm:px-6 lg:flex-row lg:items-center lg:justify-between">
        {/* Left: Brand & Factual Build Strip */}
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-sm font-semibold tracking-[-0.02em] text-ink-primary">
            <span>compliance-checker (PatchGate engine)</span>
            <span className="rounded border border-border-default bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-muted">
              Sentinel Blueprint
            </span>
          </div>
          <p className="max-w-md text-xs leading-relaxed text-ink-muted">
            Deterministic AST/SAST wall in <code>patchgate/wall.py</code> and Corrective RAG in{' '}
            <code>cortex_rag/</code>.
          </p>
        </div>

        {/* Center: Links & Zero-CDN Privacy Note */}
        <div className="flex flex-col gap-2 text-xs text-ink-secondary">
          <div className="flex flex-wrap items-center gap-4">
            <a
              href={GITHUB_REPO_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="font-medium text-ink-primary transition hover:text-brand"
            >
              GitHub Repository
            </a>
            {apiBaseUrl && (
              <>
                <a
                  href={`${apiBaseUrl}/docs`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-medium text-ink-primary transition hover:text-brand"
                >
                  Swagger /docs
                </a>
                <a
                  href={`${apiBaseUrl}/health`}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="font-mono text-ink-secondary transition hover:text-brand"
                >
                  GET /health
                </a>
              </>
            )}
          </div>
          <p className="text-[11px] text-ink-muted">
            Privacy-by-Design: zero external trackers, zero telemetry cookies, and zero external font CDNs.
          </p>
        </div>

        {/* Right: Canonical Theme Switcher + Persistent CVD-Safe Diff Toggle */}
        <div className="flex flex-wrap items-center gap-2.5">
          <div
            role="group"
            aria-label="Theme Switcher"
            className="inline-flex rounded-md border border-border-default bg-canvas p-0.5"
          >
            {(
              [
                { id: 'dark', label: 'Dark', Icon: Moon },
                { id: 'light', label: 'Light', Icon: Sun },
                { id: 'system', label: 'System', Icon: Monitor },
              ] as const
            ).map(({ id, label, Icon }) => {
              const active = themePref === id;
              return (
                <button
                  key={id}
                  type="button"
                  aria-pressed={active}
                  onClick={() => onChangeTheme(id)}
                  className={`inline-flex items-center gap-1 rounded px-2.5 py-1 text-xs font-medium transition ${
                    active
                      ? 'bg-surface-2 text-ink-primary'
                      : 'text-ink-muted hover:text-ink-primary'
                  }`}
                >
                  <Icon className="h-3 w-3" aria-hidden="true" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>

          <button
            type="button"
            aria-pressed={cvdSafe}
            onClick={onToggleCvdSafe}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
              cvdSafe
                ? 'border-accent-sky bg-surface-2 text-accent-sky'
                : 'border-border-default bg-canvas text-ink-secondary hover:border-border-hover hover:text-ink-primary'
            }`}
            title="Switch diff highlights to Sky Blue (#38BDF8) & Orange (#FB923C)"
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>CVD-Safe Diff</span>
          </button>
        </div>
      </div>
    </footer>
  );
}
