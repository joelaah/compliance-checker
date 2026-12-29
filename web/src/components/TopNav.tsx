import { useEffect, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  ExternalLink,
  Menu,
  RefreshCw,
  WifiOff,
  X,
} from 'lucide-react';
import {
  GITHUB_REPO_URL,
  LOCAL_FASTAPI_URL,
} from '../data/repoFacts';

export type HealthState = 'online' | 'waking' | 'offline';

interface TopNavProps {
  apiBaseUrl: string;
  onChangeApiBaseUrl: (url: string) => void;
  healthState: HealthState;
  healthElapsed: number | null;
  healthDetail: string;
  onRefreshHealth: () => void;
  onJumpToScan: () => void;
}

export function TopNav({
  apiBaseUrl,
  onChangeApiBaseUrl,
  healthState,
  healthElapsed,
  healthDetail,
  onRefreshHealth,
  onJumpToScan,
}: TopNavProps) {
  const [popoverOpen, setPopoverOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [draftUrl, setDraftUrl] = useState(apiBaseUrl);

  useEffect(() => {
    setDraftUrl(apiBaseUrl);
  }, [apiBaseUrl]);

  const isLocal =
    apiBaseUrl.includes('127.0.0.1') || apiBaseUrl.includes('localhost');

  const statusText =
    healthState === 'online'
      ? 'Live Engine: Connected'
      : healthState === 'waking'
      ? healthElapsed !== null
        ? `Connecting... (${healthElapsed}s)`
        : 'Connecting...'
      : apiBaseUrl
      ? 'Backend Offline - Simulated Preview'
      : 'Offline Sandbox Mode';

  const statusBadgeStyle =
    healthState === 'online'
      ? 'border-status-verified/40 text-status-verified bg-surface-2'
      : healthState === 'waking'
      ? 'border-status-review/40 text-status-review bg-surface-2'
      : 'border-status-critical/40 text-status-critical bg-surface-2';

  const navLinks = [
    { href: '#live-sandbox', label: 'Live Sandbox' },
    { href: '#architecture', label: 'Architecture' },
    { href: '#coverage', label: 'Policy Coverage' },
    { href: '#api-docs', label: 'API Docs' },
  ];

  return (
    <header className="nav-chrome sticky top-0 z-50">
      <div className="mx-auto flex min-h-[64px] max-w-7xl items-center justify-between gap-3 px-4 sm:px-6">
        {/* Minimal Geometric ComplianceShield SVG Mark + Wordmark */}
        <div className="flex min-w-0 items-center gap-6">
          <a
            href="#live-sandbox"
            className="flex min-w-0 items-center gap-2 text-ink-primary no-underline"
          >
            <svg
              width="26"
              height="26"
              viewBox="0 0 28 28"
              fill="none"
              aria-hidden="true"
              className="shrink-0"
            >
              <path
                d="M14 2.5L23.5 6.2V13.4C23.5 19.2 19.4 24.1 14 25.5C8.6 24.1 4.5 19.2 4.5 13.4V6.2L14 2.5Z"
                className="fill-brand/15 stroke-brand"
                strokeWidth="1.75"
              />
              <path
                d="M10.2 14.2L12.8 16.8L18.2 11.4"
                className="stroke-brand"
                strokeWidth="1.9"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
            <span className="truncate text-[14px] font-semibold tracking-[-0.02em] text-ink-primary sm:text-[15px]">
              compliance-checker <span className="hidden font-normal text-ink-muted sm:inline">(PatchGate engine)</span>
            </span>
          </a>

          {/* 4 Anchor Links (Desktop) */}
          <nav
            className="hidden items-center gap-1 md:flex"
            aria-label="Primary Navigation"
          >
            {navLinks.map((link) => (
              <a
                key={link.href}
                href={link.href}
                className="rounded-md px-2.5 py-1.5 text-[13px] font-medium text-ink-secondary transition hover:bg-surface-2 hover:text-ink-primary"
              >
                {link.label}
              </a>
            ))}
          </nav>
        </div>

        {/* Right Controls */}
        <div className="relative flex shrink-0 items-center gap-1.5 sm:gap-2">
          <button
            type="button"
            id="apiStatusBadge"
            onClick={() => setPopoverOpen((v) => !v)}
            aria-expanded={popoverOpen}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2 py-1.5 text-xs font-medium transition hover:border-border-hover sm:gap-2 sm:px-2.5 ${statusBadgeStyle}`}
            title="Configure PatchGate API endpoint"
          >
            {healthState === 'online' ? (
              <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : healthState === 'waking' ? (
              <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            ) : (
              <WifiOff className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
            )}
            <span className="hidden sm:inline">{statusText}</span>
            <span className="sm:hidden">
              {healthState === 'online'
                ? 'Live'
                : healthState === 'waking'
                ? 'Waking'
                : 'Offline'}
            </span>
            <span className="hidden border-l border-border-default pl-2 font-mono text-[11px] text-ink-muted sm:inline">
              {isLocal ? ':8000' : apiBaseUrl ? 'Custom' : 'Local Preview'}
            </span>
          </button>

          <button
            type="button"
            onClick={onRefreshHealth}
            className="hidden h-8 w-8 items-center justify-center rounded-md border border-border-default bg-surface-1 text-ink-secondary transition hover:border-border-hover hover:bg-surface-2 hover:text-ink-primary sm:inline-flex"
            aria-label="Refresh backend /health status"
            title="Ping /health"
          >
            <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          </button>

          <a
            href={GITHUB_REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="hidden items-center gap-1 rounded-md border border-border-default bg-surface-1 px-2.5 py-1.5 text-xs font-medium text-ink-secondary transition hover:border-border-hover hover:bg-surface-2 hover:text-ink-primary lg:inline-flex"
          >
            <span>GitHub</span>
            <ExternalLink className="h-3 w-3 text-ink-muted" aria-hidden="true" />
          </a>

          <button
            type="button"
            onClick={onJumpToScan}
            className="hidden rounded-md bg-brand px-3 py-1.5 text-xs font-semibold text-ink-on-brand transition hover:bg-brand-hover sm:inline-flex"
          >
            Try Live Scan
          </button>

          {/* Mobile Menu Toggle */}
          <button
            type="button"
            onClick={() => setMobileMenuOpen((v) => !v)}
            aria-expanded={mobileMenuOpen}
            aria-label={mobileMenuOpen ? 'Close navigation menu' : 'Open navigation menu'}
            className="inline-flex h-8 w-8 items-center justify-center rounded-md border border-border-default bg-surface-1 text-ink-secondary transition hover:border-border-hover hover:text-ink-primary md:hidden"
          >
            {mobileMenuOpen ? (
              <X className="h-4 w-4" aria-hidden="true" />
            ) : (
              <Menu className="h-4 w-4" aria-hidden="true" />
            )}
          </button>

          {/* Endpoint Popover */}
          {popoverOpen && (
            <div
              role="dialog"
              aria-label="PatchGate API Target"
              className="absolute right-0 top-11 z-50 w-80 max-w-[calc(100vw-2rem)] rounded-lg border border-border-hover bg-surface-1 p-3.5 shadow-xl"
            >
              <div className="mb-2.5 flex items-center justify-between">
                <span className="text-xs font-semibold text-ink-primary">
                  PatchGate API Endpoint
                </span>
                <button
                  type="button"
                  onClick={() => setPopoverOpen(false)}
                  className="text-ink-muted hover:text-ink-primary"
                  aria-label="Close endpoint configuration"
                >
                  <X className="h-4 w-4" aria-hidden="true" />
                </button>
              </div>
              <div className="mb-2.5 grid grid-cols-2 gap-1.5">
                <button
                  type="button"
                  onClick={() => {
                    onChangeApiBaseUrl('');
                    setPopoverOpen(false);
                  }}
                  className={`rounded-md border px-2 py-1.5 text-xs font-medium transition ${
                    !apiBaseUrl
                      ? 'border-brand bg-surface-2 text-brand'
                      : 'border-border-default bg-canvas text-ink-secondary hover:border-border-hover'
                  }`}
                >
                  Offline Sandbox
                </button>
                <button
                  type="button"
                  onClick={() => {
                    onChangeApiBaseUrl(LOCAL_FASTAPI_URL);
                    setPopoverOpen(false);
                  }}
                  className={`rounded-md border px-2 py-1.5 text-xs font-medium transition ${
                    apiBaseUrl === LOCAL_FASTAPI_URL
                      ? 'border-brand bg-surface-2 text-brand'
                      : 'border-border-default bg-canvas text-ink-secondary hover:border-border-hover'
                  }`}
                >
                  Local :8000
                </button>
              </div>
              <label
                htmlFor="navApiBaseInput"
                className="mb-1 block text-[11px] text-ink-muted"
              >
                Custom FastAPI Base URL
              </label>
              <div className="flex gap-1.5">
                <input
                  id="navApiBaseInput"
                  type="url"
                  value={draftUrl}
                  onChange={(e) => setDraftUrl(e.target.value)}
                  className="min-w-0 flex-1 rounded-md border border-border-default bg-canvas px-2.5 py-1.5 font-mono text-xs text-ink-primary focus:border-accent-sky"
                />
                <button
                  type="button"
                  onClick={() => {
                    if (draftUrl.trim()) {
                      onChangeApiBaseUrl(draftUrl.trim());
                      setPopoverOpen(false);
                    }
                  }}
                  className="rounded-md bg-brand px-3 py-1.5 text-xs font-semibold text-ink-on-brand transition hover:bg-brand-hover"
                >
                  Apply
                </button>
              </div>
              <p className="mt-2 font-mono text-[11px] leading-relaxed text-ink-muted">
                {healthDetail}
              </p>
            </div>
          )}
        </div>
      </div>

      {/* Accessible Mobile Slide-Down Navigation */}
      {mobileMenuOpen && (
        <nav
          aria-label="Mobile Navigation"
          className="border-t border-border-default bg-surface-1 px-4 py-3 md:hidden"
        >
          <div className="flex flex-col gap-1">
            {navLinks.map((link) => (
              <a
                key={link.href}
                href={link.href}
                onClick={() => setMobileMenuOpen(false)}
                className="rounded-md px-3 py-2 text-sm font-medium text-ink-secondary transition hover:bg-surface-2 hover:text-ink-primary"
              >
                {link.label}
              </a>
            ))}
            <div className="mt-2 flex items-center gap-2 border-t border-border-default pt-2.5">
              <a
                href={GITHUB_REPO_URL}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md border border-border-default bg-surface-2 px-3 py-2 text-xs font-medium text-ink-primary"
              >
                <span>GitHub Repo</span>
                <ExternalLink className="h-3.5 w-3.5" aria-hidden="true" />
              </a>
              <button
                type="button"
                onClick={() => {
                  setMobileMenuOpen(false);
                  onJumpToScan();
                }}
                className="inline-flex flex-1 items-center justify-center rounded-md bg-brand px-3 py-2 text-xs font-semibold text-ink-on-brand"
              >
                Try Live Scan
              </button>
            </div>
          </div>
        </nav>
      )}
    </header>
  );
}
