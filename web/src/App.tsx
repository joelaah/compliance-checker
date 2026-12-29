import { useCallback, useEffect, useState } from 'react';
import { TopNav, type HealthState } from './components/TopNav';
import { HeroSection } from './components/HeroSection';
import { ArchitectureBento } from './components/ArchitectureBento';
import { CoverageAndApiSection } from './components/CoverageAndApiSection';
import { Footer, type ThemePreference } from './components/Footer';
import { LOCAL_FASTAPI_URL } from './data/repoFacts';
import type { HealthResponse } from './types/patchgate';

function resolveInitialApiBase(): string {
  try {
    const saved = localStorage.getItem('patchgate_api_base');
    if (saved && !saved.includes('compliance-checker-rl3g.onrender.com')) {
      return saved.replace(/\/+$/, '');
    }
    if (
      (window.location.hostname === '127.0.0.1' ||
        window.location.hostname === 'localhost') &&
      window.location.port === '8000'
    ) {
      return LOCAL_FASTAPI_URL;
    }
  } catch {
    // Ignore storage errors
  }
  return '';
}

function getInitialThemePref(): ThemePreference {
  try {
    const saved = localStorage.getItem('cs_theme');
    if (saved === 'light' || saved === 'dark' || saved === 'system') return saved;
  } catch {
    // Ignore
  }
  return 'dark';
}

function getInitialCvdSafe(): boolean {
  try {
    return localStorage.getItem('cs_diff_palette') === 'cvd-safe';
  } catch {
    return false;
  }
}

export function App() {
  const [apiBaseUrl, setApiBaseUrl] = useState<string>(resolveInitialApiBase);
  const [healthState, setHealthState] = useState<HealthState>('offline');
  const [healthElapsed, setHealthElapsed] = useState<number | null>(null);
  const [healthDetail, setHealthDetail] = useState<string>(
    'Offline sandbox mode (no hosted public backend). Run local FastAPI at :8000 or use Instant Simulated Preview.'
  );
  const [themePref, setThemePref] = useState<ThemePreference>(getInitialThemePref);
  const [cvdSafe, setCvdSafe] = useState<boolean>(getInitialCvdSafe);

  const applyTheme = useCallback((pref: ThemePreference) => {
    const resolved =
      pref === 'system'
        ? window.matchMedia && window.matchMedia('(prefers-color-scheme: light)').matches
          ? 'light'
          : 'dark'
        : pref;
    document.documentElement.setAttribute('data-theme', resolved);
    document.documentElement.setAttribute('data-theme-pref', pref);
    try {
      localStorage.setItem('cs_theme', pref);
    } catch {
      // Ignore
    }
  }, []);

  useEffect(() => {
    applyTheme(themePref);
    if (themePref !== 'system' || !window.matchMedia) return;
    const mql = window.matchMedia('(prefers-color-scheme: light)');
    const handler = () => applyTheme('system');
    mql.addEventListener('change', handler);
    return () => mql.removeEventListener('change', handler);
  }, [themePref, applyTheme]);

  useEffect(() => {
    document.documentElement.setAttribute(
      'data-diff-palette',
      cvdSafe ? 'cvd-safe' : 'semantic'
    );
    try {
      localStorage.setItem('cs_diff_palette', cvdSafe ? 'cvd-safe' : 'semantic');
    } catch {
      // Ignore
    }
  }, [cvdSafe]);

  const handleHealthUpdate = useCallback(
    (state: HealthState, detail: string) => {
      setHealthState(state);
      setHealthElapsed(null);
      setHealthDetail(detail);
    },
    []
  );

  const pingHealth = useCallback(async (targetUrl: string) => {
    if (!targetUrl) {
      setHealthState('offline');
      setHealthElapsed(null);
      setHealthDetail(
        'Offline sandbox mode (no hosted public backend). Run local FastAPI at :8000 or use Instant Simulated Preview.'
      );
      return;
    }
    setHealthState('waking');
    setHealthElapsed(null);
    setHealthDetail(`Checking ${targetUrl}/health...`);

    let sec = 0;
    let elapsedTimer: number | null = null;
    const wakeDelay = window.setTimeout(() => {
      sec = 1;
      setHealthElapsed(1);
      setHealthDetail(`Waiting for backend (${targetUrl}/health)...`);
      elapsedTimer = window.setInterval(() => {
        sec += 1;
        setHealthElapsed(sec);
      }, 1000);
    }, 1000);

    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), 20000);

    try {
      const t0 = performance.now();
      const resp = await fetch(`${targetUrl}/health`, {
        method: 'GET',
        signal: controller.signal,
      });
      window.clearTimeout(wakeDelay);
      window.clearTimeout(timeoutId);
      if (elapsedTimer !== null) window.clearInterval(elapsedTimer);
      if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
      const data = (await resp.json()) as HealthResponse;
      const ms = Math.round(performance.now() - t0);
      setHealthState('online');
      setHealthElapsed(null);
      setHealthDetail(
        `Connected (${ms}ms) • service=${data.service} • live_llm=${String(
          data.live_llm_configured
        )}`
      );
    } catch (err) {
      window.clearTimeout(wakeDelay);
      window.clearTimeout(timeoutId);
      if (elapsedTimer !== null) window.clearInterval(elapsedTimer);
      setHealthState('offline');
      setHealthElapsed(null);
      setHealthDetail(
        `Unreachable (${
          (err as Error).message || 'network error'
        }). Instant Simulated Preview available.`
      );
    }
  }, []);

  useEffect(() => {
    pingHealth(apiBaseUrl);
  }, [apiBaseUrl, pingHealth]);

  const handleChangeApiBaseUrl = (url: string) => {
    const clean = url.replace(/\/+$/, '');
    try {
      localStorage.setItem('patchgate_api_base', clean);
    } catch {
      // Ignore
    }
    setApiBaseUrl(clean);
  };

  const handleJumpToScan = () => {
    const el = document.getElementById('live-sandbox');
    if (el) el.scrollIntoView({ behavior: 'smooth' });
    const btn = document.getElementById('btnRunPatchGate');
    if (btn) btn.focus({ preventScroll: true });
  };

  return (
    <div className="min-h-screen bg-canvas text-ink-primary">
      <TopNav
        apiBaseUrl={apiBaseUrl}
        onChangeApiBaseUrl={handleChangeApiBaseUrl}
        healthState={healthState}
        healthElapsed={healthElapsed}
        healthDetail={healthDetail}
        onRefreshHealth={() => pingHealth(apiBaseUrl)}
        onJumpToScan={handleJumpToScan}
      />
      <main>
        <HeroSection
          apiBaseUrl={apiBaseUrl}
          onChangeApiBaseUrl={handleChangeApiBaseUrl}
          onHealthUpdate={handleHealthUpdate}
          cvdSafe={cvdSafe}
          onToggleCvdSafe={() => setCvdSafe((v) => !v)}
        />
        <ArchitectureBento />
        <CoverageAndApiSection apiBaseUrl={apiBaseUrl} />
      </main>
      <Footer
        apiBaseUrl={apiBaseUrl}
        themePref={themePref}
        onChangeTheme={setThemePref}
        cvdSafe={cvdSafe}
        onToggleCvdSafe={() => setCvdSafe((v) => !v)}
      />
    </div>
  );
}

export default App;
