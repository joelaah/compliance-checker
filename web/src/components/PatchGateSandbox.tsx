import { useRef, useState } from 'react';
import { useGSAP } from '@gsap/react';
import gsap from 'gsap';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  Clock,
  Columns2,
  Copy,
  Eye,
  Play,
  Rows3,
  ShieldAlert,
  Sparkles,
  XCircle,
} from 'lucide-react';
import {
  LOCAL_FASTAPI_URL,
  PATCHGATE_SCENARIOS,
} from '../data/repoFacts';
import type {
  DemoScenarioKey,
  DemoStartResponse,
  DetectionEngine,
  ReviewBundle,
  RunStatusResponse,
} from '../types/patchgate';
import { parseUnifiedDiff } from '../utils/diff';
import type { HealthState } from './TopNav';

gsap.registerPlugin(useGSAP);

interface PatchGateSandboxProps {
  apiBaseUrl: string;
  onChangeApiBaseUrl: (url: string) => void;
  onHealthUpdate: (state: HealthState, detail: string) => void;
  cvdSafe: boolean;
  onToggleCvdSafe: () => void;
}

const STEPPER_ITEMS = [
  { id: 1, title: 'Static AST/Regex Scan', sub: 'ingest & slice' },
  { id: 2, title: 'Policy RAG Check', sub: 'wall & pytest' },
  { id: 3, title: 'Awaiting Human Approval', sub: 'interrupt()' },
  { id: 4, title: 'Published / Rejected', sub: 'HMAC PR gate' },
] as const;

export function PatchGateSandbox({
  apiBaseUrl,
  onChangeApiBaseUrl,
  onHealthUpdate,
  cvdSafe,
  onToggleCvdSafe,
}: PatchGateSandboxProps) {
  const [selectedScenario, setSelectedScenario] = useState<DemoScenarioKey>('logic_bug');
  const [isScanning, setIsScanning] = useState(false);
  const [isDeciding, setIsDeciding] = useState(false);
  const [coldStartSeconds, setColdStartSeconds] = useState<number | null>(null);
  const [rateLimitSeconds, setRateLimitSeconds] = useState<number | null>(null);
  const [rateLimitDetail, setRateLimitDetail] = useState('');
  const [bannerState, setBannerState] = useState<{
    role: 'review' | 'critical' | 'sky';
    badge: string;
    title: string;
    message: string;
    allowSimFallback?: boolean;
  } | null>(null);

  const [diffMode, setDiffMode] = useState<'unified' | 'split'>('unified');
  const [simulatedMode, setSimulatedMode] = useState(false);
  const [runId, setRunId] = useState<string | null>(null);
  const [runStatus, setRunStatus] = useState<string>('IDLE');
  const [stageIndex, setStageIndex] = useState<number>(0);
  const [outcomeKind, setOutcomeKind] = useState<'published' | 'rejected' | null>(null);
  const [nodeTrace, setNodeTrace] = useState<string[]>([]);
  const [bundle, setBundle] = useState<ReviewBundle | null>(null);
  const [detectionEngine, setDetectionEngine] = useState<DetectionEngine | null>(null);
  const [receipt, setReceipt] = useState<string>('');
  const [prResult, setPrResult] = useState<RunStatusResponse['pr_result']>(null);
  const [escalationReason, setEscalationReason] = useState<string | null>(null);
  const [metaRunId, setMetaRunId] = useState('—');
  const [metaTier, setMetaTier] = useState('—');
  const [metaTokens, setMetaTokens] = useState('—');
  const [metaLatency, setMetaLatency] = useState('—');
  const [copiedPatch, setCopiedPatch] = useState(false);
  const [copiedReceipt, setCopiedReceipt] = useState(false);

  const editorRef = useRef<HTMLDivElement | null>(null);
  const scanBarRef = useRef<HTMLDivElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

  const scenario = PATCHGATE_SCENARIOS[selectedScenario];
  const isLocal = apiBaseUrl.includes('127.0.0.1') || apiBaseUrl.includes('localhost');
  const diffRows = bundle ? parseUnifiedDiff(bundle.unified_diff) : [];

  // Finite, user-triggered compositor-only scan sweep (transform + opacity ONLY)
  useGSAP(
    () => {
      if (!isScanning || !scanBarRef.current || !editorRef.current) return;
      const mm = gsap.matchMedia();
      mm.add('(prefers-reduced-motion: no-preference)', () => {
        const height = Math.max(80, editorRef.current?.clientHeight ?? 120);
        gsap.fromTo(
          scanBarRef.current,
          { y: 0, opacity: 0 },
          {
            y: height - 4,
            opacity: 1,
            duration: 0.9,
            ease: 'power2.inOut',
            yoyo: true,
            repeat: 1,
            onComplete: () => {
              if (scanBarRef.current) {
                gsap.set(scanBarRef.current, { opacity: 0, y: 0 });
              }
            },
          }
        );
      });
      return () => mm.revert();
    },
    { dependencies: [isScanning], scope: editorRef }
  );

  const resetRun = () => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setIsScanning(false);
    setIsDeciding(false);
    setColdStartSeconds(null);
    setBannerState(null);
    setSimulatedMode(false);
    setRunId(null);
    setRunStatus('IDLE');
    setStageIndex(0);
    setOutcomeKind(null);
    setNodeTrace([]);
    setBundle(null);
    setDetectionEngine(null);
    setReceipt('');
    setPrResult(null);
    setEscalationReason(null);
    setMetaRunId('—');
    setMetaTier('—');
    setMetaTokens('—');
    setMetaLatency('—');
  };

  const activateSimulatedPreview = (reasonMsg?: string) => {
    if (abortRef.current) {
      abortRef.current.abort();
      abortRef.current = null;
    }
    setIsScanning(false);
    setColdStartSeconds(null);
    setSimulatedMode(true);
    setRunId(null);
    setStageIndex(3);
    setOutcomeKind(null);
    setRunStatus('SIMULATED • AWAITING HITL');
    setNodeTrace([
      'ingest_and_baseline',
      'retrieve_policy_context',
      'inspect_code_slice',
      'synthesize_patch',
      'deterministic_wall_check',
      'sandbox_verify',
      'hitl_approval_gate',
    ]);
    const simEngine: DetectionEngine = scenario.key === 'logic_bug' ? 'regex' : 'ast';
    setDetectionEngine(simEngine);
    setBundle({
      run_id: 'simulated-preview',
      finding_id: `${scenario.ruleId}-${scenario.filePath.split('/').pop()}`,
      status: 'awaiting_hitl',
      engine: simEngine,
      unified_diff: scenario.simulatedDiff,
      patch_sha256: 'simulated-preview',
      changed_files: [scenario.filePath],
      loc_delta: 2,
      sast_delta: {
        before_count: scenario.key === 'logic_bug' ? 0 : 1,
        after_count: 0,
        passed: true,
      },
      pytest_report: {
        passed: true,
        passed_ids: scenario.simulatedTests,
        failed_ids: [],
        regressions: [],
      },
      token_ledger: {
        tier_used: 'N/A (Simulated)',
        tokens_used: null,
      },
      rationale: scenario.simulatedRationale,
    });
    setReceipt(
      [
        '## PatchGate Verification Receipt (Simulated Preview)',
        '',
        `- Scenario: ${scenario.key} (${scenario.ruleId})`,
        '- Mode: Instant Simulated Preview (live metrics intentionally omitted)',
        '- Run ID / Tokens / Model Tier / Latency: N/A (Simulated)',
      ].join('\n')
    );
    setMetaRunId('N/A (Simulated)');
    setMetaTier('N/A (Simulated)');
    setMetaTokens('N/A (Simulated)');
    setMetaLatency('N/A (Simulated)');
    setBannerState({
      role: 'sky',
      badge: 'SIMULATED PREVIEW',
      title: 'Instant Simulated Preview Active',
      message: reasonMsg
        ? `${reasonMsg} Showing deterministic fixture diff from patchgate/demo.py; live LLM tokens and latency are never fabricated.`
        : 'Showing deterministic fixture diff from patchgate/demo.py; live LLM tokens and latency are never fabricated.',
    });
  };

  const runLiveScan = async () => {
    if (isScanning) return;
    resetRun();
    if (!apiBaseUrl) {
      activateSimulatedPreview(
        'Offline sandbox mode active (no hosted public backend).'
      );
      return;
    }
    setIsScanning(true);
    setRunStatus('RUNNING');
    setStageIndex(1);

    const stageTimer = window.setTimeout(() => setStageIndex(2), 450);

    let elapsed = 0;
    let wakeInterval: number | null = null;
    const wakeDelay = window.setTimeout(() => {
      setColdStartSeconds(2);
      if (!isLocal) {
        onHealthUpdate('waking', 'Connecting to backend...');
      }
      setBannerState({
        role: 'review',
        badge: isLocal ? 'SANDBOX ACTIVE' : 'CONNECTING',
        title: isLocal
          ? 'Executing LangGraph + Sandboxed Pytest...'
          : 'Waiting for Configured Backend...',
        message: isLocal
          ? 'Running temp git worktree, AST slicing, and isolated pytest checks.'
          : 'Custom backend is taking longer than expected. Switch to Instant Simulated Preview anytime.',
        allowSimFallback: true,
      });
      wakeInterval = window.setInterval(() => {
        elapsed += 1;
        setColdStartSeconds(elapsed + 2);
      }, 1000);
    }, 1500);

    const controller = new AbortController();
    abortRef.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 60000);
    const t0 = performance.now();

    try {
      const resp = await fetch(`${apiBaseUrl}/patchgate/demo/start`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ scenario: selectedScenario }),
        signal: controller.signal,
      });

      window.clearTimeout(stageTimer);
      window.clearTimeout(wakeDelay);
      window.clearTimeout(timeoutId);
      if (wakeInterval !== null) window.clearInterval(wakeInterval);
      setColdStartSeconds(null);

      const latencyMs = Math.round(performance.now() - t0);

      if (resp.status === 429) {
        const errData = await resp.json().catch(() => ({}));
        const msg =
          errData.detail ||
          'Rate limit exceeded: max 5 demo starts per minute per IP.';
        setRateLimitDetail(msg);
        setRateLimitSeconds(60);
        const cdTimer = window.setInterval(() => {
          setRateLimitSeconds((prev) => {
            if (prev === null || prev <= 1) {
              window.clearInterval(cdTimer);
              return null;
            }
            return prev - 1;
          });
        }, 1000);
        setIsScanning(false);
        setStageIndex(0);
        setRunStatus('RATE LIMITED (429)');
        setBannerState({
          role: 'review',
          badge: 'HTTP 429',
          title: 'Public Demo Rate Limit (5 req/min/IP)',
          message: msg,
          allowSimFallback: true,
        });
        return;
      }

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `Backend returned HTTP ${resp.status}`);
      }

      const data = (await resp.json()) as DemoStartResponse;
      setBannerState(null);
      setSimulatedMode(false);
      setRunId(data.run_id);
      setNodeTrace(data.node_trace || []);
      setBundle(data.review_bundle);
      setDetectionEngine(data.engine ?? data.review_bundle?.engine ?? null);
      setReceipt(data.receipt || '');
      setStageIndex(3);
      setRunStatus('AWAITING HITL');
      setMetaRunId(data.run_id);
      setMetaTier(
        data.fallback_tier || data.review_bundle?.token_ledger?.tier_used || 'unknown'
      );
      setMetaTokens(String(data.tokens_used ?? 0));
      setMetaLatency(`${latencyMs} ms`);
      onHealthUpdate('online', `Connected to ${apiBaseUrl}`);
    } catch (err) {
      window.clearTimeout(stageTimer);
      window.clearTimeout(wakeDelay);
      window.clearTimeout(timeoutId);
      if (wakeInterval !== null) window.clearInterval(wakeInterval);
      setColdStartSeconds(null);
      if ((err as Error).name === 'AbortError' && !abortRef.current) {
        return;
      }
      onHealthUpdate('offline', `Could not reach ${apiBaseUrl}`);
      activateSimulatedPreview(
        `Live backend unreachable (${(err as Error).message || 'network timeout'}).`
      );
    } finally {
      setIsScanning(false);
      abortRef.current = null;
    }
  };

  const handleDecision = async (approved: boolean) => {
    if (isDeciding) return;

    if (simulatedMode) {
      setStageIndex(4);
      setOutcomeKind(approved ? 'published' : 'rejected');
      setRunStatus(approved ? 'SIMULATED • PUBLISHED' : 'SIMULATED • REJECTED');
      setPrResult(
        approved
          ? {
              pr_url: '',
              branch_name: scenario.expectedBranch,
              idempotent_reused: false,
            }
          : null
      );
      setEscalationReason(
        approved
          ? null
          : 'Patch rejected in Simulated Preview Mode (no live PR or HMAC token minted).'
      );
      return;
    }

    if (!runId) return;
    setIsDeciding(true);
    const t0 = performance.now();

    try {
      const resp = await fetch(
        `${apiBaseUrl}/patchgate/demo/${encodeURIComponent(runId)}/decision`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            approved,
            reason: approved
              ? undefined
              : 'Rejected by reviewer in compliance-checker HITL sandbox.',
          }),
        }
      );

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `Decision failed (HTTP ${resp.status})`);
      }

      const data = (await resp.json()) as RunStatusResponse;
      const decisionMs = Math.round(performance.now() - t0);
      const isPub = data.status === 'published';

      setNodeTrace(data.node_trace || []);
      if (data.engine ?? data.review_bundle?.engine) {
        setDetectionEngine(data.engine ?? data.review_bundle?.engine ?? null);
      }
      setStageIndex(4);
      setOutcomeKind(isPub ? 'published' : 'rejected');
      setRunStatus(isPub ? 'PUBLISHED' : 'REJECTED');
      setPrResult(data.pr_result);
      setEscalationReason(data.escalation_reason);
      setMetaLatency(`${decisionMs} ms`);
    } catch (err) {
      setBannerState({
        role: 'critical',
        badge: 'DECISION ERROR',
        title: 'Failed to Submit HITL Decision',
        message: (err as Error).message || 'Request failed',
      });
    } finally {
      setIsDeciding(false);
    }
  };

  const copyValue = async (
    text: string,
    setter: (v: boolean) => void
  ) => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setter(true);
      window.setTimeout(() => setter(false), 1500);
    } catch {
      // Ignore clipboard failures
    }
  };

  const activeEngine = bundle?.engine ?? detectionEngine;
  const formatEngineLabel = (engine?: DetectionEngine | null): string => {
    if (engine === 'ast') return 'AST';
    if (engine === 'regex_fallback') return 'Regex (fallback)';
    return 'Regex';
  };

  const statusPillIcon =
    outcomeKind === 'published' ? (
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    ) : outcomeKind === 'rejected' ? (
      <XCircle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    ) : stageIndex === 3 ? (
      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    ) : (
      <Clock className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    );

  const statusPillStyle =
    outcomeKind === 'published'
      ? 'border-status-verified/40 bg-surface-2 text-status-verified'
      : outcomeKind === 'rejected'
      ? 'border-status-critical/40 bg-surface-2 text-status-critical'
      : stageIndex === 3
      ? 'border-status-review/40 bg-surface-2 text-status-review'
      : 'border-border-default bg-surface-2 text-ink-secondary';

  return (
    <div className="rounded-lg border border-border-default bg-surface-1">
      {/* Workbench Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border-default px-4 py-3 sm:px-5">
        {/* Preset Selector (role="tablist") */}
        <div
          role="tablist"
          aria-label="PatchGate Demo Scenarios"
          className="flex flex-wrap items-center gap-1.5"
        >
          {(Object.keys(PATCHGATE_SCENARIOS) as DemoScenarioKey[]).map((key) => {
            const item = PATCHGATE_SCENARIOS[key];
            const active = selectedScenario === key;
            return (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={active}
                disabled={isScanning || isDeciding}
                onClick={() => {
                  setSelectedScenario(key);
                  resetRun();
                }}
                className={`inline-flex items-center gap-2 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
                  active
                    ? 'border-brand bg-surface-2 text-ink-primary'
                    : 'border-border-default bg-canvas text-ink-secondary hover:border-border-hover hover:text-ink-primary'
                }`}
              >
                <span className="font-mono text-[11px] font-semibold text-brand">
                  {item.ruleId}
                </span>
                <span>{item.shortName}</span>
              </button>
            );
          })}
        </div>

        {/* Right Controls: Scan CTA, Sim Preview, Diff Toggles, Copy */}
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            id="btnRunPatchGate"
            disabled={isScanning || (rateLimitSeconds !== null && rateLimitSeconds > 0)}
            onClick={runLiveScan}
            className="inline-flex items-center gap-1.5 rounded-md bg-brand px-3.5 py-1.5 text-xs font-semibold text-ink-on-brand transition hover:bg-brand-hover disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Play className="h-3.5 w-3.5 fill-current" aria-hidden="true" />
            <span>
              {isScanning
                ? coldStartSeconds
                  ? `Waking (${coldStartSeconds}s)...`
                  : 'Running Scan...'
                : rateLimitSeconds
                ? `Retry in ${rateLimitSeconds}s`
                : 'Run PatchGate Scan'}
            </span>
          </button>

          <button
            type="button"
            id="btnInstantPreview"
            onClick={() => activateSimulatedPreview()}
            className="inline-flex items-center gap-1.5 rounded-md border border-border-default bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-ink-secondary transition hover:border-border-hover hover:text-ink-primary"
          >
            <Sparkles className="h-3.5 w-3.5 text-accent-sky" aria-hidden="true" />
            <span>Instant Simulated Preview</span>
          </button>

          <div
            role="group"
            aria-label="Diff View Mode"
            className="inline-flex rounded-md border border-border-default bg-canvas p-0.5"
          >
            <button
              type="button"
              id="btnDiffUnified"
              aria-pressed={diffMode === 'unified'}
              onClick={() => setDiffMode('unified')}
              className={`inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium transition ${
                diffMode === 'unified'
                  ? 'bg-surface-2 text-ink-primary'
                  : 'text-ink-muted hover:text-ink-primary'
              }`}
            >
              <Rows3 className="h-3 w-3" aria-hidden="true" />
              <span>Unified</span>
            </button>
            <button
              type="button"
              id="btnDiffSplit"
              aria-pressed={diffMode === 'split'}
              onClick={() => setDiffMode('split')}
              className={`inline-flex items-center gap-1 rounded px-2 py-1 text-xs font-medium transition ${
                diffMode === 'split'
                  ? 'bg-surface-2 text-ink-primary'
                  : 'text-ink-muted hover:text-ink-primary'
              }`}
            >
              <Columns2 className="h-3 w-3" aria-hidden="true" />
              <span>Side-by-Side</span>
            </button>
          </div>

          <button
            type="button"
            id="btnCvdSafeToggle"
            aria-pressed={cvdSafe}
            onClick={onToggleCvdSafe}
            className={`inline-flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
              cvdSafe
                ? 'border-accent-sky bg-surface-2 text-accent-sky'
                : 'border-border-default bg-canvas text-ink-secondary hover:border-border-hover hover:text-ink-primary'
            }`}
          >
            <Eye className="h-3.5 w-3.5" aria-hidden="true" />
            <span>CVD-Safe Diff</span>
          </button>

          {bundle && (
            <button
              type="button"
              id="btnCopyPatch"
              onClick={() => copyValue(bundle.unified_diff, setCopiedPatch)}
              className="inline-flex items-center gap-1.5 rounded-md border border-border-default bg-surface-2 px-2.5 py-1.5 text-xs font-medium text-ink-primary transition hover:border-border-hover"
            >
              <Copy className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{copiedPatch ? 'Copied ✓' : 'Copy Patch'}</span>
            </button>
          )}
        </div>
      </div>

      {/* Split Workbench Grid */}
      <div className="grid grid-cols-1 divide-y divide-border-default lg:grid-cols-12 lg:divide-x lg:divide-y-0">
        {/* LEFT PANE: Source Inspector */}
        <div className="flex min-w-0 flex-col gap-3.5 p-4 sm:p-5 lg:col-span-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="inline-flex items-center gap-1.5 rounded border border-status-critical/35 bg-surface-2 px-2 py-0.5 font-mono text-[11px] font-semibold text-status-critical">
                <ShieldAlert className="h-3 w-3" aria-hidden="true" />
                <span>{scenario.severity}</span>
              </span>
              <span className="font-mono text-xs text-ink-muted">{scenario.cwe}</span>
              {activeEngine && (
                <span
                  title="Stage 1 detection engine"
                  className="rounded border border-border-default bg-surface-2/70 px-2 py-0.5 font-mono text-[11px] font-medium text-ink-muted"
                >
                  {formatEngineLabel(activeEngine)}
                </span>
              )}
            </div>

            <div className="inline-flex items-center gap-1 rounded-md border border-border-default bg-canvas p-0.5">
              <button
                type="button"
                onClick={() => onChangeApiBaseUrl('')}
                className={`rounded px-2 py-0.5 text-[11px] font-medium transition ${
                  !apiBaseUrl
                    ? 'bg-surface-2 text-ink-primary'
                    : 'text-ink-muted hover:text-ink-primary'
                }`}
              >
                Offline
              </button>
              <button
                type="button"
                id="btnQuickLocalTarget"
                onClick={() => onChangeApiBaseUrl(LOCAL_FASTAPI_URL)}
                className={`rounded px-2 py-0.5 text-[11px] font-medium transition ${
                  apiBaseUrl === LOCAL_FASTAPI_URL
                    ? 'bg-surface-2 text-ink-primary'
                    : 'text-ink-muted hover:text-ink-primary'
                }`}
              >
                Local :8000
              </button>
            </div>
          </div>

          <div className="space-y-1 rounded-md border border-border-default bg-canvas p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="w-20 text-ink-muted">Target File</span>
              <code className="text-ink-primary">
                {scenario.filePath}:{scenario.vulnLine}
              </code>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="w-20 text-ink-muted">Pytest Gate</span>
              <code className="text-ink-secondary">{scenario.targetTests}</code>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="w-20 text-ink-muted">Cascade</span>
              <span className="text-status-review">{scenario.cascadeNote}</span>
            </div>
          </div>

          {/* Line-Numbered Source Code Window */}
          <div className="overflow-hidden rounded-md border border-border-default bg-canvas">
            <div className="flex items-center justify-between border-b border-border-default bg-surface-2 px-3 py-1.5 font-mono text-[11px] text-ink-secondary">
              <span>{scenario.filePath}</span>
              <span>python</span>
            </div>

            <div
              ref={editorRef}
              className="relative overflow-x-auto py-2.5 font-mono text-xs leading-6"
            >
              {/* Finite GSAP Scan Bar (opacity + transform only) */}
              <div
                ref={scanBarRef}
                aria-hidden="true"
                className="pointer-events-none absolute left-0 right-0 top-0 z-10 h-0.5 bg-brand opacity-0"
              />

              {scenario.code.split('\n').map((line, i) => {
                const ln = i + 1;
                const isVuln = ln === scenario.vulnLine;
                return (
                  <div
                    key={ln}
                    className="flex items-start border-l-2 px-3"
                    style={
                      isVuln
                        ? {
                            backgroundColor: 'var(--color-diff-rem-bg)',
                            borderLeftColor: 'var(--color-diff-rem-ink)',
                          }
                        : { borderLeftColor: 'transparent' }
                    }
                  >
                    <span
                      className="w-6 shrink-0 select-none pr-3 text-right tabular-metrics"
                      style={{
                        color: isVuln
                          ? 'var(--color-diff-rem-ink)'
                          : 'var(--color-ink-muted)',
                      }}
                    >
                      {ln}
                    </span>
                    <span className="whitespace-pre text-ink-primary">
                      {line || ' '}
                    </span>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* RIGHT PANE: Pipeline Stepper + Accessible Diff Viewer + HITL Controls */}
        <div className="flex min-w-0 flex-col gap-3.5 p-4 sm:p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold uppercase tracking-wider text-ink-muted">
              PatchGate Execution &amp; HITL Gate
            </span>
            <span
              id="pgRunStatusChip"
              className={`inline-flex items-center gap-1.5 rounded border px-2 py-0.5 font-mono text-[11px] font-semibold ${statusPillStyle}`}
            >
              {statusPillIcon}
              <span>{runStatus}</span>
            </span>
          </div>

          {/* 4-Stage Pipeline Stepper */}
          <ol
            className="grid grid-cols-1 gap-2 sm:grid-cols-2 xl:grid-cols-4"
            aria-label="PatchGate Remediation Stages"
          >
            {STEPPER_ITEMS.map((step) => {
              const isDone =
                stageIndex > step.id ||
                (step.id === 4 && outcomeKind === 'published');
              const isWaiting = stageIndex === 3 && step.id === 3;
              const isRejected = step.id === 4 && outcomeKind === 'rejected';
              const isActive =
                stageIndex === step.id && !isDone && !isWaiting && !isRejected;

              const stepStyle = isDone
                ? 'border-status-verified/50 bg-surface-2'
                : isWaiting
                ? 'border-status-review/50 bg-surface-2'
                : isRejected
                ? 'border-status-critical/50 bg-surface-2'
                : isActive
                ? 'border-brand/60 bg-surface-2'
                : 'border-border-default bg-canvas';

              return (
                <li
                  key={step.id}
                  className={`flex items-start gap-2 rounded-md border p-2.5 transition ${stepStyle}`}
                >
                  <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded border border-border-default bg-surface-1 font-mono text-[10px] font-semibold text-ink-primary">
                    0{step.id}
                  </span>
                  <div className="min-w-0">
                    <div className="text-xs font-semibold leading-tight text-ink-primary">
                      {step.title}
                    </div>
                    <div className="mt-0.5 font-mono text-[10px] text-ink-muted">
                      {step.sub}
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>

          {/* Real LangGraph node_trace */}
          {nodeTrace.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5 rounded-md border border-border-default bg-canvas px-3 py-2">
              <span className="mr-1 font-mono text-[11px] text-ink-muted">
                node_trace:
              </span>
              {nodeTrace.map((n, idx) => (
                <span
                  key={`${n}-${idx}`}
                  className="rounded border border-border-default bg-surface-2 px-1.5 py-0.5 font-mono text-[10px] text-ink-secondary"
                >
                  {n}
                </span>
              ))}
            </div>
          )}

          {/* Cold-Start / 429 / Simulated Banner */}
          {bannerState && (
            <div
              role="status"
              className={`flex flex-wrap items-center justify-between gap-3 rounded-md border p-3 ${
                bannerState.role === 'review'
                  ? 'border-status-review/45 bg-surface-2'
                  : bannerState.role === 'critical'
                  ? 'border-status-critical/45 bg-surface-2'
                  : 'border-accent-sky/45 bg-surface-2'
              }`}
            >
              <div className="text-xs">
                <div className="flex items-center gap-2">
                  <span className="rounded border border-border-hover bg-canvas px-1.5 py-0.5 font-mono text-[10px] font-semibold text-ink-primary">
                    {bannerState.badge}
                  </span>
                  <strong className="text-ink-primary">{bannerState.title}</strong>
                </div>
                <p className="mt-1 text-ink-secondary">
                  {bannerState.message}
                  {coldStartSeconds !== null ? ` (${coldStartSeconds}s elapsed)` : ''}
                  {rateLimitSeconds !== null && rateLimitDetail
                    ? ` Retry in ${rateLimitSeconds}s.`
                    : ''}
                </p>
              </div>

              {bannerState.allowSimFallback && (
                <button
                  type="button"
                  onClick={() => activateSimulatedPreview()}
                  className="rounded-md border border-accent-sky/50 bg-surface-1 px-2.5 py-1.5 text-xs font-semibold text-accent-sky transition hover:bg-surface-3"
                >
                  Switch to Instant Preview
                </button>
              )}
            </div>
          )}

          {/* Idle Empty State */}
          {!bundle && !isScanning && (
            <div className="rounded-md border border-dashed border-border-hover bg-canvas px-5 py-8 text-center">
              <p className="text-sm font-semibold text-ink-primary">
                Select a demo scenario and click Run PatchGate Scan
              </p>
              <p className="mx-auto mt-1.5 max-w-md text-xs leading-relaxed text-ink-muted">
                Executes the 10-node LangGraph StateGraph via{' '}
                <code>POST /patchgate/demo/start</code> in an isolated temp worktree and halts at{' '}
                <code>awaiting_hitl</code> for human diff inspection.
              </p>
            </div>
          )}

          {/* Accessible Diff Viewer (Double-Encoded Markers + CVD-Safe Support) */}
          {bundle && (
            <div id="pgDiffPanel" className="flex flex-col gap-3">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="rounded border border-brand/40 bg-surface-2 px-2 py-0.5 font-semibold text-brand">
                    {scenario.ruleId}
                  </span>
                  <span
                    title="Stage 1 detection engine"
                    className="rounded border border-border-default bg-surface-2/70 px-2 py-0.5 font-medium text-ink-muted"
                  >
                    {formatEngineLabel(activeEngine)}
                  </span>
                  <span className="rounded border border-border-default bg-canvas px-2 py-0.5 text-ink-secondary">
                    {bundle.patch_sha256.startsWith('simulated')
                      ? 'simulated-preview'
                      : `sha256:${bundle.patch_sha256.slice(0, 12)}`}
                  </span>
                  <span className="rounded border border-border-default bg-canvas px-2 py-0.5 text-ink-secondary">
                    {bundle.changed_files.length} file &bull; {bundle.loc_delta} LOC
                  </span>
                </div>
                <span className="text-ink-muted">
                  Palette: {cvdSafe ? 'CVD-Safe (Sky/Orange)' : 'Semantic'}
                </span>
              </div>

              <div className="overflow-x-auto rounded-md border border-border-default bg-canvas font-mono text-xs leading-6">
                {diffMode === 'unified' ? (
                  <table className="w-full min-w-[460px] border-collapse">
                    <tbody>
                      {diffRows.map((row, idx) => {
                        const rowStyle =
                          row.type === 'del'
                            ? {
                                backgroundColor: 'var(--color-diff-rem-bg)',
                                borderLeft: '3px solid var(--color-diff-rem-ink)',
                              }
                            : row.type === 'add'
                            ? {
                                backgroundColor: 'var(--color-diff-add-bg)',
                                borderLeft: '3px solid var(--color-diff-add-ink)',
                              }
                            : row.type === 'hunk'
                            ? {
                                backgroundColor: 'var(--color-surface-2)',
                                borderLeft: '3px solid var(--color-accent-sky)',
                              }
                            : { borderLeft: '3px solid transparent' };

                        const signColor =
                          row.type === 'del'
                            ? 'var(--color-diff-rem-ink)'
                            : row.type === 'add'
                            ? 'var(--color-diff-add-ink)'
                            : row.type === 'hunk'
                            ? 'var(--color-accent-sky)'
                            : 'var(--color-ink-muted)';

                        return (
                          <tr key={idx} style={rowStyle}>
                            <td className="w-9 select-none border-r border-border-default px-2 text-right tabular-metrics text-ink-muted">
                              {row.oldLn}
                            </td>
                            <td className="w-9 select-none border-r border-border-default px-2 text-right tabular-metrics text-ink-muted">
                              {row.newLn}
                            </td>
                            <td
                              className="w-5 select-none px-1.5 text-center font-bold"
                              style={{ color: signColor }}
                            >
                              {row.sign}
                            </td>
                            <td className="whitespace-pre px-2 text-ink-primary">
                              {row.text}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                ) : (
                  <div className="grid min-w-[520px] grid-cols-2 divide-x divide-border-default">
                    <div>
                      <div className="border-b border-border-default bg-surface-2 px-3 py-1.5 text-[11px] font-semibold text-ink-secondary">
                        Before (Vulnerable)
                      </div>
                      {diffRows
                        .filter((r) => r.type === 'ctx' || r.type === 'del')
                        .map((r, i) => (
                          <div
                            key={i}
                            className="flex gap-2 border-l-2 px-2.5 py-0.5"
                            style={
                              r.type === 'del'
                                ? {
                                    backgroundColor: 'var(--color-diff-rem-bg)',
                                    borderLeftColor: 'var(--color-diff-rem-ink)',
                                  }
                                : { borderLeftColor: 'transparent' }
                            }
                          >
                            <span className="w-6 shrink-0 select-none text-right tabular-metrics text-ink-muted">
                              {r.oldLn}
                            </span>
                            <span
                              className="w-3 shrink-0 select-none font-bold"
                              style={{
                                color:
                                  r.type === 'del'
                                    ? 'var(--color-diff-rem-ink)'
                                    : 'var(--color-ink-muted)',
                              }}
                            >
                              {r.type === 'del' ? '-' : ' '}
                            </span>
                            <span className="whitespace-pre text-ink-primary">
                              {r.text}
                            </span>
                          </div>
                        ))}
                    </div>
                    <div>
                      <div className="border-b border-border-default bg-surface-2 px-3 py-1.5 text-[11px] font-semibold text-ink-secondary">
                        After (PatchGate Verified)
                      </div>
                      {diffRows
                        .filter((r) => r.type === 'ctx' || r.type === 'add')
                        .map((r, i) => (
                          <div
                            key={i}
                            className="flex gap-2 border-l-2 px-2.5 py-0.5"
                            style={
                              r.type === 'add'
                                ? {
                                    backgroundColor: 'var(--color-diff-add-bg)',
                                    borderLeftColor: 'var(--color-diff-add-ink)',
                                  }
                                : { borderLeftColor: 'transparent' }
                            }
                          >
                            <span className="w-6 shrink-0 select-none text-right tabular-metrics text-ink-muted">
                              {r.newLn}
                            </span>
                            <span
                              className="w-3 shrink-0 select-none font-bold"
                              style={{
                                color:
                                  r.type === 'add'
                                    ? 'var(--color-diff-add-ink)'
                                    : 'var(--color-ink-muted)',
                              }}
                            >
                              {r.type === 'add' ? '+' : ' '}
                            </span>
                            <span className="whitespace-pre text-ink-primary">
                              {r.text}
                            </span>
                          </div>
                        ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Verification Metrics Strip */}
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
                <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                  <div className="text-[11px] text-ink-muted">SAST Delta</div>
                  <div className="font-mono text-xs font-semibold tabular-metrics text-status-verified">
                    {bundle.sast_delta.before_count ?? '?'} &rarr;{' '}
                    {bundle.sast_delta.after_count ?? 0} (
                    {bundle.sast_delta.passed === false ? 'REVIEW' : 'CLEAN'})
                  </div>
                </div>
                <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                  <div className="text-[11px] text-ink-muted">Sandboxed Pytest</div>
                  <div className="font-mono text-xs font-semibold tabular-metrics text-status-verified">
                    {bundle.pytest_report.passed_ids?.length ?? 0} passed &bull;{' '}
                    {bundle.pytest_report.regressions?.length ?? 0} regressions
                  </div>
                </div>
                <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                  <div className="text-[11px] text-ink-muted">Deterministic Wall</div>
                  <div className="font-mono text-xs font-semibold text-status-verified">
                    Path-jail &bull; AST &bull; Secrets
                  </div>
                </div>
              </div>

              {/* Collapsible Policy Rationale & Receipt */}
              <details className="group rounded-md border border-border-default bg-canvas">
                <summary className="flex cursor-pointer list-none items-center justify-between px-3 py-2 text-xs font-semibold text-ink-primary">
                  <span>Policy Rationale &amp; Markdown Verification Receipt</span>
                  <ChevronDown
                    className="h-4 w-4 text-ink-muted transition group-open:rotate-180"
                    aria-hidden="true"
                  />
                </summary>
                <div className="space-y-3 border-t border-border-default p-3">
                  <p className="text-xs leading-relaxed text-ink-secondary">
                    {bundle.rationale}
                  </p>
                  <div className="overflow-hidden rounded-md border border-border-default bg-surface-1">
                    <div className="flex items-center justify-between border-b border-border-default bg-surface-2 px-3 py-1.5 font-mono text-[11px] text-ink-secondary">
                      <span>verification_receipt.md</span>
                      <button
                        type="button"
                        onClick={() => copyValue(receipt, setCopiedReceipt)}
                        className="inline-flex items-center gap-1 rounded border border-border-default bg-surface-1 px-2 py-0.5 text-[11px] font-medium text-ink-primary hover:border-border-hover"
                      >
                        <Copy className="h-3 w-3" aria-hidden="true" />
                        <span>{copiedReceipt ? 'Copied ✓' : 'Copy'}</span>
                      </button>
                    </div>
                    <pre className="max-h-48 overflow-auto whitespace-pre-wrap p-3 font-mono text-[11px] leading-relaxed text-ink-secondary">
                      {receipt}
                    </pre>
                  </div>
                </div>
              </details>
            </div>
          )}

          {/* HITL Approve / Reject Decision Bar */}
          {bundle && outcomeKind === null && (
            <div
              className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-status-review/45 p-3"
              style={{ backgroundColor: 'var(--color-diff-hitl-bg)' }}
            >
              <div className="text-xs text-ink-primary">
                <span className="mr-2 inline-flex items-center gap-1 rounded border border-status-review/50 bg-surface-1 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-status-review">
                  <AlertTriangle className="h-3 w-3" aria-hidden="true" />
                  <span>AWAITING HITL</span>
                </span>
                Approve to mint an HMAC-SHA256 <code>approval_token</code> and resume{' '}
                <code>publish_pr</code>.
              </div>
              <div className="flex gap-2">
                <button
                  type="button"
                  id="btnRejectPatch"
                  disabled={isDeciding}
                  onClick={() => handleDecision(false)}
                  className="inline-flex items-center gap-1.5 rounded-md border border-status-critical/50 bg-surface-1 px-3 py-1.5 text-xs font-semibold text-status-critical transition hover:bg-surface-2 disabled:opacity-50"
                >
                  <XCircle className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Reject Patch</span>
                </button>
                <button
                  type="button"
                  id="btnApprovePatch"
                  disabled={isDeciding}
                  onClick={() => handleDecision(true)}
                  className="inline-flex items-center gap-1.5 rounded-md bg-brand px-3 py-1.5 text-xs font-semibold text-ink-on-brand transition hover:bg-brand-hover disabled:opacity-50"
                >
                  <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{isDeciding ? 'Resuming...' : 'Approve Patch'}</span>
                </button>
              </div>
            </div>
          )}

          {/* Decision Outcome Card */}
          {outcomeKind && (
            <div
              id="pgOutcomeCard"
              className={`rounded-md border p-3.5 ${
                outcomeKind === 'published'
                  ? 'border-status-verified/50 bg-surface-2'
                  : 'border-status-critical/50 bg-surface-2'
              }`}
            >
              <div className="mb-1.5 flex items-center gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold ${
                    outcomeKind === 'published'
                      ? 'border-status-verified/50 text-status-verified'
                      : 'border-status-critical/50 text-status-critical'
                  }`}
                >
                  {outcomeKind === 'published' ? (
                    <CheckCircle2 className="h-3 w-3" aria-hidden="true" />
                  ) : (
                    <XCircle className="h-3 w-3" aria-hidden="true" />
                  )}
                  <span>
                    {simulatedMode
                      ? outcomeKind === 'published'
                        ? 'SIMULATED APPROVAL'
                        : 'SIMULATED REJECTION'
                      : outcomeKind === 'published'
                      ? 'PUBLISHED'
                      : 'REJECTED'}
                  </span>
                </span>
                <span className="text-xs font-semibold text-ink-primary">
                  {outcomeKind === 'published'
                    ? simulatedMode
                      ? 'Preview Complete (No Live PR Created Offline)'
                      : 'HMAC Token Verified • Idempotent PR Result'
                    : 'Fail-Closed Escalation (No PR Published)'}
                </span>
              </div>
              {outcomeKind === 'published' && prResult ? (
                <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-xs text-ink-secondary">
                  <span>branch: {prResult.branch_name}</span>
                  <span>idempotent_reused: {String(prResult.idempotent_reused)}</span>
                  {!simulatedMode && prResult.pr_url && (
                    <a
                      href={prResult.pr_url}
                      target="_blank"
                      rel="noopener noreferrer"
                      className="text-accent-sky underline"
                    >
                      {prResult.pr_url}
                    </a>
                  )}
                </div>
              ) : (
                <p className="font-mono text-xs text-ink-secondary">
                  {escalationReason || 'Human reviewer rejected patch; worktree cleaned up.'}
                </p>
              )}
            </div>
          )}

          {/* Real Run Metadata Strip */}
          {bundle && (
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                <div className="text-[11px] text-ink-muted">Run ID</div>
                <div className="truncate font-mono text-xs tabular-metrics text-ink-primary">
                  {metaRunId}
                </div>
              </div>
              <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                <div className="text-[11px] text-ink-muted">Model Tier</div>
                <div className="truncate font-mono text-xs text-ink-primary">
                  {metaTier}
                </div>
              </div>
              <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                <div className="text-[11px] text-ink-muted">Tokens</div>
                <div className="truncate font-mono text-xs tabular-metrics text-ink-primary">
                  {metaTokens}
                </div>
              </div>
              <div className="rounded-md border border-border-default bg-canvas px-3 py-2">
                <div className="text-[11px] text-ink-muted">Latency</div>
                <div className="truncate font-mono text-xs tabular-metrics text-ink-primary">
                  {metaLatency}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
