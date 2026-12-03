export type RunStatus = 'running' | 'awaiting_hitl' | 'published' | 'escalated';

export type DemoScenarioKey = 'logic_bug' | 'sqli' | 'yaml';

export type DetectionEngine = 'ast' | 'regex' | 'regex_fallback';

export interface HealthResponse {
  status: string;
  service: string;
  live_llm_configured: boolean;
  live_github_enabled: boolean;
  checkpoint_db: string;
}

export interface ReviewBundle {
  run_id: string;
  finding_id: string;
  status: 'awaiting_hitl' | 'published' | 'escalated';
  engine?: DetectionEngine;
  unified_diff: string;
  patch_sha256: string;
  changed_files: string[];
  loc_delta: number;
  sast_delta: {
    before_count?: number;
    after_count?: number;
    passed?: boolean;
  };
  pytest_report: {
    passed?: boolean;
    passed_ids?: string[];
    failed_ids?: string[];
    regressions?: string[];
    sandbox_mode?: string;
  };
  token_ledger: {
    attempt_count?: number;
    max_attempts?: number;
    step_count?: number;
    tokens_used?: number | null;
    tier_used?: string;
  };
  rationale: string;
}

export interface DemoStartResponse {
  run_id: string;
  finding_id: string;
  scenario: DemoScenarioKey;
  status: RunStatus;
  engine?: DetectionEngine;
  fallback_tier: string;
  tokens_used: number;
  review_bundle: ReviewBundle | null;
  receipt: string;
  node_trace: string[];
}

export interface RunStatusResponse {
  run_id: string;
  finding_id: string;
  status: RunStatus;
  engine?: DetectionEngine;
  review_bundle: ReviewBundle | null;
  pr_result: {
    pr_url: string;
    branch_name: string;
    idempotent_reused: boolean;
  } | null;
  escalation_reason: string | null;
  node_trace: string[];
}
