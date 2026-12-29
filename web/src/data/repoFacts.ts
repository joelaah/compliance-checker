import type { DemoScenarioKey } from '../types/patchgate';

export const LOCAL_FASTAPI_URL = 'http://127.0.0.1:8000';
export const GITHUB_REPO_URL = 'https://github.com/joelaah/compliance-checker';

export interface DemoScenarioSpec {
  key: DemoScenarioKey;
  ruleId: string;
  title: string;
  shortName: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  cwe: string;
  filePath: string;
  vulnLine: number;
  targetTests: string;
  cascadeNote: string;
  code: string;
  simulatedDiff: string;
  simulatedRationale: string;
  simulatedTests: string[];
  expectedBranch: string;
}

export const PATCHGATE_SCENARIOS: Record<DemoScenarioKey, DemoScenarioSpec> = {
  logic_bug: {
    key: 'logic_bug',
    ruleId: 'BUG-PAGINATION-01',
    title: 'Off-by-one slice truncates page results',
    shortName: 'Pagination Bug',
    severity: 'MEDIUM',
    cwe: 'CWE-193',
    filePath: 'src/paginate.py',
    vulnLine: 3,
    targetTests: 'tests/test_paginate.py',
    cascadeNote: 'No Tier 3 template — exercises live Tier 1/2 LLM cascade',
    code: [
      'def get_page(items, page, size):',
      '    offset = (page - 1) * size',
      '    return items[offset : offset + size - 1]',
    ].join('\n'),
    simulatedDiff: [
      '--- a/src/paginate.py',
      '+++ b/src/paginate.py',
      '@@ -1,3 +1,3 @@',
      ' def get_page(items, page, size):',
      '     offset = (page - 1) * size',
      '-    return items[offset : offset + size - 1]',
      '+    return items[offset : offset + size]',
    ].join('\n'),
    simulatedRationale:
      'Simulated preview from patchgate/demo.py: upper slice bound `offset + size - 1` drops the final item on each page; `offset + size` preserves exact page length.',
    simulatedTests: [
      'tests/test_paginate.py::test_empty_items',
      'tests/test_paginate.py::test_page_returns_exact_size',
    ],
    expectedBranch: 'patchgate/BUG-PAGINATI',
  },
  sqli: {
    key: 'sqli',
    ruleId: 'SEC-SQLI-01',
    title: 'SQL Injection Flaw (Raw Concatenation into Query)',
    shortName: 'SQL Injection',
    severity: 'CRITICAL',
    cwe: 'CWE-89',
    filePath: 'src/db.py',
    vulnLine: 4,
    targetTests: 'tests/test_db.py',
    cascadeNote: 'Tier 1/2 LLM synthesis with Tier 3 SQLi template fallback',
    code: [
      'import sqlite3',
      '',
      'def get_user(cursor, user_id):',
      '    cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")',
      '    return cursor.fetchone()',
    ].join('\n'),
    simulatedDiff: [
      '--- a/src/db.py',
      '+++ b/src/db.py',
      '@@ -1,5 +1,5 @@',
      ' import sqlite3',
      ' ',
      ' def get_user(cursor, user_id):',
      '-    cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")',
      '+    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
      '     return cursor.fetchone()',
    ].join('\n'),
    simulatedRationale:
      'Simulated preview from patchgate/demo.py: replaces interpolated f-string query with parameterized placeholder `(user_id,)` per OWASP A03:2021 / CWE-89.',
    simulatedTests: [
      'tests/test_db.py::test_get_user_valid',
      'tests/test_db.py::test_get_user_blocks_sqli',
    ],
    expectedBranch: 'patchgate/SEC-SQLI-01',
  },
  yaml: {
    key: 'yaml',
    ruleId: 'PY-YAML-LOAD',
    title: 'Unsafe yaml.load deserialization',
    shortName: 'Unsafe YAML',
    severity: 'HIGH',
    cwe: 'CWE-502',
    filePath: 'src/cfg.py',
    vulnLine: 4,
    targetTests: 'tests/test_cfg.py',
    cascadeNote: 'Tier 1/2 LLM synthesis with Tier 3 yaml.safe_load fallback',
    code: [
      'import yaml',
      '',
      'def parse_config(raw):',
      '    return yaml.load(raw, Loader=yaml.Loader)',
    ].join('\n'),
    simulatedDiff: [
      '--- a/src/cfg.py',
      '+++ b/src/cfg.py',
      '@@ -1,4 +1,4 @@',
      ' import yaml',
      ' ',
      ' def parse_config(raw):',
      '-    return yaml.load(raw, Loader=yaml.Loader)',
      '+    return yaml.safe_load(raw)',
    ].join('\n'),
    simulatedRationale:
      'Simulated preview from patchgate/demo.py: replaces unsafe `yaml.Loader` deserialization with `yaml.safe_load(raw)` per CWE-502.',
    simulatedTests: [
      'tests/test_cfg.py::test_parse_valid_yaml',
      'tests/test_cfg.py::test_blocks_unsafe_yaml_tag',
    ],
    expectedBranch: 'patchgate/PY-YAML-LOAD',
  },
};

export interface PrPreviewFixture {
  key: 'security' | 'compliance' | 'logic';
  label: string;
  filePath: string;
  hunk: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  ruleId: string;
  title: string;
  standards: string;
  cause: string;
  policyRef: string;
  risk: string;
  suggestion: string;
}

export const PR_PREVIEW_FINDINGS: Record<'security' | 'compliance' | 'logic', PrPreviewFixture> = {
  security: {
    key: 'security',
    label: 'Security',
    filePath: 'src/db.py',
    hunk: '@@ -3,3 +3,3 @@',
    severity: 'CRITICAL',
    ruleId: 'SEC-SQLI-01',
    title: 'SQL Injection Flaw (Raw Concatenation into Query)',
    standards: 'OWASP Top 10 A03:2021 - Injection • CWE-89 • Control: DATA-03',
    cause:
      'Unsanitized `user_id` is interpolated via Python f-string into `cursor.execute(...)`, allowing `\' OR \'1\'=\'1` authentication bypass or table extraction.',
    policyRef: 'POL-OWASP-2021-V1 • A03:2021 & PCI-DSS Req 6.5',
    risk: 'Mandates parameterized prepared statements (`?` or `$1, $2`) across all database drivers.',
    suggestion: [
      'def get_user(cursor, user_id):',
      '    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))',
      '    return cursor.fetchone()',
    ].join('\n'),
  },
  compliance: {
    key: 'compliance',
    label: 'Compliance Policy',
    filePath: 'lib/main.dart',
    hunk: '@@ -8,5 +8,6 @@',
    severity: 'HIGH',
    ruleId: 'SEC-PRIV-GOOGLE-FONTS',
    title: 'Unconsented Dynamic Google Fonts Runtime Fetch',
    standards: 'OWASP Top 10 A01:2021 • CWE-359 • Control: PRIV-07',
    cause:
      'Invoking `GoogleFonts.*` without `allowRuntimeFetching = false` or bundled assets transmits visitor IP addresses to external US servers before consent.',
    policyRef: 'POL-GDPR-PRIVACY-V2 • GDPR Art 6 & 44–49 (LG München Az. 3 O 17493/20)',
    risk: 'Dynamic third-party font fetching without SCCs or opt-in violates EU GDPR data transfer rules.',
    suggestion: [
      'void main() {',
      '  GoogleFonts.config.allowRuntimeFetching = false;',
      '  runApp(const CortexComplianceApp());',
      '}',
    ].join('\n'),
  },
  logic: {
    key: 'logic',
    label: 'Logic Bug',
    filePath: 'src/paginate.py',
    hunk: '@@ -1,3 +1,3 @@',
    severity: 'MEDIUM',
    ruleId: 'BUG-PAGINATION-01',
    title: 'Off-by-one slice truncates page results',
    standards: 'PatchGate Regression Guard • CWE-193 • Target: tests/test_paginate.py',
    cause:
      'Upper slice bound `offset + size - 1` drops the final item of every page (`get_page([1,2,3,4,5], 1, 3)` returns `[1, 2]` instead of `[1, 2, 3]`).',
    policyRef: 'PatchGate Deterministic Wall • Sandboxed Pytest Pass-to-Pass Gate',
    risk: 'Requires failing regression test `test_page_returns_exact_size` to pass with 0 regressions before HITL approval.',
    suggestion: [
      'def get_page(items, page, size):',
      '    offset = (page - 1) * size',
      '    return items[offset : offset + size]',
    ].join('\n'),
  },
};

export interface PolyglotRuleItem {
  id: string;
  sev: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  cwe: string;
  control: string;
  title: string;
  langs: string[];
  sample: string;
}

export const STAGE1_POLYGLOT_RULES: PolyglotRuleItem[] = [
  { id: 'SEC-SQLI-01', sev: 'CRITICAL', cwe: 'CWE-89', control: 'DATA-03', title: 'SQL Injection (Raw Concatenation / f-string)', langs: ['python', 'javascript', 'typescript', 'dart', 'java', 'kotlin', 'csharp', 'go', 'rust', 'ruby', 'php', 'swift', 'scala'], sample: 'cursor.execute(f"SELECT * FROM users WHERE id = \'{user_id}\'")' },
  { id: 'SEC-CMD-INJECT', sev: 'CRITICAL', cwe: 'CWE-78', control: 'OPS-01', title: 'Command Injection Sink (exec / os.system / Process)', langs: ['python', 'javascript', 'typescript', 'java', 'kotlin', 'csharp', 'c/cpp', 'go', 'rust', 'ruby', 'php', 'swift', 'scala'], sample: 'subprocess.run(f"ping -c 1 {host}", shell=True)' },
  { id: 'SEC-RCE-EVAL', sev: 'CRITICAL', cwe: 'CWE-95', control: 'OPS-01', title: 'Dynamic Code Evaluation (eval / exec / Function)', langs: ['javascript', 'typescript', 'python', 'ruby', 'php'], sample: 'eval("calculate(" + req.query.expr + ")")' },
  { id: 'SEC-XSS-DOM', sev: 'HIGH', cwe: 'CWE-79', control: 'OPS-01', title: 'Cross-Site Scripting via innerHTML / Raw Echo', langs: ['javascript', 'typescript', 'php', 'python', 'ruby'], sample: 'container.innerHTML = "<div>" + userInput + "</div>";' },
  { id: 'SEC-CRYPTO-WEAK', sev: 'HIGH', cwe: 'CWE-328', control: 'DATA-01', title: 'Insecure Hashing (MD5 / SHA-1) for Passwords', langs: ['python', 'javascript', 'typescript', 'java', 'kotlin', 'csharp', 'go', 'ruby', 'php', 'swift', 'c/cpp'], sample: 'hashlib.md5(password.encode()).hexdigest()' },
  { id: 'SEC-C-BUFFER-OVERFLOW', sev: 'CRITICAL', cwe: 'CWE-120', control: 'OPS-01', title: 'Unsafe C/C++ Memory Copy (gets / strcpy / sprintf)', langs: ['c/cpp'], sample: 'char buf[64]; gets(buf);' },
  { id: 'SEC-RUST-UNSAFE-UNWRAP', sev: 'HIGH', cwe: 'CWE-248', control: 'OPS-01', title: 'Unchecked Rust unsafe {} or .unwrap() on Request', langs: ['rust'], sample: 'let user_id = req.param.unwrap();' },
  { id: 'SEC-CSHARP-MISSING-AUTHORIZE', sev: 'HIGH', cwe: 'CWE-306', control: 'IAM-02', title: 'Missing [Authorize] on ASP.NET Controller Action', langs: ['csharp'], sample: '[HttpPost] public IActionResult DeleteUser(int id)' },
  { id: 'SEC-GO-UNCHECKED-ERROR', sev: 'MEDIUM', cwe: 'CWE-391', control: 'OPS-02', title: 'Unchecked Error via Blank Identifier (_ =)', langs: ['go'], sample: '_ = db.Exec("DELETE FROM sessions WHERE id = ?", id)' },
  { id: 'SEC-SWIFT-KEYCHAIN-INSECURE-STORAGE', sev: 'HIGH', cwe: 'CWE-312', control: 'DATA-01', title: 'Credentials Stored in UserDefaults Instead of Keychain', langs: ['swift'], sample: 'UserDefaults.standard.set(authToken, forKey: "password")' },
  { id: 'SEC-FLUTTER-SHARED-PREFS-PII', sev: 'HIGH', cwe: 'CWE-312', control: 'DATA-01', title: 'Sensitive Token in Unencrypted SharedPreferences', langs: ['dart'], sample: 'prefs.setString("jwt_token", authToken);' },
  { id: 'SEC-SUPABASE-RLS-DISABLED', sev: 'CRITICAL', cwe: 'CWE-284', control: 'DATA-03', title: 'Supabase Row Level Security Explicitly Disabled', langs: ['sql'], sample: 'ALTER TABLE accounts DISABLE ROW LEVEL SECURITY;' },
  { id: 'SEC-PRIV-GOOGLE-FONTS', sev: 'HIGH', cwe: 'CWE-359', control: 'PRIV-07', title: 'Unconsented Dynamic Google Fonts Runtime Fetch', langs: ['dart', 'javascript', 'typescript'], sample: "Text('Welcome', style: GoogleFonts.roboto());" },
  { id: 'SEC-PRIV-SESSION-REPLAY', sev: 'HIGH', cwe: 'CWE-359', control: 'PRIV-08', title: 'Session Replay SDK Initialized Without Consent', langs: ['javascript', 'typescript', 'dart'], sample: "LogRocket.init('app-id/my-org');" },
  { id: 'SEC-PRIV-COPPA-AGEGATE', sev: 'CRITICAL', cwe: 'CWE-359', control: 'PRIV-06', title: 'Missing COPPA / Minor Age Gate in Registration', langs: ['polyglot'], sample: "app.post('/api/auth/register', async (req, res) => ...)" },
  { id: 'SEC-COMM-EMAIL-COMPLIANCE', sev: 'HIGH', cwe: 'CWE-1059', control: 'COMM-01', title: 'Missing Unsubscribe or Postal Address in Mail Dispatch', langs: ['polyglot'], sample: "await resend.emails.send({ to: user.email, html: '<h1>Sale</h1>' });" },
  { id: 'SEC-SECRET-AWS', sev: 'CRITICAL', cwe: 'CWE-798', control: 'IAM-01', title: 'Hardcoded AWS Access Key ID (AKIA...)', langs: ['polyglot'], sample: 'const AWS_KEY = "AKIAIOSFODNN7EXAMPLE";' },
  { id: 'SEC-SECRET-OPENAI', sev: 'CRITICAL', cwe: 'CWE-798', control: 'DATA-02', title: 'Exposed OpenAI / LLM API Key (sk-...)', langs: ['polyglot'], sample: 'const client = new OpenAI({ apiKey: "sk-proj-..." });' },
  { id: 'SEC-SECRET-GITHUB', sev: 'CRITICAL', cwe: 'CWE-798', control: 'OPS-01', title: 'Exposed GitHub Personal Access Token (ghp_...)', langs: ['polyglot'], sample: 'const GH_TOKEN = "ghp_1234567890...";' },
  { id: 'SEC-SECRET-DB', sev: 'CRITICAL', cwe: 'CWE-798', control: 'DATA-02', title: 'Hardcoded Database URI with Embedded Password', langs: ['polyglot'], sample: 'postgres://admin:P@ssw0rd@prod-db.internal:5432/main' },
  { id: 'SEC-SECRET-JWT', sev: 'HIGH', cwe: 'CWE-321', control: 'DATA-01', title: 'Hardcoded JWT Secret or Private Key', langs: ['polyglot'], sample: 'jwt.sign(payload, "my_static_secret_key_12345");' },
  { id: 'SEC-SUPABASE-SERVICE-KEY', sev: 'CRITICAL', cwe: 'CWE-798', control: 'IAM-01', title: 'Exposed Supabase Service Role Key in Client App', langs: ['polyglot'], sample: 'SUPABASE_SERVICE_ROLE_KEY = "eyJhbGciOi..."' },
  { id: 'PY-YAML-LOAD', sev: 'HIGH', cwe: 'CWE-502', control: 'OPS-01', title: 'Unsafe yaml.load deserialization', langs: ['python'], sample: 'yaml.load(raw, Loader=yaml.Loader)' },
  { id: 'SEC-SECRET-HARDCODED-CREDENTIALS', sev: 'CRITICAL', cwe: 'CWE-798', control: 'IAM-01', title: 'Hardcoded Password in C/C++ or .properties/.env', langs: ['c/cpp', 'java', 'polyglot'], sample: 'char *password = "admin123";' },
];

export const POLYGLOT_LANGUAGES = [
  { id: 'all', label: 'All (24)' },
  { id: 'python', label: 'Python' },
  { id: 'javascript', label: 'JS' },
  { id: 'typescript', label: 'TS' },
  { id: 'dart', label: 'Dart' },
  { id: 'java', label: 'Java' },
  { id: 'kotlin', label: 'Kotlin' },
  { id: 'csharp', label: 'C#' },
  { id: 'c/cpp', label: 'C/C++' },
  { id: 'rust', label: 'Rust' },
  { id: 'go', label: 'Go' },
  { id: 'ruby', label: 'Ruby' },
  { id: 'php', label: 'PHP' },
  { id: 'swift', label: 'Swift' },
  { id: 'scala', label: 'Scala' },
  { id: 'sql', label: 'SQL' },
];

export interface CascadeTierSpec {
  id: 'tier1' | 'tier2' | 'tier3' | 'tier4';
  badge: string;
  title: string;
  trigger: string;
  models: string[];
  role: 'verified' | 'sky' | 'review' | 'critical';
  detail: string;
}

export const CASCADE_TIERS: CascadeTierSpec[] = [
  {
    id: 'tier1',
    badge: 'TIER 1',
    title: 'Fast Structured JSON',
    trigger: 'Attempt 1',
    models: ['Groq: openai/gpt-oss-120b → qwen/qwen3.8-27b', 'Gemini Fast: gemini-3.5-flash-lite'],
    role: 'verified',
    detail:
      'Default entry tier for Attempt 1 and single-hunk rules. Enforces strict Pydantic v2 PatchProposal JSON schema; non-auth Groq errors auto-fallback to qwen/qwen3.8-27b, then gemini-3.5-flash-lite.',
  },
  {
    id: 'tier2',
    badge: 'TIER 2',
    title: 'Reasoning Escalation',
    trigger: 'Attempt >= 2 / Multi-caller',
    models: ['Gemini Reasoning: gemini-3-flash-preview', 'OpenRouter: nvidia/nemotron-3-ultra-550b-a55b:free'],
    role: 'sky',
    detail:
      'Triggered on attempt >= 2 after pytest regression or when len(callers) > 1, or if Tier 1 fails. Passes compact PatchAttemptDigest (<= 1,500 chars) so prior failures never bloat prompt context.',
  },
  {
    id: 'tier3',
    badge: 'TIER 3',
    title: 'Tolerant Sanitizer + Templates',
    trigger: 'Schema Drift / Outage',
    models: ['tier3_tolerant_parser', 'tier3_template (yaml, httpx, subprocess, md5, sqli)'],
    role: 'review',
    detail:
      'Coerces drifted provider JSON via parse_tolerant_patch_proposal(). When providers are offline, deterministic micro-fix templates handle yaml.safe_load, httpx timeout=10.0, shell=False, SHA-256, and Python f-string SQLi.',
  },
  {
    id: 'tier4',
    badge: 'TIER 4',
    title: 'Fail-Closed Escalation',
    trigger: 'Budget < 2.5k / Dup SHA',
    models: ['tier4_escalate (worktree teardown + SQLite checkpoint)'],
    role: 'critical',
    detail:
      'Fires when all providers fail, duplicate patch_sha256 repeats twice, attempt_count >= 4, step_count >= 18, or token_budget_remaining < 2,500. Never pushes unverified code or bypasses HITL.',
  },
];

export const POLICY_CITATIONS = [
  {
    file: 'owasp_top_10.md',
    identifier: 'POL-OWASP-2021-V1',
    standard: 'OWASP Top 10 (2021) & NIST SP 800-53 Rev 5',
    section: 'A03:2021 - Injection (CWE-89 / CWE-78 / CWE-79)',
    rules: ['SEC-SQLI-01', 'SEC-CMD-INJECT', 'SEC-RCE-EVAL', 'SEC-XSS-DOM'],
    text: 'Mandatory parameterized prepared statements ($1, $2 or ?) for SQL queries (SEC-SQLI-01); execFile argument arrays instead of shell commands (SEC-CMD-INJECT).',
  },
  {
    file: 'gdpr_data_privacy.md',
    identifier: 'POL-GDPR-PRIVACY-V2',
    standard: 'EU GDPR 2016/679, CCPA/CPRA, US COPPA, India DPDP 2023',
    section: 'Articles 6, 8 & 44–49 (LG München Az. 3 O 17493/20)',
    rules: ['SEC-PRIV-GOOGLE-FONTS', 'SEC-PRIV-COPPA-AGEGATE', 'SEC-PRIV-SESSION-REPLAY'],
    text: 'Dynamic Google Fonts fetching transmits visitor IP addresses to US servers without consent. Bundle font assets locally and enforce neutral age gating (SEC-PRIV-COPPA-AGEGATE).',
  },
  {
    file: 'hipaa_security.md',
    identifier: 'POL-HIPAA-HITECH-2024-V1',
    standard: 'HIPAA (45 CFR Part 160 & 164) & HITECH Act',
    section: '§164.312(a)(2)(iv) & §164.312(b) - Technical Safeguards',
    rules: ['SEC-SECRET-AWS', 'SEC-SECRET-DB', 'SEC-CRYPTO-WEAK', 'SEC-GO-UNCHECKED-ERROR'],
    text: 'Zero plaintext credentials in source code, AES-256 encryption at rest, immutable audit logs, and prohibition on silent error suppression (_ = err).',
  },
  {
    file: 'pci_dss_v4.md',
    identifier: 'POL-PCI-DSS-V4-2024-V1',
    standard: 'PCI-DSS Version 4.0',
    section: 'Requirements 3, 4, 6 & 8 - Cardholder Data Environment',
    rules: ['SEC-CRYPTO-WEAK', 'SEC-C-BUFFER-OVERFLOW', 'SEC-SQLI-01', 'SEC-FLUTTER-SHARED-PREFS-PII'],
    text: 'Prohibits MD5/SHA-1 (SEC-CRYPTO-WEAK), unsafe C/C++ memory functions (SEC-C-BUFFER-OVERFLOW), and unparameterized SQL queries.',
  },
  {
    file: 'soc2_type2.md',
    identifier: 'POL-SOC2-TSC-2022-V1',
    standard: 'AICPA Trust Services Criteria (SOC 2 Type II)',
    section: 'CC6.1 / CC6.6 / CC7.1 / CC8.1',
    rules: ['SEC-SUPABASE-SERVICE-KEY', 'SEC-SECRET-GITHUB', 'SEC-SQLI-01'],
    text: 'Automated SAST on every PR, zero service_role keys in client bundles (SEC-SUPABASE-SERVICE-KEY), and immutable change telemetry.',
  },
  {
    file: 'eu_ai_act.md',
    identifier: 'POL-EU-AIACT-2024-V1',
    standard: 'Regulation (EU) 2024/1689 (EU AI Act)',
    section: 'Article 10, 13 & 14 - Provenance & Human Oversight',
    rules: ['BUG-PAGINATION-01', 'SEC-SQLI-01', 'PY-YAML-LOAD'],
    text: 'Every AI-generated patch must cite verifiable policy articles, surface a unified diff, and enforce human approval/reject oversight before merging.',
  },
  {
    file: 'flutter_supabase_rules.md',
    identifier: 'POL-FLUTTER-SUPABASE-V1',
    standard: 'OWASP MSTG & Supabase Architecture Security',
    section: 'Rule SUPA-RLS-01 - Universal Row Level Security',
    rules: ['SEC-SUPABASE-RLS-DISABLED', 'SEC-FLUTTER-SHARED-PREFS-PII', 'SEC-PRIV-GOOGLE-FONTS'],
    text: 'Every table in public schema must execute ALTER TABLE ... ENABLE ROW LEVEL SECURITY with auth.uid() policies (SEC-SUPABASE-RLS-DISABLED).',
  },
];

export const ENGINEERING_TRADEOFFS = [
  {
    title: 'Deterministic Wall vs. LLM Latency',
    detail:
      'Stage 1 regex/AST rules and Deterministic Wall checks (Path-jail, <=3 files, <=120 LOC, ast.parse, secret denylist) execute locally in milliseconds with zero LLM calls, reserving tokens strictly for synthesis and reasoning retries.',
  },
  {
    title: 'Self-Hosted Variable Fonts for GDPR Compliance',
    detail:
      'Bundling @fontsource-variable/ibm-plex-sans and @fontsource-variable/jetbrains-mono locally eliminates external fonts.googleapis.com IP egress (SEC-PRIV-GOOGLE-FONTS / LG München Az. 3 O 17493/20), yielding 0 Stage 1 violations on built HTML.',
  },
  {
    title: 'Offline Sandbox vs. Local FastAPI Backend',
    detail:
      'No public hosted backend is deployed. The workbench defaults cleanly to Instant Simulated Preview (N/A live metrics) with zero failing network calls; point it to Local :8000 to execute live PatchGate worktrees.',
  },
];

export const API_ENDPOINTS = [
  {
    method: 'GET' as const,
    path: '/health',
    desc: 'FastAPI liveness check returning status, live_llm_configured, live_github_enabled, and checkpoint_db.',
  },
  {
    method: 'POST' as const,
    path: '/patchgate/demo/start',
    desc: 'Rate-limited (5 req/min/IP) public sandbox executing {"scenario": "sqli" | "yaml" | "logic_bug"} up to awaiting_hitl.',
  },
  {
    method: 'POST' as const,
    path: '/patchgate/demo/{run_id}/decision',
    desc: 'Resumes the interrupted SQLite checkpoint with {"approved": true | false} and cleans up temp worktrees.',
  },
  {
    method: 'POST' as const,
    path: '/patchgate/runs',
    desc: 'Admin-guarded (X-PatchGate-Admin-Key) endpoint starting remediation from any FindingInput payload.',
  },
];
