// Core Types for Code Hardener Dashboard

export interface User {
  id: string;
  email: string;
  name?: string;
  firstName?: string;
  lastName?: string;
  avatarUrl?: string;
  role?: 'admin' | 'member' | 'viewer';
  plan?: 'free' | 'pro' | 'team' | 'enterprise';
  createdAt: string;
  updatedAt?: string;
}

/**
 * The verdict union as the backend emits it. MIRRORS `backend/src/types/index.ts`
 * `QualityLevel` — all six members, `'unknown'` included.
 *
 * `'unknown'` is the NOT-ASSESSED state, not a band. It ranks below `'critical'`
 * in the backend's `QUALITY_LEVEL_RANK` and must never be painted as a grade.
 */
export type QualityLevel = 'excellent' | 'good' | 'moderate' | 'poor' | 'critical' | 'unknown';

/**
 * R3 (CISO re-review 2026-08-15) — the coverage block served beside a project's
 * headline score by `GET /projects` and `GET /projects/:id`.
 *
 * Structural mirror of the backend's `McpCoverageVerdict`
 * (`services/mcp/coverage-verdict.ts`), which is DELIBERATELY NARROWER than the
 * scan-detail `ScoreGaugeCoverage`: a project summary carries no
 * `totalScanners` / `executedCount` / `ceiling`, because those are properties of
 * one scan run and not of a project. That is why this is a separate declaration
 * rather than a reuse of `ScoreGaugeCoverage`, and why the project surfaces
 * render the served caveat sentence instead of feeding `ScoreGauge.coverage` —
 * see `components/ProjectScoreVerdict.tsx`.
 *
 * `backend/src/controllers/projects.dashboard-contract.test.ts` pins this shape
 * against what `transformProject` actually serves. The dashboard is a separate
 * npm project with no view of `backend/` (CR-04), so that vitest gate is the only
 * thing standing between this mirror and backend drift.
 */
export interface ProjectScoreCoverage {
  evaluated: boolean;
  gapCount: number;
  ceilingApplied: boolean;
  explanation: string;
}

export interface Project {
  id: string;
  name: string;
  description?: string;
  repositoryUrl?: string;
  repositoryProvider?: 'github' | 'gitlab' | 'bitbucket' | null;
  defaultBranch?: string;
  lastScanId?: string;
  lastScanAt?: string;
  /**
   * R3. `null` means NEVER SCORED and is a DIFFERENT fact from a low number
   * (BRD Z.2 clause 3). This was typed `number?` while the backend had been
   * serving `null` all along, so `lastScore !== undefined` guards passed on a
   * null and rendered an empty span. Widened to match what is actually sent.
   *
   * Also note this is the PROJECTED, coverage-clamped score, not
   * `projects.last_score` — it can only ever confirm or lower the stored number.
   */
  lastScore?: number | null;
  /**
   * R3. The verdict for {@link lastScore}, as SERVED. Read it; do not derive a
   * band from the number. `'unknown'` means the latest scan was not assessed —
   * a hard-FAILed scan arrives here as `lastScore: 600` + `'unknown'`, and
   * deriving from 600 alone prints "Medium Risk" in amber for a scan that
   * measured nothing. That is the exact defect R3 exists to remove.
   */
  lastQualityLevel?: QualityLevel;
  /** R3. Why the score is what it is. See {@link ProjectScoreCoverage}. */
  lastScoreCoverage?: ProjectScoreCoverage;
  /**
   * R3. The backend's own caveat sentence, present ONLY when a coverage gap
   * actually capped the score (`lastScoreCoverage.ceilingApplied`). Rendered
   * verbatim — it is not reworded, summarised, or reconstructed client-side.
   */
  lastScoreNotice?: string | null;
  targetUrl?: string;
  containerImage?: string;
  openapiSpecPath?: string;
  /** Extras a Python test run installs besides test, tests, testing, dev. null: none. */
  pythonTestExtras?: string[] | null;
  /** pytest's step limit in seconds (60-1800). null: the default, 600. */
  pytestTimeoutSeconds?: number | null;
  authConfigured?: boolean;
  registryCredentialsId?: string;
  createdAt: string;
  updatedAt: string;
}

export interface Scan {
  id: string;
  projectId: string;
  projectName: string;
  status: 'pending' | 'queued' | 'running' | 'completed' | 'failed' | 'cancelled';
  scanType: string;
  score?: number;
  scoreRaw?: number;
  /**
   * REQ-SB-026 / B3 (CISO review 2026-08-15). `'unknown'` IS a value the backend
   * emits and this union omitted it, so the one verdict that means "we did not
   * assess this" had no representation on the surface that renders it. The gauge
   * then derived a band from the score alone and printed a graded verdict —
   * exactly what REQ-SB-026 forbids. It is the NOT-ASSESSED state
   * (`quality-score.ts`, and `QUALITY_LEVEL_RANK` where it ranks below
   * `'critical'`), not a band, and must never be rendered as one.
   */
  qualityLevel?: 'excellent' | 'good' | 'moderate' | 'poor' | 'critical' | 'unknown';
  findingsCount: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
  };
  toolsExecuted: number;
  duration?: number;
  branch?: string;
  commit?: string;
  triggeredBy?: string;
  startedAt?: string;
  completedAt?: string;
  createdAt: string;
}

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FindingStatus = 'open' | 'fixed' | 'ignored' | 'false_positive' | 'deferred';
export type Exploitability = 'confirmed' | 'likely' | 'theoretical' | 'unlikely';
export type DataflowMatch = 'confirmed' | 'sanitized' | 'no_match';

/**
 * REQ-SB-052 — one link of a finding's multi-file citation chain.
 *
 * MIRRORS `backend/src/types/index.ts` `FindingCitationAnchor`. The dashboard has
 * no build-time dependency on the backend package, so the contract is duplicated
 * rather than imported; the backend-side test asserts the shape both ends agree
 * on, and any change here must be made there in the same commit.
 */
export interface FindingCitationAnchor {
  file: string;
  line: number | null;
  contribution: string | null;
}

/**
 * REQ-SB-052 — the four model anchors, served pre-assembled by
 * `GET /findings/:id` (`findings.controller.ts` → `readModelAnchors`).
 *
 * The client does NOT re-derive these from `metadata`. A fourth reader is a
 * fourth chance to disagree about what the analyzer said, which is the defect.
 */
export interface FindingModelAnchors {
  /** A1 — the analyzer's own words. */
  narrative: string | null;
  /** A2 — every `file:line` the model cited beyond the primary location. */
  citationChain: FindingCitationAnchor[];
  /** A3 — entry→sink steps the model spelled out. */
  dataflowSteps: string[];
  /** A4 — the model's concrete attack narrative and confidence reasoning. */
  evidence: string[];
  /** The canned per-CWE paragraph — kept, but shown last and labelled generic. */
  genericCweProse: string | null;
  hasModelAnchors: boolean;
}

/**
 * Something a default rule left out of a scan ("nothing hidden", 2026-11-14):
 * input that was not read, or results that never became findings. Mirror of
 * `LeftOutByDefault` in backend/src/types/index.ts, as served by
 * `GET /scans/:id` on `scannerResults[].evidence.leftOut` (openapi.yaml
 * `LeftOutByDefault`). Every string can carry scan-target text: render it as
 * React text only.
 */
export interface LeftOutByDefault {
  /** Stable id, `<scanner>.<kebab-rule>`. */
  rule: string;
  /** What is left out, checkable against the repository. */
  what: string;
  /** Why the default exists. */
  why: string;
  /** Where the rule lives (a shipped file and key, an adapter argument, the tool's own default, or the pipeline). */
  source: string;
  /** Measured in this scan; `null` = could not be measured (`what` says why). `0` = the rule applied and matched nothing. */
  count: number | null;
  /** What a measured `count` claims (absent: exact). Never present when `count` is null. */
  countKind?: LeftOutCountKind;
  /** What `count` counts: files, findings, rules, ... */
  unit: string;
  /** Up to 20 of them (paths, rule ids), sorted. */
  examples?: string[];
}

/**
 * Backend `LeftOutCountKind`: `exact`; `lower-bound` (at least: the counting
 * stopped short); `partial` (at least: a part named in `what` is not counted);
 * `upper-bound` (at most: the count is of what the rule can set aside).
 */
export type LeftOutCountKind = 'exact' | 'lower-bound' | 'partial' | 'upper-bound';

/** A {@link LeftOutByDefault} entry of one of the pipeline's own stages (`_file_inventory`, `_finding_intake`), served as `pipelineLeftOut`. */
export interface PipelineLeftOut extends LeftOutByDefault {
  scanner: string;
}

export interface Finding {
  id: string;
  title: string;
  titleSimple?: string;
  description: string;
  descriptionSimple?: string;
  /** REQ-SB-052 — present on the finding-detail payload only. */
  modelAnchors?: FindingModelAnchors;
  severity: FindingSeverity;
  status: FindingStatus;
  scanner: string;
  filePath?: string;
  lineNumber?: number;
  columnNumber?: number;
  cwe?: string;
  cweId?: string;
  cve?: string;
  codeSnippet?: string;
  fixAvailable?: boolean;
  fixDescription?: string;
  fixCode?: string;
  owaspCategory?: string;
  ruleId?: string;
  toolName?: string;
  metadata?: Record<string, unknown>;
  projectId?: string;
  projectName?: string;
  scanId?: string;
  scanTrigger?: string;
  dismissedAt?: string;
  dismissedBy?: string;
  dismissedComment?: string;
  /**
   * Why the finding is not open, as stored: a person's reason, a user rule's, or
   * an automatic one starting `[Auto] ` (carried forward from an earlier scan, a
   * default exclusion, a duplicate, a framework default, dataflow, triage).
   * Served by GET /findings and GET /findings/:id (findings.controller.ts
   * transformFinding); `null` when none was recorded.
   */
  dismissedReason?: string | null;
  // Enrichment fields
  exploitability?: Exploitability;
  reachable?: boolean;
  dataflowMatch?: DataflowMatch;
  llmVerified?: boolean;
  createdAt?: string;
  updatedAt?: string;
}

export interface Attestation {
  id: string;
  scanId: string;
  projectId: string;
  projectName: string;
  score: number;
  attestationType: string;
  predicateType: string;
  subjectName: string | null;
  subjectDigest: string | null;
  signatureAlgorithm: string | null;
  rekorLogId: string | null;
  rekorLogIndex: number | null;
  transparencyLogUrl: string | null;
  isSigned: boolean;
  isVerifiable: boolean;
  hasCertificate: boolean;
  signedAt: string;
  createdAt: string;
  /**
   * The signed predicate, as stored (`attestation_json`). Its shape depends on
   * `predicateType`; read it through `lib/attested-left-out.ts`, never by
   * trusting this type.
   */
  predicate?: unknown;
}

/**
 * One rule that left something out of the scan, as SIGNED in a v3 attestation
 * predicate (`https://github.com/BulletproofSoftwareAI/bulletproof-codehardener/attestation/scan/v3`). Mirror of
 * `AttestedLeftOutEntry` in backend/src/services/assurance/attestation.ts. The
 * signed entry has no `what`, `why` or `examples`: the scan page serves those.
 */
export interface AttestedLeftOutEntry {
  scanner: string;
  rule: string;
  /** `null` = not counted. */
  count: number | null;
  /**
   * What the signed number claims; `null` when not counted. `undefined` only for a
   * v3 predicate signed before the kind was signed (a 0.2.2 pre-release build).
   */
  countKind?: LeftOutCountKind | null;
  unit: string;
  source: string;
}

/** The v3 predicate's `leftOut` section (backend `AttestedLeftOut`). */
export interface AttestedLeftOut {
  /** `false`: the scan's stored result predates the left-out record; an empty list then means "not recorded". */
  recorded: boolean;
  entries: AttestedLeftOutEntry[];
  malformedDropped: Array<{ scanner: string; entries: number }>;
  /** `null` = not counted. */
  dismissedByDefaultRule: Array<{ scanner: string; rule: string; findings: number }> | null;
}

export interface Policy {
  id: string;
  name: string;
  description?: string;
  isActive: boolean;
  rules: PolicyRule[];
  appliedToProjects: string[];
  createdAt: string;
  updatedAt: string;
}

export interface PolicyRule {
  id: string;
  name?: string;
  type: 'severity_threshold' | 'scanner_required' | 'score_minimum' | 'custom' | 'threshold';
  condition: string;
  value: string | number;
  severity?: FindingSeverity;
  threshold?: number;
}

export interface Report {
  id: string;
  title: string;
  description?: string;
  reportType: 'security_summary' | 'compliance' | 'vulnerability' | 'executive' | 'scan_detail';
  format: 'pdf' | 'html' | 'json' | 'csv' | 'markdown' | 'sarif';
  status: 'completed' | 'pending' | 'failed';
  fileUrl?: string;
  fileSize?: number;
  projectId?: string;
  projectName?: string;
  scanId?: string;
  generatedAt?: string;
  expiresAt?: string;
  createdAt: string;
}

export interface ScoreHistoryPoint {
  score: number;
  date: string;
  project: string;
}

export interface DashboardSummary {
  qualityScore: number;
  /**
   * R3. The account-wide rollup's VERDICT. `getDashboardSummary` computed this
   * and then discarded it in the destructure, so the headline gauge had nothing
   * to honour and derived a band from the number — the same defect as the
   * project surfaces, one level up. Optional so an older API build renders as
   * before rather than crashing.
   */
  qualityScoreLevel?: QualityLevel;
  /**
   * R3 / REQ-SB-SEC-072. The union of the contributing scans' coverage. Served
   * by the backend since the rollup was made coverage-aware; the type just never
   * declared it, so no surface could read it.
   */
  qualityScoreCoverage?: ProjectScoreCoverage;
  scoreTrend: 'up' | 'down' | 'stable';
  openFindings: {
    /** Every open finding, info included. */
    total: number;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info?: number;
    /** Open findings of severity low and above ("zero open", operator ruling 2026-11-29). */
    actionable?: number;
    /** Open info findings. */
    informational?: number;
  };
  scansThisMonth: number;
  scanLimit: number | null; // null = unlimited
  projectCount: number;
  projectLimit: number | null;
  scoreHistory: ScoreHistoryPoint[];
  recentScans: Scan[];
  recentProjects: Project[];
  criticalFindings: Finding[];
}

export interface Notification {
  id: string;
  type: 'info' | 'warning' | 'error' | 'success';
  title: string;
  message: string;
  link?: string;
  read: boolean;
  createdAt: string;
}

export interface ApiKey {
  id: string;
  name: string;
  /** The first 10 characters of the key, as the backend returns it (`keyPrefix`). */
  keyPrefix: string;
  permissions?: string[];
  isActive?: boolean;
  type?: 'live' | 'test';
  lastUsedAt?: string;
  expiresAt?: string;
  createdAt: string;
}

export interface TeamMember {
  id: string;
  userId?: string;
  email: string;
  name?: string;
  firstName?: string;
  lastName?: string;
  role: 'owner' | 'admin' | 'member' | 'viewer';
  status?: 'active' | 'pending' | 'disabled';
  invitedAt?: string;
  joinedAt: string;
}

export interface Webhook {
  id: string;
  url: string;
  events: string[];
  isActive: boolean;
  secret?: string;
  lastTriggeredAt?: string;
  failureCount: number;
  createdAt: string;
}

// Pagination
export interface PaginatedResponse<T> {
  data: T[];
  pagination: {
    page: number;
    limit: number;
    total: number;
    totalPages: number;
  };
}

// Filter types
export interface FindingsFilters {
  severity?: FindingSeverity[];
  projects?: string[];
  projectId?: string;
  scanners?: string[];
  statuses?: FindingStatus[];
  exploitability?: Exploitability[];
  search?: string;
}

export interface ScansFilters {
  projectId?: string;
  status?: Scan['status'];
  dateFrom?: string;
  dateTo?: string;
}

export interface ProjectsFilters {
  search?: string;
  scoreRange?: 'excellent' | 'good' | 'medium' | 'high' | 'critical';
  lastScan?: 'today' | 'week' | 'month' | 'never';
  repository?: 'github' | 'gitlab' | 'bitbucket' | 'none';
}
