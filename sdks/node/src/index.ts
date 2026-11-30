/**
 * @codehardener/sdk — Official Node.js SDK for Code Hardener
 *
 * Usage:
 *   import { CodeHardener } from '@codehardener/sdk';
 *   const ch = new CodeHardener({ apiKey: 'ah_...' }); // sent as `Authorization: ApiKey <key>`
 *   const scan = await ch.scans.create({ repositoryUrl: 'https://github.com/...' });
 *   const result = await ch.scans.waitForCompletion(scan.id);
 */

/**
 * SDK release version. Kept equal to this package's package.json `version` by
 * cli/src/version.test.ts: the SDK is fetch-only and does
 * not read package.json at runtime, so the drift test is what keeps one source.
 */
export const SDK_VERSION = '0.2.2';
const USER_AGENT = `@codehardener/sdk-node/${SDK_VERSION}`;

export interface CodeHardenerConfig {
  apiKey: string;
  baseUrl?: string;
  timeout?: number;
}

export interface ScanCreateParams {
  repositoryUrl?: string;
  localPath?: string;
  projectId?: string;
  profile?: 'quick' | 'standard' | 'comprehensive' | 'auto';
  branch?: string;
  commitSha?: string;
  triggerType?: string;
  scanners?: string[];
}

/** The severity MAP served as `findingsCount` (openapi.yaml:741-749). */
export interface SeverityCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

/**
 * One OPEN finding, in the compact form the scan-detail query aggregates. The
 * full record is served by the findings endpoint. Mirrors the
 * `ScanFindingSummary` schema in openapi.yaml.
 */
export interface ScanFindingSummary {
  id: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  scanner: string;
  status: string;
}

/**
 * BOTH FINDING FIELDS WERE DECLARED AGAINST THE WRONG SHAPE, and unlike the Go
 * SDK — where the same two mistakes are hard unmarshal errors — TypeScript types
 * are erased at runtime, so these produced no error at all. They produced
 * `undefined`, which every `|| 0` downstream turned into a confident zero:
 *
 *   findingsCount   is the severity MAP, not a number (pinned by
 *                   openapi-contract.test.ts as `b(['object'])`). Declared
 *                   `number`, so consumers rendered `[object Object]`, and any
 *                   `findingsCount > 0` comparison was false for every scan.
 *   findingsSummary is an ARRAY of open findings, `null` when there are none
 *                   (openapi.yaml:758-763, pinned as `b(['array'], true)`).
 *                   Declared map-shaped, so `summary.critical` type-checked and
 *                   was always `undefined`.
 *
 * A consumer that wants severity counts reads `findingsCount`.
 */
export interface Scan {
  id: string;
  projectId: string;
  status: 'queued' | 'running' | 'completed' | 'failed';
  profile: string;
  score: number | null;
  /**
   * `unknown` is the TERMINAL not-assessed verdict (REQ-SB-061 / operator ruling
   * Q22) — the scan ran and no analyzer produced a usable reading. It is never a
   * pass, and the zero finding counts that accompany it are an artefact of
   * nothing being read rather than evidence that nothing is wrong.
   */
  riskLevel: string | null;
  findingsCount: SeverityCounts;
  findingsSummary: ScanFindingSummary[] | null;
  startedAt: string | null;
  completedAt: string | null;
  createdAt: string;
}

export interface Finding {
  id: string;
  scanId: string;
  projectId: string;
  scanner: string;
  severity: 'critical' | 'high' | 'medium' | 'low' | 'info';
  title: string;
  description: string;
  filePath: string | null;
  line: number | null;
  cweId: string | null;
  cveId: string | null;
  recommendation: string | null;
}

export interface Project {
  id: string;
  name: string;
  repositoryUrl: string | null;
  language: string | null;
  score: number | null;
  riskLevel: string | null;
  lastScanAt: string | null;
  createdAt: string;
}

export interface ProjectScore {
  score: number;
  riskLevel: string;
  breakdown: {
    baseScore: number;
    totalPenalty: number;
    bonusTotal: number;
  };
}

interface ApiResponse<T> {
  success: boolean;
  data: T;
  error?: string;
}

interface PaginatedResponse<T> {
  success: boolean;
  data: T[];
  meta: { total: number; page: number; limit: number; pages: number };
}

class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message);
    this.name = 'CodeHardenerApiError';
  }
}

/**
 * The ApiError for a non-2xx response. The backend's error body is
 * `{ success: false, error: { code, message } }` (older handlers send a string);
 * a body that is not JSON (a proxy's HTML page) keeps `HTTP <status>`.
 */
async function apiErrorFrom(response: Response): Promise<ApiError> {
  let message = `HTTP ${response.status}`;
  try {
    const body = await response.json() as { error?: unknown };
    const e = body?.error;
    if (typeof e === 'string' && e) message = e;
    else if (e && typeof e === 'object' && typeof (e as { message?: unknown }).message === 'string') {
      message = (e as { message: string }).message;
    }
  } catch {
    // Not JSON: the status is the message.
  }
  return new ApiError(response.status, message);
}

export class CodeHardener {
  private baseUrl: string;
  private apiKey: string;
  private timeout: number;

  public scans: ScansApi;
  public findings: FindingsApi;
  public projects: ProjectsApi;

  constructor(config: CodeHardenerConfig) {
    this.baseUrl = (config.baseUrl || 'http://localhost:4000').replace(/\/$/, '');
    this.apiKey = config.apiKey;
    this.timeout = config.timeout || 30_000;

    this.scans = new ScansApi(this);
    this.findings = new FindingsApi(this);
    this.projects = new ProjectsApi(this);
  }

  async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);

    try {
      const response = await fetch(`${this.baseUrl}${path}`, {
        method,
        headers: {
          // API keys use the ApiKey scheme; Bearer is the JWT scheme and answers 401 for a key.
          'Authorization': `ApiKey ${this.apiKey}`,
          'Content-Type': 'application/json',
          'User-Agent': USER_AGENT,
        },
        body: body ? JSON.stringify(body) : undefined,
        signal: controller.signal,
      });

      if (!response.ok) {
        throw await apiErrorFrom(response);
      }

      const json = await response.json() as ApiResponse<T>;
      return json.data;
    } finally {
      clearTimeout(timer);
    }
  }

  async requestPaginated<T>(path: string, params?: Record<string, string>): Promise<PaginatedResponse<T>> {
    const url = new URL(`${this.baseUrl}${path}`);
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        url.searchParams.set(key, value);
      }
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeout);

    try {
      const response = await fetch(url.toString(), {
        headers: {
          // API keys use the ApiKey scheme; Bearer is the JWT scheme and answers 401 for a key.
          'Authorization': `ApiKey ${this.apiKey}`,
          'User-Agent': USER_AGENT,
        },
        signal: controller.signal,
      });

      // Same as request(): a non-2xx answer (a wrong or revoked key, a missing
      // permission) throws ApiError instead of returning the error body as a page.
      if (!response.ok) {
        throw await apiErrorFrom(response);
      }

      return await response.json() as PaginatedResponse<T>;
    } finally {
      clearTimeout(timer);
    }
  }
}

class ScansApi {
  constructor(private client: CodeHardener) {}

  async create(params: ScanCreateParams): Promise<Scan> {
    return this.client.request<Scan>('POST', '/api/v1/scans', params);
  }

  async get(scanId: string): Promise<Scan> {
    return this.client.request<Scan>('GET', `/api/v1/scans/${scanId}`);
  }

  async list(params?: { projectId?: string; page?: number; limit?: number }): Promise<PaginatedResponse<Scan>> {
    const query: Record<string, string> = {};
    if (params?.projectId) query.projectId = params.projectId;
    if (params?.page) query.page = params.page.toString();
    if (params?.limit) query.limit = params.limit.toString();
    return this.client.requestPaginated<Scan>('/api/v1/scans', query);
  }

  async waitForCompletion(scanId: string, opts?: { pollIntervalMs?: number; timeoutMs?: number }): Promise<Scan> {
    const pollInterval = opts?.pollIntervalMs || 3000;
    const timeout = opts?.timeoutMs || 600_000;
    const deadline = Date.now() + timeout;

    while (Date.now() < deadline) {
      const scan = await this.get(scanId);
      if (scan.status === 'completed' || scan.status === 'failed') {
        return scan;
      }
      await new Promise(r => setTimeout(r, pollInterval));
    }

    throw new Error(`Scan ${scanId} timed out after ${timeout}ms`);
  }
}

class FindingsApi {
  constructor(private client: CodeHardener) {}

  async list(params: { scanId?: string; projectId?: string; severity?: string; page?: number; limit?: number }): Promise<PaginatedResponse<Finding>> {
    const query: Record<string, string> = {};
    if (params.scanId) query.scanId = params.scanId;
    if (params.projectId) query.projectId = params.projectId;
    if (params.severity) query.severity = params.severity;
    if (params.page) query.page = params.page.toString();
    if (params.limit) query.limit = params.limit.toString();
    return this.client.requestPaginated<Finding>('/api/v1/findings', query);
  }

  async get(findingId: string): Promise<Finding> {
    return this.client.request<Finding>('GET', `/api/v1/findings/${findingId}`);
  }
}

class ProjectsApi {
  constructor(private client: CodeHardener) {}

  async create(params: { name: string; repositoryUrl?: string }): Promise<Project> {
    return this.client.request<Project>('POST', '/api/v1/projects', params);
  }

  async get(projectId: string): Promise<Project> {
    return this.client.request<Project>('GET', `/api/v1/projects/${projectId}`);
  }

  async list(params?: { page?: number; limit?: number }): Promise<PaginatedResponse<Project>> {
    const query: Record<string, string> = {};
    if (params?.page) query.page = params.page.toString();
    if (params?.limit) query.limit = params.limit.toString();
    return this.client.requestPaginated<Project>('/api/v1/projects', query);
  }

  async score(projectId: string): Promise<ProjectScore> {
    return this.client.request<ProjectScore>('GET', `/api/v1/projects/${projectId}/score`);
  }

  async delete(projectId: string): Promise<void> {
    await this.client.request<void>('DELETE', `/api/v1/projects/${projectId}`);
  }
}

export { ApiError };
