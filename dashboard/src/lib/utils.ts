import { clsx, type ClassValue } from 'clsx';

export function cn(...inputs: ClassValue[]) {
  return clsx(inputs);
}

export function formatDate(date: string | Date): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
  }).format(new Date(date));
}

export function formatDateTime(date: string | Date): string {
  return new Intl.DateTimeFormat('en-US', {
    month: 'short',
    day: 'numeric',
    year: 'numeric',
    hour: 'numeric',
    minute: '2-digit',
  }).format(new Date(date));
}

export function formatRelativeTime(date: string | Date): string {
  const now = new Date();
  const then = new Date(date);
  const seconds = Math.floor((now.getTime() - then.getTime()) / 1000);

  if (seconds < 60) return 'just now';
  if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
  if (seconds < 86400) return `${Math.floor(seconds / 3600)}h ago`;
  if (seconds < 604800) return `${Math.floor(seconds / 86400)}d ago`;
  return formatDate(date);
}

export function formatNumber(num: number): string {
  if (num >= 1000000) {
    return `${(num / 1000000).toFixed(1)}M`;
  }
  if (num >= 1000) {
    return `${(num / 1000).toFixed(1)}K`;
  }
  return num.toString();
}

export function getScoreLevel(score: number): 'excellent' | 'good' | 'medium' | 'high' | 'critical' {
  if (score >= 900) return 'excellent';
  if (score >= 750) return 'good';
  if (score >= 500) return 'medium';
  if (score >= 250) return 'high';
  return 'critical';
}

/**
 * The colour a NOT-ASSESSED verdict is drawn in. Neutral grey, never a band
 * colour — see {@link getVerdictColor}.
 */
export const NOT_ASSESSED_COLOR = '#6b7280';

/**
 * Colour for a score, HONOURING the served verdict (REQ-SB-026, B3 of the CISO
 * review 2026-08-15).
 *
 * `getScoreLevel` maps a number onto one of five graded bands and cannot express
 * the sixth value the backend emits. `'unknown'` means the scan was not assessed:
 * deriving a band from its number prints a graded verdict for a scan nothing
 * looked at, in red or amber or green depending only on where the ceiling landed.
 * All three of those are claims the product did not make.
 *
 * This exists so the band table lives in ONE place that is total over the whole
 * verdict union, instead of three page-level copies each total only over its own
 * derived domain. Per CR-04 the dashboard derives nothing when a verdict is
 * served — it is obeyed.
 */
export function getVerdictColor(
  score: number | null | undefined,
  qualityLevel?: string | null
): string {
  if (qualityLevel === 'unknown') return NOT_ASSESSED_COLOR;
  if (typeof score !== 'number' || Number.isNaN(score)) return NOT_ASSESSED_COLOR;
  const colors: Record<ReturnType<typeof getScoreLevel>, string> = {
    excellent: '#22c55e',
    good: '#06b6d4',
    medium: '#eab308',
    high: '#f97316',
    critical: '#ef4444',
  };
  return colors[getScoreLevel(score)];
}

export function getScoreLabel(score: number): string {
  const level = getScoreLevel(score);
  const labels = {
    excellent: 'Excellent',
    good: 'Good',
    medium: 'Medium Risk',
    high: 'High Risk',
    critical: 'Critical',
  };
  return labels[level];
}

export function getSeverityColor(severity: string): string {
  const colors: Record<string, string> = {
    critical: 'text-error',
    high: 'text-orange-500',
    medium: 'text-warning',
    low: 'text-info',
    info: 'text-text-secondary',
  };
  return colors[severity.toLowerCase()] ?? 'text-text-secondary';
}

export function getSeverityBadgeClass(severity: string): string {
  const classes: Record<string, string> = {
    critical: 'badge-error',
    high: 'bg-orange-500/10 text-orange-500',
    medium: 'badge-warning',
    low: 'badge-info',
    info: 'badge-neutral',
  };
  return classes[severity.toLowerCase()] ?? 'badge-neutral';
}

export function truncate(str: string, length: number): string {
  if (str.length <= length) return str;
  return `${str.substring(0, length)}...`;
}

export function generateApiKey(): string {
  const array = new Uint8Array(24);
  crypto.getRandomValues(array);
  return 'ch_' + Array.from(array, b => b.toString(36).padStart(2, '0')).join('').slice(0, 32);
}
