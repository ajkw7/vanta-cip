export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

export function riskLevel(score: number): RiskLevel {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 30) return 'medium';
  return 'low';
}

export function riskBadgeClasses(score: number): string {
  const level = riskLevel(score);
  switch (level) {
    case 'critical':
      return 'text-rose-300';
    case 'high':
      return 'text-orange-300';
    case 'medium':
      return 'text-amber-300';
    case 'low':
      return 'text-emerald-300';
  }
}

export function severityBadgeClasses(severity: string): string {
  const s = severity.trim().toLowerCase();
  if (s === 'critical' || s === 'crit') {
    return 'text-rose-300';
  }
  if (s === 'high' || s === 'error') {
    return 'text-orange-300';
  }
  if (s === 'medium' || s === 'warn' || s === 'warning') {
    return 'text-amber-300';
  }
  return 'text-sky-300';
}

export function statusBadgeClasses(status: string): string {
  const s = status.trim().toLowerCase();
  if (s === 'open' || s === 'failed' || s === 'error') {
    return 'text-rose-300';
  }
  if (s === 'running' || s === 'queued' || s === 'pending') {
    return 'text-cyan-300';
  }
  if (s === 'acknowledged' || s === 'ack') {
    return 'text-amber-300';
  }
  if (s === 'completed' || s === 'succeeded' || s === 'ok' || s === 'resolved' || s === 'active') {
    return 'text-emerald-300';
  }
  return 'text-slate-300';
}

/** Turns an API value such as `completed_with_findings` into words. */
export function humanize(value: string): string {
  const text = value.replace(/_/g, ' ').toLowerCase();
  return text.charAt(0).toUpperCase() + text.slice(1);
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

/** Takes an ISO 8601 string, or a number of seconds since 1970. */
export function formatRelativeTime(
  time: string | number | null | undefined,
  nowMs = Date.now(),
): string {
  if (!time) return '—';
  const ts = typeof time === 'number' ? time * 1000 : new Date(time).getTime();
  if (Number.isNaN(ts)) return String(time);
  const diffSecs = Math.round((ts - nowMs) / 1000);
  const abs = Math.abs(diffSecs);

  if (abs < 60) {
    return diffSecs >= 0 ? `in ${abs}s` : `${abs}s ago`;
  }
  const mins = Math.round(abs / 60);
  if (mins < 60) {
    return diffSecs >= 0 ? `in ${mins}m` : `${mins}m ago`;
  }
  const hours = Math.round(mins / 60);
  if (hours < 48) {
    return diffSecs >= 0 ? `in ${hours}h` : `${hours}h ago`;
  }
  const days = Math.round(hours / 24);
  return diffSecs >= 0 ? `in ${days}d` : `${days}d ago`;
}

export function daysUntil(iso: string | null | undefined, nowMs = Date.now()): number | null {
  if (!iso) return null;
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return null;
  return Math.floor((ts - nowMs) / (1000 * 60 * 60 * 24));
}

export function formatInterval(secs: number): string {
  if (!Number.isFinite(secs) || secs <= 0) return '0s';
  if (secs % 86400 === 0) return `${secs / 86400}d`;
  if (secs % 3600 === 0) return `${secs / 3600}h`;
  if (secs % 60 === 0) return `${secs / 60}m`;
  return `${secs}s`;
}

export function truncateMiddle(value: string, maxLen = 42): string {
  if (value.length <= maxLen) return value;
  const half = Math.floor((maxLen - 3) / 2);
  return `${value.slice(0, half)}...${value.slice(value.length - half)}`;
}
