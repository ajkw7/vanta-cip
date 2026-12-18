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
      return 'bg-rose-500/15 text-rose-300 border border-rose-500/30';
    case 'high':
      return 'bg-orange-500/15 text-orange-300 border border-orange-500/30';
    case 'medium':
      return 'bg-amber-500/15 text-amber-300 border border-amber-500/30';
    case 'low':
      return 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30';
  }
}

export function severityBadgeClasses(severity: string): string {
  const s = severity.trim().toLowerCase();
  if (s === 'critical' || s === 'crit') {
    return 'bg-rose-500/15 text-rose-300 border border-rose-500/30';
  }
  if (s === 'high' || s === 'error') {
    return 'bg-orange-500/15 text-orange-300 border border-orange-500/30';
  }
  if (s === 'medium' || s === 'warn' || s === 'warning') {
    return 'bg-amber-500/15 text-amber-300 border border-amber-500/30';
  }
  return 'bg-sky-500/15 text-sky-300 border border-sky-500/30';
}

export function statusBadgeClasses(status: string): string {
  const s = status.trim().toLowerCase();
  if (s === 'open' || s === 'failed' || s === 'error') {
    return 'bg-rose-500/15 text-rose-300 border border-rose-500/30';
  }
  if (s === 'running' || s === 'queued' || s === 'pending') {
    return 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30';
  }
  if (s === 'acknowledged' || s === 'ack') {
    return 'bg-amber-500/15 text-amber-300 border border-amber-500/30';
  }
  if (s === 'completed' || s === 'succeeded' || s === 'ok' || s === 'resolved' || s === 'active') {
    return 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30';
  }
  return 'bg-slate-700/40 text-slate-300 border border-slate-600/40';
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatRelativeTime(iso: string | null | undefined, nowMs = Date.now()): string {
  if (!iso) return '—';
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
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
