import React from 'react';
import {
  Activity,
  AlertTriangle,
  Atom,
  CalendarClock,
  CheckCircle2,
  Cpu,
  FileKey2,
  Server,
  ShieldAlert,
  TrendingUp,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { OverviewResponse } from '../types';
import { formatDateTime, formatRelativeTime } from '../utils/format';

interface OverviewTabProps {
  overview: OverviewResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

const CHART_COLORS = ['#06b6d4', '#3b82f6', '#8b5cf6', '#f59e0b', '#ef4444', '#10b981'];

export const OverviewTab: React.FC<OverviewTabProps> = ({
  overview,
  loading,
  error,
  onRefresh,
}) => {
  if (loading && !overview) {
    return (
      <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
        Loading cryptographic posture overview...
      </div>
    );
  }

  if (error && !overview) {
    return (
      <div className="rounded-xl border border-rose-500/30 bg-rose-500/10 p-6 text-sm text-rose-200">
        <p className="font-semibold">Failed to load overview</p>
        <p className="mt-1 text-xs text-rose-300/80">{error}</p>
        <button
          type="button"
          onClick={onRefresh}
          className="mt-3 rounded border border-rose-400/40 bg-rose-500/20 px-3 py-1 text-xs font-medium hover:bg-rose-500/30"
        >
          Retry
        </button>
      </div>
    );
  }

  if (!overview) return null;

  const { summary } = overview;

  const kpis = [
    {
      label: 'Certificates',
      value: summary.certificates,
      icon: FileKey2,
      accent: 'text-cyan-400',
    },
    {
      label: 'Services',
      value: summary.services,
      icon: Server,
      accent: 'text-sky-400',
    },
    {
      label: 'Average Risk',
      value: summary.average_risk.toFixed(1),
      icon: TrendingUp,
      accent: summary.average_risk >= 60 ? 'text-orange-400' : 'text-emerald-400',
    },
    {
      label: 'Max Score',
      value: summary.max_score,
      icon: ShieldAlert,
      accent: summary.max_score >= 80 ? 'text-rose-400' : 'text-amber-400',
    },
    {
      label: 'High Risk',
      value: summary.high_risk,
      icon: AlertTriangle,
      accent: summary.high_risk > 0 ? 'text-rose-400' : 'text-emerald-400',
    },
    {
      label: 'Policy Compliant',
      value: summary.policy_compliant,
      icon: CheckCircle2,
      accent: 'text-emerald-400',
    },
    {
      label: 'Policy Violations',
      value: summary.policy_violations,
      icon: ShieldAlert,
      accent: summary.policy_violations > 0 ? 'text-orange-400' : 'text-slate-400',
    },
    {
      label: 'PQC Ready',
      value: summary.post_quantum_ready,
      icon: Atom,
      accent: 'text-violet-400',
    },
    {
      label: 'Open Alerts',
      value: summary.open_alerts,
      icon: AlertTriangle,
      accent: summary.open_alerts > 0 ? 'text-rose-400' : 'text-emerald-400',
    },
    {
      label: 'Active Schedules',
      value: summary.active_schedules,
      icon: CalendarClock,
      accent: 'text-cyan-400',
    },
  ];

  return (
    <div className="space-y-6">
      {/* Header strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2 text-xs text-slate-400">
          <Cpu className="h-4 w-4 text-cyan-400" />
          <span>Queue Backend:</span>
          <span className="rounded border border-slate-700 bg-slate-900 px-2 py-0.5 font-mono text-cyan-300">
            {overview.queue_backend}
          </span>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-cyan-200"
        >
          Refresh Telemetry
        </button>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-4 shadow-sm"
            >
              <div className="flex items-center justify-between">
                <span className="text-[11px] font-medium tracking-wide text-slate-400 uppercase">
                  {kpi.label}
                </span>
                <Icon className={`h-4 w-4 ${kpi.accent}`} />
              </div>
              <div className="mt-2 font-mono text-2xl font-bold text-slate-100">
                {kpi.value}
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 gap-4 lg:grid-cols-3">
        {/* Risk Buckets */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 text-xs font-semibold tracking-wider text-slate-300 uppercase">
            Risk Score Distribution
          </h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={overview.risk_buckets} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="bucket" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <YAxis tick={{ fill: '#94a3b8', fontSize: 11 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {overview.risk_buckets.map((entry, idx) => (
                    <Cell
                      key={entry.bucket}
                      fill={CHART_COLORS[idx % CHART_COLORS.length]}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Key Algorithms */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 text-xs font-semibold tracking-wider text-slate-300 uppercase">
            Key Algorithms
          </h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={overview.key_algorithms}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 8, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={90}
                  tick={{ fill: '#cbd5e1', fontSize: 11 }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="count" fill="#06b6d4" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Signature Algorithms */}
        <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
          <h3 className="mb-3 text-xs font-semibold tracking-wider text-slate-300 uppercase">
            Signature Algorithms
          </h3>
          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={overview.signature_algorithms}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 8, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 11 }} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={110}
                  tick={{ fill: '#cbd5e1', fontSize: 11 }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    color: '#f1f5f9',
                  }}
                />
                <Bar dataKey="count" fill="#8b5cf6" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Recent Events Feed */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Activity className="h-4 w-4 text-cyan-400" />
            <h3 className="text-xs font-semibold tracking-wider text-slate-300 uppercase">
              Recent Cryptographic Events
            </h3>
          </div>
          <span className="font-mono text-xs text-slate-500">
            {overview.recent_events.length} events
          </span>
        </div>

        {overview.recent_events.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 py-8 text-center text-xs text-slate-500">
            No recent events recorded yet.
          </div>
        ) : (
          <div className="divide-y divide-slate-800/80">
            {overview.recent_events.map((ev) => (
              <div
                key={ev.id}
                className="flex flex-col justify-between gap-2 py-2.5 text-xs sm:flex-row sm:items-center"
              >
                <div className="flex min-w-0 items-start gap-2.5">
                  <span className="shrink-0 rounded border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-cyan-300">
                    {ev.kind}
                  </span>
                  <div className="min-w-0">
                    <div className="truncate font-mono font-medium text-slate-200">
                      {ev.node_label}
                    </div>
                    <div className="text-slate-400">{ev.detail}</div>
                  </div>
                </div>
                <div
                  title={formatDateTime(ev.observed_at)}
                  className="shrink-0 font-mono text-[11px] text-slate-500"
                >
                  {formatRelativeTime(ev.observed_at)}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
