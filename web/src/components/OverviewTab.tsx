import React from 'react';
import type { OverviewResponse } from '../types';
import { formatDateTime, formatRelativeTime, humanize } from '../utils/format';

interface OverviewTabProps {
  overview: OverviewResponse | null;
  loading: boolean;
  error: string | null;
  onRefresh: () => void;
}

/** Rows of label, bar and count. The bars share one scale, set by the largest count. */
const Breakdown: React.FC<{
  title: string;
  rows: { label: string; count: number; barClass?: string }[];
}> = ({ title, rows }) => {
  const max = Math.max(1, ...rows.map((r) => r.count));
  return (
    <section>
      <h3 className="mb-3 text-sm font-semibold text-slate-100">{title}</h3>
      <ul className="space-y-2.5">
        {rows.map((row) => (
          <li key={row.label} className="text-xs">
            <div className="flex justify-between gap-3">
              <span className="min-w-0 break-words text-slate-300">{row.label}</span>
              <span className="tabular-nums text-slate-100">{row.count}</span>
            </div>
            <div className="mt-1 h-1 bg-slate-800">
              <div
                className={`h-full ${row.barClass ?? 'bg-slate-400'}`}
                style={{ width: `${(row.count / max) * 100}%` }}
              />
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
};

// The API returns the buckets from low to critical.
const RISK_BAR_CLASSES = ['bg-emerald-500', 'bg-amber-500', 'bg-orange-500', 'bg-rose-500'];

const toMs = (time: string | number) =>
  typeof time === 'number' ? time * 1000 : Date.parse(time);

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export const OverviewTab: React.FC<OverviewTabProps> = ({
  overview,
  loading,
  error,
  onRefresh,
}) => {
  if (loading && !overview) {
    return <p className="py-8 text-sm text-slate-400">Loading…</p>;
  }

  if (error && !overview) {
    return (
      <div className="border-l-2 border-rose-500 py-1 pl-4 text-sm">
        <p className="font-semibold text-slate-100">The overview could not be loaded.</p>
        <p className="mt-1 text-slate-400">{error}</p>
        <button
          type="button"
          onClick={onRefresh}
          className="mt-2 text-cyan-300 underline underline-offset-2 hover:text-cyan-200"
        >
          Try again
        </button>
      </div>
    );
  }

  if (!overview) return null;

  const { summary } = overview;
  const events = [...overview.recent_events].sort(
    (a, b) => toMs(b.observed_at) - toMs(a.observed_at),
  );

  const headline =
    summary.certificates === 0
      ? 'No certificates scanned yet'
      : summary.high_risk === 0
        ? 'No high-risk certificates'
        : `${summary.high_risk} of ${plural(summary.certificates, 'certificate')} ${
            summary.high_risk === 1 ? 'is' : 'are'
          } high risk`;

  const facts: { label: string; value: React.ReactNode }[] = [
    { label: 'Services', value: summary.services },
    { label: 'Within policy', value: `${summary.policy_compliant} of ${summary.certificates}` },
    { label: 'Post-quantum ready', value: `${summary.post_quantum_ready} of ${summary.certificates}` },
    { label: 'Average risk', value: summary.average_risk.toFixed(1) },
    { label: 'Highest risk', value: summary.max_score },
    { label: 'Active schedules', value: summary.active_schedules },
    { label: 'Job queue', value: overview.queue_backend },
  ];

  return (
    <div className="space-y-10">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <h1 className="text-2xl font-semibold text-balance text-slate-100">{headline}</h1>
          <p className="mt-1.5 text-sm text-slate-400">
            {plural(summary.policy_violations, 'certificate')} outside policy,{' '}
            {plural(summary.open_alerts, 'open alert')}.
          </p>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="text-xs text-slate-400 underline underline-offset-2 hover:text-slate-100"
        >
          Refresh
        </button>
      </div>

      <div className="grid gap-x-14 gap-y-10 lg:grid-cols-[minmax(0,1fr)_17rem]">
        <section className="min-w-0">
          <h2 className="border-b border-slate-700 pb-2 text-sm font-semibold text-slate-100">
            Recent activity
          </h2>
          {overview.recent_events.length === 0 ? (
            <p className="py-6 text-xs text-slate-500">Nothing yet. Events appear after a scan.</p>
          ) : (
            <ol className="divide-y divide-slate-800">
              {events.map((ev) => (
                <li key={ev.id} className="grid gap-x-5 py-3 text-xs sm:grid-cols-[4.5rem_minmax(0,1fr)]">
                  <time title={formatDateTime(ev.observed_at)} className="text-slate-500">
                    {formatRelativeTime(ev.observed_at)}
                  </time>
                  <div className="min-w-0">
                    <p className="text-slate-100">{ev.detail}</p>
                    <p className="mt-0.5 break-all text-slate-500">
                      {humanize(ev.kind)}, <span className="font-mono">{ev.node_label}</span>
                    </p>
                  </div>
                </li>
              ))}
            </ol>
          )}
        </section>

        <aside>
          <h2 className="border-b border-slate-700 pb-2 text-sm font-semibold text-slate-100">
            Inventory
          </h2>
          <dl className="divide-y divide-slate-800 text-xs">
            {facts.map((fact) => (
              <div key={fact.label} className="flex justify-between gap-4 py-2">
                <dt className="text-slate-400">{fact.label}</dt>
                <dd className="tabular-nums text-slate-100">{fact.value}</dd>
              </div>
            ))}
          </dl>
        </aside>
      </div>

      <div className="grid gap-x-14 gap-y-8 border-t border-slate-700 pt-6 md:grid-cols-3">
        <Breakdown
          title="Risk score"
          rows={overview.risk_buckets.map((b, i) => ({
            label: b.bucket,
            count: b.count,
            barClass: RISK_BAR_CLASSES[i],
          }))}
        />
        <Breakdown
          title="Keys"
          rows={overview.key_algorithms.map((a) => ({ label: a.name, count: a.count }))}
        />
        <Breakdown
          title="Signatures"
          rows={overview.signature_algorithms.map((a) => ({ label: a.name, count: a.count }))}
        />
      </div>
    </div>
  );
};
