import React from 'react';
import { RefreshCw } from 'lucide-react';
import type { ScanJob } from '../types';
import {
  formatDateTime,
  formatRelativeTime,
  statusBadgeClasses,
  humanize,
} from '../utils/format';

interface JobsTelemetryTabProps {
  jobs: ScanJob[];
  loading: boolean;
  onRefresh: () => void;
}

export const JobsTelemetryTab: React.FC<JobsTelemetryTabProps> = ({
  jobs,
  loading,
  onRefresh,
}) => {
  return (
    <div className="border-t border-slate-700">
      <div className="flex items-center justify-between px-0 py-3">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-semibold text-slate-100">
            Scan jobs ({jobs.length})
          </h3>
        </div>
        <button
          type="button"
          onClick={onRefresh}
          className="flex items-center gap-1.5 rounded border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs text-slate-200 transition hover:border-cyan-500/50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          <span>Refresh</span>
        </button>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 text-slate-400">
            <tr>
              <th className="px-4 py-2.5">Job</th>
              <th className="px-4 py-2.5">Kind</th>
              <th className="px-4 py-2.5">Status</th>
              <th className="px-4 py-2.5">Attempts</th>
              <th className="px-4 py-2.5">Scanned</th>
              <th className="px-4 py-2.5">Traceparent</th>
              <th className="px-4 py-2.5">Created</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {jobs.length === 0 ? (
              <tr>
                <td colSpan={7} className="py-10 text-center text-slate-500">
                  No background scan jobs recorded.
                </td>
              </tr>
            ) : (
              jobs.map((job) => (
                <tr key={job.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 font-mono text-slate-200">{job.id}</td>
                  <td className="px-4 py-3 font-mono text-slate-300">{humanize(job.kind)}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`text-xs font-medium tabular-nums ${statusBadgeClasses(
                        job.status,
                      )}`}
                    >
                      {humanize(job.status)}
                    </span>
                    {job.error && (
                      <div className="mt-1 max-w-xs truncate font-mono text-xs text-rose-300">
                        {job.error}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-300">{job.attempts}</td>
                  <td className="px-4 py-3 font-mono text-slate-200">
                    {job.scanned_count}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    {job.traceparent ?? '—'}
                  </td>
                  <td className="px-4 py-3 text-xs text-slate-400">
                    <div title={formatDateTime(job.created_at)}>
                      created {formatRelativeTime(job.created_at)}
                    </div>
                    {job.finished_at && (
                      <div title={formatDateTime(job.finished_at)} className="text-slate-500">
                        finished {formatRelativeTime(job.finished_at)}
                      </div>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
