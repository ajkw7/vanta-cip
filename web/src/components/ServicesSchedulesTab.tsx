import React, { useState } from 'react';
import {
  CalendarClock,
  CheckCircle2,
  Play,
  Plus,
  Server,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { apiClient } from '../api/client';
import type { ScanSchedule, ServiceEndpoint } from '../types';
import {
  formatDateTime,
  formatInterval,
  formatRelativeTime,
  riskBadgeClasses,
  statusBadgeClasses,
} from '../utils/format';

interface ServicesSchedulesTabProps {
  services: ServiceEndpoint[];
  schedules: ScanSchedule[];
  isReadonly: boolean;
  onRefresh: () => void;
}

export const ServicesSchedulesTab: React.FC<ServicesSchedulesTabProps> = ({
  services,
  schedules,
  isReadonly,
  onRefresh,
}) => {
  // On-demand TLS scan state
  const [targetsText, setTargetsText] = useState('');
  const [asyncMode, setAsyncMode] = useState(true);
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<string | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);

  // Create schedule state
  const [schedName, setSchedName] = useState('');
  const [schedHost, setSchedHost] = useState('');
  const [schedPort, setSchedPort] = useState('443');
  const [schedInterval, setSchedInterval] = useState('3600');
  const [creatingSched, setCreatingSched] = useState(false);
  const [schedError, setSchedError] = useState<string | null>(null);

  const handleTriggerScan = async (e: React.FormEvent) => {
    e.preventDefault();
    const targets = targetsText
      .split(/[\n,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (targets.length === 0) return;

    setScanning(true);
    setScanResult(null);
    setScanError(null);
    try {
      const resp = await apiClient.triggerTlsScan({
        targets,
        async: asyncMode,
      });
      setScanResult(
        `Scan ${resp.status}${resp.job_id ? ` (job: ${resp.job_id})` : ''} · scanned: ${resp.scanned}`,
      );
      setTargetsText('');
      onRefresh();
    } catch (err) {
      setScanError(err instanceof Error ? err.message : 'TLS scan failed');
    } finally {
      setScanning(false);
    }
  };

  const handleCreateSchedule = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!schedName.trim() || !schedHost.trim()) return;
    setCreatingSched(true);
    setSchedError(null);
    try {
      await apiClient.createSchedule({
        name: schedName.trim(),
        target_host: schedHost.trim(),
        target_port: Number(schedPort) || 443,
        interval_secs: Number(schedInterval) || 3600,
      });
      setSchedName('');
      setSchedHost('');
      onRefresh();
    } catch (err) {
      setSchedError(err instanceof Error ? err.message : 'Failed to create schedule');
    } finally {
      setCreatingSched(false);
    }
  };

  const handleDeleteSchedule = async (id: string) => {
    setSchedError(null);
    try {
      await apiClient.deleteSchedule(id);
      onRefresh();
    } catch (err) {
      setSchedError(err instanceof Error ? err.message : 'Failed to delete schedule');
    }
  };

  return (
    <div className="space-y-6">
      {/* On-Demand TLS Scan */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <Play className="h-4 w-4 text-cyan-400" />
            <h3 className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
              On-Demand TLS Endpoint Scan
            </h3>
          </div>
          {isReadonly && (
            <span className="text-[11px] text-amber-300">
              Read-only mode: sign in to run scans
            </span>
          )}
        </div>

        <form onSubmit={handleTriggerScan} className="flex flex-col gap-3 sm:flex-row sm:items-end">
          <div className="flex-1">
            <label className="mb-1 block text-[11px] text-slate-400">
              Targets (comma or newline separated, e.g. <code className="text-cyan-300">api.example.com:443</code>)
            </label>
            <input
              type="text"
              required
              value={targetsText}
              onChange={(e) => setTargetsText(e.target.value)}
              placeholder="api.internal:443, auth.internal:8443"
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <label className="flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/60 px-3 py-2 text-xs text-slate-300">
            <input
              type="checkbox"
              checked={asyncMode}
              onChange={(e) => setAsyncMode(e.target.checked)}
              className="accent-cyan-500"
            />
            <span>Async Queue</span>
          </label>
          <button
            type="submit"
            disabled={scanning || isReadonly}
            className="flex items-center justify-center gap-1.5 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{scanning ? 'Scanning...' : 'Launch Scan'}</span>
          </button>
        </form>

        {scanResult && (
          <div className="mt-3 rounded border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 font-mono text-xs text-emerald-200">
            {scanResult}
          </div>
        )}
        {scanError && (
          <div className="mt-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {scanError}
          </div>
        )}
      </div>

      {/* Services Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <Server className="h-4 w-4 text-sky-400" />
            <h3 className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Discovered TLS Services ({services.length})
            </h3>
          </div>
          <button
            type="button"
            onClick={onRefresh}
            className="text-xs text-cyan-400 hover:underline"
          >
            Refresh
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] tracking-wider text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-2.5">Service</th>
                <th className="px-4 py-2.5">Endpoint</th>
                <th className="px-4 py-2.5">Protocol / Cipher</th>
                <th className="px-4 py-2.5">Compliance</th>
                <th className="px-4 py-2.5">Last Scanned</th>
                <th className="px-4 py-2.5 text-right">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {services.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 text-center text-slate-500">
                    No services discovered yet.
                  </td>
                </tr>
              ) : (
                services.map((svc) => (
                  <tr key={svc.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-3 font-medium text-slate-100">
                      {svc.label}
                    </td>
                    <td className="px-4 py-3 font-mono text-slate-300">
                      {svc.host}:{svc.port}
                    </td>
                    <td className="px-4 py-3 font-mono">
                      <div className="text-slate-200">
                        {svc.protocol} {svc.protocol_version}
                      </div>
                      <div className="text-[11px] text-slate-500">
                        {svc.cipher_suite}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      {svc.compliant ? (
                        <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                          <CheckCircle2 className="h-3 w-3" />
                          Compliant
                        </span>
                      ) : (
                        <div className="space-y-1">
                          <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-300">
                            <ShieldAlert className="h-3 w-3" />
                            {svc.violations.length} violation{svc.violations.length === 1 ? '' : 's'}
                          </span>
                          {svc.violations.length > 0 && (
                            <div className="max-w-xs truncate font-mono text-[10px] text-rose-300/80">
                              {svc.violations.join('; ')}
                            </div>
                          )}
                        </div>
                      )}
                    </td>
                    <td
                      title={formatDateTime(svc.last_scanned_at)}
                      className="px-4 py-3 font-mono text-[11px] text-slate-400"
                    >
                      {formatRelativeTime(svc.last_scanned_at)}
                    </td>
                    <td className="px-4 py-3 text-right">
                      <span
                        className={`inline-block rounded px-2 py-0.5 font-mono text-xs font-semibold ${riskBadgeClasses(
                          svc.risk_score,
                        )}`}
                      >
                        {svc.risk_score}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scan Schedules */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="mb-3 flex items-center gap-2">
          <CalendarClock className="h-4 w-4 text-cyan-400" />
          <h3 className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
            Recurring Scan Schedules ({schedules.length})
          </h3>
        </div>

        <form
          onSubmit={handleCreateSchedule}
          className="mb-4 grid grid-cols-1 gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-5"
        >
          <input
            type="text"
            required
            value={schedName}
            onChange={(e) => setSchedName(e.target.value)}
            placeholder="Schedule name"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="text"
            required
            value={schedHost}
            onChange={(e) => setSchedHost(e.target.value)}
            placeholder="target.host.io"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="number"
            min={1}
            max={65535}
            value={schedPort}
            onChange={(e) => setSchedPort(e.target.value)}
            placeholder="443"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="number"
            min={60}
            value={schedInterval}
            onChange={(e) => setSchedInterval(e.target.value)}
            placeholder="Interval (secs)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={creatingSched || isReadonly}
            className="flex items-center justify-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Add Schedule</span>
          </button>
        </form>

        {schedError && (
          <div className="mb-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {schedError}
          </div>
        )}

        {schedules.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 py-6 text-center text-xs text-slate-500">
            No recurring scan schedules configured.
          </div>
        ) : (
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/40">
            {schedules.map((s) => (
              <div
                key={s.id}
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-xs"
              >
                <div>
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-100">{s.name}</span>
                    <span className="font-mono text-cyan-300">
                      {s.target_host}:{s.target_port}
                    </span>
                    <span className="rounded border border-slate-700 bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                      every {formatInterval(s.interval_secs)}
                    </span>
                    {s.last_status && (
                      <span
                        className={`rounded px-1.5 py-0.5 font-mono text-[10px] uppercase ${statusBadgeClasses(
                          s.last_status,
                        )}`}
                      >
                        {s.last_status}
                      </span>
                    )}
                  </div>
                  <div className="mt-1 font-mono text-[11px] text-slate-500">
                    Next run: {formatRelativeTime(s.next_run_at)} · Last run:{' '}
                    {formatRelativeTime(s.last_run_at)}
                    {s.last_error ? ` · Error: ${s.last_error}` : ''}
                  </div>
                </div>

                <button
                  type="button"
                  disabled={isReadonly}
                  onClick={() => handleDeleteSchedule(s.id)}
                  title="Delete schedule"
                  className="rounded p-1.5 text-slate-400 transition hover:bg-rose-500/15 hover:text-rose-300 disabled:opacity-40"
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
