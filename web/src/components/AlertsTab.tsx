import React, { useMemo, useState } from 'react';
import {
  Bell,
  Check,
  Plus,
  Radio,
  Trash2,
  Webhook,
} from 'lucide-react';
import { apiClient } from '../api/client';
import type { AlertItem, AlertStreamEvent, WebhookConfig } from '../types';
import {
  formatDateTime,
  formatRelativeTime,
  severityBadgeClasses,
  statusBadgeClasses,
} from '../utils/format';
import type { SseStatus } from './DemoBanner';

interface AlertsTabProps {
  alerts: AlertItem[];
  liveEvents: AlertStreamEvent[];
  sseStatus: SseStatus;
  webhooks: WebhookConfig[];
  isReadonly: boolean;
  onRefreshAlerts: () => void;
  onRefreshWebhooks: () => void;
}

export const AlertsTab: React.FC<AlertsTabProps> = ({
  alerts,
  liveEvents,
  sseStatus,
  webhooks,
  isReadonly,
  onRefreshAlerts,
  onRefreshWebhooks,
}) => {
  const [statusFilter, setStatusFilter] = useState<'all' | 'open' | 'acknowledged'>('all');
  const [ackBusyId, setAckBusyId] = useState<string | null>(null);
  const [alertError, setAlertError] = useState<string | null>(null);

  // Webhook form state
  const [whName, setWhName] = useState('');
  const [whUrl, setWhUrl] = useState('');
  const [whMinSeverity, setWhMinSeverity] = useState('high');
  const [whSecret, setWhSecret] = useState('');
  const [whBusy, setWhBusy] = useState(false);
  const [whError, setWhError] = useState<string | null>(null);

  const filteredAlerts = useMemo(() => {
    if (statusFilter === 'all') return alerts;
    return alerts.filter((a) => a.status.toLowerCase() === statusFilter);
  }, [alerts, statusFilter]);

  const handleAck = async (id: string) => {
    setAckBusyId(id);
    setAlertError(null);
    try {
      await apiClient.acknowledgeAlert(id);
      onRefreshAlerts();
    } catch (err) {
      setAlertError(err instanceof Error ? err.message : 'Acknowledge failed');
    } finally {
      setAckBusyId(null);
    }
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!whName.trim() || !whUrl.trim()) return;
    setWhBusy(true);
    setWhError(null);
    try {
      await apiClient.createWebhook({
        name: whName.trim(),
        url: whUrl.trim(),
        min_severity: whMinSeverity,
        secret_hmac: whSecret,
      });
      setWhName('');
      setWhUrl('');
      setWhSecret('');
      onRefreshWebhooks();
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to create webhook');
    } finally {
      setWhBusy(false);
    }
  };

  const handleDeleteWebhook = async (id: string) => {
    setWhError(null);
    try {
      await apiClient.deleteWebhook(id);
      onRefreshWebhooks();
    } catch (err) {
      setWhError(err instanceof Error ? err.message : 'Failed to delete webhook');
    }
  };

  return (
    <div className="space-y-6">
      {/* Live SSE Stream Banner */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-4">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Radio
              className={`h-4 w-4 ${
                sseStatus === 'connected' ? 'text-emerald-400' : 'text-amber-400'
              }`}
            />
            <span className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Real-Time Alert Stream (SSE)
            </span>
            <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[11px] text-slate-300">
              {sseStatus}
            </span>
          </div>
          <span className="font-mono text-xs text-slate-400">
            {liveEvents.length} live event{liveEvents.length === 1 ? '' : 's'} received this session
          </span>
        </div>

        {liveEvents.length > 0 && (
          <div className="mt-3 max-h-36 space-y-1.5 overflow-y-auto rounded-lg border border-slate-800 bg-slate-950/70 p-2.5">
            {liveEvents.slice(0, 8).map((ev) => (
              <div
                key={`${ev.id}-${ev.observed_at}`}
                className="flex items-center justify-between gap-3 text-xs"
              >
                <div className="flex min-w-0 items-center gap-2">
                  <span
                    className={`rounded px-1.5 py-0.5 font-mono text-[10px] uppercase ${severityBadgeClasses(
                      ev.severity,
                    )}`}
                  >
                    {ev.severity}
                  </span>
                  <span className="truncate font-mono text-cyan-300">
                    {ev.subject_label}
                  </span>
                  <span className="truncate text-slate-300">{ev.message}</span>
                </div>
                <span className="shrink-0 font-mono text-[11px] text-slate-500">
                  {formatRelativeTime(ev.observed_at)}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Alerts List */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <Bell className="h-4 w-4 text-amber-400" />
            <h3 className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
              Security &amp; Policy Alerts ({filteredAlerts.length})
            </h3>
          </div>

          <div className="flex items-center gap-1.5">
            {(['all', 'open', 'acknowledged'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`rounded-full border px-2.5 py-0.5 text-xs capitalize transition ${
                  statusFilter === st
                    ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                    : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
                }`}
              >
                {st}
              </button>
            ))}
            <button
              type="button"
              onClick={onRefreshAlerts}
              className="ml-2 text-xs text-cyan-400 hover:underline"
            >
              Refresh
            </button>
          </div>
        </div>

        {alertError && (
          <div className="m-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {alertError}
          </div>
        )}

        <div className="divide-y divide-slate-800/80">
          {filteredAlerts.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">
              No alerts in this view.
            </div>
          ) : (
            filteredAlerts.map((alert) => {
              const isAck = alert.status.toLowerCase() === 'acknowledged';
              return (
                <div
                  key={alert.id}
                  className="flex flex-col justify-between gap-3 px-4 py-3.5 text-xs sm:flex-row sm:items-center"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${severityBadgeClasses(
                          alert.severity,
                        )}`}
                      >
                        {alert.severity}
                      </span>
                      <span
                        className={`rounded px-2 py-0.5 font-mono text-[10px] uppercase ${statusBadgeClasses(
                          alert.status,
                        )}`}
                      >
                        {alert.status}
                      </span>
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                        {alert.source}
                      </span>
                      <span className="font-mono font-medium text-cyan-300">
                        {alert.subject_label}
                      </span>
                    </div>
                    <p className="text-slate-200">{alert.message}</p>
                    <div className="font-mono text-[11px] text-slate-500">
                      First seen: {formatDateTime(alert.first_seen_at)} · Last seen:{' '}
                      {formatRelativeTime(alert.last_seen_at)}
                    </div>
                  </div>

                  <button
                    type="button"
                    disabled={isAck || isReadonly || ackBusyId === alert.id}
                    onClick={() => handleAck(alert.id)}
                    className="flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-emerald-500/50 hover:text-emerald-300 disabled:opacity-40"
                  >
                    <Check className="h-3.5 w-3.5" />
                    <span>
                      {isAck
                        ? 'Acknowledged'
                        : ackBusyId === alert.id
                          ? 'Acking...'
                          : 'Acknowledge'}
                    </span>
                  </button>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Outbound Webhooks Panel */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-4">
        <div className="mb-3 flex items-center gap-2">
          <Webhook className="h-4 w-4 text-violet-400" />
          <h3 className="text-xs font-semibold tracking-wider text-slate-200 uppercase">
            Outbound Alert Webhooks ({webhooks.length})
          </h3>
        </div>

        <form
          onSubmit={handleCreateWebhook}
          className="mb-4 grid grid-cols-1 gap-2 rounded-lg border border-slate-800 bg-slate-950/60 p-3 sm:grid-cols-5"
        >
          <input
            type="text"
            required
            value={whName}
            onChange={(e) => setWhName(e.target.value)}
            placeholder="PagerDuty SOC"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <input
            type="url"
            required
            value={whUrl}
            onChange={(e) => setWhUrl(e.target.value)}
            placeholder="https://hooks.example.com/vanta"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <select
            value={whMinSeverity}
            onChange={(e) => setWhMinSeverity(e.target.value)}
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          >
            <option value="low">min: low</option>
            <option value="medium">min: medium</option>
            <option value="high">min: high</option>
            <option value="critical">min: critical</option>
          </select>
          <input
            type="password"
            value={whSecret}
            onChange={(e) => setWhSecret(e.target.value)}
            placeholder="HMAC secret (optional)"
            className="rounded border border-slate-700 bg-slate-900 px-2.5 py-1.5 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={whBusy || isReadonly}
            className="flex items-center justify-center gap-1 rounded bg-cyan-500 px-3 py-1.5 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-40"
          >
            <Plus className="h-3.5 w-3.5" />
            <span>Add Webhook</span>
          </button>
        </form>

        {whError && (
          <div className="mb-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {whError}
          </div>
        )}

        {webhooks.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 py-6 text-center text-xs text-slate-500">
            No outbound webhooks configured.
          </div>
        ) : (
          <div className="divide-y divide-slate-800 rounded-lg border border-slate-800 bg-slate-950/40">
            {webhooks.map((wh) => (
              <div
                key={wh.id}
                className="flex items-center justify-between gap-3 px-4 py-2.5 text-xs"
              >
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-200">{wh.name}</span>
                    <span
                      className={`rounded px-1.5 py-0.5 font-mono text-[10px] uppercase ${severityBadgeClasses(
                        wh.min_severity,
                      )}`}
                    >
                      &ge; {wh.min_severity}
                    </span>
                  </div>
                  <div className="truncate font-mono text-[11px] text-slate-400">
                    {wh.url}
                  </div>
                </div>
                <button
                  type="button"
                  disabled={isReadonly}
                  onClick={() => handleDeleteWebhook(wh.id)}
                  title="Delete webhook"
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
