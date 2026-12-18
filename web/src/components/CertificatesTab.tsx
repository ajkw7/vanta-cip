import React, { useMemo, useState } from 'react';
import {
  ArrowUpDown,
  Atom,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Download,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { apiClient } from '../api/client';
import type { Certificate } from '../types';
import {
  daysUntil,
  formatDateTime,
  riskBadgeClasses,
  truncateMiddle,
} from '../utils/format';

interface CertificatesTabProps {
  certificates: Certificate[];
  loading: boolean;
  onRefresh: () => void;
}

type CertFilter = 'all' | 'non-compliant' | 'high-risk' | 'pqc' | 'expiring';
type SortField = 'risk_score' | 'not_after' | 'subject' | 'key_bits';

export const CertificatesTab: React.FC<CertificatesTabProps> = ({
  certificates,
  loading,
  onRefresh,
}) => {
  const [search, setSearch] = useState('');
  const [filter, setFilter] = useState<CertFilter>('all');
  const [sortField, setSortField] = useState<SortField>('risk_score');
  const [sortAsc, setSortAsc] = useState(false);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [exporting, setExporting] = useState(false);
  const [exportError, setExportError] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const list = certificates.filter((c) => {
      if (filter === 'non-compliant' && c.compliant) return false;
      if (filter === 'high-risk' && c.risk_score < 60) return false;
      if (filter === 'pqc' && !c.post_quantum) return false;
      if (filter === 'expiring') {
        const d = daysUntil(c.not_after);
        if (d === null || d > 30) return false;
      }

      if (!q) return true;
      return (
        c.subject.toLowerCase().includes(q) ||
        c.issuer.toLowerCase().includes(q) ||
        c.service_label.toLowerCase().includes(q) ||
        c.key_algorithm.toLowerCase().includes(q) ||
        c.signature_algorithm.toLowerCase().includes(q)
      );
    });

    list.sort((a, b) => {
      let cmp = 0;
      if (sortField === 'risk_score') {
        cmp = a.risk_score - b.risk_score;
      } else if (sortField === 'key_bits') {
        cmp = a.key_bits - b.key_bits;
      } else if (sortField === 'not_after') {
        cmp = new Date(a.not_after).getTime() - new Date(b.not_after).getTime();
      } else {
        cmp = a.subject.localeCompare(b.subject);
      }
      return sortAsc ? cmp : -cmp;
    });

    return list;
  }, [certificates, search, filter, sortField, sortAsc]);

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortAsc((prev) => !prev);
    } else {
      setSortField(field);
      setSortAsc(field === 'subject' || field === 'not_after');
    }
  };

  const handleExport = async () => {
    setExporting(true);
    setExportError(null);
    try {
      const blob = await apiClient.exportTwinJson();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = 'twin.json';
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setExportError(err instanceof Error ? err.message : 'Export failed');
    } finally {
      setExporting(false);
    }
  };

  const filterChips: { id: CertFilter; label: string }[] = [
    { id: 'all', label: `All (${certificates.length})` },
    {
      id: 'non-compliant',
      label: `Non-Compliant (${certificates.filter((c) => !c.compliant).length})`,
    },
    {
      id: 'high-risk',
      label: `High Risk (${certificates.filter((c) => c.risk_score >= 60).length})`,
    },
    {
      id: 'pqc',
      label: `PQC Ready (${certificates.filter((c) => c.post_quantum).length})`,
    },
    {
      id: 'expiring',
      label: `Expiring <=30d (${certificates.filter((c) => {
        const d = daysUntil(c.not_after);
        return d !== null && d <= 30;
      }).length})`,
    },
  ];

  return (
    <div className="space-y-4">
      {/* Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative min-w-[260px] flex-1 max-w-md">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-4 w-4 text-slate-500" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search subject, issuer, service, algorithm..."
            className="w-full rounded-lg border border-slate-700 bg-slate-900 py-2 pr-3 pl-9 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={onRefresh}
            className="rounded-md border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50"
          >
            {loading ? 'Refreshing...' : 'Refresh'}
          </button>
          <button
            type="button"
            onClick={handleExport}
            disabled={exporting}
            className="flex items-center gap-1.5 rounded-md border border-cyan-500/40 bg-cyan-500/15 px-3 py-1.5 text-xs font-medium text-cyan-200 transition hover:bg-cyan-500/25 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            <span>{exporting ? 'Exporting...' : 'Export twin.json'}</span>
          </button>
        </div>
      </div>

      {exportError && (
        <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
          {exportError}
        </div>
      )}

      {/* Filter Chips & Sort */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          {filterChips.map((chip) => (
            <button
              key={chip.id}
              type="button"
              onClick={() => setFilter(chip.id)}
              className={`rounded-full border px-3 py-1 text-xs font-medium transition ${
                filter === chip.id
                  ? 'border-cyan-500/50 bg-cyan-500/15 text-cyan-200'
                  : 'border-slate-800 bg-slate-900/70 text-slate-400 hover:text-slate-200'
              }`}
            >
              {chip.label}
            </button>
          ))}
        </div>

        <div className="flex items-center gap-1.5 text-xs text-slate-400">
          <span>Sort:</span>
          {(
            [
              { id: 'risk_score', label: 'Risk' },
              { id: 'not_after', label: 'Expiry' },
              { id: 'key_bits', label: 'Bits' },
              { id: 'subject', label: 'Subject' },
            ] as const
          ).map((s) => (
            <button
              key={s.id}
              type="button"
              onClick={() => toggleSort(s.id)}
              className={`flex items-center gap-1 rounded border px-2 py-1 text-[11px] transition ${
                sortField === s.id
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-300'
                  : 'border-slate-800 bg-slate-900 text-slate-400 hover:text-slate-200'
              }`}
            >
              <span>{s.label}</span>
              {sortField === s.id && <ArrowUpDown className="h-3 w-3" />}
            </button>
          ))}
        </div>
      </div>

      {/* Table */}
      <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 bg-slate-950/70 text-[11px] tracking-wider text-slate-400 uppercase">
              <tr>
                <th className="w-8 px-3 py-3" />
                <th className="px-3 py-3">Subject / Service</th>
                <th className="px-3 py-3">Key / Signature</th>
                <th className="px-3 py-3">Expires</th>
                <th className="px-3 py-3">Policy / PQC</th>
                <th className="px-3 py-3 text-right">Risk</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filtered.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-10 text-center text-slate-500">
                    No certificates match the current filter.
                  </td>
                </tr>
              ) : (
                filtered.map((cert) => {
                  const isOpen = expandedId === cert.id;
                  const days = daysUntil(cert.not_after);
                  return (
                    <React.Fragment key={cert.id}>
                      <tr
                        onClick={() => setExpandedId(isOpen ? null : cert.id)}
                        className="cursor-pointer transition hover:bg-slate-800/40"
                      >
                        <td className="px-3 py-3 text-slate-500">
                          {isOpen ? (
                            <ChevronDown className="h-4 w-4" />
                          ) : (
                            <ChevronRight className="h-4 w-4" />
                          )}
                        </td>
                        <td className="px-3 py-3">
                          <div className="font-mono font-medium text-slate-100">
                            {truncateMiddle(cert.subject, 48)}
                          </div>
                          <div className="mt-0.5 text-[11px] text-slate-400">
                            Service: <span className="font-mono text-slate-300">{cert.service_label || '—'}</span>
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono text-slate-300">
                          <div>
                            {cert.key_algorithm} ({cert.key_bits}b)
                          </div>
                          <div className="text-[11px] text-slate-500">
                            {cert.signature_algorithm}
                          </div>
                        </td>
                        <td className="px-3 py-3 font-mono">
                          <div className="text-slate-300">
                            {cert.not_after.slice(0, 10)}
                          </div>
                          {days !== null && (
                            <div
                              className={`text-[11px] ${
                                days < 0
                                  ? 'text-rose-400'
                                  : days <= 30
                                    ? 'text-amber-400'
                                    : 'text-slate-500'
                              }`}
                            >
                              {days < 0 ? `expired ${Math.abs(days)}d ago` : `${days}d left`}
                            </div>
                          )}
                        </td>
                        <td className="px-3 py-3">
                          <div className="flex flex-wrap items-center gap-1.5">
                            {cert.compliant ? (
                              <span className="inline-flex items-center gap-1 rounded border border-emerald-500/30 bg-emerald-500/10 px-2 py-0.5 text-[11px] text-emerald-300">
                                <CheckCircle2 className="h-3 w-3" />
                                Compliant
                              </span>
                            ) : (
                              <span className="inline-flex items-center gap-1 rounded border border-rose-500/30 bg-rose-500/10 px-2 py-0.5 text-[11px] text-rose-300">
                                <ShieldAlert className="h-3 w-3" />
                                {cert.violations.length} violation{cert.violations.length === 1 ? '' : 's'}
                              </span>
                            )}
                            {cert.post_quantum && (
                              <span className="inline-flex items-center gap-1 rounded border border-violet-500/30 bg-violet-500/10 px-2 py-0.5 text-[11px] text-violet-300">
                                <Atom className="h-3 w-3" />
                                PQC
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="px-3 py-3 text-right">
                          <span
                            className={`inline-block rounded px-2 py-0.5 font-mono text-xs font-semibold ${riskBadgeClasses(
                              cert.risk_score,
                            )}`}
                          >
                            {cert.risk_score}
                          </span>
                        </td>
                      </tr>

                      {isOpen && (
                        <tr className="bg-slate-950/60">
                          <td colSpan={6} className="px-6 py-4">
                            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                              <div className="space-y-1.5 text-xs">
                                <div>
                                  <span className="text-slate-500">Full Subject: </span>
                                  <span className="font-mono text-slate-200">{cert.subject}</span>
                                </div>
                                <div>
                                  <span className="text-slate-500">Issuer: </span>
                                  <span className="font-mono text-slate-200">{cert.issuer}</span>
                                </div>
                                <div>
                                  <span className="text-slate-500">Validity: </span>
                                  <span className="font-mono text-slate-300">
                                    {formatDateTime(cert.not_before)} → {formatDateTime(cert.not_after)}
                                  </span>
                                </div>
                                <div>
                                  <span className="text-slate-500">Last Seen: </span>
                                  <span className="font-mono text-slate-300">
                                    {formatDateTime(cert.last_seen_at)}
                                  </span>
                                </div>
                              </div>
                              <div>
                                <div className="mb-1.5 text-[11px] font-semibold tracking-wider text-slate-400 uppercase">
                                  Policy Violations ({cert.violations.length})
                                </div>
                                {cert.violations.length === 0 ? (
                                  <div className="text-xs text-emerald-400">
                                    No policy violations detected.
                                  </div>
                                ) : (
                                  <ul className="space-y-1">
                                    {cert.violations.map((v, idx) => (
                                      <li
                                        key={idx}
                                        className="rounded border border-rose-500/20 bg-rose-500/10 px-2.5 py-1 font-mono text-[11px] text-rose-200"
                                      >
                                        {v}
                                      </li>
                                    ))}
                                  </ul>
                                )}
                              </div>
                            </div>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
