import React, { useMemo, useState } from 'react';
import { Search } from 'lucide-react';
import { apiClient } from '../api/client';
import type { BlastRadiusResponse, TrustGraphResponse } from '../types';
import { truncateMiddle, humanize } from '../utils/format';

interface TrustBlastRadiusTabProps {
  trustGraph: TrustGraphResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

export const TrustBlastRadiusTab: React.FC<TrustBlastRadiusTabProps> = ({
  trustGraph,
  loading,
  onRefresh,
}) => {
  const [algorithmInput, setAlgorithmInput] = useState('RSA-2048');
  const [blastResult, setBlastResult] = useState<BlastRadiusResponse | null>(null);
  const [blastBusy, setBlastBusy] = useState(false);
  const [blastError, setBlastError] = useState<string | null>(null);
  const [edgeFilter, setEdgeFilter] = useState('');

  const knownAlgorithms = useMemo(() => {
    const set = new Set<string>(['RSA-2048', 'SHA-1', 'SHA256-RSA', 'ECDSA-P256']);
    if (trustGraph) {
      for (const c of trustGraph.certificates) {
        if (c.key_algorithm) set.add(c.key_algorithm);
        if (c.signature_algorithm) set.add(c.signature_algorithm);
      }
    }
    return Array.from(set).slice(0, 10);
  }, [trustGraph]);

  const runBlastRadius = async (algo: string) => {
    const target = algo.trim();
    if (!target) return;
    setAlgorithmInput(target);
    setBlastBusy(true);
    setBlastError(null);
    try {
      const resp = await apiClient.getBlastRadius(target);
      setBlastResult(resp);
    } catch (err) {
      setBlastError(err instanceof Error ? err.message : 'Blast radius query failed');
    } finally {
      setBlastBusy(false);
    }
  };

  const filteredEdges = useMemo(() => {
    if (!trustGraph) return [];
    const q = edgeFilter.trim().toLowerCase();
    if (!q) return trustGraph.edges;
    return trustGraph.edges.filter(
      (e) =>
        e.from_subject.toLowerCase().includes(q) ||
        e.to_subject.toLowerCase().includes(q) ||
        e.from_issuer.toLowerCase().includes(q) ||
        e.to_issuer.toLowerCase().includes(q) ||
        e.kind.toLowerCase().includes(q),
    );
  }, [trustGraph, edgeFilter]);

  return (
    <div className="space-y-10">
      {/* Blast Radius Analyzer */}
      <div className="border-t border-slate-700 pt-4">
        <div className="mb-3 flex items-center gap-2">
          <h3 className="text-sm font-semibold text-slate-100">
            Blast radius by algorithm
          </h3>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void runBlastRadius(algorithmInput);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <input
            type="text"
            value={algorithmInput}
            onChange={(e) => setAlgorithmInput(e.target.value)}
            placeholder="Algorithm name (e.g. RSA-2048, SHA-1, ECDSA)"
            className="min-w-[240px] flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          <button
            type="submit"
            disabled={blastBusy}
            className="rounded bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:opacity-50"
          >
            {blastBusy ? 'Analyzing...' : 'Analyze'}
          </button>
        </form>

        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-slate-500">In use:</span>
          {knownAlgorithms.map((algo) => (
            <button
              key={algo}
              type="button"
              onClick={() => void runBlastRadius(algo)}
              className="rounded border border-slate-700 bg-slate-950 px-2 py-0.5 font-mono text-xs text-slate-300 transition hover:border-cyan-500/50 hover:text-cyan-200"
            >
              {algo}
            </button>
          ))}
        </div>

        {blastError && (
          <div className="mt-3 rounded border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-200">
            {blastError}
          </div>
        )}

        {blastResult && (
          <div className="mt-4 rounded-lg border border-slate-800 bg-slate-950/60 p-3">
            <div className="mb-2 flex items-center justify-between text-xs">
              <span className="text-slate-300">
                Affected by{' '}
                <code className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-rose-300">
                  {blastResult.algorithm}
                </code>
              </span>
              <span className="font-mono font-semibold text-rose-300">
                {blastResult.impacts.length} impacted
              </span>
            </div>
            {blastResult.impacts.length === 0 ? (
              <div className="py-3 text-xs text-emerald-400">
                Zero certificates or services impacted by {blastResult.algorithm}.
              </div>
            ) : (
              <div className="grid grid-cols-1 gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {blastResult.impacts.map((imp) => (
                  <div
                    key={`${imp.kind}-${imp.id}`}
                    className="flex items-center gap-2 rounded border border-slate-800 bg-slate-900/80 px-3 py-2 text-xs"
                  >
                    <span className="shrink-0 text-slate-500">
                      {humanize(imp.kind)}
                    </span>
                    <span className="truncate font-mono text-slate-200" title={imp.label}>
                      {imp.label}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>

      {/* Trust Graph */}
      <div className="border-t border-slate-700 pt-4">
        <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-100">
              Trust graph
            </h3>
          </div>
          <div className="flex items-center gap-3 text-xs text-slate-400">
            {trustGraph && (
              <span className="font-mono">
                {trustGraph.certificates.length} certs · {trustGraph.services.length} services ·{' '}
                {trustGraph.edges.length} edges
              </span>
            )}
            <button
              type="button"
              onClick={onRefresh}
              className="text-cyan-400 hover:underline"
            >
              {loading ? 'Refreshing...' : 'Refresh'}
            </button>
          </div>
        </div>

        <div className="relative mb-3 max-w-sm">
          <Search className="pointer-events-none absolute top-2.5 left-3 h-3.5 w-3.5 text-slate-500" />
          <input
            type="text"
            value={edgeFilter}
            onChange={(e) => setEdgeFilter(e.target.value)}
            placeholder="Filter trust edges by subject, issuer, kind..."
            className="w-full rounded-lg border border-slate-700 bg-slate-950 py-1.5 pr-3 pl-8 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>

        {!trustGraph || filteredEdges.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 py-10 text-center text-xs text-slate-500">
            No trust graph edges found.
          </div>
        ) : (
          <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/50">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Relation</th>
                  <th className="px-4 py-2.5">From (Subject / Issuer)</th>
                  <th className="px-4 py-2.5">To (Subject / Issuer)</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredEdges.map((edge) => (
                  <tr key={edge.id} className="hover:bg-slate-800/30">
                    <td className="px-4 py-2.5">
                      <span className="inline-flex items-center gap-1 text-cyan-300">
                        {humanize(edge.kind)}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      <div className="text-slate-200" title={edge.from_subject}>
                        {truncateMiddle(edge.from_subject, 40)}
                      </div>
                      <div className="text-xs text-slate-500" title={edge.from_issuer}>
                        issuer: {truncateMiddle(edge.from_issuer, 36)}
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono">
                      <div className="text-cyan-200" title={edge.to_subject}>
                        {truncateMiddle(edge.to_subject, 40)}
                      </div>
                      <div className="text-xs text-slate-500" title={edge.to_issuer}>
                        issuer: {truncateMiddle(edge.to_issuer, 36)}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
