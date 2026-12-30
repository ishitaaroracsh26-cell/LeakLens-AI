import React, { useEffect, useState } from 'react';
import { Download, FileBarChart2, RefreshCw, Search, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';

export function ReportsPage() {
  const [history, setHistory] = useState([]);
  const [riskFilter, setRiskFilter] = useState('');
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadHistory = async () => {
    setLoading(true);
    setError('');
    try {
      const items = await api.scanHistory(50, riskFilter, searchQuery);
      setHistory(items);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHistory();
  }, [riskFilter]);

  const handleDeleteOne = async (scanId) => {
    try {
      await api.deleteScan(scanId);
      setHistory((prev) => prev.filter((item) => item.scan_id !== scanId));
    } catch (err) {
      setError(err.message);
    }
  };

  const handleClearAll = async () => {
    try {
      await api.clearHistory();
      setHistory([]);
    } catch (err) {
      setError(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Scan Reports &amp; Audit History</h1>
          <p className="text-sm text-slate-400">
            Download privacy-safe PDF, JSON, or CSV compliance reports (raw sensitive text is omitted).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              onKeyDown={(e) => e.key === 'Enter' && loadHistory()}
              placeholder="Search source or ID..."
              className="rounded-xl bg-[#151D30] border border-slate-700 pl-9 pr-3 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-400"
            />
          </div>

          <select
            value={riskFilter}
            onChange={(e) => setRiskFilter(e.target.value)}
            className="rounded-xl bg-[#151D30] border border-slate-700 px-3.5 py-2 text-sm text-slate-200 focus:outline-none focus:border-cyan-400"
          >
            <option value="">All Risk Levels</option>
            <option value="LOW">LOW</option>
            <option value="MEDIUM">MEDIUM</option>
            <option value="HIGH">HIGH</option>
            <option value="CRITICAL">CRITICAL</option>
          </select>

          <button
            onClick={loadHistory}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm text-slate-200"
          >
            <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
            Refresh
          </button>

          {history.length > 0 && (
            <button
              onClick={handleClearAll}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-red-500/15 hover:bg-red-500/25 border border-red-500/40 text-xs font-semibold text-red-300"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear History
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
          {error}
        </div>
      )}

      <div className="glass-card rounded-2xl p-6">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 text-xs uppercase">
                <th className="py-3 pr-4">Scan Date</th>
                <th className="py-3 pr-4">Source</th>
                <th className="py-3 pr-4">Type</th>
                <th className="py-3 pr-4">Entities</th>
                <th className="py-3 pr-4">Score</th>
                <th className="py-3 pr-4">Risk</th>
                <th className="py-3 pr-4">Redaction</th>
                <th className="py-3 text-right">Download Report</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {history.length ? (
                history.map((item) => (
                  <tr key={item.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-3.5 pr-4 text-xs text-slate-300">
                      {new Date(item.created_at).toLocaleString()}
                    </td>
                    <td className="py-3.5 pr-4 font-medium text-slate-100">
                      {item.source_name}
                    </td>
                    <td className="py-3.5 pr-4 uppercase text-xs text-slate-400">
                      {item.scan_type}
                    </td>
                    <td className="py-3.5 pr-4 font-semibold text-cyan-300">
                      {item.entity_count}
                    </td>
                    <td className="py-3.5 pr-4 font-mono text-xs text-slate-200">
                      {item.risk_score}/100
                    </td>
                    <td className="py-3.5 pr-4">
                      <RiskBadge level={item.risk_level} />
                    </td>
                    <td className="py-3.5 pr-4 text-xs text-slate-400">
                      {item.redaction_status}
                    </td>
                    <td className="py-3.5 text-right">
                      <div className="inline-flex items-center gap-1.5">
                        {['pdf', 'json', 'csv'].map((fmt) => (
                          <a
                            key={fmt}
                            href={api.getReportUrl(item.scan_id, fmt)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-indigo-600/40 border border-slate-700 hover:border-indigo-400/50 text-xs font-semibold uppercase text-slate-200 transition"
                          >
                            <Download className="w-3 h-3" />
                            {fmt}
                          </a>
                        ))}
                        <button
                          onClick={() => handleDeleteOne(item.scan_id)}
                          title="Delete scan record"
                          className="p-1.5 rounded-lg bg-slate-800 hover:bg-red-500/25 border border-slate-700 text-slate-400 hover:text-red-300 transition"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500">
                    <FileBarChart2 className="w-8 h-8 mx-auto mb-2 opacity-40" />
                    No scan reports available yet.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
