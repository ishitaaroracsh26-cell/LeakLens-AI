import React, { useEffect, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Database,
  RefreshCw,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';

const RISK_COLORS = {
  LOW: '#22C55E',
  MEDIUM: '#F59E0B',
  HIGH: '#FB923C',
  CRITICAL: '#EF4444',
};

export function DashboardPage({ onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const loadAnalytics = async () => {
    setLoading(true);
    setError('');
    try {
      const res = await api.analytics();
      setData(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAnalytics();
  }, []);

  const riskChartData = data
    ? Object.entries(data.risk_distribution).map(([name, value]) => ({
        name,
        value,
        color: RISK_COLORS[name] || '#6366F1',
      }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Operations Dashboard</h1>
          <p className="text-sm text-slate-400">
            Real-time telemetry from SQLite scan metadata (raw sensitive content is never stored).
          </p>
        </div>
        <button
          onClick={loadAnalytics}
          disabled={loading}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm font-medium text-slate-200 transition"
        >
          <RefreshCw className={`w-4 h-4 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
          {error}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            Total Scans
            <Database className="w-4 h-4 text-indigo-400" />
          </div>
          <div className="text-3xl font-bold text-white mt-2">
            {loading ? '...' : data?.total_scans ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Text &amp; document inspections</div>
        </div>

        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            Sensitive Entities
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-3xl font-bold text-cyan-300 mt-2">
            {loading ? '...' : data?.total_entities_detected ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">Total PII &amp; secrets flagged</div>
        </div>

        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            High / Critical Scans
            <ShieldAlert className="w-4 h-4 text-red-400" />
          </div>
          <div className="text-3xl font-bold text-red-400 mt-2">
            {loading ? '...' : (data?.high_risk_scans ?? 0) + (data?.critical_risk_scans ?? 0)}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            {data?.critical_risk_scans ?? 0} Critical • {data?.high_risk_scans ?? 0} High
          </div>
        </div>

        <div className="glass-card rounded-2xl p-5">
          <div className="flex items-center justify-between text-slate-400 text-xs font-medium uppercase">
            Total Redactions
            <AlertTriangle className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-3xl font-bold text-emerald-300 mt-2">
            {loading ? '...' : data?.total_redactions ?? 0}
          </div>
          <div className="text-xs text-slate-500 mt-1">
            Avg Risk: {data?.average_risk_score ?? 0} / 100
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-2xl p-6">
          <h2 className="text-base font-semibold text-white mb-4">Risk Distribution</h2>
          {data?.total_scans ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={riskChartData}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={55}
                    outerRadius={88}
                    paddingAngle={4}
                    stroke="none"
                  >
                    {riskChartData.map((entry) => (
                      <Cell key={entry.name} fill={entry.color} />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#151D30',
                      borderColor: '#334155',
                      borderRadius: '10px',
                      color: '#F1F5F9',
                    }}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex flex-col items-center justify-center text-slate-500 text-sm">
              <p>No scans recorded yet.</p>
              <button
                onClick={() => onNavigate('text-scanner')}
                className="mt-3 text-cyan-400 hover:underline"
              >
                Run your first scan
              </button>
            </div>
          )}
          <div className="flex flex-wrap justify-center gap-4 mt-2">
            {riskChartData.map((item) => (
              <div key={item.name} className="flex items-center gap-1.5 text-xs text-slate-300">
                <span
                  className="w-2.5 h-2.5 rounded-full"
                  style={{ backgroundColor: item.color }}
                />
                {item.name}: {item.value}
              </div>
            ))}
          </div>
        </div>

        <div className="glass-card rounded-2xl p-6">
          <h2 className="text-base font-semibold text-white mb-4">Top Detected Entity Types</h2>
          {data?.top_entity_types?.length ? (
            <div className="h-64">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={data.top_entity_types} layout="vertical" margin={{ left: 30, right: 16 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
                  <XAxis type="number" allowDecimals={false} stroke="#94A3B8" fontSize={12} />
                  <YAxis
                    dataKey="name"
                    type="category"
                    stroke="#94A3B8"
                    fontSize={11}
                    width={165}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#151D30',
                      borderColor: '#334155',
                      borderRadius: '10px',
                      color: '#F1F5F9',
                    }}
                  />
                  <Bar dataKey="count" fill="#22D3EE" radius={[0, 6, 6, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <div className="h-64 flex items-center justify-center text-slate-500 text-sm">
              Entity breakdown will appear after scanning content.
            </div>
          )}
        </div>
      </div>

      {/* Recent Scan History */}
      <div className="glass-card rounded-2xl p-6">
        <div className="flex items-center justify-between mb-4">
          <h2 className="text-base font-semibold text-white">Recent Scan History</h2>
          <button
            onClick={() => onNavigate('reports')}
            className="text-xs font-medium text-cyan-400 hover:underline"
          >
            View all reports
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 text-xs uppercase">
                <th className="py-3 pr-4">Scan ID</th>
                <th className="py-3 pr-4">Source</th>
                <th className="py-3 pr-4">Type</th>
                <th className="py-3 pr-4">Entities</th>
                <th className="py-3 pr-4">Risk</th>
                <th className="py-3 pr-4">Status</th>
                <th className="py-3">Date</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/60">
              {data?.recent_scans?.length ? (
                data.recent_scans.map((s) => (
                  <tr key={s.scan_id} className="hover:bg-slate-800/30">
                    <td className="py-3 pr-4 font-mono text-xs text-slate-300">
                      {s.scan_id.slice(0, 8)}...
                    </td>
                    <td className="py-3 pr-4 text-slate-200">{s.source_name}</td>
                    <td className="py-3 pr-4 uppercase text-xs text-slate-400">{s.scan_type}</td>
                    <td className="py-3 pr-4 font-semibold text-cyan-300">{s.entity_count}</td>
                    <td className="py-3 pr-4">
                      <RiskBadge level={s.risk_level} />
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-400">{s.redaction_status}</td>
                    <td className="py-3 text-xs text-slate-400">
                      {new Date(s.created_at).toLocaleString()}
                    </td>
                  </tr>
                ))
              ) : (
                <tr>
                  <td colSpan={7} className="py-8 text-center text-slate-500">
                    No scans found yet.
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
