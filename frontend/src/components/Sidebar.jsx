import React from 'react';
import {
  Shield,
  LayoutDashboard,
  ScanText,
  FileSearch,
  Eraser,
  FileBarChart2,
  QrCode,
  Settings,
  Home,
} from 'lucide-react';

const NAV_ITEMS = [
  { id: 'landing', label: 'Overview', icon: Home },
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'text-scanner', label: 'Text Scanner', icon: ScanText },
  { id: 'document-scanner', label: 'Document Scanner', icon: FileSearch },
  { id: 'qr-scanner', label: 'QR & Fake Detector', icon: QrCode },
  { id: 'redaction', label: 'Redaction Studio', icon: Eraser },
  { id: 'reports', label: 'Reports', icon: FileBarChart2 },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export function Sidebar({ activePage, onNavigate, healthStatus }) {
  const isHealthy = healthStatus?.status === 'healthy';
  const isBrowserMode = healthStatus?.status === 'browser-mode';

  return (
    <aside className="w-64 shrink-0 border-r border-slate-800/80 bg-[#0D1326]/95 flex flex-col justify-between min-h-screen sticky top-0">
      <div>
        <div
          onClick={() => onNavigate('landing')}
          className="flex items-center gap-3 px-6 py-5 border-b border-slate-800/80 cursor-pointer group"
        >
          <div className="p-2 rounded-xl bg-indigo-500/20 border border-indigo-500/40 text-cyan-400 group-hover:scale-105 transition-transform">
            <Shield className="w-6 h-6" />
          </div>
          <div>
            <div className="font-bold text-lg tracking-tight text-white">
              LeakLens<span className="text-cyan-400">-AI</span>
            </div>
            <div className="text-[11px] text-slate-400 uppercase tracking-wider">
              Privacy SOC Platform
            </div>
          </div>
        </div>

        <nav className="p-4 space-y-1.5">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                onClick={() => onNavigate(item.id)}
                className={`w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-medium transition-all ${
                  active
                    ? 'bg-indigo-600/25 text-cyan-300 border border-indigo-500/40 shadow-sm shadow-indigo-500/10'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/50 border border-transparent'
                }`}
              >
                <Icon className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-slate-400'}`} />
                {item.label}
              </button>
            );
          })}
        </nav>
      </div>

      <div className="p-4 border-t border-slate-800/80">
        <div className="glass-card rounded-xl p-3.5 text-xs">
          <div className="flex items-center justify-between mb-1.5">
            <span className="text-slate-400 font-medium">Detection Engine</span>
            <span className="flex items-center gap-1.5 font-semibold">
              <span
                className={`w-2 h-2 rounded-full ${
                  isHealthy
                    ? 'bg-emerald-400 animate-pulse'
                    : isBrowserMode
                      ? 'bg-cyan-400 animate-pulse'
                      : 'bg-amber-400'
                }`}
              />
              <span
                className={
                  isHealthy
                    ? 'text-emerald-400'
                    : isBrowserMode
                      ? 'text-cyan-400'
                      : 'text-amber-400'
                }
              >
                {isHealthy ? 'ONLINE' : isBrowserMode ? 'BROWSER MODE' : 'CHECKING'}
              </span>
            </span>
          </div>
          <div className="text-slate-500 truncate">
            {healthStatus?.spacy_model || 'en_core_web_lg'} + Presidio
          </div>
        </div>
      </div>
    </aside>
  );
}
