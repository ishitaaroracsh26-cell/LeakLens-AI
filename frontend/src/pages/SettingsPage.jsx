import React, { useEffect, useState } from 'react';
import { Globe, Lock, ShieldCheck, CheckCircle2, XCircle } from 'lucide-react';
import { api } from '../api/client';

export function SettingsPage() {
  const [status, setStatus] = useState(null);
  const [urlInput, setUrlInput] = useState('');
  const [urlResult, setUrlResult] = useState(null);
  const [urlLoading, setUrlLoading] = useState(false);
  const [urlError, setUrlError] = useState('');

  useEffect(() => {
    api.settingsStatus().then(setStatus).catch(() => {});
  }, []);

  const handleCheckUrl = async () => {
    if (!urlInput.trim()) return;
    setUrlLoading(true);
    setUrlError('');
    setUrlResult(null);
    try {
      const res = await api.checkUrl(urlInput.trim());
      setUrlResult(res);
    } catch (err) {
      setUrlError(err.message);
    } finally {
      setUrlLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Platform Settings &amp; Integrations</h1>
        <p className="text-sm text-slate-400">
          Inspect environment-configured API integrations, detection parameters, and privacy defaults.
        </p>
      </div>

      {/* API Integrations Status */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
        {[
          {
            name: 'Hugging Face Classifier',
            configured: status?.integrations?.huggingface?.configured,
            detail: `Model: ${status?.integrations?.huggingface?.model || 'facebook/bart-large-mnli'}`,
          },
          {
            name: 'VirusTotal URL Check',
            configured: status?.integrations?.virustotal?.configured,
            detail: 'Authorized URL reputation lookup only',
          },
          {
            name: 'Google Safe Browsing',
            configured: status?.integrations?.google_safe_browsing?.configured,
            detail: 'Malicious & phishing URL verification',
          },
        ].map((item) => (
          <div key={item.name} className="glass-card rounded-2xl p-5 space-y-2">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white text-sm">{item.name}</span>
              {item.configured ? (
                <span className="inline-flex items-center gap-1 text-xs font-semibold text-emerald-400">
                  <CheckCircle2 className="w-4 h-4" /> Connected
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-xs font-semibold text-slate-400">
                  <XCircle className="w-4 h-4" /> Not Configured
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400">{item.detail}</p>
          </div>
        ))}
      </div>

      {/* Detection & Privacy Settings */}
      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="glass-card rounded-2xl p-6 space-y-3">
          <div className="flex items-center gap-2 text-cyan-300 font-semibold text-sm">
            <ShieldCheck className="w-4 h-4" />
            Detection Engine Configuration
          </div>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">spaCy NLP Model</span>
              <span className="font-mono text-slate-200">{status?.spacy_model || 'en_core_web_lg'}</span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Default Confidence Threshold</span>
              <span className="font-mono text-slate-200">{status?.default_score_threshold ?? 0.4}</span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-slate-400">Max Upload File Size</span>
              <span className="font-mono text-slate-200">{status?.max_upload_size_mb ?? 10} MB</span>
            </div>
          </div>
        </div>

        <div className="glass-card rounded-2xl p-6 space-y-3">
          <div className="flex items-center gap-2 text-emerald-400 font-semibold text-sm">
            <Lock className="w-4 h-4" />
            Privacy &amp; Security Controls
          </div>
          <div className="space-y-2 text-sm">
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">Store Raw Sensitive Content</span>
              <span className="font-mono text-emerald-400">
                {status?.store_raw_content ? 'ENABLED' : 'DISABLED (Safe Default)'}
              </span>
            </div>
            <div className="flex justify-between py-1.5 border-b border-slate-800">
              <span className="text-slate-400">API Rate Limit</span>
              <span className="font-mono text-slate-200">
                {status?.rate_limit_requests ?? 60} req / {status?.rate_limit_window_seconds ?? 60}s
              </span>
            </div>
            <div className="flex justify-between py-1.5">
              <span className="text-slate-400">Temp Upload Cleanup</span>
              <span className="font-mono text-emerald-400">IMMEDIATE UNLINK</span>
            </div>
          </div>
        </div>
      </div>

      {/* Optional Authorized URL Reputation Tool */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        <div className="flex items-center gap-2 text-white font-semibold text-base">
          <Globe className="w-4 h-4 text-cyan-400" />
          Optional URL Reputation Check (VirusTotal &amp; Safe Browsing)
        </div>
        <p className="text-xs text-slate-400">
          Only explicit URLs entered here are checked. Private text or documents are never submitted externally.
        </p>

        <div className="flex flex-wrap gap-3">
          <input
            type="url"
            value={urlInput}
            onChange={(e) => setUrlInput(e.target.value)}
            placeholder="https://example.com"
            className="flex-1 min-w-[260px] rounded-xl bg-[#0B1020] border border-slate-700 focus:border-cyan-400 focus:outline-none px-3.5 py-2 text-sm text-slate-200"
          />
          <button
            onClick={handleCheckUrl}
            disabled={urlLoading}
            className="px-5 py-2 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-sm font-semibold"
          >
            {urlLoading ? 'Checking...' : 'Check URL'}
          </button>
        </div>

        {urlError && <div className="text-xs text-red-400">{urlError}</div>}

        {urlResult && (
          <pre className="p-4 rounded-xl bg-[#0B1020] border border-slate-800 text-xs font-mono text-slate-300 overflow-x-auto">
            {JSON.stringify(urlResult, null, 2)}
          </pre>
        )}
      </div>
    </div>
  );
}
