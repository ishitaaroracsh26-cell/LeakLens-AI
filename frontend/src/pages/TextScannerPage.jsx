import React, { useState } from 'react';
import { ScanText, Sparkles, Eraser, AlertCircle, CheckCircle2 } from 'lucide-react';
import { api } from '../api/client';
import { HighlightedText } from '../components/HighlightedText';
import { PrivacyHeatmap } from '../components/PrivacyHeatmap';
import { RiskBadge } from '../components/RiskBadge';

const SAMPLE_TEXT = `CONFIDENTIAL - INTERNAL USE ONLY
Incident Report prepared by Dr. Eleanor Vance (eleanor.vance@acme-security.com).
Affected host IP: 192.168.42.108 | Contact: +1-415-555-0192
Billing card ending alert: 4532-0155-8821-9012
Temp API token: sk-proj-exampleSecretKeyValue1234567890`;

export function TextScannerPage({ onSendToRedaction }) {
  const [text, setText] = useState('');
  const [customKeywords, setCustomKeywords] = useState('');
  const [threshold, setThreshold] = useState(0.4);
  const [runClassification, setRunClassification] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleScan = async () => {
    if (!text.trim()) {
      setError('Please enter or paste text to scan.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const keywords = customKeywords
        .split(',')
        .map((k) => k.trim())
        .filter(Boolean);
      const res = await api.scanText({
        text,
        custom_keywords: keywords,
        score_threshold: Number(threshold),
        run_classification: runClassification,
      });
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Text Scanner</h1>
          <p className="text-sm text-slate-400">
            Analyze text for PII, credentials, financial data, and confidential keywords.
          </p>
        </div>
        <button
          onClick={() => setText(SAMPLE_TEXT)}
          className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-cyan-300 transition"
        >
          Load Sample Text
        </button>
      </div>

      <div className="glass-card rounded-2xl p-6 space-y-4">
        <textarea
          rows={7}
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste text, logs, emails, or records here to scan for sensitive information..."
          className="w-full rounded-xl bg-[#0B1020] border border-slate-700/80 focus:border-cyan-400 focus:outline-none p-4 font-mono text-sm text-slate-100 placeholder:text-slate-600"
        />

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Custom Confidential Keywords (comma-separated)
            </label>
            <input
              type="text"
              value={customKeywords}
              onChange={(e) => setCustomKeywords(e.target.value)}
              placeholder="e.g. PROJECT TITAN, SALARY, M&A"
              className="w-full rounded-xl bg-[#0B1020] border border-slate-700/80 focus:border-cyan-400 focus:outline-none px-3.5 py-2 text-sm text-slate-200"
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Confidence Threshold: {Math.round(threshold * 100)}%
            </label>
            <input
              type="range"
              min="0.1"
              max="0.9"
              step="0.05"
              value={threshold}
              onChange={(e) => setThreshold(e.target.value)}
              className="w-full accent-cyan-400"
            />
          </div>

          <div className="flex items-center justify-between gap-3">
            <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={runClassification}
                onChange={(e) => setRunClassification(e.target.checked)}
                className="rounded border-slate-600 bg-slate-900 text-indigo-500"
              />
              HF Classifier (if configured)
            </label>

            <button
              onClick={handleScan}
              disabled={loading}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white font-semibold text-sm shadow-lg shadow-indigo-600/25 transition"
            >
              <ScanText className="w-4 h-4" />
              {loading ? 'Scanning...' : 'SCAN'}
            </button>
          </div>
        </div>

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0" />
            {error}
          </div>
        )}
      </div>

      {result && (
        <div className="space-y-6">
          {/* Risk Summary */}
          <div className="glass-card rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
              <div className="flex items-center gap-3">
                <RiskBadge level={result.risk_level} />
                <span className="text-lg font-bold text-white">
                  Risk Score: {result.risk_score} / 100
                </span>
                <span className="text-xs text-slate-400 font-mono">
                  ({result.entity_count} entities detected)
                </span>
              </div>

              <button
                onClick={() => onSendToRedaction(text, result.scan_id)}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-300 text-xs font-semibold transition"
              >
                <Eraser className="w-4 h-4" />
                Open in Redaction Studio
              </button>
            </div>

            <p className="text-sm text-slate-300 leading-relaxed mb-4">
              {result.risk_explanation}
            </p>

            {result.classification && (
              <div className="mb-4 p-3 rounded-xl bg-slate-900/70 border border-slate-700/70 text-xs text-slate-300 flex items-center gap-2">
                <Sparkles className="w-4 h-4 text-indigo-400 shrink-0" />
                {result.classification.configured && result.classification.label ? (
                  <span>
                    AI Classification: <strong>{result.classification.label}</strong> (
                    {Math.round((result.classification.confidence || 0) * 100)}%)
                  </span>
                ) : (
                  <span>{result.classification.message}</span>
                )}
              </div>
            )}

            <div className="space-y-1.5">
              <div className="text-xs font-semibold uppercase text-slate-400">
                Recommended Actions
              </div>
              {result.recommended_actions.map((act, idx) => (
                <div key={idx} className="flex items-start gap-2 text-xs text-slate-300">
                  <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 mt-0.5 shrink-0" />
                  <span>{act}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Highlighted Findings */}
          <div className="glass-card rounded-2xl p-6">
            <h2 className="text-base font-semibold text-white mb-3">Highlighted Findings</h2>
            <div className="p-4 rounded-xl bg-[#0B1020] border border-slate-800 max-h-80 overflow-y-auto">
              <HighlightedText text={text} entities={result.entities} />
            </div>
          </div>

          <PrivacyHeatmap sections={result.section_heatmap} entities={result.entities} />

          {/* Entity Table */}
          <div className="glass-card rounded-2xl p-6">
            <h2 className="text-base font-semibold text-white mb-3">Detected Entities Breakdown</h2>
            {result.entities.length ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-sm">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400 text-xs uppercase">
                      <th className="py-2.5 pr-4">Entity Type</th>
                      <th className="py-2.5 pr-4">Category</th>
                      <th className="py-2.5 pr-4">Matched Value</th>
                      <th className="py-2.5 pr-4">Confidence</th>
                      <th className="py-2.5">Positions</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/60">
                    {result.entities.map((ent, idx) => (
                      <tr key={idx} className="hover:bg-slate-800/30">
                        <td className="py-2.5 pr-4 font-mono text-xs text-cyan-300">
                          {ent.entity_type}
                        </td>
                        <td className="py-2.5 pr-4 text-xs text-slate-300">{ent.category}</td>
                        <td className="py-2.5 pr-4 font-mono text-xs text-amber-200">
                          {ent.text}
                        </td>
                        <td className="py-2.5 pr-4 text-xs text-emerald-400 font-semibold">
                          {Math.round(ent.score * 100)}%
                        </td>
                        <td className="py-2.5 text-xs text-slate-400 font-mono">
                          {ent.start}–{ent.end}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <p className="text-sm text-slate-400">No sensitive entities detected.</p>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
