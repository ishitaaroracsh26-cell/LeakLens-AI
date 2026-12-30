import React, { useState } from 'react';
import { UploadCloud, FileText, Eraser, AlertCircle } from 'lucide-react';
import { api } from '../api/client';
import { HighlightedText } from '../components/HighlightedText';
import { PrivacyHeatmap } from '../components/PrivacyHeatmap';
import { RiskBadge } from '../components/RiskBadge';

export function DocumentScannerPage({ onSendToRedaction }) {
  const [file, setFile] = useState(null);
  const [dragOver, setDragOver] = useState(false);
  const [customKeywords, setCustomKeywords] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const handleFileSelect = (selected) => {
    if (!selected) return;
    setFile(selected);
    setError('');
    setResult(null);
  };

  const handleDrop = (e) => {
    e.preventDefault();
    setDragOver(false);
    const dropped = e.dataTransfer.files?.[0];
    if (dropped) handleFileSelect(dropped);
  };

  const handleScan = async () => {
    if (!file) {
      setError('Please select a TXT, PDF, DOCX, or CSV file first.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await api.scanFile(file, { customKeywords });
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Document Scanner</h1>
        <p className="text-sm text-slate-400">
          Upload TXT, PDF, DOCX, or CSV documents. Files are parsed in-memory/temp and deleted immediately after scanning.
        </p>
      </div>

      <div className="glass-card rounded-2xl p-6 space-y-5">
        <div
          onDragOver={(e) => {
            e.preventDefault();
            setDragOver(true);
          }}
          onDragLeave={() => setDragOver(false)}
          onDrop={handleDrop}
          className={`border-2 border-dashed rounded-2xl p-10 text-center transition-all ${
            dragOver
              ? 'border-cyan-400 bg-cyan-500/10'
              : 'border-slate-700 hover:border-indigo-500/60 bg-[#0B1020]/60'
          }`}
        >
          <UploadCloud className="w-10 h-10 text-cyan-400 mx-auto mb-3" />
          <p className="text-sm text-slate-200 font-medium">
            Drag &amp; drop a document here, or{' '}
            <label className="text-cyan-400 hover:underline cursor-pointer">
              browse files
              <input
                type="file"
                accept=".txt,.pdf,.docx,.csv"
                className="hidden"
                onChange={(e) => handleFileSelect(e.target.files?.[0])}
              />
            </label>
          </p>
          <p className="text-xs text-slate-500 mt-1.5">
            Supported formats: TXT, PDF (PyMuPDF), DOCX, CSV • Max 10 MB
          </p>

          {file && (
            <div className="mt-4 inline-flex items-center gap-2 px-3.5 py-2 rounded-xl bg-indigo-500/15 border border-indigo-500/30 text-xs text-indigo-200">
              <FileText className="w-4 h-4 text-cyan-400" />
              <span>{file.name}</span>
              <span className="text-slate-400">({(file.size / 1024).toFixed(1)} KB)</span>
            </div>
          )}
        </div>

        <div className="flex flex-wrap items-end gap-4">
          <div className="flex-1 min-w-[240px]">
            <label className="block text-xs font-medium text-slate-400 mb-1.5">
              Custom Confidential Keywords (optional)
            </label>
            <input
              type="text"
              value={customKeywords}
              onChange={(e) => setCustomKeywords(e.target.value)}
              placeholder="e.g. INTERNAL AUDIT, PAYROLL"
              className="w-full rounded-xl bg-[#0B1020] border border-slate-700/80 focus:border-cyan-400 focus:outline-none px-3.5 py-2.5 text-sm text-slate-200"
            />
          </div>

          <button
            onClick={handleScan}
            disabled={loading || !file}
            className="px-6 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold text-sm shadow-lg shadow-indigo-600/25 transition"
          >
            {loading ? 'Extracting & Scanning...' : 'Scan Document'}
          </button>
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
          <div className="glass-card rounded-2xl p-6">
            <div className="flex flex-wrap items-center justify-between gap-4 mb-3">
              <div className="flex items-center gap-3">
                <RiskBadge level={result.risk_level} />
                <span className="text-lg font-bold text-white">
                  {result.source_name} — Score {result.risk_score}/100
                </span>
              </div>
              {result.extracted_text_preview && (
                <button
                  onClick={() =>
                    onSendToRedaction(result.extracted_text_preview, result.scan_id)
                  }
                  className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-300 text-xs font-semibold transition"
                >
                  <Eraser className="w-4 h-4" />
                  Redact Extracted Preview
                </button>
              )}
            </div>
            <p className="text-sm text-slate-300 mb-4">{result.risk_explanation}</p>

            {result.page_count && (
              <div className="mb-4 p-3 rounded-xl bg-[#0B1020] border border-slate-800 text-xs text-slate-300 flex flex-wrap gap-4">
                <span>
                  <strong>Total PDF Pages:</strong> {result.page_count}
                </span>
                <span>
                  <strong>Pages with Detections:</strong>{' '}
                  {result.pages_with_detections?.length
                    ? result.pages_with_detections.join(', ')
                    : 'None'}
                </span>
              </div>
            )}

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              {Object.entries(result.entity_categories).map(([cat, count]) => (
                <div
                  key={cat}
                  className="p-3 rounded-xl bg-[#0B1020] border border-slate-800 text-xs"
                >
                  <div className="text-slate-400">{cat}</div>
                  <div className="text-lg font-bold text-cyan-300 mt-0.5">{count}</div>
                </div>
              ))}
            </div>
          </div>

          {result.extracted_text_preview && (
            <div className="glass-card rounded-2xl p-6">
              <h2 className="text-base font-semibold text-white mb-3">
                Extracted Document Preview (Highlighted)
              </h2>
              <div className="p-4 rounded-xl bg-[#0B1020] border border-slate-800 max-h-80 overflow-y-auto">
                <HighlightedText
                  text={result.extracted_text_preview}
                  entities={result.entities.filter(
                    (e) => e.end <= result.extracted_text_preview.length
                  )}
                />
              </div>
            </div>
          )}

          <PrivacyHeatmap sections={result.section_heatmap} entities={result.entities} />
        </div>
      )}
    </div>
  );
}
