import React, { useEffect, useState } from 'react';
import {
  Eraser,
  Download,
  Copy,
  Check,
  AlertCircle,
  ScanSearch,
  Upload,
  Undo2,
  Redo2,
  RotateCcw,
  CheckSquare,
  Square,
} from 'lucide-react';
import { api } from '../api/client';
import { HighlightedText } from '../components/HighlightedText';
import { RiskBadge } from '../components/RiskBadge';

export function RedactionStudioPage({ initialText = '', initialScanId = null }) {
  const [originalText, setOriginalText] = useState(initialText);
  const [scanId, setScanId] = useState(initialScanId);
  const [mode, setMode] = useState('replace');
  const [customKeywords, setCustomKeywords] = useState('');
  const [detectedEntities, setDetectedEntities] = useState([]);
  const [selectedIndices, setSelectedIndices] = useState([]);

  // History stack for Undo / Redo / Reset
  const [historyStack, setHistoryStack] = useState(['']);
  const [historyIndex, setHistoryIndex] = useState(0);
  const sanitizedText = historyStack[historyIndex] || '';

  const [redactedCount, setRedactedCount] = useState(0);
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);
  const [error, setError] = useState('');

  useEffect(() => {
    if (initialText) {
      setOriginalText(initialText);
      setDetectedEntities([]);
      setSelectedIndices([]);
    }
    if (initialScanId) setScanId(initialScanId);
  }, [initialText, initialScanId]);

  const pushSanitizedHistory = (newText) => {
    const nextStack = historyStack.slice(0, historyIndex + 1);
    nextStack.push(newText);
    setHistoryStack(nextStack);
    setHistoryIndex(nextStack.length - 1);
  };

  const handleScanEntities = async () => {
    if (!originalText.trim()) {
      setError('Enter text or upload a document first.');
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
        text: originalText,
        custom_keywords: keywords,
        score_threshold: 0.4,
      });
      setScanId(res.scan_id);
      setDetectedEntities(res.entities || []);
      setSelectedIndices((res.entities || []).map((_, idx) => idx));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleUploadFile = async (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    setLoading(true);
    setError('');
    try {
      const res = await api.scanFile(file, { customKeywords });
      const text = res.extracted_text_preview || '';
      setOriginalText(text);
      setScanId(res.scan_id);
      const previewEntities = (res.entities || []).filter((ent) => ent.end <= text.length);
      setDetectedEntities(previewEntities);
      setSelectedIndices(previewEntities.map((_, idx) => idx));
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const toggleEntity = (idx) => {
    setSelectedIndices((prev) =>
      prev.includes(idx) ? prev.filter((i) => i !== idx) : [...prev, idx]
    );
  };

  const handleRedact = async (redactAll = false) => {
    if (!originalText.trim()) {
      setError('Enter or paste text to redact.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const keywords = customKeywords
        .split(',')
        .map((k) => k.trim())
        .filter(Boolean);

      const payload = {
        text: originalText,
        mode,
        custom_keywords: keywords,
        scan_id: scanId,
      };

      if (!redactAll && detectedEntities.length > 0) {
        const chosen = selectedIndices.map((idx) => detectedEntities[idx]).filter(Boolean);
        if (!chosen.length) {
          setError('Select at least one entity or click Redact All.');
          setLoading(false);
          return;
        }
        payload.selected_spans = chosen.map((e) => ({
          start: e.start,
          end: e.end,
          entity_type: e.entity_type,
        }));
      }

      const res = await api.redact(payload);
      pushSanitizedHistory(res.sanitized_text);
      setRedactedCount(res.redacted_count);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleUndo = () => {
    if (historyIndex > 0) setHistoryIndex(historyIndex - 1);
  };

  const handleRedo = () => {
    if (historyIndex < historyStack.length - 1) setHistoryIndex(historyIndex + 1);
  };

  const handleReset = () => {
    setHistoryStack(['']);
    setHistoryIndex(0);
    setRedactedCount(0);
  };

  const handleCopy = async () => {
    if (!sanitizedText) return;
    await navigator.clipboard.writeText(sanitizedText);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const handleExportTxt = () => {
    if (!sanitizedText) return;
    const blob = new Blob([sanitizedText], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `leaklens-sanitized-${mode}.txt`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Intelligent Redaction Studio</h1>
          <p className="text-sm text-slate-400">
            Scan text or documents, select individual entities, and export Presidio-anonymized output.
          </p>
        </div>

        <label className="inline-flex items-center gap-2 px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-cyan-300 cursor-pointer transition">
          <Upload className="w-4 h-4" />
          Upload Document (TXT/PDF/DOCX/CSV)
          <input
            type="file"
            accept=".txt,.pdf,.docx,.csv"
            className="hidden"
            onChange={handleUploadFile}
          />
        </label>
      </div>

      {/* Controls */}
      <div className="glass-card rounded-2xl p-5 flex flex-wrap items-end gap-4">
        <div>
          <label className="block text-xs font-medium text-slate-400 mb-1.5">
            Redaction Mode
          </label>
          <div className="inline-flex rounded-xl bg-[#0B1020] p-1 border border-slate-700/80">
            {[
              { id: 'mask', label: 'Mask (****)' },
              { id: 'replace', label: '[REDACTED]' },
              { id: 'remove', label: 'Remove' },
            ].map((opt) => (
              <button
                key={opt.id}
                onClick={() => setMode(opt.id)}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition ${
                  mode === opt.id
                    ? 'bg-indigo-600 text-white shadow'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex-1 min-w-[200px]">
          <label className="block text-xs font-medium text-slate-400 mb-1.5">
            Custom Confidential Keywords
          </label>
          <input
            type="text"
            value={customKeywords}
            onChange={(e) => setCustomKeywords(e.target.value)}
            placeholder="e.g. PROJECT TITAN, SALARY"
            className="w-full rounded-xl bg-[#0B1020] border border-slate-700/80 focus:border-cyan-400 focus:outline-none px-3.5 py-2 text-sm text-slate-200"
          />
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={handleScanEntities}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition"
          >
            <ScanSearch className="w-4 h-4 text-cyan-400" />
            Scan &amp; Select
          </button>

          {detectedEntities.length > 0 && (
            <button
              onClick={() => handleRedact(false)}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-xl bg-cyan-600 hover:bg-cyan-500 text-white text-xs font-semibold transition"
            >
              <Eraser className="w-4 h-4" />
              Redact Selected ({selectedIndices.length})
            </button>
          )}

          <button
            onClick={() => handleRedact(true)}
            disabled={loading}
            className="inline-flex items-center gap-1.5 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-xs font-semibold shadow-lg shadow-indigo-600/25 transition"
          >
            <Eraser className="w-4 h-4" />
            {loading ? 'Processing...' : 'Redact All'}
          </button>
        </div>
      </div>

      {error && (
        <div className="flex items-center gap-2 p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
          <AlertCircle className="w-4 h-4 shrink-0" />
          {error}
        </div>
      )}

      {/* Selectable Entity List */}
      {detectedEntities.length > 0 && (
        <div className="glass-card rounded-2xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-white">
              Detected Entities ({detectedEntities.length}) — Choose Which to Redact
            </h2>
            <div className="flex items-center gap-2">
              <button
                onClick={() => setSelectedIndices(detectedEntities.map((_, i) => i))}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300"
              >
                <CheckSquare className="w-3.5 h-3.5" /> Select All
              </button>
              <button
                onClick={() => setSelectedIndices([])}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300"
              >
                <Square className="w-3.5 h-3.5" /> Deselect All
              </button>
            </div>
          </div>

          <div className="flex flex-wrap gap-2 max-h-40 overflow-y-auto">
            {detectedEntities.map((ent, idx) => {
              const checked = selectedIndices.includes(idx);
              return (
                <button
                  key={`${ent.start}-${ent.end}-${idx}`}
                  onClick={() => toggleEntity(idx)}
                  className={`flex items-center gap-2 px-3 py-1.5 rounded-xl border text-xs transition ${
                    checked
                      ? 'bg-indigo-600/25 border-indigo-400/60 text-white'
                      : 'bg-[#0B1020] border-slate-800 text-slate-400'
                  }`}
                >
                  <input type="checkbox" checked={checked} readOnly className="accent-cyan-400" />
                  <span className="font-mono text-cyan-300">{ent.entity_type}</span>
                  <span className="text-amber-200 font-mono">{ent.masked_text || ent.text}</span>
                  <RiskBadge level={ent.severity} />
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Side-by-side panels */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="glass-card rounded-2xl p-5 flex flex-col space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-white">Original Content</h2>
            <span className="text-xs text-slate-500">{originalText.length} chars</span>
          </div>
          <textarea
            rows={10}
            value={originalText}
            onChange={(e) => {
              setOriginalText(e.target.value);
              setDetectedEntities([]);
            }}
            placeholder="Paste text containing PII or secrets here..."
            className="w-full rounded-xl bg-[#0B1020] border border-slate-800 focus:border-cyan-400 focus:outline-none p-4 font-mono text-sm text-slate-200"
          />
          {detectedEntities.length > 0 && (
            <div className="p-3 rounded-xl bg-[#0B1020] border border-slate-800 max-h-44 overflow-y-auto">
              <div className="text-[11px] uppercase text-slate-400 mb-1.5">Highlighted Preview</div>
              <HighlightedText text={originalText} entities={detectedEntities} />
            </div>
          )}
        </div>

        <div className="glass-card rounded-2xl p-5 flex flex-col space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <h2 className="text-sm font-semibold text-white">Sanitized Output</h2>
              {sanitizedText && (
                <span className="px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400 text-[11px] font-semibold">
                  {redactedCount} redacted
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <button
                onClick={handleUndo}
                disabled={historyIndex === 0}
                title="Undo"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
              >
                <Undo2 className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleRedo}
                disabled={historyIndex >= historyStack.length - 1}
                title="Redo"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
              >
                <Redo2 className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleReset}
                disabled={!sanitizedText}
                title="Reset"
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-slate-200"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={handleCopy}
                disabled={!sanitizedText}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-xs text-slate-200"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                onClick={handleExportTxt}
                disabled={!sanitizedText}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-40 border border-cyan-500/30 text-xs text-cyan-300"
              >
                <Download className="w-3.5 h-3.5" />
                Download TXT
              </button>
            </div>
          </div>
          <textarea
            rows={14}
            readOnly
            value={sanitizedText}
            placeholder="Sanitized output will appear here..."
            className="flex-1 w-full rounded-xl bg-[#0B1020] border border-slate-800 p-4 font-mono text-sm text-emerald-200"
          />
        </div>
      </div>
    </div>
  );
}
