const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

async function request(path, options = {}) {
  const res = await fetch(`${API_BASE}${path}`, options);
  if (!res.ok) {
    let message = `Request failed (${res.status})`;
    try {
      const err = await res.json();
      if (err?.detail) {
        message = typeof err.detail === 'string' ? err.detail : JSON.stringify(err.detail);
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(message);
  }
  return res.json();
}

export const api = {
  health: () => request('/health'),
  settingsStatus: () => request('/settings/status'),
  analytics: () => request('/analytics'),
  scanHistory: (limit = 50, riskLevel = '', q = '') => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (riskLevel) params.set('risk_level', riskLevel);
    if (q && q.trim()) params.set('q', q.trim());
    return request(`/scan/history?${params.toString()}`);
  },
  deleteScan: (scanId) => request(`/scan/${scanId}`, { method: 'DELETE' }),
  clearHistory: () => request('/scan/history', { method: 'DELETE' }),
  scanDetail: (scanId) => request(`/scan/${scanId}`),
  scanText: (payload) =>
    request('/scan/text', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  scanFile: (file, { customKeywords = '', scoreThreshold = 0.4, runClassification = false } = {}) => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('custom_keywords', customKeywords);
    formData.append('score_threshold', String(scoreThreshold));
    formData.append('run_classification', String(runClassification));
    return request('/scan/file', {
      method: 'POST',
      body: formData,
    });
  },
  redact: (payload) =>
    request('/redact', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    }),
  checkUrl: (url) =>
    request('/security/check-url', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url }),
    }),
  scanQrImage: (file) => {
    const formData = new FormData();
    formData.append('file', file);
    return request('/scan/qr/image', {
      method: 'POST',
      body: formData,
    });
  },
  scanQrPayload: (payload, sourceName = 'QR Camera / Payload') =>
    request('/scan/qr/payload', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ payload, source_name: sourceName }),
    }),
  generateQrBlob: async (text) => {
    const res = await fetch(`${API_BASE}/qr/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) throw new Error('Failed to generate QR code');
    return res.blob();
  },
  getReportUrl: (scanId, format = 'json') => `${API_BASE}/report/${scanId}?format=${format}`,
};
