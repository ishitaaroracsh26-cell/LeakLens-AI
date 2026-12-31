import { browserFallback } from './browserFallback';

const API_BASE = import.meta.env.VITE_API_BASE_URL || '/api';

async function request(path, options = {}, fallbackFn = null) {
  try {
    const res = await fetch(`${API_BASE}${path}`, options);
    if (!res.ok) {
      // On static hosting (e.g. GitHub Pages), /api/* returns 404 or 405 Method Not Allowed
      if ((res.status === 404 || res.status === 405) && fallbackFn) {
        return await fallbackFn();
      }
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
    return await res.json();
  } catch (err) {
    if (fallbackFn && (err.name === 'TypeError' || err.message?.includes('Failed to fetch'))) {
      return await fallbackFn();
    }
    throw err;
  }
}

export const api = {
  health: () => request('/health', {}, () => browserFallback.health()),
  settingsStatus: () => request('/settings/status', {}, () => browserFallback.settingsStatus()),
  analytics: () => request('/analytics', {}, () => browserFallback.analytics()),
  scanHistory: (limit = 50, riskLevel = '', q = '') => {
    const params = new URLSearchParams({ limit: String(limit) });
    if (riskLevel) params.set('risk_level', riskLevel);
    if (q && q.trim()) params.set('q', q.trim());
    return request(`/scan/history?${params.toString()}`, {}, () =>
      browserFallback.scanHistory(limit, riskLevel, q)
    );
  },
  deleteScan: (scanId) =>
    request(`/scan/${scanId}`, { method: 'DELETE' }, () => browserFallback.deleteScan(scanId)),
  clearHistory: () =>
    request('/scan/history', { method: 'DELETE' }, () => browserFallback.clearHistory()),
  scanDetail: (scanId) => request(`/scan/${scanId}`),
  scanText: (payload) =>
    request(
      '/scan/text',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      () => browserFallback.scanText(payload)
    ),
  scanFile: (file, { customKeywords = '', scoreThreshold = 0.4, runClassification = false } = {}) => {
    const formData = new FormData();
    formData.append('file', file);
    formData.append('custom_keywords', customKeywords);
    formData.append('score_threshold', String(scoreThreshold));
    formData.append('run_classification', String(runClassification));
    return request(
      '/scan/file',
      {
        method: 'POST',
        body: formData,
      },
      () => browserFallback.scanFile(file, { customKeywords })
    );
  },
  redact: (payload) =>
    request(
      '/redact',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload),
      },
      () => browserFallback.redact(payload)
    ),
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
    }, async () => {
      // Decode QR image in browser via jsQR when static hosting has no Python backend
      const { default: jsQR } = await import('jsqr');
      const imgUrl = URL.createObjectURL(file);
      try {
        const img = await new Promise((resolve, reject) => {
          const el = new Image();
          el.onload = () => resolve(el);
          el.onerror = () => reject(new Error('Unable to read image file.'));
          el.src = imgUrl;
        });
        const canvas = document.createElement('canvas');
        canvas.width = img.width;
        canvas.height = img.height;
        const ctx = canvas.getContext('2d');
        ctx.drawImage(img, 0, 0);
        const imageData = ctx.getImageData(0, 0, canvas.width, canvas.height);
        const decoded = jsQR(imageData.data, imageData.width, imageData.height);
        if (!decoded || !decoded.data) {
          throw new Error('No readable QR code detected in the uploaded image.');
        }
        return browserFallback.scanQrPayload(decoded.data, file.name);
      } finally {
        URL.revokeObjectURL(imgUrl);
      }
    });
  },
  scanQrPayload: (payload, sourceName = 'QR Camera / Payload') =>
    request(
      '/scan/qr/payload',
      {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ payload, source_name: sourceName }),
      },
      () => browserFallback.scanQrPayload(payload, sourceName)
    ),
  generateQrBlob: async (text) => {
    const res = await fetch(`${API_BASE}/qr/generate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ text }),
    });
    if (!res.ok) throw new Error('QR generation requires the Python backend (run start.bat or Render).');
    return res.blob();
  },
  getReportUrl: (scanId, format = 'json') => `${API_BASE}/report/${scanId}?format=${format}`,
};
