// Real client-side fallback for static hosting (e.g. GitHub Pages) when no Python backend is connected.
// When the FastAPI backend is reachable (localhost or Render), client.js uses the full Presidio + spaCy backend.

const STORAGE_KEY = 'leaklens_local_scans_v1';

const PATTERNS = [
  { type: 'API_KEY_SECRET', category: 'Secrets & Credentials', severity: 'CRITICAL', weight: 40, regex: /\b(?:sk-[A-Za-z0-9_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z\-_]{35}|(?:Bearer\s+)?eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g, mask: true, reason: 'Matched an API key or bearer token secret pattern.' },
  { type: 'DB_CONNECTION_STRING', category: 'Secrets & Credentials', severity: 'CRITICAL', weight: 40, regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|mssql):\/\/[^\s'"<>]{8,}/g, mask: true, reason: 'Matched a database connection URI pattern.' },
  { type: 'PRIVATE_KEY', category: 'Secrets & Credentials', severity: 'CRITICAL', weight: 40, regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g, mask: true, reason: 'Matched a PEM/SSH private key header.' },
  { type: 'PASSWORD_SECRET', category: 'Secrets & Credentials', severity: 'CRITICAL', weight: 38, regex: /(?:password|passwd|pwd|secret_key|client_secret)\s*[:=]\s*['"]?[^\s'"]{6,}['"]?/gi, mask: true, reason: 'Matched a password or secret assignment pattern.' },
  { type: 'CREDIT_CARD', category: 'Financial', severity: 'CRITICAL', weight: 35, regex: /\b(?:\d[ -]*?){13,16}\b/g, mask: true, reason: 'Matched a payment card number pattern.' },
  { type: 'GOV_ID_SSN', category: 'Government ID Pattern', severity: 'CRITICAL', weight: 35, regex: /\b(?!000|666|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b/g, mask: true, reason: 'Matched a US SSN pattern (pattern-matched only).' },
  { type: 'GOV_ID_PAN', category: 'Government ID Pattern', severity: 'HIGH', weight: 35, regex: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g, mask: true, reason: 'Matched an Indian PAN-like pattern (not government-verified).' },
  { type: 'GOV_ID_AADHAAR', category: 'Government ID Pattern', severity: 'HIGH', weight: 35, regex: /\b[2-9]\d{3}[\s-]\d{4}[\s-]\d{4}\b/g, mask: true, reason: 'Matched an Aadhaar-like 12-digit pattern (not government-verified).' },
  { type: 'UPI_ID', category: 'Financial', severity: 'MEDIUM', weight: 25, regex: /\b[a-zA-Z0-9._-]{2,64}@(?:okaxis|okicici|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi|apl|sbi|hdfcbank|icici)\b/g, mask: false, reason: 'Matched an Indian UPI ID pattern.' },
  { type: 'IFSC_CODE', category: 'Financial', severity: 'MEDIUM', weight: 22, regex: /\b[A-Z]{4}0[A-Z0-9]{6}\b/g, mask: false, reason: 'Matched an Indian bank IFSC code pattern.' },
  { type: 'BANK_ACCOUNT_NUMBER', category: 'Financial', severity: 'HIGH', weight: 35, regex: /(?:account\s*(?:no|num|number|#)?\s*[:\-]?\s*)(\d{9,18})\b/gi, mask: true, reason: 'Matched a labeled bank account number pattern.' },
  { type: 'EMAIL_ADDRESS', category: 'Contact & Identity', severity: 'MEDIUM', weight: 15, regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, mask: false, reason: 'Matched a valid email address pattern.' },
  { type: 'INDIAN_MOBILE_NUMBER', category: 'Indian Identity & Contact', severity: 'MEDIUM', weight: 20, regex: /(?<!\d)(?:\+91[\s-]?|0)?[6-9]\d{9}\b/g, mask: false, reason: 'Matched an Indian mobile number pattern.' },
  { type: 'PHONE_NUMBER', category: 'Contact & Identity', severity: 'MEDIUM', weight: 20, regex: /(?:\+?\d{1,3}[\s-]?)?(?:\(\d{3}\)|\d{3})[\s-]\d{3}[\s-]\d{4}\b/g, mask: false, reason: 'Matched a telephone number pattern.' },
  { type: 'IP_ADDRESS', category: 'Network & Technical', severity: 'MEDIUM', weight: 15, regex: /\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b/g, mask: false, reason: 'Matched an IPv4 network address.' },
  { type: 'VEHICLE_REGISTRATION', category: 'Indian Identity & Contact', severity: 'MEDIUM', weight: 15, regex: /\b[A-Z]{2}[\s-]?\d{2}[\s-]?[A-Z]{1,3}[\s-]?\d{4}\b/g, mask: false, reason: 'Matched an Indian vehicle registration pattern.' },
  { type: 'CONFIDENTIAL_KEYWORD', category: 'Confidential Keywords', severity: 'HIGH', weight: 20, regex: /\b(?:CONFIDENTIAL|INTERNAL USE ONLY|INTERNAL ONLY|STRICTLY CONFIDENTIAL|PROPRIETARY|DO NOT DISTRIBUTE|TOP SECRET|CLASSIFIED|TRADE SECRET|NDA)\b/gi, mask: false, reason: 'Matched a confidential document marking.' },
];

function maskValue(val, shouldMask) {
  if (!shouldMask) return val;
  if (val.length <= 6) return '*'.repeat(val.length);
  return val.slice(0, 3) + '*'.repeat(Math.min(10, val.length - 5)) + val.slice(-2);
}

function loadScans() {
  try {
    return JSON.parse(localStorage.getItem(STORAGE_KEY) || '[]');
  } catch {
    return [];
  }
}

function saveScans(scans) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(scans.slice(0, 100)));
  } catch {
    // ignore storage quota errors
  }
}

function detectEntities(text, customKeywords = []) {
  const rawMatches = [];
  for (const p of PATTERNS) {
    const re = new RegExp(p.regex.source, p.regex.flags);
    let m;
    while ((m = re.exec(text)) !== null) {
      if (!m[0]) break;
      const val = m[0];
      const masked = maskValue(val, p.mask);
      rawMatches.push({
        entity_type: p.type,
        category: p.category,
        text: masked,
        masked_text: masked,
        _rawLength: val.length,
        start: m.index,
        end: m.index + val.length,
        score: 0.85,
        source: 'browser-pattern',
        detection_method: 'pattern',
        recognizer_name: 'BrowserPatternEngine',
        severity: p.severity,
        explanation: p.reason,
        recommended_action: 'Review and redact this item before sharing externally.',
        _weight: p.weight,
      });
    }
  }

  for (const kw of customKeywords) {
    const cleaned = kw.trim();
    if (!cleaned) continue;
    const escaped = cleaned.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const re = new RegExp(`\\b${escaped}\\b`, 'gi');
    let m;
    while ((m = re.exec(text)) !== null) {
      rawMatches.push({
        entity_type: 'CONFIDENTIAL_KEYWORD',
        category: 'Confidential Keywords',
        text: m[0],
        masked_text: m[0],
        start: m.index,
        end: m.index + m[0].length,
        score: 0.8,
        source: 'browser-pattern',
        detection_method: 'pattern',
        recognizer_name: 'CustomKeywordMatcher',
        severity: 'HIGH',
        explanation: 'Matched a custom confidential keyword.',
        recommended_action: 'Verify document classification and restrict distribution.',
        _weight: 20,
      });
    }
  }

  rawMatches.sort((a, b) => a.start - b.start || b.score - a.score);
  const entities = [];
  for (const ent of rawMatches) {
    if (entities.length && ent.start < entities[entities.length - 1].end) continue;
    entities.push(ent);
  }

  const categories = {};
  const types = {};
  for (const e of entities) {
    categories[e.category] = (categories[e.category] || 0) + 1;
    types[e.entity_type] = (types[e.entity_type] || 0) + 1;
  }
  return { entities, categories, types };
}

function scoreEntities(entities) {
  if (!entities.length) {
    return {
      risk_score: 0,
      risk_level: 'LOW',
      highest_risk_category: null,
      risk_explanation: 'No sensitive patterns were detected in the scanned content.',
      recommended_actions: ['No immediate redaction required.'],
    };
  }
  const byType = {};
  const catScores = {};
  for (const e of entities) {
    byType[e.entity_type] = (byType[e.entity_type] || 0) + 1;
    const w = e._weight || 15;
    catScores[e.category] = (catScores[e.category] || 0) + w * 0.85;
  }
  let score = Object.values(catScores).reduce((a, b) => a + b, 0);
  if (Object.keys(byType).length >= 3) score += 10;
  score = Math.round(Math.min(100, Math.max(0, score)) * 10) / 10;

  let risk_level = 'LOW';
  if (score >= 75) risk_level = 'CRITICAL';
  else if (score >= 50) risk_level = 'HIGH';
  else if (score >= 25) risk_level = 'MEDIUM';

  const highest_risk_category = Object.entries(catScores).sort((a, b) => b[1] - a[1])[0]?.[0] || null;
  return {
    risk_score: score,
    risk_level,
    highest_risk_category,
    risk_explanation: `Browser fallback engine detected ${entities.length} sensitive item(s) across ${Object.keys(byType).length} type(s). Connect FastAPI backend for full Presidio + spaCy NLP analysis.`,
    recommended_actions: [
      'Apply redaction in Redaction Studio before sharing.',
      'Rotate any exposed API keys, passwords, or database URIs.',
    ],
  };
}

function buildHeatmap(text, entities) {
  if (!text) return [];
  const lines = text.split('\n');
  const chunkSize = Math.max(1, Math.min(6, Math.floor(lines.length / 6) + 1));
  const sevRank = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };
  const sections = [];
  let cursor = 0;
  let secIdx = 1;
  for (let i = 0; i < lines.length; i += chunkSize) {
    const chunk = lines.slice(i, i + chunkSize).join('\n');
    const start = cursor;
    const end = cursor + chunk.length;
    cursor = end + 1;
    const secEnts = entities.filter((e) => !(e.end <= start || e.start >= end));
    let maxSev = 'LOW';
    const entity_types = {};
    for (const e of secEnts) {
      entity_types[e.entity_type] = (entity_types[e.entity_type] || 0) + 1;
      if ((sevRank[e.severity] || 1) > (sevRank[maxSev] || 1)) maxSev = e.severity;
    }
    sections.push({
      section_index: secIdx++,
      label: `Section ${secIdx - 1} (Lines ${i + 1}–${Math.min(i + chunkSize, lines.length)})`,
      start,
      end,
      entity_count: secEnts.length,
      max_severity: maxSev,
      entity_types,
    });
  }
  return sections;
}

export const browserFallback = {
  health: () => ({
    status: 'browser-mode',
    app_name: 'LeakLens-AI',
    spacy_model: 'Browser Pattern Engine (Static Host)',
    spacy_loaded: false,
    presidio_ready: false,
    database_ready: true,
    integrations: { huggingface: false, virustotal: false, google_safe_browsing: false },
  }),

  settingsStatus: () => ({
    app_name: 'LeakLens-AI',
    spacy_model: 'Browser Pattern Engine (connect Render/local FastAPI for en_core_web_lg)',
    default_score_threshold: 0.4,
    max_upload_size_mb: 10,
    rate_limit_requests: 60,
    rate_limit_window_seconds: 60,
    store_raw_content: false,
    integrations: {
      huggingface: { configured: false, model: 'facebook/bart-large-mnli' },
      virustotal: { configured: false },
      google_safe_browsing: { configured: false },
    },
  }),

  scanText: ({ text, custom_keywords = [] }) => {
    const { entities, categories, types } = detectEntities(text, custom_keywords);
    const risk = scoreEntities(entities);
    const record = {
      scan_id: crypto.randomUUID(),
      created_at: new Date().toISOString(),
      scan_type: 'text',
      source_name: 'Direct Text Input',
      content_length: text.length,
      entity_count: entities.length,
      entity_categories: categories,
      entity_types: types,
      ...risk,
      redaction_status: 'NOT_REDACTED',
      redaction_count: 0,
      status: 'COMPLETED',
    };
    const all = loadScans();
    all.unshift(record);
    saveScans(all);
    return {
      ...record,
      entities,
      is_heuristic_assessment: true,
      section_heatmap: buildHeatmap(text, entities),
      classification: null,
    };
  },

  scanFile: async (file, { customKeywords = '' } = {}) => {
    const ext = '.' + (file.name.split('.').pop() || '').toLowerCase();
    if (ext !== '.txt' && ext !== '.csv') {
      throw new Error('Static GitHub Pages mode supports TXT/CSV directly. Run local backend (start.bat) or Render for PDF/DOCX.');
    }
    const text = await file.text();
    const keywords = customKeywords.split(',').map((k) => k.trim()).filter(Boolean);
    const { entities, categories, types } = detectEntities(text, keywords);
    const risk = scoreEntities(entities);
    const record = {
      scan_id: crypto.randomUUID(),
      created_at: new Date().toISOString(),
      scan_type: 'file',
      source_name: file.name,
      content_length: text.length,
      entity_count: entities.length,
      entity_categories: categories,
      entity_types: types,
      ...risk,
      redaction_status: 'NOT_REDACTED',
      redaction_count: 0,
      status: 'COMPLETED',
    };
    const all = loadScans();
    all.unshift(record);
    saveScans(all);
    return {
      ...record,
      entities,
      is_heuristic_assessment: true,
      extracted_text_preview: text.slice(0, 4000),
      section_heatmap: buildHeatmap(text, entities),
    };
  },

  redact: ({ text, mode = 'replace', custom_keywords = [], selected_spans = null, scan_id = null }) => {
    let spans = selected_spans;
    if (!spans) {
      spans = detectEntities(text, custom_keywords).entities;
    }
    const sorted = [...spans].sort((a, b) => a.start - b.start);
    let out = '';
    let cursor = 0;
    let count = 0;
    const redactedTypes = {};
    for (const sp of sorted) {
      if (sp.start < cursor || sp.end > text.length || sp.start >= sp.end) continue;
      out += text.slice(cursor, sp.start);
      const raw = text.slice(sp.start, sp.end);
      if (mode === 'mask') out += '*'.repeat(Math.min(12, raw.length));
      else if (mode === 'remove') out += '';
      else out += '[REDACTED]';
      cursor = sp.end;
      count++;
      redactedTypes[sp.entity_type] = (redactedTypes[sp.entity_type] || 0) + 1;
    }
    out += text.slice(cursor);

    if (scan_id) {
      const all = loadScans();
      const idx = all.findIndex((s) => s.scan_id === scan_id);
      if (idx !== -1) {
        all[idx].redaction_status = `REDACTED_${mode.toUpperCase()}`;
        all[idx].redaction_count = (all[idx].redaction_count || 0) + count;
        saveScans(all);
      }
    }
    return { sanitized_text: out, mode, redacted_count: count, entity_types_redacted: redactedTypes, scan_id };
  },

  scanQrPayload: (payload, sourceName = 'QR Payload') => {
    const lower = payload.toLowerCase().trim();
    const flags = [];
    let score = 0;
    let payloadType = 'TEXT';
    if (/^https?:\/\//.test(lower)) payloadType = 'URL';
    else if (lower.startsWith('upi://')) payloadType = 'UPI_PAYMENT';
    else if (lower.startsWith('wifi:')) payloadType = 'WIFI';

    if (payloadType === 'URL') {
      if (lower.startsWith('http://')) {
        flags.push({ code: 'INSECURE_HTTP', severity: 'MEDIUM', title: 'Unencrypted HTTP Destination', description: 'Link uses HTTP instead of HTTPS.' });
        score += 20;
      }
      if (/\.(?:tk|ml|ga|cf|gq|xyz|top|click|zip|loan|work)\b/i.test(lower)) {
        flags.push({ code: 'RISKY_TLD', severity: 'MEDIUM', title: 'High-Risk / Frequently Abused TLD', description: 'Domain uses a TLD common in phishing.' });
        score += 25;
      }
      if (/(?:paypal|google|microsoft|apple|amazon|sbi|hdfc|icici|paytm)/i.test(lower) && !/^https:\/\/(?:www\.)?(?:paypal|google|microsoft|apple|amazon|paytm)\.com\b/i.test(lower)) {
        flags.push({ code: 'BRAND_IMPERSONATION', severity: 'CRITICAL', title: 'Potential Brand Impersonation', description: 'URL mentions a major brand on a non-official domain.' });
        score += 55;
      }
      if (/(?:login|verify|kyc|refund|claim|update-account)/i.test(lower)) {
        flags.push({ code: 'PHISHING_LURE_KEYWORDS', severity: 'MEDIUM', title: 'Phishing Lure Keywords', description: 'URL contains credential/urgency keywords.' });
        score += 20;
      }
    } else if (payloadType === 'UPI_PAYMENT' && /(?:refund|lottery|prize|kyc|claim)/i.test(lower)) {
      flags.push({ code: 'UPI_SCAM_NOTE', severity: 'CRITICAL', title: 'Suspicious UPI Scam Note', description: 'Scanning a QR sends money—it never receives refunds.' });
      score += 60;
    }

    const { entities } = detectEntities(payload);
    score = Math.min(100, score);
    const risk_level = score >= 70 ? 'CRITICAL' : score >= 50 ? 'HIGH' : score >= 20 ? 'MEDIUM' : 'LOW';
    const verdict = score >= 50 ? 'LIKELY_FAKE' : score >= 20 ? 'SUSPICIOUS' : 'NO_LOCAL_THREAT_INDICATORS';
    return {
      scan_id: crypto.randomUUID(),
      created_at: new Date().toISOString(),
      source_name: sourceName,
      decoded_payload: payload,
      payload_type: payloadType,
      verdict,
      risk_score: score,
      risk_level,
      risk_explanation: flags.length ? `Detected ${flags.length} QR risk indicator(s).` : 'No local phishing patterns matched. Always verify domains before opening.',
      security_flags: flags,
      recommended_actions: [verdict === 'LIKELY_FAKE' ? 'DO NOT open this link or authorize payment.' : 'Verify the destination domain before opening.'],
      entities,
      entity_count: entities.length,
    };
  },

  analytics: () => {
    const scans = loadScans();
    const total_scans = scans.length;
    const total_entities_detected = scans.reduce((s, r) => s + (r.entity_count || 0), 0);
    const high_risk_scans = scans.filter((r) => r.risk_level === 'HIGH').length;
    const critical_risk_scans = scans.filter((r) => r.risk_level === 'CRITICAL').length;
    const total_redactions = scans.reduce((s, r) => s + (r.redaction_count || 0), 0);
    const average_risk_score = total_scans ? Math.round((scans.reduce((s, r) => s + (r.risk_score || 0), 0) / total_scans) * 10) / 10 : 0;
    const risk_distribution = { LOW: 0, MEDIUM: 0, HIGH: 0, CRITICAL: 0 };
    const typeTotals = {};
    const catTotals = {};
    for (const r of scans) {
      if (risk_distribution[r.risk_level] !== undefined) risk_distribution[r.risk_level]++;
      for (const [k, v] of Object.entries(r.entity_types || {})) typeTotals[k] = (typeTotals[k] || 0) + v;
      for (const [k, v] of Object.entries(r.entity_categories || {})) catTotals[k] = (catTotals[k] || 0) + v;
    }
    return {
      total_scans,
      total_entities_detected,
      high_risk_scans,
      critical_risk_scans,
      total_redactions,
      average_risk_score,
      risk_distribution,
      top_entity_types: Object.entries(typeTotals).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count })),
      top_categories: Object.entries(catTotals).sort((a, b) => b[1] - a[1]).slice(0, 8).map(([name, count]) => ({ name, count })),
      recent_scans: scans.slice(0, 10),
    };
  },

  scanHistory: (limit = 50, riskLevel = '', q = '') => {
    let scans = loadScans();
    if (riskLevel) scans = scans.filter((s) => s.risk_level === riskLevel);
    if (q && q.trim()) {
      const needle = q.trim().toLowerCase();
      scans = scans.filter((s) => s.source_name.toLowerCase().includes(needle) || s.scan_id.toLowerCase().includes(needle));
    }
    return scans.slice(0, limit);
  },

  deleteScan: (scanId) => {
    saveScans(loadScans().filter((s) => s.scan_id !== scanId));
    return { scan_id: scanId, status: 'deleted' };
  },

  clearHistory: () => {
    saveScans([]);
    return { status: 'cleared' };
  },
};
