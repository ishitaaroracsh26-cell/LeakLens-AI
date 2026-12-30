import React, { useEffect, useRef, useState } from 'react';
import jsQR from 'jsqr';
import {
  QrCode,
  UploadCloud,
  Camera,
  CameraOff,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  AlertCircle,
  CheckCircle2,
  Send,
} from 'lucide-react';
import { api } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';

const VERDICT_BANNER = {
  NO_LOCAL_THREAT_INDICATORS: {
    bg: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300',
    icon: ShieldCheck,
    label: 'NO LOCAL THREAT INDICATORS (VERIFY DOMAIN BEFORE OPENING)',
  },
  SAFE: {
    bg: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300',
    icon: ShieldCheck,
    label: 'NO LOCAL THREAT INDICATORS',
  },
  SUSPICIOUS: {
    bg: 'bg-amber-500/15 border-amber-500/40 text-amber-300',
    icon: AlertTriangle,
    label: 'SUSPICIOUS QR CODE — VERIFY BEFORE OPENING',
  },
  LIKELY_FAKE: {
    bg: 'bg-red-500/20 border-red-500/50 text-red-300',
    icon: ShieldAlert,
    label: 'LIKELY FAKE / PHISHING QR (QUISHING RISK)',
  },
};

export function QRScannerPage() {
  const [tab, setTab] = useState('upload'); // 'upload' | 'camera' | 'payload' | 'generate'
  const [file, setFile] = useState(null);
  const [previewUrl, setPreviewUrl] = useState('');
  const [manualPayload, setManualPayload] = useState('');
  const [qrGenText, setQrGenText] = useState('');
  const [qrGenImageUrl, setQrGenImageUrl] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  // Camera state
  const [cameraActive, setCameraActive] = useState(false);
  const videoRef = useRef(null);
  const canvasRef = useRef(null);
  const streamRef = useRef(null);
  const rafRef = useRef(null);

  const stopCamera = () => {
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((t) => t.stop());
      streamRef.current = null;
    }
    setCameraActive(false);
  };

  useEffect(() => {
    return () => stopCamera();
  }, []);

  const handleFileChange = (selected) => {
    if (!selected) return;
    setFile(selected);
    setError('');
    setResult(null);
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl(URL.createObjectURL(selected));
  };

  const handleScanImage = async () => {
    if (!file) {
      setError('Please select a QR code image (PNG, JPG, WEBP, or BMP).');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await api.scanQrImage(file);
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const handleScanPayload = async (payloadText, sourceName = 'Manual QR Payload') => {
    if (!payloadText.trim()) {
      setError('Please enter a decoded QR payload to inspect.');
      return;
    }
    setLoading(true);
    setError('');
    try {
      const res = await api.scanQrPayload(payloadText.trim(), sourceName);
      setResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const startCamera = async () => {
    setError('');
    setResult(null);
    try {
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: 'environment' },
      });
      streamRef.current = stream;
      setCameraActive(true);
      if (videoRef.current) {
        videoRef.current.srcObject = stream;
        await videoRef.current.play();
      }
      const tick = () => {
        const video = videoRef.current;
        const canvas = canvasRef.current;
        if (video && canvas && video.readyState === video.HAVE_ENOUGH_DATA) {
          canvas.width = video.videoWidth;
          canvas.height = video.videoHeight;
          const ctx = canvas.getContext('2d');
          ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
          const imgData = ctx.getImageData(0, 0, canvas.width, canvas.height);
          const code = jsQR(imgData.data, imgData.width, imgData.height);
          if (code && code.data) {
            stopCamera();
            handleScanPayload(code.data, 'Live Camera QR Scan');
            return;
          }
        }
        rafRef.current = requestAnimationFrame(tick);
      };
      rafRef.current = requestAnimationFrame(tick);
    } catch {
      setError('Unable to access camera. Check browser permissions or upload a QR image instead.');
      stopCamera();
    }
  };

  const banner = result ? VERDICT_BANNER[result.verdict] || VERDICT_BANNER.SUSPICIOUS : null;
  const BannerIcon = banner?.icon || ShieldCheck;

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">QR Code &amp; Fake QR Detector</h1>
          <p className="text-sm text-slate-400">
            Decode QR images or live camera feeds to detect phishing (quishing), brand impersonation, fake UPI scams, and embedded PII.
          </p>
        </div>

        <div className="inline-flex flex-wrap rounded-xl bg-[#151D30] p-1 border border-slate-700/80">
          {[
            { id: 'upload', label: 'Upload QR Image', icon: UploadCloud },
            { id: 'camera', label: 'Live Camera', icon: Camera },
            { id: 'payload', label: 'Inspect Payload', icon: QrCode },
            { id: 'generate', label: 'Generate Sanitized QR', icon: QrCode },
          ].map((t) => {
            const Icon = t.icon;
            return (
              <button
                key={t.id}
                onClick={() => {
                  if (t.id !== 'camera') stopCamera();
                  setTab(t.id);
                  setError('');
                }}
                className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition ${
                  tab === t.id
                    ? 'bg-indigo-600 text-white shadow'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {t.label}
              </button>
            );
          })}
        </div>
      </div>

      {/* Input Card */}
      <div className="glass-card rounded-2xl p-6 space-y-4">
        {tab === 'upload' && (
          <div className="space-y-4">
            <div className="border-2 border-dashed border-slate-700 hover:border-cyan-400/60 rounded-2xl p-8 text-center bg-[#0B1020]/60 transition">
              <QrCode className="w-10 h-10 text-cyan-400 mx-auto mb-3" />
              <p className="text-sm text-slate-200 font-medium">
                Upload a QR code image (PNG, JPG, WEBP, BMP) —{' '}
                <label className="text-cyan-400 hover:underline cursor-pointer">
                  browse file
                  <input
                    type="file"
                    accept=".png,.jpg,.jpeg,.webp,.bmp"
                    className="hidden"
                    onChange={(e) => handleFileChange(e.target.files?.[0])}
                  />
                </label>
              </p>

              {previewUrl && (
                <div className="mt-4 flex flex-col items-center gap-2">
                  <img
                    src={previewUrl}
                    alt="QR Preview"
                    className="w-36 h-36 object-contain rounded-xl border border-slate-700 bg-white p-2"
                  />
                  <span className="text-xs text-slate-400">{file?.name}</span>
                </div>
              )}
            </div>

            <button
              onClick={handleScanImage}
              disabled={loading || !file}
              className="px-6 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold text-sm shadow-lg shadow-indigo-600/25 transition"
            >
              {loading ? 'Decoding & Analyzing...' : 'Decode & Detect Fake QR'}
            </button>
          </div>
        )}

        {tab === 'camera' && (
          <div className="space-y-4">
            <div className="flex items-center gap-3">
              {!cameraActive ? (
                <button
                  onClick={startCamera}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold"
                >
                  <Camera className="w-4 h-4" />
                  Start Camera Scanner
                </button>
              ) : (
                <button
                  onClick={stopCamera}
                  className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-red-600 hover:bg-red-500 text-white text-sm font-semibold"
                >
                  <CameraOff className="w-4 h-4" />
                  Stop Camera
                </button>
              )}
              <span className="text-xs text-slate-400">
                Point your camera at a QR code — it will auto-decode and inspect without opening the link.
              </span>
            </div>

            <div className="relative rounded-xl overflow-hidden bg-[#0B1020] border border-slate-800 max-w-md">
              <video ref={videoRef} className="w-full h-64 object-cover" muted playsInline />
              <canvas ref={canvasRef} className="hidden" />
            </div>
          </div>
        )}

        {tab === 'payload' && (
          <div className="space-y-4">
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() =>
                  setManualPayload('https://paypal-verify-login.xyz/account/update?user=alice@example.com')
                }
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-red-300 border border-slate-700"
              >
                Load Fake Phishing QR Sample
              </button>
              <button
                onClick={() =>
                  setManualPayload('upi://pay?pa=refund-desk@okaxis&am=9500&tn=KYC%20Refund%20Claim')
                }
                className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-amber-300 border border-slate-700"
              >
                Load Fake UPI Scam Sample
              </button>
            </div>

            <textarea
              rows={3}
              value={manualPayload}
              onChange={(e) => setManualPayload(e.target.value)}
              placeholder="Paste a decoded QR URL, UPI string, or Wi-Fi payload to inspect..."
              className="w-full rounded-xl bg-[#0B1020] border border-slate-700 focus:border-cyan-400 focus:outline-none p-3.5 font-mono text-sm text-slate-100"
            />
            <button
              onClick={() => handleScanPayload(manualPayload)}
              disabled={loading}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white text-sm font-semibold"
            >
              <Send className="w-4 h-4" />
              {loading ? 'Analyzing...' : 'Analyze QR Payload'}
            </button>
          </div>
        )}

        {tab === 'generate' && (
          <div className="space-y-4">
            <p className="text-xs text-slate-400">
              Generate a QR code from already-sanitized text using Python <code className="text-cyan-300">qrcode</code>.
            </p>
            <textarea
              rows={3}
              value={qrGenText}
              onChange={(e) => setQrGenText(e.target.value)}
              placeholder="Paste sanitized text (e.g. Contact [REDACTED] at Support Desk)..."
              className="w-full rounded-xl bg-[#0B1020] border border-slate-700 focus:border-cyan-400 focus:outline-none p-3.5 font-mono text-sm text-slate-100"
            />
            <button
              onClick={async () => {
                if (!qrGenText.trim()) return;
                setError('');
                try {
                  const blob = await api.generateQrBlob(qrGenText.trim());
                  if (qrGenImageUrl) URL.revokeObjectURL(qrGenImageUrl);
                  setQrGenImageUrl(URL.createObjectURL(blob));
                } catch (err) {
                  setError(err.message);
                }
              }}
              className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white text-sm font-semibold"
            >
              <QrCode className="w-4 h-4" />
              Generate QR Code
            </button>

            {qrGenImageUrl && (
              <div className="pt-2 flex flex-col items-start gap-2">
                <img
                  src={qrGenImageUrl}
                  alt="Generated Sanitized QR"
                  className="w-44 h-44 rounded-xl bg-white p-2 border border-slate-700"
                />
                <a
                  href={qrGenImageUrl}
                  download="leaklens-sanitized-qr.png"
                  className="text-xs text-cyan-400 hover:underline"
                >
                  Download QR PNG
                </a>
              </div>
            )}
          </div>
        )}

        {error && (
          <div className="flex items-center gap-2 p-3 rounded-xl bg-red-500/15 border border-red-500/40 text-red-300 text-sm">
            <AlertCircle className="w-4 h-4 shrink-0" />
            {error}
          </div>
        )}
      </div>

      {/* Results */}
      {result && banner && (
        <div className="space-y-6">
          <div className={`rounded-2xl p-5 border flex flex-wrap items-center justify-between gap-4 ${banner.bg}`}>
            <div className="flex items-center gap-3">
              <BannerIcon className="w-7 h-7 shrink-0" />
              <div>
                <div className="font-bold text-base tracking-wide">{banner.label}</div>
                <div className="text-xs opacity-90 mt-0.5">{result.risk_explanation}</div>
              </div>
            </div>
            <div className="flex items-center gap-3">
              <RiskBadge level={result.risk_level} />
              <span className="font-mono text-sm font-bold">{result.risk_score}/100</span>
            </div>
          </div>

          <div className="glass-card rounded-2xl p-6 space-y-3">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Decoded QR Payload</h2>
              <span className="px-2.5 py-0.5 rounded-full bg-indigo-500/20 border border-indigo-400/30 text-xs font-mono text-cyan-300">
                {result.payload_type}
              </span>
            </div>
            <div className="p-3.5 rounded-xl bg-[#0B1020] border border-slate-800 font-mono text-sm text-amber-200 break-all">
              {result.decoded_payload}
            </div>
          </div>

          {result.security_flags.length > 0 && (
            <div className="glass-card rounded-2xl p-6 space-y-3">
              <h2 className="text-base font-semibold text-white">
                Fake / Phishing Detection Signals ({result.security_flags.length})
              </h2>
              <div className="space-y-3">
                {result.security_flags.map((flag, idx) => (
                  <div
                    key={idx}
                    className="p-4 rounded-xl bg-[#0B1020] border border-slate-800 flex items-start justify-between gap-4"
                  >
                    <div>
                      <div className="font-semibold text-sm text-white">{flag.title}</div>
                      <p className="text-xs text-slate-400 mt-1">{flag.description}</p>
                    </div>
                    <RiskBadge level={flag.severity} />
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="glass-card rounded-2xl p-6 space-y-2">
            <h2 className="text-sm font-semibold uppercase text-slate-400">Recommended Actions</h2>
            {result.recommended_actions.map((act, idx) => (
              <div key={idx} className="flex items-start gap-2 text-sm text-slate-200">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                <span>{act}</span>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
