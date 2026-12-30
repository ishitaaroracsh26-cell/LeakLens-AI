import React from 'react';
import {
  ShieldCheck,
  ScanText,
  FileSearch,
  Eraser,
  Activity,
  Lock,
  ArrowRight,
  Sparkles,
} from 'lucide-react';

export function LandingPage({ onGetStarted, onNavigate }) {
  const features = [
    {
      icon: ScanText,
      title: 'AI-Powered Text Scanner',
      desc: 'Detect PII, credentials, financial patterns, and custom confidential keywords using Microsoft Presidio and spaCy en_core_web_lg.',
      action: () => onNavigate('text-scanner'),
    },
    {
      icon: FileSearch,
      title: 'Multi-Format Document Scanner',
      desc: 'Securely extract and inspect TXT, PDF, DOCX, and CSV files with immediate temporary file cleanup.',
      action: () => onNavigate('document-scanner'),
    },
    {
      icon: Eraser,
      title: 'Redaction Studio',
      desc: 'Mask sensitive strings, replace with [REDACTED], or strip entities completely with live side-by-side preview.',
      action: () => onNavigate('redaction'),
    },
    {
      icon: Activity,
      title: 'Explainable Risk Engine',
      desc: 'Deterministic 0–100 risk scoring (LOW to CRITICAL) with transparent rationale and actionable remediation steps.',
      action: () => onNavigate('dashboard'),
    },
    {
      icon: Lock,
      title: 'Zero Raw-Data Retention',
      desc: 'Scan history and downloadable PDF, JSON, and CSV reports omit raw sensitive content by default.',
      action: () => onNavigate('reports'),
    },
    {
      icon: Sparkles,
      title: 'Optional Cloud Security Modules',
      desc: 'Plug in Hugging Face classification, VirusTotal URL reputation, or Google Safe Browsing via environment keys.',
      action: () => onNavigate('settings'),
    },
  ];

  return (
    <div className="space-y-12 pb-12">
      {/* Hero */}
      <section className="glass-card rounded-3xl p-8 md:p-12 relative overflow-hidden">
        <div className="absolute -top-24 -right-24 w-72 h-72 bg-indigo-600/20 rounded-full blur-3xl pointer-events-none" />
        <div className="absolute -bottom-24 -left-24 w-72 h-72 bg-cyan-500/15 rounded-full blur-3xl pointer-events-none" />

        <div className="relative max-w-3xl space-y-6">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-indigo-500/15 border border-indigo-400/30 text-cyan-300 text-xs font-semibold tracking-wide uppercase">
            <ShieldCheck className="w-4 h-4" />
            AI-Powered Privacy &amp; DLP Platform
          </div>

          <h1 className="text-4xl md:text-5xl font-extrabold tracking-tight text-white leading-tight">
            Detect, Assess &amp; Redact{' '}
            <span className="bg-gradient-to-r from-indigo-400 via-cyan-300 to-emerald-300 bg-clip-text text-transparent">
              Sensitive Data Leaks
            </span>{' '}
            Before They Happen.
          </h1>

          <p className="text-slate-300 text-lg leading-relaxed">
            <strong>LeakLens-AI</strong> combines Microsoft Presidio, spaCy{' '}
            <code className="text-cyan-300 font-mono text-sm">en_core_web_lg</code>, and custom
            cybersecurity recognizers to uncover PII, API secrets, government IDs, and
            confidential disclosures across raw text and uploaded documents.
          </p>

          <div className="flex flex-wrap gap-4 pt-2">
            <button
              onClick={onGetStarted}
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold shadow-lg shadow-indigo-600/30 transition-all"
            >
              Get Started
              <ArrowRight className="w-4 h-4" />
            </button>
            <button
              onClick={() => onNavigate('text-scanner')}
              className="inline-flex items-center gap-2 px-6 py-3 rounded-xl bg-slate-800/80 hover:bg-slate-700/80 border border-slate-700 text-slate-200 font-semibold transition-all"
            >
              Launch Text Scanner
            </button>
          </div>
        </div>
      </section>

      {/* Feature Grid */}
      <section>
        <div className="mb-6">
          <h2 className="text-2xl font-bold text-white">Core Security Capabilities</h2>
          <p className="text-slate-400 text-sm mt-1">
            Built for security operations, compliance auditing, and privacy-first workflows.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-5">
          {features.map((f) => {
            const Icon = f.icon;
            return (
              <button
                key={f.title}
                onClick={f.action}
                className="text-left glass-card glass-card-hover rounded-2xl p-6 flex flex-col justify-between"
              >
                <div>
                  <div className="w-11 h-11 rounded-xl bg-indigo-500/15 border border-indigo-500/30 flex items-center justify-center text-cyan-400 mb-4">
                    <Icon className="w-5 h-5" />
                  </div>
                  <h3 className="text-lg font-semibold text-white mb-2">{f.title}</h3>
                  <p className="text-sm text-slate-400 leading-relaxed">{f.desc}</p>
                </div>
                <div className="mt-4 inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400">
                  Open module <ArrowRight className="w-3.5 h-3.5" />
                </div>
              </button>
            );
          })}
        </div>
      </section>
    </div>
  );
}
