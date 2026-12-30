import React from 'react';

const CATEGORY_COLORS = {
  'Contact & Identity': 'bg-cyan-500/20 text-cyan-200 border-cyan-400/50',
  Financial: 'bg-red-500/25 text-red-200 border-red-400/60',
  'Network & Technical': 'bg-indigo-500/25 text-indigo-200 border-indigo-400/50',
  'Government ID': 'bg-rose-500/25 text-rose-200 border-rose-400/60',
  'Secrets & Credentials': 'bg-red-600/30 text-red-100 border-red-400/70',
  'Confidential Keywords': 'bg-amber-500/25 text-amber-200 border-amber-400/60',
  'Location & Organization': 'bg-emerald-500/20 text-emerald-200 border-emerald-400/50',
};

export function HighlightedText({ text, entities = [] }) {
  if (!text) return null;
  if (!entities.length) {
    return (
      <pre className="whitespace-pre-wrap font-mono text-sm text-slate-200 leading-relaxed">
        {text}
      </pre>
    );
  }

  const sorted = [...entities].sort((a, b) => a.start - b.start);
  const parts = [];
  let cursor = 0;

  sorted.forEach((ent, idx) => {
    if (ent.start < cursor) return;
    if (ent.start > cursor) {
      parts.push(
        <span key={`plain-${idx}`} className="text-slate-200">
          {text.slice(cursor, ent.start)}
        </span>
      );
    }
    const colorClass =
      CATEGORY_COLORS[ent.category] || 'bg-indigo-500/25 text-indigo-200 border-indigo-400/50';
    parts.push(
      <mark
        key={`ent-${idx}`}
        title={`${ent.entity_type} (${Math.round(ent.score * 100)}% confidence)`}
        className={`inline-block px-1.5 py-0.5 mx-0.5 rounded border font-medium ${colorClass}`}
      >
        {text.slice(ent.start, ent.end)}
        <span className="ml-1.5 text-[10px] uppercase opacity-80 font-sans">
          {ent.entity_type}
        </span>
      </mark>
    );
    cursor = ent.end;
  });

  if (cursor < text.length) {
    parts.push(
      <span key="tail" className="text-slate-200">
        {text.slice(cursor)}
      </span>
    );
  }

  return (
    <div className="whitespace-pre-wrap font-mono text-sm leading-relaxed break-words">
      {parts}
    </div>
  );
}
