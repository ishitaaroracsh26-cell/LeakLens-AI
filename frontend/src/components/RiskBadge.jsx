import React from 'react';

const RISK_STYLES = {
  LOW: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  MEDIUM: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  HIGH: 'bg-orange-500/15 text-orange-400 border-orange-500/30',
  CRITICAL: 'bg-red-500/15 text-red-400 border-red-500/40',
};

export function RiskBadge({ level }) {
  const normalized = (level || 'LOW').toUpperCase();
  const style = RISK_STYLES[normalized] || RISK_STYLES.LOW;
  return (
    <span
      className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-semibold border tracking-wide ${style}`}
    >
      {normalized}
    </span>
  );
}
