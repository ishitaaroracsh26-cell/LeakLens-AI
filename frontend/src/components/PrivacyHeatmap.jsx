import React, { useState } from 'react';
import { Flame, Info, Cpu, CheckCircle2 } from 'lucide-react';
import { RiskBadge } from './RiskBadge';

const HEAT_STYLE = {
  LOW: 'bg-emerald-500/10 border-emerald-500/30 hover:border-emerald-400 text-emerald-200',
  MEDIUM: 'bg-amber-500/15 border-amber-500/40 hover:border-amber-400 text-amber-200',
  HIGH: 'bg-orange-500/20 border-orange-500/50 hover:border-orange-400 text-orange-200',
  CRITICAL: 'bg-red-500/25 border-red-500/60 hover:border-red-400 text-red-200',
};

export function PrivacyHeatmap({ sections = [], entities = [] }) {
  const [selectedSection, setSelectedSection] = useState(null);
  const [selectedEntity, setSelectedEntity] = useState(null);

  if (!sections.length && !entities.length) return null;

  const sectionEntities = selectedSection
    ? entities.filter(
        (e) => !(e.end <= selectedSection.start || e.start >= selectedSection.end)
      )
    : [];

  return (
    <div className="glass-card rounded-2xl p-6 space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Flame className="w-5 h-5 text-orange-400" />
          <h2 className="text-base font-semibold text-white">
            Privacy Risk Heatmap &amp; Explainable AI
          </h2>
        </div>
        <span className="text-xs text-slate-400">
          Click any section or entity to inspect why it was flagged
        </span>
      </div>

      {/* Section Heatmap Grid */}
      {sections.length > 0 && (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
          {sections.map((sec) => {
            const isSelected = selectedSection?.section_index === sec.section_index;
            const style =
              sec.entity_count === 0
                ? 'bg-slate-900/60 border-slate-800 text-slate-400 hover:border-slate-700'
                : HEAT_STYLE[sec.max_severity] || HEAT_STYLE.LOW;

            return (
              <button
                key={sec.section_index}
                onClick={() => {
                  setSelectedSection(sec);
                  setSelectedEntity(null);
                }}
                className={`text-left p-3.5 rounded-xl border transition-all ${style} ${
                  isSelected ? 'ring-2 ring-cyan-400' : ''
                }`}
              >
                <div className="flex items-center justify-between gap-2 mb-1">
                  <span className="text-xs font-semibold">{sec.label}</span>
                  <RiskBadge level={sec.entity_count ? sec.max_severity : 'LOW'} />
                </div>
                <div className="text-xs opacity-85">
                  {sec.entity_count} sensitive item(s)
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Entities inside selected section */}
      {selectedSection && (
        <div className="p-4 rounded-xl bg-[#0B1020] border border-slate-800 space-y-3">
          <div className="text-xs font-semibold uppercase text-cyan-300">
            {selectedSection.label} — {sectionEntities.length} Detection(s)
          </div>
          {sectionEntities.length ? (
            <div className="flex flex-wrap gap-2">
              {sectionEntities.map((ent, idx) => (
                <button
                  key={idx}
                  onClick={() => setSelectedEntity(ent)}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-indigo-600/30 border border-slate-700 text-xs text-slate-200 flex items-center gap-2"
                >
                  <span className="font-mono text-cyan-300">{ent.entity_type}</span>
                  <span className="text-slate-400">({Math.round(ent.score * 100)}%)</span>
                </button>
              ))}
            </div>
          ) : (
            <p className="text-xs text-slate-500">No sensitive entities in this section.</p>
          )}
        </div>
      )}

      {/* Explainable AI Inspector */}
      {selectedEntity && (
        <div className="p-4 rounded-xl bg-indigo-950/30 border border-indigo-500/40 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-sm font-bold text-white">
              <Info className="w-4 h-4 text-cyan-400" />
              Explain Detection: {selectedEntity.entity_type}
            </div>
            <RiskBadge level={selectedEntity.severity} />
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
            <div className="text-slate-300">
              <span className="text-slate-400">Matched Preview:</span>{' '}
              <code className="text-amber-300 font-mono">{selectedEntity.masked_text || selectedEntity.text}</code>
            </div>
            <div className="text-slate-300 flex items-center gap-1.5">
              <Cpu className="w-3.5 h-3.5 text-indigo-400" />
              <span className="text-slate-400">Engine / Method:</span>{' '}
              <span>{selectedEntity.recognizer_name} ({selectedEntity.detection_method.toUpperCase()})</span>
            </div>
          </div>
          <p className="text-xs text-slate-200">
            <strong className="text-slate-400">Reason:</strong> {selectedEntity.explanation}
          </p>
          <div className="flex items-start gap-1.5 text-xs text-emerald-300">
            <CheckCircle2 className="w-3.5 h-3.5 mt-0.5 shrink-0" />
            <span>
              <strong>Recommended Action:</strong> {selectedEntity.recommended_action}
            </span>
          </div>
        </div>
      )}
    </div>
  );
}
