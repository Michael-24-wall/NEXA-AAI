import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { AudioLines, BookOpen, BrainCircuit, Gauge, HeartHandshake } from 'lucide-react';
import { api } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { Audience, MemoryOverview } from '../lib/types';
import { ChatThread } from '../components/ChatThread';
import { Panel, SectionTitle, cls } from '../components/ui';

export default function HumanInteraction() {
  const { audience, setAudience, interactionStyle, setInteractionStyle, sessionId } = useApp();
  const [memory, setMemory] = useState<MemoryOverview | null>(null);

  useEffect(() => {
    api.get<MemoryOverview>('/api/memory/overview').then(setMemory).catch(() => setMemory(null));
  }, [sessionId]);

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Human intelligence & interaction"
        title="Human Interaction"
        right={
          <div className="flex items-center gap-2">
            <span className="label hidden sm:inline">Depth</span>
            <div className="flex rounded-xl border border-white/[0.08] bg-navy-900/70 p-1" role="group" aria-label="Audience mode">
              {(['technical', 'plain'] as Audience[]).map((a) => (
                <button
                  key={a}
                  type="button"
                  onClick={() => setAudience(a)}
                  aria-pressed={audience === a}
                  className={cls('inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-[12px] font-medium transition', audience === a ? 'bg-electric-500/20 text-white shadow-[inset_0_0_0_1px_rgba(86,180,255,0.25)]' : 'text-ink-400 hover:text-ink-100')}
                >
                  {a === 'technical' ? <Gauge size={13} /> : <HeartHandshake size={13} />}
                  {a === 'technical' ? 'Technical' : 'Plain'}
                </button>
              ))}
            </div>
          </div>
        }
      />

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <Panel className="flex h-[calc(100vh-210px)] min-h-[560px] max-h-[860px] flex-col overflow-hidden">
          <div className="flex items-center gap-2.5 border-b border-white/[0.06] px-4 py-3 sm:px-5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg border border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><BrainCircuit size={16} /></div>
            <div>
              <div className="text-[13px] font-semibold text-white">Conversation with NEXA</div>
              <div className="text-[10.5px] text-ink-500">Session {sessionId.slice(-6)} · one shared brain</div>
            </div>
          </div>
          <ChatThread showVoice defaultTraceOpen className="min-h-0 flex-1" />
        </Panel>

        <div className="space-y-4">
          <Panel className="p-4">
            <div className="label text-gold-400/80">Communication style</div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {(['balanced', 'concise', 'mentor', 'friendly', 'formal'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setInteractionStyle(st)}
                  className={cls('chip capitalize transition', interactionStyle === st ? 'border-gold-500/45 bg-gold-500/[0.1] text-gold-200' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-100')}
                >
                  {st}
                </button>
              ))}
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              <Link to="/voice" className="btn-ghost btn-sm"><AudioLines size={13} /> Voice</Link>
              <Link to="/memory-identity" className="btn-ghost btn-sm"><BookOpen size={13} /> Memory</Link>
            </div>
          </Panel>

          <Panel className="p-4">
            <div className="label text-gold-400/80">Session context</div>
            <div className="mt-3 grid grid-cols-3 gap-2 text-center">
              {[
                { value: memory?.sessionArtifacts?.length ?? 0, label: 'artifacts', tone: 'text-electric-300' },
                { value: memory?.facts?.length ?? 0, label: 'facts', tone: 'text-gold-300' },
                { value: memory?.persistent?.savedReports ?? 0, label: 'reports', tone: 'text-ink-100' },
              ].map((s) => (
                <div key={s.label} className="rounded-xl border border-white/[0.05] bg-white/[0.02] px-2 py-2.5">
                  <div className={cls('font-mono text-[17px] font-semibold', s.tone)}>{s.value}</div>
                  <div className="mt-0.5 text-[9.5px] text-ink-500">{s.label}</div>
                </div>
              ))}
            </div>
            <p className="mt-2.5 text-[10.5px] leading-snug text-ink-500">Stored locally for this session only.</p>
          </Panel>
        </div>
      </div>
    </div>
  );
}
