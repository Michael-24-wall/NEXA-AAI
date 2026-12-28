import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  AudioLines,
  Bot,
  BrainCircuit,
  CheckCircle2,
  CircleSlash,
  Clock3,
  Cpu,
  Database,
  FlaskConical,
  GraduationCap,
  Layers,
  Play,
  ShieldAlert,
  Sparkles,
  Terminal,
  UserRoundCog,
  Workflow,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { BrainResponse } from '../lib/types';
import { BrainVisual, type BrainNode } from '../components/BrainVisual';
import { Markdown } from '../components/Markdown';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, StatusPill, cls } from '../components/ui';

const NODE_TO_CAP: Record<string, string> = {
  code: 'code_analysis',
  lab: 'lab_assessment',
  network: 'network_audit',
  forensics: 'forensics',
  threat: 'threat_intel',
  incident: 'incident_response',
  reports: 'context_memory',
  humanoid: 'humanoid_embodiment',
  voice: 'voice_intelligence',
  human: 'explanation',
  memory: 'memory_identity',
  learning: 'learning_documents',
  research: 'research',
  knowledge: 'knowledge_retrieval',
};

const GROUP_ORDER = ['Core intelligence', 'Unified interaction', 'Cyber Intelligence Centre', 'Research & development', 'Future embodiment', 'Governance boundary'];

const TRACE_EXAMPLES = ['What can you do?', 'Compare SAST and DAST', 'What have you learned from my documents?', 'What do you remember in this session?', 'What is real and what is simulated?'];
const STAGE_DESCRIPTIONS = [
  { step: 1, key: 'understand', title: 'Understand the request', text: 'Parse the message, detect audience, extract indicators, pasted code, comparisons or references to prior analysis.' },
  { step: 2, key: 'capability', title: 'Identify the required capability', text: 'Route deterministically through the capability registry to a real engine, retrieval, or clarification.' },
  { step: 3, key: 'gather', title: 'Gather available evidence', text: 'Pull session artifacts, supplied inputs, local knowledge matches and tool availability. Absent evidence is noted.' },
  { step: 4, key: 'analyse', title: 'Analyse the evidence', text: 'Run the selected analysis engine or retrieve from the local knowledge base. No hidden generation step.' },
  { step: 5, key: 'check', title: 'Check findings', text: 'Validate file/line references, attribute sources, dedupe, document limitations and refuse ungrounded claims.' },
  { step: 6, key: 'explain', title: 'Explain the results', text: 'Compose deterministic, audience-adaptive explanations from tool output and retrieved excerpts.' },
  { step: 7, key: 'recommend', title: 'Recommend next steps', text: 'Suggest concrete, grounded next actions — and route consequential decisions to human approval.' },
];

function statusIcon(status: string) {
  if (status === 'completed') return <CheckCircle2 size={13} className="text-safe" />;
  if (status === 'limited') return <AlertTriangle size={13} className="text-warn" />;
  return <CircleSlash size={13} className="text-ink-500" />;
}

export default function NexaBrain() {
  const { dataVersion, toast, askNexa, bumpData } = useApp();
  const [caps, setCaps] = useState<any[]>([]);
  const [engines, setEngines] = useState<any>(null);
  const [health, setHealth] = useState<any>(null);
  const [meta, setMeta] = useState<any>(null);
  const [activeNode, setActiveNode] = useState<BrainNode | null>(null);
  const [traceInput, setTraceInput] = useState('What can I do?');
  const [traceResult, setTraceResult] = useState<BrainResponse | null>(null);
  const [tracing, setTracing] = useState(false);
  const [traceError, setTraceError] = useState<string | null>(null);
  const registryRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    api
      .get<any>('/api/capabilities')
      .then((d) => {
        setCaps(d.capabilities || []);
        setEngines(d.engines || null);
        setMeta(d);
      })
      .catch(() => toast('Could not load the capability registry.', 'error'));
    api.get<any>('/api/health').then(setHealth).catch(() => setHealth(null));
  }, [dataVersion, toast]);

  const activeCap = activeNode ? caps.find((c) => c.id === NODE_TO_CAP[activeNode.id]) : null;
  const groups = useMemo(() => {
    const map = new Map<string, any[]>();
    for (const c of caps) {
      if (!map.has(c.group)) map.set(c.group, []);
      map.get(c.group)!.push(c);
    }
    return GROUP_ORDER.filter((g) => map.has(g)).map((g) => ({ name: g, items: map.get(g)! }));
  }, [caps]);

  const onSelectNode = (node: BrainNode) => {
    setActiveNode(node);
    const capId = NODE_TO_CAP[node.id];
    // Let the info strip render before scrolling
    window.setTimeout(() => {
      const el = document.getElementById(`cap-${capId}`);
      if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
    }, 80);
  };

  const runTrace = async (text?: string) => {
    const message = (text ?? traceInput).trim();
    if (!message) {
      toast('Enter a request to trace.', 'error');
      return;
    }
    if (text) setTraceInput(text);
    setTracing(true);
    setTraceError(null);
    setTraceResult(null);
    try {
      const res = await api.post<BrainResponse>('/api/brain/chat', { message, audience: 'technical' });
      setTraceResult(res);
      window.setTimeout(() => document.getElementById('brain-trace-result')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      bumpData();
      toast(`Traced: intent "${res.intent}" → ${res.capability.name} (${res.elapsedMs} ms).`, 'success');
    } catch (e: any) {
      setTraceError(e?.message || 'Trace failed.');
      toast(e?.message || 'Trace failed.', 'error');
    } finally {
      setTracing(false);
    }
  };

  return (
    <div className="space-y-8">
      <SectionTitle
        eyebrow="The central intelligence architecture"
        title={<><span className="gold-text">NEXA Brain</span> · one evolving intelligence</>}
        subtitle="One coordinating intelligence for cybersecurity, voice, memory, learning, research, human interaction and the future embodiment vision — not a collection of disconnected bots. The brain understands a request, selects from registered capabilities, gathers evidence, runs real engines where they exist, checks findings and explains them through transparent stages."
        right={
          <span className="chip border-gold-500/25 bg-gold-500/[0.06] px-3 py-1.5 text-[10.5px] text-gold-300"><span className="h-1.5 w-1.5 rounded-full bg-gold-400" /> Deterministic orchestration · optional Groq for website evidence</span>
        }
      />

      {/* Hero + interactive brain */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.88fr)_minmax(0,1.12fr)]">
        <Panel className="flex flex-col p-6">
          <div className="label text-gold-400/90">Architecture</div>
          <h2 className="mt-2 text-balance text-[26px] font-semibold leading-tight tracking-tight text-white">One brain.<br /><span className="gold-text">Different functionalities.</span></h2>
          <p className="mt-3 text-[13px] leading-relaxed text-ink-300">
            Every workspace shares the same coordinator, session memory, evidence rules and explanation layer. The brain is deterministic software: an intent classifier, a capability registry, real local analysis engines, retrieval and templates — deliberately not a language model.
          </p>
          <div className="mt-5 space-y-2.5">
            {[
              { icon: Workflow, title: 'Context understanding', text: 'Classifies intent, extracts indicators/code/comparisons, reads audience and session artifacts.' },
              { icon: Layers, title: 'Capability registry', text: 'Every capability declares its implementation status and honesty note. No capability is claimed if not registered.' },
              { icon: Terminal, title: 'Tool orchestration', text: 'Real local engines run only when needed. The response lists every tool that actually ran.' },
              { icon: ShieldAlert, title: 'Evidence validation', text: 'Findings must carry file/line or source IDs. Missing evidence produces a clarification, not a guess.' },
              { icon: BrainCircuit, title: 'Explanation & memory', text: 'Deterministic templates adapt to technical or plain audiences; session artifacts and knowledge persist locally.' },
              { icon: Cpu, title: 'Human oversight', text: 'Consequential actions are never automated; incident recommendations require named human approval.' },
              { icon: Sparkles, title: 'One evolving surface', text: 'Voice console, memory & identity controls, Learning Lab and research share the same profile, style, evidence and session continuity. Humanoid Future is a labelled concept built on the same identity.' },
            ].map((x) => (
              <div key={x.title} className="flex gap-3">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-white/10 bg-white/[0.03] text-electric-300"><x.icon size={14} /></div>
                <div>
                  <div className="text-[12.5px] font-semibold text-ink-100">{x.title}</div>
                  <div className="text-[11.5px] leading-relaxed text-ink-400">{x.text}</div>
                </div>
              </div>
            ))}
          </div>
        </Panel>

        <Panel className="relative overflow-hidden p-4 sm:p-6">
          <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
          <div className="relative mb-2 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Capability map</div>
              <div className="mt-0.5 text-[12px] text-ink-400">Click a node to inspect the registered capability and jump to its honesty record.</div>
            </div>
            <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400"><Sparkles size={11} /> interactive</span>
          </div>
          <BrainVisual activeId={activeNode?.id || null} onSelect={onSelectNode} compact className="relative" />
          {activeCap ? (
            <div className="relative mt-2 rounded-xl border border-gold-500/25 bg-gold-500/[0.05] px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-[13px] font-semibold text-white">{activeCap.name}</span>
                <StatusPill status={activeCap.status} />
                <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">{activeCap.mode}</span>
              </div>
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-300">{activeCap.summary}</p>
              <p className="mt-1.5 text-[11px] leading-relaxed text-gold-200/90"><span className="font-semibold">Honesty note:</span> {activeCap.honesty}</p>
            </div>
          ) : (
            <div className="relative mt-2 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-navy-950/50 px-4 py-2.5 text-[11px] text-ink-400">
              <span>Select any gold or blue node to see what is actually implemented.</span>
              <button type="button" onClick={() => registryRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })} className="inline-flex items-center gap-1 text-electric-300 hover:text-electric-200">Capability registry <ArrowRight size={12} /></button>
            </div>
          )}
        </Panel>
      </div>

      {/* Trace a request */}
      <Panel className="p-5 sm:p-6">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
          <div>
            <div className="label text-gold-400/90">Live pipeline trace</div>
            <h3 className="mt-1 text-[17px] font-semibold tracking-tight text-white">Run a request through the seven stages</h3>
            <p className="mt-1 max-w-2xl text-[12px] leading-relaxed text-ink-400">This calls the exact same <span className="font-mono text-[11px] text-ink-200">/api/brain/chat</span> pipeline as Ask NEXA and the Human Interaction workspace. The trace below shows real stage details, the capability chosen, tools that actually executed and the evidence used.</p>
          </div>
          <span className="chip border-safe/25 bg-safe/[0.06] text-[10px] text-safe"><span className="h-1.5 w-1.5 rounded-full bg-safe" /> Groq optional · website evidence only</span>
        </div>
        <div className="flex flex-col gap-2.5 sm:flex-row">
          <input className="input flex-1" value={traceInput} onChange={(e) => setTraceInput(e.target.value)} maxLength={1000} placeholder="Ask NEXA something…" onKeyDown={(e) => { if (e.key === 'Enter') runTrace(); }} aria-label="Request to trace" />
          <button type="button" onClick={() => runTrace()} disabled={tracing || !traceInput.trim()} className="btn-primary shrink-0">{tracing ? <Spinner size={14} /> : <Play size={14} />}{tracing ? 'Tracing…' : 'Trace request'}</button>
        </div>
        <div className="mt-2.5 flex flex-wrap gap-1.5">
          <span className="label mr-1 self-center">Examples</span>
          {TRACE_EXAMPLES.map((ex) => (
            <button key={ex} type="button" onClick={() => runTrace(ex)} disabled={tracing} className="rounded-lg border border-white/10 bg-white/[0.025] px-2.5 py-1.5 text-[11px] text-ink-300 transition hover:border-electric-400/40 hover:text-white disabled:opacity-50">{ex}</button>
          ))}
        </div>
        {traceError && <p className="mt-3 text-[12px] text-danger">{traceError}</p>}

        {tracing && (
          <div className="mt-5 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {STAGE_DESCRIPTIONS.map((s) => (
              <div key={s.key} className="animate-fade-in rounded-xl border border-electric-400/15 bg-electric-500/[0.03] p-3">
                <div className="flex items-center gap-2 text-[11px] font-semibold text-ink-200"><Spinner size={12} className="text-electric-300" /> {s.step}. {s.title}</div>
                <div className="mt-1 text-[10.5px] leading-snug text-ink-500">{s.text}</div>
              </div>
            ))}
          </div>
        )}

        {traceResult && !tracing && (
          <div id="brain-trace-result" className="animate-fade-up mt-5 grid scroll-mt-24 gap-5 lg:grid-cols-[minmax(0,1.05fr)_minmax(0,0.95fr)]">
            <div>
              <div className="mb-2 flex flex-wrap items-center gap-2">
                <span className="chip border-electric-400/25 bg-electric-500/[0.08] text-[10.5px] text-electric-300">{traceResult.capability.name}</span>
                <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[10.5px] text-gold-300">intent: {traceResult.intent}</span>
                <span className="chip border-white/10 bg-white/[0.03] text-[10.5px] text-ink-400">{traceResult.elapsedMs} ms</span>
                <span className="chip border-white/10 bg-white/[0.03] text-[10.5px] text-ink-400">{traceResult.stages.length} stages</span>
              </div>
              <ol className="space-y-0 overflow-hidden rounded-xl border border-white/[0.07] bg-navy-950/50">
                {traceResult.stages.map((s, i) => (
                  <li key={s.key} className={cls('flex gap-3 px-3.5 py-3', i !== traceResult.stages.length - 1 && 'border-b border-white/[0.05]')}>
                    <div className="flex flex-col items-center">
                      <span className="mt-0.5">{statusIcon(s.status)}</span>
                      {i !== traceResult.stages.length - 1 && <span className="mt-1 w-px flex-1 bg-white/[0.07]" />}
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span className={cls('text-[12px] font-semibold', s.status === 'skipped' || s.status === 'not-needed' ? 'text-ink-400' : 'text-ink-100')}>{s.step}. {s.title}</span>
                        <span className={cls('text-[9.5px] uppercase tracking-wider', s.status === 'completed' ? 'text-safe/80' : s.status === 'limited' ? 'text-warn/80' : 'text-ink-500')}>{s.status.replace('-', ' ')}</span>
                      </div>
                      <p className="mt-1 text-[11.5px] leading-relaxed text-ink-300 break-anywhere">{s.detail}</p>
                    </div>
                  </li>
                ))}
              </ol>
            </div>
            <div className="space-y-3">
              <div>
                <div className="label mb-1.5">Tools actually executed</div>
                {traceResult.toolsUsed.length === 0 ? (
                  <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5 text-[11.5px] text-ink-400">No analysis tool was needed for this request. No tool is reported as run unless it really ran.</div>
                ) : (
                  <div className="space-y-2">
                    {traceResult.toolsUsed.map((t, i) => (
                      <div key={i} className="rounded-xl border border-safe/20 bg-safe/[0.04] px-3.5 py-2.5">
                        <div className="flex flex-wrap items-center gap-2 text-[11.5px]"><Terminal size={12} className="text-safe" /><span className="font-mono font-semibold text-ink-100">{t.name}</span><span className="text-[10px] text-ink-400">{t.engine}</span></div>
                        <div className="mt-1 text-[10.5px] leading-snug text-ink-400"><span className="text-ink-300">Input:</span> {t.inputSummary}</div>
                        <div className="text-[10.5px] leading-snug text-ink-400"><span className="text-ink-300">Output:</span> {t.outputSummary}</div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <div className="label mb-1.5">Grounding &amp; evidence used</div>
                {traceResult.grounding.length === 0 ? (
                  <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5 text-[11.5px] text-ink-400">No external evidence needed — answered from the capability registry / identity.</div>
                ) : (
                  <div className="space-y-1.5">
                    {traceResult.grounding.map((g, i) => (
                      <div key={i} className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-[11px]">
                        <div className="flex flex-wrap items-center gap-2"><span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{g.type}</span><span className="font-medium text-ink-100">{g.title || g.id}</span></div>
                        {g.detail && <div className="mt-0.5 leading-snug text-ink-400">{g.detail}</div>}
                      </div>
                    ))}
                  </div>
                )}
              </div>
              <div>
                <div className="label mb-1.5">Response preview <span className="normal-case tracking-normal text-ink-500">(same reply as chat)</span></div>
                <div className="max-h-[260px] overflow-y-auto rounded-xl border border-white/[0.07] bg-navy-950/60 p-3.5">
                  <Markdown content={traceResult.reply} />
                </div>
                {traceResult.confidenceNote && <p className="mt-1.5 text-[10.5px] italic text-ink-500">{traceResult.confidenceNote}</p>}
              </div>
              <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(traceInput)}><Sparkles size={13} /> Continue this in chat</button>
            </div>
          </div>
        )}

        {!traceResult && !tracing && (
          <div className="mt-5 grid gap-2 sm:grid-cols-2 lg:grid-cols-4">
            {STAGE_DESCRIPTIONS.map((s) => (
              <div key={s.key} className="rounded-xl border border-white/[0.06] bg-white/[0.015] p-3">
                <div className="flex items-center gap-2 text-[11px] font-semibold text-ink-200"><span className="font-mono text-gold-400/80">{s.step}</span>{s.title}</div>
                <div className="mt-1 text-[10.5px] leading-relaxed text-ink-400">{s.text}</div>
              </div>
            ))}
          </div>
        )}
      </Panel>

      {/* Beyond cybersecurity */}
      <div>
        <div className="mb-2.5 flex items-end justify-between gap-2">
          <div>
            <div className="label text-gold-400/90">Capabilities beyond cybersecurity</div>
            <h2 className="mt-1 text-[20px] font-semibold tracking-tight text-white">One identity across voice, memory, learning and future embodiment</h2>
          </div>
          <span className="hidden text-[10.5px] text-ink-500 sm:inline">All routed through the same brain</span>
        </div>
        <div className="grid gap-2.5 sm:grid-cols-2 xl:grid-cols-4">
          {[
            { to: '/voice', icon: AudioLines, title: 'Voice Intelligence', text: 'Working browser voice console with shared brain and continuity.', tag: 'Browser speech APIs' },
            { to: '/memory-identity', icon: UserRoundCog, title: 'Memory & Identity', text: 'User-controlled memory, privacy pause, deletion, profile and style.', tag: 'Local & finite' },
            { to: '/learning', icon: GraduationCap, title: 'Learning Lab', text: 'Ingest approved text documents, retrieve and compare lexically.', tag: 'Real processing · no training' },
            { to: '/humanoid', icon: Bot, title: 'Future Humanoid', text: 'Conceptual interface for a future voice-first embodied NEXA.', tag: 'Future concept only' },
          ].map((c) => (
            <Link key={c.to} to={c.to} className="group rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5 transition hover:border-gold-500/35 hover:bg-gold-500/[0.04]">
              <div className="flex items-center justify-between gap-2">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><c.icon size={15} /></span>
                <ArrowRight size={13} className="text-ink-600 transition group-hover:translate-x-0.5 group-hover:text-electric-300" />
              </div>
              <div className="mt-2 text-[12.5px] font-semibold text-white">{c.title}</div>
              <div className="mt-0.5 text-[11px] leading-snug text-ink-400">{c.text}</div>
              <div className="mt-2"><span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{c.tag}</span></div>
            </Link>
          ))}
        </div>
      </div>

      {/* Registry */}
      <div ref={registryRef} className="scroll-mt-24 space-y-4">
        <div className="flex flex-wrap items-end justify-between gap-3">
          <div>
            <div className="label text-gold-400/90">Capability registry</div>
            <h2 className="mt-1 text-[22px] font-semibold tracking-tight text-white">What is real, heuristic, simulated or planned</h2>
            <p className="mt-1.5 max-w-3xl text-[12.5px] leading-relaxed text-ink-300">This registry is read by the interface and documentation. Each entry states its implementation mode and an honesty note. “Implemented” means working local code verified by tests; it does not mean production-hardened.</p>
          </div>
          <div className="flex flex-wrap gap-1.5">
            {['implemented', 'heuristic', 'partially-implemented', 'browser-api', 'planned', 'not-implemented'].map((s) => {
              const n = caps.filter((c) => c.status === s).length;
              if (!n) return null;
              return <span key={s} className="inline-flex items-center gap-1.5"><StatusPill status={s} /><span className="font-mono text-[10.5px] text-ink-400">×{n}</span></span>;
            })}
          </div>
        </div>

        {groups.length === 0 && <Panel className="p-6 text-center text-[12.5px] text-ink-400">Loading registry from the local backend…</Panel>}

        {groups.map((g) => (
          <div key={g.name}>
            <div className="mb-2 flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.16em] text-ink-400"><span className="h-px w-5 bg-gold-500/50" />{g.name}</div>
            <div className="grid gap-3 md:grid-cols-2">
              {g.items.map((c) => (
                <Panel key={c.id} id={`cap-${c.id}`} className={cls('scroll-mt-24 p-4 transition', activeCap?.id === c.id && 'border-gold-500/45 bg-gold-500/[0.03]')}>
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="text-[13px] font-semibold text-white">{c.name}</span>
                      <StatusPill status={c.status} />
                    </div>
                    <span className="font-mono text-[9.5px] text-ink-500">{c.id}</span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                    <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300"><Cpu size={10} /> {c.mode}</span>
                  </div>
                  <p className="mt-2 text-[12px] leading-relaxed text-ink-300">{c.summary}</p>
                  <div className="mt-2.5 flex items-start gap-2 rounded-lg border border-gold-500/15 bg-gold-500/[0.035] px-3 py-2 text-[11px] leading-relaxed text-gold-200/85">
                    <ShieldAlert size={12} className="mt-0.5 shrink-0 text-gold-400" />
                    <span><span className="font-semibold text-gold-300">Honesty note:</span> {c.honesty}</span>
                  </div>
                </Panel>
              ))}
            </div>
          </div>
        ))}
      </div>

      {/* Engines & disclosure */}
      <div className="grid gap-5 lg:grid-cols-[1fr_1fr]">
        <Panel className="p-5">
          <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Database size={15} className="text-electric-300" /> Engines on this machine</div>
          <div className="space-y-2 text-[12px] leading-relaxed text-ink-300">
            <div><span className="font-semibold text-ink-100">Code analysis:</span> {engines?.code?.name} — {engines?.code?.kind}.</div>
            <div><span className="font-semibold text-ink-100">Lab scanner:</span> {engines?.lab?.name} — loopback only, benign GET requests.</div>
            <div><span className="font-semibold text-ink-100">Network review:</span> {engines?.network?.name} — static configuration checks, no packets.</div>
            <div><span className="font-semibold text-ink-100">Forensics:</span> {engines?.forensics?.name} — hashing, typing, parsing, correlation, read-only.</div>
            <div><span className="font-semibold text-ink-100">Threat intel:</span> {engines?.threat?.name} — local parser + bundled synthetic dataset; optional DNS.</div>
            <div><span className="font-semibold text-ink-100">Research:</span> {engines?.research?.name} — local retrieval and template synthesis.</div>
            <div><span className="font-semibold text-ink-100">Incident:</span> {engines?.incident?.name} — deterministic evidence organiser and playbook mapping.</div>
            <div><span className="font-semibold text-ink-100">Learning:</span> {engines?.learning?.name} — deterministic document extraction, hashing, keyword statistics, extractive summaries and lexical comparison. Not model training.</div>
            <div><span className="font-semibold text-ink-100">Voice:</span> browser SpeechRecognition + speechSynthesis — working where supported; no cloud voice model or wake word. Memory/profile settings are local.</div>
          </div>
          <div className="mt-3 rounded-xl border border-white/[0.06] bg-navy-950/50 px-3.5 py-2.5 text-[11px] leading-relaxed text-ink-400">
            <span className="font-semibold text-ink-200">External scanner status:</span> Semgrep {health?.tooling?.semgrep?.available ? 'is installed but was not invoked' : 'was not detected'} · external scanner used: <span className="font-mono">{String(health?.tooling?.externalScannerUsed ?? false)}</span> · built-in rule engine only.
          </div>
        </Panel>
        <Panel className="p-5">
          <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><FlaskConical size={15} className="text-gold-300" /> What the brain is not</div>
          <div className="space-y-2">
            {(meta?.brain?.notImplemented || []).map((x: string) => (
              <div key={x} className="flex items-start gap-2 text-[12px] leading-relaxed text-ink-300"><CircleSlash size={12} className="mt-0.5 shrink-0 text-ink-500" />{x}</div>
            ))}
          </div>
          <div className="mt-3 rounded-xl border border-gold-500/20 bg-gold-500/[0.04] px-3.5 py-3 text-[11.5px] leading-relaxed text-gold-100/90">
            <span className="font-semibold text-gold-300">Disclosure:</span> {meta?.aiDisclosure || 'Core is local and deterministic; optional Groq interpretation is limited to website-assessment evidence with validated citations and local fallback.'}
          </div>
          <div className="mt-3 flex items-start gap-2 text-[11px] leading-relaxed text-ink-400"><Clock3 size={12} className="mt-0.5 shrink-0" /> If a request requires evidence that is absent — a file that was never uploaded, logs never provided — the brain asks for it instead of simulating analysis.</div>
        </Panel>
      </div>

      <Callout tone="honesty" icon={<BrainCircuit size={15} />}>
        <strong className="text-ink-100">Design principle:</strong> one central intelligence coordinating different specialised functionalities through shared context, evidence validation, memory and explanation — not separate AIs pretending to be one. The next development step is optional model-assisted reasoning behind this same evidence and validation layer, plus richer multilingual voice, semantic learning and — long-term, with robotics partners — carefully governed embodiment. The boundary that consequential actions need human approval stays.
      </Callout>
    </div>
  );
}
