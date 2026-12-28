import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BrainCircuit,
  CheckCircle2,
  Database,
  Download,
  FileText,
  GraduationCap,
  HardDrive,
  Info,
  Layers,
  PauseCircle,
  PlayCircle,
  RefreshCw,
  Save,
  ShieldCheck,
  Sparkles,
  Trash2,
  UserRoundCog,
  X,
} from 'lucide-react';
import { api, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { InteractionStyle, MemoryOverview } from '../lib/types';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

const STYLES: { id: InteractionStyle; label: string; hint: string }[] = [
  { id: 'balanced', label: 'Balanced', hint: 'Clear and professional by default.' },
  { id: 'concise', label: 'Concise', hint: 'Shorter replies and fewer follow-ups.' },
  { id: 'mentor', label: 'Mentor', hint: 'Walks through reasoning step by step.' },
  { id: 'friendly', label: 'Friendly', hint: 'Warmer, approachable phrasing.' },
  { id: 'formal', label: 'Formal', hint: 'Review-oriented, structured wording.' },
];

function formatDate(iso?: string) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch {
    return iso;
  }
}

export default function MemoryIdentity() {
  const { sessionId, dataVersion, bumpData, toast, askNexa, clearChat, interactionStyle, setInteractionStyle, audience, setAudience } = useApp();
  const [memory, setMemory] = useState<MemoryOverview | null>(null);
  const [docs, setDocs] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [displayName, setDisplayName] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [mem, learned] = await Promise.all([
        api.get<MemoryOverview>(`/api/memory/overview?sessionId=${encodeURIComponent(sessionId)}`),
        api.get<{ documents: any[] }>('/api/learning/documents'),
      ]);
      setMemory(mem);
      setDocs(learned.documents || []);
      setDisplayName((prev) => (prev === '' && mem.profile?.displayName ? mem.profile.displayName : prev));
    } catch (e: any) {
      toast(e?.message || 'Could not load memory overview.', 'error');
    } finally {
      setLoading(false);
    }
  }, [sessionId, toast]);

  useEffect(() => {
    refresh();
  }, [refresh, dataVersion]);

  const memoryOn = memory?.memoryEnabled !== false;
  const profile = memory?.profile || { displayName: '', interactionStyle: 'balanced', memoryEnabled: true };
  const limits = memory?.limits || { messagesKept: 80, artifactsKept: 12, factsKept: 20, reportsKept: 200, custodyKept: 100 };

  const saveSettings = async (patch: Record<string, any>, message?: string) => {
    setSaving(true);
    try {
      const res = await api.post<{ settings: MemoryOverview }>('/api/memory/settings', { ...patch, sessionId });
      setMemory(res.settings);
      bumpData();
      if (message) toast(message, 'success');
    } catch (e: any) {
      toast(e?.message || 'Could not update settings.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const saveIdentity = async () => {
    await saveSettings({ displayName: displayName.trim(), interactionStyle, audience }, 'Identity and communication preferences saved locally for this session.');
  };

  const toggleMemory = async () => {
    const next = !memoryOn;
    await saveSettings({ memoryEnabled: next }, next ? 'Session memory resumed. New artifacts, facts and messages will be stored within the retention caps.' : 'Session memory paused. New messages, artifacts and facts will not be stored until you resume it.');
  };

  const deleteFact = async (index: number) => {
    try {
      await api.del(`/api/memory/facts/${index}?sessionId=${encodeURIComponent(sessionId)}`);
      toast('Session fact deleted.', 'success');
      bumpData();
      await refresh();
    } catch (e: any) {
      toast(e?.message || 'Could not delete the fact.', 'error');
    }
  };

  const deleteArtifact = async (id: string, title: string) => {
    if (!window.confirm(`Remove "${title}" from this session's working context?`)) return;
    setBusyId(id);
    try {
      await api.del(`/api/memory/artifacts/${encodeURIComponent(id)}?sessionId=${encodeURIComponent(sessionId)}`);
      toast('Artifact removed from session memory.', 'success');
      bumpData();
      await refresh();
    } catch (e: any) {
      toast(e?.message || 'Could not remove the artifact.', 'error');
    } finally {
      setBusyId(null);
    }
  };

  const clearSession = async () => {
    if (!window.confirm('Forget this session’s messages, artifacts and facts? Your persistent knowledge library, learned documents and saved reports are not touched.')) return;
    try {
      await api.del(`/api/memory/session?sessionId=${encodeURIComponent(sessionId)}`);
      clearChat();
      toast('Session working memory cleared. Persistent knowledge, reports and learned documents remain.', 'success');
      bumpData();
      await refresh();
    } catch (e: any) {
      toast(e?.message || 'Could not clear session memory.', 'error');
    }
  };

  const exportMemory = async () => {
    try {
      const data = await api.get<any>(`/api/memory/export?sessionId=${encodeURIComponent(sessionId)}`);
      downloadFile(`nexa-memory-export-${sessionId}.json`, JSON.stringify(data, null, 2), 'application/json');
      toast('Memory export downloaded (session context, profile and persistent counts).', 'success');
    } catch (e: any) {
      toast(e?.message || 'Could not export memory.', 'error');
    }
  };

  const removeDoc = async (d: any) => {
    if (!window.confirm(`Delete the learned document "${d.title}" from your local knowledge library? This also removes it from retrieval.`)) return;
    try {
      await api.del(`/api/knowledge/${encodeURIComponent(d.id)}`);
      toast('Learned document deleted from the local knowledge library.', 'success');
      bumpData();
      await refresh();
    } catch (e: any) {
      toast(e?.message || 'Could not delete the document.', 'error');
    }
  };

  const initials = (displayName || 'N').trim().slice(0, 2).toUpperCase();

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="One evolving intelligence · memory & identity"
        title="Memory & Identity"
        subtitle="NEXA remembers useful context — not everything, forever. Here you can see exactly what is stored, shape NEXA's communication profile and exercise control over every layer: persistent knowledge, learned documents, session context and individual memories."
        right={
          <>
            <button type="button" className="btn-ghost btn-sm" onClick={refresh}><RefreshCw size={13} /> Refresh</button>
            <button type="button" className="btn-ghost btn-sm" onClick={exportMemory}><Download size={13} /> Export memory</button>
            <button type="button" className="btn-gold btn-sm" onClick={() => askNexa('What do you remember in this session?')}><Sparkles size={13} /> Ask NEXA what it remembers</button>
          </>
        }
      />

      <Callout tone="honesty" icon={<Info size={15} />} title="Finite, local and user-controlled — not unlimited memory">
        NEXA has no infinite or unrestricted memory. Working session context is capped at <strong className="text-ink-100">{limits.messagesKept} messages</strong>, <strong className="text-ink-100">{limits.artifactsKept} analysis artifacts</strong> and <strong className="text-ink-100">{limits.factsKept} facts</strong>; saved reports are capped at {limits.reportsKept} and custody records at {limits.custodyKept}. Everything lives in a local JSON store on this machine — no cloud sync, no hidden user profile and no model training on your data. You can pause session memory, delete individual items, clear the session or export what exists.
      </Callout>

      {loading && !memory ? (
        <Panel className="flex items-center justify-center gap-2 p-10 text-[12.5px] text-ink-400"><Spinner className="text-electric-300" /> Loading memory &amp; identity…</Panel>
      ) : (
        <div className="space-y-5">
          {/* Status strip */}
          <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
            <Panel className={cls('p-4', memoryOn ? 'border-safe/20' : 'border-warn/30')}>
              <div className="flex items-center justify-between">
                <span className="label">Session memory</span>
                {memoryOn ? <CheckCircle2 size={16} className="text-safe" /> : <PauseCircle size={16} className="text-warn" />}
              </div>
              <div className={cls('mt-1.5 text-[16px] font-semibold', memoryOn ? 'text-safe' : 'text-[#ffc777]')}>{memoryOn ? 'Active' : 'Paused'}</div>
              <div className="mt-1 text-[11px] leading-snug text-ink-400">{memoryOn ? 'New context is stored within the caps below.' : 'New messages, artifacts and facts are not being stored.'}</div>
              <button type="button" onClick={toggleMemory} disabled={saving} className={cls('btn btn-sm mt-3 w-full', memoryOn ? 'btn-ghost' : 'btn-gold')}>
                {saving ? <Spinner size={13} /> : memoryOn ? <PauseCircle size={13} /> : <PlayCircle size={13} />}
                {memoryOn ? 'Pause session memory' : 'Resume session memory'}
              </button>
            </Panel>
            <Panel className="p-4">
              <div className="flex items-center justify-between"><span className="label">Session context</span><Layers size={16} className="text-electric-300" /></div>
              <div className="mt-1.5 text-[16px] font-semibold text-white">{memory?.conversation.messageCount ?? 0} msg · {memory?.sessionArtifacts.length ?? 0} artifact{(memory?.sessionArtifacts.length ?? 0) === 1 ? '' : 's'}</div>
              <div className="mt-1 text-[11px] leading-snug text-ink-400">{memory?.facts.length ?? 0} fact{(memory?.facts.length ?? 0) === 1 ? '' : 's'} kept for session <span className="font-mono text-[10px]">{sessionId}</span>. Replaceable and deletable at any time.</div>
            </Panel>
            <Panel className="p-4">
              <div className="flex items-center justify-between"><span className="label">Persistent library</span><HardDrive size={16} className="text-gold-300" /></div>
              <div className="mt-1.5 text-[16px] font-semibold text-gold-300">{memory?.persistent.knowledgeEntries ?? 0} entries</div>
              <div className="mt-1 text-[11px] leading-snug text-ink-400">{memory?.persistent.userNotes ?? 0} user note(s) · {memory?.persistent.learnedDocuments ?? docs.length} learned doc(s) · {memory?.persistent.savedReports ?? 0} report(s) · {memory?.persistent.custodyRecords ?? 0} custody record(s).</div>
            </Panel>
            <Panel className="p-4">
              <div className="flex items-center justify-between"><span className="label">Identity profile</span><UserRoundCog size={16} className="text-electric-300" /></div>
              <div className="mt-1.5 flex items-center gap-2">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-gold-500/30 bg-gold-500/[0.08] text-[11px] font-semibold text-gold-300">{initials}</span>
                <div className="min-w-0">
                  <div className="truncate text-[13px] font-semibold text-white">{profile.displayName || 'Unnamed user'}</div>
                  <div className="text-[10.5px] text-ink-400">{STYLES.find((s) => s.id === interactionStyle)?.label} · {audience === 'plain' ? 'plain language' : 'technical'}</div>
                </div>
              </div>
              <div className="mt-2 text-[10.5px] leading-snug text-ink-500">Local to this session. Shapes tone and depth — never the evidence.</div>
            </Panel>
          </div>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,0.86fr)_minmax(0,1.14fr)]">
            {/* Identity */}
            <div className="space-y-5">
              <Panel className="p-5">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div>
                    <div className="label text-gold-400/90">NEXA identity &amp; your preferences</div>
                    <h3 className="mt-0.5 text-[15px] font-semibold text-white">One personality, adjustable delivery</h3>
                  </div>
                  <BrainCircuit size={18} className="text-gold-300" />
                </div>
                <p className="mb-4 text-[12px] leading-relaxed text-ink-300">NEXA keeps the same identity across cybersecurity, voice, learning and research. Personalisation changes how answers are addressed and framed; findings, citations and uncertainty do not change.</p>
                <label className="mb-3 block">
                  <span className="label mb-1 block">How should NEXA address you?</span>
                  <input className="input" value={displayName} onChange={(e) => setDisplayName(e.target.value)} maxLength={60} placeholder="Preferred name (optional)" />
                  <span className="mt-1 block text-[10.5px] text-ink-500">Stored only in the local session profile. Leave blank to stay anonymous.</span>
                </label>
                <div className="mb-3">
                  <span className="label mb-1.5 block">Communication style</span>
                  <div className="grid gap-1.5 sm:grid-cols-2">
                    {STYLES.map((st) => (
                      <button key={st.id} type="button" onClick={() => setInteractionStyle(st.id)} className={cls('rounded-xl border px-3 py-2.5 text-left transition', interactionStyle === st.id ? 'border-gold-500/45 bg-gold-500/[0.07]' : 'border-white/[0.07] bg-white/[0.02] hover:border-white/20')}>
                        <div className="flex items-center justify-between gap-2">
                          <span className={cls('text-[12px] font-semibold', interactionStyle === st.id ? 'text-gold-200' : 'text-ink-100')}>{st.label}</span>
                          {interactionStyle === st.id && <CheckCircle2 size={13} className="text-gold-300" />}
                        </div>
                        <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400">{st.hint}</div>
                      </button>
                    ))}
                  </div>
                  <span className="mt-1.5 block text-[10.5px] leading-snug text-ink-500">Style alters tone, sign-off and follow-up suggestions only. Evidence content is unchanged and marked deterministic in every reply.</span>
                </div>
                <div className="mb-4">
                  <span className="label mb-1.5 block">Default explanation depth</span>
                  <div className="flex rounded-xl border border-white/[0.08] bg-navy-900/70 p-1">
                    {(['technical', 'plain'] as const).map((a) => (
                      <button key={a} type="button" onClick={() => setAudience(a)} className={cls('flex-1 rounded-lg px-3 py-2 text-[12px] font-medium transition', audience === a ? 'bg-electric-500/20 text-white shadow-[inset_0_0_0_1px_rgba(86,180,255,0.25)]' : 'text-ink-400 hover:text-ink-100')}>
                        {a === 'technical' ? 'Technical depth' : 'Plain language'}
                      </button>
                    ))}
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  <button type="button" onClick={saveIdentity} disabled={saving} className="btn-gold btn-sm">{saving ? <Spinner size={13} /> : <Save size={13} />} Save identity preferences</button>
                  <Link to="/human-interaction" className="btn-ghost btn-sm">Open Human Interaction</Link>
                  <Link to="/voice" className="btn-ghost btn-sm">Open Voice Intelligence</Link>
                </div>
                <div className="mt-4 rounded-xl border border-white/[0.06] bg-navy-950/50 px-3.5 py-3">
                  <div className="label mb-1.5">Identity principles</div>
                  <ul className="space-y-1 text-[11px] leading-relaxed text-ink-400">
                    <li>• State what was observed, what was inferred and what is unknown.</li>
                    <li>• Never invent tools, sources, memories or analysis.</li>
                    <li>• Respect privacy choices and human authority over consequential action.</li>
                    <li>• No hidden emotions, consciousness or additional persona is claimed.</li>
                  </ul>
                </div>
              </Panel>

              <Panel className="p-5">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div>
                    <div className="label text-gold-400/90">Privacy controls</div>
                    <h3 className="mt-0.5 text-[15px] font-semibold text-white">You decide what is kept</h3>
                  </div>
                  <ShieldCheck size={18} className="text-safe" />
                </div>
                <div className="space-y-2">
                  <button type="button" onClick={clearSession} className="flex w-full items-start gap-3 rounded-xl border border-danger/20 bg-danger/[0.04] px-3.5 py-3 text-left transition hover:border-danger/40">
                    <Trash2 size={15} className="mt-0.5 shrink-0 text-danger" />
                    <span>
                      <span className="block text-[12px] font-semibold text-ink-100">Forget this session</span>
                      <span className="mt-0.5 block text-[11px] leading-snug text-ink-400">Deletes session messages, analysis artifacts and facts. Persistent knowledge, learned documents, reports and custody records are not changed.</span>
                    </span>
                  </button>
                  <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-3 text-[11px] leading-relaxed text-ink-400">
                    <div className="mb-1 flex items-center gap-1.5 font-semibold text-ink-200"><Database size={12} className="text-gold-300" /> Storage location</div>
                    {memory?.persistent.storage}. {memory?.persistent.scope} Retention caps: {limits.messagesKept} messages / {limits.artifactsKept} artifacts / {limits.factsKept} facts per session; {limits.reportsKept} reports; {limits.custodyKept} custody records. Exports are generated only when you click Export above.
                  </div>
                </div>
              </Panel>
            </div>

            {/* Session memory + learning history */}
            <div className="space-y-5">
              <Panel className="p-5">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div>
                    <div className="label text-electric-300">Temporary session context</div>
                    <h3 className="mt-0.5 text-[15px] font-semibold text-white">Working memory for this conversation</h3>
                  </div>
                  <Layers size={18} className="text-electric-300/80" />
                </div>
                {!memoryOn && (
                  <div className="mb-3 rounded-xl border border-warn/25 bg-warn/[0.06] px-3.5 py-2.5 text-[11.5px] leading-relaxed text-ink-200">
                    Session memory is <strong className="text-[#ffc777]">paused</strong>. New messages, artifacts and facts are not stored and NEXA will not use saved artifacts when answering. Items below remain from before the pause; delete or clear them whenever you wish.
                  </div>
                )}

                <div className="grid grid-cols-3 gap-2.5">
                  <div className="stat-card"><div className="label">Messages</div><div className="mt-1.5 text-[19px] font-semibold text-white">{memory?.conversation.messageCount ?? 0}</div><div className="mt-0.5 text-[10px] text-ink-500">cap {limits.messagesKept}</div></div>
                  <div className="stat-card"><div className="label">Artifacts</div><div className="mt-1.5 text-[19px] font-semibold text-electric-300">{memory?.sessionArtifacts.length ?? 0}</div><div className="mt-0.5 text-[10px] text-ink-500">cap {limits.artifactsKept}</div></div>
                  <div className="stat-card"><div className="label">Facts</div><div className="mt-1.5 text-[19px] font-semibold text-gold-300">{memory?.facts.length ?? 0}</div><div className="mt-0.5 text-[10px] text-ink-500">cap {limits.factsKept}</div></div>
                </div>

                <div className="mt-4">
                  <div className="label mb-2">Analysis artifacts NEXA can explain</div>
                  {(memory?.sessionArtifacts.length ?? 0) === 0 ? (
                    <p className="rounded-lg border border-dashed border-white/10 bg-white/[0.015] px-3 py-2.5 text-[11.5px] leading-relaxed text-ink-400">No saved artifacts in this session. Run an analysis in a Cyber Intelligence workspace — results become session context so NEXA can explain or report on them.</p>
                  ) : (
                    <div className="space-y-2">
                      {memory!.sessionArtifacts.map((a) => (
                        <div key={a.id} className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                          <FileText size={13} className="mt-0.5 shrink-0 text-electric-300" />
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-[12px] font-medium text-ink-100">{a.title}</span>
                              <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{a.kind}</span>
                            </div>
                            <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400">{a.summary}</div>
                            <div className="mt-1 flex flex-wrap items-center gap-3 text-[10px] text-ink-500">
                              <span>{formatDate(a.createdAt)}</span>
                              <button type="button" onClick={() => askNexa(`Explain the findings from "${a.title}".`)} className="text-electric-300 hover:text-electric-200">Ask NEXA →</button>
                              <button type="button" onClick={() => deleteArtifact(a.id, a.title)} disabled={busyId === a.id} className="inline-flex items-center gap-1 text-ink-400 hover:text-danger">{busyId === a.id ? <Spinner size={10} /> : <X size={10} />} Remove from memory</button>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                <div className="mt-4">
                  <div className="label mb-2">Session facts you asked NEXA to remember</div>
                  {(memory?.facts.length ?? 0) === 0 ? (
                    <p className="rounded-lg border border-dashed border-white/10 bg-white/[0.015] px-3 py-2.5 text-[11.5px] leading-relaxed text-ink-400">No session facts yet. Say <span className="font-mono text-[10.5px] text-gold-300">remember that …</span> in chat, or add one below. Facts are temporary working context, capped at {limits.factsKept}.</p>
                  ) : (
                    <ul className="space-y-1.5">
                      {memory!.facts.map((f, i) => (
                        <li key={`${f.at}-${i}`} className="flex items-start gap-2 rounded-lg border border-gold-500/15 bg-gold-500/[0.04] px-3 py-2 text-[11.5px] leading-relaxed text-ink-200">
                          <span className="mt-0.5 text-gold-300">•</span>
                          <span className="min-w-0 flex-1">{f.text}<span className="ml-2 text-[9.5px] text-ink-500">{formatDate(f.at)}</span></span>
                          <button type="button" onClick={() => deleteFact(i)} className="shrink-0 text-ink-500 hover:text-danger" aria-label="Delete session fact" title="Delete this fact"><Trash2 size={12} /></button>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="mt-4">
                  <div className="label mb-2">Recent conversation retained</div>
                  {(memory?.conversation.recent.length ?? 0) === 0 ? (
                    <p className="text-[11.5px] text-ink-400">No stored messages in this session.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {memory!.conversation.recent.slice(-4).map((m, i) => (
                        <div key={i} className={cls('rounded-lg border px-3 py-2 text-[11px] leading-relaxed', m.role === 'user' ? 'border-gold-500/15 bg-gold-500/[0.04] text-ink-200' : 'border-white/[0.06] bg-white/[0.02] text-ink-300')}>
                          <span className="mr-1.5 text-[9px] font-semibold uppercase tracking-wider text-ink-500">{m.role === 'user' ? 'You' : 'NEXA'}</span>
                          {m.content}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="mt-2 flex items-center justify-between gap-2 text-[10px] text-ink-500">
                    <span>Only recent turns are retained (cap {limits.messagesKept}). The visible transcript lives in your browser until cleared.</span>
                    {!memoryOn && <span className="text-[#ffc777]">Memory paused</span>}
                  </div>
                </div>

                <div className="mt-4 rounded-xl border border-white/[0.06] bg-navy-950/50 px-3.5 py-3 text-[11px] leading-relaxed text-ink-400">
                  <div className="mb-1 flex items-center gap-1.5 font-semibold text-ink-200"><ShieldCheck size={12} className="text-safe" /> What pausing memory means</div>
                  When paused, NEXA still answers the current request, but new session artifacts, messages and facts are not written to the store, and saved session artifacts are not used as evidence. Persistent knowledge notes, approved learned documents, saved reports and custody records remain available and separately deletable in their own workspaces.
                </div>
              </Panel>

              <Panel className="p-5">
                <div className="mb-3 flex items-center justify-between gap-2">
                  <div>
                    <div className="label text-gold-400/90">Learning history &amp; knowledge organisation</div>
                    <h3 className="mt-0.5 text-[15px] font-semibold text-white">Approved documents NEXA can retrieve</h3>
                  </div>
                  <GraduationCap size={18} className="text-gold-300" />
                </div>
                {docs.length === 0 ? (
                  <EmptyState icon={<GraduationCap size={20} />} title="No learned documents yet" text="Learning Lab ingests documents you confirm you are authorised to process: deterministic text extraction, checksum, sectioning, keyword statistics and an extractive summary, stored locally for retrieval. It is not neural training." action={<Link to="/learning" className="btn-gold btn-sm"><GraduationCap size={13} /> Open Learning Lab</Link>} className="py-7" />
                ) : (
                  <div className="space-y-2">
                    {docs.slice(0, 6).map((d) => (
                      <div key={d.id} className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                        <FileText size={13} className="mt-0.5 shrink-0 text-gold-300" />
                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-[12px] font-medium text-ink-100">{d.title}</span>
                            <span className="chip border-gold-500/20 bg-gold-500/[0.05] text-[9px] text-gold-300">learned</span>
                          </div>
                          <div className="mt-0.5 line-clamp-2 text-[10.5px] leading-snug text-ink-400">{d.summary}</div>
                          <div className="mt-1 flex flex-wrap items-center gap-2 text-[10px] text-ink-500">
                            <span>{d.metadata?.wordCount ?? '?'} words · {d.metadata?.chunkCount ?? '?'} section(s)</span>
                            <span>· {formatDate(d.metadata?.ingestedAt || d.createdAt)}</span>
                            {(d.metadata?.keywords || []).slice(0, 4).map((k: string) => <span key={k} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-400">{k}</span>)}
                          </div>
                          <div className="mt-1 flex flex-wrap items-center gap-3 text-[10px]">
                            <Link to="/knowledge-memory" className="text-electric-300 hover:text-electric-200">Open in Knowledge Library</Link>
                            <button type="button" onClick={() => removeDoc(d)} className="inline-flex items-center gap-1 text-ink-400 hover:text-danger"><Trash2 size={10} /> Delete document</button>
                          </div>
                        </div>
                      </div>
                    ))}
                    {docs.length > 6 && <div className="text-[10.5px] text-ink-500">…and {docs.length - 6} more in Learning Lab.</div>}
                  </div>
                )}
                <div className="mt-3 flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-3 text-[11px]">
                  <Link to="/learning" className="btn-ghost btn-sm"><GraduationCap size={13} /> Learning Lab</Link>
                  <Link to="/knowledge-memory" className="btn-ghost btn-sm"><Database size={13} /> Knowledge Library</Link>
                  <Link to="/reports" className="btn-ghost btn-sm"><FileText size={13} /> Saved reports ({memory?.persistent.savedReports ?? 0})</Link>
                </div>
              </Panel>

              <Panel className="p-5">
                <div className="label mb-2 text-gold-400/90">How continuity works</div>
                <div className="grid gap-2 sm:grid-cols-2">
                  {[
                    { t: 'Session artifacts', d: 'Findings you produce stay available so NEXA can explain them or build an incident report — until removed or the session is cleared.' },
                    { t: 'Session facts', d: 'Short user-approved facts such as an asset name are recalled only within the session ID and can be deleted individually.' },
                    { t: 'Persistent knowledge', d: 'Your notes, curated entries and approved learned documents are searchable in later sessions by keyword scoring — not semantic embeddings.' },
                    { t: 'Voice & text', d: 'Voice Intelligence and Human Interaction share the same conversation and memory; pausing session memory applies everywhere.' },
                  ].map((x) => (
                    <div key={x.t} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                      <div className="text-[11.5px] font-semibold text-ink-100">{x.t}</div>
                      <div className="mt-1 text-[10.5px] leading-relaxed text-ink-400">{x.d}</div>
                    </div>
                  ))}
                </div>
              </Panel>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
