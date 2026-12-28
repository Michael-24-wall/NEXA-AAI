import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  BookMarked,
  BookOpen,
  BrainCircuit,
  CheckCircle2,
  ChevronDown,
  Clock3,
  Database,
  ExternalLink,
  FileText,
  GraduationCap,
  HardDrive,
  Layers,
  MessageSquareText,
  Plus,
  RefreshCw,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  User,
  X,
} from 'lucide-react';
import { api } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { KnowledgeEntry, MemoryOverview } from '../lib/types';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, TabBar, cls } from '../components/ui';

const CATEGORY_OPTIONS = ['Research Notes', 'Learning & Knowledge', 'Web Security', 'Cryptography', 'Secure Development', 'Network Security', 'Defensive Operations', 'Digital Forensics', 'Incident Response', 'Threat Intelligence', 'Vulnerability Management', 'Human Factors', 'AI & Security'];

function formatDate(iso?: string) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch {
    return iso;
  }
}

export default function KnowledgeMemory() {
  const { bumpData, toast, askNexa, sessionId, dataVersion } = useApp();
  const [tab, setTab] = useState('library');
  const [entries, setEntries] = useState<KnowledgeEntry[]>([]);
  const [categories, setCategories] = useState<string[]>(['All']);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState('');
  const [category, setCategory] = useState('All');
  const [loadingKnowledge, setLoadingKnowledge] = useState(true);
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [showAdd, setShowAdd] = useState(false);
  const [memory, setMemory] = useState<MemoryOverview | null>(null);
  const [loadingMemory, setLoadingMemory] = useState(true);
  const [factText, setFactText] = useState('');

  // Add-note form
  const [nTitle, setNTitle] = useState('');
  const [nCategory, setNCategory] = useState('Research Notes');
  const [nTags, setNTags] = useState('');
  const [nSummary, setNSummary] = useState('');
  const [nContent, setNContent] = useState('');
  const [nSourceName, setNSourceName] = useState('');
  const [nSourceUrl, setNSourceUrl] = useState('');
  const [saving, setSaving] = useState(false);

  const loadKnowledge = useCallback(async () => {
    setLoadingKnowledge(true);
    try {
      const params = new URLSearchParams();
      if (query.trim()) params.set('q', query.trim());
      if (category !== 'All') params.set('category', category);
      const res = await api.get<{ entries: KnowledgeEntry[]; categories: string[]; total: number }>(`/api/knowledge?${params.toString()}`);
      setEntries(res.entries);
      setCategories(res.categories);
      setTotal(res.total);
    } catch (e: any) {
      toast(e?.message || 'Could not load the knowledge library.', 'error');
    } finally {
      setLoadingKnowledge(false);
    }
  }, [query, category, toast]);

  const loadMemory = useCallback(async () => {
    setLoadingMemory(true);
    try {
      const res = await api.get<MemoryOverview>(`/api/memory/overview?sessionId=${encodeURIComponent(sessionId)}`);
      setMemory(res);
    } catch (e: any) {
      toast(e?.message || 'Could not load session memory.', 'error');
    } finally {
      setLoadingMemory(false);
    }
  }, [sessionId, toast]);

  useEffect(() => {
    if (tab === 'library') loadKnowledge();
  }, [tab, loadKnowledge, dataVersion]);

  useEffect(() => {
    if (tab === 'memory') loadMemory();
  }, [tab, loadMemory, dataVersion]);

  const resetForm = () => {
    setNTitle('');
    setNCategory('Research Notes');
    setNTags('');
    setNSummary('');
    setNContent('');
    setNSourceName('');
    setNSourceUrl('');
  };

  const saveNote = async () => {
    if (!nTitle.trim() || !nContent.trim()) {
      toast('A title and note content are required.', 'error');
      return;
    }
    setSaving(true);
    try {
      const res = await api.post<{ entry: KnowledgeEntry }>('/api/knowledge', {
        title: nTitle,
        category: nCategory,
        tags: nTags,
        summary: nSummary || undefined,
        content: nContent,
        sourceName: nSourceName || 'User research note',
        sourceUrl: nSourceUrl || undefined,
      });
      toast(`Saved "${res.entry.title}" to the persistent knowledge library.`, 'success');
      resetForm();
      setShowAdd(false);
      setExpandedId(res.entry.id);
      bumpData();
      await loadKnowledge();
    } catch (e: any) {
      toast(e?.message || 'Could not save the note.', 'error');
    } finally {
      setSaving(false);
    }
  };

  const removeNote = async (entry: KnowledgeEntry) => {
    if (!window.confirm(`Delete "${entry.title}" from the local knowledge library? It will no longer be retrievable. Curated reference entries cannot be deleted.`)) return;
    try {
      await api.del(`/api/knowledge/${encodeURIComponent(entry.id)}`);
      toast(entry.kind === 'learned-document' ? 'Learned document deleted from the local knowledge library.' : 'Note deleted from the local knowledge library.', 'success');
      if (expandedId === entry.id) setExpandedId(null);
      bumpData();
      await loadKnowledge();
    } catch (e: any) {
      toast(e?.message || 'Could not delete the note.', 'error');
    }
  };

  const addFact = async () => {
    if (!factText.trim()) return;
    try {
      await api.post('/api/memory/facts', { text: factText.trim(), sessionId });
      setFactText('');
      toast('Saved as temporary session context. It persists in this session and can be recalled by NEXA.', 'success');
      bumpData();
      await loadMemory();
    } catch (e: any) {
      toast(e?.message || 'Could not save the session fact.', 'error');
    }
  };

  const categoryCount = categories.filter((c) => c !== 'All');

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="One intelligence · knowledge & memory"
        title="Knowledge & Memory"
        subtitle="NEXA keeps two distinct kinds of memory: a persistent knowledge library with source attribution and saved reports, and temporary session context made of conversation messages, analysis artifacts and facts. Here is exactly what is stored and where."
        right={
          <>
            <Link to="/memory-identity" className="btn-ghost btn-sm"><ShieldCheck size={13} /> Memory &amp; Identity controls</Link>
            <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa('What do you remember in this session?')}><Sparkles size={13} /> Ask NEXA what it remembers</button>
          </>
        }
      />

      <div className="grid gap-3 md:grid-cols-2">
        <Panel className="border-gold-500/20 p-4">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-gold-500/30 bg-gold-500/[0.08] text-gold-300"><HardDrive size={17} /></div>
            <div>
              <div className="text-[13px] font-semibold text-white">Persistent layer</div>
              <div className="mt-1 text-[11.5px] leading-relaxed text-ink-400">Knowledge entries, your research notes, saved reports and custody records. Written to a local JSON store on this machine (default <span className="font-mono text-[10.5px]">server/.runtime/</span>) and retained across sessions and reloads. Low-risk sample data only; not a multi-user database.</div>
            </div>
          </div>
        </Panel>
        <Panel className="border-electric-400/20 p-4">
          <div className="flex items-start gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-electric-400/30 bg-electric-500/[0.08] text-electric-300"><Layers size={17} /></div>
            <div>
              <div className="text-[13px] font-semibold text-white">Temporary session context</div>
              <div className="mt-1 text-[11.5px] leading-relaxed text-ink-400">Conversation messages, analysis artifacts (findings you produced) and facts you asked NEXA to remember. Scoped to this session ID and kept only as recent working context so NEXA can explain or report on what you just did.</div>
            </div>
          </div>
        </Panel>
      </div>

      <TabBar
        tabs={[
          { id: 'library', label: 'Knowledge Library', icon: <BookOpen size={14} />, badge: total || undefined },
          { id: 'memory', label: 'Session & Memory', icon: <BrainCircuit size={14} /> },
        ]}
        active={tab}
        onChange={setTab}
        className="w-fit"
      />

      {tab === 'library' && (
        <div className="space-y-4">
          <Panel className="p-4">
            <div className="flex flex-col gap-3 lg:flex-row lg:items-center">
              <div className="relative min-w-0 flex-1">
                <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-500" />
                <input value={query} onChange={(e) => setQuery(e.target.value)} className="input !pl-9" placeholder="Search titles, tags, summaries and full content…" aria-label="Search knowledge library" />
                {query && (
                  <button type="button" onClick={() => setQuery('')} className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-500 hover:text-white" aria-label="Clear search">
                    <X size={14} />
                  </button>
                )}
              </div>
              <button type="button" onClick={() => setShowAdd((v) => !v)} className="btn-gold btn-sm shrink-0"><Plus size={14} /> {showAdd ? 'Close note form' : 'Add research note'}</button>
            </div>
            <div className="mt-3 flex flex-wrap gap-1.5">
              {categories.map((c) => (
                <button key={c} type="button" onClick={() => setCategory(c)} className={cls('chip transition', category === c ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>
                  {c}
                </button>
              ))}
            </div>
          </Panel>

          {showAdd && (
            <Panel className="animate-fade-up border-gold-500/25 p-5">
              <div className="mb-3 flex items-center justify-between">
                <div>
                  <div className="label text-gold-400/90">New persistent note</div>
                  <div className="mt-1 text-[12px] text-ink-400">Saved to the local knowledge library with source attribution. Use only safe, non-sensitive information in this prototype.</div>
                </div>
                <button type="button" onClick={() => setShowAdd(false)} className="text-ink-400 hover:text-white" aria-label="Close"><X size={16} /></button>
              </div>
              <div className="grid gap-3 sm:grid-cols-2">
                <label className="block sm:col-span-2">
                  <span className="label mb-1 block">Title *</span>
                  <input className="input" value={nTitle} onChange={(e) => setNTitle(e.target.value)} maxLength={160} placeholder="e.g. Team note: MFA rollout lessons" />
                </label>
                <label className="block">
                  <span className="label mb-1 block">Category</span>
                  <select className="input" value={nCategory} onChange={(e) => setNCategory(e.target.value)}>
                    {CATEGORY_OPTIONS.map((c) => <option key={c} value={c}>{c}</option>)}
                  </select>
                </label>
                <label className="block">
                  <span className="label mb-1 block">Tags (comma separated)</span>
                  <input className="input" value={nTags} onChange={(e) => setNTags(e.target.value)} placeholder="mfa, awareness, rollout" />
                </label>
                <label className="block sm:col-span-2">
                  <span className="label mb-1 block">Short summary (optional)</span>
                  <input className="input" value={nSummary} onChange={(e) => setNSummary(e.target.value)} maxLength={300} placeholder="One or two lines shown in cards and retrieval." />
                </label>
                <label className="block sm:col-span-2">
                  <span className="label mb-1 block">Note content *</span>
                  <textarea className="input min-h-[120px] resize-y leading-relaxed" value={nContent} onChange={(e) => setNContent(e.target.value)} maxLength={12000} placeholder="What did you learn or decide? Write in your own words…" />
                </label>
                <label className="block">
                  <span className="label mb-1 block">Source name (optional)</span>
                  <input className="input" value={nSourceName} onChange={(e) => setNSourceName(e.target.value)} maxLength={140} placeholder="e.g. Internal workshop / OWASP Cheat Sheet" />
                </label>
                <label className="block">
                  <span className="label mb-1 block">Source URL (optional)</span>
                  <input className="input" value={nSourceUrl} onChange={(e) => setNSourceUrl(e.target.value)} maxLength={400} placeholder="https://…" />
                </label>
              </div>
              <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
                <span className="text-[10.5px] text-ink-500">User notes and approved learned documents can be deleted later; curated reference entries are read-only.</span>
                <div className="flex gap-2">
                  <button type="button" className="btn-ghost btn-sm" onClick={() => { setShowAdd(false); resetForm(); }}>Cancel</button>
                  <button type="button" className="btn-gold btn-sm" onClick={saveNote} disabled={saving || !nTitle.trim() || !nContent.trim()}>{saving ? <Spinner size={13} /> : <BookMarked size={13} />} Save note</button>
                </div>
              </div>
            </Panel>
          )}

          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[11.5px] text-ink-400">
              {loadingKnowledge ? 'Searching…' : query ? `Showing ${entries.length} match${entries.length === 1 ? '' : 'es'} for “${query}”${category !== 'All' ? ` in ${category}` : ''}` : `${entries.length} entr${entries.length === 1 ? 'y' : 'ies'}${category !== 'All' ? ` in ${category}` : ''} · ${total} total in library`}
            </div>
            <div className="flex items-center gap-2 text-[10.5px] text-ink-500"><BookMarked size={12} className="text-gold-400" /> Curated entries are concise local summaries with source links — not fetched live.</div>
          </div>

          {loadingKnowledge && entries.length === 0 ? (
            <Panel className="flex items-center justify-center gap-2 p-10 text-[12.5px] text-ink-400"><Spinner className="text-electric-300" /> Loading knowledge library…</Panel>
          ) : entries.length === 0 ? (
            <EmptyState icon={<Search size={20} />} title="No entries match that search" text="Try a different term or category. You can add your own verified note with the button above — it becomes searchable immediately and in later sessions." action={<button type="button" className="btn-ghost btn-sm" onClick={() => { setQuery(''); setCategory('All'); }}>Reset filters</button>} />
          ) : (
            <div className="space-y-2.5">
              {entries.map((e) => {
                const open = expandedId === e.id;
                return (
                  <Panel key={e.id} className={cls('overflow-hidden transition', open && 'border-electric-400/30')}>
                    <button type="button" onClick={() => setExpandedId(open ? null : e.id)} className="flex w-full items-start gap-3 p-4 text-left" aria-expanded={open}>
                      <span className={cls('mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border', e.kind === 'curated' ? 'border-white/10 bg-white/[0.03] text-electric-300' : 'border-gold-500/30 bg-gold-500/[0.08] text-gold-300')}>
                        {e.kind === 'user-note' ? <User size={15} /> : e.kind === 'learned-document' ? <GraduationCap size={15} /> : <BookOpen size={15} />}
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                          <span className="text-[13.5px] font-semibold leading-snug text-ink-100">{e.title}</span>
                          <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">{e.category}</span>
                          {e.kind === 'user-note' && <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9.5px] text-gold-300">user note</span>}
                          {e.kind === 'learned-document' && <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9.5px] text-gold-300">learned document</span>}
                        </span>
                        <span className="mt-1 block text-[12px] leading-relaxed text-ink-400">{e.summary}</span>
                        <span className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          {e.tags.slice(0, 6).map((t) => <span key={t} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-400">{t}</span>)}
                          {query && (e.matchedTerms?.length ?? 0) > 0 && <span className="text-[10px] text-electric-300/80">matched: {e.matchedTerms?.join(', ')}</span>}
                        </span>
                        <span className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[10px] text-ink-500">
                          <span>Source: {e.source?.name || 'NEXA knowledge base'}</span>
                          <span>Updated {formatDate(e.updatedAt || e.createdAt)}</span>
                          {typeof e.relevance === 'number' && e.relevance > 0 && <span className="font-mono">relevance {e.relevance}</span>}
                        </span>
                      </span>
                      <ChevronDown size={15} className={cls('mt-1.5 shrink-0 text-ink-500 transition-transform', open && 'rotate-180')} />
                    </button>
                    {open && (
                      <div className="border-t border-white/[0.06] px-4 pb-4 pt-3.5">
                        <div className="whitespace-pre-line text-[12.5px] leading-relaxed text-ink-200">{e.content}</div>
                        {e.kind === 'learned-document' && e.metadata && (
                          <div className="mt-3 flex flex-wrap items-center gap-1.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2">
                            <span className="label mr-1">Ingestion metadata</span>
                            <span className="font-mono text-[10px] text-ink-400">{e.metadata.wordCount ?? '?'} words · {e.metadata.chunkCount ?? '?'} section(s)</span>
                            <span className="font-mono text-[10px] text-ink-500">sha256 {String(e.metadata.sha256 || '').slice(0, 16)}…</span>
                            {(e.metadata.keywords || []).slice(0, 8).map((k: string) => <span key={k} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-300">{k}</span>)}
                            <span className="w-full text-[10px] leading-snug text-ink-500">{e.metadata.method}</span>
                          </div>
                        )}
                        <div className="mt-4 flex flex-wrap items-center justify-between gap-2 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5 text-[11px] text-ink-400">
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                            <span className="font-semibold text-ink-200">Source attribution:</span>
                            <span>{e.source?.name || 'NEXA curated knowledge base'}</span>
                            {e.source?.url && (
                              <a href={e.source.url} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-electric-300 hover:text-electric-200">
                                <ExternalLink size={11} /> {e.source.url.replace(/^https?:\/\//, '').slice(0, 48)}
                              </a>
                            )}
                            <span className="font-mono text-[10px] text-ink-500">id: {e.id}</span>
                          </div>
                          <div className="flex gap-2">
                            <button type="button" className="btn-subtle btn-sm" onClick={() => askNexa(`What do you know about "${e.title}"?`)}><Sparkles size={12} /> Ask NEXA</button>
                            {e.kind !== 'curated' && <button type="button" className="btn-danger btn-sm" onClick={() => removeNote(e)}><Trash2 size={12} /> Delete</button>}
                          </div>
                        </div>
                      </div>
                    )}
                  </Panel>
                );
              })}
            </div>
          )}
        </div>
      )}

      {tab === 'memory' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-[11.5px] text-ink-400">Viewing session <span className="font-mono text-ink-200">{sessionId}</span>. Session context is temporary working memory; the persistent layer is shown on the left.</div>
            <button type="button" className="btn-ghost btn-sm" onClick={loadMemory}><RefreshCw size={13} /> Refresh memory view</button>
          </div>

          {loadingMemory && !memory ? (
            <Panel className="flex items-center justify-center gap-2 p-10 text-[12.5px] text-ink-400"><Spinner className="text-electric-300" /> Loading memory overview…</Panel>
          ) : !memory ? (
            <EmptyState icon={<Database size={20} />} title="Memory overview unavailable" text="Make sure the local backend is running, then refresh." />
          ) : (
            <div className="grid gap-5 xl:grid-cols-2">
              {/* Persistent */}
              <div className="space-y-4">
                <Panel className="border-gold-500/20 p-5">
                  <div className="mb-4 flex items-center justify-between gap-2">
                    <div>
                      <div className="label text-gold-400/90">Persistent layer</div>
                      <h3 className="mt-0.5 text-[15px] font-semibold text-white">Stored beyond this conversation</h3>
                    </div>
                    <HardDrive size={18} className="text-gold-400/70" />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5">
                    <div className="stat-card"><div className="label">Knowledge entries</div><div className="mt-1.5 text-[20px] font-semibold text-gold-300">{memory.persistent.knowledgeEntries}</div><div className="mt-0.5 text-[10.5px] text-ink-500">{memory.persistent.userNotes} user note(s) · {memory.persistent.learnedDocuments ?? 0} learned doc(s) · curated read-only</div></div>
                    <div className="stat-card"><div className="label">Saved reports</div><div className="mt-1.5 text-[20px] font-semibold text-electric-300">{memory.persistent.savedReports}</div><Link to="/reports" className="mt-0.5 inline-block text-[10.5px] text-electric-300 hover:text-electric-200">open Reports →</Link></div>
                    <div className="stat-card"><div className="label">Custody records</div><div className="mt-1.5 text-[20px] font-semibold text-ink-100">{memory.persistent.custodyRecords}</div><div className="mt-0.5 text-[10.5px] text-ink-500">forensic chain-of-custody</div></div>
                    <div className="stat-card"><div className="label">Session IDs seen</div><div className="mt-1.5 text-[20px] font-semibold text-ink-100">{memory.temporary.sessionIdsSeen}</div><div className="mt-0.5 text-[10.5px] text-ink-500">in the local store</div></div>
                  </div>
                  <div className="mt-3 rounded-xl border border-white/[0.06] bg-navy-950/50 px-3.5 py-3 text-[11px] leading-relaxed text-ink-400">
                    <div><span className="font-semibold text-ink-200">Storage:</span> {memory.persistent.storage}</div>
                    <div className="mt-1">{memory.persistent.scope}</div>
                  </div>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button type="button" className="btn-ghost btn-sm" onClick={() => { setTab('library'); setShowAdd(true); }}><Plus size={13} /> Add persistent note</button>
                    <Link to="/research-lab" className="btn-subtle btn-sm"><Sparkles size={13} /> Run research (saves report)</Link>
                  </div>
                </Panel>
                <Callout tone="honesty" icon={<Database size={14} />}>
                  Persistent knowledge is what NEXA searches when you ask a conceptual question or run research. Saved reports hold structured outputs. None of it is sent to an external AI service — the backend is local.
                </Callout>
              </div>

              {/* Temporary */}
              <div className="space-y-4">
                <Panel className="border-electric-400/20 p-5">
                  <div className="mb-4 flex items-center justify-between gap-2">
                    <div>
                      <div className="label text-electric-300">Temporary session context</div>
                      <h3 className="mt-0.5 text-[15px] font-semibold text-white">Working memory for this conversation</h3>
                    </div>
                    <Layers size={18} className="text-electric-300/80" />
                  </div>
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="stat-card"><div className="label">Messages</div><div className="mt-1.5 text-[19px] font-semibold text-white">{memory.conversation.messageCount}</div></div>
                    <div className="stat-card"><div className="label">Artifacts</div><div className="mt-1.5 text-[19px] font-semibold text-electric-300">{memory.sessionArtifacts.length}</div></div>
                    <div className="stat-card"><div className="label">Facts saved</div><div className="mt-1.5 text-[19px] font-semibold text-gold-300">{memory.facts.length}</div></div>
                    <div className="stat-card"><div className="label">Audience</div><div className="mt-1.5 text-[13px] font-semibold text-ink-100">{memory.session.audience === 'plain' ? 'Plain language' : 'Technical'}</div></div>
                  </div>
                  <div className="mt-3 text-[10.5px] leading-relaxed text-ink-500">{memory.temporary.note} Session created {formatDate(memory.session.createdAt)} · updated {formatDate(memory.session.updatedAt)}.</div>

                  {/* Facts */}
                  <div className="mt-4">
                    <div className="label mb-2">Facts NEXA remembers in this session</div>
                    {memory.facts.length === 0 ? (
                      <p className="rounded-lg border border-dashed border-white/10 bg-white/[0.015] px-3 py-2.5 text-[11.5px] leading-relaxed text-ink-400">No session facts yet. In chat, say <span className="font-mono text-[10.5px] text-gold-300">remember that …</span> or add one here. Session facts are temporary working context, separate from the persistent library.</p>
                    ) : (
                      <ul className="space-y-1.5">
                        {memory.facts.slice(-6).reverse().map((f, i) => (
                          <li key={i} className="rounded-lg border border-gold-500/15 bg-gold-500/[0.04] px-3 py-2 text-[11.5px] leading-relaxed text-ink-200">
                            <span className="mr-1 text-gold-300">•</span>{f.text}
                          </li>
                        ))}
                      </ul>
                    )}
                    <div className="mt-2 flex gap-2">
                      <input className="input !py-2 text-[12px]" value={factText} onChange={(e) => setFactText(e.target.value)} maxLength={400} placeholder="Add a fact for this session… e.g. the staging gateway is edge-gw-02" onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); addFact(); } }} />
                      <button type="button" className="btn-ghost btn-sm shrink-0" onClick={addFact} disabled={!factText.trim()}><Plus size={13} /> Save</button>
                    </div>
                  </div>
                </Panel>

                <Panel className="p-5">
                  <div className="mb-3 flex items-center justify-between gap-2">
                    <div className="label text-electric-300">Session artifacts NEXA can explain</div>
                    <span className="text-[10px] text-ink-500">{memory.sessionArtifacts.length} kept (most recent 12)</span>
                  </div>
                  {memory.sessionArtifacts.length === 0 ? (
                    <p className="text-[11.5px] leading-relaxed text-ink-400">No analyses yet in this session. Run an analysis in any Cyber Intelligence workspace — the artifact becomes available to NEXA for explanations and incident reports.</p>
                  ) : (
                    <div className="space-y-2">
                      {memory.sessionArtifacts.map((a) => (
                        <div key={a.id} className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                          <span className="mt-0.5 shrink-0 text-electric-300"><FileText size={13} /></span>
                          <div className="min-w-0 flex-1">
                            <div className="flex flex-wrap items-center gap-2">
                              <span className="text-[12px] font-medium text-ink-100">{a.title}</span>
                              <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{a.kind}</span>
                              {a.findingCount !== undefined && <span className="font-mono text-[9.5px] text-gold-300">{a.findingCount} finding(s)</span>}
                            </div>
                            <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400">{a.summary}</div>
                            <div className="mt-1 flex items-center gap-3 text-[10px] text-ink-500">
                              <span className="font-mono">{a.id}</span>
                              <span>{formatDate(a.createdAt)}</span>
                              <button type="button" onClick={() => askNexa(`Explain the findings from "${a.title}".`)} className="text-electric-300 hover:text-electric-200">Ask NEXA →</button>
                            </div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </Panel>

                <Panel className="p-5">
                  <div className="mb-3 flex items-center gap-2 text-[12px] font-semibold text-ink-100"><MessageSquareText size={14} className="text-gold-300" /> Recent conversation retained</div>
                  {memory.conversation.recent.length === 0 ? (
                    <p className="text-[11.5px] text-ink-400">No messages in this session yet.</p>
                  ) : (
                    <div className="space-y-1.5">
                      {memory.conversation.recent.map((m, i) => (
                        <div key={i} className={cls('rounded-lg border px-3 py-2 text-[11px] leading-relaxed', m.role === 'user' ? 'border-gold-500/15 bg-gold-500/[0.04] text-ink-200' : 'border-white/[0.06] bg-white/[0.02] text-ink-300')}>
                          <span className="mr-1.5 text-[9px] font-semibold uppercase tracking-wider text-ink-500">{m.role === 'user' ? 'You' : 'NEXA'}</span>
                          {m.content}
                        </div>
                      ))}
                    </div>
                  )}
                  <div className="mt-3 flex items-center gap-2 text-[10px] text-ink-500"><Clock3 size={11} /> Only recent turns are shown here; the browser keeps the visible transcript for this device.</div>
                </Panel>
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
