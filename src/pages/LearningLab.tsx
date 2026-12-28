import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowUpRight,
  BookOpen,
  CheckCircle2,
  ChevronDown,
  Columns2,
  Database,
  FileText,
  FlaskConical,
  GraduationCap,
  Info,
  Layers,
  RefreshCw,
  Save,
  Scale,
  Search,
  ShieldCheck,
  Sparkles,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { api, downloadFile, readFileAsText } from '../lib/api';
import { useApp } from '../lib/AppContext';
import { Callout, ConfidenceBar, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

interface DocFile {
  name: string;
  content: string;
  bytes: number;
}

interface LearnedDoc {
  id: string;
  title: string;
  category: string;
  tags: string[];
  summary: string;
  content: string;
  source: { name: string };
  kind: string;
  metadata?: { fileName?: string; sha256?: string; wordCount?: number; chunkCount?: number; keywords?: string[]; ingestedAt?: string; note?: string; method?: string };
  createdAt: string;
  relevance?: number;
  matchedTerms?: string[];
}

const SAMPLE_DOCS: DocFile[] = [
  {
    name: 'zero-trust-field-notes.md',
    bytes: 1940,
    content: `# Zero Trust Field Notes (synthetic training document)

Zero trust treats identity, device posture and request context as the basis for access decisions rather than assuming trust from network location. A practical rollout starts with an inventory of users, devices and services, then applies least-privilege access and continuous verification.

Identity is the first control plane. Strong multi-factor authentication using phishing-resistant methods such as passkeys or security keys should protect privileged and remote access. Sessions should be short-lived, bound to device posture where possible, and revoked when risk signals change.

Segmentation limits lateral movement. Workloads should communicate over explicit, least-privilege flows with default-deny policies between zones. A management zone should be reachable only through a bastion or identity-aware proxy with logging and human approval workflows.

Visibility matters as much as prevention. Centralised logging of authentication, authorisation decisions, policy changes and unusual network flows enables detection and investigation. Zero trust is an architecture and operating model, not a single product to purchase.

Current gaps in this note: no detailed implementation guidance for legacy applications, no cost model, and no discussion of operational ownership after deployment.\n\nHuman review and approval are required before consequential action. Human review and approval protect shared understanding and clear communication.`,
  },
  {
    name: 'incident-response-runbook.md',
    bytes: 1880,
    content: `# Incident Response Runbook Notes (synthetic training document)

Preparation is the foundation of incident response. Maintain an asset inventory, tested backups, contact trees, logging coverage and role assignments before an incident occurs. A named incident commander coordinates technical responders, communications and business stakeholders.

Detection and analysis begin with validation: is the alert a true positive, what is the scope, and what evidence supports the assessment? Preserve volatile evidence and original logs before making changes. Document timestamps in UTC and record every decision with its rationale.

Containment decisions have business impact and require human approval. Short-term containment may include isolating a host, disabling an account or blocking a malicious address. Eradication removes the root cause, while recovery restores systems from trusted backups and monitors for recurrence.

After recovery, hold a lessons-learned review with concrete, owned actions. Update playbooks, detection rules and preventive controls. Test the plan periodically with tabletop exercises so responders practise decision-making under pressure.

Current gaps in this note: no legal notification checklist, no specific cloud-provider procedures, and no quantitative recovery-time objectives.\n\nHuman review and approval are required before consequential action. Human review and approval protect shared understanding and clear communication.`,
  },
  {
    name: 'supply-chain-review-notes.txt',
    bytes: 1500,
    content: `# Supply Chain Review Notes (synthetic training document)

Third-party dependencies dominate modern applications. Maintain a software bill of materials, use lockfiles with integrity hashes, and pin container base images by version and digest. Review new packages before adoption and remove unused dependencies.

Vulnerability scanning should run in continuous integration against live advisory sources such as OSV, NVD and vendor advisories. Set remediation service levels by risk tier, exploitability and internet exposure, and verify that patches are actually deployed. Dependency risk is a business risk, not only a scanner count.

Supply chain integrity also depends on build security: protect CI credentials, use short-lived identity-based access, sign artifacts and verify provenance where practical. Review third-party build steps and secret handling.

Current gaps in this note: no supplier questionnaire template, no licensing policy and no guidance for firmware or hardware suppliers.\n\nHuman review and approval are required before consequential action. Human review and approval protect shared understanding and clear communication.`,
  },
];

const CATEGORY_OPTIONS = ['Learning & Knowledge', 'Research Notes', 'Web Security', 'Network Security', 'Incident Response', 'Threat Intelligence', 'AI & Security', 'Cryptography'];

function formatDate(iso?: string) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch {
    return iso;
  }
}

function compareMarkdown(c: any): string {
  const L: string[] = [];
  L.push(`# Learning Comparison — ${c.a.title} vs ${c.b.title}`);
  L.push('');
  L.push(`**Generated:** ${c.comparedAt}  `);
  L.push(`**Method:** ${c.engine} — lexical comparison of two local knowledge records. Not a semantic or factual analysis.`);
  L.push('');
  L.push(`**Lexical keyword overlap:** ${Math.round(c.overlap * 100)}% (${c.sharedKeywords.length} shared of ${c.sharedKeywords.length + c.uniqueA.length + c.uniqueB.length} key terms)`);
  L.push('');
  L.push('## Side-by-side');
  L.push(`| Dimension | ${c.a.title} | ${c.b.title} |`);
  L.push('| --- | --- | --- |');
  for (const r of c.rows) L.push(`| ${r.dimension} | ${String(r.a).replace(/\|/g, '\\|')} | ${String(r.b).replace(/\|/g, '\\|')} |`);
  L.push('');
  L.push('## Shared key terms');
  L.push(c.sharedKeywords.length ? c.sharedKeywords.map((k: string) => `\`${k}\``).join(', ') : 'None.');
  L.push('');
  L.push(`## Terms only in ${c.a.title}`);
  L.push(c.uniqueA.length ? c.uniqueA.map((k: string) => `\`${k}\``).join(', ') : 'None.');
  L.push('');
  L.push(`## Terms only in ${c.b.title}`);
  L.push(c.uniqueB.length ? c.uniqueB.map((k: string) => `\`${k}\``).join(', ') : 'None.');
  L.push('');
  L.push('## Interpretation limits');
  L.push(c.note);
  L.push('');
  L.push('## Sources');
  L.push(`- A: ${c.a.title} — ${c.a.source} (${c.a.id})`);
  L.push(`- B: ${c.b.title} — ${c.b.source} (${c.b.id})`);
  L.push('');
  L.push('*Produced by NEXA Learning Lab. Retrieval and comparison are lexical; no external model or live research was used.*');
  return L.join('\n');
}

export default function LearningLab() {
  const { bumpData, dataVersion, toast, askNexa, sessionId } = useApp();
  const [files, setFiles] = useState<DocFile[]>([]);
  const [sampleLoaded, setSampleLoaded] = useState(false);
  const [pasteName, setPasteName] = useState('pasted-notes.md');
  const [pasteText, setPasteText] = useState('');
  const [category, setCategory] = useState('Learning & Knowledge');
  const [tags, setTags] = useState('');
  const [note, setNote] = useState('');
  const [approved, setApproved] = useState(false);
  const [ingesting, setIngesting] = useState(false);
  const [ingestResult, setIngestResult] = useState<any>(null);
  const [ingestError, setIngestError] = useState<string | null>(null);
  const [allDocs, setAllDocs] = useState<LearnedDoc[]>([]);
  const [visibleDocs, setVisibleDocs] = useState<LearnedDoc[]>([]);
  const [docsLoading, setDocsLoading] = useState(true);
  const [query, setQuery] = useState('');
  const [expandedId, setExpandedId] = useState<string | null>(null);
  const [compareA, setCompareA] = useState('');
  const [compareB, setCompareB] = useState('');
  const [compareResult, setCompareResult] = useState<any>(null);
  const [comparing, setComparing] = useState(false);
  const [compareError, setCompareError] = useState<string | null>(null);
  const [savedCompareId, setSavedCompareId] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const loadDocs = useCallback(async () => {
    try {
      const all = await api.get<{ documents: LearnedDoc[] }>('/api/learning/documents');
      setAllDocs(all.documents || []);
      const q = query.trim();
      if (!q) {
        setVisibleDocs(all.documents || []);
      } else {
        const res = await api.get<{ entries: LearnedDoc[] }>(`/api/knowledge?kind=learned-document&q=${encodeURIComponent(q)}`);
        setVisibleDocs(res.entries || []);
      }
    } catch (e: any) {
      toast(e?.message || 'Could not load learned documents.', 'error');
    } finally {
      setDocsLoading(false);
    }
  }, [query, toast]);

  useEffect(() => {
    loadDocs();
  }, [loadDocs, dataVersion]);

  useEffect(() => {
    if (allDocs.length >= 2) {
      setCompareA((prev) => prev || allDocs[0].id);
      setCompareB((prev) => prev || allDocs[1].id);
    } else if (allDocs.length === 1) {
      setCompareA((prev) => prev || allDocs[0].id);
    }
  }, [allDocs]);

  const addFiles = (incoming: DocFile[]) => {
    setIngestResult(null);
    setIngestError(null);
    setFiles((prev) => {
      const map = new Map(prev.map((f) => [f.name, f]));
      for (const f of incoming) map.set(f.name, f);
      return [...map.values()].slice(0, 10);
    });
  };

  const onUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files || []);
    e.target.value = '';
    if (!list.length) return;
    const added: DocFile[] = [];
    for (const f of list) {
      if (f.size > 300_000) {
        toast(`"${f.name}" exceeds the 300 KB document limit and was skipped.`, 'error');
        continue;
      }
      if (/\.(?:pdf|docx?|pptx?|xlsx?|png|jpe?g|gif|zip)$/i.test(f.name)) {
        toast(`"${f.name}" is not a supported text format. Convert PDF/Office/images to text or Markdown first.`, 'error');
        continue;
      }
      try {
        const content = await readFileAsText(f);
        added.push({ name: f.name, content, bytes: f.size });
      } catch {
        toast(`Could not read "${f.name}".`, 'error');
      }
    }
    if (added.length) {
      addFiles(added);
      toast(`${added.length} document(s) added to the approval queue. Confirm authorisation before ingesting.`, 'info');
    }
  };

  const addPasted = () => {
    if (pasteText.trim().length < 40) {
      toast('Paste at least a short paragraph (40+ characters) to ingest.', 'error');
      return;
    }
    const name = (pasteName.trim() || 'pasted-notes.md').replace(/[\\/:*?"<>|]/g, '-').slice(0, 80);
    addFiles([{ name, content: pasteText, bytes: new Blob([pasteText]).size }]);
    setPasteText('');
    toast(`Added "${name}" to the approval queue.`, 'info');
  };

  const ingest = async () => {
    if (!files.length) {
      setIngestError('Add at least one text document first.');
      return;
    }
    if (!approved) {
      setIngestError('Confirm you are authorised to process these documents before NEXA ingests them.');
      return;
    }
    setIngesting(true);
    setIngestError(null);
    setIngestResult(null);
    setSavedCompareId(null);
    try {
      const res = await api.post<any>('/api/learning/ingest', {
        files: files.map((f) => ({ name: f.name, content: f.content })),
        approved: true,
        category,
        tags,
        note,
      });
      setIngestResult(res);
      setFiles([]);
      setPasteText('');
      setApproved(false);
      bumpData();
      await loadDocs();
      toast(`${res.summary.ingested} document(s) learned locally${res.summary.duplicates ? ` · ${res.summary.duplicates} duplicate(s)` : ''}${res.summary.rejected ? ` · ${res.summary.rejected} rejected` : ''}.`, 'success');
    } catch (e: any) {
      setIngestError(e?.message || 'Document ingestion failed.');
      toast(e?.message || 'Document ingestion failed.', 'error');
    } finally {
      setIngesting(false);
    }
  };

  const removeDoc = async (d: LearnedDoc) => {
    if (!window.confirm(`Delete "${d.title}" from the local knowledge library? It will no longer be retrievable.`)) return;
    try {
      await api.del(`/api/knowledge/${encodeURIComponent(d.id)}`);
      toast('Learned document deleted.', 'success');
      if (expandedId === d.id) setExpandedId(null);
      if (compareA === d.id) setCompareA('');
      if (compareB === d.id) setCompareB('');
      bumpData();
      await loadDocs();
    } catch (e: any) {
      toast(e?.message || 'Could not delete the document.', 'error');
    }
  };

  const runCompare = async () => {
    if (!compareA || !compareB) {
      setCompareError('Choose two learned documents to compare.');
      return;
    }
    if (compareA === compareB) {
      setCompareError('Choose two different documents.');
      return;
    }
    setComparing(true);
    setCompareError(null);
    setCompareResult(null);
    setSavedCompareId(null);
    try {
      const res = await api.post<any>('/api/learning/compare', { idA: compareA, idB: compareB });
      setCompareResult(res);
      toast('Lexical comparison ready. This compares vocabulary, summaries and metadata — not meaning.', 'success');
    } catch (e: any) {
      setCompareError(e?.message || 'Comparison failed.');
      toast(e?.message || 'Comparison failed.', 'error');
    } finally {
      setComparing(false);
    }
  };

  const saveCompareReport = async () => {
    if (!compareResult) return;
    try {
      const md = compareMarkdown(compareResult);
      const res = await api.post<{ report: any }>('/api/reports', {
        kind: 'learning',
        title: `Learning comparison: ${compareResult.a.title} vs ${compareResult.b.title}`,
        summary: `Lexical comparison · ${Math.round(compareResult.overlap * 100)}% shared key terms · ${compareResult.sharedKeywords.length} shared / ${compareResult.uniqueA.length + compareResult.uniqueB.length} distinct terms`,
        markdown: md,
        data: { aId: compareResult.a.id, bId: compareResult.b.id, overlap: compareResult.overlap },
        createdBy: 'NEXA Learning Lab',
        tags: ['learning', 'lexical-comparison', 'local-evidence'],
      });
      setSavedCompareId(res.report.id);
      bumpData();
      toast(`Comparison saved to Reports as ${res.report.id}.`, 'success');
    } catch (e: any) {
      toast(e?.message || 'Could not save the report.', 'error');
    }
  };

  const coverage = useMemo(() => {
    const counts = new Map<string, number>();
    for (const d of allDocs) for (const k of d.metadata?.keywords || []) counts.set(k, (counts.get(k) || 0) + 1);
    return [...counts.entries()].filter(([, n]) => n >= 1).sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, 14);
  }, [allDocs]);

  const totalWords = allDocs.reduce((n, d) => n + (d.metadata?.wordCount || 0), 0);

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="NEXA learning & research · one brain"
        title="Learning Lab"
        subtitle="Explore approved documents with NEXA: process them locally, retrieve what was acquired, compare records and identify gaps. Learning is real document processing — deterministic extraction, indexing and lexical analysis — not neural training or simulated comprehension."
        right={
          <>
            <Link to="/research-lab" className="btn-ghost btn-sm"><FlaskConical size={13} /> Structured research</Link>
            <Link to="/memory-identity" className="btn-ghost btn-sm"><Layers size={13} /> Memory &amp; Identity</Link>
            <button type="button" className="btn-gold btn-sm" onClick={() => askNexa('What have you learned from my documents?')}><Sparkles size={13} /> Ask NEXA what it learned</button>
          </>
        }
      />

      <Callout tone="honesty" icon={<GraduationCap size={15} />} title="Actual document processing vs simulated learning — stated clearly">
        <strong className="text-ink-100">Actually performed locally:</strong> plain-text/Markdown/HTML/JSON/CSV/log extraction, SHA-256 fingerprinting, duplicate detection, word and section counts, keyword frequency, extractive summary (selected sentences), persistent local storage, lexical retrieval and side-by-side comparison. <strong className="text-ink-100">Not performed / not claimed:</strong> neural network training or fine-tuning, semantic/embedding understanding, OCR or PDF/Office parsing, autonomous web learning, cloud model updates or hidden reasoning. <strong className="text-ink-100">Future:</strong> semantic indexing, multilingual learning and optional model-assisted synthesis behind citation checks and human approval.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.92fr)_minmax(0,1.08fr)]">
        {/* Ingest */}
        <div className="space-y-5">
          <Panel className="p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="label text-gold-400/90">Learn from approved documents</div>
                <h3 className="mt-0.5 text-[15px] font-semibold text-white">Ingest text into NEXA's local knowledge</h3>
              </div>
              <div className="flex gap-2">
                <input ref={inputRef} type="file" multiple className="hidden" onChange={onUpload} accept=".md,.markdown,.txt,.json,.csv,.log,.html,.htm" />
                <button type="button" className="btn-ghost btn-sm" onClick={() => inputRef.current?.click()}><Upload size={13} /> Upload text files</button>
                <button
                  type="button"
                  className="btn-ghost btn-sm"
                  onClick={() => {
                    if (!sampleLoaded) {
                      addFiles(SAMPLE_DOCS);
                      setSampleLoaded(true);
                      toast('3 synthetic sample documents added to the approval queue. Review them and confirm authorisation.', 'info');
                    }
                  }}
                  disabled={sampleLoaded}
                >
                  <Sparkles size={13} /> Add sample documents
                </button>
              </div>
            </div>

            <p className="mb-3 text-[12px] leading-relaxed text-ink-400">
              Supported: <span className="font-mono text-[11px] text-ink-200">.md .markdown .txt .json .csv .log .html</span> · up to 10 files, 300 KB each. PDFs, Office files and images are not parsed. Sample documents are synthetic training notes for this demonstration.
            </p>

            <div className="mb-3 rounded-xl border border-dashed border-white/12 bg-white/[0.015] p-3">
              <div className="flex items-center justify-between gap-2">
                <span className="label">Or paste a document</span>
                <input className="input !w-auto max-w-[200px] !py-1.5 font-mono text-[11px]" value={pasteName} onChange={(e) => setPasteName(e.target.value)} maxLength={80} aria-label="Pasted document file name" />
              </div>
              <textarea className="input-mono mt-2 min-h-[90px] resize-y" value={pasteText} onChange={(e) => setPasteText(e.target.value)} maxLength={120000} placeholder="Paste authorised text here (Markdown or plain text)…" aria-label="Paste document text" />
              <div className="mt-2 flex justify-end">
                <button type="button" className="btn-subtle btn-sm" onClick={addPasted} disabled={pasteText.trim().length < 40}><FileText size={13} /> Add to queue</button>
              </div>
            </div>

            {files.length > 0 && (
              <div className="mb-3">
                <div className="label mb-1.5">Approval queue ({files.length})</div>
                <div className="space-y-1.5">
                  {files.map((f) => (
                    <div key={f.name} className="flex items-center gap-2.5 rounded-xl border border-white/[0.07] bg-white/[0.02] px-3 py-2.5">
                      <FileText size={14} className="shrink-0 text-electric-300" />
                      <div className="min-w-0 flex-1">
                        <div className="truncate font-mono text-[11.5px] text-ink-100">{f.name}</div>
                        <div className="text-[10px] text-ink-500">{(f.bytes || new Blob([f.content]).size).toLocaleString()} bytes · {f.content.trim().split(/\s+/).filter(Boolean).length.toLocaleString()} words · preview: {f.content.replace(/\s+/g, ' ').slice(0, 90)}…</div>
                      </div>
                      <button type="button" onClick={() => setFiles((prev) => prev.filter((x) => x.name !== f.name))} className="text-ink-500 hover:text-danger" aria-label={`Remove ${f.name}`}><X size={14} /></button>
                    </div>
                  ))}
                </div>
              </div>
            )}

            <div className="grid gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="label mb-1 block">Category</span>
                <select className="input text-[12px]" value={category} onChange={(e) => setCategory(e.target.value)}>
                  {CATEGORY_OPTIONS.map((c) => <option key={c} value={c}>{c}</option>)}
                </select>
              </label>
              <label className="block">
                <span className="label mb-1 block">Extra tags (optional)</span>
                <input className="input" value={tags} onChange={(e) => setTags(e.target.value)} placeholder="e.g. team-notes, zero-trust" />
              </label>
            </div>
            <label className="mt-3 block">
              <span className="label mb-1 block">Context note (optional)</span>
              <input className="input" value={note} onChange={(e) => setNote(e.target.value)} maxLength={280} placeholder="Why are you learning from this document?" />
            </label>

            <label className="mt-3 flex cursor-pointer items-start gap-2.5 rounded-xl border border-gold-500/20 bg-gold-500/[0.035] px-3.5 py-3">
              <input type="checkbox" checked={approved} onChange={(e) => setApproved(e.target.checked)} className="mt-0.5 h-3.5 w-3.5 accent-gold-500" />
              <span>
                <span className="flex items-center gap-1.5 text-[12px] font-semibold text-ink-100"><ShieldCheck size={13} className="text-gold-300" /> Approval required before ingestion</span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-ink-400">I confirm I am authorised to process these documents locally and understand they will be stored as plain text in this workspace for retrieval. NEXA will not train a model or upload them anywhere.</span>
              </span>
            </label>

            {ingestError && <p className="mt-3 text-[12px] text-danger">{ingestError}</p>}

            <div className="mt-4 flex flex-wrap items-center justify-between gap-2">
              <div className="text-[10.5px] leading-snug text-ink-500">Ingestion is deterministic and local. You can delete learned documents at any time.</div>
              <button type="button" onClick={ingest} disabled={ingesting || files.length === 0 || !approved} className="btn-gold btn-sm" title={!approved ? 'Confirm authorisation first' : undefined}>
                {ingesting ? <Spinner size={13} /> : <GraduationCap size={14} />}
                {ingesting ? 'Processing documents…' : `Ingest ${files.length || ''} approved document${files.length === 1 ? '' : 's'}`}
              </button>
            </div>
          </Panel>

          {ingestResult && (
            <Panel className="p-5">
              <div className="mb-3 flex items-center justify-between gap-2">
                <div>
                  <div className="label text-safe">Ingestion result</div>
                  <h3 className="mt-0.5 text-[14px] font-semibold text-white">
                    {ingestResult.summary.ingested} learned · {ingestResult.summary.duplicates} duplicate(s) · {ingestResult.summary.rejected} rejected · {ingestResult.summary.totalWords.toLocaleString()} words
                  </h3>
                </div>
                <span className="chip border-safe/25 bg-safe/[0.06] text-[10px] text-safe"><CheckCircle2 size={11} /> approval recorded</span>
              </div>
              <div className="space-y-2">
                {ingestResult.documents.map((d: any, i: number) => (
                  <div key={i} className={cls('rounded-xl border px-3.5 py-2.5', d.status === 'learned' ? 'border-safe/20 bg-safe/[0.04]' : d.status === 'duplicate' ? 'border-gold-500/20 bg-gold-500/[0.04]' : 'border-danger/20 bg-danger/[0.04]')}>
                    <div className="flex flex-wrap items-center gap-2 text-[12px]">
                      <span className="font-semibold text-ink-100">{d.title || d.name}</span>
                      <span className={cls('chip text-[9px] uppercase', d.status === 'learned' ? 'border-safe/30 text-safe' : d.status === 'duplicate' ? 'border-gold-500/30 text-gold-300' : 'border-danger/30 text-[#ff8a95]')}>{d.status}</span>
                      {d.status === 'learned' && <span className="font-mono text-[10px] text-ink-500">{d.entryId} · sha256 {d.sha256Short}… · {d.wordCount} words · {d.chunkCount} section(s)</span>}
                    </div>
                    {d.status === 'learned' && (
                      <>
                        <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-300">{d.summary}</p>
                        <div className="mt-1.5 flex flex-wrap gap-1">{(d.keywords || []).map((k: string) => <span key={k} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-300">{k}</span>)}</div>
                      </>
                    )}
                    {d.status !== 'learned' && <p className="mt-1 text-[11px] leading-snug text-ink-400">{d.reason}</p>}
                  </div>
                ))}
              </div>
              <p className="mt-3 text-[10.5px] leading-relaxed text-ink-500">{ingestResult.summary.note}</p>
              <div className="mt-2 text-[10.5px] italic leading-relaxed text-ink-500">Limits: {ingestResult.limitations[1]} {ingestResult.limitations[2]}</div>
            </Panel>
          )}

          <Panel className="p-5">
            <div className="label mb-2 text-gold-400/90">What learning means here vs future</div>
            <div className="grid gap-2 sm:grid-cols-2">
              <div className="rounded-xl border border-safe/20 bg-safe/[0.03] p-3">
                <div className="mb-1.5 flex items-center gap-1.5 text-[11.5px] font-semibold text-safe"><CheckCircle2 size={13} /> Actual today</div>
                <ul className="space-y-1 text-[10.5px] leading-relaxed text-ink-300">
                  <li>• Text extraction, SHA-256 and duplicate detection</li>
                  <li>• Word, line and section statistics</li>
                  <li>• Keyword frequency + extractive sentence summary</li>
                  <li>• Local storage &amp; lexical retrieval</li>
                  <li>• Side-by-side lexical comparison + report</li>
                </ul>
              </div>
              <div className="rounded-xl border border-white/10 bg-white/[0.02] p-3">
                <div className="mb-1.5 flex items-center gap-1.5 text-[11.5px] font-semibold text-ink-200"><Sparkles size={13} className="text-gold-300" /> Future research — not claimed</div>
                <ul className="space-y-1 text-[10.5px] leading-relaxed text-ink-400">
                  <li>• Neural training / fine-tuning / model updates</li>
                  <li>• Semantic understanding &amp; embeddings</li>
                  <li>• PDF, Office, image OCR ingestion</li>
                  <li>• Multilingual document understanding</li>
                  <li>• Autonomous web learning with citation checks</li>
                </ul>
              </div>
            </div>
          </Panel>
        </div>

        {/* Knowledge */}
        <div className="space-y-5">
          <Panel className="p-5">
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="label text-electric-300">Acquired knowledge</div>
                <h3 className="mt-0.5 text-[15px] font-semibold text-white">Retrieve what NEXA learned</h3>
              </div>
              <div className="flex items-center gap-2">
                <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">{allDocs.length} document{allDocs.length === 1 ? '' : 's'} · {totalWords.toLocaleString()} words</span>
                <button type="button" className="btn-subtle btn-sm" onClick={loadDocs}><RefreshCw size={12} /></button>
              </div>
            </div>

            <div className="relative mb-3">
              <Search size={15} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-500" />
              <input value={query} onChange={(e) => setQuery(e.target.value)} className="input !pl-9" placeholder="Search learned documents — e.g. “zero trust segmentation”, “containment approval”…" aria-label="Search learned documents" />
              {query && <button type="button" onClick={() => setQuery('')} className="absolute right-3 top-1/2 -translate-y-1/2 text-ink-500 hover:text-white" aria-label="Clear search"><X size={14} /></button>}
            </div>

            {docsLoading ? (
              <div className="flex items-center justify-center gap-2 py-8 text-[12px] text-ink-400"><Spinner className="text-electric-300" /> Loading learned documents…</div>
            ) : visibleDocs.length === 0 ? (
              <EmptyState
                icon={<BookOpen size={20} />}
                title={query ? `No learned documents match “${query}”` : 'No learned documents yet'}
                text={query ? 'NEXA only reports matches from documents you have ingested. Clear the search or ingest a relevant document; retrieval is lexical and does not invent results.' : 'Upload or paste approved text documents on the left to build a local, searchable learning corpus. You can also add the synthetic samples.'}
                className="py-8"
              />
            ) : (
              <div className="space-y-2.5">
                {query && <div className="text-[11px] text-ink-400">Showing {visibleDocs.length} lexical match{visibleDocs.length === 1 ? '' : 'es'} for “{query}”. Relevance scores reflect matched terms, not semantic similarity.</div>}
                {visibleDocs.map((d) => {
                  const open = expandedId === d.id;
                  const meta = d.metadata || {};
                  return (
                    <div key={d.id} className={cls('rounded-xl border transition', open ? 'border-electric-400/30 bg-navy-900/60' : 'border-white/[0.07] bg-white/[0.02]')}>
                      <button type="button" onClick={() => setExpandedId(open ? null : d.id)} className="flex w-full items-start gap-3 p-3.5 text-left" aria-expanded={open}>
                        <span className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><FileText size={15} /></span>
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="text-[12.5px] font-semibold text-ink-100">{d.title}</span>
                            <span className="chip border-gold-500/20 bg-gold-500/[0.05] text-[9px] text-gold-300">learned document</span>
                            {query && typeof d.relevance === 'number' && d.relevance > 0 && <span className="chip border-electric-400/25 bg-electric-500/[0.06] text-[9px] text-electric-300">relevance {d.relevance}</span>}
                          </span>
                          <span className="mt-1 block text-[11.5px] leading-relaxed text-ink-300">{d.summary}</span>
                          <span className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-ink-500">
                            <span>{meta.wordCount ?? '?'} words · {meta.chunkCount ?? '?'} section(s) · {meta.fileName || d.source?.name}</span>
                            <span>{formatDate(meta.ingestedAt || d.createdAt)}</span>
                            {typeof d.relevance === 'number' && d.matchedTerms?.length ? <span className="text-electric-300/80">matched: {d.matchedTerms.join(', ')}</span> : null}
                          </span>
                        </span>
                        <ChevronDown size={15} className={cls('mt-1 shrink-0 text-ink-500 transition-transform', open && 'rotate-180')} />
                      </button>
                      {open && (
                        <div className="border-t border-white/[0.06] px-4 pb-4 pt-3.5">
                          <div className="mb-2 flex flex-wrap gap-1">{(meta.keywords || []).map((k: string) => <span key={k} className="rounded bg-white/[0.04] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-300">{k}</span>)}</div>
                          <div className="max-h-[220px] overflow-y-auto whitespace-pre-line rounded-lg border border-white/[0.06] bg-navy-950/60 p-3 text-[11.5px] leading-relaxed text-ink-200">{d.content}</div>
                          <div className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10px] text-ink-500">
                            <span>Source: {d.source?.name}</span>
                            {meta.sha256 && <span className="font-mono">sha256 {String(meta.sha256).slice(0, 20)}…</span>}
                            <span>Method: deterministic local ingestion — no model training</span>
                          </div>
                          <div className="mt-3 flex flex-wrap gap-2">
                            <button type="button" className="btn-ghost btn-sm" onClick={() => { setCompareA(d.id); setCompareB((prev) => (prev === d.id ? '' : prev || allDocs.find((x) => x.id !== d.id)?.id || '')); toast(`"${d.title}" selected as comparison side A.`, 'info'); }}><Columns2 size={13} /> Use as side A</button>
                            <button type="button" className="btn-ghost btn-sm" onClick={() => { setCompareB(d.id); setCompareA((prev) => (prev === d.id ? '' : prev || allDocs.find((x) => x.id !== d.id)?.id || '')); toast(`"${d.title}" selected as comparison side B.`, 'info'); }}><Columns2 size={13} /> Use as side B</button>
                            <button type="button" className="btn-danger btn-sm" onClick={() => removeDoc(d)}><Trash2 size={13} /> Delete document</button>
                          </div>
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}

            {coverage.length > 0 && (
              <div className="mt-4 border-t border-white/[0.06] pt-3.5">
                <div className="label mb-2">Coverage themes across learned documents</div>
                <div className="flex flex-wrap gap-1.5">
                  {coverage.map(([term, n]) => (
                    <span key={term} className="chip border-white/10 bg-white/[0.025] text-[10px] text-ink-300">{term} <span className="font-mono text-[9px] text-ink-500">×{n}</span></span>
                  ))}
                </div>
                <p className="mt-2 text-[10.5px] leading-relaxed text-ink-500">Frequent terms show what the current corpus emphasises. Absence of a term does not prove a missing concept; use comparison and the Research Lab for structured gap analysis.</p>
              </div>
            )}
          </Panel>

          {/* Compare */}
          <Panel className="p-5">
            <div className="mb-3 flex items-start justify-between gap-2">
              <div>
                <div className="label text-gold-400/90">Compare information &amp; identify gaps</div>
                <h3 className="mt-0.5 text-[15px] font-semibold text-white">Side-by-side lexical comparison</h3>
              </div>
              <Columns2 size={18} className="text-gold-300" />
            </div>
            {allDocs.length < 2 ? (
              <p className="text-[12px] leading-relaxed text-ink-400">Ingest at least two documents to compare them. Comparison lines up summaries, key terms, opening excerpts, source metadata and vocabulary overlap. It highlights terms unique to each side as possible gaps in emphasis — it does not claim to understand meaning.</p>
            ) : (
              <>
                <div className="grid gap-2.5 sm:grid-cols-[1fr_1fr_auto] sm:items-end">
                  <label className="block">
                    <span className="label mb-1 block">Side A</span>
                    <select className="input text-[12px]" value={compareA} onChange={(e) => setCompareA(e.target.value)}>
                      <option value="">Choose document…</option>
                      {allDocs.map((d) => <option key={d.id} value={d.id}>{d.title}</option>)}
                    </select>
                  </label>
                  <label className="block">
                    <span className="label mb-1 block">Side B</span>
                    <select className="input text-[12px]" value={compareB} onChange={(e) => setCompareB(e.target.value)}>
                      <option value="">Choose document…</option>
                      {allDocs.map((d) => <option key={d.id} value={d.id}>{d.title}</option>)}
                    </select>
                  </label>
                  <button type="button" onClick={runCompare} disabled={comparing || !compareA || !compareB} className="btn-gold btn-sm h-[42px]">
                    {comparing ? <Spinner size={13} /> : <Scale size={14} />} {comparing ? 'Comparing…' : 'Compare'}
                  </button>
                </div>
                {compareError && <p className="mt-2 text-[12px] text-danger">{compareError}</p>}

                {compareResult && (
                  <div className="mt-4 space-y-3">
                    <div className="grid gap-2.5 sm:grid-cols-2">
                      <div className="rounded-xl border border-electric-400/20 bg-electric-500/[0.04] p-3">
                        <div className="label mb-1 text-electric-300">Side A</div>
                        <div className="text-[12.5px] font-semibold text-ink-100">{compareResult.a.title}</div>
                        <div className="mt-1 text-[10.5px] text-ink-400">{compareResult.a.source}{compareResult.a.words ? ` · ${compareResult.a.words} words` : ''}</div>
                      </div>
                      <div className="rounded-xl border border-gold-500/20 bg-gold-500/[0.04] p-3">
                        <div className="label mb-1 text-gold-300">Side B</div>
                        <div className="text-[12.5px] font-semibold text-ink-100">{compareResult.b.title}</div>
                        <div className="mt-1 text-[10.5px] text-ink-400">{compareResult.b.source}{compareResult.b.words ? ` · ${compareResult.b.words} words` : ''}</div>
                      </div>
                    </div>
                    <div className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5">
                      <div className="flex items-center justify-between gap-2 text-[11.5px]">
                        <span className="font-semibold text-ink-100">Lexical keyword overlap</span>
                        <span className="font-mono text-gold-300">{Math.round(compareResult.overlap * 100)}%</span>
                      </div>
                      <div className="mt-2"><ConfidenceBar value={compareResult.overlap} showLabel={false} /></div>
                      <div className="mt-2 text-[10.5px] leading-relaxed text-ink-500">Shared vocabulary only — not semantic similarity or agreement. A low overlap may simply mean the documents cover different topics.</div>
                    </div>
                    <div className="grid gap-2.5 sm:grid-cols-3">
                      <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                        <div className="label mb-1.5">Shared terms ({compareResult.sharedKeywords.length})</div>
                        <div className="flex flex-wrap gap-1">{compareResult.sharedKeywords.length ? compareResult.sharedKeywords.map((k: string) => <span key={k} className="rounded bg-safe/10 px-1.5 py-0.5 font-mono text-[9.5px] text-safe">{k}</span>) : <span className="text-[10.5px] text-ink-500">None</span>}</div>
                      </div>
                      <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                        <div className="label mb-1.5">Only in A ({compareResult.uniqueA.length})</div>
                        <div className="flex flex-wrap gap-1">{compareResult.uniqueA.length ? compareResult.uniqueA.map((k: string) => <span key={k} className="rounded bg-electric-500/10 px-1.5 py-0.5 font-mono text-[9.5px] text-electric-300">{k}</span>) : <span className="text-[10.5px] text-ink-500">None</span>}</div>
                      </div>
                      <div className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                        <div className="label mb-1.5">Only in B ({compareResult.uniqueB.length})</div>
                        <div className="flex flex-wrap gap-1">{compareResult.uniqueB.length ? compareResult.uniqueB.map((k: string) => <span key={k} className="rounded bg-gold-500/10 px-1.5 py-0.5 font-mono text-[9.5px] text-gold-300">{k}</span>) : <span className="text-[10.5px] text-ink-500">None</span>}</div>
                      </div>
                    </div>
                    <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                      <table className="w-full text-left text-[11.5px]">
                        <thead className="bg-white/[0.03] text-[10px] uppercase tracking-wider text-ink-400">
                          <tr><th className="w-[130px] px-3 py-2">Dimension</th><th className="px-3 py-2">{compareResult.a.title}</th><th className="px-3 py-2">{compareResult.b.title}</th></tr>
                        </thead>
                        <tbody>
                          {compareResult.rows.map((r: any, i: number) => (
                            <tr key={i} className="border-t border-white/[0.05] align-top">
                              <td className="px-3 py-2.5 text-[11px] font-semibold text-ink-400">{r.dimension}</td>
                              <td className="px-3 py-2.5 leading-relaxed text-ink-200">{r.a}</td>
                              <td className="px-3 py-2.5 leading-relaxed text-ink-200">{r.b}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    <Callout tone="warning" icon={<AlertTriangle size={14} />}>{compareResult.note}</Callout>
                    <div className="flex flex-wrap items-center gap-2">
                      <button type="button" className="btn-gold btn-sm" onClick={saveCompareReport}>{savedCompareId ? <CheckCircle2 size={13} /> : <Save size={13} />}{savedCompareId ? `Saved ${savedCompareId}` : 'Save comparison report'}</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadFile(`nexa-learning-comparison-${sessionId}.md`, compareMarkdown(compareResult))}><FileText size={13} /> Download markdown</button>
                      <Link to="/reports" className="btn-subtle btn-sm"><ArrowUpRight size={13} /> Reports</Link>
                      <Link to="/research-lab" className="btn-subtle btn-sm"><FlaskConical size={13} /> Run a structured research question</Link>
                    </div>
                  </div>
                )}
              </>
            )}
          </Panel>

          <Panel className="p-5">
            <div className="label mb-2 text-gold-400/90">From learned documents to structured research</div>
            <p className="text-[11.5px] leading-relaxed text-ink-400">
              Learned documents enter the same local knowledge corpus used by the <Link to="/research-lab" className="text-electric-300 hover:text-electric-200">Research Lab</Link> and by NEXA's concept explanations. Ask a research question there to decompose objectives, retrieve evidence excerpts, compare curated concepts, document gaps and save a structured report. Research synthesis remains grounded in retrieved text and never invents sources; document retrieval remains lexical.
            </p>
          </Panel>
        </div>
      </div>
    </div>
  );
}
