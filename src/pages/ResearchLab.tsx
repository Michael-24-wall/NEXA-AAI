import React, { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  ArrowUpRight,
  BookOpen,
  CheckCircle2,
  ClipboardList,
  Copy,
  Download,
  ExternalLink,
  FileText,
  FlaskConical,
  LibraryBig,
  ListChecks,
  MessageSquareText,
  Play,
  Scale,
  Search,
  Sparkles,
  Target,
  TriangleAlert,
} from 'lucide-react';
import { api, copyText, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { ResearchReport } from '../lib/types';
import { Markdown } from '../components/Markdown';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

const EXAMPLES = [
  'How should a small team prepare for ransomware?',
  'Compare SAST and DAST',
  'What is the difference between symmetric and asymmetric encryption?',
  'Explain zero trust architecture',
  'What are the latest threats to TLS 1.2?',
  'How do I store passwords securely?',
];

export default function ResearchLab() {
  const { askNexa, bumpData, toast } = useApp();
  const [question, setQuestion] = useState('');
  const [result, setResult] = useState<ResearchReport | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [references, setReferences] = useState<any[]>([]);
  const [showMarkdown, setShowMarkdown] = useState(false);

  useEffect(() => {
    api.get<{ references: any[] }>('/api/research/references').then((d) => setReferences(d.references)).catch(() => setReferences([]));
  }, []);

  const run = async (q?: string) => {
    const query = (q ?? question).trim();
    if (!query) {
      toast('Enter a research question first.', 'error');
      return;
    }
    if (q) setQuestion(q);
    setLoading(true);
    setError(null);
    setShowMarkdown(false);
    try {
      const res = await api.post<ResearchReport>('/api/research/run', { question: query });
      setResult(res);
      window.setTimeout(() => document.getElementById('research-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      bumpData();
      toast(`Research report saved (${res.savedReportId}). ${res.sources.length} local source(s) matched.`, res.sources.length ? 'success' : 'info');
    } catch (e: any) {
      setError(e?.message || 'The research workflow failed.');
      toast(e?.message || 'The research workflow failed.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const download = () => {
    if (!result) return;
    downloadFile(`nexa-research-${result.researchId}.md`, result.markdown);
  };

  const copy = async () => {
    if (!result) return;
    const ok = await copyText(result.markdown);
    toast(ok ? 'Research report markdown copied.' : 'Clipboard unavailable.', ok ? 'success' : 'error');
  };

  const comp = result?.comparison;
  const compLabels = comp?.topicLabels || comp?.topics?.map((t: any) => t.title) || ['Option A', 'Option B'];

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · G"
        title="Research Lab"
        subtitle="A controlled research workflow and a curated reference library. NEXA decomposes a question into objectives, retrieves local evidence, compares concepts, documents gaps and saves a structured report — without pretending to browse the web."
      />

      <Callout tone="honesty" icon={<BookOpen size={15} />} title="Research scope — stated before you read the answer">
        This workflow searches a <strong className="text-ink-100">local curated knowledge base</strong> of concise defensive-security summaries and your own saved notes. Synthesis is deterministic template composition over retrieved excerpts. <strong className="text-ink-100">No live web search, academic database, external LLM or browsing is performed.</strong> References below are listed for you to consult and are not fetched or verified during a run. If the local corpus lacks coverage, the report says so.
      </Callout>

      {/* Question input */}
      <Panel className="p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <div className="label text-gold-400/90">Autonomous research workspace</div>
            <p className="mt-1 text-[12.5px] text-ink-300">Enter a cybersecurity research question. Comparisons like “compare X and Y” are detected automatically.</p>
          </div>
          <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400"><FlaskConical size={11} /> deterministic workflow</span>
        </div>
        <div className="flex flex-col gap-2.5 sm:flex-row">
          <textarea
            value={question}
            onChange={(e) => setQuestion(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && (e.ctrlKey || e.metaKey)) run();
            }}
            rows={2}
            maxLength={500}
            className="input min-h-[58px] flex-1 resize-y text-[13.5px]"
            placeholder="Ask a research question, e.g. “Compare SAST and DAST for a small team”"
            aria-label="Research question"
          />
          <button type="button" onClick={() => run()} disabled={loading || !question.trim()} className="btn-gold h-fit shrink-0 sm:self-stretch">
            {loading ? <Spinner size={15} /> : <Play size={15} />} {loading ? 'Researching…' : 'Run research workflow'}
          </button>
        </div>
        <div className="mt-3 flex flex-wrap gap-1.5">
          <span className="label mr-1 self-center">Try</span>
          {EXAMPLES.map((ex) => (
            <button key={ex} type="button" onClick={() => run(ex)} disabled={loading} className="rounded-lg border border-white/10 bg-white/[0.025] px-2.5 py-1.5 text-left text-[11px] text-ink-300 transition hover:border-electric-400/40 hover:text-white disabled:opacity-50">
              {ex}
            </button>
          ))}
        </div>
        {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
      </Panel>

      {loading && (
        <Panel className="p-6">
          <div className="flex items-center gap-3 text-[13px] text-ink-200"><Spinner className="text-electric-300" /> Decomposing objectives, searching local knowledge and extracting evidence…</div>
          <div className="mt-3 grid gap-1.5 text-[11px] text-ink-500 sm:grid-cols-3">
            <div>1 · Understand question &amp; intent</div>
            <div>2 · Retrieve matching local sources</div>
            <div>3 · Extract evidence &amp; identify gaps</div>
          </div>
        </Panel>
      )}

      {!result && !loading && (
        <EmptyState icon={<Search size={20} />} title="Ask a question to start a controlled research run" text="The report will contain objectives, matched sources with excerpts, a synthesis, optional comparison table, explicit knowledge gaps, next steps and a saved report ID. If nothing in the local corpus matches, the gap is the finding." />
      )}

      {result && (
        <div id="research-results" className="scroll-mt-24 grid gap-5 xl:grid-cols-[minmax(0,1.42fr)_minmax(0,0.58fr)]">
          {/* Report */}
          <div className="min-w-0 space-y-4">
            <Panel className="p-5">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0">
                  <div className="label text-gold-400/90">Research report · {result.researchId}</div>
                  <h2 className="mt-1.5 text-balance text-[20px] font-semibold leading-snug tracking-tight text-white">{result.title}</h2>
                  <div className="mt-2 flex flex-wrap items-center gap-1.5 text-[10.5px]">
                    <span className="chip border-white/10 bg-white/[0.03] text-ink-300"><ClipboardList size={11} /> {result.objectives.length} objectives</span>
                    <span className="chip border-white/10 bg-white/[0.03] text-ink-300"><LibraryBig size={11} /> {result.sources.length} local source{result.sources.length === 1 ? '' : 's'} matched</span>
                    <span className="chip border-white/10 bg-white/[0.03] text-ink-300"><Target size={11} /> intent: {result.intent?.type || 'general'}</span>
                    <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><Scale size={11} /> {result.confidence?.label}</span>
                    {result.savedReportId && <span className="chip border-safe/25 bg-safe/[0.06] text-safe"><CheckCircle2 size={11} /> saved: {result.savedReportId}</span>}
                  </div>
                </div>
                <div className="flex flex-wrap gap-2">
                  <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`Explain the research report on "${result.question}".`)}><MessageSquareText size={13} /> Ask NEXA</button>
                  <button type="button" className="btn-ghost btn-sm" onClick={copy}><Copy size={13} /> Copy</button>
                  <button type="button" className="btn-ghost btn-sm" onClick={download}><Download size={13} /> Download .md</button>
                  <Link to="/reports" className="btn-ghost btn-sm"><FileText size={13} /> Reports</Link>
                </div>
              </div>
              <p className="mt-3 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5 text-[11px] leading-relaxed text-ink-400">{result.scopeNote}</p>
            </Panel>

            <Panel className="p-5">
              <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><ClipboardList size={15} className="text-electric-300" /> Research objectives</div>
              <ol className="space-y-1.5">
                {result.objectives.map((o, i) => (
                  <li key={i} className="flex gap-2.5 text-[12.5px] leading-relaxed text-ink-200">
                    <span className="mt-0.5 flex h-4.5 w-4.5 shrink-0 items-center justify-center rounded-md border border-white/10 bg-white/[0.03] font-mono text-[9.5px] text-gold-300" style={{ width: 18, height: 18 }}>{i + 1}</span>
                    {o}
                  </li>
                ))}
              </ol>
            </Panel>

            {comp && (
              <Panel className="p-5">
                <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Scale size={15} className="text-gold-300" /> Comparison</div>
                {comp.available ? (
                  <>
                    <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                      <table className="w-full text-left text-[12px]">
                        <thead>
                          <tr className="bg-white/[0.03]">
                            <th className="w-[150px] border-b border-white/[0.07] px-3 py-2.5 text-[10.5px] uppercase tracking-wider text-ink-400">Dimension</th>
                            <th className="border-b border-white/[0.07] px-3 py-2.5 font-semibold text-electric-200">{compLabels[0]}</th>
                            <th className="border-b border-white/[0.07] px-3 py-2.5 font-semibold text-gold-300">{compLabels[1]}</th>
                          </tr>
                        </thead>
                        <tbody>
                          {comp.rows.map((row: any, i: number) => (
                            <tr key={i} className="border-b border-white/[0.05] align-top last:border-0">
                              <td className="px-3 py-2.5 text-[11px] font-semibold text-ink-400">{row.dimension}</td>
                              <td className="px-3 py-2.5 text-[11.5px] leading-relaxed text-ink-200">{row.a}</td>
                              <td className="px-3 py-2.5 text-[11.5px] leading-relaxed text-ink-200">{row.b}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                    {comp.note && <p className="mt-2 text-[10.5px] italic leading-relaxed text-ink-500">{comp.note}</p>}
                  </>
                ) : (
                  <Callout tone="warning" icon={<TriangleAlert size={14} />}>{comp.note}</Callout>
                )}
              </Panel>
            )}

            <Panel className="p-5">
              <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><BookOpen size={15} className="text-electric-300" /> Evidence collected from local sources</div>
              {result.evidence.length === 0 ? (
                <p className="text-[12px] leading-relaxed text-ink-400">No evidence was retrieved because no local knowledge entry matched this question. The report documents the gap rather than fabricating findings.</p>
              ) : (
                <div className="space-y-3">
                  {result.evidence.map((ev: any) => (
                    <div key={ev.index} className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-4">
                      <div className="flex flex-wrap items-center gap-2 text-[11px]">
                        <span className="chip border-electric-400/25 bg-electric-500/[0.08] text-electric-300">S{ev.index}</span>
                        <span className="font-semibold text-ink-100">{ev.title}</span>
                        <span className="text-ink-500">· {ev.sourceName}</span>
                        {ev.sourceUrl && <a href={ev.sourceUrl} target="_blank" rel="noreferrer noopener" className="ml-auto inline-flex items-center gap-1 text-[10.5px] text-electric-300 hover:text-electric-200"><ExternalLink size={10} /> reference</a>}
                      </div>
                      <div className="mt-2.5 space-y-2">
                        {ev.excerpts.map((q: string, qi: number) => (
                          <blockquote key={qi} className="border-l-2 border-gold-500/50 bg-gold-500/[0.04] px-3 py-2 text-[12px] leading-relaxed text-ink-200">“{q}” <span className="ml-1 font-mono text-[10px] text-gold-400">[S{ev.index}]</span></blockquote>
                        ))}
                      </div>
                      {ev.keyTerms?.length > 0 && (
                        <div className="mt-2 flex flex-wrap items-center gap-1 text-[10px] text-ink-500">Matched terms: {ev.keyTerms.map((t: string) => <span key={t} className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[9.5px] text-ink-400">{t}</span>)}</div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </Panel>

            <Panel className="p-5">
              <div className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Sparkles size={15} className="text-gold-300" /> Synthesis</div>
              <p className="text-[12.5px] leading-relaxed text-ink-200">{result.synthesis}</p>
            </Panel>

            <div className="grid gap-4 lg:grid-cols-2">
              <Panel className="p-5">
                <div className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><TriangleAlert size={15} className="text-warn" /> Knowledge gaps &amp; limitations</div>
                <ul className="space-y-1.5">
                  {result.gaps.map((g, i) => (
                    <li key={i} className="flex items-start gap-2 text-[11.5px] leading-relaxed text-ink-300"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-warn" />{g}</li>
                  ))}
                </ul>
              </Panel>
              <Panel className="p-5">
                <div className="mb-2 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><ListChecks size={15} className="text-safe" /> Recommended next steps</div>
                <ol className="space-y-1.5">
                  {result.nextSteps.map((s, i) => (
                    <li key={i} className="flex gap-2 text-[11.5px] leading-relaxed text-ink-300"><span className="font-mono text-[10px] text-safe">{i + 1}.</span>{s}</li>
                  ))}
                </ol>
              </Panel>
            </div>

            <Panel className="p-5">
              <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><BookOpen size={15} className="text-electric-300" /> Sources matched (local corpus)</div>
              {result.sources.length === 0 ? (
                <p className="text-[12px] text-ink-400">No local knowledge entries matched. No sources were consulted beyond confirming that absence.</p>
              ) : (
                <div className="overflow-x-auto rounded-xl border border-white/[0.07]">
                  <table className="w-full text-left text-[11.5px]">
                    <thead className="bg-white/[0.03] text-[10px] uppercase tracking-wider text-ink-400">
                      <tr><th className="px-3 py-2">Ref</th><th className="px-3 py-2">Source</th><th className="px-3 py-2">Type</th><th className="px-3 py-2">Relevance</th></tr>
                    </thead>
                    <tbody>
                      {result.sources.map((s: any) => (
                        <tr key={s.index} className="border-t border-white/[0.05] align-top">
                          <td className="px-3 py-2 font-mono text-[10.5px] text-electric-300">[S{s.index}]</td>
                          <td className="px-3 py-2"><div className="font-medium text-ink-100">{s.title}</div><div className="text-[10.5px] text-ink-500">{s.publisher}{s.url ? ` · ${s.url}` : ''}</div></td>
                          <td className="px-3 py-2 text-[10.5px] text-ink-400">{s.sourceType || 'local knowledge'}</td>
                          <td className="px-3 py-2 font-mono text-[10.5px] text-ink-300">{s.relevance}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
              {result.references?.length > 0 && (
                <div className="mt-4">
                  <div className="label mb-2">Recommended references — listed, not fetched</div>
                  <div className="space-y-1.5">
                    {result.references.map((r: any, i: number) => (
                      <div key={r.id || i} className="flex flex-wrap items-center gap-x-2 gap-y-0.5 rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2 text-[11.5px]">
                        <span className="font-mono text-[10px] text-ink-500">[R{i + 1}]</span>
                        <span className="font-medium text-ink-100">{r.title}</span>
                        <span className="text-ink-500">— {r.publisher}</span>
                        <a href={r.url} target="_blank" rel="noreferrer noopener" className="ml-auto inline-flex items-center gap-1 text-[10.5px] text-electric-300 hover:text-electric-200"><ArrowUpRight size={11} /> open reference</a>
                        <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-500">not fetched</span>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </Panel>

            <Panel className="overflow-hidden">
              <button type="button" onClick={() => setShowMarkdown((v) => !v)} className="flex w-full items-center justify-between gap-2 px-5 py-3.5 text-left text-[12.5px] font-medium text-ink-200 transition hover:bg-white/[0.02]">
                <span className="inline-flex items-center gap-2"><FileText size={14} className="text-gold-300" /> View full report as markdown</span>
                <span className="text-[11px] text-ink-500">{showMarkdown ? 'Hide' : 'Show'}</span>
              </button>
              {showMarkdown && (
                <div className="border-t border-white/[0.06] bg-navy-950/40 p-5">
                  <Markdown content={result.markdown} />
                </div>
              )}
            </Panel>
          </div>

          {/* Sidebar */}
          <div className="space-y-4">
            <Panel className="p-4">
              <div className="label mb-1.5 text-gold-400/90">How this report was built</div>
              <ol className="space-y-2 text-[11.5px] leading-relaxed text-ink-300">
                <li><span className="font-semibold text-ink-100">1. Decompose.</span> The question is classified (explanation, guidance, comparison or threat-landscape) and turned into explicit objectives.</li>
                <li><span className="font-semibold text-ink-100">2. Retrieve.</span> Token scoring selects matching entries from the local curated corpus and your notes.</li>
                <li><span className="font-semibold text-ink-100">3. Extract.</span> The most relevant sentences from each matched entry become evidence excerpts with source IDs.</li>
                <li><span className="font-semibold text-ink-100">4. Synthesise.</span> Deterministic templates assemble the synthesis and comparison table from those excerpts.</li>
                <li><span className="font-semibold text-ink-100">5. Check &amp; expose gaps.</span> Coverage gaps, unmatched terms and method limits are stated explicitly.</li>
              </ol>
              <div className="mt-3 rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 text-[10.5px] leading-relaxed text-ink-400">
                No external AI model. All sentences are assembled from templates and retrieved text. Questions outside the corpus produce a documented gap, not invented findings.
              </div>
            </Panel>

            <Panel className="p-4">
              <div className="mb-3 flex items-center justify-between gap-2">
                <div>
                  <div className="label text-gold-400/90">Reference library</div>
                  <div className="mt-0.5 text-[12px] font-semibold text-white">Curated public references</div>
                </div>
                <LibraryBig size={17} className="text-ink-500" />
              </div>
              <div className="max-h-[520px] space-y-2 overflow-y-auto pr-1">
                {references.map((r) => (
                  <a key={r.id} href={r.url} target="_blank" rel="noreferrer noopener" className="block rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5 transition hover:border-electric-400/35 hover:bg-electric-500/[0.04]">
                    <div className="flex items-start justify-between gap-2">
                      <span className="text-[11.5px] font-semibold leading-snug text-ink-100">{r.title}</span>
                      <ExternalLink size={11} className="mt-0.5 shrink-0 text-ink-500" />
                    </div>
                    <div className="mt-0.5 text-[10px] text-ink-500">{r.publisher} · {r.category}</div>
                    <div className="mt-1 text-[10.5px] leading-snug text-ink-400">{r.note}</div>
                  </a>
                ))}
              </div>
              <p className="mt-2 text-[10px] leading-snug text-ink-500">External links are real reference locations for follow-up. NEXA does not fetch or verify them during a run.</p>
            </Panel>
          </div>
        </div>
      )}

      {!result && references.length > 0 && (
        <Panel className="p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Curated reference library</div>
              <h3 className="mt-0.5 text-[15px] font-semibold text-white">Where to read further</h3>
            </div>
            <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">not fetched during research runs</span>
          </div>
          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {references.map((r) => (
              <a key={r.id} href={r.url} target="_blank" rel="noreferrer noopener" className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3.5 transition hover:border-electric-400/35">
                <div className="flex items-start justify-between gap-2">
                  <span className="text-[12px] font-semibold text-ink-100">{r.title}</span>
                  <ExternalLink size={12} className="mt-0.5 shrink-0 text-ink-500" />
                </div>
                <div className="mt-1 text-[10px] text-ink-500">{r.publisher} · {r.category}</div>
                <p className="mt-1.5 text-[11px] leading-snug text-ink-400">{r.note}</p>
              </a>
            ))}
          </div>
        </Panel>
      )}
    </div>
  );
}
