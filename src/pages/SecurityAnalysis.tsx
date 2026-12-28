import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import {
  ArrowRight,
  Beaker,
  CheckCircle2,
  ChevronRight,
  FileCode2,
  FileUp,
  FlaskConical,
  Info,
  Layers,
  Lock,
  MessageSquareText,
  Play,
  RefreshCw,
  ScanSearch,
  ShieldAlert,
  Sparkles,
  Terminal,
  Upload,
  X,
} from 'lucide-react';
import { api, readFileAsText } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { CodeAnalysis, Finding, LabAnalysis } from '../lib/types';
import { FindingCard } from '../components/FindingCard';
import { Callout, CodeBlock, ConfidenceBar, EmptyState, Panel, RiskGauge, SectionTitle, SeverityBadge, Spinner, StatCard, StatusPill, TabBar, cls } from '../components/ui';

interface SampleFile {
  name: string;
  content: string;
  bytes?: number;
}
interface CodeSample {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  expected: string;
  group: string;
  files: SampleFile[];
}

function CodeViewer({ files, activeIndex, onActiveChange, highlightLines, findings }: { files: SampleFile[]; activeIndex: number; onActiveChange: (i: number) => void; highlightLines: Record<string, number[]>; findings: Finding[] }) {
  const file = files[activeIndex];
  const lines = useMemo(() => (file ? file.content.split(/\r?\n/) : []), [file]);
  if (!file) return null;
  const hl = new Set(highlightLines[file.name] || []);
  const lineSeverity = new Map<number, string>();
  for (const f of findings) {
    if (f.file === file.name && f.line) {
      if (!lineSeverity.has(f.line)) lineSeverity.set(f.line, f.severity);
    }
  }
  return (
    <div className="min-w-0">
      <div className="no-scrollbar flex gap-1 overflow-x-auto border-b border-white/[0.07] bg-navy-950/50 px-2 pt-2">
        {files.map((f, i) => (
          <button
            key={f.name}
            type="button"
            onClick={() => onActiveChange(i)}
            className={cls('whitespace-nowrap rounded-t-lg border border-b-0 px-3 py-1.5 font-mono text-[11px] transition', i === activeIndex ? 'border-white/10 bg-navy-900 text-electric-300' : 'border-transparent text-ink-400 hover:text-ink-100')}
          >
            {f.name}
          </button>
        ))}
      </div>
      <div className="max-h-[520px] overflow-auto bg-navy-950/70">
        <table className="w-full border-collapse font-mono text-[11.5px] leading-[1.65]">
          <tbody>
            {lines.map((line, i) => {
              const n = i + 1;
              const isHl = hl.has(n);
              const sev = lineSeverity.get(n);
              return (
                <tr key={n} className={cls(isHl && (sev === 'high' || sev === 'critical' ? 'bg-danger/[0.12]' : sev === 'medium' ? 'bg-warn/[0.10]' : 'bg-electric-500/[0.08]'))}>
                  <td className="select-none border-r border-white/[0.05] px-2.5 text-right align-top text-[10.5px] text-ink-600" style={{ width: 42 }}>
                    {n}
                  </td>
                  <td className="select-none px-1.5 align-top" style={{ width: 12 }}>
                    {isHl && <span className={cls('inline-block h-1.5 w-1.5 rounded-full', sev === 'high' || sev === 'critical' ? 'bg-danger' : sev === 'medium' ? 'bg-warn' : 'bg-electric-400')} />}
                  </td>
                  <td className="whitespace-pre-wrap break-anywhere px-2 pr-4 align-top text-ink-200">{line || ' '}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function CodeTab() {
  const { askNexa, bumpData, toast } = useApp();
  const navigate = useNavigate();
  const [samples, setSamples] = useState<CodeSample[]>([]);
  const [files, setFiles] = useState<SampleFile[]>([]);
  const [selectedSample, setSelectedSample] = useState<string | null>(null);
  const [activeFile, setActiveFile] = useState(0);
  const [result, setResult] = useState<CodeAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [sevFilter, setSevFilter] = useState('all');
  const [catFilter, setCatFilter] = useState('all');
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    api.get<{ samples: CodeSample[] }>('/api/samples/code').then((d) => setSamples(d.samples)).catch(() => setError('Could not load code samples from the backend.'));
  }, []);

  const runAnalysis = useCallback(
    async (sampleId: string | null, customFiles?: SampleFile[]) => {
      setLoading(true);
      setError(null);
      try {
        const payload = sampleId ? { sampleId } : { files: (customFiles ?? files).map((f) => ({ name: f.name, content: f.content })) };
        const res = await api.post<CodeAnalysis>('/api/analyze/code', payload);
        setResult(res);
        window.setTimeout(() => document.getElementById('code-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
        setSevFilter('all');
        setCatFilter('all');
        bumpData();
        toast(`Analysis complete: ${res.summary.totalFindings} finding${res.summary.totalFindings === 1 ? '' : 's'} across ${res.summary.filesScanned} file(s).`, res.summary.totalFindings > 0 ? 'info' : 'success');
        if (sampleId) {
          const sample = samples.find((s) => s.id === sampleId);
          if (sample) setActiveFile(0);
        } else {
          setActiveFile(0);
        }
      } catch (e: any) {
        setError(e?.message || 'Analysis failed.');
        toast(e?.message || 'Analysis failed.', 'error');
      } finally {
        setLoading(false);
      }
    },
    [files, samples, bumpData, toast],
  );

  const chooseSample = async (sample: CodeSample) => {
    setSelectedSample(sample.id);
    setFiles(sample.files.map((f) => ({ name: f.name, content: f.content })));
    setActiveFile(0);
    setResult(null);
    await runAnalysis(sample.id, sample.files);
  };

  const onUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files || []);
    e.target.value = '';
    if (!list.length) return;
    const added: SampleFile[] = [];
    for (const f of list) {
      if (f.size > 400_000) {
        toast(`"${f.name}" is larger than the 400 KB per-file limit and was skipped.`, 'error');
        continue;
      }
      try {
        const content = await readFileAsText(f);
        added.push({ name: f.name, content, bytes: f.size });
      } catch {
        toast(`Could not read "${f.name}".`, 'error');
      }
    }
    if (!added.length) return;
    setSelectedSample(null);
    setResult(null);
    setFiles((prev) => {
      const existing = prev.filter((p) => !added.some((a) => a.name === p.name));
      return [...existing, ...added].slice(0, 12);
    });
    setActiveFile(0);
    toast(`${added.length} file(s) loaded locally. Press "Run static analysis" to scan them.`, 'success');
  };

  const removeFile = (name: string) => {
    setFiles((prev) => prev.filter((f) => f.name !== name));
    setResult(null);
    setSelectedSample(null);
    setActiveFile(0);
  };

  const findings = result?.findings || [];
  const categories = result ? Object.keys(result.summary.categories).sort() : [];
  const filtered = findings.filter((f) => (sevFilter === 'all' || f.severity === sevFilter) && (catFilter === 'all' || f.category === catFilter));
  const highlightLines = useMemo(() => {
    const map: Record<string, number[]> = {};
    for (const f of filtered) {
      if (f.file && f.line) (map[f.file] ||= []).push(f.line);
    }
    return map;
  }, [filtered]);

  const explainFinding = (f: Finding) => {
    void askNexa(`Explain the ${f.category} finding titled "${f.title}"${f.file ? ` in ${f.file}` : ''}.`);
  };

  const sevCounts = result?.summary.severityCounts || {};
  const sevButtons = [
    { id: 'all', label: 'All', count: findings.length },
    { id: 'high', label: 'High', count: (sevCounts.high || 0) + (sevCounts.critical || 0) },
    { id: 'medium', label: 'Medium', count: sevCounts.medium || 0 },
    { id: 'low', label: 'Low', count: sevCounts.low || 0 },
  ];

  return (
    <div className="space-y-5">
      <Callout tone="honesty" icon={<Terminal size={15} />}>
        <strong className="text-ink-100">How this analysis works:</strong> files are scanned by NEXA's built-in rule engine — line-oriented patterns and heuristics with comment skipping, confidence scoring and CWE / OWASP mapping. It is genuine analysis over the text you provide, but it is <em>not</em> a full AST or data-flow engine, so context-dependent issues can be missed. Every finding cites a file, line and evidence snippet for human review. Semgrep is not invoked.
      </Callout>

      {/* Sample picker */}
      <Panel className="p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="label text-gold-400/90">Choose evidence</div>
            <p className="mt-1 text-[12.5px] text-ink-300">Select a synthetic training sample or upload your own source, config or manifest files. Files stay in your local backend session.</p>
          </div>
          <div className="flex flex-wrap gap-2">
            <input ref={inputRef} type="file" multiple className="hidden" onChange={onUpload} accept=".py,.js,.jsx,.ts,.tsx,.mjs,.cjs,.html,.htm,.ejs,.j2,.jinja,.hbs,.json,.yml,.yaml,.toml,.ini,.conf,.cfg,.env,.txt,.rules,.md,.sh,.dockerfile,Dockerfile" />
            <button type="button" className="btn-ghost btn-sm" onClick={() => inputRef.current?.click()}><Upload size={13} /> Upload files</button>
          </div>
        </div>
        <div className="grid gap-2.5 md:grid-cols-3">
          {samples.map((s) => {
            const active = selectedSample === s.id;
            return (
              <button
                key={s.id}
                type="button"
                onClick={() => chooseSample(s)}
                disabled={loading}
                className={cls('rounded-xl border p-3.5 text-left transition-all duration-200 disabled:opacity-60', active ? 'border-gold-500/50 bg-gold-500/[0.06] shadow-gold' : 'border-white/[0.07] bg-white/[0.02] hover:border-electric-400/40 hover:bg-electric-500/[0.04]')}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[12.5px] font-semibold text-ink-100">{s.title}</span>
                  <span className={cls('chip text-[9.5px]', s.group === 'hardened' ? 'border-safe/30 bg-safe/[0.07] text-safe' : 'border-gold-500/25 bg-gold-500/[0.05] text-gold-300')}>{s.group}</span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-ink-500">{s.subtitle}</div>
                <div className="mt-2 text-[11px] leading-snug text-ink-400">{s.description}</div>
                <div className="mt-2 text-[10.5px] text-ink-500">{s.files.length} file(s) · {s.expected}</div>
              </button>
            );
          })}
        </div>
        {files.length > 0 && (
          <div className="mt-3.5 flex flex-wrap items-center gap-1.5 border-t border-white/[0.06] pt-3.5">
            <span className="label mr-1">Loaded</span>
            {files.map((f) => (
              <span key={f.name} className="inline-flex items-center gap-1 rounded-lg border border-white/10 bg-white/[0.03] px-2 py-1 font-mono text-[10.5px] text-ink-200">
                {f.name}
                {!selectedSample && (
                  <button type="button" onClick={() => removeFile(f.name)} className="ml-0.5 text-ink-500 hover:text-danger" aria-label={`Remove ${f.name}`}>
                    <X size={11} />
                  </button>
                )}
              </span>
            ))}
            <div className="ml-auto flex gap-2">
              <button type="button" onClick={() => runAnalysis(selectedSample, files)} disabled={loading || files.length === 0} className="btn-primary btn-sm">
                {loading ? <Spinner size={13} /> : <Play size={13} />}
                {loading ? 'Analysing…' : 'Run static analysis'}
              </button>
            </div>
          </div>
        )}
        {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
      </Panel>

      {loading && !result && (
        <Panel className="flex items-center gap-3 p-6 text-[13px] text-ink-300">
          <Spinner className="text-electric-300" /> Running the NEXA rule engine over {files.length} file(s)…
        </Panel>
      )}

      {!result && !loading && (
        <EmptyState icon={<ScanSearch size={20} />} title="Pick a sample or upload files to begin" text="Results will show a risk gauge, severity breakdown, dependency advisories and evidence-backed findings. Selecting a sample runs the analysis automatically; uploaded files run when you press the button." />
      )}

      {result && (
        <div id="code-results" className="scroll-mt-24 space-y-5">
          {/* Summary panel */}
          <Panel className="p-5">
            <div className="flex flex-col gap-5 lg:flex-row lg:items-center">
              <div className="flex items-center gap-4">
                <RiskGauge score={result.summary.riskScore} rating={result.summary.riskRating} size={108} />
                <div>
                  <div className="label text-gold-400/90">Analysis result</div>
                  <div className="mt-1 text-[15px] font-semibold text-white">{result.summary.totalFindings} finding{result.summary.totalFindings === 1 ? '' : 's'}</div>
                  <div className="mt-1 max-w-md text-[11.5px] leading-relaxed text-ink-400">{result.summary.riskStatement}</div>
                </div>
              </div>
              <div className="grid flex-1 grid-cols-2 gap-2.5 sm:grid-cols-4">
                <StatCard label="High / critical" value={(sevCounts.high || 0) + (sevCounts.critical || 0)} hint="Act before release" accent="red" />
                <StatCard label="Medium" value={sevCounts.medium || 0} hint="Remediate with priority" accent="gold" />
                <StatCard label="Low" value={sevCounts.low || 0} hint="Hardening opportunities" accent="blue" />
                <StatCard label="Lines scanned" value={result.summary.linesScanned} hint={`${result.summary.filesScanned} file(s) · ${result.summary.elapsedMs} ms`} accent="slate" />
              </div>
            </div>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-3.5">
              <div className="flex flex-wrap items-center gap-1.5 text-[10.5px] text-ink-400">
                <span className="chip border-white/10 bg-white/[0.03] text-ink-300"><Terminal size={11} /> {result.summary.analysisTool}</span>
                {result.summary.advisoriesMatched > 0 && (
                  <span className="chip border-gold-500/25 bg-gold-500/[0.05] text-gold-300"><ShieldAlert size={11} /> {result.summary.advisoriesMatched} dependency advisor{result.summary.advisoriesMatched === 1 ? 'y' : 'ies'} (bundled snapshot)</span>
                )}
                <span className="chip border-white/10 bg-white/[0.02] text-ink-400">Semgrep: {result.summary.tooling?.semgrep?.available ? 'installed, not used' : 'not installed'}</span>
              </div>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa('Explain the findings from this code analysis.')}><MessageSquareText size={13} /> Ask NEXA to explain</button>
                <button type="button" className="btn-ghost btn-sm" onClick={() => { navigate('/incident-response'); toast('Your code analysis is available as incident evidence in this session.', 'info'); }}><ShieldAlert size={13} /> Use in incident report</button>
              </div>
            </div>
          </Panel>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,0.92fr)_minmax(0,1.08fr)]">
            {/* Source viewer */}
            <Panel className="min-w-0 overflow-hidden">
              <div className="flex items-center justify-between gap-2 px-4 pb-2 pt-3.5">
                <div className="flex items-center gap-2 text-[12px] font-semibold text-ink-100"><FileCode2 size={14} className="text-electric-300" /> Source with evidence highlights</div>
                <div className="flex items-center gap-2 text-[10px] text-ink-500">
                  <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-danger" /> high</span>
                  <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-warn" /> medium</span>
                  <span className="inline-flex items-center gap-1"><span className="h-1.5 w-1.5 rounded-full bg-electric-400" /> low</span>
                </div>
              </div>
              <CodeViewer files={files} activeIndex={Math.min(activeFile, Math.max(0, files.length - 1))} onActiveChange={setActiveFile} highlightLines={highlightLines} findings={filtered} />
              <div className="border-t border-white/[0.06] px-4 py-2.5 text-[10.5px] leading-relaxed text-ink-500">
                Highlighted lines correspond to findings currently shown on the right. Evidence text is quoted verbatim from the supplied file; nothing is modified.
              </div>
            </Panel>

            {/* Findings */}
            <div className="min-w-0 space-y-3">
              <Panel className="p-3.5">
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Layers size={14} className="text-gold-300" /> Findings <span className="text-ink-500">({filtered.length} shown)</span></div>
                  <select value={catFilter} onChange={(e) => setCatFilter(e.target.value)} className="input !w-auto !py-1.5 text-[11.5px]" aria-label="Filter by category">
                    <option value="all">All categories</option>
                    {categories.map((c) => (
                      <option key={c} value={c}>{c}</option>
                    ))}
                  </select>
                </div>
                <div className="flex flex-wrap gap-1.5">
                  {sevButtons.map((b) => (
                    <button key={b.id} type="button" onClick={() => setSevFilter(b.id)} className={cls('chip transition', sevFilter === b.id ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-200')}>
                      {b.label} <span className="font-mono text-[10px] opacity-70">{b.count}</span>
                    </button>
                  ))}
                </div>
              </Panel>

              {filtered.length === 0 ? (
                <EmptyState icon={<CheckCircle2 size={20} />} title={findings.length === 0 ? 'No issues identified by the implemented rules' : 'No findings match these filters'} text={findings.length === 0 ? 'This is a good sign, but it does not prove the code is secure. The rule engine cannot reason about all context or business logic.' : 'Clear the severity or category filter to see the other findings.'} />
              ) : (
                <div className="space-y-2">
                  {filtered.map((f, i) => (
                    <FindingCard key={f.id || `${f.ruleId}-${i}`} finding={f} defaultOpen={i === 0 && filtered.length <= 6} onExplain={explainFinding} />
                  ))}
                </div>
              )}
              {result.dependencies?.advisories?.length > 0 && (
                <Callout tone="honesty" icon={<Info size={14} />}>
                  Dependency matches use a <strong className="text-ink-100">bundled advisory snapshot</strong> (curated subset of public CVEs / GHSAs, not a live feed). Confirm against NVD, OSV or the vendor advisory before acting on any version match.
                </Callout>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function LabTab() {
  const { askNexa, bumpData, toast } = useApp();
  const [variants, setVariants] = useState<any[]>([]);
  const [safety, setSafety] = useState<any>(null);
  const [target, setTarget] = useState<'vuln' | 'hardened'>('vuln');
  const [result, setResult] = useState<LabAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.get<{ variants: any[]; safety: any }>('/api/samples/lab').then((d) => { setVariants(d.variants); setSafety(d.safety); }).catch(() => undefined);
  }, []);

  const runLab = async (variant: 'vuln' | 'hardened' = target) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.post<LabAnalysis>('/api/analyze/lab', { target: variant });
      setResult(res);
      window.setTimeout(() => document.getElementById('lab-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
      bumpData();
      toast(`Lab assessment complete: ${res.summary.totalFindings} finding${res.summary.totalFindings === 1 ? '' : 's'} on the ${variant === 'vuln' ? 'vulnerable' : 'hardened'} target.`, res.summary.totalFindings === 0 ? 'success' : 'info');
    } catch (e: any) {
      setError(e?.message || 'Lab assessment failed.');
      toast(e?.message || 'Lab assessment failed.', 'error');
    } finally {
      setLoading(false);
    }
  };

  const explain = (f: Finding) => void askNexa(`Explain the "${f.title}" finding from the local lab assessment.${f.category ? ` (${f.category})` : ''}`);

  return (
    <div className="space-y-5">
      <Callout tone="warning" icon={<Lock size={15} />} title="Authorised local laboratory only">
        This scanner sends fixed, benign HTTP GET requests to the synthetic NEXA lab applications on <code className="rounded bg-navy-950/70 px-1 py-0.5 font-mono text-[11px] text-gold-300">127.0.0.1</code> under <code className="rounded bg-navy-950/70 px-1 py-0.5 font-mono text-[11px] text-gold-300">/lab/</code>. It does not probe external systems, inject payloads, brute force or exploit anything. The backend rejects any non-loopback target.
      </Callout>

      <Panel className="p-4 sm:p-5">
        <div className="grid gap-3 md:grid-cols-2">
          {(variants.length ? variants : [{ id: 'vuln', label: 'Intentionally vulnerable lab app', description: '', expected: '', path: '/lab/vuln/' }, { id: 'hardened', label: 'Hardened reference lab app', description: '', expected: '', path: '/lab/hardened/' }]).map((v) => {
            const active = target === v.id;
            return (
              <button key={v.id} type="button" onClick={() => setTarget(v.id)} disabled={loading} className={cls('rounded-xl border p-4 text-left transition disabled:opacity-60', active ? (v.id === 'hardened' ? 'border-safe/45 bg-safe/[0.04]' : 'border-gold-500/45 bg-gold-500/[0.05]') : 'border-white/[0.07] bg-white/[0.02] hover:border-white/20')}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-ink-100">{v.label}</span>
                  <span className={cls('chip text-[9.5px]', v.id === 'hardened' ? 'border-safe/30 bg-safe/[0.07] text-safe' : 'border-gold-500/30 bg-gold-500/[0.06] text-gold-300')}>{v.id === 'hardened' ? 'reference' : 'training target'}</span>
                </div>
                <div className="mt-1 font-mono text-[10.5px] text-ink-500">{v.path}</div>
                <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-400">{v.description}</p>
                <div className="mt-1.5 text-[10.5px] text-ink-500">{v.expected}</div>
              </button>
            );
          })}
        </div>
        <div className="mt-4 flex flex-wrap items-center justify-between gap-3">
          <div className="text-[11px] text-ink-400">
            <span className="inline-flex items-center gap-1.5"><Lock size={12} className="text-safe" /> Loopback only</span> · fixed paths: <span className="font-mono text-[10.5px]">/, /login, /.env, /server-status, /debug, /.git/config</span>
          </div>
          <div className="flex gap-2">
            <a href={`/lab/${target}/`} target="_blank" rel="noreferrer noopener" className="btn-subtle btn-sm">View lab target ↗</a>
            <button type="button" onClick={() => runLab(target)} disabled={loading} className="btn-gold btn-sm">
              {loading ? <Spinner size={13} /> : <Beaker size={14} />}
              {loading ? 'Assessing lab target…' : `Run ${target === 'hardened' ? 'hardened' : 'vulnerable'} lab assessment`}
            </button>
          </div>
        </div>
        {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
      </Panel>

      {!result && !loading && (
        <EmptyState icon={<FlaskConical size={20} />} title="Run an assessment against the controlled lab" text="You will see header checks, cookie attribute checks, exposed development endpoints, bundled dependency advisories and every observed HTTP response as evidence. Run both targets to compare." />
      )}

      {result && (
        <div id="lab-results" className="scroll-mt-24 space-y-5">
          <Panel className="p-5">
            <div className="flex flex-col gap-5 lg:flex-row lg:items-center">
              <div className="flex items-center gap-4">
                <RiskGauge score={result.summary.riskScore} rating={result.summary.riskRating} size={108} />
                <div>
                  <div className="label text-gold-400/90">Dynamic lab assessment</div>
                  <div className="mt-1 text-[15px] font-semibold text-white">{result.target.label}</div>
                  <div className="mt-1 text-[11.5px] leading-relaxed text-ink-400">{result.summary.totalFindings} finding(s) from {result.summary.checksRun} checks · {result.summary.requestsMade} benign GET requests · target <span className="font-mono text-[10.5px]">{result.target.path}</span></div>
                </div>
              </div>
              <div className="grid flex-1 grid-cols-2 gap-2.5 sm:grid-cols-4">
                <StatCard label="Checks failed" value={result.summary.checksFailed} accent={result.summary.checksFailed ? 'red' : 'green'} hint={`${result.summary.checksPassed} passed · ${result.summary.checksWarned} warn`} />
                <StatCard label="High findings" value={(result.summary.severityCounts.high || 0) + (result.summary.severityCounts.critical || 0)} accent="red" />
                <StatCard label="Medium findings" value={result.summary.severityCounts.medium || 0} accent="gold" />
                <StatCard label="Low findings" value={result.summary.severityCounts.low || 0} accent="blue" />
              </div>
            </div>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-3.5">
              <div className="text-[11px] text-ink-400">{result.summary.note}</div>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`Explain the findings from the local lab assessment of the ${result.target.label}.`)}><MessageSquareText size={13} /> Ask NEXA to explain</button>
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`Create an incident report from this lab assessment: ${result.target.label}.`)}><ShieldAlert size={13} /> Draft incident report</button>
              </div>
            </div>
          </Panel>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,0.9fr)_minmax(0,1.1fr)]">
            <div className="space-y-5">
              <Panel className="p-4">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><CheckCircle2 size={14} className="text-safe" /> Checks <span className="text-ink-500">({result.checks.length})</span></div>
                <div className="max-h-[420px] space-y-1.5 overflow-y-auto pr-1">
                  {result.checks.map((c, i) => (
                    <div key={`${c.id}-${i}`} className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
                      <span className="mt-0.5 shrink-0"><StatusPill status={c.status} label={c.status === 'not-applicable' ? 'n/a' : c.status} /></span>
                      <div className="min-w-0 flex-1">
                        <div className="text-[11.5px] font-medium text-ink-100">{c.label}</div>
                        <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400 break-anywhere">{c.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>

              <Panel className="p-4">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Layers size={14} className="text-electric-300" /> Observed response headers</div>
                <div className="space-y-1">
                  {Object.entries(result.headerTable || {}).map(([k, v]) => (
                    <div key={k} className="flex items-start justify-between gap-3 rounded-md px-2 py-1.5 text-[11px] odd:bg-white/[0.02]">
                      <span className="font-mono text-ink-400">{k}</span>
                      {v ? <span className="max-w-[65%] break-anywhere text-right font-mono text-[10.5px] text-ink-200">{v}</span> : <span className="chip border-white/10 bg-white/[0.02] text-[9.5px] text-ink-500">absent</span>}
                    </div>
                  ))}
                </div>
                {result.cookies?.length > 0 && (
                  <div className="mt-3 border-t border-white/[0.06] pt-3">
                    <div className="label mb-1.5">Cookies observed</div>
                    {result.cookies.map((c: any, i: number) => (
                      <div key={i} className="rounded-lg border border-white/[0.06] bg-navy-950/50 px-3 py-2 font-mono text-[10.5px] text-ink-300 break-anywhere">
                        {c.raw}
                        <div className="mt-1 flex flex-wrap gap-1 font-sans">
                          {['HttpOnly', 'Secure', 'SameSite'].map((fl) => (
                            <span key={fl} className={cls('chip text-[9.5px]', c.missing?.includes(fl) ? 'border-danger/30 bg-danger/10 text-[#ff8a95]' : 'border-safe/30 bg-safe/10 text-safe')}>{fl} {c.missing?.includes(fl) ? 'missing' : 'ok'}</span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </Panel>
            </div>

            <div className="min-w-0 space-y-3">
              <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><ShieldAlert size={14} className="text-gold-300" /> Evidence-backed findings <span className="text-ink-500">({result.findings.length})</span></div>
              {result.findings.length === 0 ? (
                <EmptyState icon={<CheckCircle2 size={20} />} title="All implemented checks passed on this target" text="Try the intentionally vulnerable lab target to see how the checks and findings appear, including observed response evidence." />
              ) : (
                <div className="space-y-2">
                  {result.findings.map((f, i) => (
                    <FindingCard key={f.id || i} finding={f} defaultOpen={i === 0} onExplain={explain} />
                  ))}
                </div>
              )}
              {result.evidence?.length > 0 && (
                <Panel className="p-4">
                  <div className="label mb-2">Exposed endpoint evidence (excerpts)</div>
                  {result.evidence.map((e: any) => (
                    <div key={e.path} className="mb-2 rounded-lg border border-warn/20 bg-warn/[0.04] px-3 py-2 last:mb-0">
                      <div className="font-mono text-[10.5px] text-warn">{e.path} → HTTP {e.status} · {e.contentType}</div>
                      <div className="mt-1 font-mono text-[10.5px] leading-relaxed text-ink-300 break-anywhere">{e.excerpt}</div>
                    </div>
                  ))}
                </Panel>
              )}
              <Callout tone="honesty" icon={<Info size={14} />}>
                Dependency checks use the bundled advisory snapshot. This lab contains only synthetic placeholder data; it is not a real service. No exploitation, fuzzing or payload injection was attempted.
              </Callout>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default function SecurityAnalysis() {
  const [searchParams, setSearchParams] = useSearchParams();
  const tab = searchParams.get('tab') === 'lab' ? 'lab' : 'code';
  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · A + B"
        title="Security Analysis"
        subtitle="Two complementary views: static review of code and configuration you supply, and a controlled dynamic assessment of the synthetic local lab. Both produce evidence with references — no fabricated findings."
      />
      <TabBar
        tabs={[
          { id: 'code', label: 'Code Analysis', icon: <FileCode2 size={14} /> },
          { id: 'lab', label: 'Lab Vulnerability Assessment', icon: <FlaskConical size={14} /> },
        ]}
        active={tab}
        onChange={(id) => setSearchParams(id === 'lab' ? { tab: 'lab' } : {})}
        className="w-fit"
      />
      {tab === 'code' ? <CodeTab /> : <LabTab />}
    </div>
  );
}
