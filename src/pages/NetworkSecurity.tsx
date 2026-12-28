import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, FileCode2, Info, Layers, MessageSquareText, Network, Play, ScanLine, ShieldAlert, Upload, X } from 'lucide-react';
import { api, readFileAsText } from '../lib/api';
import { useApp } from '../lib/AppContext';
import type { Finding, NetworkAnalysis } from '../lib/types';
import { FindingCard } from '../components/FindingCard';
import { Callout, EmptyState, Panel, RiskGauge, SectionTitle, StatCard, StatusPill, cls, Spinner } from '../components/ui';

interface NetSample {
  id: string;
  title: string;
  subtitle: string;
  description: string;
  expected: string;
  group: string;
  files: { name: string; content: string }[];
}

function ConfigViewer({ files, active, onActive, findings }: { files: { name: string; content: string }[]; active: number; onActive: (i: number) => void; findings: Finding[] }) {
  const file = files[active];
  const lines = useMemo(() => (file ? file.content.split(/\r?\n/) : []), [file]);
  if (!file) return null;
  const sevByLine = new Map<number, string>();
  for (const f of findings) {
    if (f.file === file.name && f.line && !sevByLine.has(f.line)) sevByLine.set(f.line, f.severity);
  }
  return (
    <div className="min-w-0">
      <div className="no-scrollbar flex gap-1 overflow-x-auto border-b border-white/[0.07] bg-navy-950/50 px-2 pt-2">
        {files.map((f, i) => (
          <button key={f.name} type="button" onClick={() => onActive(i)} className={cls('whitespace-nowrap rounded-t-lg border border-b-0 px-3 py-1.5 font-mono text-[11px] transition', i === active ? 'border-white/10 bg-navy-900 text-electric-300' : 'border-transparent text-ink-400 hover:text-ink-100')}>
            {f.name}
          </button>
        ))}
      </div>
      <div className="max-h-[460px] overflow-auto bg-navy-950/70">
        <table className="w-full border-collapse font-mono text-[11.5px] leading-[1.65]">
          <tbody>
            {lines.map((line, i) => {
              const n = i + 1;
              const sev = sevByLine.get(n);
              return (
                <tr key={n} className={cls(sev && (sev === 'high' || sev === 'critical' ? 'bg-danger/[0.12]' : sev === 'medium' ? 'bg-warn/[0.10]' : 'bg-electric-500/[0.08]'))}>
                  <td className="select-none border-r border-white/[0.05] px-2.5 text-right align-top text-[10.5px] text-ink-600" style={{ width: 42 }}>{n}</td>
                  <td className="select-none px-1.5 align-top" style={{ width: 12 }}>{sev && <span className={cls('inline-block h-1.5 w-1.5 rounded-full', sev === 'high' || sev === 'critical' ? 'bg-danger' : sev === 'medium' ? 'bg-warn' : 'bg-electric-400')} />}</td>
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

export default function NetworkSecurity() {
  const { askNexa, bumpData, toast } = useApp();
  const navigate = useNavigate();
  const [samples, setSamples] = useState<NetSample[]>([]);
  const [selected, setSelected] = useState<string | null>(null);
  const [files, setFiles] = useState<{ name: string; content: string }[]>([]);
  const [activeFile, setActiveFile] = useState(0);
  const [result, setResult] = useState<NetworkAnalysis | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    api.get<{ samples: NetSample[] }>('/api/samples/network').then((d) => setSamples(d.samples)).catch(() => setError('Could not load network samples from the backend.'));
  }, []);

  const run = useCallback(
    async (sampleId: string | null, customFiles?: { name: string; content: string }[]) => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.post<NetworkAnalysis>('/api/analyze/network', sampleId ? { sampleId } : { files: customFiles ?? files });
        setResult(res);
        window.setTimeout(() => document.getElementById('network-results')?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 160);
        setActiveFile(0);
        bumpData();
        toast(`Network review complete: ${res.summary.totalFindings} finding(s), ${res.summary.checksPassed} checks passed.`, res.findings.length ? 'info' : 'success');
      } catch (e: any) {
        setError(e?.message || 'Network review failed.');
        toast(e?.message || 'Network review failed.', 'error');
      } finally {
        setLoading(false);
      }
    },
    [files, bumpData, toast],
  );

  const chooseSample = (s: NetSample) => {
    setSelected(s.id);
    setFiles(s.files);
    setResult(null);
    setActiveFile(0);
    void run(s.id, s.files);
  };

  const onUpload = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const list = Array.from(e.target.files || []);
    e.target.value = '';
    if (!list.length) return;
    const added: { name: string; content: string }[] = [];
    for (const f of list) {
      if (f.size > 300_000) {
        toast(`"${f.name}" exceeds the 300 KB limit and was skipped.`, 'error');
        continue;
      }
      try {
        added.push({ name: f.name, content: await readFileAsText(f) });
      } catch {
        toast(`Could not read "${f.name}".`, 'error');
      }
    }
    if (!added.length) return;
    setSelected(null);
    setResult(null);
    setFiles((prev) => [...prev.filter((p) => !added.some((a) => a.name === p.name)), ...added].slice(0, 12));
    setActiveFile(0);
    toast(`${added.length} configuration file(s) loaded. Press "Review configuration" to analyse.`, 'success');
  };

  const explain = (f: Finding) => void askNexa(`Explain the "${f.title}" finding from the network configuration review.`);

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · C"
        title="Network Security Intelligence"
        subtitle="Static review of firewall rulesets, SSH daemons, container definitions and topology models. NEXA maps each file to explicit checks and evidence-backed findings — no packets, no probing, no changes."
      />

      <Callout tone="info" icon={<Network size={15} />}>
        <strong className="text-ink-100">Review scope:</strong> findings describe the supplied configuration files only. They cannot confirm the running device matches them. Validate against the live system (for example <code className="rounded bg-navy-950/70 px-1 py-0.5 font-mono text-[11px] text-electric-300">sshd -T</code> or current firewall state) on systems you are authorised to administer.
      </Callout>

      <Panel className="p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="label text-gold-400/90">Configuration evidence</div>
            <p className="mt-1 text-[12.5px] text-ink-300">Load a synthetic sample set or upload your own <span className="font-mono text-[11px] text-ink-200">iptables.rules</span>, <span className="font-mono text-[11px] text-ink-200">sshd_config</span>, <span className="font-mono text-[11px] text-ink-200">docker-compose.yml</span> or <span className="font-mono text-[11px] text-ink-200">topology.json</span>.</p>
          </div>
          <div className="flex gap-2">
            <input ref={inputRef} type="file" multiple className="hidden" onChange={onUpload} accept=".rules,.conf,.cfg,.yml,.yaml,.json,.txt,.ini" />
            <button type="button" className="btn-ghost btn-sm" onClick={() => inputRef.current?.click()}><Upload size={13} /> Upload configs</button>
          </div>
        </div>
        <div className="grid gap-2.5 md:grid-cols-2">
          {samples.map((s) => {
            const active = selected === s.id;
            return (
              <button key={s.id} type="button" onClick={() => chooseSample(s)} disabled={loading} className={cls('rounded-xl border p-4 text-left transition disabled:opacity-60', active ? 'border-gold-500/45 bg-gold-500/[0.05] shadow-gold' : 'border-white/[0.07] bg-white/[0.02] hover:border-electric-400/40')}>
                <div className="flex items-center justify-between gap-2">
                  <span className="text-[13px] font-semibold text-ink-100">{s.title}</span>
                  <span className={cls('chip text-[9.5px]', s.group === 'hardened' ? 'border-safe/30 bg-safe/[0.07] text-safe' : 'border-gold-500/25 bg-gold-500/[0.05] text-gold-300')}>{s.group}</span>
                </div>
                <div className="mt-1 font-mono text-[10px] text-ink-500">{s.subtitle}</div>
                <p className="mt-2 text-[11.5px] leading-relaxed text-ink-400">{s.description}</p>
                <div className="mt-2 text-[10.5px] text-ink-500">{s.files.length} files · {s.expected}</div>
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
                {!selected && <button type="button" onClick={() => { setFiles((p) => p.filter((x) => x.name !== f.name)); setResult(null); }} className="text-ink-500 hover:text-danger" aria-label={`Remove ${f.name}`}><X size={11} /></button>}
              </span>
            ))}
            <button type="button" onClick={() => run(selected, files)} disabled={loading} className="btn-primary btn-sm ml-auto">{loading ? <Spinner size={13} /> : <Play size={13} />}{loading ? 'Reviewing…' : 'Review configuration'}</button>
          </div>
        )}
        {error && <p className="mt-3 text-[12px] text-danger">{error}</p>}
      </Panel>

      {loading && !result && <Panel className="flex items-center gap-3 p-6 text-[13px] text-ink-300"><Spinner className="text-electric-300" /> Parsing configuration files and running checks…</Panel>}

      {!result && !loading && <EmptyState icon={<Network size={20} />} title="Choose a configuration set to review" text="You will see a posture score, pass/fail checks for firewall, remote access, containers and segmentation, plus evidence-backed findings with file and line references." />}

      {result && (
        <div id="network-results" className="scroll-mt-24 space-y-5">
          <Panel className="p-5">
            <div className="flex flex-col gap-5 lg:flex-row lg:items-center">
              <div className="flex items-center gap-4">
                <RiskGauge score={result.summary.riskScore} rating={result.summary.riskRating} size={108} />
                <div>
                  <div className="label text-gold-400/90">Network configuration review</div>
                  <div className="mt-1 text-[15px] font-semibold text-white">{result.summary.totalFindings} finding{result.summary.totalFindings === 1 ? '' : 's'} across {result.summary.filesReviewed} file(s)</div>
                  <div className="mt-1 max-w-md text-[11.5px] leading-relaxed text-ink-400">{result.summary.posture}</div>
                </div>
              </div>
              <div className="grid flex-1 grid-cols-2 gap-2.5 sm:grid-cols-4">
                <StatCard label="Checks passed" value={result.summary.checksPassed} accent="green" hint={`of ${result.summary.checksRun} checks run`} />
                <StatCard label="Checks failed" value={result.summary.checksFailed} accent="red" hint={`${result.summary.checksWarned} warning(s)`} />
                <StatCard label="High findings" value={(result.summary.severityCounts.high || 0) + (result.summary.severityCounts.critical || 0)} accent="red" />
                <StatCard label="Medium / low" value={`${result.summary.severityCounts.medium || 0} / ${result.summary.severityCounts.low || 0}`} accent="gold" />
              </div>
            </div>
            <div className="mt-4 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.06] pt-3.5">
              <div className="text-[11px] text-ink-400"><span className="font-mono">{result.summary.analysisTool}</span> · static review · no live probing</div>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa('Explain the findings from this network configuration review.')}><MessageSquareText size={13} /> Ask NEXA to explain</button>
                <button type="button" className="btn-ghost btn-sm" onClick={() => { navigate('/incident-response'); toast('Your network review is available as incident evidence in this session.', 'info'); }}><ShieldAlert size={13} /> Use in incident report</button>
              </div>
            </div>
          </Panel>

          <div className="grid gap-5 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
            <div className="min-w-0 space-y-5">
              <Panel className="overflow-hidden">
                <div className="flex items-center gap-2 px-4 pb-2 pt-3.5 text-[12px] font-semibold text-ink-100"><FileCode2 size={14} className="text-electric-300" /> Configuration files <span className="font-normal text-ink-500">(highlighted lines = findings)</span></div>
                <ConfigViewer files={files} active={Math.min(activeFile, Math.max(0, files.length - 1))} onActive={setActiveFile} findings={result.findings} />
              </Panel>
              <Panel className="p-4">
                <div className="mb-3 flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><CheckCircle2 size={14} className="text-safe" /> Checks <span className="text-ink-500">({result.checks.length})</span></div>
                <div className="max-h-[330px] space-y-1.5 overflow-y-auto pr-1">
                  {result.checks.map((c, i) => (
                    <div key={`${c.id}-${i}`} className="flex items-start gap-2.5 rounded-lg border border-white/[0.05] bg-white/[0.015] px-3 py-2">
                      <span className="mt-0.5 shrink-0"><StatusPill status={c.status} /></span>
                      <div className="min-w-0 flex-1">
                        <div className="text-[11.5px] font-medium text-ink-100">{c.label}</div>
                        <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400 break-anywhere">{c.detail}</div>
                      </div>
                    </div>
                  ))}
                </div>
              </Panel>
            </div>

            <div className="min-w-0 space-y-3">
              <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><ScanLine size={14} className="text-gold-300" /> Evidence-backed findings <span className="text-ink-500">({result.findings.length})</span></div>
              {result.findings.length === 0 ? (
                <EmptyState icon={<CheckCircle2 size={20} />} title="All implemented checks passed" text="The hardened reference applies default-deny, restricted management access, non-privileged containers and segmented zones. This is a synthetic example, not a certification." />
              ) : (
                <div className="space-y-2">
                  {result.findings.map((f, i) => (
                    <FindingCard key={f.id || i} finding={f} defaultOpen={i === 0} onExplain={explain} />
                  ))}
                </div>
              )}
              {result.unrecognized?.length > 0 && (
                <Callout tone="honesty" icon={<Info size={14} />}>
                  Files not recognised as supported network configurations: <span className="font-mono text-[11px]">{result.unrecognized.join(', ')}</span>. They were listed for transparency but not analysed.
                </Callout>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
