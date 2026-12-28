import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  AudioLines,
  CheckCircle2,
  ChevronDown,
  CircleSlash,
  ClipboardList,
  Clock3,
  Download,
  ExternalLink,
  FileJson,
  FileText,
  Globe2,
  Info,
  ListChecks,
  Loader2,
  Lock,
  MessageSquareText,
  Play,
  RefreshCw,
  Search,
  Server,
  ShieldCheck,
  ShieldX,
  Sparkles,
  Square,
  Trash2,
  Wifi,
} from 'lucide-react';
import { api, getSessionId, downloadFile } from '../lib/api';
import { useApp } from '../lib/AppContext';
import { Markdown } from '../components/Markdown';
import { Callout, EmptyState, Panel, RiskGauge, SectionTitle, SeverityBadge, StatusPill, TabBar, cls, Spinner } from '../components/ui';

const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'informational'];
const VER_STYLES: Record<string, string> = {
  CONFIRMED: 'border-safe/35 bg-safe/10 text-safe',
  POTENTIAL: 'border-warn/35 bg-warn/10 text-[#ffc777]',
  INFORMATIONAL: 'border-white/15 bg-white/[0.04] text-ink-300',
  'NOT VERIFIED': 'border-white/15 bg-white/[0.04] text-ink-400',
  'NOT TESTED': 'border-white/15 bg-white/[0.04] text-ink-400',
};
const SEV_FILTERS = ['all', 'critical', 'high', 'medium', 'low', 'informational'];
const SUGGESTED_QUESTIONS = [
  'What are the most serious weaknesses?',
  'Which security issues should I fix first?',
  'What changed since the previous assessment?',
  'Explain this report in simple language',
  'How is the score calculated?',
  'What could not be tested?',
];

function formatDate(iso?: string) {
  if (!iso) return '—';
  try {
    return new Date(iso).toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
  } catch {
    return iso;
  }
}

function VerPill({ verification }: { verification: string }) {
  return <span className={cls('chip text-[9.5px] font-semibold uppercase tracking-wider', VER_STYLES[verification] || VER_STYLES.INFORMATIONAL)}>{verification}</span>;
}

function ScoreLabel({ score }: { score: any }) {
  if (!score) return <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">not scored</span>;
  const cls2 = score.value >= 80 ? 'border-safe/30 bg-safe/10 text-safe' : score.value >= 60 ? 'border-electric-400/30 bg-electric-500/10 text-electric-300' : score.value >= 40 ? 'border-gold-500/30 bg-gold-500/10 text-gold-300' : 'border-danger/30 bg-danger/10 text-[#ff8a95]';
  return <span className={cls('chip text-[10px] font-semibold', cls2)}>{score.value}/100 · {score.rating}</span>;
}

function WebsiteLab() {
  const { askNexa, bumpData, toast, dataVersion } = useApp();
  const [config, setConfig] = useState<any>(null);
  const [history, setHistory] = useState<any[]>([]);
  const [historyLoading, setHistoryLoading] = useState(true);
  const [url, setUrl] = useState('');
  const [authorised, setAuthorised] = useState(false);
  const [starting, setStarting] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [assessment, setAssessment] = useState<any>(null);
  const [currentId, setCurrentId] = useState<string | null>(null);
  const [tab, setTab] = useState('findings');
  const [sevFilter, setSevFilter] = useState('all');
  const [verFilter, setVerFilter] = useState('all');
  const [findingQuery, setFindingQuery] = useState('');
  const [expandedFinding, setExpandedFinding] = useState<string | null>(null);
  const [interpLoading, setInterpLoading] = useState(false);
  const [askInput, setAskInput] = useState('');
  const [asking, setAsking] = useState(false);
  const [qaList, setQaList] = useState<any[]>([]);
  const [downloading, setDownloading] = useState<string | null>(null);
  const pollRef = useRef<number | null>(null);
  const autoInterpRef = useRef<string | null>(null);
  const resultsRef = useRef<HTMLDivElement | null>(null);

  const loadHistory = useCallback(async () => {
    try {
      const res = await api.get<{ assessments: any[] }>('/api/website-lab/assessments');
      setHistory(res.assessments || []);
    } catch {
      /* history error is non-fatal to the form */
    } finally {
      setHistoryLoading(false);
    }
  }, []);

  useEffect(() => {
    api.get<any>('/api/website-lab/config').then(setConfig).catch((e) => setFormError(e?.message || 'Could not load Website Lab configuration.'));
    loadHistory();
  }, [loadHistory, dataVersion]);

  useEffect(() => {
    return () => {
      if (pollRef.current) window.clearInterval(pollRef.current);
    };
  }, []);

  const stopPolling = () => {
    if (pollRef.current) {
      window.clearInterval(pollRef.current);
      pollRef.current = null;
    }
  };

  const interpret = useCallback(
    async (id: string, force = false) => {
      setInterpLoading(true);
      try {
        const res = await api.post<{ interpretation: any }>(`/api/website-lab/assessments/${encodeURIComponent(id)}/interpret`, { force });
        setAssessment((prev: any) => (prev && prev.id === id ? { ...prev, interpretation: res.interpretation } : prev));
      } catch (e: any) {
        toast(e?.message || 'Could not generate interpretation.', 'error');
      } finally {
        setInterpLoading(false);
      }
    },
    [toast],
  );

  const pollAssessment = useCallback(
    (id: string) => {
      stopPolling();
      pollRef.current = window.setInterval(async () => {
        try {
          const res = await api.get<{ assessment: any }>(`/api/website-lab/assessments/${encodeURIComponent(id)}`);
          const a = res.assessment;
          setAssessment((prev: any) => (prev && prev.id === a.id ? a : prev));
          if (['completed', 'failed', 'cancelled'].includes(a.status)) {
            stopPolling();
            loadHistory();
            bumpData();
            if (a.status === 'completed' && !a.interpretation && autoInterpRef.current === a.id) {
              autoInterpRef.current = null;
              void interpret(a.id, false);
            }
            if (a.status === 'completed') {
              toast(`Assessment complete: score ${a.score?.value}/100 (${a.score?.rating}); ${a.findings?.length || 0} finding(s).`, a.score?.value >= 70 ? 'success' : 'info');
              window.setTimeout(() => resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 150);
            }
            if (a.status === 'cancelled') toast('Assessment cancelled. Partial findings were preserved without a score.', 'info');
            if (a.status === 'failed') toast(a.error?.message || 'Assessment failed.', 'error');
          }
        } catch (e: any) {
          // A transient polling failure should not kill the UI; keep trying until terminal status or user action.
          if (e?.status === 404 || /not found/i.test(e?.message || '')) {
            stopPolling();
            toast('Assessment is no longer available.', 'error');
          }
        }
      }, 650);
    },
    [bumpData, interpret, loadHistory, toast],
  );

  const startAssessment = async (e?: React.FormEvent) => {
    e?.preventDefault();
    setFormError(null);
    if (!url.trim()) {
      setFormError('Enter the website URL you are authorised to assess.');
      return;
    }
    if (!authorised) {
      setFormError('Confirm that you own this website or have explicit permission to assess it.');
      return;
    }
    setStarting(true);
    setQaList([]);
    setAskInput('');
    setInterpLoading(false);
    setTab('findings');
    setExpandedFinding(null);
    setSevFilter('all');
    setVerFilter('all');
    setFindingQuery('');
    try {
      const res = await api.post<{ assessment: any }>('/api/website-lab/assessments', { url: url.trim(), authorisationConfirmed: true });
      const a = res.assessment;
      autoInterpRef.current = a.id;
      setAssessment(a);
      setCurrentId(a.id);
      pollAssessment(a.id);
      loadHistory();
      toast('Assessment queued. Scanning real, authorised checks with SSRF protections active…', 'info');
    } catch (err: any) {
      setFormError(err?.message || 'Could not start the assessment.');
      toast(err?.message || 'Could not start the assessment.', 'error');
    } finally {
      setStarting(false);
    }
  };

  const cancelAssessment = async () => {
    if (!currentId) return;
    try {
      await api.post(`/api/website-lab/assessments/${encodeURIComponent(currentId)}/cancel`, {});
      toast('Cancellation requested. The scanner will stop at the next safe point.', 'info');
    } catch (err: any) {
      toast(err?.message || 'Could not cancel the assessment.', 'error');
    }
  };

  const openHistoryItem = async (id: string) => {
    setFormError(null);
    stopPolling();
    autoInterpRef.current = null;
    try {
      const res = await api.get<{ assessment: any }>(`/api/website-lab/assessments/${encodeURIComponent(id)}`);
      const a = res.assessment;
      setAssessment(a);
      setCurrentId(a.id);
      setQaList([]);
      setAskInput('');
      setTab(['completed', 'failed', 'cancelled'].includes(a.status) ? 'findings' : 'overview');
      if (['queued', 'running'].includes(a.status)) {
        autoInterpRef.current = a.id;
        pollAssessment(a.id);
      }
      window.setTimeout(() => resultsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' }), 80);
    } catch (err: any) {
      toast(err?.message || 'Could not load that assessment.', 'error');
    }
  };

  const deleteAssessment = async (id: string) => {
    if (!window.confirm('Delete this website assessment from your session history? Its saved report entry is not automatically removed.')) return;
    try {
      await api.del(`/api/website-lab/assessments/${encodeURIComponent(id)}`);
      toast('Assessment deleted from history.', 'success');
      if (currentId === id) {
        stopPolling();
        setCurrentId(null);
        setAssessment(null);
      }
      loadHistory();
    } catch (err: any) {
      toast(err?.message || 'Could not delete the assessment.', 'error');
    }
  };

  const askQuestion = async (question?: string) => {
    const q = (question ?? askInput).trim();
    if (!q || !currentId || !assessment || assessment.status !== 'completed' || asking) return;
    setAsking(true);
    if (question) setAskInput('');
    try {
      const res = await api.post<any>(`/api/website-lab/assessments/${encodeURIComponent(currentId)}/ask`, { question: q });
      setQaList((prev) => [...prev, { question: q, ...res }]);
    } catch (err: any) {
      toast(err?.message || 'Could not answer that question.', 'error');
    } finally {
      setAsking(false);
    }
  };

  const downloadReport = async (format: 'pdf' | 'json' | 'md') => {
    if (!currentId) return;
    setDownloading(format);
    try {
      const res = await fetch(`/api/website-lab/assessments/${encodeURIComponent(currentId)}/report?format=${format}`, { headers: { 'X-Nexa-Session': getSessionId() } });
      if (!res.ok) {
        let msg = `Report download failed (${res.status})`;
        try {
          const data = await res.json();
          msg = data.error || msg;
        } catch {
          /* ignore */
        }
        throw new Error(msg);
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `nexa-website-assessment-${assessment?.reference || currentId}.${format}`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1500);
      toast(`${format.toUpperCase()} report downloaded.`, 'success');
    } catch (e: any) {
      toast(e?.message || 'Report download failed.', 'error');
    } finally {
      setDownloading(null);
    }
  };

  const askAboutFinding = (f: any) => {
    setTab('intelligence');
    setAskInput('');
    void askQuestion(`Why is the finding "${f.title}" dangerous and how do I fix it?`);
  };

  const findings = assessment?.findings || [];
  const filteredFindings = useMemo(() => {
    const q = findingQuery.trim().toLowerCase();
    return findings.filter((f: any) => {
      if (sevFilter !== 'all' && f.severity !== sevFilter) return false;
      if (verFilter !== 'all' && f.verification !== verFilter) return false;
      if (q && !`${f.title} ${f.category} ${f.endpoint} ${f.ruleId} ${f.cwe || ''} ${f.cve || ''}`.toLowerCase().includes(q)) return false;
      return true;
    });
  }, [findings, sevFilter, verFilter, findingQuery]);

  const findingCounts = useMemo(() => {
    const c: Record<string, number> = { all: findings.length };
    for (const f of findings) c[f.severity] = (c[f.severity] || 0) + 1;
    return c;
  }, [findings]);

  const isRunning = assessment && ['queued', 'running'].includes(assessment.status);
  const isTerminal = assessment && ['completed', 'failed', 'cancelled'].includes(assessment.status);
  const groq = config?.groq;
  const labMode = Boolean(config?.websiteLab?.labMode);
  const interp = assessment?.interpretation;

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre · Website Security Intelligence Lab"
        title="Website Security Intelligence Lab"
        subtitle="Run real, evidence-backed security assessments of websites you are authorised to test: TLS certificates, security headers, cookie attributes, DNS email policies, public exposure indicators, technology fingerprinting, vulnerability intelligence, transparent scoring and downloadable reports — coordinated by the NEXA brain."
        right={
          <>
            <Link to="/reports" className="btn-ghost btn-sm"><FileText size={13} /> Reports</Link>
            <Link to="/voice" className="btn-ghost btn-sm"><AudioLines size={13} /> Voice follow-ups</Link>
          </>
        }
      />

      {/* config strip */}
      <div className="grid gap-3 md:grid-cols-3">
        <Panel className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="label">Groq interpretation</span>
            <Sparkles size={15} className={groq?.ready ? 'text-gold-300' : 'text-ink-500'} />
          </div>
          <div className="mt-1.5 flex flex-wrap items-center gap-2">
            {groq?.ready ? <span className="chip border-safe/30 bg-safe/10 text-[10px] font-semibold text-safe"><CheckCircle2 size={11} /> enabled · {groq.model}</span> : groq?.enabled ? <span className="chip border-warn/35 bg-warn/10 text-[10px] font-semibold text-[#ffc777]">enabled · configuration incomplete</span> : <span className="chip border-white/12 bg-white/[0.03] text-[10px] font-semibold text-ink-300">disabled · local fallback</span>}
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-ink-400">{groq?.note || 'Configuration loading…'} The API key stays server-side.</p>
        </Panel>
        <Panel className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="label">Target safety policy</span>
            <Lock size={15} className={labMode ? 'text-gold-300' : 'text-safe'} />
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            <span className={cls('chip text-[10px] font-semibold', labMode ? 'border-gold-500/35 bg-gold-500/10 text-gold-300' : 'border-safe/30 bg-safe/10 text-safe')}>{labMode ? 'Local lab mode (loopback only)' : 'Public targets only'}</span>
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-ink-400">{config?.websiteLab?.note || 'Loading policy…'}</p>
        </Panel>
        <Panel className="p-4">
          <div className="flex items-center justify-between gap-2">
            <span className="label">Voice &amp; memory integration</span>
            <AudioLines size={15} className="text-electric-300" />
          </div>
          <div className="mt-1.5 flex flex-wrap gap-1.5">
            <span className="chip border-electric-400/25 bg-electric-500/[0.06] text-[10px] text-electric-300">Shared brain session</span>
            {config?.voice?.whisperSize && <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">WHISPER_SIZE={config.voice.whisperSize} preserved</span>}
          </div>
          <p className="mt-2 text-[10.5px] leading-relaxed text-ink-400">{config?.voice?.note || 'Completed assessments become session artifacts so Voice Intelligence and Ask NEXA can answer follow-ups from the actual evidence.'}</p>
        </Panel>
      </div>

      <Callout tone="warning" icon={<ShieldCheck size={15} />} title="Authorised defensive assessment only">
        Only assess websites you own or have explicit written permission to test. The engine performs external, unauthenticated checks; it does not exploit vulnerabilities, attempt logins, brute force, fuzz, or download sensitive file bodies. Connections are DNS-resolved, IP-validated, pinned and re-validated on redirects. Private, loopback, link-local and cloud-metadata addresses are blocked unless the server is explicitly started in isolated loopback laboratory mode.
      </Callout>

      {/* form + history */}
      <div className="grid gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <Panel className="p-5">
          <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">New assessment</div>
              <h3 className="mt-0.5 text-[15px] font-semibold text-white">Assess an authorised website</h3>
            </div>
            <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400"><Globe2 size={11} /> Public HTTP/HTTPS · ports 80/443</span>
          </div>
          <form onSubmit={startAssessment} className="space-y-3">
            <label className="block">
              <span className="label mb-1 block">Website URL</span>
              <div className="flex flex-col gap-2 sm:flex-row">
                <input className="input font-mono text-[12.5px]" value={url} onChange={(e) => setUrl(e.target.value)} placeholder={labMode ? 'http://127.0.0.1:8899/ or https://your-site.example' : 'https://example.com'} disabled={isRunning || starting} maxLength={2000} aria-label="Website URL" />
                <button type="submit" disabled={isRunning || starting || !url.trim() || !authorised} className="btn-gold shrink-0">
                  {starting || (isRunning && assessment?.status === 'queued') ? <Spinner size={14} /> : <Play size={14} />} {isRunning ? 'Assessment running…' : starting ? 'Starting…' : 'Start assessment'}
                </button>
                {isRunning && (
                  <button type="button" onClick={cancelAssessment} className="btn-danger shrink-0"><Square size={13} /> Stop</button>
                )}
              </div>
            </label>
            <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-gold-500/20 bg-gold-500/[0.035] px-3.5 py-3">
              <input type="checkbox" checked={authorised} onChange={(e) => setAuthorised(e.target.checked)} disabled={isRunning || starting} className="mt-0.5 h-3.5 w-3.5 accent-gold-500" />
              <span>
                <span className="flex items-center gap-1.5 text-[12px] font-semibold text-ink-100"><ShieldCheck size={13} className="text-gold-300" /> Ownership / authorisation confirmation (required)</span>
                <span className="mt-0.5 block text-[11px] leading-relaxed text-ink-400">I confirm that I own this website or have explicit authorisation from its owner to perform a security assessment. I understand the results are limited external observations and that any remediation or disclosure decisions remain my responsibility.</span>
              </span>
            </label>
            {formError && <div className="rounded-xl border border-danger/30 bg-danger/[0.06] px-3.5 py-2.5 text-[12px] leading-relaxed text-[#ffb3ba]">{formError}</div>}
            {labMode && config?.websiteLab?.labExamples?.length > 0 && (
              <div className="rounded-xl border border-gold-500/20 bg-gold-500/[0.04] px-3.5 py-3">
                <div className="mb-2 flex items-center justify-between gap-2">
                  <span className="text-[11.5px] font-semibold text-gold-200">Controlled local laboratory targets available</span>
                  <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9.5px] text-gold-300">loopback only</span>
                </div>
                <div className="flex flex-wrap gap-2">
                  {config.websiteLab.labExamples.map((ex: any) => (
                    <button key={ex.url} type="button" onClick={() => { setUrl(ex.url); setFormError(null); }} disabled={isRunning || starting} className="btn-ghost btn-sm font-mono text-[10.5px]"><Server size={12} /> {ex.label} · {ex.url}</button>
                  ))}
                </div>
                <p className="mt-2 text-[10px] leading-snug text-ink-500">Run <span className="font-mono text-gold-300">npm run lab:website</span> (or <span className="font-mono text-gold-300">npm run dev:lab</span>) to start these synthetic intentionally-vulnerable targets. This is a separately configured mode; public-target SSRF protection remains unchanged outside loopback.</p>
              </div>
            )}
            {!labMode && (
              <p className="text-[10.5px] leading-relaxed text-ink-500">Local laboratory mode is off. To exercise the engine against bundled synthetic targets, start the server with <span className="font-mono text-ink-300">NEXA_WEBSITE_LAB_LOCAL_MODE=true npm run dev</span> plus <span className="font-mono text-ink-300">npm run lab:website</span> (or <span className="font-mono text-ink-300">npm run dev:lab</span>), or add <span className="font-mono text-ink-300">NEXA_WEBSITE_LAB_LOCAL_MODE=true</span> to your existing .env. Public targets remain restricted to ports 80/443.</p>
            )}
          </form>
        </Panel>

        <Panel className="flex max-h-[520px] flex-col p-5">
          <div className="mb-3 flex items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Assessment history</div>
              <h3 className="mt-0.5 text-[14px] font-semibold text-white">Your session assessments</h3>
            </div>
            <button type="button" onClick={loadHistory} className="btn-subtle btn-sm !px-2" aria-label="Refresh history"><RefreshCw size={13} /></button>
          </div>
          {historyLoading ? (
            <div className="flex items-center gap-2 py-6 text-[12px] text-ink-400"><Spinner size={13} className="text-electric-300" /> Loading…</div>
          ) : history.length === 0 ? (
            <EmptyState icon={<ClipboardList size={20} />} title="No assessments yet" text="Completed and in-progress assessments for this session appear here. Each has a stable reference, score, coverage and report." className="py-7" />
          ) : (
            <div className="space-y-2 overflow-y-auto pr-1">
              {history.map((h) => {
                const active = currentId === h.id;
                return (
                  <div key={h.id} className={cls('rounded-xl border p-3 transition', active ? 'border-gold-500/45 bg-gold-500/[0.05]' : 'border-white/[0.07] bg-white/[0.02] hover:border-electric-400/35')}>
                    <button type="button" onClick={() => openHistoryItem(h.id)} className="block w-full text-left">
                      <div className="flex items-start justify-between gap-2">
                        <span className="min-w-0 flex-1 truncate text-[12px] font-semibold text-ink-100">{h.target?.hostname || 'Unknown target'}</span>
                        <StatusPill status={h.status === 'completed' ? 'completed' : h.status === 'failed' ? 'fail' : h.status === 'cancelled' ? 'skipped' : 'pending'} label={h.status} />
                      </div>
                      <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[10px] text-ink-400">
                        <span className="font-mono">{h.reference}</span>
                        <span>· {formatDate(h.completedAt || h.createdAt)}</span>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                        <ScoreLabel score={h.score} />
                        <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-400">{h.findingCount} finding{h.findingCount === 1 ? '' : 's'}</span>
                        {h.coverage && <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-400">{h.coverage.percent}% coverage</span>}
                      </div>
                    </button>
                    {!['running', 'queued'].includes(h.status) && (
                      <div className="mt-2 flex justify-end">
                        <button type="button" onClick={() => deleteAssessment(h.id)} className="inline-flex items-center gap-1 text-[10px] text-ink-500 transition hover:text-danger"><Trash2 size={11} /> Delete</button>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}
          <p className="mt-3 text-[10px] leading-snug text-ink-500">History is private to this session ID and stored locally (up to 100 assessments). A different session cannot view, compare, interpret or download these assessments.</p>
        </Panel>
      </div>

      {/* Results */}
      <div ref={resultsRef} className="scroll-mt-24 space-y-5">
        {assessment && (
          <>
            <Panel className="p-5">
              <div className="flex flex-col gap-4 lg:flex-row lg:items-start lg:justify-between">
                <div className="min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <StatusPill status={assessment.status === 'completed' ? 'implemented' : assessment.status === 'failed' ? 'fail' : assessment.status === 'cancelled' ? 'skipped' : 'pending'} label={assessment.status} />
                    <span className="chip border-white/10 bg-white/[0.03] font-mono text-[10px] text-ink-300">{assessment.reference}</span>
                    <span className={cls('chip text-[9.5px]', assessment.environment === 'local-lab' ? 'border-gold-500/30 bg-gold-500/[0.06] text-gold-300' : 'border-safe/25 bg-safe/[0.06] text-safe')}>{assessment.environment === 'local-lab' ? 'controlled local lab' : 'public target · SSRF-protected'}</span>
                    {isTerminal && <ScoreLabel score={assessment.score} />}
                  </div>
                  <h2 className="mt-2 break-anywhere text-[20px] font-semibold tracking-tight text-white">{assessment.target?.hostname || 'Target'}</h2>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-400">
                    <span className="font-mono break-anywhere">{assessment.target?.href || assessment.target?.input}</span>
                    {assessment.target?.finalUrl && assessment.target.finalUrl !== assessment.target.href && <span>→ final <span className="font-mono break-anywhere">{assessment.target.finalUrl}</span></span>}
                    <span>Started {formatDate(assessment.startedAt || assessment.createdAt)}</span>
                    {assessment.completedAt && <span>· Completed {formatDate(assessment.completedAt)} ({assessment.durationMs ?? '—'} ms)</span>}
                  </div>
                </div>
                <div className="flex shrink-0 flex-wrap gap-2">
                  {isRunning && <button type="button" onClick={cancelAssessment} className="btn-danger btn-sm"><Square size={13} /> Stop assessment</button>}
                  {assessment.status === 'completed' && (
                    <>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => askNexa(`What are the most serious weaknesses in the website assessment for ${assessment.target?.hostname}?`)}><MessageSquareText size={13} /> Ask NEXA</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadReport('pdf')} disabled={downloading === 'pdf'}>{downloading === 'pdf' ? <Spinner size={12} /> : <Download size={13} />} PDF</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadReport('json')} disabled={downloading === 'json'}>{downloading === 'json' ? <Spinner size={12} /> : <FileJson size={13} />} JSON</button>
                      <button type="button" className="btn-ghost btn-sm" onClick={() => downloadReport('md')} disabled={downloading === 'md'}>{downloading === 'md' ? <Spinner size={12} /> : <FileText size={13} />} Markdown</button>
                    </>
                  )}
                </div>
              </div>

              {/* progress */}
              {isRunning && (
                <div className="mt-4 rounded-xl border border-electric-400/25 bg-electric-500/[0.05] p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><Spinner size={14} className="text-electric-300" /> {assessment.stageLabel || 'Running'} <span className="font-normal text-ink-400">· {assessment.progress ?? 0}%</span></div>
                    <span className="text-[10.5px] text-ink-400">Live progress · checks run independently of any external model</span>
                  </div>
                  <div className="mt-2.5 h-2 w-full overflow-hidden rounded-full bg-white/[0.07]">
                    <div className="h-full rounded-full bg-gradient-to-r from-electric-500 via-electric-400 to-gold-400 transition-all duration-500" style={{ width: `${Math.max(3, Math.min(100, assessment.progress ?? 0))}%` }} />
                  </div>
                  <div className="mt-2 text-[11.5px] leading-relaxed text-ink-300 break-anywhere">{assessment.progressMessage || 'Working…'}</div>
                  {(assessment.checks || []).length > 0 && (
                    <div className="mt-3 grid gap-1.5 sm:grid-cols-2 lg:grid-cols-3">
                      {assessment.checks.map((c: any) => (
                        <div key={c.id} className="flex items-start gap-2 rounded-lg border border-white/[0.06] bg-navy-950/40 px-2.5 py-1.5 text-[10.5px]">
                          <StatusPill status={c.status === 'completed' ? 'pass' : c.status === 'not-tested' ? 'warn' : 'pending'} label={c.status === 'completed' ? 'done' : c.status} />
                          <span className="min-w-0 flex-1 leading-snug text-ink-300">{c.label}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              {assessment.status === 'failed' && (
                <div className="mt-4 rounded-xl border border-danger/30 bg-danger/[0.06] px-4 py-3 text-[12px] leading-relaxed text-[#ffb3ba]">
                  <div className="mb-1 flex items-center gap-2 font-semibold"><ShieldX size={14} /> Assessment did not complete</div>
                  {assessment.error?.message || 'The assessment failed before completion.'} No security score was produced. {findings.length > 0 ? `${findings.length} partial finding(s) are shown below for transparency.` : 'No findings were collected.'}
                </div>
              )}
              {assessment.status === 'cancelled' && (
                <div className="mt-4 rounded-xl border border-warn/30 bg-warn/[0.06] px-4 py-3 text-[12px] leading-relaxed text-ink-200">
                  <div className="mb-1 flex items-center gap-2 font-semibold text-[#ffc777]"><Square size={13} /> Assessment cancelled by the user</div>
                  Partial findings collected before cancellation are shown below, but no security score was produced and coverage is incomplete. Re-run the assessment for a complete result.
                </div>
              )}

              {assessment.status === 'completed' && assessment.score && (
                <div className="mt-5 grid gap-4 lg:grid-cols-[auto_minmax(0,1fr)]">
                  <div className="flex items-center gap-4">
                    <RiskGauge score={assessment.score.value} rating={assessment.score.rating} size={122} />
                    <div>
                      <div className="label text-gold-400/90">Security score</div>
                      <div className="mt-0.5 text-[18px] font-semibold text-white">{assessment.score.value}<span className="text-[12px] font-normal text-ink-400"> / 100 · {assessment.score.rating}</span></div>
                      <div className="mt-1 max-w-[220px] text-[10.5px] leading-snug text-ink-400">Assessment indicator only, max {assessment.score.maxScore}. Not proof that the site is secure.</div>
                    </div>
                  </div>
                  <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
                    <div className="stat-card"><div className="label">Findings</div><div className="mt-1.5 text-[20px] font-semibold text-white">{findings.length}</div><div className="mt-0.5 text-[10px] text-ink-500">{SEV_ORDER.filter((s) => findingCounts[s]).map((s) => `${findingCounts[s]} ${s}`).join(' · ') || 'none'}</div></div>
                    <div className="stat-card"><div className="label">Confirmed</div><div className="mt-1.5 text-[20px] font-semibold text-electric-300">{assessment.score.verificationCounts?.CONFIRMED ?? 0}</div><div className="mt-0.5 text-[10px] text-ink-500">Directly observed</div></div>
                    <div className="stat-card"><div className="label">Potential</div><div className="mt-1.5 text-[20px] font-semibold text-gold-300">{assessment.score.verificationCounts?.POTENTIAL ?? 0}</div><div className="mt-0.5 text-[10px] text-ink-500">Require confirmation</div></div>
                    <div className="stat-card"><div className="label">Coverage</div><div className="mt-1.5 text-[20px] font-semibold text-white">{assessment.coverage?.percent ?? 0}%</div><div className="mt-0.5 text-[10px] text-ink-500">{assessment.coverage?.completed}/{assessment.coverage?.planned} checks · {assessment.coverage?.notTested} not tested</div></div>
                  </div>
                </div>
              )}

              {assessment.status === 'completed' && assessment.score && (
                <div className="mt-4 space-y-2 rounded-xl border border-white/[0.06] bg-white/[0.02] px-4 py-3 text-[11px] leading-relaxed text-ink-400">
                  <div><span className="font-semibold text-ink-200">Score method:</span> {assessment.score.methodologySummary}</div>
                  <div className="text-[10.5px] text-ink-500">{assessment.coverage?.note}</div>
                </div>
              )}

              {assessment.comparison && assessment.status === 'completed' && (
                <div className="mt-4 rounded-xl border border-electric-400/20 bg-electric-500/[0.035] p-4">
                  <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-[12.5px] font-semibold text-ink-100"><ClipboardList size={14} className="text-electric-300" /> Comparison with previous assessment</div>
                    <span className="font-mono text-[10px] text-ink-500">{assessment.comparison.previousReference} → {assessment.reference}</span>
                  </div>
                  <div className="grid gap-2 sm:grid-cols-4">
                    <div className="rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2"><div className="label">Score change</div><div className={cls('mt-1 text-[15px] font-semibold', (assessment.comparison.scoreDelta ?? 0) >= 0 ? 'text-safe' : 'text-danger')}>{assessment.comparison.scoreDelta === null ? 'n/a' : `${assessment.comparison.scoreDelta > 0 ? '+' : ''}${assessment.comparison.scoreDelta}`}</div><div className="text-[10px] text-ink-500">{assessment.comparison.previousScore ?? 'n/a'} → {assessment.comparison.currentScore ?? 'n/a'}</div></div>
                    <div className="rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2"><div className="label">New findings</div><div className="mt-1 text-[15px] font-semibold text-[#ff8a95]">{assessment.comparison.newFindings?.length ?? 0}</div><div className="text-[10px] text-ink-500">Not in previous run</div></div>
                    <div className="rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2"><div className="label">No longer detected</div><div className="mt-1 text-[15px] font-semibold text-safe">{assessment.comparison.resolvedFindings?.length ?? 0}</div><div className="text-[10px] text-ink-500">Confirm remediation separately</div></div>
                    <div className="rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2"><div className="label">Persisting</div><div className="mt-1 text-[15px] font-semibold text-gold-300">{assessment.comparison.persistingFindings?.length ?? 0}</div><div className="text-[10px] text-ink-500">Still detected</div></div>
                  </div>
                  {(assessment.comparison.newFindings?.length > 0 || assessment.comparison.resolvedFindings?.length > 0) && (
                    <div className="mt-2 space-y-1 text-[11px] leading-relaxed text-ink-300">
                      {assessment.comparison.newFindings?.slice(0, 4).map((f: any) => <div key={f.id}>+ New: {f.title} <span className="text-ink-500">({f.severity}, {f.verification})</span></div>)}
                      {assessment.comparison.resolvedFindings?.slice(0, 4).map((f: any) => <div key={f.id} className="text-ink-400">− No longer detected: {f.title}</div>)}
                    </div>
                  )}
                  <p className="mt-2 text-[10px] leading-snug text-ink-500">{assessment.comparison.note}</p>
                </div>
              )}

              {assessment.status === 'completed' && (
                <div className="mt-4 flex flex-wrap items-center gap-2 border-t border-white/[0.06] pt-3.5 text-[10.5px] text-ink-500">
                  <span>Checks completed: {assessment.checks?.filter((c: any) => c.status === 'completed').length}/{assessment.checks?.length}</span>
                  {assessment.savedReportId && <><span>·</span><Link to="/reports" className="text-electric-300 hover:text-electric-200">Saved report {assessment.savedReportId}</Link></>}
                  <span>·</span>
                  <span>{assessment.findings?.length || 0} findings · {assessment.technologies?.length || 0} technologies observed</span>
                </div>
              )}
            </Panel>

            {isTerminal && (
              <>
                <TabBar
                  tabs={[
                    { id: 'findings', label: 'Findings', icon: <AlertTriangle size={14} />, badge: findings.length },
                    { id: 'checks', label: 'Checks & evidence', icon: <ListChecks size={14} /> },
                    { id: 'intelligence', label: 'NEXA intelligence', icon: <Sparkles size={14} /> },
                  ]}
                  active={tab}
                  onChange={setTab}
                  className="w-fit"
                />

                {tab === 'findings' && (
                  <div className="grid gap-5 xl:grid-cols-[minmax(0,1.35fr)_minmax(0,0.65fr)]">
                    <div className="min-w-0 space-y-3">
                      <Panel className="p-3.5">
                        <div className="mb-2.5 flex flex-wrap gap-1.5">
                          {SEV_FILTERS.map((s) => (
                            <button key={s} type="button" onClick={() => setSevFilter(s)} className={cls('chip transition', sevFilter === s ? 'border-electric-400/50 bg-electric-500/15 text-white' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-100')}>
                              {s === 'all' ? 'All' : s} <span className="font-mono text-[10px] opacity-70">{findingCounts[s] ?? 0}</span>
                            </button>
                          ))}
                        </div>
                        <div className="flex flex-col gap-2 sm:flex-row">
                          <div className="relative min-w-0 flex-1">
                            <Search size={14} className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-ink-500" />
                            <input className="input !pl-9 !py-2 text-[12px]" value={findingQuery} onChange={(e) => setFindingQuery(e.target.value)} placeholder="Search findings, endpoints, CWE/CVE…" aria-label="Search findings" />
                          </div>
                          <select className="input !w-auto !py-2 text-[12px]" value={verFilter} onChange={(e) => setVerFilter(e.target.value)} aria-label="Filter by verification status">
                            <option value="all">All verification statuses</option>
                            <option value="CONFIRMED">Confirmed</option>
                            <option value="POTENTIAL">Potential</option>
                            <option value="INFORMATIONAL">Informational</option>
                          </select>
                        </div>
                      </Panel>
                      {filteredFindings.length === 0 ? (
                        <EmptyState icon={<CheckCircle2 size={20} />} title={findings.length === 0 ? 'No qualifying findings' : 'No findings match these filters'} text={findings.length === 0 ? (assessment.status === 'completed' ? 'No findings were raised by the checks that completed. This does not prove the site is secure — review coverage and limitations.' : 'No findings were collected before the assessment stopped.') : 'Clear the search or filters to see other findings.'} />
                      ) : (
                        filteredFindings.map((f: any) => {
                          const open = expandedFinding === f.id;
                          return (
                            <div key={f.id} className={cls('rounded-xl border transition', open ? 'border-electric-400/30 bg-navy-900/60' : 'border-white/[0.07] bg-white/[0.02] hover:border-white/[0.15]')}>
                              <button type="button" onClick={() => setExpandedFinding(open ? null : f.id)} className="flex w-full items-start gap-3 p-3.5 text-left sm:p-4" aria-expanded={open}>
                                <span className="mt-0.5 shrink-0"><SeverityBadge severity={f.severity} /></span>
                                <span className="min-w-0 flex-1">
                                  <span className="flex flex-wrap items-center gap-x-2 gap-y-1">
                                    <span className="text-[13px] font-semibold leading-snug text-ink-100">{f.title}</span>
                                    <VerPill verification={f.verification} />
                                  </span>
                                  <span className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[10.5px] text-ink-400">
                                    <span>{f.category}</span>
                                    <span className="font-mono text-electric-300/90 break-anywhere">{f.endpoint}</span>
                                    {f.cwe && <span className="font-mono">{f.cwe}</span>}
                                    {f.cve && <span className="font-mono text-gold-300/90">{f.cve}</span>}
                                    <span className="font-mono">confidence {Math.round((f.confidence || 0) * 100)}%</span>
                                  </span>
                                </span>
                                <ChevronDown size={15} className={cls('mt-1 shrink-0 text-ink-500 transition-transform', open && 'rotate-180')} />
                              </button>
                              {open && (
                                <div className="space-y-3 border-t border-white/[0.06] px-4 pb-4 pt-3.5 text-[12px] leading-relaxed text-ink-200">
                                  <div>
                                    <div className="label mb-1">Technical evidence</div>
                                    <div className="rounded-lg border border-white/[0.07] bg-navy-950/70 px-3 py-2.5 text-[11.5px] text-ink-200 break-anywhere">{f.evidenceSummary}</div>
                                  </div>
                                  {f.evidenceRecords?.length > 0 && (
                                    <div>
                                      <div className="label mb-1">Evidence records</div>
                                      <div className="space-y-1">
                                        {f.evidenceRecords.map((ev: any, i: number) => (
                                          <div key={i} className="flex flex-wrap items-start gap-x-2 gap-y-0.5 rounded-lg border border-white/[0.05] bg-white/[0.015] px-2.5 py-1.5 text-[10.5px]">
                                            <span className="rounded bg-white/[0.05] px-1.5 py-0.5 font-mono text-[9px] uppercase tracking-wider text-ink-400">{ev.type}</span>
                                            <span className="text-ink-400">{ev.source}:</span>
                                            <span className="min-w-0 flex-1 font-mono text-[10.5px] text-ink-300 break-anywhere">{typeof ev.detail === 'string' ? ev.detail : JSON.stringify(ev.detail)}</span>
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  )}
                                  {f.explanation && <div><div className="label mb-1">Explanation</div><p>{f.explanation}</p></div>}
                                  {f.impact && <div><div className="label mb-1">Potential impact</div><p>{f.impact}</p></div>}
                                  {f.remediation && (
                                    <div className="rounded-lg border border-safe/20 bg-safe/[0.05] px-3 py-2.5">
                                      <div className="mb-1 text-[11px] font-semibold text-safe">Recommended remediation</div>
                                      <p>{f.remediation}</p>
                                    </div>
                                  )}
                                  <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                                    <span className="chip border-white/10 bg-white/[0.03] font-mono text-ink-400">{f.ruleId}</span>
                                    {f.cvss && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">CVSS {f.cvss}</span>}
                                    {f.intelligenceSource && <span className="chip border-gold-500/20 bg-gold-500/[0.05] text-gold-300">{f.intelligenceSource}</span>}
                                    {f.verification === 'POTENTIAL' && <span className="text-[10px] italic text-ink-500">Potential finding — confirm before acting.</span>}
                                  </div>
                                  {f.references?.length > 0 && (
                                    <div className="flex flex-wrap gap-x-3 gap-y-1 text-[10.5px]">
                                      {f.references.map((r: string, i: number) => <a key={i} href={r} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-electric-300 hover:text-electric-200"><ExternalLink size={10} /> {r.replace(/^https?:\/\//, '').slice(0, 56)}</a>)}
                                    </div>
                                  )}
                                  <div className="flex flex-wrap gap-2 pt-1">
                                    <button type="button" className="btn-ghost btn-sm" onClick={() => askAboutFinding(f)}><MessageSquareText size={13} /> Ask NEXA why this matters</button>
                                  </div>
                                </div>
                              )}
                            </div>
                          );
                        })
                      )}
                    </div>

                    <div className="space-y-4">
                      <Panel className="p-4">
                        <div className="label mb-1.5 text-gold-400/90">Limitations of this assessment</div>
                        <ul className="space-y-1.5">
                          {(assessment.limitations || []).map((l: string, i: number) => <li key={i} className="flex items-start gap-2 text-[11px] leading-relaxed text-ink-400"><Info size={12} className="mt-0.5 shrink-0 text-gold-400/80" />{l}</li>)}
                        </ul>
                      </Panel>
                      <Panel className="p-4">
                        <div className="mb-2 flex items-center gap-2 text-[12px] font-semibold text-ink-100"><ShieldCheck size={14} className="text-safe" /> Authorisation &amp; scope</div>
                        <p className="text-[11px] leading-relaxed text-ink-400">{assessment.authorisation?.statement || 'Authorisation confirmed by the requesting user.'} {assessment.target?.policy}. Checks ran independently of any external model; Groq (if enabled) only interprets stored evidence afterwards and cannot change findings or score.</p>
                      </Panel>
                      {assessment.technologies?.length > 0 && (
                        <Panel className="p-4">
                          <div className="label mb-2">Observed technologies</div>
                          <div className="flex flex-wrap gap-1.5">
                            {assessment.technologies.map((t: any) => <span key={t.name} className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">{t.name}{t.version ? ` ${t.version}` : ''}</span>)}
                          </div>
                        </Panel>
                      )}
                    </div>
                  </div>
                )}

                {tab === 'checks' && (
                  <div className="grid gap-5 xl:grid-cols-2">
                    <Panel className="p-5">
                      <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><ListChecks size={15} className="text-electric-300" /> Checks performed</div>
                      <div className="space-y-1.5">
                        {(assessment.checks || []).map((c: any) => (
                          <div key={c.id} className="flex items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                            <StatusPill status={c.status === 'completed' ? 'pass' : c.status === 'not-tested' ? 'warn' : 'fail'} label={c.status === 'completed' ? 'completed' : c.status === 'not-tested' ? 'not tested' : c.status} />
                            <div className="min-w-0 flex-1">
                              <div className="text-[12px] font-medium text-ink-100">{c.label} {c.findingsCount > 0 && <span className="font-mono text-[10px] text-gold-300">· {c.findingsCount} finding(s)</span>}</div>
                              <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400 break-anywhere">{c.detail}</div>
                            </div>
                          </div>
                        ))}
                      </div>
                      <div className="mt-4 rounded-xl border border-white/[0.06] bg-navy-950/40 p-3 text-[11px] leading-relaxed text-ink-400">{assessment.coverage?.note}</div>
                    </Panel>

                    <div className="space-y-4">
                      <Panel className="p-5">
                        <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><ShieldCheck size={15} className="text-gold-300" /> TLS &amp; transport</div>
                        {assessment.tls && (
                          <div className="space-y-1.5 text-[11.5px] text-ink-300">
                            <div className="flex flex-wrap gap-x-3 gap-y-1">
                              <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">TLS available: {String(assessment.tls.available)}</span>
                              {assessment.tls.available && <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">trusted chain: {assessment.tls.authorized === undefined ? 'n/a' : String(assessment.tls.authorized)}</span>}
                              {assessment.tls.protocol && <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">{assessment.tls.protocol}{assessment.tls.cipher ? ` · ${assessment.tls.cipher}` : ''}</span>}
                            </div>
                            {assessment.tls.authorizationError && <div className="text-[11px] text-[#ffc777]">Validation error: {assessment.tls.authorizationError}</div>}
                            {assessment.tls.certificate && (
                              <div className="mt-2 rounded-lg border border-white/[0.06] bg-navy-950/50 p-3 text-[10.5px] leading-relaxed text-ink-400">
                                <div>Subject CN: <span className="font-mono text-ink-200">{assessment.tls.certificate.subjectCN || 'n/a'}</span> · Issuer CN: <span className="font-mono text-ink-200">{assessment.tls.certificate.issuerCN || 'n/a'}</span></div>
                                <div>Valid: <span className="font-mono">{assessment.tls.certificate.validFrom || 'n/a'} → {assessment.tls.certificate.validTo || 'n/a'}</span>{assessment.tls.certificate.daysUntilExpiry !== undefined ? ` · ${assessment.tls.certificate.daysUntilExpiry} day(s) remaining` : ''}</div>
                                {assessment.tls.certificate.subjectAltName && <div className="break-anywhere">SAN: <span className="font-mono">{assessment.tls.certificate.subjectAltName}</span></div>}
                                {assessment.tls.certificate.fingerprint256 && <div className="break-anywhere">SHA-256: <span className="font-mono">{assessment.tls.certificate.fingerprint256}</span></div>}
                              </div>
                            )}
                            {assessment.httpsAvailability && (
                              <div className="mt-2 text-[11px] text-ink-400">HTTPS probe: {assessment.httpsAvailability.available ? `responded HTTP ${assessment.httpsAvailability.statusCode}` : assessment.httpsAvailability.error || 'no usable TLS response'}</div>
                            )}
                            <div className="text-[10px] italic text-ink-500">{assessment.tls.note}</div>
                          </div>
                        )}
                        {assessment.redirects?.length > 0 && (
                          <div className="mt-3 border-t border-white/[0.06] pt-3">
                            <div className="label mb-1.5">Redirect chain</div>
                            {assessment.redirects.map((r: any, i: number) => <div key={i} className="font-mono text-[10px] leading-relaxed text-ink-400 break-anywhere">{r.status}: {r.from} → {r.to}{r.blocked ? ' (blocked)' : ''}</div>)}
                          </div>
                        )}
                      </Panel>

                      <Panel className="p-5">
                        <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Wifi size={15} className="text-electric-300" /> DNS &amp; email security</div>
                        {assessment.dns?.applicable ? (
                          <div className="space-y-2 text-[11.5px] text-ink-300">
                            <div><span className="label mr-2">SPF</span> <span className="font-mono text-[10.5px] text-ink-200">{assessment.dns.spf?.status}</span>{assessment.dns.spf?.record && <div className="mt-1 rounded bg-navy-950/60 px-2 py-1.5 font-mono text-[10px] leading-relaxed text-ink-400 break-anywhere">{assessment.dns.spf.record}</div>}</div>
                            <div><span className="label mr-2">DMARC</span> <span className="font-mono text-[10.5px] text-ink-200">{assessment.dns.dmarc?.status}</span>{assessment.dns.dmarc?.record && <div className="mt-1 rounded bg-navy-950/60 px-2 py-1.5 font-mono text-[10px] leading-relaxed text-ink-400 break-anywhere">{assessment.dns.dmarc.record}</div>}</div>
                            <div><span className="label mr-2">DKIM</span> {assessment.dns.dkim?.found ? <span>key record found at selector <span className="font-mono text-ink-200">{assessment.dns.dkim.selector}</span></span> : <span className="text-ink-400">not discoverable at common selectors ({assessment.dns.dkim?.selectorsTried?.join(', ')}). Not conclusive.</span>}</div>
                            <div><span className="label mr-2">DNSSEC</span> <span className="font-mono text-[10.5px] text-ink-200">{assessment.dns.dnssec?.status}</span> <span className="text-ink-500">— {assessment.dns.dnssec?.detail}</span></div>
                          </div>
                        ) : <p className="text-[11.5px] text-ink-400">{assessment.dns?.reason || 'DNS email policy checks were not applicable to this target.'}</p>}
                      </Panel>
                    </div>

                    <Panel className="p-5">
                      <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Server size={15} className="text-gold-300" /> HTTP security headers</div>
                      <div className="space-y-1">
                        {(assessment.headers?.security || []).map((h: any) => (
                          <div key={h.name} className="flex items-start gap-3 rounded-lg px-2.5 py-2 text-[11px] odd:bg-white/[0.02]">
                            <span className={cls('mt-0.5 h-2 w-2 shrink-0 rounded-full', h.present ? 'bg-safe' : h.relevant === false ? 'bg-ink-600' : 'bg-danger')} />
                            <div className="min-w-0 flex-1">
                              <div className="flex flex-wrap items-center gap-2"><span className="font-mono text-ink-200">{h.name}</span><span className={cls('text-[10px]', h.present ? 'text-safe' : h.relevant === false ? 'text-ink-500' : 'text-[#ff8a95]')}>{h.present ? 'present' : 'missing'}</span>{h.note && <span className="text-[10px] text-ink-500">{h.note}</span>}</div>
                              {h.value && <div className="mt-0.5 font-mono text-[10px] leading-relaxed text-ink-400 break-anywhere">{h.value}</div>}
                            </div>
                          </div>
                        ))}
                      </div>
                      {assessment.headers?.notes?.length > 0 && <div className="mt-3 rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2 text-[10.5px] leading-relaxed text-ink-400">{assessment.headers.notes.map((n: string, i: number) => <div key={i}>• {n}</div>)}</div>}
                    </Panel>

                    <Panel className="p-5">
                      <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Lock size={15} className="text-safe" /> Cookies (values redacted)</div>
                      {assessment.cookies?.length ? (
                        <div className="space-y-1.5">
                          {assessment.cookies.map((c: any) => (
                            <div key={c.name} className="rounded-lg border border-white/[0.06] bg-white/[0.02] px-3 py-2 font-mono text-[10.5px] text-ink-300">
                              <span className="text-ink-100">{c.name}</span>=&lt;redacted&gt;
                              <span className="ml-2 flex flex-wrap gap-1 font-sans">
                                {[['HttpOnly', c.httpOnly], ['Secure', c.secure], ['SameSite', Boolean(c.sameSite)]].map(([k, ok]) => <span key={String(k)} className={cls('chip text-[9px]', ok ? 'border-safe/25 bg-safe/[0.06] text-safe' : 'border-danger/25 bg-danger/[0.06] text-[#ff8a95]')}>{k} {ok ? 'ok' : 'missing'}</span>)}
                                {c.sameSite && <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-300">SameSite={c.sameSite}</span>}
                                {c.prefix && <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9px] text-gold-300">{c.prefix}</span>}
                              </span>
                            </div>
                          ))}
                        </div>
                      ) : <p className="text-[11.5px] text-ink-400">No Set-Cookie headers were observed on the primary response. JavaScript-set cookies or other paths are not visible to this check.</p>}
                    </Panel>

                    <Panel className="p-5">
                      <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><Search size={15} className="text-electric-300" /> Public exposure &amp; technology fingerprinting</div>
                      <div className="space-y-3 text-[11px]">
                        <div>
                          <div className="label mb-1.5">Sensitive path probes (HEAD only; bodies not downloaded)</div>
                          {assessment.exposure?.sensitivePaths?.length ? assessment.exposure.sensitivePaths.map((p: any) => <div key={p.path} className="flex items-start justify-between gap-3 border-b border-white/[0.04] py-1 last:border-0"><span className="font-mono text-ink-300">{p.path}</span><span className="text-right text-ink-400">{p.status === 'error' ? `error: ${p.error}` : `HTTP ${p.status}${p.contentType ? ` · ${p.contentType}` : ''}${p.contentLength ? ` · ${p.contentLength} B` : ''} · body not downloaded`}</span></div>) : <div className="text-ink-500">No probes recorded.</div>}
                        </div>
                        {assessment.exposure?.directories?.length > 0 && (
                          <div>
                            <div className="label mb-1.5">Directory listing probes</div>
                            {assessment.exposure.directories.map((d: any) => <div key={d.path} className="flex justify-between gap-3 border-b border-white/[0.04] py-1 last:border-0"><span className="font-mono text-ink-300">{d.path}</span><span className="text-ink-400">{d.status === 'error' ? `error: ${d.error}` : `HTTP ${d.status}${d.listingDetected ? ' · listing detected' : ''}`}</span></div>)}
                          </div>
                        )}
                        {assessment.exposure?.sourceMaps?.length > 0 && (
                          <div>
                            <div className="label mb-1.5">JavaScript source maps</div>
                            {assessment.exposure.sourceMaps.map((m: any) => <div key={m.url} className="flex flex-wrap justify-between gap-2 border-b border-white/[0.04] py-1 last:border-0"><span className="font-mono text-ink-300 break-anywhere">{m.url}</span><span className="text-ink-400">{m.status === 'error' ? `error: ${m.error}` : `HTTP ${m.status}${m.validSourceMap ? ` · ${m.sourcesCount} source(s)` : ''}`}</span></div>)}
                          </div>
                        )}
                        {assessment.exposure?.robots && (
                          <div className="text-ink-400"><span className="label mr-2">robots.txt</span>{assessment.exposure.robots.status === 'error' ? `error: ${assessment.exposure.robots.error}` : assessment.exposure.robots.status === 200 ? `${assessment.exposure.robots.disallowCount} Disallow path(s) — advisory only` : assessment.exposure.robots.present === false ? 'not present / not usable' : 'checked'}</div>
                        )}
                        {assessment.technologies?.length > 0 && (
                          <div className="border-t border-white/[0.06] pt-2.5">
                            <div className="label mb-1.5">Technology indicators</div>
                            {assessment.technologies.map((t: any) => <div key={t.name} className="mb-1 last:mb-0"><span className="font-medium text-ink-200">{t.name}{t.version ? ` ${t.version}` : ''}</span> <span className="text-ink-500">— via {t.sourceTypes?.join(', ')}: {t.evidence?.slice(0, 2).join(' | ')}</span></div>)}
                          </div>
                        )}
                        {assessment.observations?.length > 0 && (
                          <div className="border-t border-white/[0.06] pt-2.5">
                            <div className="label mb-1.5">Observations</div>
                            <ul className="space-y-1 text-[10.5px] leading-relaxed text-ink-400">{assessment.observations.map((o: string, i: number) => <li key={i}>• {o}</li>)}</ul>
                          </div>
                        )}
                      </div>
                    </Panel>
                  </div>
                )}

                {tab === 'intelligence' && assessment.status === 'completed' && (
                  <div className="grid gap-5 xl:grid-cols-[minmax(0,1.25fr)_minmax(0,0.75fr)]">
                    <div className="space-y-4">
                      <Panel className="p-5">
                        <div className="mb-3 flex flex-wrap items-start justify-between gap-3">
                          <div>
                            <div className="label text-gold-400/90">NEXA intelligence interpretation</div>
                            <h3 className="mt-0.5 text-[15px] font-semibold text-white">Evidence-grounded summary &amp; remediation guidance</h3>
                          </div>
                          <button type="button" className="btn-ghost btn-sm" onClick={() => interpret(assessment.id, true)} disabled={interpLoading}>{interpLoading ? <Spinner size={12} /> : <RefreshCw size={13} />} {interp ? 'Regenerate' : 'Generate interpretation'}</button>
                        </div>
                        {interpLoading && !interp && <div className="flex items-center gap-2 py-6 text-[12px] text-ink-400"><Spinner size={14} className="text-gold-300" /> Generating evidence-grounded interpretation…</div>}
                        {interp && (
                          <div className="space-y-4">
                            <div className="flex flex-wrap items-center gap-1.5">
                              {interp.usedGroq ? <span className="chip border-gold-500/35 bg-gold-500/10 text-[10px] font-semibold text-gold-200"><Sparkles size={11} /> Groq-assisted interpretation · {interp.model}</span> : <span className="chip border-white/12 bg-white/[0.04] text-[10px] font-semibold text-ink-300"><Info size={11} /> Local deterministic fallback · no Groq call</span>}
                              <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">scanner findings &amp; score unchanged</span>
                              {interp.fallbackReason && <span className="text-[10px] text-ink-500">Fallback reason: {interp.fallbackReason}</span>}
                            </div>
                            <div>
                              <div className="label mb-1">Summary</div>
                              <p className="text-[12.5px] leading-relaxed text-ink-200">{interp.summary}</p>
                            </div>
                            <div>
                              <div className="label mb-1">Executive summary</div>
                              <p className="text-[12.5px] leading-relaxed text-ink-200">{interp.executiveSummary}</p>
                            </div>
                            <div className="rounded-xl border border-gold-500/20 bg-gold-500/[0.04] px-4 py-3">
                              <div className="label mb-1 text-gold-300">Plain language</div>
                              <p className="text-[12.5px] leading-relaxed text-ink-200">{interp.plainLanguage}</p>
                            </div>
                            {interp.priorities?.length > 0 && (
                              <div>
                                <div className="label mb-2">Suggested remediation order (decision support)</div>
                                <ol className="space-y-2">
                                  {interp.priorities.map((p: any, i: number) => {
                                    const f = findings.find((x: any) => x.id === p.findingId);
                                    return (
                                      <li key={p.findingId + i} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                                        <div className="flex flex-wrap items-center gap-2"><span className="font-mono text-[10px] text-gold-400">{i + 1}.</span><span className="text-[12px] font-semibold text-ink-100">{f?.title || p.findingId}</span>{f && <VerPill verification={f.verification} />}</div>
                                        <p className="mt-1 text-[11.5px] leading-relaxed text-ink-300">{p.whyFirst}</p>
                                        {p.remediation && <p className="mt-1 text-[11.5px] leading-relaxed text-safe/90"><span className="font-semibold">Action:</span> {p.remediation}</p>}
                                      </li>
                                    );
                                  })}
                                </ol>
                              </div>
                            )}
                            {interp.correlations?.length > 0 && (
                              <div>
                                <div className="label mb-2">Possible relationships between findings</div>
                                <div className="space-y-2">
                                  {interp.correlations.map((c: any, i: number) => (
                                    <div key={i} className="rounded-xl border border-electric-400/20 bg-electric-500/[0.035] p-3">
                                      <div className="mb-1 flex flex-wrap gap-1">{(c.findingIds || []).map((id: string) => { const f = findings.find((x: any) => x.id === id); return <span key={id} className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">{f?.title || id}</span>; })}</div>
                                      <p className="text-[11.5px] leading-relaxed text-ink-300">{c.insight}</p>
                                    </div>
                                  ))}
                                </div>
                              </div>
                            )}
                            {interp.caveats?.length > 0 && (
                              <div>
                                <div className="label mb-1.5">Interpretation caveats</div>
                                <ul className="space-y-1 text-[11px] leading-relaxed text-ink-400">{interp.caveats.map((c: string, i: number) => <li key={i} className="flex items-start gap-2"><Info size={11} className="mt-0.5 shrink-0" />{c}</li>)}</ul>
                              </div>
                            )}
                            <div className="rounded-lg border border-white/[0.06] bg-navy-950/40 px-3 py-2 text-[10px] leading-relaxed text-ink-500">{interp.basis || config?.disclosure || 'Interpretation is derived only from scanner evidence and cannot alter findings or scores.'}</div>
                          </div>
                        )}
                      </Panel>

                      <Panel className="p-5">
                        <div className="mb-3 flex items-center gap-2 text-[13px] font-semibold text-ink-100"><MessageSquareText size={15} className="text-electric-300" /> Ask about this assessment</div>
                        <div className="mb-3 flex flex-wrap gap-1.5">
                          {SUGGESTED_QUESTIONS.map((q) => (
                            <button key={q} type="button" disabled={asking} onClick={() => askQuestion(q)} className="rounded-lg border border-white/10 bg-white/[0.025] px-2.5 py-1.5 text-left text-[11px] text-ink-300 transition hover:border-electric-400/40 hover:text-white disabled:opacity-50">{q}</button>
                          ))}
                        </div>
                        <div className="flex gap-2">
                          <input className="input text-[12px]" value={askInput} onChange={(e) => setAskInput(e.target.value)} placeholder="Ask a question grounded in this assessment…" maxLength={1000} disabled={asking} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); void askQuestion(); } }} aria-label="Ask about this assessment" />
                          <button type="button" className="btn-primary shrink-0 !px-3.5" disabled={asking || !askInput.trim()} onClick={() => void askQuestion()}>{asking ? <Spinner size={14} /> : <ArrowRight size={15} />}</button>
                        </div>
                        <p className="mt-2 text-[10px] leading-snug text-ink-500">{groq?.ready ? `Groq (${groq.model}) will answer using only this assessment's scanner evidence; if it fails or returns invalid output, NEXA falls back to deterministic local reasoning.` : 'Groq is disabled or not configured: answers use deterministic local reasoning over this assessment’s stored evidence. No external model call is made.'} Citations refer only to real finding IDs; unknown citations are discarded.</p>
                      </Panel>
                    </div>

                    <div className="space-y-4">
                      <Panel className="p-5">
                        <div className="mb-3 flex items-center justify-between gap-2">
                          <div><div className="label text-electric-300">Follow-up answers</div><div className="mt-0.5 text-[13px] font-semibold text-white">Grounded Q&amp;A</div></div>
                          <span className="font-mono text-[10px] text-ink-500">{qaList.length} answer{qaList.length === 1 ? '' : 's'}</span>
                        </div>
                        {qaList.length === 0 ? (
                          <EmptyState icon={<MessageSquareText size={19} />} title="Ask a question about the evidence" text="Try “What are the most serious weaknesses?” or ask why a specific finding matters. NEXA cites the finding IDs it used and clearly labels whether Groq or the local deterministic fallback answered." className="py-8" />
                        ) : (
                          <div className="max-h-[560px] space-y-3 overflow-y-auto pr-1">
                            {qaList.map((qa, i) => (
                              <div key={i} className="rounded-xl border border-white/[0.07] bg-white/[0.02] p-3.5">
                                <div className="text-[12px] font-semibold text-ink-100">{qa.question}</div>
                                <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                                  {qa.usedGroq ? <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-[9.5px] text-gold-300"><Sparkles size={10} /> Groq · {qa.model}</span> : <span className="chip border-white/10 bg-white/[0.03] text-[9.5px] text-ink-300">Local deterministic</span>}
                                  {qa.fallbackReason && <span className="text-[9.5px] text-ink-500">fallback: {qa.fallbackReason}</span>}
                                </div>
                                <Markdown content={qa.answer || ''} className="mt-2" />
                                {qa.citedFindingIds?.length > 0 && (
                                  <div className="mt-2 flex flex-wrap gap-1">
                                    {qa.citedFindingIds.map((id: string) => { const f = findings.find((x: any) => x.id === id); return <span key={id} className="chip border-electric-400/20 bg-electric-500/[0.05] text-[9px] text-electric-200" title={f?.evidenceSummary || ''}>cited: {f?.title?.slice(0, 60) || id}</span>; })}
                                  </div>
                                )}
                                {qa.caveat && <p className="mt-2 text-[10px] italic leading-relaxed text-ink-500">{qa.caveat}</p>}
                                {qa.followUps?.length > 0 && (
                                  <div className="mt-2 flex flex-wrap gap-1.5">
                                    {qa.followUps.map((fq: string) => <button key={fq} type="button" disabled={asking} onClick={() => askQuestion(fq)} className="rounded-lg border border-white/10 bg-white/[0.025] px-2 py-1 text-left text-[10.5px] text-ink-300 transition hover:border-electric-400/40 hover:text-white disabled:opacity-50">{fq} →</button>)}
                                  </div>
                                )}
                              </div>
                            ))}
                          </div>
                        )}
                      </Panel>
                      <Panel className="p-4">
                        <div className="label mb-2 text-gold-400/90">Use the same brain by voice</div>
                        <p className="text-[11px] leading-relaxed text-ink-400">Completed assessments become session artifacts. Open Voice Intelligence and ask “What are the most serious weaknesses in the website assessment?” — the browser voice console uses the same NEXA session and can also speak the local or Groq-assisted answer. {config?.voice?.note || 'No server-side Whisper transcription service is connected in this build.'}</p>
                        <div className="mt-2 flex flex-wrap gap-2">
                          <Link to="/voice" className="btn-ghost btn-sm"><AudioLines size={13} /> Voice Intelligence</Link>
                          <Link to="/brain" className="btn-ghost btn-sm"><Sparkles size={13} /> NEXA Brain registry</Link>
                        </div>
                      </Panel>
                    </div>
                  </div>
                )}
              </>
            )}
          </>
        )}

        {!assessment && (
          <EmptyState icon={<Globe2 size={22} />} title="Enter an authorised URL to begin a real assessment" text="The engine will resolve and validate the target, fetch the homepage with DNS pinning and redirect re-validation, then run independent checks for TLS, headers, cookies, DNS email policies, exposure indicators, fingerprints and vulnerability intelligence. Results are scored transparently and saved with downloadable PDF, JSON and Markdown reports." />
        )}
      </div>
    </div>
  );
}

export default WebsiteLab;
