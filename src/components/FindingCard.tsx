import React, { useState } from 'react';
import { ChevronDown, ExternalLink, MessageSquareText, ShieldCheck, Wrench } from 'lucide-react';
import type { Finding } from '../lib/types';
import { ConfidenceBar, CopyButton, SeverityBadge, cls } from './ui';

interface Props {
  finding: Finding;
  defaultOpen?: boolean;
  onExplain?: (finding: Finding) => void;
  dense?: boolean;
  highlight?: boolean;
}

function locationLabel(f: Finding): string {
  const file = f.file || f.source;
  if (!file) return '';
  if (f.lineNumbers?.length) return `${file} · lines ${f.lineNumbers.join(', ')}`;
  if (f.line) return `${file}:${f.line}`;
  return file;
}

export function FindingCard({ finding: f, defaultOpen = false, onExplain, dense = false, highlight = false }: Props) {
  const [open, setOpen] = useState(defaultOpen);
  const loc = locationLabel(f);
  const isDependency = f.category === 'Vulnerable dependency' || f.type === 'dependency';
  const isForensics = f.type === 'forensics' || Array.isArray(f.evidence) && f.evidence.length > 0 && f.evidenceType === 'temporal-correlation';
  const hasDetail = Boolean(f.message || f.snippet || f.remediation || f.references?.length || f.evidence?.length || f.cwe || f.owasp);

  return (
    <div
      className={cls(
        'rounded-xl border transition-colors duration-200',
        highlight ? 'border-gold-500/45 bg-gold-500/[0.04]' : 'border-white/[0.07] bg-white/[0.02]',
        'hover:border-white/[0.14]',
      )}
      id={`finding-${f.id || ''}`}
    >
      <button type="button" onClick={() => setOpen((v) => !v)} className="flex w-full items-start gap-3 px-3.5 py-3 text-left sm:px-4" aria-expanded={open}>
        <div className="mt-0.5 shrink-0">
          <SeverityBadge severity={f.severity} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
            <span className="text-[13.5px] font-semibold leading-snug text-ink-100">{f.title}</span>
            {f.category && <span className="rounded-md border border-white/[0.08] bg-white/[0.03] px-1.5 py-0.5 text-[10px] font-medium text-ink-400">{f.category}</span>}
          </div>
          <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-ink-400">
            {loc && <span className="font-mono text-[10.5px] text-electric-300/90">{loc}</span>}
            {f.ruleId && <span className="font-mono text-[10px] text-ink-500">{f.ruleId}</span>}
            {f.confidence !== undefined && f.confidence !== null && <ConfidenceBar value={f.confidence} compact />}
          </div>
        </div>
        {hasDetail && <ChevronDown size={15} className={cls('mt-1 shrink-0 text-ink-500 transition-transform', open && 'rotate-180')} />}
      </button>

      {open && hasDetail && (
        <div className="space-y-3 border-t border-white/[0.06] px-4 pb-4 pt-3.5 text-[12.5px] leading-relaxed text-ink-200">
          {f.message && <p>{f.message}</p>}

          {isForensics && Array.isArray(f.evidence) && f.evidence.length > 0 && (
            <div>
              <div className="label mb-1.5">Correlated evidence</div>
              <div className="space-y-1.5">
                {(f.evidence as any[]).map((ev, i) => (
                  <div key={i} className="rounded-lg border border-white/[0.06] bg-navy-950/60 px-3 py-2">
                    <div className="flex flex-wrap items-center gap-2 text-[10.5px] text-ink-400">
                      {ev.timestamp && <span className="font-mono text-electric-300">{String(ev.timestamp).replace('T', ' ').replace('.000Z', 'Z')}</span>}
                      {ev.line !== undefined && <span className="font-mono">line {ev.line}</span>}
                      {ev.category && <span className="rounded bg-white/[0.05] px-1.5 py-0.5">{ev.category}</span>}
                    </div>
                    {ev.excerpt && <div className="mt-1 font-mono text-[11px] text-ink-200 break-anywhere">{ev.excerpt}</div>}
                  </div>
                ))}
              </div>
            </div>
          )}

          {!isForensics && f.snippet && (
            <div>
              <div className="label mb-1.5">Evidence</div>
              <pre className="overflow-x-auto rounded-lg border border-white/[0.08] bg-navy-950/80 px-3 py-2 font-mono text-[11px] leading-relaxed text-ink-200">
                <code>{f.snippet}</code>
              </pre>
            </div>
          )}

          {f.remediation && (
            <div className="rounded-lg border border-safe/20 bg-safe/[0.05] px-3 py-2.5">
              <div className="mb-1 flex items-center gap-1.5 text-[11px] font-semibold text-safe">
                <Wrench size={12} /> Remediation
              </div>
              <p className="text-[12.5px] text-ink-200">{f.remediation}</p>
            </div>
          )}

          {(f.cwe || f.owasp || f.ruleId || isDependency) && (
            <div className="flex flex-wrap items-center gap-1.5">
              {f.cwe && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">{f.cwe}</span>}
              {f.owasp && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">{f.owasp}</span>}
              {isDependency && <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><ShieldCheck size={11} /> bundled advisory snapshot</span>}
              {f.analysisTool && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">{f.analysisTool}</span>}
              {f.evidenceType && <span className="chip border-white/10 bg-white/[0.03] text-ink-400">evidence: {String(f.evidenceType).replace(/-/g, ' ')}</span>}
            </div>
          )}

          {Array.isArray(f.references) && f.references.length > 0 && (
            <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px]">
              {f.references.map((ref, i) => (
                <a key={i} href={ref} target="_blank" rel="noreferrer noopener" className="inline-flex items-center gap-1 text-electric-300 hover:text-electric-200">
                  <ExternalLink size={10} /> {ref.replace(/^https?:\/\//, '').replace(/\/$/, '').slice(0, 52)}
                </a>
              ))}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-2 pt-1">
            {onExplain && (
              <button type="button" className="btn-ghost btn-sm" onClick={() => onExplain(f)}>
                <MessageSquareText size={13} /> Ask NEXA to explain
              </button>
            )}
            {f.snippet && <CopyButton text={f.snippet} label="Copy evidence" />}
          </div>
        </div>
      )}
    </div>
  );
}
