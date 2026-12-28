import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Atom,
  Crosshair,
  FileCode2,
  Fingerprint,
  FlaskConical,
  Network,
  Radar,
  ShieldCheck,
  Siren,
  Sparkles,
} from 'lucide-react';
import { useApp } from '../lib/AppContext';
import { Panel, SectionTitle, StatusPill } from '../components/ui';

const MODULES = [
  {
    key: 'A',
    to: '/security-analysis',
    icon: FileCode2,
    title: 'Security Code Analysis',
    status: 'heuristic',
    statusLabel: 'Rule engine',
    text: 'Pattern-based scan with file/line evidence, CWE/OWASP mapping and remediation.',
  },
  {
    key: 'B',
    to: '/security-analysis?tab=lab',
    icon: ShieldCheck,
    title: 'Lab Assessment',
    status: 'implemented',
    statusLabel: 'Loopback only',
    text: 'Benign checks on synthetic loopback apps: headers, cookies, exposure, dependencies.',
  },
  {
    key: 'C',
    to: '/network-security',
    icon: Network,
    title: 'Network Security',
    status: 'heuristic',
    statusLabel: 'Static review',
    text: 'Reviews supplied firewall, SSH, container and topology configuration without sending packets.',
  },
  {
    key: 'D',
    to: '/digital-forensics',
    icon: Fingerprint,
    title: 'Digital Forensics',
    status: 'implemented',
    statusLabel: 'Read-only evidence',
    text: 'Hashing, file typing, log timelines, indicator extraction, event correlation and custody records.',
  },
  {
    key: 'E',
    to: '/threat-intelligence',
    icon: Crosshair,
    title: 'Threat Intelligence',
    status: 'partially-implemented',
    statusLabel: 'Local parser',
    text: 'Indicator parsing, confidence scoring, graph and synthetic campaign data.',
  },
  {
    key: 'F',
    to: '/incident-response',
    icon: Siren,
    title: 'Incident Response',
    status: 'implemented',
    statusLabel: 'Approval-gated',
    text: 'Evidence-grounded incident drafts with timeline and mandatory human approval.',
  },
  {
    key: 'G',
    to: '/research-lab',
    icon: FlaskConical,
    title: 'Security Research',
    status: 'implemented',
    statusLabel: 'Local corpus',
    text: 'Local-source research workflow with comparisons, gaps and saved reports.',
  },
  {
    key: 'H',
    to: '/quantum-security',
    icon: Atom,
    title: 'Quantum Security',
    status: 'implemented',
    statusLabel: 'Local PQC-IE slice',
    text: 'Declared inventory assessment with FIPS 203/204/205 migration planning.',
  },
  {
    key: 'I',
    to: '/autonomy',
    icon: ShieldCheck,
    title: 'Adaptive Autonomy',
    status: 'implemented',
    statusLabel: 'Evaluation only',
    text: 'Levels 0–4 policy evaluation for proposed actions — no execution.',
  },
];

export default function CyberIntelligence() {
  const { askNexa } = useApp();

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Cyber Intelligence Centre"
        title={<span className="gold-text">Cyber Intelligence Centre</span>}
        right={
          <>
            <button type="button" onClick={() => askNexa('What is real and what is simulated?')} className="btn-ghost btn-sm">
              <Sparkles size={13} /> Ask NEXA
            </button>
            <Link to="/security-analysis" className="btn-primary btn-sm">
              <Radar size={14} /> Start with code analysis
            </Link>
          </>
        }
      />

      <div className="grid gap-4 md:grid-cols-2 xl:grid-cols-3">
        {MODULES.map((m) => {
          const Icon = m.icon;
          return (
            <Panel key={m.key} className="panel-hover flex flex-col p-5">
              <div className="flex items-start justify-between gap-3">
                <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-gold-500/25 bg-gold-500/[0.06] font-mono text-[13px] font-semibold text-gold-300">
                  {m.key}
                </div>
                <StatusPill status={m.status} label={m.statusLabel} className="text-[9.5px]" />
              </div>
              <div className="mt-4 flex items-start gap-2.5">
                <Icon size={17} className="mt-0.5 shrink-0 text-electric-300" />
                <h3 className="text-[14.5px] font-semibold leading-snug tracking-tight text-white">{m.title}</h3>
              </div>
              <p
                className="mt-2 flex-1 text-[12px] leading-relaxed text-ink-400"
                style={{ display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}
              >
                {m.text}
              </p>
              <div className="mt-4">
                <Link to={m.to} className="inline-flex items-center gap-1.5 text-[12px] font-medium text-electric-300 transition hover:text-electric-200">
                  Open workspace <ArrowRight size={12} />
                </Link>
              </div>
            </Panel>
          );
        })}
      </div>
    </div>
  );
}
