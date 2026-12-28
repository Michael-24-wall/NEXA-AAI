import React from 'react';
import {
  Atom,
  Bot,
  Bug,
  Cloud,
  Crosshair,
  FileCode2,
  FileText,
  Fingerprint,
  FlaskConical,
  Monitor,
  Network,
  Server,
  ShieldCheck,
  Siren,
  UserCheck,
} from 'lucide-react';

type Status = 'Prototype' | 'Roadmap';

const CAPABILITIES: { icon: typeof ShieldCheck; title: string; status: Status; text: string }[] = [
  { icon: Crosshair, title: 'Threat Intelligence', status: 'Prototype', text: 'Turns indicators and campaign context into prioritised, evidence-backed threats.' },
  { icon: Bot, title: 'AI Agent Security', status: 'Roadmap', text: 'Protects agents and their tools from prompt injection, tool abuse and unsafe delegation.' },
  { icon: Atom, title: 'Quantum Cryptographic Intelligence', status: 'Prototype', text: 'Maps cryptographic assets, quantum risk and FIPS 203/204/205 migration paths.' },
  { icon: Network, title: 'Network Security', status: 'Prototype', text: 'Explains firewall, segmentation and remote-access exposure in plain evidence.' },
  { icon: Monitor, title: 'Endpoint Security', status: 'Roadmap', text: 'Detects abnormal endpoint behaviour and supports approval-gated containment.' },
  { icon: UserCheck, title: 'Identity and Access Security', status: 'Roadmap', text: 'Correlates sessions, privileges and access anomalies across identities.' },
  { icon: Bug, title: 'Vulnerability Intelligence', status: 'Prototype', text: 'Prioritises weaknesses by exploitability, exposure and asset criticality.' },
  { icon: FileCode2, title: 'Security Code Analysis', status: 'Prototype', text: 'Finds risky patterns in source with line-level evidence and remediation.' },
  { icon: Fingerprint, title: 'Digital Forensics', status: 'Prototype', text: 'Builds timelines and preserves evidence with verifiable chain of custody.' },
  { icon: Siren, title: 'Incident Response', status: 'Prototype', text: 'Structures investigations and recommends containment for human approval.' },
  { icon: FileText, title: 'Security Reporting', status: 'Prototype', text: 'Turns findings into clear, decision-ready reports for every audience.' },
  { icon: FlaskConical, title: 'Security Research', status: 'Prototype', text: 'Connects local evidence into comparisons, gaps and structured reports.' },
  { icon: ShieldCheck, title: 'Lab Assessment', status: 'Prototype', text: 'Validates defensive checks against controlled targets in isolation.' },
  { icon: Cloud, title: 'Cloud Security', status: 'Roadmap', text: 'Correlates cloud audit activity, posture and workload risk across providers.' },
  { icon: Server, title: 'Infrastructure Security', status: 'Prototype', text: 'Unifies firewall, SSH, container and segmentation posture into one view.' },
];

export default function Capabilities() {
  const prototypes = CAPABILITIES.filter((c) => c.status === 'Prototype').length;
  const roadmap = CAPABILITIES.length - prototypes;

  return (
    <div className="space-y-9">
      <header className="flex flex-col gap-5 sm:flex-row sm:items-end sm:justify-between">
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">Capabilities</div>
          <h1 className="mt-2 text-[30px] font-semibold leading-tight tracking-tight text-white sm:text-[38px]">
            Fifteen defence capabilities. <span className="blue-text">One intelligence.</span>
          </h1>
        </div>
        <div className="flex shrink-0 gap-5 text-[11px] text-ink-500">
          <span><strong className="font-mono text-safe">{prototypes}</strong> prototype</span>
          <span><strong className="font-mono text-gold-300">{roadmap}</strong> roadmap</span>
        </div>
      </header>

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {CAPABILITIES.map((c) => (
          <article key={c.title} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5 transition-colors hover:border-white/[0.1]">
            <div className="flex items-start justify-between gap-3">
              <span className="flex h-9 w-9 items-center justify-center rounded-xl border border-white/[0.07] bg-white/[0.025] text-electric-300">
                <c.icon size={17} />
              </span>
              <span className={`mt-0.5 inline-flex items-center gap-1.5 rounded-full border px-2 py-0.5 text-[9px] font-medium uppercase tracking-[0.12em] ${c.status === 'Prototype' ? 'border-safe/25 bg-safe/[0.06] text-safe' : 'border-gold-500/25 bg-gold-500/[0.05] text-gold-300'}`}>
                <span className={`h-1 w-1 rounded-full ${c.status === 'Prototype' ? 'bg-safe' : 'bg-gold-400'}`} />
                {c.status}
              </span>
            </div>
            <h2 className="mt-3.5 text-[13.5px] font-semibold leading-snug text-white">{c.title}</h2>
            <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-400">{c.text}</p>
          </article>
        ))}
      </div>

      <p className="max-w-2xl text-[11.5px] leading-relaxed text-ink-500">
        Prototype denotes a locally demonstrated capability concept. Roadmap capabilities are part of the target architecture and are not yet built.
      </p>
    </div>
  );
}
