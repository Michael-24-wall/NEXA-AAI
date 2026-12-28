import React from 'react';
import { Link } from 'react-router-dom';
import {
  ArrowRight,
  Atom,
  BrainCircuit,
  Cloud,
  Database,
  Layers,
  Lock,
  Network,
  ShieldCheck,
  Workflow,
} from 'lucide-react';

const PILLARS = [
  { icon: Workflow, title: 'Adaptive autonomy', text: 'Investigate and respond when risk and permission allow; high-impact actions always require approval.' },
  { icon: Atom, title: 'Quantum-focused', text: 'Discover, assess and migrate cryptography toward FIPS 203, 204 and 205 readiness.' },
  { icon: Cloud, title: 'Deploy anywhere', text: 'One security model for cloud, on-premises, hybrid and air-gapped environments.' },
];

const LAYERS = [
  { n: '01', icon: Network, title: 'Enterprise connectivity', text: 'Read-only links to SIEM, EDR/XDR, identity, network, cloud, code, databases, HSMs and AI agents. Write access is granted separately.' },
  { n: '02', icon: Database, title: 'Shared cyber data fabric', text: 'Collectors, normalization, event stream, asset graph, evidence store and context engine on one evidence model.' },
  { n: '03', icon: Layers, title: 'Specialised defence engines', text: 'Focused capabilities across threats, AI agents, cryptography, infrastructure, vulnerabilities and incident response.' },
  { n: '04', icon: BrainCircuit, title: 'NEXA Command', text: 'One shared intelligence for investigation, risk, decisions, response and governance.' },
];

const FABRIC = ['Collectors', 'Normalizer', 'Event stream', 'Asset graph', 'Evidence store', 'Context engine'];
const CONNECTIVITY = ['SIEM', 'EDR / XDR', 'IAM', 'Firewalls', 'Cloud', 'Networks', 'Source code', 'Databases', 'AI agents'];
const ENGINES = [
  { icon: ShieldCheck, name: 'Threat Intelligence' },
  { icon: BrainCircuit, name: 'Agentic Defence' },
  { icon: Atom, name: 'Quantum Security' },
  { icon: Workflow, name: 'Detection & Response' },
  { icon: Network, name: 'Infrastructure Defence' },
  { icon: Lock, name: 'Vulnerability Intelligence' },
];
const PRINCIPLES = [
  'The core works without an external LLM.',
  'Every engine shares one asset, event and evidence model.',
  'Every deployment keeps the same security guarantees.',
  'Each organisation owns its own intelligence by default.',
];

export default function Architecture() {
  return (
    <div className="space-y-14">
      <header className="max-w-3xl">
        <div className="label text-gold-400/80">NEXA architecture</div>
        <h1 className="mt-2 text-[30px] font-semibold leading-[1.1] tracking-tight text-white sm:text-[40px]">
          One intelligence core. <span className="gold-text">One governed defence fabric.</span>
        </h1>
        <p className="mt-4 max-w-2xl text-[14px] leading-relaxed text-ink-400">
          NEXA connects specialised cyber-defence capabilities through a shared evidence model and one deterministic core — alongside existing security infrastructure, not in place of it.
        </p>
      </header>

      {/* Architecture stack */}
      <section className="panel overflow-hidden p-5 sm:p-7">
        <div className="rounded-2xl border border-gold-500/30 bg-gold-500/[0.06] px-5 py-5 text-center">
          <div className="label text-gold-300/80">NEXA Command</div>
          <div className="mt-1.5 text-[17px] font-semibold tracking-tight text-white">Unified Cyber Intelligence</div>
          <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1 text-[11px] text-ink-400">
            {['Investigation', 'Risk', 'Decisions', 'Response', 'Governance'].map((x) => <span key={x}>{x}</span>)}
          </div>
        </div>

        <div className="mt-3 grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {ENGINES.map((e) => (
            <div key={e.name} className="flex items-center gap-2 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
              <e.icon size={15} className="shrink-0 text-electric-300" />
              <span className="text-[11.5px] font-medium leading-snug text-ink-200">{e.name}</span>
            </div>
          ))}
        </div>

        <div className="mt-3 rounded-2xl border border-electric-400/20 bg-electric-500/[0.045] px-5 py-4 text-center">
          <div className="label text-electric-300/80">Shared Cyber Data Fabric</div>
          <div className="mt-2 flex flex-wrap justify-center gap-x-4 gap-y-1.5 text-[11px] text-ink-300">
            {FABRIC.map((x) => <span key={x}>{x}</span>)}
          </div>
        </div>

        <div className="mt-3 rounded-2xl border border-white/[0.05] bg-white/[0.015] px-4 py-3 text-center">
          <div className="label text-ink-500">Enterprise Connectivity</div>
          <div className="mt-1.5 flex flex-wrap justify-center gap-x-3.5 gap-y-1 text-[10.5px] text-ink-500">
            {CONNECTIVITY.map((x) => <span key={x}>{x}</span>)}
          </div>
        </div>
      </section>

      {/* Three directions */}
      <section className="grid gap-4 md:grid-cols-3">
        {PILLARS.map((p) => (
          <div key={p.title} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
            <p.icon size={19} className="text-gold-300" />
            <h2 className="mt-4 text-[15px] font-semibold text-white">{p.title}</h2>
            <p className="mt-1.5 text-[12.5px] leading-relaxed text-ink-400">{p.text}</p>
          </div>
        ))}
      </section>

      {/* Layers */}
      <section>
        <div className="label text-gold-400/80">Six connected layers</div>
        <div className="mt-4 grid gap-x-10 gap-y-0 md:grid-cols-2">
          {LAYERS.map((l) => (
            <div key={l.n} className="flex gap-4 border-b border-white/[0.05] py-5 last:border-0 md:[&:nth-last-child(2)]:border-0">
              <span className="font-mono text-[11px] text-gold-400/70">{l.n}</span>
              <div className="min-w-0">
                <div className="flex items-center gap-2 text-[14px] font-semibold text-white">
                  <l.icon size={15} className="text-electric-300" /> {l.title}
                </div>
                <p className="mt-1.5 max-w-md text-[12.5px] leading-relaxed text-ink-400">{l.text}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* Principles */}
      <section className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5 sm:p-7">
        <div className="flex flex-col gap-2 sm:flex-row sm:items-end sm:justify-between">
          <div>
            <div className="label text-gold-400/80">Holding it together</div>
            <h2 className="mt-1.5 text-[20px] font-semibold tracking-tight text-white">Four decisions that stay fixed</h2>
          </div>
          <Link to="/capabilities" className="inline-flex items-center gap-1.5 text-[12px] font-medium text-electric-300 hover:text-electric-200">
            Capabilities <ArrowRight size={13} />
          </Link>
        </div>
        <div className="mt-5 grid gap-x-8 gap-y-3 sm:grid-cols-2">
          {PRINCIPLES.map((p, i) => (
            <div key={p} className="flex items-start gap-3 text-[12.5px] leading-relaxed text-ink-300">
              <span className="mt-0.5 font-mono text-[10px] text-gold-400/70">0{i + 1}</span>
              {p}
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
