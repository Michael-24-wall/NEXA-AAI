import React from 'react';
import { Link } from 'react-router-dom';
import { ArrowRight, CheckCircle2 } from 'lucide-react';

const PHASES = [
  { n: '01', title: 'NEXA Cyber Core', text: 'Common event schema, asset graph, evidence store, permissions and audit trail.', outcome: 'Authorised data from multiple sources correlates into evidence-backed investigations.' },
  { n: '02', title: 'Threat Detection & Agentic Defence', text: 'Behavioural detection, identity correlation and AI-agent activity monitoring.', outcome: 'Controlled attack simulations are detected and explained without fabricated findings.' },
  { n: '03', title: 'Quantum Cryptographic Intelligence', text: 'Discovery, inventory, dependency mapping and migration-readiness assessment.', outcome: 'A verifiable cryptographic inventory and prioritised migration plan.' },
  { n: '04', title: 'Infrastructure & Vulnerability Defence', text: 'Connected endpoint, network, cloud, code and supply-chain signals.', outcome: 'Multiple attack surfaces are investigated together.' },
  { n: '05', title: 'Adaptive Response', text: 'Risk-based policy, approvals, reversible actions and recovery workflows.', outcome: 'Autonomous actions are demonstrably constrained, logged and tested.' },
  { n: '06', title: 'Enterprise Deployment', text: 'Cloud, on-premises, hybrid and isolated installations with upgrade and recovery.', outcome: 'Organisations deploy NEXA without surrendering control of their infrastructure or data.' },
];

export default function Roadmap() {
  return (
    <div className="space-y-12">
      <header className="max-w-2xl">
        <div className="label text-gold-400/80">Roadmap</div>
        <h1 className="mt-2 text-[30px] font-semibold leading-tight tracking-tight text-white sm:text-[38px]">
          From a working prototype to a <span className="gold-text">governed defence platform.</span>
        </h1>
        <p className="mt-4 text-[13.5px] leading-relaxed text-ink-400">
          Six deliberate phases. Build the shared foundation first, then add intelligence, cryptography, infrastructure coverage, controlled response and enterprise deployment.
        </p>
      </header>

      <section className="relative">
        <div className="absolute bottom-4 left-[19px] top-4 hidden w-px bg-gradient-to-b from-gold-500/30 via-electric-400/20 to-transparent sm:block" />
        <div className="space-y-3">
          {PHASES.map((p) => (
            <div key={p.n} className="relative grid gap-3 rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5 sm:grid-cols-[40px_minmax(0,1fr)_minmax(0,1fr)] sm:items-start sm:gap-5 sm:pl-4">
              <div className="relative z-10 flex h-10 w-10 items-center justify-center rounded-full border border-gold-500/30 bg-[#07101f] font-mono text-[11px] font-semibold text-gold-300">{p.n}</div>
              <div>
                <h2 className="text-[15px] font-semibold text-white">{p.title}</h2>
                <p className="mt-1 text-[12px] leading-relaxed text-ink-400">{p.text}</p>
              </div>
              <div className="flex items-start gap-2 border-t border-white/[0.05] pt-3 text-[11.5px] leading-relaxed text-ink-300 sm:border-l sm:border-t-0 sm:pl-5 sm:pt-0">
                <CheckCircle2 size={13} className="mt-0.5 shrink-0 text-safe/80" />
                <span>{p.outcome}</span>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="rounded-2xl border border-gold-500/20 bg-gradient-to-br from-gold-500/[0.055] to-transparent p-6 sm:p-8">
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">Sovereignty by default</div>
          <h2 className="mt-2 text-[21px] font-semibold tracking-tight text-white">Every organisation owns its own NEXA brain.</h2>
          <p className="mt-2.5 text-[13px] leading-relaxed text-ink-400">
            Intelligence stays isolated per organisation. Only explicitly approved, privacy-preserving threat intelligence is shared — a stronger foundation for government, financial and other sensitive environments.
          </p>
          <div className="mt-5 flex flex-wrap gap-4 text-[12px]">
            <Link to="/architecture" className="inline-flex items-center gap-1.5 font-medium text-gold-300 hover:text-gold-200">Architecture <ArrowRight size={13} /></Link>
            <Link to="/capabilities" className="inline-flex items-center gap-1.5 font-medium text-electric-300 hover:text-electric-200">Capabilities <ArrowRight size={13} /></Link>
            <Link to="/humanoid" className="inline-flex items-center gap-1.5 font-medium text-gold-300 hover:text-gold-200">Meet NEXXA <ArrowRight size={13} /></Link>
          </div>
        </div>
      </section>
    </div>
  );
}
