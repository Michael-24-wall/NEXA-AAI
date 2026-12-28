import React, { useCallback, useEffect, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import {
  ArrowLeft,
  ArrowRight,
  Atom,
  BrainCircuit,
  Clock3,
  Cloud,
  Expand,
  HeartHandshake,
  Layers,
  Lock,
  Minimize,
  Network,
  ShieldCheck,
  Workflow,
  X,
} from 'lucide-react';
import NexaBrainBackground from '../components/NexaBrainBackground';
import { cls } from '../components/ui';

function Logo() {
  return (
    <div className="flex items-center gap-2.5">
      <svg width="28" height="28" viewBox="0 0 44 44" fill="none" aria-hidden="true">
        <defs>
          <linearGradient id="demo-gold" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#f2dc9b" />
            <stop offset="100%" stopColor="#b18f2a" />
          </linearGradient>
        </defs>
        <path d="M22 2.8 38.2 12v20L22 41.2 5.8 32V12z" fill="rgba(7,12,24,0.9)" stroke="url(#demo-gold)" strokeWidth="1.7" />
        <circle cx="22" cy="22" r="5.2" fill="#56b4ff" />
        <circle cx="22" cy="22" r="9.2" fill="none" stroke="rgba(242,220,155,0.5)" strokeWidth="0.9" />
      </svg>
      <div className="leading-tight">
        <div className="flex items-baseline gap-1.5 text-[15px] font-semibold tracking-wide text-white">
          NEXA <span className="gold-text text-[11px] font-bold tracking-[0.2em]">AAI</span>
        </div>
        <div className="text-[8px] uppercase tracking-[0.2em] text-ink-500">NEXA demo</div>
      </div>
    </div>
  );
}

const TOTAL = 9;

export default function NexaDemo() {
  const navigate = useNavigate();
  const [index, setIndex] = useState(0);
  const [isFull, setIsFull] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'ArrowRight' || e.key === ' ' || e.key === 'PageDown') {
        e.preventDefault();
        setIndex((i) => Math.min(TOTAL - 1, i + 1));
      } else if (e.key === 'ArrowLeft' || e.key === 'PageUp') {
        e.preventDefault();
        setIndex((i) => Math.max(0, i - 1));
      } else if (e.key === 'Home') {
        setIndex(0);
      } else if (e.key === 'End') {
        setIndex(TOTAL - 1);
      } else if (e.key === 'Escape') {
        if (document.fullscreenElement) document.exitFullscreen().catch(() => undefined);
        else navigate('/');
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [navigate]);

  useEffect(() => {
    const onFs = () => setIsFull(Boolean(document.fullscreenElement));
    document.addEventListener('fullscreenchange', onFs);
    return () => document.removeEventListener('fullscreenchange', onFs);
  }, []);

  const toggleFullscreen = () => {
    if (document.fullscreenElement) document.exitFullscreen().catch(() => undefined);
    else document.documentElement.requestFullscreen?.().catch(() => undefined);
  };

  const go = useCallback((next: number) => setIndex(Math.max(0, Math.min(TOTAL - 1, next))), []);

  const slides: { eyebrow: string; title: React.ReactNode; content: React.ReactNode }[] = [
    {
      eyebrow: 'NEXA AAI · adaptive cyber intelligence',
      title: (
        <>
          <span className="text-white">ONE BRAIN.</span>
          <br />
          <span className="gold-text text-shadow-gold">DIFFERENT FUNCTIONALITIES.</span>
          <br />
          <span className="blue-text">ONE INTELLIGENCE.</span>
        </>
      ),
      content: (
        <div className="max-w-2xl">
          <p className="text-[15px] leading-relaxed text-ink-200 sm:text-[17px]">
            NEXA is an adaptive, post-quantum-ready cybersecurity intelligence and defence platform — one shared core connecting specialised capabilities across detection, cryptography, vulnerability, infrastructure and response.
          </p>
          <div className="mt-6 flex flex-wrap gap-2">
            {['Shared intelligence core', 'Governed security fabric', 'Adaptive autonomy', 'Quantum-focused'].map((c) => (
              <span key={c} className="rounded-full border border-white/10 bg-white/[0.03] px-3 py-1.5 text-[11px] text-ink-300">{c}</span>
            ))}
          </div>
        </div>
      ),
    },
    {
      eyebrow: 'The problem',
      title: <>Security tools produce alerts. <span className="gold-text">NEXA connects the evidence.</span></>,
      content: (
        <div className="grid gap-4 md:grid-cols-3">
          {[
            { title: 'Intelligence in silos', text: 'Scanners, identity, endpoint and cloud tools each see a fragment of the same event.' },
            { title: 'Answers without evidence', text: 'A confident answer is a liability when nothing can be traced back to real evidence.' },
            { title: 'Automation without accountability', text: 'High-impact actions need permission, audit trails and a human decision.' },
          ].map((x) => (
            <div key={x.title} className="rounded-2xl border border-white/[0.06] bg-white/[0.02] p-5">
              <h3 className="text-[15px] font-semibold text-white">{x.title}</h3>
              <p className="mt-2 text-[12.5px] leading-relaxed text-ink-400">{x.text}</p>
            </div>
          ))}
        </div>
      ),
    },
    {
      eyebrow: 'The architecture',
      title: <>One core. <span className="gold-text">One governed security fabric.</span></>,
      content: (
        <div className="mx-auto max-w-3xl space-y-2.5">
          <div className="rounded-2xl border border-gold-500/30 bg-gold-500/[0.06] px-5 py-4 text-center">
            <div className="text-[15px] font-semibold text-white">NEXA Command — Unified Cyber Intelligence</div>
            <div className="mt-1 text-[11px] text-ink-400">Investigation · Risk · Decisions · Response · Governance</div>
          </div>
          <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {['Threat Intelligence', 'Agentic Defence', 'Quantum Security', 'Detection & Response', 'Infrastructure Defence', 'Vulnerability Intelligence'].map((x) => (
              <div key={x} className="rounded-xl border border-white/[0.07] bg-white/[0.02] px-3 py-2.5 text-center text-[11.5px] text-ink-200">{x}</div>
            ))}
          </div>
          <div className="rounded-2xl border border-electric-400/20 bg-electric-500/[0.045] px-5 py-3.5 text-center">
            <div className="text-[12px] font-semibold text-electric-200">Shared Cyber Data Fabric</div>
            <div className="mt-1 text-[10.5px] text-ink-400">Collectors · Normalizer · Event stream · Asset graph · Evidence store · Context engine</div>
          </div>
          <div className="rounded-2xl border border-white/[0.05] bg-white/[0.015] px-5 py-3 text-center">
            <div className="text-[11px] text-ink-400">Enterprise Connectivity — SIEM · EDR/XDR · IAM · Firewalls · Cloud · Networks · Source code · Databases · AI agents</div>
          </div>
        </div>
      ),
    },
    {
      eyebrow: 'Capabilities',
      title: <>Fifteen specialised defence capabilities. <span className="blue-text">One intelligence.</span></>,
      content: (
        <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-5">
          {['Threat Intelligence', 'AI Agent Security', 'Quantum Security', 'Network Security', 'Endpoint Security', 'Identity Security', 'Vulnerability Intelligence', 'Code Analysis', 'Digital Forensics', 'Incident Response', 'Security Reporting', 'Security Research', 'Lab Assessment', 'Cloud Security', 'Infrastructure Security'].map((x) => (
            <div key={x} className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-3 text-center text-[11.5px] leading-snug text-ink-200">{x}</div>
          ))}
        </div>
      ),
    },
    {
      eyebrow: 'Quantum-focused cryptography',
      title: <>Built for the <span className="gold-text">post-quantum transition.</span></>,
      content: (
        <div className="grid gap-4 md:grid-cols-[1.1fr_0.9fr]">
          <div className="rounded-2xl border border-white/[0.06] bg-white/[0.02] p-5">
            <div className="flex items-center gap-2 text-[13.5px] font-semibold text-white"><Atom size={16} className="text-gold-300" /> Post-Quantum Cryptographic Intelligence</div>
            <ul className="mt-3 space-y-2 text-[12px] leading-relaxed text-ink-300">
              <li>• Discover cryptographic assets and build an inventory without collecting private keys.</li>
              <li>• Assess quantum-vulnerable algorithms and harvest-now-decrypt-later exposure.</li>
              <li>• Improve crypto-agility and plan phased, validated migration.</li>
            </ul>
          </div>
          <div className="space-y-2.5">
            {[
              { id: 'FIPS 203', name: 'ML-KEM', use: 'Key establishment' },
              { id: 'FIPS 204', name: 'ML-DSA', use: 'Digital signatures' },
              { id: 'FIPS 205', name: 'SLH-DSA', use: 'Hash-based signatures' },
            ].map((s) => (
              <div key={s.id} className="flex items-center justify-between gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] px-4 py-3">
                <span className="font-mono text-[11px] text-gold-300">{s.id}</span>
                <span className="text-[12.5px] font-medium text-ink-100">{s.name}</span>
                <span className="text-[10.5px] text-ink-500">{s.use}</span>
              </div>
            ))}
          </div>
        </div>
      ),
    },
    {
      eyebrow: 'Adaptive autonomy',
      title: <>Autonomy with <span className="gold-text">governed limits.</span></>,
      content: (
        <div className="mx-auto max-w-3xl space-y-2">
          {[
            ['0', 'Observe', 'Collect and monitor authorised telemetry.'],
            ['1', 'Analyse', 'Investigate and correlate evidence.'],
            ['2', 'Recommend', 'Suggest a response; a human decides.'],
            ['3', 'Controlled action', 'Pre-approved reversible actions only when every gate passes.'],
            ['4', 'Restricted critical', 'Always requires explicit human approval.'],
          ].map(([n, name, text]) => (
            <div key={n} className="flex items-center gap-4 rounded-xl border border-white/[0.06] bg-white/[0.02] px-4 py-3">
              <span className={cls('flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border font-mono text-[11px]', n === '4' ? 'border-gold-500/35 bg-gold-500/[0.08] text-gold-300' : 'border-electric-400/25 bg-electric-500/[0.05] text-electric-200')}>{n}</span>
              <div className="min-w-0 sm:flex sm:items-baseline sm:gap-3">
                <span className="text-[12.5px] font-semibold text-white">{name}</span>
                <span className="text-[11.5px] text-ink-400">{text}</span>
              </div>
            </div>
          ))}
          <p className="pt-2 text-center text-[11px] text-ink-500">NEXA never confuses a confident prediction with verified evidence.</p>
        </div>
      ),
    },
    {
      eyebrow: 'Deployment & roadmap',
      title: <>One security model. <span className="blue-text">Every environment.</span></>,
      content: (
        <div className="space-y-5">
          <div className="grid gap-2.5 sm:grid-cols-4">
            {[
              { icon: Cloud, name: 'Cloud' },
              { icon: Network, name: 'On-premises' },
              { icon: Layers, name: 'Hybrid' },
              { icon: Lock, name: 'Air-gapped' },
            ].map((d) => (
              <div key={d.name} className="rounded-2xl border border-white/[0.07] bg-white/[0.02] p-4 text-center">
                <d.icon size={18} className="mx-auto text-electric-300" />
                <div className="mt-2 text-[12.5px] font-semibold text-white">{d.name}</div>
              </div>
            ))}
          </div>
          <div className="grid gap-2 sm:grid-cols-3 lg:grid-cols-6">
            {[
              ['01', 'Cyber Core'],
              ['02', 'Detection & Agentic Defence'],
              ['03', 'Quantum Intelligence'],
              ['04', 'Infrastructure & Vulnerability'],
              ['05', 'Adaptive Response'],
              ['06', 'Enterprise Deployment'],
            ].map(([n, name]) => (
              <div key={n} className="rounded-xl border border-white/[0.06] bg-white/[0.015] px-3 py-3">
                <div className="font-mono text-[10px] text-gold-400/80">{n}</div>
                <div className="mt-1 text-[11px] font-medium leading-snug text-ink-200">{name}</div>
              </div>
            ))}
          </div>
        </div>
      ),
    },
    {
      eyebrow: 'NEXXA · humanoid companion · future vision',
      title: <>A companion that <span className="gold-text">knows the person.</span></>,
      content: (
        <div className="grid gap-5 lg:grid-cols-[1.05fr_0.95fr]">
          <div>
            <p className="text-[14px] leading-relaxed text-ink-200">
              NEXXA is the humanoid companion form of the same NEXA intelligence: a trusted presence that understands context, remembers what matters and helps with everyday life — safely and privately.
            </p>
            <p className="mt-3 text-[12px] leading-relaxed text-ink-500">
              Today this is a concept and roadmap. No physical robot, sensors or autonomous movement exist in this prototype.
            </p>
            <Link to="/humanoid" className="btn-gold btn-sm mt-5">Meet NEXXA <ArrowRight size={13} /></Link>
          </div>
          <div className="grid gap-2">
            {[
              { icon: Clock3, title: 'Daily living', text: 'Routines, reminders, appointments, home tasks and accessibility support.' },
              { icon: HeartHandshake, title: 'Wellbeing & connection', text: 'Medication reminders, check-ins and staying close to family — never replacing people.' },
              { icon: ShieldCheck, title: 'Safer decisions', text: 'Scam awareness, a pause before high-risk actions and escalation to trusted humans.' },
              { icon: Lock, title: 'Trust by design', text: 'Consent-first memory, privacy, human override and certified safety layers.' },
            ].map((x) => (
              <div key={x.title} className="flex items-start gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
                <x.icon size={15} className="mt-0.5 shrink-0 text-gold-300" />
                <div>
                  <div className="text-[12px] font-semibold text-white">{x.title}</div>
                  <div className="mt-0.5 text-[11px] leading-snug text-ink-400">{x.text}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      ),
    },
    {
      eyebrow: 'The vision',
      title: <>One brain. <span className="gold-text">Different functionalities.</span> <span className="blue-text">One evolving intelligence.</span></>,
      content: (
        <div className="mx-auto max-w-2xl text-center">
          <p className="text-[15px] leading-relaxed text-ink-200 sm:text-[17px]">
            NEXA connects infrastructure, identities, software, cryptographic dependencies, AI agents and threats into one evidence-backed intelligence — and prepares decisions humans can trust.
          </p>
          <p className="mt-4 text-[12.5px] leading-relaxed text-ink-500">
            One shared architecture. Context. Evidence. Explanation. Intelligence.
          </p>
          <div className="mt-7 flex flex-wrap justify-center gap-3">
            <Link to="/architecture" className="btn-gold"><Workflow size={15} /> Explore architecture</Link>
            <Link to="/capabilities" className="btn-ghost"><ShieldCheck size={15} /> Capabilities</Link>
            <Link to="/roadmap" className="btn-ghost"><BrainCircuit size={15} /> Roadmap</Link>
            <Link to="/humanoid" className="btn-ghost"><HeartHandshake size={15} /> NEXXA</Link>
          </div>
        </div>
      ),
    },
  ];

  const slide = slides[index];

  return (
    <div className="relative isolate flex min-h-screen flex-col overflow-hidden bg-navy-950/95 text-ink-100">
      <NexaBrainBackground />
      <div className="pointer-events-none fixed inset-0 z-[1] bg-gradient-to-b from-navy-950/75 via-navy-950/60 to-navy-950/85" />

      <header className="relative z-20 flex items-center justify-between gap-3 px-4 py-4 sm:px-8">
        <Logo />
        <div className="flex items-center gap-2">
          <span className="hidden text-[10px] uppercase tracking-[0.18em] text-ink-500 sm:inline">{String(index + 1).padStart(2, '0')} / {String(TOTAL).padStart(2, '0')}</span>
          <button type="button" onClick={toggleFullscreen} className="btn-subtle btn-sm !px-2.5" title="Toggle fullscreen" aria-label="Toggle fullscreen">
            {isFull ? <Minimize size={15} /> : <Expand size={15} />}
          </button>
          <button type="button" onClick={() => navigate('/')} className="btn-ghost btn-sm"><X size={14} /> Exit demo</button>
        </div>
      </header>

      <main className="relative z-10 flex flex-1 items-center px-5 py-6 sm:px-8">
        <div className="mx-auto w-full max-w-5xl">
          <div className="mb-3 flex items-center gap-2">
            <span className="h-1.5 w-1.5 rounded-full bg-gold-400" />
            <span className="text-[10px] font-semibold uppercase tracking-[0.2em] text-gold-400/85">{slide.eyebrow}</span>
          </div>
          <h1 className="max-w-4xl text-[32px] font-semibold leading-[1.06] tracking-tight sm:text-[44px] lg:text-[52px]">{slide.title}</h1>
          <div className="mt-8 sm:mt-10">{slide.content}</div>
        </div>
      </main>

      <footer className="relative z-20 flex items-center justify-between gap-4 px-5 pb-5 sm:px-8 sm:pb-7">
        <button type="button" onClick={() => go(index - 1)} disabled={index === 0} className="btn-ghost btn-sm disabled:opacity-25">
          <ArrowLeft size={14} /> Previous
        </button>
        <div className="hidden items-center gap-1.5 sm:flex" aria-hidden="true">
          {Array.from({ length: TOTAL }).map((_, i) => (
            <button key={i} type="button" onClick={() => go(i)} aria-label={`Go to slide ${i + 1}`} className={cls('h-1.5 rounded-full transition-all', i === index ? 'w-6 bg-gold-400' : 'w-1.5 bg-white/15 hover:bg-white/30')} />
          ))}
        </div>
        <button type="button" onClick={() => go(index + 1)} disabled={index === TOTAL - 1} className="btn-gold btn-sm disabled:opacity-25">
          Next <ArrowRight size={14} />
        </button>
      </footer>
    </div>
  );
}
