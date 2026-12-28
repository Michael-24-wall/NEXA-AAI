import React from 'react';
import { Link } from 'react-router-dom';
import {
  Activity,
  ArrowRight,
  AudioLines,
  Bot,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Eye,
  HeartHandshake,
  Home,
  Info,
  Lock,
  Mic,
  ShieldCheck,
  Siren,
  Sparkles,
  UserCheck,
  Users,
} from 'lucide-react';

const DAILY_HELP = [
  {
    icon: Clock3,
    title: 'Daily rhythm & planning',
    text: 'Reminders, appointments, errands and travel preparation — organised around the person’s routine, proactively only with permission.',
  },
  {
    icon: Activity,
    title: 'Health & wellbeing support',
    text: 'Medication and refill reminders, symptom journaling, sleep and movement prompts, and appointment preparation. Never diagnosis or treatment.',
  },
  {
    icon: Home,
    title: 'Home & independence',
    text: 'Step-by-step help with household routines, smart-home coordination and everyday tasks, adapting to changing mobility or memory needs.',
  },
  {
    icon: AudioLines,
    title: 'Communication & accessibility',
    text: 'Natural voice and visual interaction, reading information aloud, simplifying instructions and adapting to hearing, vision or cognitive needs.',
  },
  {
    icon: ShieldCheck,
    title: 'Scam & safety awareness',
    text: 'Recognises common scam patterns, slows high-risk decisions, explains what is happening and suggests checking with a trusted person before money moves.',
  },
  {
    icon: HeartHandshake,
    title: 'Connection & learning',
    text: 'Remembers preferences, encourages contact with family and friends, and helps with learning, hobbies and everyday questions — never replacing human relationships.',
  },
];

const PRINCIPLES = [
  { icon: UserCheck, title: 'Consent comes first', text: 'Memory, cameras, microphones and personal data are opt-in, visible and under the person’s control.' },
  { icon: ShieldCheck, title: 'Honest by design', text: 'NEXA is always clear that it is an AI companion — never pretending to be human or manipulating affection.' },
  { icon: Lock, title: 'Private and local-first', text: 'Sensitive conversations stay as local as possible, with no surveillance and no selling of personal data.' },
  { icon: Siren, title: 'Safe escalation', text: 'Health, emergency or financial risks route to qualified humans and emergency services with consent and clear limits.' },
];

const ROADMAP = [
  { n: '01', title: 'Voice companion', status: 'Explored now', text: 'A conversational NEXA companion on phone and home speakers with user-controlled memory and personality.' },
  { n: '02', title: 'Home & accessibility companion', status: 'Next', text: 'An always-available assistant for routines, reminders, accessibility and family coordination on approved devices.' },
  { n: '03', title: 'Assisted-living pilots', status: 'Research', text: 'Supervised pilots with licensed care organisations, certified safety hardware and independent oversight.' },
  { n: '04', title: 'NEXXA embodiment', status: 'Long-term vision', text: 'A physical NEXXA companion in controlled environments with certified safety layers, emergency stop and human override.' },
];

const SIGNALS = [
  { icon: Mic, title: 'Voice & words', text: 'What is said and how: tone, pace, hesitation and the language used.' },
  { icon: Eye, title: 'Visual context', text: 'People, places and objects around the person — only through an authorised camera.' },
  { icon: Clock3, title: 'Routines & calendar', text: 'Time of day, appointments, habits and what is different from usual.' },
  { icon: Home, title: 'Home & environment', text: 'Authorised sensors, devices and room context that clarify the situation.' },
  { icon: Sparkles, title: 'Preferences & history', text: 'Likes, dislikes, communication style and what helped before — with consent.' },
  { icon: HeartHandshake, title: 'Wellbeing notes', text: 'Reminders, sleep, mood journal and health context shared by the person or carer.' },
];

const UNDERSTANDS = [
  { title: 'The situation', text: 'Who is present, what is happening and what has changed right now.' },
  { title: 'The person', text: 'Routines, abilities, preferences and what matters to them today.' },
  { title: 'The risk', text: 'Scammers, confusion, health warning signs or an emergency — with uncertainty stated.' },
  { title: 'The next step', text: 'Whether to listen, remind, wait, act safely or call a human.' },
];

const BRIDGES = [
  { icon: BrainCircuit, cyber: 'Evidence & context', life: 'The same evidence-first reasoning becomes everyday understanding of the person and situation.' },
  { icon: Clock3, cyber: 'Pattern correlation', life: 'Connects routine, sleep, appointments and behaviour into one picture instead of isolated reminders.' },
  { icon: Siren, cyber: 'Threat awareness', life: 'Applies security instincts to daily life: recognises scam pressure and risky requests before harm.' },
  { icon: HeartHandshake, cyber: 'Incident response', life: 'When something goes wrong, stays calm, chooses the next safe step and calls the right human.' },
  { icon: Users, cyber: 'Memory with consent', life: 'Remembers family, preferences and routines — inspectable, correctable and deletable by the person.' },
  { icon: Lock, cyber: 'Governance', life: 'Knows when not to act: asks permission and leaves high-impact decisions to people.' },
];

const MOMENTS = [
  { time: '08:15', title: 'A different morning', text: 'There is an early appointment and the person seems rushed. NEXA offers a shorter routine and one gentle reminder — without pressure.' },
  { time: '13:40', title: 'A missed medication reminder', text: 'NEXA asks whether it was taken, records the answer only with consent and never changes a dose. A carer is alerted only if configured.' },
  { time: '16:05', title: 'A suspicious phone call', text: 'NEXA notices urgency and a payment request, explains the scam pattern and suggests checking with a trusted person before any money moves.' },
  { time: '19:30', title: 'Words are hard today', text: 'With authorised cues, NEXA notices frustration or confusion, slows down, uses simpler words and gives one step at a time — without diagnosing.' },
  { time: '22:10', title: 'A fall or emergency', text: 'Consented sensors and a call for help escalate to the chosen contact or emergency service with location and context. A human can always override.' },
  { time: '09:00', title: 'A family check-in', text: 'NEXA remembers who matters, prompts a birthday or a call and shares only what the person chooses. It never fabricates a relationship.' },
];

const LOOP = [
  { n: '01', title: 'Notice', text: 'with permission' },
  { n: '02', title: 'Remember', text: 'user-controlled' },
  { n: '03', title: 'Understand', text: 'context + evidence' },
  { n: '04', title: 'Confirm', text: 'explain & ask' },
  { n: '05', title: 'Help', text: 'act safely or escalate' },
];

export default function Humanoid() {
  return (
    <div className="space-y-14">
      {/* Hero */}
      <header className="grid items-center gap-8 lg:grid-cols-[1.05fr_0.95fr]">
        <div>
          <div className="inline-flex items-center gap-2 rounded-full border border-gold-500/25 bg-gold-500/[0.05] px-3 py-1 text-[10px] font-medium uppercase tracking-[0.16em] text-gold-300">
            <span className="h-1.5 w-1.5 rounded-full bg-gold-400" /> NEXXA · humanoid companion · future vision
          </div>
          <h1 className="mt-4 text-[32px] font-semibold leading-[1.06] tracking-tight text-white sm:text-[42px]">
            NEXXA, with a body — <span className="gold-text">and a purpose.</span>
          </h1>
          <p className="mt-4 max-w-xl text-[14px] leading-relaxed text-ink-400">
            NEXXA is the humanoid companion form of the same NEXA intelligence: a trusted presence that understands a person’s context, remembers what matters and helps with everyday life — safely, privately and with human control.
          </p>
          <div className="mt-5 flex flex-wrap gap-2 text-[11px] text-ink-500">
            <span className="rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5">No physical robot exists today</span>
            <span className="rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5">Concept & roadmap</span>
            <span className="rounded-full border border-white/[0.07] bg-white/[0.02] px-3 py-1.5">One shared NEXA brain</span>
          </div>
        </div>

        <figure className="relative mx-auto w-full max-w-[390px]">
          <div className="pointer-events-none absolute left-1/2 top-1/2 h-[330px] w-[330px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-[radial-gradient(circle,rgba(242,220,155,0.12)_0%,rgba(46,139,255,0.16)_38%,transparent_68%)] blur-2xl sm:h-[400px] sm:w-[400px]" />
          <div className="pointer-events-none absolute left-1/2 top-1/2 h-[360px] w-[360px] -translate-x-1/2 -translate-y-1/2 sm:h-[420px] sm:w-[420px]">
            <div className="arch-rotate h-full w-full rounded-full border border-dashed border-gold-500/20" />
          </div>
          <div className="pointer-events-none absolute left-1/2 top-1/2 h-[310px] w-[310px] -translate-x-1/2 -translate-y-1/2 sm:h-[360px] sm:w-[360px]">
            <div className="arch-rotate-rev h-full w-full rounded-full border border-electric-400/15" />
          </div>

          <div className="relative z-10">
            <div className="nexxa-portrait relative overflow-hidden rounded-[28px] border border-electric-400/25 bg-[#040b15] shadow-[0_28px_80px_-24px_rgba(0,0,0,0.95),0_0_50px_-12px_rgba(86,180,255,0.38)]">
              <div className="nexxa-sway">
                <img
                  src={`${import.meta.env.BASE_URL}images/nexxa-robot.png`}
                  alt="NEXXA — the NEXA humanoid companion concept"
                  width={864}
                  height={1152}
                  className="aspect-[3/4] w-full object-cover"
                  loading="eager"
                  draggable={false}
                />
              </div>
              <div className="pointer-events-none absolute inset-0 bg-gradient-to-t from-[#030912] via-transparent to-[#030912]/25" />
              <div className="nexxa-scan pointer-events-none absolute inset-x-0 h-14 bg-gradient-to-b from-transparent via-electric-400/[0.12] to-transparent" />
              {/* HUD corners */}
              <div className="pointer-events-none absolute left-3 top-3 h-5 w-5 border-l border-t border-electric-300/50" />
              <div className="pointer-events-none absolute right-3 top-3 h-5 w-5 border-r border-t border-electric-300/50" />
              <div className="pointer-events-none absolute bottom-3 left-3 h-5 w-5 border-b border-l border-gold-400/45" />
              <div className="pointer-events-none absolute bottom-3 right-3 h-5 w-5 border-b border-r border-gold-400/45" />
              <div className="absolute left-3.5 top-3.5 rounded-full border border-white/10 bg-[#050b14]/70 px-2.5 py-1 text-[8px] font-medium uppercase tracking-[0.18em] text-electric-200/85 backdrop-blur">
                NEXXA · NEXA humanoid
              </div>
              <div className="absolute inset-x-0 bottom-0 flex items-end justify-between gap-3 p-4 sm:p-5">
                <div>
                  <div className="text-[8.5px] uppercase tracking-[0.22em] text-electric-300/80">Humanoid companion</div>
                  <div className="mt-1 text-[30px] font-semibold leading-none tracking-[0.12em] text-white [text-shadow:0_0_22px_rgba(86,180,255,0.4)]">NEXXA</div>
                </div>
                <span className="rounded-full border border-gold-500/30 bg-[#050b14]/70 px-2.5 py-1 text-[8px] uppercase tracking-[0.16em] text-gold-300 backdrop-blur">Concept model</span>
              </div>
            </div>
            <figcaption className="mt-3 text-center text-[9px] uppercase tracking-[0.2em] text-ink-600">
              NEXXA · concept visual · no physical unit exists
            </figcaption>
          </div>
        </figure>
      </header>

      {/* What it is */}
      <section className="grid gap-6 rounded-2xl border border-white/[0.06] bg-white/[0.018] p-6 sm:p-8 lg:grid-cols-[1.15fr_0.85fr]">
        <div>
          <div className="label text-gold-400/80">What NEXXA is</div>
          <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">The same intelligence, able to be present in daily life.</h2>
          <p className="mt-3 max-w-xl text-[13px] leading-relaxed text-ink-400">
            NEXXA is designed as the physical form of one intelligence rather than a separate assistant. That same core — context, evidence, memory, personalisation and safety — gains a voice, a presence and, in time, authorised vision, sensors and safe movement.
          </p>
          <p className="mt-3 max-w-xl text-[13px] leading-relaxed text-ink-400">
            Its purpose is not to replace people. It is to be a dependable companion: someone who remembers routines and preferences, notices when something seems wrong, helps with everyday tasks and connects the person to the right human help.
          </p>
        </div>
        <div className="space-y-2.5">
          {[
            { icon: BrainCircuit, title: 'Same NEXA core', text: 'Shared memory, voice, evidence and explanation across every form.' },
            { icon: Bot, title: 'New embodiment', text: 'Presence and, over time, multimodal interaction in the physical world.' },
            { icon: ShieldCheck, title: 'Stronger safeguards', text: 'Physical actions carry stricter limits and human approval than digital ones.' },
          ].map((x) => (
            <div key={x.title} className="flex gap-3 rounded-xl border border-white/[0.05] bg-white/[0.02] px-4 py-3">
              <x.icon size={16} className="mt-0.5 shrink-0 text-gold-300" />
              <div>
                <div className="text-[12.5px] font-semibold text-white">{x.title}</div>
                <div className="mt-0.5 text-[11.5px] leading-relaxed text-ink-400">{x.text}</div>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* How NEXA understands a person */}
      <section>
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">Understanding a human</div>
          <h2 className="mt-2 text-[24px] font-semibold tracking-tight text-white">It understands a person — not just a command.</h2>
          <p className="mt-2 text-[13px] leading-relaxed text-ink-400">
            In cybersecurity NEXA connects weak signals into one evidence-backed picture. In daily life the same ability lets it understand who you are, what is happening around you and what kind of help is appropriate right now.
          </p>
        </div>

        <div className="mt-7 grid gap-3 lg:grid-cols-[minmax(0,1fr)_240px_minmax(0,1fr)] lg:items-center">
          <div className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
            <div className="label mb-4 text-electric-300/75">What NEXA can notice — with permission</div>
            <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-1">
              {SIGNALS.map((x) => (
                <div key={x.title} className="flex gap-3">
                  <x.icon size={15} className="mt-0.5 shrink-0 text-electric-300" />
                  <div>
                    <div className="text-[12px] font-semibold text-ink-100">{x.title}</div>
                    <div className="mt-0.5 text-[11px] leading-snug text-ink-400">{x.text}</div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          <div className="relative flex flex-col items-center rounded-2xl border border-gold-500/25 bg-gradient-to-b from-gold-500/[0.075] to-electric-500/[0.04] px-4 py-6 text-center">
            <div className="relative mb-3 flex h-24 w-24 items-center justify-center">
              <div className="arch-rotate absolute inset-0 rounded-full border border-dashed border-gold-500/30" />
              <div className="arch-rotate-rev absolute inset-2 rounded-full border border-electric-400/20" />
              <div className="flex h-14 w-14 items-center justify-center rounded-full border border-gold-500/35 bg-[#07101f] text-gold-200">
                <BrainCircuit size={24} />
              </div>
            </div>
            <div className="text-[13px] font-semibold text-white">NEXA understanding</div>
            <div className="mt-2 flex flex-wrap justify-center gap-1.5">
              {['Who', 'Where', 'When', 'What matters'].map((x) => (
                <span key={x} className="rounded-full border border-white/10 bg-white/[0.03] px-2 py-0.5 text-[9px] text-ink-400">{x}</span>
              ))}
            </div>
            <div className="mt-3 text-[10px] leading-snug text-ink-500">Context · memory · evidence · care</div>
          </div>

          <div className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
            <div className="label mb-4 text-gold-400/75">What NEXA understands</div>
            <div className="space-y-3">
              {UNDERSTANDS.map((x) => (
                <div key={x.title}>
                  <div className="text-[12px] font-semibold text-ink-100">{x.title}</div>
                  <div className="mt-0.5 text-[11px] leading-snug text-ink-400">{x.text}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
        <p className="mt-3 text-[11px] leading-relaxed text-ink-500">
          Every sensor is opt-in and visible. NEXA separates facts from inferences, says when it is unsure, and lets the person inspect, correct or delete what it remembers. It does not diagnose emotions or health conditions.
        </p>
      </section>

      {/* Cyber to daily life */}
      <section>
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">From cyber intelligence to human understanding</div>
          <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">Same skills. Different kind of care.</h2>
        </div>
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {BRIDGES.map((b) => (
            <div key={b.cyber} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-4">
              <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-[0.12em] text-electric-300/80"><b.icon size={13} /> {b.cyber}</div>
              <p className="mt-2 text-[12px] leading-relaxed text-ink-300">{b.life}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Moments */}
      <section>
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">How it feels in daily moments</div>
          <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">Calm help at the right moment.</h2>
        </div>
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {MOMENTS.map((m) => (
            <article key={m.time} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-[10px] text-gold-400/80">{m.time}</span>
                <span className="h-1 w-1 rounded-full bg-gold-400/70" />
              </div>
              <h3 className="mt-2 text-[13px] font-semibold text-white">{m.title}</h3>
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-400">{m.text}</p>
            </article>
          ))}
        </div>
        <p className="mt-3 text-[10.5px] text-ink-500">Illustrative future scenarios — not features available in this prototype.</p>
      </section>

      {/* Understanding loop */}
      <section className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-6">
        <div className="label text-gold-400/80">The understanding loop</div>
        <h2 className="mt-2 text-[20px] font-semibold tracking-tight text-white">Notice. Remember. Understand. Confirm. Help.</h2>
        <div className="mt-5 grid gap-2 sm:grid-cols-2 lg:grid-cols-5">
          {LOOP.map((l) => (
            <div key={l.n} className="rounded-xl border border-white/[0.05] bg-white/[0.02] px-3.5 py-3">
              <div className="font-mono text-[10px] text-gold-400/75">{l.n}</div>
              <div className="mt-1 text-[12.5px] font-semibold text-white">{l.title}</div>
              <div className="mt-0.5 text-[10.5px] text-ink-500">{l.text}</div>
            </div>
          ))}
        </div>
        <p className="mt-4 text-[11px] leading-relaxed text-ink-500">
          NEXA confirms before acting on an assumption, asks before using a sensor and returns control to the person or a trusted human at any time.
        </p>
      </section>

      {/* Daily life */}
      <section>
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">Help in daily living</div>
          <h2 className="mt-2 text-[24px] font-semibold tracking-tight text-white">A companion that makes everyday life easier.</h2>
          <p className="mt-2 text-[13px] leading-relaxed text-ink-400">Practical support across the day — always permissioned, explainable and respectful of the person’s independence.</p>
        </div>
        <div className="mt-6 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {DAILY_HELP.map((d) => (
            <article key={d.title} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
              <d.icon size={18} className="text-electric-300" />
              <h3 className="mt-3 text-[14px] font-semibold text-white">{d.title}</h3>
              <p className="mt-1.5 text-[12px] leading-relaxed text-ink-400">{d.text}</p>
            </article>
          ))}
        </div>
      </section>

      {/* Companion principles */}
      <section className="rounded-2xl border border-gold-500/20 bg-gradient-to-br from-gold-500/[0.05] to-transparent p-6 sm:p-8">
        <div className="label text-gold-400/80">A companion you can trust</div>
        <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">What makes it a good companion — not just a clever machine.</h2>
        <div className="mt-5 grid gap-5 sm:grid-cols-2">
          {PRINCIPLES.map((p) => (
            <div key={p.title} className="flex gap-3">
              <p.icon size={17} className="mt-0.5 shrink-0 text-gold-300" />
              <div>
                <div className="text-[13px] font-semibold text-white">{p.title}</div>
                <p className="mt-1 text-[12px] leading-relaxed text-ink-400">{p.text}</p>
              </div>
            </div>
          ))}
        </div>
      </section>

      {/* How it fits architecture */}
      <section>
        <div className="max-w-2xl">
          <div className="label text-gold-400/80">Inside the NEXA architecture</div>
          <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">One brain. Three layers for safe embodiment.</h2>
        </div>
        <div className="mt-5 grid gap-3 md:grid-cols-3">
          {[
            { icon: BrainCircuit, title: 'NEXA intelligence core', text: 'Context, evidence, correlation, memory, explanation and personalisation stay in the shared core.' },
            { icon: Sparkles, title: 'Embodied interaction', text: 'Voice, visual presence and — with consent — authorised cameras, microphones, sensors and safe movement.' },
            { icon: Lock, title: 'Safety & governance', text: 'Adaptive autonomy levels 0–4, permission gates, audit trail, emergency stop, human override and certified safety layers.' },
          ].map((x) => (
            <div key={x.title} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
              <x.icon size={17} className="text-electric-300" />
              <h3 className="mt-3 text-[13.5px] font-semibold text-white">{x.title}</h3>
              <p className="mt-1.5 text-[12px] leading-relaxed text-ink-400">{x.text}</p>
            </div>
          ))}
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-4">
          <Link to="/architecture" className="inline-flex items-center gap-1.5 text-[12px] font-medium text-electric-300 hover:text-electric-200">See the full architecture <ArrowRight size={13} /></Link>
          <Link to="/capabilities" className="inline-flex items-center gap-1.5 text-[12px] font-medium text-electric-300 hover:text-electric-200">Capabilities <ArrowRight size={13} /></Link>
        </div>
      </section>

      {/* Roadmap */}
      <section>
        <div className="label text-gold-400/80">Path to embodiment</div>
        <h2 className="mt-2 text-[22px] font-semibold tracking-tight text-white">Honest stages, from voice companion to humanoid form.</h2>
        <div className="mt-5 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          {ROADMAP.map((r) => (
            <div key={r.n} className="rounded-2xl border border-white/[0.06] bg-white/[0.018] p-5">
              <div className="flex items-center justify-between">
                <span className="font-mono text-[10px] text-gold-400/75">{r.n}</span>
                <span className="text-[9px] uppercase tracking-[0.14em] text-ink-500">{r.status}</span>
              </div>
              <h3 className="mt-3 text-[13.5px] font-semibold text-white">{r.title}</h3>
              <p className="mt-1.5 text-[11.5px] leading-relaxed text-ink-400">{r.text}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Boundaries */}
      <section className="rounded-2xl border border-white/[0.06] bg-white/[0.015] p-6">
        <div className="flex items-start gap-3">
          <Info size={16} className="mt-0.5 shrink-0 text-gold-300" />
          <div>
            <h2 className="text-[14px] font-semibold text-white">What NEXXA is not</h2>
            <ul className="mt-3 grid gap-2 text-[12px] leading-relaxed text-ink-400 sm:grid-cols-2">
              {[
                'Not a physical robot in this prototype — NEXXA is a concept and roadmap only.',
                'Not a doctor, nurse, carer or emergency service, and not a certified medical device.',
                'Not conscious, emotional or human — it never pretends to be.',
                'Not an autonomous physical actor: consequential movement requires strict safety governance and human approval.',
                'Not a surveillance device: sensors are authorised, opt-in and transparent.',
                'Not a replacement for family, friends or human relationships.',
              ].map((x) => (
                <li key={x} className="flex items-start gap-2"><CheckCircle2 size={12} className="mt-0.5 shrink-0 text-ink-500" />{x}</li>
              ))}
            </ul>
          </div>
        </div>
      </section>

      <div className="flex flex-wrap items-center justify-between gap-4 border-t border-white/[0.05] pt-6">
        <p className="text-[11.5px] text-ink-500">One shared architecture. Context. Evidence. Explanation. Intelligence.</p>
        <Link to="/presentation" className="btn-gold btn-sm">Watch the NEXA demo <ArrowRight size={13} /></Link>
      </div>
    </div>
  );
}
