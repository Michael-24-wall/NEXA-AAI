import React, { useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AlertTriangle,
  ArrowRight,
  AudioLines,
  Bot,
  BrainCircuit,
  CheckCircle2,
  CircleSlash,
  Compass,
  Eye,
  FlaskConical,
  GraduationCap,
  Hand,
  HeartHandshake,
  Info,
  Layers,
  Lock,
  Radio,
  ScanFace,
  ShieldCheck,
  Sparkles,
  Target,
  Users,
  Waves,
  Wrench,
} from 'lucide-react';
import { Callout, Panel, SectionTitle, StatusPill, cls } from '../components/ui';

const MODES = [
  {
    id: 'companion',
    label: 'Companion',
    icon: HeartHandshake,
    tone: 'gold',
    tagline: 'Context-aware everyday interaction',
    description:
      'A future humanoid companion could hold natural voice conversations, remember only the context you explicitly allow and adapt explanations to your preferences and accessibility needs — while remaining transparent that it is software, not a person.',
    focus: ['Natural voice interaction', 'User-controlled memory & continuity', 'Respectful tone without claiming human feelings'],
  },
  {
    id: 'research',
    label: 'Research Partner',
    icon: FlaskConical,
    tone: 'blue',
    tagline: 'Embodied interface to the same NEXA brain',
    description:
      'In a laboratory or study setting, an embodied NEXA could discuss approved documents, surface evidence and knowledge gaps, and help structure reports — with every claim traceable to local evidence and human review.',
    focus: ['Research questions & document learning', 'Evidence-grounded explanations', 'Gap analysis with human validation'],
  },
  {
    id: 'field',
    label: 'Field Assistant',
    icon: Wrench,
    tone: 'blue',
    tagline: 'Hands-free support in authorised environments',
    description:
      'A field-oriented embodiment could guide technicians through checklists and incident procedures while wearing authorised sensors. Physical actions, robotics movement or safety-critical steps would require explicit human approval and engineered safeguards.',
    focus: ['Voice-first procedure guidance', 'Authorised sensor awareness only', 'No autonomous physical action'],
  },
  {
    id: 'learning',
    label: 'Learning Coach',
    icon: GraduationCap,
    tone: 'gold',
    tagline: 'Adaptive explanation across modalities',
    description:
      'An embodied tutor could explain topics at the learner’s level, use visual cues and spoken dialogue, and revisit prior learning — while distinguishing clearly between what it knows from approved material and what remains unknown.',
    focus: ['Plain-language adaptation', 'Retrieval from approved documents', 'Honest uncertainty & accessibility'],
  },
];

const CAPABILITIES = [
  { icon: AudioLines, title: 'Natural voice interaction', text: 'Conversational speech in and out, with turn-taking and interruption. Working today only through browser speech APIs; a dedicated low-latency humanoid voice stack is future R&D.' },
  { icon: Eye, title: 'Visual communication', text: 'Gaze-aware presence, expressive display cues and shared attention. The holographic figure and visual state on this page are conceptual UI only.' },
  { icon: Users, title: 'Human-like conversation', text: 'Context-aware dialogue that feels natural and respectful, while remaining honest about being an AI. No claim of consciousness, emotions or human identity.' },
  { icon: BrainCircuit, title: 'One brain & continuity', text: 'The same NEXA intelligence coordinating memory, knowledge, research and cybersecurity — not a separate robot personality.' },
  { icon: Layers, title: 'Memory & context awareness', text: 'User-controlled session and persistent memory with deletion, pause and retention caps. Future embodiment would inherit these privacy controls.' },
  { icon: Bot, title: 'Potential robotics integration', text: 'Future research only: perception, navigation, manipulation and safe physical interaction would require hardware partners, real-time control and certification not present here.' },
  { icon: Radio, title: 'Authorised sensors only', text: 'Environmental awareness only through sensors the user explicitly authorises, with clear indicators when sensing is active and local-first data handling.' },
  { icon: ShieldCheck, title: 'Human supervision & safety', text: 'Human authority over consequential actions, override and stop mechanisms, privacy by design and staged safety evaluation before any physical deployment.' },
];

export function HumanoidVisual({ modeId }: { modeId: string }) {
  const mode = MODES.find((m) => m.id === modeId) || MODES[0];
  const particles = useMemo(
    () =>
      Array.from({ length: 26 }, (_, i) => ({
        key: i,
        x: 28 + ((i * 97 + (i % 5) * 17) % 464),
        y: 36 + ((i * 151 + (i % 7) * 11) % 570),
        r: 0.8 + (i % 3) * 0.55,
        o: 0.14 + (i % 4) * 0.12,
        dur: 6 + (i % 5) * 1.4,
        delay: (i % 6) * 0.7,
      })),
    [],
  );

  return (
    <div className="relative overflow-hidden rounded-3xl border border-gold-500/20 bg-[radial-gradient(ellipse_at_50%_28%,rgba(46,139,255,0.18),transparent_55%),radial-gradient(ellipse_at_50%_78%,rgba(212,175,55,0.12),transparent_55%),linear-gradient(180deg,#070c18_0%,#050912_100%)] shadow-panel">
      <style>{`
        @keyframes nexa-float { 0%,100% { transform: translateY(0); opacity: var(--po); } 50% { transform: translateY(-10px); opacity: calc(var(--po) * 1.7); } }
        @keyframes nexa-core-pulse { 0%,100% { opacity: .62; transform: scale(1); } 50% { opacity: 1; transform: scale(1.08); } }
        @keyframes nexa-scanline { 0% { transform: translateY(-10%); opacity: 0; } 15% { opacity: .8; } 85% { opacity: .8; } 100% { transform: translateY(560%); opacity: 0; } }
        @keyframes nexa-ring-pulse { 0% { transform: scale(.82); opacity: .55; } 100% { transform: scale(1.28); opacity: 0; } }
      `}</style>
      <div className="pointer-events-none absolute inset-0 grid-bg opacity-40" />
      <div className="pointer-events-none absolute inset-x-0 top-0 h-px bg-gradient-to-r from-transparent via-gold-500/60 to-transparent" />

      {/* overlay badges */}
      <div className="absolute left-4 top-4 z-10 flex flex-wrap gap-1.5">
        <span className="chip border-gold-500/35 bg-gold-500/[0.10] text-[9.5px] font-semibold uppercase tracking-wider text-gold-200"><Bot size={11} /> Future concept</span>
        <span className="chip border-danger/30 bg-danger/[0.08] text-[9.5px] font-medium uppercase tracking-wider text-[#ff8a95]">No physical robot exists</span>
      </div>
      <div className="absolute right-4 top-4 z-10 hidden text-right sm:block">
        <div className="label text-electric-300/80">Projected mode</div>
        <div className="mt-0.5 text-[12px] font-semibold text-white">{mode.label}</div>
      </div>
      <div className="absolute bottom-3 left-1/2 z-10 -translate-x-1/2 whitespace-nowrap text-[9.5px] uppercase tracking-[0.2em] text-ink-500">Simulated visualisation · conceptual interface only</div>

      <svg viewBox="0 0 520 660" className="h-auto w-full" role="img" aria-label="Conceptual humanoid NEXA holographic interface — not a physical robot">
        <defs>
          <linearGradient id="hum-body" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#56b4ff" stopOpacity="0.22" />
            <stop offset="45%" stopColor="#1b2a4d" stopOpacity="0.55" />
            <stop offset="100%" stopColor="#070c18" stopOpacity="0.2" />
          </linearGradient>
          <linearGradient id="hum-edge" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#f2dc9b" stopOpacity="0.95" />
            <stop offset="55%" stopColor="#56b4ff" stopOpacity="0.75" />
            <stop offset="100%" stopColor="#56b4ff" stopOpacity="0.2" />
          </linearGradient>
          <radialGradient id="hum-core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#fff7dd" stopOpacity="1" />
            <stop offset="30%" stopColor="#f2dc9b" stopOpacity="0.9" />
            <stop offset="62%" stopColor="#2e8bff" stopOpacity="0.5" />
            <stop offset="100%" stopColor="#2e8bff" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="hum-aura" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#2e8bff" stopOpacity="0.22" />
            <stop offset="60%" stopColor="#2e8bff" stopOpacity="0.07" />
            <stop offset="100%" stopColor="#2e8bff" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="hum-visor" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#56b4ff" stopOpacity="0.15" />
            <stop offset="50%" stopColor="#f2dc9b" stopOpacity="0.9" />
            <stop offset="100%" stopColor="#56b4ff" stopOpacity="0.15" />
          </linearGradient>
          <filter id="hum-glow" x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="6" result="blur" />
            <feMerge><feMergeNode in="blur" /><feMergeNode in="SourceGraphic" /></feMerge>
          </filter>
        </defs>

        {/* aura + orbit rings */}
        <circle cx="260" cy="330" r="285" fill="url(#hum-aura)" />
        <g className="animate-spin-slow" style={{ transformOrigin: '260px 330px' }} opacity="0.55">
          <circle cx="260" cy="330" r="232" fill="none" stroke="rgba(86,180,255,0.28)" strokeWidth="1" strokeDasharray="5 16" />
          <circle cx="260" cy="330" r="232" fill="none" stroke="rgba(212,175,55,0.35)" strokeWidth="1" strokeDasharray="1 58" />
        </g>
        <g className="animate-spin-slower" style={{ transformOrigin: '260px 330px' }} opacity="0.45">
          <circle cx="260" cy="330" r="272" fill="none" stroke="rgba(212,175,55,0.25)" strokeWidth="1" strokeDasharray="2 20" />
          <circle cx="260" cy="330" r="186" fill="none" stroke="rgba(86,180,255,0.22)" strokeWidth="1" strokeDasharray="3 12" />
        </g>
        <circle cx="260" cy="330" r="260" fill="none" stroke="rgba(255,255,255,0.06)" />
        <circle cx="260" cy="330" r="190" fill="none" stroke="rgba(255,255,255,0.05)" />

        {/* particles */}
        {particles.map((p) => (
          <circle key={p.key} cx={p.x} cy={p.y} r={p.r} fill={p.key % 3 === 0 ? '#f2dc9b' : '#8fd0ff'} opacity={p.o} style={{ ['--po' as any]: p.o, animation: `nexa-float ${p.dur}s ease-in-out ${p.delay}s infinite` }} />
        ))}

        {/* silhouette glow */}
        <ellipse cx="260" cy="176" rx="106" ry="122" fill="rgba(46,139,255,0.10)" />
        <ellipse cx="260" cy="420" rx="190" ry="230" fill="rgba(46,139,255,0.07)" />

        {/* shoulders / torso */}
        <path d="M 112 640 L 112 476 C 112 392 176 344 260 344 C 344 344 408 392 408 476 L 408 640 Z" fill="url(#hum-body)" stroke="url(#hum-edge)" strokeWidth="1.5" />
        <path d="M 112 640 L 112 476 C 112 392 176 344 260 344 C 344 344 408 392 408 476 L 408 640" fill="none" stroke="rgba(242,220,155,0.28)" strokeWidth="0.8" strokeDasharray="3 9" />
        {/* torso inner panels */}
        <path d="M 158 640 L 158 490 C 158 430 204 392 260 392 C 316 392 362 430 362 490 L 362 640 Z" fill="rgba(7,12,24,0.45)" stroke="rgba(86,180,255,0.28)" strokeWidth="1" />
        {/* circuit traces */}
        <g fill="none" stroke="rgba(143,208,255,0.5)" strokeWidth="1" strokeLinecap="round">
          <path d="M 260 430 L 260 470 L 226 504 L 226 560" />
          <path d="M 260 470 L 294 504 L 294 560" />
          <path d="M 226 504 L 190 504 L 174 520" />
          <path d="M 294 504 L 330 504 L 346 520" />
          <path d="M 158 560 L 190 560 M 330 560 L 362 560" stroke="rgba(242,220,155,0.45)" />
          <path d="M 208 600 L 236 600 M 284 600 L 312 600" stroke="rgba(242,220,155,0.3)" />
        </g>
        <g fill="#8fd0ff">
          <circle cx="226" cy="560" r="2.6" /><circle cx="294" cy="560" r="2.6" /><circle cx="174" cy="520" r="2.2" /><circle cx="346" cy="520" r="2.2" />
          <circle cx="208" cy="600" r="1.8" fill="#f2dc9b" /><circle cx="312" cy="600" r="1.8" fill="#f2dc9b" />
        </g>
        {/* shoulder joints */}
        <g>
          <circle cx="134" cy="486" r="24" fill="rgba(7,12,24,0.8)" stroke="rgba(86,180,255,0.45)" strokeWidth="1.2" />
          <circle cx="134" cy="486" r="12" fill="none" stroke="rgba(242,220,155,0.55)" strokeWidth="1" strokeDasharray="3 4" />
          <circle cx="134" cy="486" r="4" fill="#e6c66f" />
          <circle cx="386" cy="486" r="24" fill="rgba(7,12,24,0.8)" stroke="rgba(86,180,255,0.45)" strokeWidth="1.2" />
          <circle cx="386" cy="486" r="12" fill="none" stroke="rgba(242,220,155,0.55)" strokeWidth="1" strokeDasharray="3 4" />
          <circle cx="386" cy="486" r="4" fill="#e6c66f" />
        </g>

        {/* neck */}
        <path d="M 232 236 L 236 300 C 238 318 282 318 284 300 L 288 236 Z" fill="url(#hum-body)" stroke="rgba(143,208,255,0.45)" strokeWidth="1.1" />
        <path d="M 238 262 L 282 262 M 240 280 L 280 280" stroke="rgba(242,220,155,0.4)" strokeWidth="1" />
        <circle cx="260" cy="271" r="4" fill="rgba(242,220,155,0.8)" />
        {/* collar arcs */}
        <path d="M 198 332 C 216 352 304 352 322 332" fill="none" stroke="rgba(242,220,155,0.55)" strokeWidth="1.3" />
        <path d="M 208 346 C 228 366 292 366 312 346" fill="none" stroke="rgba(86,180,255,0.45)" strokeWidth="1" strokeDasharray="3 5" />

        {/* head */}
        <g>
          <ellipse cx="260" cy="168" rx="68" ry="84" fill="url(#hum-body)" stroke="url(#hum-edge)" strokeWidth="1.7" />
          {/* side ear sensors */}
          <ellipse cx="190" cy="170" rx="9" ry="17" fill="rgba(7,12,24,0.9)" stroke="rgba(242,220,155,0.6)" strokeWidth="1.1" />
          <ellipse cx="330" cy="170" rx="9" ry="17" fill="rgba(7,12,24,0.9)" stroke="rgba(242,220,155,0.6)" strokeWidth="1.1" />
          <circle cx="190" cy="170" r="3" fill="#8fd0ff" /><circle cx="330" cy="170" r="3" fill="#8fd0ff" />
          {/* crown arc */}
          <path d="M 210 112 C 228 84 292 84 310 112" fill="none" stroke="rgba(242,220,155,0.5)" strokeWidth="1.2" strokeDasharray="2 6" />
          <circle cx="260" cy="92" r="3.4" fill="#f2dc9b" />
          {/* visor */}
          <rect x="208" y="148" width="104" height="26" rx="13" fill="rgba(5,9,18,0.85)" stroke="rgba(86,180,255,0.45)" strokeWidth="1" />
          <rect x="220" y="158" width="80" height="6" rx="3" fill="url(#hum-visor)" />
          <circle cx="232" cy="161" r="2.4" fill="#f2dc9b" /><circle cx="288" cy="161" r="2.4" fill="#f2dc9b" />
          {/* speech indicator arcs near jaw */}
          <g stroke="rgba(86,180,255,0.65)" strokeWidth="1.2" fill="none" strokeLinecap="round">
            <path d="M 233 204 Q 260 216 287 204" />
            <path d="M 243 213 Q 260 221 277 213" stroke="rgba(242,220,155,0.65)" />
          </g>
        </g>
        {/* head halo ring */}
        <g className="animate-spin-slow" style={{ transformOrigin: '260px 168px' }} opacity="0.5">
          <ellipse cx="260" cy="168" rx="96" ry="106" fill="none" stroke="rgba(86,180,255,0.22)" strokeWidth="1" strokeDasharray="4 14" />
        </g>

        {/* chest core */}
        <circle cx="260" cy="414" r="78" fill="url(#hum-core)" opacity="0.75" />
        <g style={{ transformOrigin: '260px 414px', animation: 'nexa-core-pulse 3.8s ease-in-out infinite' }}>
          <circle cx="260" cy="414" r="46" fill="none" stroke="rgba(242,220,155,0.5)" strokeWidth="1.1" strokeDasharray="4 7" />
        </g>
        <polygon points="260,380 289,397 289,431 260,448 231,431 231,397" fill="rgba(7,12,24,0.9)" stroke="url(#hum-edge)" strokeWidth="1.5" filter="url(#hum-glow)" />
        <circle cx="260" cy="414" r="14" fill="url(#hum-core)" />
        <circle cx="260" cy="414" r="5" fill="#fff7dd" />
        <g stroke="rgba(242,220,155,0.8)" strokeWidth="1" fill="none">
          <path d="M 260 398 L 260 402 M 260 426 L 260 430 M 244 414 L 248 414 M 272 414 L 276 414" />
        </g>

        {/* pulse ripples from core */}
        <circle cx="260" cy="414" r="58" fill="none" stroke="rgba(86,180,255,0.45)" strokeWidth="1.2" style={{ transformOrigin: '260px 414px', animation: 'nexa-ring-pulse 3.2s ease-out infinite' }} />
        <circle cx="260" cy="414" r="58" fill="none" stroke="rgba(242,220,155,0.4)" strokeWidth="1" style={{ transformOrigin: '260px 414px', animation: 'nexa-ring-pulse 3.2s ease-out 1.5s infinite' }} />

        {/* conceptual annotations */}
        <g className="font-sans" fill="#cfdaf0" fontSize="9.5">
          <g stroke="rgba(143,208,255,0.45)" strokeDasharray="2 4" strokeWidth="0.8">
            <path d="M 144 108 L 198 144" fill="none" />
            <path d="M 398 118 L 326 146" fill="none" />
            <path d="M 138 356 L 144 390" fill="none" />
            <path d="M 470 360 L 376 390" fill="none" />
            <path d="M 196 592 L 210 472" fill="none" />
          </g>
          <text x="138" y="92" textAnchor="end" fontSize="8" fill="#e6c66f" letterSpacing="1.2">VOICE / DIALOGUE</text>
          <text x="138" y="104" textAnchor="end" fontSize="8.5">Browser voice today</text>
          <text x="508" y="92" textAnchor="end" fontSize="8" fill="#e6c66f" letterSpacing="1.2">VISION / MULTIMODAL</text>
          <text x="508" y="104" textAnchor="end" fontSize="8.5">Future R&amp;D · not connected</text>
          <text x="130" y="338" textAnchor="end" fontSize="8" fill="#8fd0ff" letterSpacing="1.2">MEMORY LATTICE</text>
          <text x="130" y="350" textAnchor="end" fontSize="8.5">Local · user-controlled</text>
          <text x="472" y="338" textAnchor="end" fontSize="8" fill="#8fd0ff" letterSpacing="1.2">ONE NEXA BRAIN</text>
          <text x="472" y="350" textAnchor="end" fontSize="8.5">Coordinated intelligence</text>
          <text x="196" y="608" textAnchor="end" fontSize="8" fill="#e6c66f" letterSpacing="1.2">SENSOR &amp; ROBOTICS</text>
          <text x="196" y="620" textAnchor="end" fontSize="8.5">Future concept · no hardware</text>
        </g>
      </svg>

      {/* scanning line overlay */}
      <div className="pointer-events-none absolute inset-0 overflow-hidden rounded-3xl">
        <div className="absolute inset-x-0 top-0 h-24 bg-gradient-to-b from-transparent via-electric-400/[0.09] to-transparent" style={{ animation: 'nexa-scanline 7s linear infinite' }} />
      </div>
    </div>
  );
}

export default function HumanoidFuture() {
  const [modeId, setModeId] = useState(MODES[0].id);
  const mode = MODES.find((m) => m.id === modeId) || MODES[0];
  const ModeIcon = mode.icon;

  return (
    <div className="space-y-6">
      <SectionTitle
        eyebrow="Future embodiment · long-term vision"
        title="Future Humanoid NEXA"
        subtitle="A conceptual exploration of how the same NEXA intelligence could one day evolve into a voice-first humanoid AI companion — with natural conversation, visual presence, context continuity, authorised environmental awareness and strict human supervision. This is a future research direction, not a product announcement."
        right={
          <>
            <Link to="/voice" className="btn-gold btn-sm"><AudioLines size={14} /> Try working voice today</Link>
            <Link to="/brain" className="btn-ghost btn-sm"><BrainCircuit size={14} /> Inspect the one brain</Link>
          </>
        }
      />

      <Callout tone="warning" icon={<AlertTriangle size={15} />} title="Future concept only — no physical humanoid robot exists">
        Everything on this page is a <strong className="text-ink-100">conceptual interface and research vision</strong>. NEXA has no physical body, cameras, LiDAR, IMU, robotic actuators or environmental sensors, and no embodied control system. The figure, telemetry bars and mode descriptions below are labelled simulated illustrations. Voice conversation in your browser today is real where supported; a humanoid platform is not.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,0.95fr)_minmax(0,1.05fr)]">
        {/* Visual */}
        <HumanoidVisual modeId={modeId} />

        {/* Mode + projected interaction */}
        <div className="space-y-4">
          <Panel className="p-5">
            <div className="mb-3 flex items-start justify-between gap-2">
              <div>
                <div className="label text-gold-400/90">Projected interaction modes</div>
                <h3 className="mt-0.5 text-[15px] font-semibold text-white">One NEXA identity, different contexts</h3>
              </div>
              <Compass size={18} className="text-ink-500" />
            </div>
            <div className="grid gap-2 sm:grid-cols-2">
              {MODES.map((m) => {
                const Icon = m.icon;
                const active = modeId === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    onClick={() => setModeId(m.id)}
                    className={cls('rounded-xl border p-3 text-left transition', active ? (m.tone === 'gold' ? 'border-gold-500/45 bg-gold-500/[0.07] shadow-gold' : 'border-electric-400/45 bg-electric-500/[0.07]') : 'border-white/[0.07] bg-white/[0.02] hover:border-white/20')}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className={cls('inline-flex items-center gap-2 text-[12px] font-semibold', active ? 'text-white' : 'text-ink-200')}><Icon size={14} className={m.tone === 'gold' ? 'text-gold-300' : 'text-electric-300'} /> {m.label}</span>
                      {active && <CheckCircle2 size={13} className={m.tone === 'gold' ? 'text-gold-300' : 'text-electric-300'} />}
                    </div>
                    <div className="mt-1 text-[10.5px] leading-snug text-ink-400">{m.tagline}</div>
                  </button>
                );
              })}
            </div>
            <div className="mt-3.5 rounded-xl border border-white/[0.07] bg-navy-950/50 p-4">
              <div className="flex flex-wrap items-center gap-2">
                <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-gold-500/25 bg-gold-500/[0.07] text-gold-300"><ModeIcon size={15} /></span>
                <div>
                  <div className="text-[12.5px] font-semibold text-white">{mode.label} — projected interaction</div>
                  <div className="text-[10px] uppercase tracking-wider text-ink-500">Illustrative future scenario · not implemented</div>
                </div>
              </div>
              <p className="mt-2.5 text-[12px] leading-relaxed text-ink-300">{mode.description}</p>
              <div className="mt-2.5 flex flex-wrap gap-1.5">
                {mode.focus.map((f) => (
                  <span key={f} className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-300">{f}</span>
                ))}
              </div>
            </div>
          </Panel>

          <Panel className="p-5">
            <div className="mb-3 flex items-start justify-between gap-2">
              <div>
                <div className="label text-electric-300">Simulated sensor &amp; telemetry panel</div>
                <h3 className="mt-0.5 text-[15px] font-semibold text-white">What embodiment would need — none of it is connected</h3>
              </div>
              <Radio size={17} className="text-ink-500" />
            </div>
            <div className="space-y-2">
              {[
                { label: 'Vision / scene understanding', status: 'not connected', detail: 'No camera or visual perception. Future authorised vision would be local-first and visibly indicated.', bar: 64, tone: 'blue' },
                { label: 'Speech hearing', status: 'browser voice only', detail: 'Speech recognition exists today only through your browser microphone when you press the orb on Voice Intelligence.', bar: 40, tone: 'gold' },
                { label: 'Spatial awareness / navigation', status: 'conceptual', detail: 'No LiDAR, depth, IMU or mapping. Humanoid navigation and manipulation are research goals.', bar: 28, tone: 'blue' },
                { label: 'Environmental sensors', status: 'not connected', detail: 'No temperature, proximity, force or other physical sensors. Any future sensing would require explicit user authorisation.', bar: 22, tone: 'gold' },
              ].map((s) => (
                <div key={s.label} className="rounded-xl border border-white/[0.06] bg-white/[0.02] px-3.5 py-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="text-[12px] font-medium text-ink-100">{s.label}</span>
                    <span className="chip border-dashed border-white/15 bg-transparent text-[9.5px] text-ink-400"><CircleSlash size={10} /> {s.status}</span>
                  </div>
                  <div className="mt-2 flex items-center gap-2">
                    <div className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-white/[0.06]">
                      <div className={cls('absolute inset-y-0 left-0 rounded-full opacity-60', s.tone === 'gold' ? 'bg-gradient-to-r from-gold-500/60 to-gold-300/30' : 'bg-gradient-to-r from-electric-500/60 to-electric-400/30')} style={{ width: `${s.bar}%` }} />
                      <div className="absolute inset-0 animate-pulse bg-gradient-to-r from-transparent via-white/10 to-transparent" />
                    </div>
                    <span className="w-[70px] text-right text-[9px] uppercase tracking-wider text-ink-500">simulated</span>
                  </div>
                  <p className="mt-1.5 text-[10.5px] leading-snug text-ink-400">{s.detail}</p>
                </div>
              ))}
            </div>
            <p className="mt-2.5 text-[10px] leading-relaxed text-ink-500">Bars are decorative UI placeholders. They do not represent sensor readings, readiness scores or measured capability.</p>
          </Panel>
        </div>
      </div>

      {/* Capabilities */}
      <div>
        <div className="mb-3">
          <div className="label text-gold-400/90">What an embodied NEXA could involve</div>
          <h2 className="mt-1 text-[22px] font-semibold tracking-tight text-white">Vision capabilities — clearly separated from today's prototype</h2>
          <p className="mt-1.5 max-w-3xl text-[12.5px] leading-relaxed text-ink-300">Each capability below states what is real today, what is simulated as a concept, and what would require future research, hardware partners and safety engineering.</p>
        </div>
        <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-4">
          {CAPABILITIES.map((c) => (
            <Panel key={c.title} className="p-4">
              <div className="mb-2.5 flex h-9 w-9 items-center justify-center rounded-xl border border-gold-500/25 bg-gold-500/[0.06] text-gold-300"><c.icon size={17} /></div>
              <div className="text-[12.5px] font-semibold text-ink-100">{c.title}</div>
              <p className="mt-1.5 text-[11px] leading-relaxed text-ink-400">{c.text}</p>
            </Panel>
          ))}
        </div>
      </div>

      {/* Present vs future */}
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel className="border-safe/20 p-5">
          <div className="mb-3 flex items-center gap-2 text-[14px] font-semibold text-white"><CheckCircle2 size={16} className="text-safe" /> Real today (software prototype)</div>
          <ul className="space-y-2 text-[12px] leading-relaxed text-ink-300">
            {[
              'One deterministic NEXA brain coordinating cyber, voice, memory, learning and research',
              'Browser voice input and spoken replies where browser APIs are available',
              'User-controlled memory, identity profile and communication styles',
              'Document ingestion, lexical retrieval and structured research reports',
              'Seven-stage reasoning trace, evidence citations and explicit uncertainty',
              'Human oversight for consequential cybersecurity decisions',
            ].map((x) => <li key={x} className="flex items-start gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-safe" />{x}</li>)}
          </ul>
        </Panel>
        <Panel className="border-gold-500/20 p-5">
          <div className="mb-3 flex items-center gap-2 text-[14px] font-semibold text-white"><Bot size={16} className="text-gold-300" /> Simulated concept on this page</div>
          <ul className="space-y-2 text-[12px] leading-relaxed text-ink-300">
            {[
              'Holographic humanoid figure and visual presence are illustrations, not a product',
              'Projected interaction modes describe hypothetical future use-cases',
              'Sensor/telemetry bars are decorative placeholders, not readings',
              'A humanoid voice persona is not implemented — the browser voice reads the same NEXA replies',
              'Physical-world actions and robotics control do not exist in any form',
            ].map((x) => <li key={x} className="flex items-start gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-gold-400" />{x}</li>)}
          </ul>
        </Panel>
        <Panel className="border-white/10 p-5">
          <div className="mb-3 flex items-center gap-2 text-[14px] font-semibold text-white"><Sparkles size={16} className="text-electric-300" /> Future research &amp; development</div>
          <ul className="space-y-2 text-[12px] leading-relaxed text-ink-300">
            {[
              'Multimodal perception: authorised cameras, depth and audio with on-device privacy controls',
              'Low-latency, multilingual, emotion-appropriate voice dialogue with interruption handling',
              'Embodied reasoning, spatial memory and safe navigation in controlled environments',
              'Robotics integration with hardware partners, real-time safety limits and certified control',
              'Independent safety, privacy, accessibility and ethics evaluation before any pilot',
              'Human override, stop functions and clear sensing indicators as non-negotiable requirements',
            ].map((x) => <li key={x} className="flex items-start gap-2"><span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-electric-400" />{x}</li>)}
          </ul>
        </Panel>
      </div>

      {/* Illustrative dialogue + supervision */}
      <div className="grid gap-5 lg:grid-cols-[1.05fr_0.95fr]">
        <Panel className="p-5">
          <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="label text-gold-400/90">Illustrative future interaction</div>
              <h3 className="mt-1 text-[15px] font-semibold text-white">How a humanoid NEXA conversation could feel</h3>
            </div>
            <span className="chip border-warn/30 bg-warn/[0.08] text-[10px] text-[#ffc777]">Scripted sample · not a live humanoid</span>
          </div>
          <div className="space-y-2.5">
            {[
              { role: 'user', text: 'NEXA, can you help me review the incident notes from this morning?' },
              { role: 'nexa', text: 'Of course. I can see three approved notes from this session. I will use only those and your session memory — no camera or sensor is active. The notes mention repeated failed logins followed by a successful key login, then an account creation with UID 0. That is a correlation lead, not proof; would you like the timeline or the containment checklist first?' },
              { role: 'user', text: 'The checklist. And remind me what we decided about isolating the gateway.' },
              { role: 'nexa', text: 'Earlier in this session you asked me to remember that isolation needs incident-commander approval. I will keep every containment item marked “requires approval” and I will not send any command or move anything. The immediate checklist starts with preserving logs, then revoking the deploy key and sessions after approval.' },
            ].map((line, i) => (
              <div key={i} className={cls('flex gap-2.5', line.role === 'user' && 'justify-end')}>
                {line.role === 'nexa' && <span className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-gold-500/30 bg-gold-500/[0.08] text-gold-300"><Bot size={14} /></span>}
                <div className={cls('max-w-[86%] rounded-2xl border px-3.5 py-2.5 text-[12px] leading-relaxed', line.role === 'user' ? 'rounded-br-md border-gold-500/25 bg-gold-500/[0.08] text-ink-100' : 'rounded-tl-md border-white/[0.08] bg-navy-900/70 text-ink-200')}>
                  {line.role === 'nexa' && <div className="mb-1 text-[9.5px] uppercase tracking-wider text-ink-500">NEXA · illustrative dialogue</div>}
                  {line.text}
                </div>
              </div>
            ))}
          </div>
          <Callout tone="honesty" className="mt-3" icon={<Info size={14} />}>
            This is a written scenario, not a live robot demonstration. It illustrates the intended continuity, uncertainty language and supervision boundaries — all built on the same NEXA brain that runs today's software prototype. Actual voice conversation is available on <Link to="/voice" className="text-electric-300 underline decoration-electric-500/40 underline-offset-2">Voice Intelligence</Link> where your browser supports it.
          </Callout>
        </Panel>

        <div className="space-y-4">
          <Panel className="p-5">
            <div className="mb-3 flex items-center gap-2 text-[14px] font-semibold text-white"><ShieldCheck size={16} className="text-safe" /> Human supervision &amp; safety boundaries</div>
            <div className="grid gap-2 sm:grid-cols-2">
              {[
                { icon: Hand, t: 'Human authority', d: 'People remain accountable for safety-critical, physical or consequential decisions. Embodiment would never bypass this.' },
                { icon: Lock, t: 'Consent & privacy', d: 'Sensors only with explicit authorisation and clear active indicators; local-first processing and user-controlled deletion.' },
                { icon: AlertTriangle, t: 'Stop & override', d: 'Any future physical system would require engineered emergency stop, motion limits and independent safety review.' },
                { icon: ScanFace, t: 'No hidden sensing', d: 'No camera, microphone, biometric identification or emotion detection exists in this prototype.' },
                { icon: Users, t: 'Accessibility & dignity', d: 'Respectful communication, no manipulation or anthropomorphic deception, clear AI disclosure.' },
                { icon: ShieldCheck, t: 'Staged evaluation', d: 'Simulation and independent assessment would precede any authorised pilot — not marketing demos.' },
              ].map((x) => (
                <div key={x.t} className="rounded-xl border border-white/[0.06] bg-white/[0.02] p-3">
                  <div className="mb-1 flex items-center gap-1.5 text-[11.5px] font-semibold text-ink-100"><x.icon size={13} className="text-safe" /> {x.t}</div>
                  <div className="text-[10.5px] leading-relaxed text-ink-400">{x.d}</div>
                </div>
              ))}
            </div>
          </Panel>

          <Panel className="p-5">
            <div className="mb-2 text-[14px] font-semibold text-white">Development pathway (research intention, not commitments)</div>
            <ol className="mt-3 space-y-0">
              {[
                { t: 'Now — Software intelligence foundation', d: 'One deterministic NEXA brain, cybersecurity workspaces, browser voice, memory controls, document learning and research reports.', tag: 'Working prototype', tone: 'safe' },
                { t: 'Next — Richer interaction', d: 'Stronger reasoning and evidence coverage, multilingual conversation, improved voice and knowledge capabilities, evaluation harness.', tag: 'Next', tone: 'blue' },
                { t: 'Future — Multimodal & persistent intelligence', d: 'Vision and authorised sensor research, longer-term user-controlled memory architecture, deeper learning and human-robot interaction studies in simulation.', tag: 'Future', tone: 'gold' },
                { t: 'Long-term — Embodied intelligence', d: 'Humanoid robotics collaboration with specialist hardware partners, only after safety, privacy and ethics review and in controlled authorised environments.', tag: 'Long-term research', tone: 'slate' },
              ].map((p, i) => (
                <li key={p.t} className="relative flex gap-3 pb-4 pl-6 last:pb-0">
                  <span className={cls('absolute left-0 top-1 flex h-4 w-4 items-center justify-center rounded-full border text-[8px] font-mono', p.tone === 'safe' ? 'border-safe/50 bg-safe/10 text-safe' : p.tone === 'gold' ? 'border-gold-500/50 bg-gold-500/10 text-gold-300' : p.tone === 'blue' ? 'border-electric-400/50 bg-electric-500/10 text-electric-300' : 'border-white/20 bg-white/[0.04] text-ink-400')}>{i + 1}</span>
                  {i < 3 && <span className="absolute left-[7px] top-5 h-[calc(100%-16px)] w-px bg-white/[0.07]" />}
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-[12px] font-semibold text-ink-100">{p.t}</span>
                      <span className="chip border-white/10 bg-white/[0.03] text-[9px] text-ink-400">{p.tag}</span>
                    </div>
                    <div className="mt-0.5 text-[11px] leading-relaxed text-ink-400">{p.d}</div>
                  </div>
                </li>
              ))}
            </ol>
          </Panel>
        </div>
      </div>

      <Panel className="gold-panel relative overflow-hidden border-gold-500/25 p-6">
        <div className="pointer-events-none absolute inset-0 grid-bg opacity-30" />
        <div className="relative flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
          <div className="max-w-2xl">
            <div className="label text-gold-400/90">The long-term vision</div>
            <h3 className="mt-1.5 text-balance text-[20px] font-semibold tracking-tight text-white">A humanoid form is one possible future interface — not the intelligence itself.</h3>
            <p className="mt-2 text-[12.5px] leading-relaxed text-ink-300">The enduring idea is <span className="font-semibold text-gold-300">one brain, different functionalities, one evolving intelligence</span>. Whether NEXA speaks through a browser, a voice console, a robotic platform or another future interface, it remains the same accountable intelligence with shared memory, evidence standards and human oversight.</p>
          </div>
          <div className="flex shrink-0 flex-wrap gap-2">
            <Link to="/voice" className="btn-gold btn-sm"><AudioLines size={14} /> Experience real voice today</Link>
            <Link to="/presentation" className="btn-ghost btn-sm"><Target size={14} /> NEXA vision demo</Link>
          </div>
        </div>
      </Panel>
    </div>
  );
}
