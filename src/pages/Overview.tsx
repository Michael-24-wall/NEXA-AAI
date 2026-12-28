import React, { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import type { LucideIcon } from 'lucide-react';
import {
  ArrowRight,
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
  X,
} from 'lucide-react';
import { cls } from '../components/ui';

type ModuleStatus = 'implemented' | 'heuristic' | 'partial' | 'planned';

interface ArchModule {
  id: string;
  label: string;
  icon: LucideIcon;
  status: ModuleStatus;
  statusLabel: string;
  responsibility: string;
  plannedNote?: string;
}

const MODULES: ArchModule[] = [
  {
    id: 'threat-intelligence',
    label: 'Threat Intelligence',
    icon: Crosshair,
    status: 'partial',
    statusLabel: 'Prototype',
    responsibility: 'Extracts and validates indicators, scores confidence with transparent factors, maps synthetic campaign relationships and checks optional DNS. No commercial feed is connected.',
  },
  {
    id: 'ai-agent-security',
    label: 'AI Agent Security',
    icon: Bot,
    status: 'planned',
    statusLabel: 'Roadmap — planned',
    responsibility: 'Protects AI agents and their tool permissions from prompt injection, tool abuse, memory poisoning, excessive agency, data exfiltration and unsafe agent-to-agent interactions.',
    plannedNote: 'Target Phase 2 (Agentic Defence): agent activity monitoring, tool-permission analysis and controlled defensive simulation. No agent runtime or security connector exists in this local prototype.',
  },
  {
    id: 'quantum-security',
    label: 'Quantum Cryptographic Intelligence',
    icon: Atom,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Assesses declared cryptographic inventories for quantum-vulnerable algorithms, harvest-now-decrypt-later exposure, crypto-agility and FIPS 203/204/205 migration planning. No live discovery or private keys.',
  },
  {
    id: 'network-security',
    label: 'Network Security',
    icon: Network,
    status: 'heuristic',
    statusLabel: 'Prototype',
    responsibility: 'Reviews supplied firewall, SSH, container-compose and topology configuration for default-deny, exposure, remote-access and segmentation gaps. No packets are sent.',
  },
  {
    id: 'endpoint-security',
    label: 'Endpoint Security',
    icon: Monitor,
    status: 'planned',
    statusLabel: 'Roadmap — planned',
    responsibility: 'Monitors endpoint behaviour, detects suspicious process and privilege activity, and supports approval-gated isolation and recovery.',
    plannedNote: 'Target Phase 2 / 4 (Infrastructure Defence): behavioural detection and response playbooks. No endpoint agent, EDR/XDR connector or live host telemetry exists in this local prototype.',
  },
  {
    id: 'identity-access-security',
    label: 'Identity and Access Security',
    icon: UserCheck,
    status: 'planned',
    statusLabel: 'Roadmap — planned',
    responsibility: 'Correlates identity, session and privilege events, detects anomalous access and supports approval-gated revocation with full evidence and audit trails.',
    plannedNote: 'Target Phase 1 / 2: identity correlation, privilege analytics and IAM/IdP integrations. No Active Directory, Entra ID or identity-provider connector exists in this local prototype.',
  },
  {
    id: 'vulnerability-intelligence',
    label: 'Vulnerability Intelligence',
    icon: Bug,
    status: 'partial',
    statusLabel: 'Prototype',
    responsibility: 'Combines rule-based code analysis, a bundled dependency advisory snapshot and loopback lab checks. There is no live CVE/NVD/OSV feed in the default build.',
  },
  {
    id: 'security-code-analysis',
    label: 'Security Code Analysis',
    icon: FileCode2,
    status: 'heuristic',
    statusLabel: 'Prototype',
    responsibility: 'Pattern-based static analysis over supplied code with file/line evidence, severity, confidence, CWE/OWASP mapping and remediation. Heuristic, not full AST or data-flow analysis.',
  },
  {
    id: 'digital-forensics',
    label: 'Digital Forensics',
    icon: Fingerprint,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Hashes and types evidence read-only, parses logs into timelines, extracts indicators, correlates events and records chain of custody.',
  },
  {
    id: 'incident-response',
    label: 'Incident Response',
    icon: Siren,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Organises findings and notes into structured incident reports with evidence, timeline and containment/recovery recommendations. Nothing is executed.',
  },
  {
    id: 'security-reporting',
    label: 'Security Reporting',
    icon: FileText,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Stores structured research, incident, threat and Website Lab reports locally for review and download. Reports remain workspace records, not a GRC platform.',
  },
  {
    id: 'security-research',
    label: 'Security Research',
    icon: FlaskConical,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Decomposes questions into objectives, retrieves local knowledge evidence, compares concepts, documents knowledge gaps and saves structured reports. No live web search.',
  },
  {
    id: 'lab-assessment',
    label: 'Lab Assessment',
    icon: ShieldCheck,
    status: 'implemented',
    statusLabel: 'Prototype',
    responsibility: 'Runs benign HTTP checks against synthetic loopback lab targets for headers, cookies, exposed endpoints and pinned dependency advisories. External hosts are rejected.',
  },
  {
    id: 'cloud-security',
    label: 'Cloud Security',
    icon: Cloud,
    status: 'planned',
    statusLabel: 'Roadmap — planned',
    responsibility: 'Monitors cloud posture, identity and audit activity, and detects suspicious workload or data-access behaviour across cloud environments.',
    plannedNote: 'Target Phase 4 (Infrastructure Defence): cloud audit-log correlation, posture assessment and workload protection. No AWS, Azure, Google Cloud or private-cloud connector exists in this local prototype.',
  },
  {
    id: 'infrastructure-security',
    label: 'Infrastructure Security',
    icon: Server,
    status: 'partial',
    statusLabel: 'Prototype',
    responsibility: 'Covers supplied firewall, SSH and container-compose posture through static configuration review. Live host, network, cloud and infrastructure telemetry is planned.',
  },
];

const GRID_CELLS: { row: number; col: number }[] = [
  { row: 1, col: 1 }, { row: 1, col: 2 }, { row: 1, col: 3 }, { row: 1, col: 4 },
  { row: 2, col: 1 }, { row: 2, col: 4 },
  { row: 3, col: 1 }, { row: 3, col: 4 },
  { row: 4, col: 1 }, { row: 4, col: 2 }, { row: 4, col: 3 }, { row: 4, col: 4 },
  { row: 5, col: 1 }, { row: 5, col: 2 }, { row: 5, col: 3 },
];

type Mode = 'radial' | 'grid' | 'list';

function initialContainerWidth(): number {
  if (typeof window === 'undefined') return 1280;
  return Math.max(320, window.innerWidth);
}

function initialMode(width: number): Mode {
  return width >= 980 ? 'radial' : width >= 620 ? 'grid' : 'list';
}

function usePrefersReducedMotion(): boolean {
  const [reduced, setReduced] = useState(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return false;
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  });
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const onChange = () => setReduced(mq.matches);
    mq.addEventListener?.('change', onChange);
    return () => mq.removeEventListener?.('change', onChange);
  }, []);
  return reduced;
}

function statusChip(status: ModuleStatus | 'core'): string {
  if (status === 'implemented') return 'border-safe/30 bg-safe/[0.08] text-safe';
  if (status === 'heuristic' || status === 'partial') return 'border-gold-500/30 bg-gold-500/[0.08] text-gold-200';
  if (status === 'planned') return 'border-white/10 bg-white/[0.03] text-ink-400';
  return 'border-gold-500/35 bg-gold-500/[0.10] text-gold-200';
}

function ArchitectureBackdrop() {
  return (
    <div aria-hidden="true" className="pointer-events-none absolute inset-0 overflow-hidden">
      <div className="absolute inset-0" style={{ background: 'radial-gradient(circle at 50% 46%, #0b1930 0%, #060e1d 44%, #030711 100%)' }} />
      <div
        className="absolute inset-0 opacity-[0.52]"
        style={{
          backgroundImage: 'linear-gradient(rgba(86,180,255,0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(86,180,255,0.07) 1px, transparent 1px)',
          backgroundSize: '58px 58px',
          maskImage: 'radial-gradient(ellipse at 50% 48%, black 8%, transparent 78%)',
          WebkitMaskImage: 'radial-gradient(ellipse at 50% 48%, black 8%, transparent 78%)',
        }}
      />
      <div
        className="absolute left-1/2 top-1/2 -translate-x-1/2 -translate-y-1/2 rounded-full blur-2xl"
        style={{
          width: 'min(84vh, 820px)',
          height: 'min(84vh, 820px)',
          background: 'radial-gradient(circle, rgba(212,175,55,0.13) 0%, rgba(46,139,255,0.07) 36%, transparent 68%)',
        }}
      />
      <div className="absolute -left-24 top-1/4 h-80 w-80 rounded-full bg-electric-500/[0.07] blur-3xl" />
      <div className="absolute -right-24 bottom-1/4 h-96 w-96 rounded-full bg-gold-500/[0.05] blur-3xl" />
      <div className="absolute inset-0" style={{ background: 'radial-gradient(ellipse at center, transparent 48%, rgba(1,4,11,0.8) 100%)' }} />
    </div>
  );
}

function ArchitectureTitle({ inline = false }: { inline?: boolean }) {
  return (
    <div className={cls('pointer-events-none select-none', inline ? 'relative z-20' : 'absolute left-4 top-4 z-30 sm:left-6 sm:top-5')}>
      <div className="flex items-center gap-2">
        <span className="h-1.5 w-1.5 rounded-full bg-gold-400 shadow-[0_0_10px_rgba(242,220,155,0.85)]" />
        <span className="text-[9.5px] font-semibold uppercase tracking-[0.24em] text-gold-400/90">NEXA Intelligence Architecture</span>
      </div>
    </div>
  );
}

function ArchitectureLegend({ className = '' }: { className?: string }) {
  return (
    <div className={cls('rounded-xl border border-white/[0.07] bg-navy-950/70 px-3.5 py-2.5 backdrop-blur-md', className)}>
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-[10.5px] text-ink-300">
        <span className="inline-flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-gold-400 shadow-[0_0_10px_rgba(242,220,155,0.85)]" />
          Gold = Core Intelligence
        </span>
        <span className="inline-flex items-center gap-2">
          <span className="h-2 w-2 rounded-full bg-electric-400 shadow-[0_0_10px_rgba(86,180,255,0.85)]" />
          Blue = Specialised Cybersecurity Workspace
        </span>
      </div>
      <p className="mt-1.5 text-[10.5px] leading-snug text-ink-400">One shared architecture. Context. Evidence. Explanation. Intelligence.</p>
    </div>
  );
}

function ArchitectureInspector({ activeModule, coreActive }: { activeModule: ArchModule | null; coreActive: boolean }) {
  const chipClass = coreActive ? statusChip('core') : activeModule ? statusChip(activeModule.status) : 'border-white/10 bg-white/[0.03] text-ink-400';
  const chipLabel = coreActive ? 'Core intelligence — shared' : activeModule ? activeModule.statusLabel : 'Shared intelligence architecture';
  const title = coreActive ? 'NEXA Brain — One Intelligence' : activeModule ? activeModule.label : 'One shared intelligence core';
  const description = coreActive
    ? 'Shared intelligence responsible for context, evidence, correlation, explanation, memory and decision-making across every workspace.'
    : activeModule
      ? activeModule.responsibility
      : 'Hover or focus a node to inspect it; select to open.';
  const hint = coreActive
    ? 'Select to explore the architecture →'
    : activeModule
      ? activeModule.status === 'planned'
        ? 'Select for roadmap details'
        : 'Select to learn more'
      : 'Select a capability to learn more';

  return (
    <div className="h-[126px] overflow-hidden rounded-xl border border-white/[0.07] bg-navy-950/75 px-3.5 py-3 backdrop-blur-md">
      <div className="flex items-center gap-2">
        <span className={cls('chip border text-[9.5px]', chipClass)}>{chipLabel}</span>
      </div>
      <div className="mt-1.5 truncate text-[13px] font-semibold text-white">{title}</div>
      <p
        className="mt-1 text-[11.5px] leading-relaxed text-ink-300"
        style={{ display: '-webkit-box', WebkitLineClamp: 2, WebkitBoxOrient: 'vertical', overflow: 'hidden' }}
      >
        {description}
      </p>
      <div className={cls('mt-1.5 text-[10px] font-medium', coreActive ? 'text-gold-300/90' : 'text-electric-300/90')}>{hint}</div>
    </div>
  );
}

interface BrainCoreProps {
  active: boolean;
  compact?: boolean;
  visualRef: React.Ref<HTMLDivElement>;
  onEnter: () => void;
  onFocus: () => void;
  onBlur: () => void;
  onActivate: () => void;
}

function BrainCore({ active, compact = false, visualRef, onEnter, onFocus, onBlur, onActivate }: BrainCoreProps) {
  return (
    <button
      type="button"
      onClick={onActivate}
      onMouseEnter={onEnter}
      onFocus={onFocus}
      onBlur={onBlur}
      aria-label="NEXA BRAIN — ONE INTELLIGENCE. Open NEXA Brain workspace."
      className={cls(
        'group relative z-20 flex flex-col items-center rounded-full outline-none transition-transform duration-500 focus-visible:ring-2 focus-visible:ring-gold-400/70 focus-visible:ring-offset-4 focus-visible:ring-offset-[#040812]',
        active ? 'scale-[1.025]' : 'hover:scale-[1.02]',
      )}
    >
      <div ref={visualRef} className={cls('relative flex items-center justify-center', compact ? 'h-[164px] w-[164px] sm:h-[180px] sm:w-[180px]' : 'h-[190px] w-[190px] sm:h-[214px] sm:w-[214px] xl:h-[238px] xl:w-[238px]')}>
        <div
          className={cls(
            'arch-breathe pointer-events-none absolute inset-2 rounded-full blur-md',
            active && 'opacity-100',
          )}
          style={{ background: 'radial-gradient(circle at center, rgba(242,220,155,0.24) 0%, rgba(46,139,255,0.14) 42%, transparent 70%)' }}
        />
        <div className="arch-rotate pointer-events-none absolute inset-[4%] rounded-full border border-dashed border-gold-500/25" />
        <div className="arch-rotate-rev pointer-events-none absolute inset-[12%] rounded-full border border-electric-400/20" />
        <div className="pointer-events-none absolute inset-[22%] rounded-full border border-gold-400/10" />
        <svg viewBox="0 0 240 240" className="relative h-full w-full overflow-visible" aria-hidden="true">
          <defs>
            <linearGradient id="archBrainHex" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0%" stopColor="#f7e6b0" />
              <stop offset="48%" stopColor="#d4af37" />
              <stop offset="100%" stopColor="#56b4ff" />
            </linearGradient>
            <radialGradient id="archBrainCoreGrad" cx="50%" cy="50%" r="50%">
              <stop offset="0%" stopColor="#f2dc9b" stopOpacity="0.9" />
              <stop offset="42%" stopColor="#d4af37" stopOpacity="0.4" />
              <stop offset="100%" stopColor="#2e8bff" stopOpacity="0" />
            </radialGradient>
            <filter id="archBrainGlow" x="-80%" y="-80%" width="260%" height="260%">
              <feGaussianBlur stdDeviation="6" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <polygon
            points="120,10 216,65 216,175 120,230 24,175 24,65"
            fill="none"
            stroke="rgba(212,175,55,0.32)"
            strokeWidth="1"
            strokeDasharray="5 7"
            className="arch-rotate-rev"
            style={{ transformBox: 'fill-box', transformOrigin: 'center' }}
          />
          <polygon
            points="120,22 207,71 207,169 120,218 33,169 33,71"
            fill="rgba(5,10,22,0.9)"
            stroke="url(#archBrainHex)"
            strokeWidth={active ? 2.4 : 1.9}
            filter="url(#archBrainGlow)"
          />
          <polygon points="120,35 195,77 195,163 120,205 45,163 45,77" fill="none" stroke="rgba(86,180,255,0.32)" strokeWidth="1" />

          <circle cx="120" cy="100" r="56" fill="url(#archBrainCoreGrad)" opacity="0.85" />
          <ellipse cx="120" cy="100" rx="50" ry="22" fill="none" stroke="rgba(242,220,155,0.28)" strokeWidth="1" strokeDasharray="2 5" transform="rotate(-24 120 100)" />
          <ellipse cx="120" cy="100" rx="42" ry="18" fill="none" stroke="rgba(86,180,255,0.35)" strokeWidth="1" transform="rotate(32 120 100)" />

          <g stroke="rgba(143,208,255,0.88)" strokeWidth="1.15" fill="none" strokeLinecap="round">
            <path d="M120 100 L120 70 M120 100 L94 86 M120 100 L146 86 M120 100 L92 116 M120 100 L148 116 M120 100 L104 132 M120 100 L136 132" opacity="0.78" />
            <path d="M94 86 L92 116 L104 132 M146 86 L148 116 L136 132" opacity="0.36" strokeDasharray="2 4" className="arch-dash" />
          </g>
          <g>
            <circle cx="120" cy="100" r="10" fill="rgba(6,12,24,0.95)" stroke="rgba(242,220,155,0.9)" strokeWidth="1.2" />
            <circle cx="120" cy="100" r="3.6" fill="#f2dc9b" filter="url(#archBrainGlow)" />
            {[[120, 70], [94, 86], [146, 86], [92, 116], [148, 116], [104, 132], [136, 132]].map(([x, y], i) => (
              <circle
                key={`${x}-${y}`}
                cx={x}
                cy={y}
                r={i === 0 ? 2.5 : 2}
                fill={i % 3 === 0 ? '#f2dc9b' : '#8fd0ff'}
                opacity="0.92"
                className={i < 3 ? 'arch-node-pulse' : undefined}
                style={{ animationDelay: `${(i * 0.55).toFixed(2)}s`, transformBox: 'fill-box', transformOrigin: 'center' }}
              />
            ))}
          </g>
        </svg>

        <div className="pointer-events-none absolute inset-x-0 top-[59%] text-center">
          <div className="text-[13px] font-semibold tracking-[0.2em] text-gold-200 [text-shadow:0_0_18px_rgba(242,220,155,0.45)] sm:text-[14px]">NEXA BRAIN</div>
          <div className="mt-0.5 text-[7.5px] font-medium tracking-[0.22em] text-electric-200/85 sm:text-[8.5px]">ONE INTELLIGENCE</div>
        </div>
      </div>
    </button>
  );
}

interface NodeButtonProps {
  module: ArchModule;
  index: number;
  active: boolean;
  dimmed: boolean;
  variant: 'radial' | 'grid' | 'list';
  onEnter: () => void;
  onFocus: () => void;
  onBlur: () => void;
  onActivate: () => void;
  nodeRef: (el: HTMLDivElement | null) => void;
}

function NodeButton({ module, index, active, dimmed, variant, onEnter, onFocus, onBlur, onActivate, nodeRef }: NodeButtonProps) {
  const Icon = module.icon;
  const planned = module.status === 'planned';

  if (variant === 'list') {
    return (
      <button
        type="button"
        onClick={onActivate}
        onMouseEnter={onEnter}
        onFocus={onFocus}
        onBlur={onBlur}
        aria-label={`${module.label} — ${module.statusLabel}`}
        aria-haspopup="dialog"
        className={cls(
          'group flex w-full items-center gap-3 rounded-xl border px-3 py-2.5 text-left backdrop-blur-sm transition-all duration-200 focus-visible:ring-2 focus-visible:ring-electric-400/70 focus-visible:ring-offset-2 focus-visible:ring-offset-[#040812]',
          active
            ? 'border-electric-400/60 bg-electric-500/[0.09] shadow-[0_0_18px_rgba(86,180,255,0.2)]'
            : 'border-white/[0.07] bg-navy-950/65 hover:border-electric-400/40 hover:bg-white/[0.035]',
        )}
      >
        <div
          ref={nodeRef}
          className={cls(
            'relative flex h-10 w-10 shrink-0 items-center justify-center rounded-full border bg-navy-950/85',
            active
              ? 'border-electric-300 text-white shadow-[0_0_20px_rgba(86,180,255,0.4)]'
              : planned
                ? 'border-electric-400/25 text-ink-400'
                : 'border-electric-400/50 text-electric-200',
          )}
        >
          <Icon size={17} strokeWidth={1.7} aria-hidden="true" />
        </div>
        <span className="min-w-0 flex-1">
          <span className="block text-[12px] font-medium leading-tight text-ink-100">{module.label}</span>
          <span className={cls('mt-1 block text-[8.5px] font-medium uppercase tracking-[0.13em]', module.status === 'planned' ? 'text-ink-500' : module.status === 'implemented' ? 'text-safe/80' : 'text-gold-300/80')}>
            {module.statusLabel}
          </span>
        </span>
      </button>
    );
  }

  return (
    <button
      type="button"
      onClick={onActivate}
      onMouseEnter={onEnter}
      onFocus={onFocus}
      onBlur={onBlur}
      aria-label={`${module.label} — ${module.statusLabel}`}
      aria-haspopup="dialog"
      style={{ opacity: dimmed ? 0.58 : 1 }}
      className="group relative flex flex-col items-center rounded-xl px-1 py-0.5 outline-none transition-all duration-300 focus-visible:ring-2 focus-visible:ring-electric-400/70 focus-visible:ring-offset-2 focus-visible:ring-offset-[#040812]"
    >
      <div
        ref={nodeRef}
        className={cls(
          'relative flex h-11 w-11 items-center justify-center rounded-full border bg-navy-950/85 backdrop-blur-md transition-all duration-300',
          active
            ? 'scale-110 border-electric-300 bg-electric-500/15 shadow-[0_0_28px_rgba(86,180,255,0.5)]'
            : planned
              ? 'border-electric-400/25 group-hover:scale-105 group-hover:border-electric-300/60 group-hover:shadow-[0_0_20px_rgba(86,180,255,0.25)]'
              : 'border-electric-400/50 shadow-[0_0_15px_rgba(86,180,255,0.16)] group-hover:scale-105 group-hover:border-electric-300 group-hover:shadow-[0_0_26px_rgba(86,180,255,0.45)]',
        )}
      >
        {!planned ? (
          <span className="arch-node-pulse pointer-events-none absolute -inset-1.5 rounded-full border border-electric-400/15" style={{ animationDelay: `${((index * 0.7) % 4).toFixed(2)}s` }} />
        ) : (
          <span className="pointer-events-none absolute -inset-1.5 rounded-full border border-dashed border-electric-400/20" />
        )}
        <Icon size={18} strokeWidth={1.7} className={cls('transition-colors duration-300', active ? 'text-white' : planned ? 'text-ink-400 group-hover:text-electric-200' : 'text-electric-200 group-hover:text-white')} aria-hidden="true" />
      </div>
      <span className={cls('mt-1.5 block max-w-[128px] text-balance text-center text-[10.5px] font-medium leading-[1.18] transition-colors duration-300 sm:text-[11px] xl:text-[11.5px]', active ? 'text-white' : planned ? 'text-ink-400 group-hover:text-ink-100' : 'text-ink-300 group-hover:text-white')}>
        {module.label}
      </span>
    </button>
  );
}

interface LinkGeometry {
  brain: { x: number; y: number } | null;
  nodes: Record<string, { x: number; y: number }>;
}

function NetworkConnections({
  geometry,
  stageWidth,
  stageHeight,
  activeId,
  mode,
  animate,
}: {
  geometry: LinkGeometry;
  stageWidth: number;
  stageHeight: number;
  activeId: string | null;
  mode: Mode;
  animate: boolean;
}) {
  if (!geometry.brain || stageWidth <= 0 || stageHeight <= 0) return null;
  const brain = geometry.brain;
  const nodes = Object.values(geometry.nodes);
  if (nodes.length === 0) return null;
  const maxDist = Math.max(...nodes.map((n) => Math.hypot(n.x - brain.x, n.y - brain.y)), 1);

  const pathFor = (node: { x: number; y: number }) => {
    const dx = node.x - brain.x;
    const dy = node.y - brain.y;
    const mx = (brain.x + node.x) / 2 - dy * 0.07;
    const my = (brain.y + node.y) / 2 + dx * 0.07;
    return `M ${brain.x.toFixed(1)} ${brain.y.toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${node.x.toFixed(1)} ${node.y.toFixed(1)}`;
  };

  return (
    <svg
      data-architecture-links="true"
      className="pointer-events-none absolute inset-0 z-10 h-full w-full overflow-visible"
      width={stageWidth}
      height={stageHeight}
      viewBox={`0 0 ${stageWidth} ${stageHeight}`}
      aria-hidden="true"
    >
      <defs>
        <radialGradient id="archLinkGrad" gradientUnits="userSpaceOnUse" cx={brain.x} cy={brain.y} r={maxDist}>
          <stop offset="0%" stopColor="#f2dc9b" stopOpacity="0.78" />
          <stop offset="16%" stopColor="#d4af37" stopOpacity="0.46" />
          <stop offset="45%" stopColor="#56b4ff" stopOpacity="0.32" />
          <stop offset="100%" stopColor="#56b4ff" stopOpacity="0.22" />
        </radialGradient>
      </defs>
      {MODULES.map((module, index) => {
        const node = geometry.nodes[module.id];
        if (!node) return null;
        const active = activeId === module.id;
        const planned = module.status === 'planned';
        const d = pathFor(node);
        return (
          <g key={module.id} opacity={activeId && activeId !== 'brain' && !active ? 0.42 : 1} style={{ transition: 'opacity 300ms ease' }}>
            <path
              d={d}
              fill="none"
              stroke={active ? (planned ? 'rgba(176,198,232,0.88)' : '#8fd0ff') : 'url(#archLinkGrad)'}
              strokeWidth={active ? 1.8 : 1}
              strokeDasharray={active ? undefined : '3 7'}
              strokeLinecap="round"
              className={active ? undefined : 'arch-dash'}
              style={active ? { filter: `drop-shadow(0 0 6px ${planned ? 'rgba(176,198,232,0.45)' : 'rgba(86,180,255,0.7)'})` } : undefined}
            />
            {animate && (mode === 'radial' || index % 2 === 0) && (
              <circle r={active ? 2.8 : 1.9} fill={active ? (planned ? '#dbe5f5' : '#f2dc9b') : planned ? '#9db1d3' : '#8fd0ff'} opacity={active ? 1 : 0.8}>
                <animateMotion
                  dur={`${active ? 4.4 : 7.5 + (index % 5) * 1.25}s`}
                  repeatCount="indefinite"
                  path={d}
                  begin={`${((index * 0.53) % 4.2).toFixed(2)}s`}
                />
              </circle>
            )}
          </g>
        );
      })}
    </svg>
  );
}

function CapabilityDialog({ module, onClose }: { module: ArchModule; onClose: () => void }) {
  const closeRef = useRef<HTMLButtonElement>(null);
  const planned = module.status === 'planned';
  useEffect(() => {
    closeRef.current?.focus();
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <div
      className="fixed inset-0 z-[70] flex items-center justify-center bg-[#02060f]/80 p-4 backdrop-blur-sm"
      role="presentation"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="capability-dialog-title"
        aria-describedby="capability-dialog-description"
        className="relative w-full max-w-lg rounded-2xl border border-white/10 bg-navy-900/95 p-5 shadow-panel sm:p-6"
      >
        <button
          ref={closeRef}
          type="button"
          onClick={onClose}
          aria-label="Close capability details"
          className="absolute right-4 top-4 rounded-lg border border-white/10 p-1.5 text-ink-400 transition hover:border-white/20 hover:text-white"
        >
          <X size={15} />
        </button>
        <div className="flex items-center gap-2">
          <span className={cls('h-1.5 w-1.5 rounded-full', planned ? 'bg-gold-400' : 'bg-electric-400')} />
          <span className="label text-gold-400/80">{planned ? 'Roadmap capability' : 'NEXA capability'}</span>
        </div>
        <h2 id="capability-dialog-title" className="mt-2 pr-8 text-[21px] font-semibold tracking-tight text-white">{module.label}</h2>
        <div className="mt-2 inline-flex">
          <span className={cls('chip border text-[10px]', statusChip(module.status))}>{module.statusLabel}</span>
        </div>
        <p id="capability-dialog-description" className="mt-3 text-[12.5px] leading-relaxed text-ink-300">{module.responsibility}</p>
        <div className="mt-3 rounded-xl border border-white/[0.07] bg-white/[0.025] px-3.5 py-3 text-[11.5px] leading-relaxed text-ink-400">
          {planned ? (
            <><strong className="text-ink-200">Part of the target architecture.</strong> {module.plannedNote}</>
          ) : (
            <><strong className="text-ink-200">Prototype capability.</strong> NEXA's local demonstrator includes this concept; this narrative view is informational only.</>
          )}
        </div>
        <div className="mt-4 flex flex-wrap gap-2">
          <Link to="/architecture" onClick={onClose} className="btn-gold btn-sm">
            Explore architecture <ArrowRight size={13} />
          </Link>
          <Link to="/capabilities" onClick={onClose} className="btn-ghost btn-sm">All capabilities</Link>
          <button type="button" onClick={onClose} className="btn-subtle btn-sm">Close</button>
        </div>
      </div>
    </div>
  );
}

export default function Overview() {
  const navigate = useNavigate();
  const reducedMotion = usePrefersReducedMotion();

  const rootRef = useRef<HTMLDivElement>(null);
  const stageRef = useRef<HTMLDivElement>(null);
  const brainRef = useRef<HTMLDivElement>(null);
  const nodeRefs = useRef<Map<string, HTMLDivElement>>(new Map());

  const [containerWidth, setContainerWidth] = useState(initialContainerWidth);
  const [stageSize, setStageSize] = useState({ w: 1120, h: 720 });
  const [geometry, setGeometry] = useState<LinkGeometry>({ brain: null, nodes: {} });
  const [activeId, setActiveId] = useState<string | null>(null);
  const [plannedModule, setPlannedModule] = useState<ArchModule | null>(null);

  const mode = useMemo<Mode>(() => initialMode(containerWidth), [containerWidth]);

  useEffect(() => {
    const el = rootRef.current;
    if (!el) return;
    const update = () => {
      const w = el.clientWidth;
      setContainerWidth((prev) => (Math.abs(prev - w) < 1 ? prev : w));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    window.addEventListener('resize', update);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', update);
    };
  }, []);

  useLayoutEffect(() => {
    const el = stageRef.current;
    if (!el) return;
    const update = () => {
      const rect = el.getBoundingClientRect();
      const w = Math.max(1, Math.round(rect.width));
      const h = Math.max(1, Math.round(rect.height));
      setStageSize((prev) => (prev.w === w && prev.h === h ? prev : { w, h }));
    };
    update();
    const ro = new ResizeObserver(update);
    ro.observe(el);
    window.addEventListener('resize', update);
    return () => {
      ro.disconnect();
      window.removeEventListener('resize', update);
    };
  }, [mode]);

  useLayoutEffect(() => {
    if (mode === 'list') return;
    const stageEl = stageRef.current;
    const brainEl = brainRef.current;
    if (!stageEl || !brainEl) return;
    let raf = 0;

    const measure = () => {
      const sr = stageEl.getBoundingClientRect();
      if (sr.width <= 0 || sr.height <= 0) return;
      const centerOf = (el: HTMLElement) => {
        const r = el.getBoundingClientRect();
        return { x: r.left - sr.left + r.width / 2, y: r.top - sr.top + r.height / 2 };
      };
      const nodes: Record<string, { x: number; y: number }> = {};
      for (const mod of MODULES) {
        const el = nodeRefs.current.get(mod.id);
        if (el) nodes[mod.id] = centerOf(el);
      }
      const brain = centerOf(brainEl);
      setGeometry({ brain, nodes });
    };

    measure();
    raf = requestAnimationFrame(measure);
    const ro = new ResizeObserver(measure);
    ro.observe(stageEl);
    ro.observe(brainEl);
    nodeRefs.current.forEach((el) => ro.observe(el));
    const timer = window.setTimeout(measure, 160);
    document.fonts?.ready?.then(measure).catch(() => {});
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(timer);
      ro.disconnect();
    };
  }, [mode, stageSize.w, stageSize.h, activeId]);

  const radial = useMemo(() => {
    const w = stageSize.w;
    const h = stageSize.h;
    const topPad = 54;
    const bottomPad = 176;
    const cx = w / 2;
    const cy = topPad + (h - topPad - bottomPad) / 2;
    const rx = Math.min(520, Math.max(250, w * 0.37));
    const ry = Math.min(305, Math.max(150, (h - topPad - bottomPad) / 2 - 44));
    const points = MODULES.map((_, i) => {
      const angle = ((-90 + (360 / MODULES.length) * i) * Math.PI) / 180;
      return { x: cx + rx * Math.cos(angle), y: cy + ry * Math.sin(angle) };
    });
    return { cx, cy, points };
  }, [stageSize.w, stageSize.h]);

  const activeModule = useMemo(
    () => (activeId && activeId !== 'brain' ? MODULES.find((m) => m.id === activeId) || null : null),
    [activeId],
  );
  const coreActive = activeId === 'brain';

  const clearHover = useCallback(() => {
    setActiveId((prev) => (prev && prev !== 'brain' ? null : prev));
  }, []);

  const activateModule = useCallback((mod: ArchModule) => {
    setActiveId(mod.id);
    setPlannedModule(mod);
  }, []);

  const renderNode = (mod: ArchModule, index: number, variant: 'radial' | 'grid' | 'list') => (
    <NodeButton
      key={mod.id}
      module={mod}
      index={index}
      active={activeId === mod.id}
      dimmed={mode !== 'list' && Boolean(activeId && activeId !== 'brain' && activeId !== mod.id)}
      variant={variant}
      onEnter={() => setActiveId(mod.id)}
      onFocus={() => setActiveId(mod.id)}
      onBlur={() => setActiveId((prev) => (prev === mod.id ? null : prev))}
      onActivate={() => activateModule(mod)}
      nodeRef={(el) => {
        if (el) nodeRefs.current.set(mod.id, el);
        else nodeRefs.current.delete(mod.id);
      }}
    />
  );

  const brain = (
    <BrainCore
      active={coreActive}
      compact={mode === 'grid'}
      visualRef={brainRef}
      onEnter={() => setActiveId('brain')}
      onFocus={() => setActiveId('brain')}
      onBlur={() => setActiveId((prev) => (prev === 'brain' ? null : prev))}
      onActivate={() => navigate('/architecture')}
    />
  );

  const network = mode !== 'list' ? (
    <NetworkConnections
      geometry={geometry}
      stageWidth={stageSize.w}
      stageHeight={stageSize.h}
      activeId={activeId}
      mode={mode}
      animate={!reducedMotion}
    />
  ) : null;

  const dialog = plannedModule ? <CapabilityDialog module={plannedModule} onClose={() => setPlannedModule(null)} /> : null;

  if (mode === 'radial') {
    return (
      <div ref={rootRef} className="relative h-[calc(100vh-59px)] min-h-[620px] w-full overflow-hidden bg-[#040812]">
        <ArchitectureBackdrop />
        <div ref={stageRef} className="relative h-full w-full" onMouseLeave={clearHover}>
          {network}
          <ArchitectureTitle />
          <div className="absolute z-20" style={{ left: radial.cx, top: radial.cy, transform: 'translate(-50%, -50%)' }}>
            {brain}
          </div>
          {MODULES.map((mod, index) => (
            <div
              key={mod.id}
              className="absolute z-20"
              style={{ left: radial.points[index].x, top: radial.points[index].y, transform: 'translate(-50%, -50%)' }}
            >
              {renderNode(mod, index, 'radial')}
            </div>
          ))}
          <div className="pointer-events-none absolute inset-x-0 bottom-0 z-30 flex flex-col gap-2.5 p-4 sm:flex-row sm:items-end sm:justify-between sm:gap-6 sm:p-5">
            <div className="pointer-events-auto order-2 w-full max-w-xl sm:order-1 sm:max-w-md">
              <ArchitectureInspector activeModule={activeModule} coreActive={coreActive} />
            </div>
            <div className="pointer-events-auto order-1 shrink-0 sm:order-2">
              <ArchitectureLegend />
            </div>
          </div>
        </div>
        {dialog}
      </div>
    );
  }

  if (mode === 'grid') {
    return (
      <div ref={rootRef} className="relative min-h-[calc(100vh-59px)] w-full overflow-x-hidden bg-[#040812]">
        <ArchitectureBackdrop />
        <div ref={stageRef} className="relative mx-auto flex min-h-[calc(100vh-59px)] w-full max-w-[900px] flex-col justify-center px-3 py-3 sm:px-5 sm:py-4" onMouseLeave={clearHover}>
          {network}
          <ArchitectureTitle inline />
          <div className="relative z-10 mt-2">
            <ArchitectureInspector activeModule={activeModule} coreActive={coreActive} />
          </div>
          <div className="relative mt-3">
            <div className="relative z-10 grid grid-cols-4 gap-x-1.5 gap-y-2 sm:gap-x-3 sm:gap-y-2.5">
              <div style={{ gridColumn: '2 / span 2', gridRow: '2 / span 2' }} className="flex items-center justify-center">
                {brain}
              </div>
              {MODULES.map((mod, index) => {
                const place = GRID_CELLS[index];
                return (
                  <div key={mod.id} style={{ gridColumn: place.col, gridRow: place.row }} className="flex items-center justify-center">
                    {renderNode(mod, index, 'grid')}
                  </div>
                );
              })}
              <div aria-hidden="true" style={{ gridColumn: 4, gridRow: 5 }} />
            </div>
          </div>
          <div className="mt-3">
            <ArchitectureLegend />
          </div>
        </div>
        {dialog}
      </div>
    );
  }

  return (
    <div ref={rootRef} className="relative min-h-[calc(100vh-59px)] w-full overflow-x-hidden bg-[#040812]">
      <ArchitectureBackdrop />
      <div ref={stageRef} className="relative mx-auto w-full max-w-xl px-3 py-4 sm:px-5" onMouseLeave={clearHover}>
        <ArchitectureTitle inline />
        <div className="mt-3 flex justify-center">{brain}</div>
        <div className="mt-2">
          <ArchitectureInspector activeModule={activeModule} coreActive={coreActive} />
        </div>
        <div className={cls('mt-3 grid gap-2', containerWidth >= 480 ? 'grid-cols-2' : 'grid-cols-1')}>
          {MODULES.map((mod, index) => renderNode(mod, index, 'list'))}
        </div>
        <div className="mt-4">
          <ArchitectureLegend />
        </div>
      </div>
      {dialog}
    </div>
  );
}
