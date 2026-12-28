import React from 'react';

export interface BrainNode {
  id: string;
  label: string;
  short: string;
  x: number;
  y: number;
  tone: 'gold' | 'blue';
}

const NODE_DEFS: Omit<BrainNode, 'x' | 'y'>[] = [
  { id: 'code', label: 'Security Code Analysis', short: 'Code', tone: 'blue' },
  { id: 'lab', label: 'Lab Assessment', short: 'Lab', tone: 'gold' },
  { id: 'network', label: 'Network Security', short: 'Network', tone: 'blue' },
  { id: 'forensics', label: 'Digital Forensics', short: 'Forensics', tone: 'gold' },
  { id: 'threat', label: 'Threat Intelligence', short: 'Threat Intel', tone: 'blue' },
  { id: 'incident', label: 'Incident Response', short: 'Incident', tone: 'gold' },
  { id: 'reports', label: 'Security Reporting', short: 'Reports', tone: 'blue' },
  { id: 'humanoid', label: 'Humanoid Embodiment', short: 'Humanoid', tone: 'gold' },
  { id: 'voice', label: 'Voice Intelligence', short: 'Voice', tone: 'blue' },
  { id: 'human', label: 'Human Interaction', short: 'Human', tone: 'gold' },
  { id: 'memory', label: 'Memory & Identity', short: 'Memory', tone: 'blue' },
  { id: 'learning', label: 'Learning Lab', short: 'Learning', tone: 'gold' },
  { id: 'research', label: 'Research Workflow', short: 'Research', tone: 'blue' },
  { id: 'knowledge', label: 'Knowledge Library', short: 'Knowledge', tone: 'gold' },
];

export const BRAIN_NODES: BrainNode[] = NODE_DEFS.map((n, i) => {
  const angle = ((-90 + (360 / NODE_DEFS.length) * i) * Math.PI) / 180;
  return { ...n, x: Math.round(380 + Math.cos(angle) * 296), y: Math.round(280 + Math.sin(angle) * 200) };
});

interface Props {
  className?: string;
  activeId?: string | null;
  onSelect?: (node: BrainNode) => void;
  showLabels?: boolean;
  compact?: boolean;
}

export function BrainVisual({ className, activeId, onSelect, showLabels = true, compact = false }: Props) {
  const cx = 380;
  const cy = 280;
  return (
    <div className={className}>
      <svg viewBox="0 0 760 560" className="h-auto w-full select-none overflow-visible" role="img" aria-label="NEXA one-brain architecture diagram">
        <defs>
          <radialGradient id="nexa-core" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#f2dc9b" stopOpacity="0.95" />
            <stop offset="38%" stopColor="#d4af37" stopOpacity="0.55" />
            <stop offset="72%" stopColor="#2e8bff" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#2e8bff" stopOpacity="0" />
          </radialGradient>
          <radialGradient id="nexa-core-blue" cx="50%" cy="50%" r="50%">
            <stop offset="0%" stopColor="#8fd0ff" stopOpacity="0.8" />
            <stop offset="55%" stopColor="#2e8bff" stopOpacity="0.3" />
            <stop offset="100%" stopColor="#2e8bff" stopOpacity="0" />
          </radialGradient>
          <linearGradient id="nexa-line" x1="0" y1="0" x2="1" y2="0">
            <stop offset="0%" stopColor="#d4af37" stopOpacity="0.65" />
            <stop offset="100%" stopColor="#56b4ff" stopOpacity="0.15" />
          </linearGradient>
          <linearGradient id="nexa-hex" x1="0" y1="0" x2="1" y2="1">
            <stop offset="0%" stopColor="#f2dc9b" />
            <stop offset="100%" stopColor="#2e8bff" />
          </linearGradient>
          <filter id="nexa-glow" x="-80%" y="-80%" width="260%" height="260%">
            <feGaussianBlur stdDeviation="7" result="blur" />
            <feMerge>
              <feMergeNode in="blur" />
              <feMergeNode in="SourceGraphic" />
            </feMerge>
          </filter>
        </defs>

        {/* faint grid + orbit rings */}
        <g opacity="0.5">
          <ellipse cx={cx} cy={cy} rx="330" ry="238" fill="none" stroke="rgba(120,150,220,0.12)" strokeDasharray="2 8" />
          <ellipse cx={cx} cy={cy} rx="250" ry="180" fill="none" stroke="rgba(120,150,220,0.1)" />
          <ellipse cx={cx} cy={cy} rx="168" ry="120" fill="none" stroke="rgba(212,175,55,0.12)" strokeDasharray="4 10" />
        </g>
        <g className="animate-spin-slow" style={{ transformOrigin: '380px 280px' }} opacity="0.55">
          <circle cx={cx} cy={cy} r="212" fill="none" stroke="rgba(86,180,255,0.18)" strokeWidth="1" strokeDasharray="4 18" />
        </g>
        <g className="animate-spin-slower" style={{ transformOrigin: '380px 280px' }} opacity="0.5">
          <circle cx={cx} cy={cy} r="286" fill="none" stroke="rgba(212,175,55,0.16)" strokeWidth="1" strokeDasharray="2 22" />
        </g>

        {/* connections */}
        {BRAIN_NODES.map((n, i) => {
          const mx = (cx + n.x) / 2 + (cy - n.y) * 0.08;
          const my = (cy + n.y) / 2 + (n.x - cx) * 0.08;
          const active = activeId === n.id;
          return (
            <g key={n.id}>
              <path d={`M ${cx} ${cy} Q ${mx} ${my} ${n.x} ${n.y}`} fill="none" stroke={active ? '#e6c66f' : 'url(#nexa-line)'} strokeWidth={active ? 1.8 : 1} opacity={active ? 0.95 : 0.55} strokeDasharray={active ? 'none' : '3 6'} />
              <circle r="2.6" fill={n.tone === 'gold' ? '#f2dc9b' : '#8fd0ff'} opacity="0.75">
                <animateMotion dur={`${5 + (i % 4) * 1.4}s`} repeatCount="indefinite" path={`M ${cx} ${cy} Q ${mx} ${my} ${n.x} ${n.y}`} begin={`${i * 0.5}s`} />
              </circle>
            </g>
          );
        })}

        {/* core */}
        <circle cx={cx} cy={cy} r="140" fill="url(#nexa-core)" opacity="0.8" />
        <g className="animate-spin-slow" style={{ transformOrigin: '380px 280px' }}>
          <polygon points="380,160 484,220 484,340 380,400 276,340 276,220" fill="none" stroke="url(#nexa-hex)" strokeWidth="1.4" opacity="0.55" strokeDasharray="10 8" />
        </g>
        <g filter="url(#nexa-glow)">
          <polygon points="380,190 458,235 458,325 380,370 302,325 302,235" fill="rgba(7,12,24,0.86)" stroke="url(#nexa-hex)" strokeWidth="1.6" />
        </g>
        <circle cx={cx} cy={cy} r="62" fill="url(#nexa-core-blue)" opacity="0.9" />
        <circle cx={cx} cy={cy} r="30" fill="rgba(7,12,24,0.92)" stroke="rgba(242,220,155,0.85)" strokeWidth="1.3" />
        {/* internal neural motif */}
        <g stroke="#8fd0ff" strokeWidth="1" opacity="0.85" fill="none">
          <path d="M380 268 L380 292 M370 274 L365 288 M390 274 L395 288 M380 292 L368 298 M380 292 L392 298" />
          <circle cx="380" cy="266" r="2.4" fill="#f2dc9b" stroke="none" />
          <circle cx="366" cy="288" r="1.8" fill="#8fd0ff" stroke="none" />
          <circle cx="394" cy="288" r="1.8" fill="#8fd0ff" stroke="none" />
          <circle cx="368" cy="299" r="1.6" fill="#f2dc9b" stroke="none" />
          <circle cx="392" cy="299" r="1.6" fill="#f2dc9b" stroke="none" />
        </g>
        <text x={cx} y={cy + 66} textAnchor="middle" className="font-sans" fill="#e6c66f" fontSize="11.5" fontWeight="600" letterSpacing="0.22em">
          NEXA BRAIN
        </text>
        <text x={cx} y={cy + 82} textAnchor="middle" className="font-sans" fill="#7c8dae" fontSize="8.5" letterSpacing="0.14em">
          ONE INTELLIGENCE
        </text>

        {/* nodes */}
        {BRAIN_NODES.map((n) => {
          const active = activeId === n.id;
          const gold = n.tone === 'gold';
          const clickable = Boolean(onSelect);
          return (
            <g
              key={n.id}
              onClick={clickable ? () => onSelect?.(n) : undefined}
              style={{ cursor: clickable ? 'pointer' : 'default' }}
              opacity={activeId && !active ? 0.55 : 1}
            >
              <title>{n.label}</title>
              <circle cx={n.x} cy={n.y} r={active ? 25 : 21} fill="rgba(7,12,24,0.9)" stroke={active ? '#f2dc9b' : gold ? 'rgba(212,175,55,0.65)' : 'rgba(86,180,255,0.65)'} strokeWidth={active ? 1.8 : 1.1} />
              <circle cx={n.x} cy={n.y} r={active ? 8 : 6} fill={gold ? '#e6c66f' : '#56b4ff'} opacity="0.95" />
              <circle cx={n.x} cy={n.y} r={active ? 13 : 11} fill="none" stroke={gold ? 'rgba(230,198,111,0.4)' : 'rgba(86,180,255,0.4)'} strokeWidth="0.8" />
              {showLabels && (
                <text x={n.x} y={n.y + (n.y >= 420 ? 42 : n.y <= 120 ? -32 : 38)} textAnchor="middle" fill={active ? '#ffffff' : '#cfdaf0'} fontSize="10.5" fontWeight={active ? 600 : 500} className="font-sans">
                  {compact ? n.short : n.label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
}
