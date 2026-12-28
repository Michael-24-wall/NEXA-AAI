import React from 'react';
import { AlertTriangle, Check, CheckCircle2, CircleSlash, Clock3, Copy, Info, Loader2, Minus, ShieldAlert, XCircle } from 'lucide-react';

export function cls(...parts: (string | false | null | undefined)[]): string {
  return parts.filter(Boolean).join(' ');
}

const SEV_STYLES: Record<string, string> = {
  critical: 'border-danger/40 bg-danger/15 text-[#ff8a95]',
  high: 'border-danger/35 bg-danger/10 text-[#ff8a95]',
  medium: 'border-warn/35 bg-warn/10 text-[#ffc777]',
  low: 'border-electric-400/35 bg-electric-500/10 text-electric-300',
  info: 'border-white/15 bg-white/[0.05] text-ink-300',
};

export function SeverityBadge({ severity, className, dot = true }: { severity: string; className?: string; dot?: boolean }) {
  const s = String(severity || 'info').toLowerCase();
  return (
    <span className={cls('chip', SEV_STYLES[s] || SEV_STYLES.info, className)}>
      {dot && <span className={cls('h-1.5 w-1.5 rounded-full', s === 'critical' || s === 'high' ? 'bg-danger' : s === 'medium' ? 'bg-warn' : s === 'low' ? 'bg-electric-400' : 'bg-ink-400')} />}
      {s}
    </span>
  );
}

const STATUS_STYLES: Record<string, { cls: string; icon?: React.ReactNode }> = {
  pass: { cls: 'border-safe/35 bg-safe/10 text-safe', icon: <CheckCircle2 size={13} /> },
  fail: { cls: 'border-danger/35 bg-danger/10 text-[#ff8a95]', icon: <XCircle size={13} /> },
  warn: { cls: 'border-warn/35 bg-warn/10 text-[#ffc777]', icon: <AlertTriangle size={13} /> },
  'not-applicable': { cls: 'border-white/12 bg-white/[0.04] text-ink-400', icon: <Minus size={13} /> },
  completed: { cls: 'border-safe/35 bg-safe/10 text-safe', icon: <Check size={13} /> },
  limited: { cls: 'border-warn/35 bg-warn/10 text-[#ffc777]', icon: <AlertTriangle size={13} /> },
  skipped: { cls: 'border-white/12 bg-white/[0.04] text-ink-400', icon: <CircleSlash size={13} /> },
  'not-needed': { cls: 'border-white/12 bg-white/[0.04] text-ink-400', icon: <Minus size={13} /> },
  implemented: { cls: 'border-safe/35 bg-safe/10 text-safe', icon: <CheckCircle2 size={13} /> },
  heuristic: { cls: 'border-electric-400/35 bg-electric-500/10 text-electric-300', icon: <Info size={13} /> },
  'partially-implemented': { cls: 'border-warn/35 bg-warn/10 text-[#ffc777]', icon: <Info size={13} /> },
  'browser-api': { cls: 'border-electric-400/35 bg-electric-500/10 text-electric-300', icon: <Info size={13} /> },
  planned: { cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <Clock3 size={13} /> },
  'not-implemented': { cls: 'border-white/15 bg-white/[0.04] text-ink-400', icon: <CircleSlash size={13} /> },
  pending: { cls: 'border-warn/35 bg-warn/10 text-[#ffc777]', icon: <Clock3 size={13} /> },
  simulated: { cls: 'border-gold-500/35 bg-gold-500/10 text-gold-300', icon: <Info size={13} /> },
};

export function StatusPill({ status, label, className }: { status: string; label?: string; className?: string; icon?: boolean }) {
  const meta = STATUS_STYLES[String(status)] || { cls: 'border-white/15 bg-white/[0.04] text-ink-300', icon: <Info size={13} /> };
  return (
    <span className={cls('chip', meta.cls, className)}>
      {meta.icon}
      {label || String(status).replace(/-/g, ' ')}
    </span>
  );
}

export function Panel({ children, className, ...rest }: React.HTMLAttributes<HTMLDivElement>) {
  return (
    <div className={cls('panel', className)} {...rest}>
      {children}
    </div>
  );
}

export function SectionTitle({ eyebrow, title, subtitle, right, className }: { eyebrow?: string; title: React.ReactNode; subtitle?: React.ReactNode; right?: React.ReactNode; className?: string }) {
  return (
    <div className={cls('mb-6 flex flex-col gap-4 sm:flex-row sm:items-end sm:justify-between', className)}>
      <div className="min-w-0">
        {eyebrow && <div className="label mb-1.5 text-gold-400/80">{eyebrow}</div>}
        <h1 className="text-balance text-2xl font-semibold tracking-tight text-white sm:text-[27px]">{title}</h1>
        {subtitle && <p className="sr-only">{subtitle}</p>}
      </div>
      {right && <div className="flex shrink-0 flex-wrap items-center gap-2">{right}</div>}
    </div>
  );
}

export function Spinner({ size = 16, className }: { size?: number; className?: string }) {
  return <Loader2 size={size} className={cls('animate-spin', className)} />;
}

export function RiskGauge({ score, rating, size = 118 }: { score: number; rating?: string; size?: number }) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const r = 46;
  const c = 2 * Math.PI * r;
  const dash = (s / 100) * c;
  const color = s >= 80 ? '#3ddc97' : s >= 60 ? '#56b4ff' : s >= 40 ? '#e6c66f' : '#ff5d6c';
  return (
    <div className="relative inline-flex shrink-0 items-center justify-center" style={{ width: size, height: size }}>
      <svg viewBox="0 0 120 120" width={size} height={size} className="-rotate-90">
        <circle cx="60" cy="60" r={r} fill="none" stroke="rgba(255,255,255,0.07)" strokeWidth="9" />
        <circle cx="60" cy="60" r={r} fill="none" stroke={color} strokeWidth="9" strokeLinecap="round" strokeDasharray={`${dash} ${c}`} style={{ transition: 'stroke-dasharray 700ms ease', filter: `drop-shadow(0 0 6px ${color}55)` }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-2xl font-semibold tracking-tight text-white" style={{ fontSize: Math.max(18, size * 0.22) }}>{s}</span>
        <span className="text-[10px] uppercase tracking-[0.16em] text-ink-400">{rating || 'score'}</span>
      </div>
    </div>
  );
}

export function ConfidenceBar({ value, showLabel = true, compact = false }: { value: number; showLabel?: boolean; compact?: boolean }) {
  const v = Math.max(0, Math.min(1, Number(value) || 0));
  const color = v >= 0.85 ? 'bg-safe' : v >= 0.7 ? 'bg-electric-400' : v >= 0.55 ? 'bg-gold-400' : 'bg-warn';
  return (
    <div className={cls('flex items-center gap-2', compact ? 'w-24' : 'w-32')}>
      <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-white/[0.08]">
        <div className={cls('h-full rounded-full transition-all duration-500', color)} style={{ width: `${v * 100}%` }} />
      </div>
      {showLabel && <span className="w-8 text-right font-mono text-[10.5px] text-ink-400">{Math.round(v * 100)}%</span>}
    </div>
  );
}

export function TabBar({ tabs, active, onChange, className }: { tabs: { id: string; label: string; icon?: React.ReactNode; badge?: string | number }[]; active: string; onChange: (id: string) => void; className?: string }) {
  return (
    <div className={cls('no-scrollbar flex gap-1 overflow-x-auto rounded-xl border border-white/[0.07] bg-navy-900/60 p-1', className)} role="tablist">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={active === t.id} onClick={() => onChange(t.id)} className={cls('tab-btn whitespace-nowrap', active === t.id && 'tab-btn-active')}>
          {t.icon}
          {t.label}
          {t.badge !== undefined && <span className="rounded-md bg-white/[0.08] px-1.5 py-0.5 font-mono text-[10px] text-ink-300">{t.badge}</span>}
        </button>
      ))}
    </div>
  );
}

export function Callout({ tone = 'info', title, children, className, icon }: { tone?: 'info' | 'warning' | 'gold' | 'honesty' | 'danger'; title?: string; children: React.ReactNode; className?: string; icon?: React.ReactNode }) {
  const styles = {
    info: 'border-electric-400/20 bg-electric-500/[0.045] text-ink-200',
    warning: 'border-warn/25 bg-warn/[0.045] text-ink-200',
    gold: 'border-gold-500/25 bg-gold-500/[0.045] text-ink-200',
    honesty: 'border-white/[0.07] bg-white/[0.018] text-ink-300',
    danger: 'border-danger/25 bg-danger/[0.045] text-ink-200',
  }[tone];
  return (
    <div className={cls('rounded-xl border px-3.5 py-3 text-[12px] leading-relaxed', styles, className)}>
      <div className="flex gap-2.5">
        <div className="mt-0.5 shrink-0 text-current opacity-80">{icon || (tone === 'warning' || tone === 'danger' ? <AlertTriangle size={15} /> : tone === 'gold' ? <ShieldAlert size={15} /> : <Info size={15} />)}</div>
        <div className="min-w-0 flex-1">
          {title && <div className="mb-1 text-[12px] font-semibold text-white">{title}</div>}
          {children}
        </div>
      </div>
    </div>
  );
}

export function CopyButton({ text, label = 'Copy', className }: { text: string; label?: string; className?: string }) {
  const [copied, setCopied] = React.useState(false);
  return (
    <button
      type="button"
      className={cls('btn-subtle btn-sm', className)}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          window.setTimeout(() => setCopied(false), 1600);
        } catch {
          /* ignore */
        }
      }}
    >
      {copied ? <Check size={13} /> : <Copy size={13} />}
      {copied ? 'Copied' : label}
    </button>
  );
}

export function CodeBlock({ code, maxHeight = '20rem', className }: { code: string; maxHeight?: string; className?: string }) {
  return (
    <pre className={cls('overflow-auto rounded-xl border border-white/10 bg-navy-950/90 p-3 font-mono text-[11.5px] leading-relaxed text-ink-200', className)} style={{ maxHeight }}>
      <code>{code}</code>
    </pre>
  );
}

export function StatCard({ label, value, hint, icon, accent = 'blue' }: { label: string; value: React.ReactNode; hint?: string; icon?: React.ReactNode; accent?: 'blue' | 'gold' | 'green' | 'red' | 'slate' }) {
  const accentCls = { blue: 'text-electric-300', gold: 'text-gold-400', green: 'text-safe', red: 'text-danger', slate: 'text-ink-300' }[accent];
  return (
    <div className="stat-card">
      <div className="flex items-center justify-between gap-2">
        <span className="label">{label}</span>
        {icon && <span className={accentCls}>{icon}</span>}
      </div>
      <div className={cls('mt-2 text-[22px] font-semibold tracking-tight', accentCls)}>{value}</div>
      {hint && <div className="mt-1 text-[11.5px] leading-snug text-ink-400">{hint}</div>}
    </div>
  );
}

export function EmptyState({ icon, title, text, action, className }: { icon?: React.ReactNode; title: string; text?: string; action?: React.ReactNode; className?: string }) {
  return (
    <div className={cls('flex flex-col items-center justify-center rounded-2xl border border-dashed border-white/10 bg-white/[0.015] px-6 py-12 text-center', className)}>
      {icon && <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-white/10 bg-white/[0.03] text-electric-300">{icon}</div>}
      <div className="text-sm font-semibold text-ink-100">{title}</div>
      {text && <p className="mt-1.5 max-w-md text-[12.5px] leading-relaxed text-ink-400">{text}</p>}
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}

export function KeyValue({ label, children, mono = false }: { label: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex flex-col gap-0.5">
      <span className="label">{label}</span>
      <span className={cls('text-[13px] text-ink-100 break-anywhere', mono && 'font-mono text-[12px]')}>{children}</span>
    </div>
  );
}

export function Divider({ className }: { className?: string }) {
  return <div className={cls('divider my-5', className)} />;
}
