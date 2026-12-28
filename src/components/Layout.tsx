import React, { useEffect } from 'react';
import { Link, NavLink, Outlet, useLocation } from 'react-router-dom';
import { cls } from './ui';

const NAV = [
  { to: '/architecture', label: 'Architecture' },
  { to: '/capabilities', label: 'Capabilities' },
  { to: '/roadmap', label: 'Roadmap' },
  { to: '/humanoid', label: 'NEXXA' },
  { to: '/presentation', label: 'Demo' },
];

function LogoMark({ size = 30 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 44 44" fill="none" aria-hidden="true">
      <defs>
        <linearGradient id="nav-logo-gold" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#f2dc9b" />
          <stop offset="100%" stopColor="#b18f2a" />
        </linearGradient>
        <radialGradient id="nav-logo-core" cx="50%" cy="50%" r="50%">
          <stop offset="0%" stopColor="#8fd0ff" />
          <stop offset="100%" stopColor="#1b6fe0" />
        </radialGradient>
      </defs>
      <path d="M22 2.8 38.2 12v20L22 41.2 5.8 32V12z" fill="rgba(7,12,24,0.9)" stroke="url(#nav-logo-gold)" strokeWidth="1.7" />
      <path d="M22 10.4 31.8 16v12L22 33.6 12.2 28V16z" fill="none" stroke="rgba(86,180,255,0.55)" strokeWidth="1" strokeDasharray="3 3" />
      <circle cx="22" cy="22" r="5.2" fill="url(#nav-logo-core)" />
      <circle cx="22" cy="22" r="9.2" fill="none" stroke="rgba(242,220,155,0.5)" strokeWidth="0.9" />
    </svg>
  );
}

export function Layout() {
  const location = useLocation();
  const isHome = location.pathname === '/';

  useEffect(() => {
    window.scrollTo(0, 0);
  }, [location.pathname]);

  return (
    <div className="flex min-h-screen flex-col">
      <header className="sticky top-0 z-40 border-b border-white/[0.06] bg-[#040812]/85 backdrop-blur-xl">
        <div className="mx-auto flex h-[58px] max-w-[1480px] items-center justify-between gap-2 px-3 sm:gap-3 sm:px-7">
          <Link to="/" className="flex shrink-0 items-center gap-2.5">
            <LogoMark />
            <span className="hidden items-baseline gap-1.5 sm:flex">
              <span className="text-[17px] font-semibold tracking-[0.06em] text-white">NEXA</span>
              <span className="gold-text text-[11px] font-bold tracking-[0.22em]">AAI</span>
            </span>
          </Link>

          <nav className="flex min-w-0 items-center gap-0.5 sm:gap-1" aria-label="Main navigation">
            {NAV.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                className={({ isActive }) =>
                  cls(
                    'whitespace-nowrap rounded-lg px-1.5 py-1.5 text-[10.5px] font-medium transition-colors sm:px-3.5 sm:text-[12.5px]',
                    isActive ? 'bg-gold-500/[0.08] text-gold-200' : 'text-ink-400 hover:bg-white/[0.03] hover:text-white',
                  )
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
        </div>
      </header>

      <main className={isHome ? 'flex-1' : 'mx-auto w-full max-w-[1220px] flex-1 px-5 pb-16 pt-10 sm:px-8 lg:px-10'}>
        <Outlet />
      </main>

      {!isHome && (
        <footer className="border-t border-white/[0.04] py-4 text-center text-[10px] tracking-wide text-ink-600">
          NEXA AAI · Adaptive, post-quantum-ready cyber intelligence
        </footer>
      )}
    </div>
  );
}
