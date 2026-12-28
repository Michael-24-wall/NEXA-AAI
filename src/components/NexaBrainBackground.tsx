import React from 'react';

/**
 * Fixed full-screen ambient brain background used by the NEXA Demo.
 * Purely decorative; content and scrims render above it.
 */
export default function NexaBrainBackground() {
  return (
    <div aria-hidden="true" className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#030711]">
      <div
        className="absolute inset-0"
        style={{
          background:
            'radial-gradient(circle at 50% 46%, rgba(19,42,78,0.9) 0%, rgba(7,14,28,0.96) 46%, #030711 100%)',
        }}
      />
      <div
        className="absolute inset-0 opacity-40"
        style={{
          backgroundImage:
            'linear-gradient(rgba(86,180,255,0.07) 1px, transparent 1px), linear-gradient(90deg, rgba(86,180,255,0.07) 1px, transparent 1px)',
          backgroundSize: '64px 64px',
          maskImage: 'radial-gradient(ellipse at 50% 46%, black 10%, transparent 76%)',
          WebkitMaskImage: 'radial-gradient(ellipse at 50% 46%, black 10%, transparent 76%)',
        }}
      />
      <div className="absolute left-1/2 top-1/2 h-[620px] w-[620px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-gold-500/15" />
      <div className="arch-rotate absolute left-1/2 top-1/2 h-[500px] w-[500px] -translate-x-1/2 -translate-y-1/2 rounded-full border border-dashed border-electric-400/20" />
      <div className="absolute left-1/2 top-1/2 h-[760px] w-[760px] -translate-x-1/2 -translate-y-1/2 rounded-full bg-[radial-gradient(circle,rgba(212,175,55,0.12)_0%,rgba(46,139,255,0.08)_38%,transparent_66%)] blur-2xl" />
    </div>
  );
}
