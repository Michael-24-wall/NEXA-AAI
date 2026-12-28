import React, { useEffect } from 'react';
import { useNavigate } from 'react-router-dom';
import { BrainCircuit, Maximize2, MessagesSquare, X } from 'lucide-react';
import { useApp } from '../lib/AppContext';
import { ChatThread } from './ChatThread';

export function ChatDrawer() {
  const { chatOpen, setChatOpen } = useApp();
  const navigate = useNavigate();

  useEffect(() => {
    if (!chatOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setChatOpen(false);
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [chatOpen, setChatOpen]);

  if (!chatOpen) return null;

  return (
    <div className="fixed inset-0 z-50 flex justify-end" role="dialog" aria-modal="true" aria-label="Ask NEXA">
      <button type="button" aria-label="Close NEXA chat" onClick={() => setChatOpen(false)} className="absolute inset-0 bg-navy-950/70 backdrop-blur-sm animate-fade-in" />
      <aside className="animate-fade-up relative z-10 flex h-full w-full max-w-[500px] flex-col border-l border-white/10 bg-navy-950/97 shadow-[-30px_0_80px_-20px_rgba(0,0,0,0.85)]" style={{ animationDuration: '0.28s' }}>
        <header className="flex items-center gap-3 border-b border-white/[0.07] px-4 py-3.5 sm:px-5">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-gold-500/30 bg-gold-500/[0.08] text-gold-300">
            <BrainCircuit size={18} />
          </div>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-semibold tracking-tight text-white">Ask NEXA</div>
            <div className="text-[11px] text-ink-400">One brain · grounded in evidence · 7-stage trace</div>
          </div>
          <button
            type="button"
            onClick={() => {
              setChatOpen(false);
              navigate('/human-interaction');
            }}
            className="btn-subtle btn-sm hidden sm:inline-flex"
            title="Open the full interaction workspace"
          >
            <Maximize2 size={13} /> Full workspace
          </button>
          <button type="button" onClick={() => setChatOpen(false)} className="btn-subtle btn-sm !px-2" aria-label="Close chat panel">
            <X size={16} />
          </button>
        </header>
        <ChatThread compact />
        <div className="border-t border-white/[0.07] px-4 py-2 text-[10px] leading-snug text-ink-500">
          <MessagesSquare size={10} className="mr-1 inline" />
          This chat is shared with the Human Interaction workspace. Same brain, same session memory.
        </div>
      </aside>
    </div>
  );
}
