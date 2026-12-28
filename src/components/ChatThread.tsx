import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  ArrowUp,
  BookOpen,
  BrainCircuit,
  Check,
  ChevronDown,
  CircleSlash,
  Database,
  FileText,
  Layers,
  Mic,
  MicOff,
  Send,
  Sparkles,
  Volume2,
  VolumeX,
  Wrench,
} from 'lucide-react';
import { useApp } from '../lib/AppContext';
import type { BrainResponse, BrainStage, ChatMessage } from '../lib/types';
import { Markdown } from './Markdown';
import { cls, Spinner } from './ui';

const STAGE_LABELS = ['Understand the request', 'Identify the required capability', 'Gather available evidence', 'Analyse the evidence', 'Check findings', 'Explain the results', 'Recommend next steps'];

const SUGGESTIONS = [
  { label: 'What can you do?', prompt: 'What can you do?' },
  { label: 'What is SQL injection?', prompt: 'What is SQL injection?' },
  { label: 'Prepare for ransomware', prompt: 'How should a small team prepare for ransomware?' },
  { label: 'Compare SAST and DAST', prompt: 'Compare SAST and DAST' },
  { label: 'Run the lab assessment', prompt: 'Run the lab assessment' },
  { label: 'What is real vs simulated?', prompt: 'What is real and what is simulated?' },
];

function stageIcon(status: string) {
  if (status === 'completed') return <Check size={12} />;
  if (status === 'limited') return <AlertTriangle size={12} />;
  if (status === 'not-needed') return <CircleSlash size={12} />;
  return <CircleSlash size={12} />;
}

function StageTrace({ stages, defaultOpen, messageId }: { stages: BrainStage[]; defaultOpen: boolean; messageId: string }) {
  const [open, setOpen] = useState(defaultOpen);
  const completed = stages.filter((s) => s.status === 'completed').length;
  return (
    <div className="mt-3">
      <button type="button" onClick={() => setOpen((v) => !v)} className="flex w-full items-center justify-between gap-2 rounded-lg border border-white/[0.07] bg-white/[0.025] px-2.5 py-1.5 text-left text-[11px] text-ink-300 transition hover:border-electric-400/30 hover:text-ink-100" aria-expanded={open} aria-controls={`trace-${messageId}`}>
        <span className="inline-flex items-center gap-1.5">
          <Sparkles size={12} className="text-gold-400" />
          Reasoning trace · {stages.length} stages · {completed} completed
        </span>
        <ChevronDown size={13} className={cls('transition-transform', open && 'rotate-180')} />
      </button>
      {open && (
        <ol id={`trace-${messageId}`} className="mt-2 space-y-0 overflow-hidden rounded-lg border border-white/[0.06] bg-navy-950/50">
          {stages.map((s, i) => {
            const done = s.status === 'completed';
            const limited = s.status === 'limited';
            const skipped = s.status === 'skipped' || s.status === 'not-needed';
            return (
              <li key={s.key} className={cls('relative flex gap-2.5 px-3 py-2', i !== stages.length - 1 && 'border-b border-white/[0.04]')}>
                <div className="flex flex-col items-center">
                  <span className={cls('mt-0.5 flex h-4.5 w-4.5 shrink-0 items-center justify-center rounded-full border', done ? 'border-safe/40 bg-safe/15 text-safe' : limited ? 'border-warn/40 bg-warn/15 text-warn' : 'border-white/10 bg-white/[0.03] text-ink-500')} style={{ width: 18, height: 18 }}>
                    {stageIcon(s.status)}
                  </span>
                  {i !== stages.length - 1 && <span className="mt-1 w-px flex-1 bg-white/[0.07]" />}
                </div>
                <div className="min-w-0 flex-1 pb-0.5">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className={cls('text-[11.5px] font-medium', skipped ? 'text-ink-400' : 'text-ink-100')}>
                      {s.step}. {s.title}
                    </span>
                    <span className={cls('text-[9.5px] uppercase tracking-wider', done ? 'text-safe/80' : limited ? 'text-warn/80' : 'text-ink-500')}>{s.status.replace('-', ' ')}</span>
                  </div>
                  <p className="mt-0.5 text-[11px] leading-relaxed text-ink-400 break-anywhere">{s.detail}</p>
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </div>
  );
}

function groundingIcon(type: string) {
  if (type === 'knowledge') return <BookOpen size={11} />;
  if (type === 'artifact') return <Layers size={11} />;
  if (type === 'report') return <FileText size={11} />;
  if (type === 'dataset') return <Database size={11} />;
  return <Sparkles size={11} />;
}

function ResponseMeta({ msg, defaultTraceOpen }: { msg: ChatMessage; defaultTraceOpen: boolean }) {
  const r = msg.response as BrainResponse;
  const { sendChat, chatBusy } = useApp();
  return (
    <>
      <div className="mt-3 flex flex-wrap items-center gap-1.5 border-t border-white/[0.06] pt-2.5 text-[10.5px]">
        <span className="chip border-electric-400/25 bg-electric-500/[0.08] text-electric-300">{r.capability.name}</span>
        {r.modelConnected ? (
          <span className="chip border-gold-500/30 bg-gold-500/[0.08] text-gold-200" title={r.aiDisclosure}>
            <Sparkles size={10} /> Groq-assisted interpretation{r.interpretationProvider?.model ? ` · ${r.interpretationProvider.model}` : ''}
          </span>
        ) : (
          <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-gold-300" title={r.aiDisclosure}>
            <span className="h-1.5 w-1.5 rounded-full bg-gold-400" /> Deterministic core · no LLM call
          </span>
        )}
        {r.personality && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">style: {r.personality.label}</span>}
        {r.memory && r.memory.enabled === false && <span className="chip border-warn/30 bg-warn/10 text-[10px] text-[#ffc777]">session memory paused</span>}
        {r.toolsUsed.length > 0 ? (
          r.toolsUsed.map((t, i) => (
            <span key={i} className="chip border-safe/25 bg-safe/[0.07] text-safe" title={`${t.engine} — ${t.inputSummary} → ${t.outputSummary}`}>
              <Wrench size={10} /> {t.name} ran
            </span>
          ))
        ) : (
          <span className="chip border-white/10 bg-white/[0.02] text-ink-400">no analysis tool invoked</span>
        )}
        {r.artifactsUsed.length > 0 && <span className="chip border-white/10 bg-white/[0.02] text-ink-400">{r.artifactsUsed.length} artifact{r.artifactsUsed.length === 1 ? '' : 's'} used</span>}
      </div>
      {r.grounding.length > 0 && (
        <div className="mt-2 flex flex-wrap gap-1.5">
          {r.grounding.slice(0, 6).map((g, i) => (
            <span key={i} className="inline-flex max-w-full items-center gap-1 rounded-lg border border-white/[0.07] bg-white/[0.02] px-2 py-1 text-[10px] text-ink-300" title={g.detail || g.title || ''}>
              {groundingIcon(g.type)}
              <span className="truncate">{g.title || g.id || g.type}</span>
            </span>
          ))}
        </div>
      )}
      {r.confidenceNote && <p className="mt-2 text-[10.5px] italic leading-relaxed text-ink-400">{r.confidenceNote}</p>}
      <StageTrace stages={r.stages} defaultOpen={defaultTraceOpen} messageId={msg.id} />
      {r.followUps.length > 0 && (
        <div className="mt-3 flex flex-wrap gap-1.5">
          {r.followUps.map((f, i) => (
            <button key={i} type="button" disabled={chatBusy} onClick={() => sendChat(f)} className="rounded-lg border border-electric-400/25 bg-electric-500/[0.06] px-2.5 py-1.5 text-left text-[11px] font-medium text-electric-200 transition hover:border-electric-400/50 hover:bg-electric-500/[0.12] disabled:opacity-50">
              {f} →
            </button>
          ))}
        </div>
      )}
    </>
  );
}

function speakable(text: string): string {
  return text
    .replace(/```[\s\S]*?```/g, ' code block omitted. ')
    .replace(/[#>*`_|]/g, ' ')
    .replace(/\[(.*?)\]\([^)]*\)/g, '$1')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 1200);
}

interface Props {
  compact?: boolean;
  defaultTraceOpen?: boolean;
  showVoice?: boolean;
  className?: string;
}

export function ChatThread({ compact = false, defaultTraceOpen = false, showVoice = false, className }: Props) {
  const { chatMessages, chatBusy, sendChat, clearChat, audience, sessionId, interactionStyle } = useApp();
  const [input, setInput] = useState('');
  const [listening, setListening] = useState(false);
  const [speakReplies, setSpeakReplies] = useState(false);
  const [voiceNotice, setVoiceNotice] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const recRef = useRef<any>(null);
  const lastSpokenRef = useRef<string | null>(null);

  const SpeechRecognitionCtor = useMemo(() => {
    if (typeof window === 'undefined') return null;
    return (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition || null;
  }, []);
  const speechSynthesisAvailable = typeof window !== 'undefined' && 'speechSynthesis' in window;

  useEffect(() => {
    const el = scrollRef.current;
    if (el) el.scrollTo({ top: el.scrollHeight, behavior: 'smooth' });
  }, [chatMessages.length, chatBusy]);

  useEffect(() => {
    return () => {
      try {
        recRef.current?.stop?.();
      } catch {
        /* ignore */
      }
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel();
    };
  }, []);

  // Speak new NEXA replies when enabled
  useEffect(() => {
    if (!speakReplies || !speechSynthesisAvailable) return;
    const last = [...chatMessages].reverse().find((m) => m.role === 'nexa' && !m.pending);
    if (!last || lastSpokenRef.current === last.id) return;
    lastSpokenRef.current = last.id;
    try {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(speakable(last.content));
      u.lang = 'en-GB';
      u.rate = 1.02;
      window.speechSynthesis.speak(u);
    } catch {
      /* ignore */
    }
  }, [chatMessages, speakReplies, speechSynthesisAvailable]);

  const submit = useCallback(
    async (text?: string) => {
      const value = (text ?? input).trim();
      if (!value || chatBusy) return;
      setInput('');
      await sendChat(value);
    },
    [input, chatBusy, sendChat],
  );

  const toggleMic = () => {
    if (!showVoice) return;
    if (listening) {
      try {
        recRef.current?.stop?.();
      } catch {
        /* ignore */
      }
      setListening(false);
      return;
    }
    if (!SpeechRecognitionCtor) {
      setVoiceNotice('Voice input is not available in this browser. The browser SpeechRecognition API is required; you can still type below.');
      return;
    }
    try {
      const rec = new SpeechRecognitionCtor();
      rec.lang = 'en-GB';
      rec.interimResults = false;
      rec.continuous = false;
      rec.onresult = (e: any) => {
        const transcript = e?.results?.[0]?.[0]?.transcript;
        if (transcript) {
          setInput((prev) => (prev ? `${prev} ${transcript}` : transcript));
          setVoiceNotice('Transcribed by your browser. Review the text and press send — nothing is sent automatically.');
        }
      };
      rec.onerror = (e: any) => {
        setListening(false);
        setVoiceNotice(`Voice input error (${e?.error || 'unknown'}). Check microphone permission or type instead.`);
      };
      rec.onend = () => setListening(false);
      rec.start();
      recRef.current = rec;
      setListening(true);
      setVoiceNotice(null);
    } catch {
      setListening(false);
      setVoiceNotice('Could not start voice input. Your browser may require HTTPS or a different permission.');
    }
  };

  return (
    <div className={cls('flex min-h-0 flex-1 flex-col', className)}>
      {/* Messages */}
      <div ref={scrollRef} className={cls('min-h-0 flex-1 space-y-4 overflow-y-auto px-4 py-4 sm:px-5', compact && 'px-3.5 py-3.5')}>
        {chatMessages.length === 0 && (
          <div className="animate-fade-up">
            <div className="mb-3 flex items-center gap-2.5">
              <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-gold-500/30 bg-gold-500/[0.08] text-gold-300">
                <BrainCircuit size={18} />
              </div>
              <div>
                <div className="text-sm font-semibold text-white">Talk to NEXA</div>
                <div className="text-[11px] text-ink-400">One brain · real local tools · deterministic reasoning</div>
              </div>
            </div>
            <p className="text-[12.5px] leading-relaxed text-ink-300">
              Ask me to analyse code you paste, explain findings from this session, assess indicators, research a topic against the local knowledge base, or draft an incident report. I show the seven stages I follow and the evidence I used.
            </p>
            <div className="mt-3.5 flex flex-wrap gap-1.5">
              {SUGGESTIONS.slice(0, compact ? 4 : SUGGESTIONS.length).map((s) => (
                <button key={s.prompt} type="button" disabled={chatBusy} onClick={() => submit(s.prompt)} className="rounded-lg border border-white/10 bg-white/[0.03] px-2.5 py-1.5 text-left text-[11.5px] text-ink-200 transition hover:border-electric-400/40 hover:bg-electric-500/[0.08] hover:text-white disabled:opacity-50">
                  {s.label}
                </button>
              ))}
            </div>
            <div className="mt-4 rounded-lg border border-gold-500/20 bg-gold-500/[0.04] px-3 py-2 text-[11px] leading-relaxed text-ink-300">
              <span className="font-semibold text-gold-300">Honest by design:</span> the core uses no external LLM — routing, analysis, explanations and research are deterministic software over evidence from tools and the local knowledge base. I won't claim to have analysed something I haven't seen. When Groq is enabled, it is used only to interpret website-assessment evidence, with a local fallback and validated citations.
            </div>
          </div>
        )}

        {chatMessages.map((m) => {
          if (m.role === 'user') {
            return (
              <div key={m.id} className="flex justify-end">
                <div className="max-w-[88%] rounded-2xl rounded-br-md border border-gold-500/25 bg-gradient-to-br from-gold-500/[0.18] to-gold-500/[0.06] px-3.5 py-2.5 text-[13px] leading-relaxed text-ink-100">
                  <div className="whitespace-pre-wrap break-anywhere">{m.content}</div>
                </div>
              </div>
            );
          }
          if (m.pending) {
            return (
              <div key={m.id} className="flex gap-2.5">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-electric-400/30 bg-electric-500/10 text-electric-300">
                  <Spinner size={13} />
                </div>
                <div className="min-w-0 flex-1 rounded-2xl rounded-tl-md border border-electric-400/20 bg-navy-900/80 px-3.5 py-3">
                  <div className="flex items-center gap-2 text-[12px] font-medium text-ink-100">
                    Working through the NEXA brain
                    <span className="relative inline-flex h-1 w-20 overflow-hidden rounded-full bg-white/10">
                      <span className="absolute inset-y-0 w-1/2 animate-pulse rounded-full bg-electric-400" />
                    </span>
                  </div>
                  <div className="mt-2 grid gap-1 text-[11px] text-ink-400 sm:grid-cols-2">
                    {STAGE_LABELS.map((label, i) => (
                      <div key={label} className="flex items-center gap-1.5" style={{ animationDelay: `${i * 90}ms` }}>
                        <span className="h-1 w-1 rounded-full bg-electric-400/70" />
                        {i + 1}. {label}
                      </div>
                    ))}
                  </div>
                  <div className="mt-2 text-[10.5px] italic text-ink-500">No tool is reported as run until the result returns.</div>
                </div>
              </div>
            );
          }
          if (m.failed) {
            return (
              <div key={m.id} className="flex gap-2.5">
                <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-danger/35 bg-danger/10 text-danger">
                  <AlertTriangle size={13} />
                </div>
                <div className="min-w-0 flex-1 rounded-2xl rounded-tl-md border border-danger/25 bg-danger/[0.06] px-3.5 py-2.5 text-[12.5px] leading-relaxed text-ink-200">
                  {m.content}
                </div>
              </div>
            );
          }
          return (
            <div key={m.id} className="animate-fade-in flex gap-2.5">
              <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-gold-500/30 bg-gold-500/[0.08] text-gold-300">
                <BrainCircuit size={14} />
              </div>
              <div className="min-w-0 flex-1">
                <div className="rounded-2xl rounded-tl-md border border-white/[0.08] bg-navy-900/75 px-3.5 py-3 shadow-panel">
                  <Markdown content={m.content} />
                  {m.response && <ResponseMeta msg={m} defaultTraceOpen={defaultTraceOpen} />}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Input */}
      <div className="border-t border-white/[0.07] bg-navy-950/60 px-4 py-3 sm:px-5">
        {voiceNotice && (
          <div className="mb-2 flex items-start gap-2 rounded-lg border border-electric-400/20 bg-electric-500/[0.06] px-2.5 py-1.5 text-[11px] leading-snug text-ink-300">
            <Mic size={12} className="mt-0.5 shrink-0 text-electric-300" />
            <span className="flex-1">{voiceNotice}</span>
            <button type="button" onClick={() => setVoiceNotice(null)} className="text-ink-500 hover:text-white" aria-label="Dismiss voice notice">
              ×
            </button>
          </div>
        )}
        <form
          onSubmit={(e) => {
            e.preventDefault();
            submit();
          }}
          className="flex items-end gap-2"
        >
          <div className="relative min-w-0 flex-1">
            <textarea
              value={input}
              onChange={(e) => setInput(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
                  e.preventDefault();
                  submit();
                }
              }}
              rows={compact ? 2 : 2}
              maxLength={12000}
              placeholder={compact ? 'Ask NEXA…' : 'Ask NEXA to analyse, explain, research or report…'}
              className="input min-h-[46px] resize-none pr-3 leading-relaxed"
              aria-label="Message NEXA"
            />
          </div>
          {showVoice && (
            <>
              <button
                type="button"
                onClick={toggleMic}
                className={cls('btn h-[46px] w-[46px] shrink-0 rounded-xl border p-0', listening ? 'border-danger/50 bg-danger/15 text-danger' : 'border-white/10 bg-white/[0.03] text-ink-300 hover:border-electric-400/40 hover:text-white')}
                title={SpeechRecognitionCtor ? (listening ? 'Stop listening' : 'Voice input (browser speech recognition)') : 'Voice input unavailable in this browser'}
                aria-label="Voice input"
              >
                {listening ? <MicOff size={17} /> : <Mic size={17} />}
              </button>
              <button
                type="button"
                onClick={() => {
                  const next = !speakReplies;
                  setSpeakReplies(next);
                  if (!next && speechSynthesisAvailable) window.speechSynthesis.cancel();
                  setVoiceNotice(next && !speechSynthesisAvailable ? 'This browser does not expose speech synthesis, so spoken replies are unavailable.' : next ? 'Spoken replies enabled using your browser’s speech synthesis. The last reply will be read when it arrives.' : null);
                }}
                className={cls('btn hidden h-[46px] w-[46px] shrink-0 rounded-xl border p-0 sm:inline-flex', speakReplies ? 'border-gold-500/45 bg-gold-500/10 text-gold-300' : 'border-white/10 bg-white/[0.03] text-ink-300 hover:border-electric-400/40 hover:text-white')}
                title={speakReplies ? 'Spoken replies on' : 'Speak NEXA replies'}
                aria-label="Toggle spoken replies"
              >
                {speakReplies ? <Volume2 size={17} /> : <VolumeX size={17} />}
              </button>
            </>
          )}
          <button type="submit" disabled={!input.trim() || chatBusy} className="btn-primary h-[46px] w-[46px] shrink-0 rounded-xl p-0" aria-label="Send message" title="Send (Enter)">
            {chatBusy ? <Spinner size={16} /> : <ArrowUp size={18} />}
          </button>
        </form>
        <div className="mt-2 flex flex-wrap items-center justify-between gap-1.5 text-[10px] text-ink-500">
          <span className="inline-flex items-center gap-1.5">
            <span className="h-1 w-1 rounded-full bg-gold-400" />
            {audience === 'plain' ? 'Plain-language mode' : 'Technical mode'} · {interactionStyle} style · session {sessionId.slice(-6)} · deterministic core
          </span>
          {chatMessages.length > 0 && (
            <button type="button" onClick={clearChat} className="text-ink-500 transition hover:text-ink-200" title="Clear the transcript in this browser. Session artifacts and the persistent knowledge library are not deleted.">
              Clear transcript
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
