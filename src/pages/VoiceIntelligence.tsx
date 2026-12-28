import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import {
  AudioLines,
  BrainCircuit,
  CheckCircle2,
  ChevronDown,
  CircleSlash,
  Globe2,
  Info,
  Languages,
  MessageSquareText,
  Mic,
  MicOff,
  Play,
  RotateCcw,
  Send,
  Settings2,
  ShieldCheck,
  Sparkles,
  Square,
  UserRoundCog,
  Volume2,
  Waves,
} from 'lucide-react';
import { useApp } from '../lib/AppContext';
import type { BrainResponse, InteractionStyle } from '../lib/types';
import { Markdown } from '../components/Markdown';
import { Callout, EmptyState, Panel, SectionTitle, Spinner, cls } from '../components/ui';

interface VoiceSettings {
  voiceURI: string;
  locale: string;
  rate: number;
  pitch: number;
  autoSpeak: boolean;
  autoSend: boolean;
}

const VOICE_KEY = 'nexa-voice-settings';
const DEFAULT_SETTINGS: VoiceSettings = { voiceURI: '', locale: 'en-GB', rate: 1, pitch: 1, autoSpeak: true, autoSend: true };
const LOCALES = [
  { code: 'en-GB', label: 'English (UK)' },
  { code: 'en-US', label: 'English (US)' },
  { code: 'en-AU', label: 'English (Australia)' },
  { code: 'en-IN', label: 'English (India)' },
  { code: 'es-ES', label: 'Español (España)' },
  { code: 'fr-FR', label: 'Français (France)' },
  { code: 'de-DE', label: 'Deutsch (Deutschland)' },
  { code: 'hi-IN', label: 'हिन्दी (भारत)' },
  { code: 'ar-SA', label: 'العربية' },
  { code: 'zh-CN', label: '中文 (普通话)' },
];
const STYLES: { id: InteractionStyle; label: string }[] = [
  { id: 'balanced', label: 'Balanced' },
  { id: 'concise', label: 'Concise' },
  { id: 'mentor', label: 'Mentor' },
  { id: 'friendly', label: 'Friendly' },
  { id: 'formal', label: 'Formal' },
];
const QUICK_PHRASES = [
  'What can you do?',
  'Explain zero trust in simple terms',
  'How should a small team prepare for ransomware?',
  'What do you remember in this session?',
];

const PRINCIPLES = [
  'One consistent NEXA identity across voice, text and every workspace.',
  'Evidence first: distinguish observation, inference and uncertainty.',
  'Adapt technical depth and tone without changing the facts.',
  'Never bluff about analysis, tools or memory.',
  'Keep you in control of memory, privacy and consequential decisions.',
];

function loadSettings(): VoiceSettings {
  try {
    const raw = window.localStorage.getItem(VOICE_KEY);
    if (!raw) return DEFAULT_SETTINGS;
    const parsed = JSON.parse(raw);
    return {
      voiceURI: typeof parsed.voiceURI === 'string' ? parsed.voiceURI : '',
      locale: typeof parsed.locale === 'string' ? parsed.locale : 'en-GB',
      rate: typeof parsed.rate === 'number' ? Math.min(1.5, Math.max(0.6, parsed.rate)) : 1,
      pitch: typeof parsed.pitch === 'number' ? Math.min(1.5, Math.max(0.6, parsed.pitch)) : 1,
      autoSpeak: parsed.autoSpeak !== false,
      autoSend: parsed.autoSend !== false,
    };
  } catch {
    return DEFAULT_SETTINGS;
  }
}

function stripForSpeech(text: string): string {
  return String(text || '')
    .replace(/```[\s\S]*?```/g, ' Code block omitted. ')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/!\[[^\]]*\]\([^)]*\)/g, '')
    .replace(/\[([^\]]+)\]\([^)]*\)/g, '$1')
    .replace(/https?:\/\/\S+/g, ' link ')
    .replace(/[*#_>|~]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 1500);
}

function VoiceOrb({ listening, speaking, thinking, supported, onPress }: { listening: boolean; speaking: boolean; thinking: boolean; supported: boolean; onPress: () => void }) {
  const ringColor = listening ? 'border-danger/40' : speaking ? 'border-electric-400/40' : 'border-gold-500/30';
  return (
    <div className="relative mx-auto flex h-[270px] w-full max-w-[420px] items-center justify-center">
      <div className="pointer-events-none absolute inset-0 rounded-full bg-[radial-gradient(circle_at_center,rgba(46,139,255,0.18),transparent_62%)]" />
      <div className={cls('absolute h-[250px] w-[250px] rounded-full border transition-colors duration-500', ringColor)} />
      <div className={cls('absolute h-[200px] w-[200px] rounded-full border border-dashed', listening ? 'animate-spin-slow border-danger/35' : 'animate-spin-slow border-gold-500/25')} style={{ animationDuration: '18s' }} />
      <div className={cls('absolute h-[156px] w-[156px] rounded-full border', speaking ? 'animate-pulse border-electric-400/50 bg-electric-500/[0.08]' : 'border-white/10')} />
      {(listening || speaking || thinking) && (
        <>
          <span className={cls('absolute h-[200px] w-[200px] animate-ping rounded-full opacity-20', listening ? 'bg-danger' : 'bg-electric-400')} style={{ animationDuration: '2.4s' }} />
          <span className={cls('absolute h-[248px] w-[248px] animate-ping rounded-full opacity-10', listening ? 'bg-danger' : 'bg-gold-400')} style={{ animationDuration: '3.2s', animationDelay: '0.5s' }} />
        </>
      )}
      {/* sound bars */}
      <div className="absolute bottom-5 flex items-end gap-1.5">
        {[10, 18, 26, 34, 24, 30, 16, 22, 12].map((h, i) => (
          <span
            key={i}
            className={cls('w-1 rounded-full transition-all duration-300', listening ? 'bg-danger/80' : speaking ? 'bg-electric-400/80' : 'bg-ink-600/70')}
            style={{
              height: listening || speaking ? `${Math.max(6, (h * (speaking ? 0.9 : 1)))}px` : '6px',
              animation: listening || speaking ? `nexa-wave 0.9s ease-in-out ${i * 0.08}s infinite alternate` : 'none',
            }}
          />
        ))}
      </div>
      <button
        type="button"
        onClick={onPress}
        className={cls(
          'relative z-10 flex h-[112px] w-[112px] flex-col items-center justify-center gap-1.5 rounded-full border text-center shadow-[0_0_60px_-12px_rgba(46,139,255,0.6)] transition-all duration-300 focus-visible:outline-none',
          listening ? 'border-danger/60 bg-gradient-to-br from-danger/30 to-navy-900 hover:from-danger/40' : 'border-gold-500/45 bg-gradient-to-br from-gold-500/[0.22] via-navy-800 to-electric-500/[0.15] hover:border-gold-300/70',
          !supported && 'opacity-70',
        )}
        aria-label={listening ? 'Stop listening' : 'Start voice input'}
        title={supported ? (listening ? 'Stop listening' : 'Start voice input') : 'Browser speech recognition is not available'}
      >
        {thinking ? <Spinner size={26} className="text-electric-300" /> : listening ? <MicOff size={28} className="text-[#ff9aa3]" /> : <Mic size={28} className="text-gold-200" />}
        <span className="text-[10px] font-semibold uppercase tracking-[0.18em] text-ink-200">{thinking ? 'Thinking' : listening ? 'Listening' : speaking ? 'Speaking' : supported ? 'Tap to talk' : 'Voice N/A'}</span>
      </button>
    </div>
  );
}

export default function VoiceIntelligence() {
  const { chatMessages, chatBusy, sendChat, clearChat, audience, setAudience, interactionStyle, setInteractionStyle, toast } = useApp();
  const [settings, setSettings] = useState<VoiceSettings>(loadSettings);
  const [voices, setVoices] = useState<SpeechSynthesisVoice[]>([]);
  const [listening, setListening] = useState(false);
  const [speaking, setSpeaking] = useState(false);
  const [interim, setInterim] = useState('');
  const [notice, setNotice] = useState<string | null>(null);
  const [typed, setTyped] = useState('');
  const [openTraceId, setOpenTraceId] = useState<string | null>(null);
  const recRef = useRef<any>(null);
  const synthSupported = typeof window !== 'undefined' && 'speechSynthesis' in window;
  const recCtor = useMemo(() => {
    if (typeof window === 'undefined') return null;
    return (window as any).SpeechRecognition || (window as any).webkitSpeechRecognition || null;
  }, []);
  const recognitionSupported = Boolean(recCtor);

  const lastNexa = useMemo(() => [...chatMessages].reverse().find((m) => m.role === 'nexa' && !m.pending && !m.failed), [chatMessages]);
  const lastSpokenIdRef = useRef<string | null>(lastNexa?.id ?? null);

  useEffect(() => {
    try {
      window.localStorage.setItem(VOICE_KEY, JSON.stringify(settings));
    } catch {
      /* ignore */
    }
  }, [settings]);

  useEffect(() => {
    if (!synthSupported) return;
    const load = () => {
      try {
        setVoices(window.speechSynthesis.getVoices());
      } catch {
        /* ignore */
      }
    };
    load();
    window.speechSynthesis.addEventListener('voiceschanged', load);
    return () => window.speechSynthesis.removeEventListener('voiceschanged', load);
  }, [synthSupported]);

  useEffect(() => {
    return () => {
      try {
        recRef.current?.abort?.();
      } catch {
        /* ignore */
      }
      if (typeof window !== 'undefined' && 'speechSynthesis' in window) window.speechSynthesis.cancel();
    };
  }, []);

  const stopSpeaking = useCallback(() => {
    if (!synthSupported) return;
    window.speechSynthesis.cancel();
    setSpeaking(false);
  }, [synthSupported]);

  const speakText = useCallback(
    (text: string) => {
      if (!synthSupported) {
        setNotice('Speech synthesis is not available in this browser. Text replies still work normally.');
        return;
      }
      const clean = stripForSpeech(text);
      if (!clean) return;
      try {
        window.speechSynthesis.cancel();
        const utterance = new SpeechSynthesisUtterance(clean);
        const byUri = settings.voiceURI ? voices.find((v) => v.voiceURI === settings.voiceURI) : undefined;
        const langBase = settings.locale.split('-')[0].toLowerCase();
        const voice = byUri || voices.find((v) => v.lang?.toLowerCase() === settings.locale.toLowerCase()) || voices.find((v) => v.lang?.toLowerCase().startsWith(langBase));
        if (voice) {
          utterance.voice = voice;
          utterance.lang = voice.lang;
        } else {
          utterance.lang = settings.locale;
        }
        utterance.rate = settings.rate;
        utterance.pitch = settings.pitch;
        utterance.onstart = () => setSpeaking(true);
        utterance.onend = () => setSpeaking(false);
        utterance.onerror = () => setSpeaking(false);
        setSpeaking(true);
        window.speechSynthesis.speak(utterance);
      } catch {
        setSpeaking(false);
        setNotice('Could not start speech synthesis in this browser.');
      }
    },
    [settings, voices, synthSupported],
  );

  // Speak new NEXA replies when auto-speak is on; do not voice previous history on first load.
  useEffect(() => {
    if (!lastNexa) return;
    if (!settings.autoSpeak) {
      lastSpokenIdRef.current = lastNexa.id;
      return;
    }
    if (lastSpokenIdRef.current === lastNexa.id) return;
    lastSpokenIdRef.current = lastNexa.id;
    speakText(lastNexa.content);
  }, [lastNexa, settings.autoSpeak, speakText]);

  const toggleListening = useCallback(() => {
    if (listening) {
      try {
        recRef.current?.stop?.();
      } catch {
        /* ignore */
      }
      setListening(false);
      return;
    }
    if (!recCtor) {
      setNotice('Browser speech recognition is not available here. Try Chrome or Edge, or type below — conversation continuity and spoken replies still work where synthesis is supported.');
      return;
    }
    if (chatBusy) {
      toast('NEXA is still responding. Please wait a moment before speaking again.', 'info');
      return;
    }
    setNotice(null);
    setInterim('');
    stopSpeaking();
    try {
      const rec = new recCtor();
      rec.lang = settings.locale;
      rec.interimResults = true;
      rec.continuous = false;
      rec.maxAlternatives = 1;
      let finalText = '';
      rec.onstart = () => setListening(true);
      rec.onresult = (event: any) => {
        let interimText = '';
        for (let i = event.resultIndex; i < event.results.length; i++) {
          const result = event.results[i];
          if (result.isFinal) finalText += `${result[0].transcript} `;
          else interimText += result[0].transcript;
        }
        setInterim(interimText || finalText.trim());
      };
      rec.onerror = (event: any) => {
        setListening(false);
        const code = event?.error || 'unknown';
        if (code === 'not-allowed' || code === 'service-not-allowed') setNotice('Microphone permission was denied or unavailable. Allow microphone access in your browser, or type below.');
        else if (code === 'no-speech') setNotice('No speech was detected. Tap the microphone and try again.');
        else if (code === 'aborted') setNotice(null);
        else setNotice(`Speech recognition error (${code}). You can type your message instead.`);
      };
      rec.onend = () => {
        setListening(false);
        setInterim('');
        const text = finalText.trim();
        if (text) {
          if (settings.autoSend) {
            void sendChat(text);
          } else {
            setTyped(text);
            setNotice('Transcript captured. Review or edit it below, then press Send.');
          }
        }
      };
      recRef.current = rec;
      rec.start();
    } catch {
      setListening(false);
      setNotice('Could not start the microphone. Check browser permissions or type below.');
    }
  }, [listening, recCtor, chatBusy, settings.locale, settings.autoSend, sendChat, stopSpeaking, toast]);

  const submitTyped = (e?: React.FormEvent) => {
    e?.preventDefault();
    const text = typed.trim();
    if (!text || chatBusy) return;
    setTyped('');
    setNotice(null);
    void sendChat(text);
  };

  const update = (patch: Partial<VoiceSettings>) => setSettings((prev) => ({ ...prev, ...patch }));

  const voiceOptions = useMemo(() => {
    const base = settings.locale.split('-')[0].toLowerCase();
    return [...voices].sort((a, b) => {
      const aMatch = a.lang?.toLowerCase().startsWith(base) ? 0 : 1;
      const bMatch = b.lang?.toLowerCase().startsWith(base) ? 0 : 1;
      return aMatch - bMatch || (a.name || '').localeCompare(b.name || '');
    });
  }, [voices, settings.locale]);

  const supporting = (label: string, ok: boolean) => (
    <span className={cls('chip text-[10px]', ok ? 'border-safe/30 bg-safe/[0.07] text-safe' : 'border-white/10 bg-white/[0.03] text-ink-400')}>
      {ok ? <CheckCircle2 size={11} /> : <CircleSlash size={11} />} {label}: {ok ? 'available' : 'unavailable'}
    </span>
  );

  return (
    <div className="space-y-6">
      <style>{`@keyframes nexa-wave { from { transform: scaleY(0.35); opacity: 0.55; } to { transform: scaleY(1); opacity: 1; } }`}</style>
      <SectionTitle
        eyebrow="NEXA voice intelligence · one brain"
        title="Voice Intelligence"
        subtitle="Speak with the same NEXA intelligence that analyses code, runs research and remembers context. This console uses your browser's speech APIs for a real microphone-and-speech demonstration, then routes every utterance through the shared deterministic brain and session."
        right={
          <>
            <Link to="/human-interaction" className="btn-ghost btn-sm"><MessageSquareText size={13} /> Text interaction</Link>
            <Link to="/memory-identity" className="btn-ghost btn-sm"><BrainCircuit size={13} /> Memory controls</Link>
          </>
        }
      />

      <Callout tone="honesty" icon={<AudioLines size={15} />} title="What is real here — and what is future">
        <strong className="text-ink-100">Working today:</strong> microphone speech-to-text and spoken replies via your browser's <span className="font-mono text-[11px]">SpeechRecognition</span> / <span className="font-mono text-[11px]">speechSynthesis</span> APIs (when supported), voice/rate/pitch/locale settings, auto-speak, and conversation continuity through the shared NEXA session, memory, evidence and seven-stage brain. <strong className="text-ink-100">Not connected:</strong> no NEXA cloud voice service, custom voice model, wake-word detection, speaker identification or emotion inference. <strong className="text-ink-100">Future capability:</strong> changing the locale adjusts browser speech recognition/synthesis only — reasoning, knowledge and replies are currently English; full multilingual conversation and a multilingual voice identity are planned R&amp;D, not claims. Audio is processed by your browser and is not stored; transcripts are kept only according to your session-memory setting.
      </Callout>

      <div className="grid gap-5 xl:grid-cols-[minmax(0,1.42fr)_minmax(0,0.58fr)]">
        <div className="min-w-0 space-y-5">
          {/* Voice console */}
          <Panel className="relative overflow-hidden p-5 sm:p-6">
            <div className="pointer-events-none absolute inset-0 grid-bg opacity-30" />
            <div className="relative flex flex-wrap items-center justify-between gap-2">
              <div>
                <div className="label text-gold-400/90">Voice console</div>
                <div className="mt-0.5 text-[12px] text-ink-400">Same brain · same session · style: <span className="text-gold-300">{interactionStyle}</span> · audience: {audience === 'plain' ? 'plain language' : 'technical'}</div>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {supporting('Speech recognition', recognitionSupported)}
                {supporting('Speech synthesis', synthSupported)}
              </div>
            </div>

            <VoiceOrb listening={listening} speaking={speaking} thinking={chatBusy} supported={recognitionSupported} onPress={toggleListening} />

            <div className="text-center">
              <div className="min-h-[24px] text-[13.5px] font-medium text-ink-100">
                {listening ? (interim ? `“${interim}”` : 'Listening… speak naturally') : chatBusy ? 'NEXA is thinking through the seven stages…' : speaking ? 'Speaking the reply…' : 'Tap the orb or use a quick phrase'}
              </div>
              <div className="mt-1 text-[11px] text-ink-500">
                {listening ? 'Speak your question. Recognition stops when you pause.' : settings.autoSend ? 'Final transcript is sent automatically to the shared brain.' : 'Final transcript is placed in the text box for review before sending.'}
              </div>
              <div className="mt-3 flex flex-wrap items-center justify-center gap-2">
                <button type="button" onClick={toggleListening} className={cls('btn btn-sm', listening ? 'btn-danger' : 'btn-gold')}>
                  {listening ? <Square size={13} /> : <Mic size={14} />} {listening ? 'Stop listening' : 'Start listening'}
                </button>
                {speaking && (
                  <button type="button" onClick={stopSpeaking} className="btn-ghost btn-sm">
                    <Square size={12} /> Stop speaking
                  </button>
                )}
                <button type="button" onClick={() => lastNexa && speakText(lastNexa.content)} disabled={!lastNexa || !synthSupported} className="btn-ghost btn-sm" title="Speak the most recent NEXA reply again">
                  <Volume2 size={13} /> Replay last reply
                </button>
              </div>
              {notice && (
                <div className="mx-auto mt-3 max-w-xl rounded-lg border border-electric-400/25 bg-electric-500/[0.06] px-3 py-2 text-left text-[11.5px] leading-snug text-ink-300">
                  {notice}
                </div>
              )}
            </div>

            <div className="mt-5 border-t border-white/[0.06] pt-4">
              <div className="label mb-2 text-center">Conversational quick phrases — no microphone required</div>
              <div className="flex flex-wrap justify-center gap-1.5">
                {QUICK_PHRASES.map((p) => (
                  <button key={p} type="button" disabled={chatBusy} onClick={() => void sendChat(p)} className="rounded-lg border border-white/10 bg-white/[0.025] px-2.5 py-1.5 text-[11.5px] text-ink-200 transition hover:border-gold-500/35 hover:text-white disabled:opacity-50">
                    {p}
                  </button>
                ))}
              </div>
              <form onSubmit={submitTyped} className="mx-auto mt-3 flex max-w-2xl gap-2">
                <input
                  className="input"
                  value={typed}
                  onChange={(e) => setTyped(e.target.value)}
                  placeholder={listening ? 'Listening… final words will appear here if auto-send is off' : 'Or type to the same voice/chat session…'}
                  aria-label="Type a message to NEXA voice session"
                  maxLength={4000}
                />
                <button type="submit" disabled={!typed.trim() || chatBusy} className="btn-primary shrink-0 !px-3.5" aria-label="Send typed message">
                  {chatBusy ? <Spinner size={15} /> : <Send size={15} />}
                </button>
              </form>
              <p className="mt-2 text-center text-[10.5px] text-ink-500">This is the same conversation as Ask NEXA and Human Interaction — voice, text and every workspace share one session memory.</p>
            </div>
          </Panel>

          {/* Conversation */}
          <Panel className="overflow-hidden">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] px-4 py-3 sm:px-5">
              <div>
                <div className="label text-gold-400/90">Conversation continuity</div>
                <div className="mt-0.5 text-[12.5px] font-semibold text-white">Shared transcript &amp; context</div>
              </div>
              <div className="flex items-center gap-2">
                <span className="chip border-white/10 bg-white/[0.03] text-[10px] text-ink-400">{chatMessages.length} message{chatMessages.length === 1 ? '' : 's'}</span>
                {chatMessages.length > 0 && (
                  <button type="button" onClick={clearChat} className="btn-subtle btn-sm" title="Clear the visible transcript in this browser. Session memory is managed separately in Memory & Identity.">
                    Clear transcript
                  </button>
                )}
              </div>
            </div>
            <div className="max-h-[470px] space-y-3 overflow-y-auto p-4 sm:p-5">
              {chatMessages.length === 0 && (
                <EmptyState icon={<Waves size={20} />} title="Your voice conversation will appear here" text="Tap the orb and ask NEXA something — for example “Explain zero trust in simple terms” — or choose a quick phrase. The same reply appears in Ask NEXA and Human Interaction, and NEXA can refer back to it in later turns." />
              )}
              {chatMessages.slice(-12).map((m) => {
                if (m.role === 'user') {
                  return (
                    <div key={m.id} className="flex justify-end">
                      <div className="flex max-w-[88%] items-end gap-2">
                        <span className="mb-1 hidden text-[9.5px] uppercase tracking-wider text-ink-500 sm:inline">You</span>
                        <div className="rounded-2xl rounded-br-md border border-gold-500/25 bg-gradient-to-br from-gold-500/[0.16] to-gold-500/[0.05] px-3.5 py-2.5 text-[13px] leading-relaxed text-ink-100 break-anywhere">{m.content}</div>
                      </div>
                    </div>
                  );
                }
                if (m.pending) {
                  return (
                    <div key={m.id} className="flex items-start gap-2.5">
                      <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-electric-400/30 bg-electric-500/10 text-electric-300"><Spinner size={13} /></div>
                      <div className="rounded-2xl rounded-tl-md border border-electric-400/20 bg-navy-900/80 px-3.5 py-2.5 text-[12px] text-ink-200">NEXA is reasoning through the request…</div>
                    </div>
                  );
                }
                const r = m.response as BrainResponse | undefined;
                return (
                  <div key={m.id} className="flex items-start gap-2.5">
                    <div className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-lg border border-gold-500/30 bg-gold-500/[0.08] text-gold-300"><BrainCircuit size={14} /></div>
                    <div className="min-w-0 flex-1 rounded-2xl rounded-tl-md border border-white/[0.08] bg-navy-900/75 px-3.5 py-3">
                      <Markdown content={m.content} />
                      {r && (
                        <div className="mt-3 border-t border-white/[0.06] pt-2.5">
                          <div className="flex flex-wrap items-center gap-1.5 text-[10px]">
                            <span className="chip border-electric-400/25 bg-electric-500/[0.08] text-electric-300">{r.capability.name}</span>
                            <span className="chip border-gold-500/25 bg-gold-500/[0.06] text-gold-300">Deterministic · no LLM</span>
                            {r.personality && <span className="chip border-white/10 bg-white/[0.03] text-ink-300">style: {r.personality.label}</span>}
                            {r.toolsUsed.length > 0 && <span className="chip border-safe/25 bg-safe/[0.07] text-safe">{r.toolsUsed.length} tool{r.toolsUsed.length === 1 ? '' : 's'} ran</span>}
                            {r.followUps.length > 0 && r.followUps.slice(0, 2).map((f) => (
                              <button key={f} type="button" disabled={chatBusy} onClick={() => void sendChat(f)} className="chip border-white/10 bg-white/[0.03] text-ink-300 transition hover:border-gold-500/35 hover:text-white disabled:opacity-50">{f} →</button>
                            ))}
                          </div>
                          <button type="button" onClick={() => setOpenTraceId(openTraceId === m.id ? null : m.id)} className="mt-2 inline-flex items-center gap-1.5 text-[11px] font-medium text-electric-300 hover:text-electric-200">
                            <ChevronDown size={12} className={cls('transition-transform', openTraceId === m.id && 'rotate-180')} /> {openTraceId === m.id ? 'Hide' : 'View'} seven-stage reasoning trace
                          </button>
                          {openTraceId === m.id && (
                            <ol className="mt-2 space-y-0 overflow-hidden rounded-lg border border-white/[0.06] bg-navy-950/50">
                              {r.stages.map((st) => (
                                <li key={st.key} className="flex gap-2.5 border-b border-white/[0.04] px-3 py-2 last:border-0">
                                  <span className="mt-0.5 font-mono text-[10px] text-gold-400/80">{st.step}</span>
                                  <div className="min-w-0 flex-1">
                                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-medium text-ink-100">{st.title}<span className="text-[9px] uppercase tracking-wider text-ink-500">{st.status.replace('-', ' ')}</span></div>
                                    <div className="mt-0.5 text-[10.5px] leading-snug text-ink-400 break-anywhere">{st.detail}</div>
                                  </div>
                                </li>
                              ))}
                            </ol>
                          )}
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </Panel>
        </div>

        {/* Sidebar */}
        <div className="space-y-4">
          <Panel className="p-4 sm:p-5">
            <div className="mb-3 flex items-center justify-between gap-2">
              <div>
                <div className="label text-gold-400/90">Voice personality &amp; settings</div>
                <div className="mt-0.5 text-[12px] text-ink-400">Saved in this browser. Applied to speech and style.</div>
              </div>
              <Settings2 size={16} className="text-ink-500" />
            </div>

            <label className="mb-3 block">
              <span className="label mb-1 flex items-center gap-1.5"><AudioLines size={11} /> Browser voice</span>
              <select className="input text-[12px]" value={settings.voiceURI} onChange={(e) => update({ voiceURI: e.target.value })} disabled={!synthSupported}>
                <option value="">Automatic voice for locale</option>
                {voiceOptions.map((v) => (
                  <option key={v.voiceURI} value={v.voiceURI}>{v.name} ({v.lang}){v.localService ? '' : ' · network'}</option>
                ))}
              </select>
              <span className="mt-1 block text-[10.5px] leading-snug text-ink-500">{synthSupported ? (voices.length ? `${voices.length} browser voice(s) reported by your system. Availability and quality depend on OS/browser.` : 'No system voices listed yet — your browser will use its default voice; try the Test voice button.') : 'Speech synthesis is unavailable in this browser.'}</span>
            </label>

            <label className="mb-3 block">
              <span className="label mb-1 flex items-center gap-1.5"><Globe2 size={11} /> Speech locale</span>
              <select className="input text-[12px]" value={settings.locale} onChange={(e) => update({ locale: e.target.value, voiceURI: '' })}>
                {LOCALES.map((l) => <option key={l.code} value={l.code}>{l.label} ({l.code})</option>)}
              </select>
              <span className="mt-1 block text-[10.5px] leading-snug text-ink-500">Sets the browser recognition and synthesis locale. Reasoning and replies remain English today — full multilingual conversation is a labelled future capability.</span>
            </label>

            <div className="mb-3 grid gap-3 sm:grid-cols-2">
              <label className="block">
                <span className="label mb-1 flex items-center justify-between">Rate <span className="font-mono text-[10px] text-ink-300">{settings.rate.toFixed(2)}×</span></span>
                <input type="range" min="0.7" max="1.4" step="0.05" value={settings.rate} onChange={(e) => update({ rate: Number(e.target.value) })} className="w-full accent-gold-500" />
              </label>
              <label className="block">
                <span className="label mb-1 flex items-center justify-between">Pitch <span className="font-mono text-[10px] text-ink-300">{settings.pitch.toFixed(2)}</span></span>
                <input type="range" min="0.7" max="1.4" step="0.05" value={settings.pitch} onChange={(e) => update({ pitch: Number(e.target.value) })} className="w-full accent-gold-500" />
              </label>
            </div>

            <div className="mb-3 space-y-2">
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                <input type="checkbox" checked={settings.autoSpeak} onChange={(e) => { update({ autoSpeak: e.target.checked }); if (!e.target.checked) stopSpeaking(); }} className="mt-0.5 h-3.5 w-3.5 accent-gold-500" />
                <span><span className="flex items-center gap-1.5 text-[12px] font-medium text-ink-100"><Volume2 size={12} className="text-electric-300" /> Speak replies automatically</span><span className="mt-0.5 block text-[10.5px] leading-snug text-ink-400">Read new NEXA replies aloud through browser speech synthesis. You can stop at any time.</span></span>
              </label>
              <label className="flex cursor-pointer items-start gap-2.5 rounded-xl border border-white/[0.06] bg-white/[0.02] px-3 py-2.5">
                <input type="checkbox" checked={settings.autoSend} onChange={(e) => update({ autoSend: e.target.checked })} className="mt-0.5 h-3.5 w-3.5 accent-gold-500" />
                <span><span className="flex items-center gap-1.5 text-[12px] font-medium text-ink-100"><Send size={12} className="text-electric-300" /> Send final transcript automatically</span><span className="mt-0.5 block text-[10.5px] leading-snug text-ink-400">When off, recognised speech is placed in the text box for you to review and edit before sending.</span></span>
              </label>
            </div>

            <div className="mb-3">
              <span className="label mb-1.5 block">Communication style</span>
              <div className="flex flex-wrap gap-1.5">
                {STYLES.map((st) => (
                  <button key={st.id} type="button" onClick={() => setInteractionStyle(st.id)} className={cls('chip transition', interactionStyle === st.id ? 'border-gold-500/50 bg-gold-500/[0.12] text-gold-200' : 'border-white/10 bg-white/[0.02] text-ink-400 hover:text-ink-100')}>{st.label}</button>
                ))}
              </div>
              <span className="mt-1 block text-[10.5px] leading-snug text-ink-500">Style changes tone, sign-off and follow-up suggestions only. Evidence and findings do not change.</span>
            </div>

            <div className="mb-3">
              <span className="label mb-1.5 block">Audience depth</span>
              <div className="flex rounded-xl border border-white/[0.08] bg-navy-900/70 p-1">
                {(['technical', 'plain'] as const).map((a) => (
                  <button key={a} type="button" onClick={() => setAudience(a)} className={cls('flex-1 rounded-lg px-2.5 py-1.5 text-[11.5px] font-medium transition', audience === a ? 'bg-electric-500/20 text-white shadow-[inset_0_0_0_1px_rgba(86,180,255,0.25)]' : 'text-ink-400 hover:text-ink-100')}>
                    {a === 'technical' ? 'Technical' : 'Plain language'}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex flex-wrap gap-2">
              <button type="button" onClick={() => speakText('Hello. I am NEXA, a unified intelligence prototype. This voice is generated by your browser from the same deterministic brain that analyses evidence and answers questions. Future versions could add a dedicated multilingual voice identity.')} className="btn-ghost btn-sm"><Play size={13} /> Test voice</button>
              <button type="button" onClick={() => { setSettings(DEFAULT_SETTINGS); stopSpeaking(); setNotice('Voice settings reset to defaults in this browser.'); }} className="btn-subtle btn-sm"><RotateCcw size={13} /> Reset</button>
            </div>
            <p className="mt-2 text-[10px] leading-snug text-ink-500">Voice preferences are stored locally in this browser. They are not uploaded and do not change NEXA's evidence or reasoning.</p>
          </Panel>

          <Panel className="p-4 sm:p-5">
            <div className="mb-2.5 flex items-center justify-between gap-2">
              <div className="label text-gold-400/90">NEXA voice identity</div>
              <UserRoundCog size={16} className="text-ink-500" />
            </div>
            <p className="text-[12px] leading-relaxed text-ink-300">
              One coherent NEXA personality across voice and text: calm, precise, respectful and honest about uncertainty. Voice does not create a second persona — the same principles, evidence rules and seven-stage trace apply.
            </p>
            <ul className="mt-3 space-y-1.5">
              {PRINCIPLES.map((p) => (
                <li key={p} className="flex items-start gap-2 text-[11px] leading-relaxed text-ink-400"><CheckCircle2 size={12} className="mt-0.5 shrink-0 text-gold-400" />{p}</li>
              ))}
            </ul>
            <Callout tone="honesty" className="mt-3" icon={<Info size={13} />}>
              No synthetic human-like voice, accent impersonation, emotional state or consciousness is claimed. The browser may choose a system voice of any gender/accent for the selected locale.
            </Callout>
          </Panel>

          <Panel className="p-4">
            <div className="mb-2 flex items-center justify-between gap-2">
              <div className="label text-gold-400/90">Continuity &amp; privacy</div>
              <ShieldCheck size={15} className="text-safe" />
            </div>
            <ul className="space-y-1.5 text-[11px] leading-relaxed text-ink-400">
              <li className="flex items-start gap-2"><Mic size={12} className="mt-0.5 shrink-0 text-electric-300" /> Microphone audio is handled by your browser; NEXA's backend receives only the transcript text when sent.</li>
              <li className="flex items-start gap-2"><Languages size={12} className="mt-0.5 shrink-0 text-electric-300" /> Multilingual conversation is a planned capability. Locale selection changes browser speech only.</li>
              <li className="flex items-start gap-2"><BrainCircuit size={12} className="mt-0.5 shrink-0 text-electric-300" /> Spoken and typed turns use the same conversation memory. Pause or delete it in <Link to="/memory-identity" className="text-electric-300 underline decoration-electric-500/40 underline-offset-2">Memory &amp; Identity</Link>.</li>
            </ul>
          </Panel>
        </div>
      </div>
    </div>
  );
}
