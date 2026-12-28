import React, { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { api, getSessionId } from './api';
import type { Audience, BrainResponse, ChatMessage, InteractionStyle } from './types';

interface ToastItem {
  id: string;
  message: string;
  tone: 'info' | 'success' | 'error';
}

interface AppContextValue {
  sessionId: string;
  audience: Audience;
  setAudience: (a: Audience) => void;
  interactionStyle: InteractionStyle;
  setInteractionStyle: (s: InteractionStyle) => void;
  chatMessages: ChatMessage[];
  chatBusy: boolean;
  sendChat: (message: string, opts?: { audience?: Audience }) => Promise<BrainResponse | null>;
  askNexa: (message: string, opts?: { audience?: Audience }) => Promise<BrainResponse | null>;
  clearChat: () => void;
  chatOpen: boolean;
  setChatOpen: (v: boolean) => void;
  dataVersion: number;
  bumpData: () => void;
  toasts: ToastItem[];
  toast: (message: string, tone?: ToastItem['tone']) => void;
  dismissToast: (id: string) => void;
}

const AppContext = createContext<AppContextValue | null>(null);

const CHAT_KEY = 'nexa-chat-messages-v1';
const AUDIENCE_KEY = 'nexa-audience';
const STYLE_KEY = 'nexa-interaction-style';
const STYLE_LABELS: Record<InteractionStyle, string> = { balanced: 'Balanced', concise: 'Concise', mentor: 'Mentor', friendly: 'Friendly', formal: 'Formal' };
const STYLES: InteractionStyle[] = ['balanced', 'concise', 'mentor', 'friendly', 'formal'];

function loadStoredMessages(): ChatMessage[] {
  try {
    const raw = window.localStorage.getItem(CHAT_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((m) => m && (m.role === 'user' || m.role === 'nexa')).slice(-24);
  } catch {
    return [];
  }
}

export function AppProvider({ children }: { children: React.ReactNode }) {
  const sessionId = useRef(getSessionId()).current;
  const [audience, setAudienceState] = useState<Audience>(() => {
    try {
      return window.localStorage.getItem(AUDIENCE_KEY) === 'plain' ? 'plain' : 'technical';
    } catch {
      return 'technical';
    }
  });
  const [interactionStyle, setInteractionStyleState] = useState<InteractionStyle>(() => {
    try {
      const v = window.localStorage.getItem(STYLE_KEY) as InteractionStyle | null;
      return v && STYLES.includes(v) ? v : 'balanced';
    } catch {
      return 'balanced';
    }
  });
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>(loadStoredMessages);
  const [chatBusy, setChatBusy] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const [dataVersion, setDataVersion] = useState(0);
  const [toasts, setToasts] = useState<ToastItem[]>([]);
  const busyRef = useRef(false);
  const messagesRef = useRef(chatMessages);
  messagesRef.current = chatMessages;

  useEffect(() => {
    try {
      window.localStorage.setItem(CHAT_KEY, JSON.stringify(chatMessages.slice(-24)));
    } catch {
      /* storage unavailable */
    }
  }, [chatMessages]);

  const setAudience = useCallback((a: Audience) => {
    setAudienceState(a);
    try {
      window.localStorage.setItem(AUDIENCE_KEY, a);
    } catch {
      /* ignore */
    }
  }, []);

  const setInteractionStyle = useCallback((style: InteractionStyle) => {
    const safe = STYLES.includes(style) ? style : 'balanced';
    setInteractionStyleState(safe);
    try {
      window.localStorage.setItem(STYLE_KEY, safe);
    } catch {
      /* ignore */
    }
    api.post('/api/memory/settings', { interactionStyle: safe }).catch(() => undefined);
  }, []);

  const dismissToast = useCallback((id: string) => {
    setToasts((prev) => prev.filter((t) => t.id !== id));
  }, []);

  const toast = useCallback(
    (message: string, tone: ToastItem['tone'] = 'info') => {
      const id = `t-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`;
      setToasts((prev) => [...prev.slice(-3), { id, message, tone }]);
      window.setTimeout(() => dismissToast(id), 4200);
    },
    [dismissToast],
  );

  const bumpData = useCallback(() => setDataVersion((v) => v + 1), []);

  const clearChat = useCallback(() => {
    setChatMessages([]);
    try {
      window.localStorage.removeItem(CHAT_KEY);
    } catch {
      /* ignore */
    }
  }, []);

  const sendChat = useCallback(
    async (message: string, opts?: { audience?: Audience }): Promise<BrainResponse | null> => {
      const text = message.trim();
      if (!text || busyRef.current) return null;
      busyRef.current = true;
      setChatBusy(true);
      const userMsg: ChatMessage = {
        id: `u-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
        role: 'user',
        content: text,
        timestamp: new Date().toISOString(),
      };
      const pendingId = `p-${Date.now()}`;
      const pendingMsg: ChatMessage = { id: pendingId, role: 'nexa', content: '', timestamp: new Date().toISOString(), pending: true };
      setChatMessages((prev) => [...prev.slice(-30), userMsg, pendingMsg]);
      try {
        const response = await api.post<BrainResponse>('/api/brain/chat', { message: text, audience: opts?.audience ?? audience, style: interactionStyle, sessionId });
        const nexaMsg: ChatMessage = {
          id: response.messageId || `n-${Date.now()}`,
          role: 'nexa',
          content: response.reply,
          timestamp: response.timestamp,
          response,
        };
        setChatMessages((prev) => [...prev.filter((m) => m.id !== pendingId), nexaMsg]);
        setDataVersion((v) => v + 1);
        return response;
      } catch (err: any) {
        const failedMsg: ChatMessage = {
          id: pendingId,
          role: 'nexa',
          content: `I couldn't complete that request: ${err?.message || 'unknown error'}. No analysis was run. Check that the local backend is running and try again.`,
          timestamp: new Date().toISOString(),
          failed: true,
        };
        setChatMessages((prev) => prev.map((m) => (m.id === pendingId ? failedMsg : m)));
        return null;
      } finally {
        busyRef.current = false;
        setChatBusy(false);
      }
    },
    [audience, interactionStyle, sessionId],
  );

  const askNexa = useCallback(
    async (message: string, opts?: { audience?: Audience }) => {
      setChatOpen(true);
      return sendChat(message, opts);
    },
    [sendChat],
  );

  const value: AppContextValue = {
    sessionId,
    audience,
    setAudience,
    interactionStyle,
    setInteractionStyle,
    chatMessages,
    chatBusy,
    sendChat,
    askNexa,
    clearChat,
    chatOpen,
    setChatOpen,
    dataVersion,
    bumpData,
    toasts,
    toast,
    dismissToast,
  };

  return <AppContext.Provider value={value}>{children}</AppContext.Provider>;
}

export function useApp(): AppContextValue {
  const ctx = useContext(AppContext);
  if (!ctx) throw new Error('useApp must be used inside AppProvider');
  return ctx;
}
