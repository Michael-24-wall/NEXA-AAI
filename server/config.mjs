import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
export const PROJECT_ROOT = path.resolve(HERE, '..');
export const DEFAULT_ENV_PATH = path.join(PROJECT_ROOT, '.env');
export const DEFAULT_GROQ_BASE_URL = 'https://api.groq.com/openai/v1';

function stripInlineComment(raw) {
  // Support unquoted values followed by " # comment" without stripping '#' inside quoted values.
  const value = raw.trim();
  if (!value) return '';
  const quote = value[0];
  if (quote === '"' || quote === "'") {
    const end = value.lastIndexOf(quote);
    return end > 0 ? value.slice(1, end) : value.slice(1);
  }
  const hash = value.indexOf(' #');
  return (hash >= 0 ? value.slice(0, hash) : value).trim();
}

export function parseEnvContent(content = '') {
  const out = {};
  for (const rawLine of String(content).split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const body = line.startsWith('export ') ? line.slice(7).trim() : line;
    const eq = body.indexOf('=');
    if (eq <= 0) continue;
    const key = body.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    out[key] = stripInlineComment(body.slice(eq + 1));
  }
  return out;
}

/**
 * Load variables from the single existing project .env file into process.env.
 * Existing environment variables are preserved unless override=true is explicitly passed.
 * Never logs values.
 */
export function loadEnv({ envPath = DEFAULT_ENV_PATH, target = process.env, override = false } = {}) {
  if (!fs.existsSync(envPath)) return { present: false, path: envPath, keys: [] };
  let content = '';
  try {
    content = fs.readFileSync(envPath, 'utf8');
  } catch {
    return { present: true, path: envPath, keys: [], error: 'unreadable' };
  }
  const parsed = parseEnvContent(content);
  const keys = Object.keys(parsed);
  for (const [k, v] of Object.entries(parsed)) {
    if (override || target[k] === undefined || target[k] === '') target[k] = v;
  }
  return { present: true, path: envPath, keys };
}

export const envLoadResult = loadEnv();

function intInRange(raw, fallback, min, max) {
  const n = Number(raw);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function boolFlag(raw, fallback = false) {
  if (raw === undefined || raw === null || raw === '') return fallback;
  return /^(?:1|true|yes|on)$/i.test(String(raw).trim());
}

function parsePortList(raw) {
  if (!raw) return null;
  const ports = String(raw)
    .split(',')
    .map((p) => Number(p.trim()))
    .filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535);
  return ports.length ? ports : null;
}

/**
 * Build an immutable-by-convention configuration object from environment values.
 * The API key is kept server-side only and must never be serialised to clients.
 */
export function buildConfig(env = process.env) {
  const apiKey = String(env.GROQ_API_KEY || '').trim();
  const model = String(env.GROQ_MODEL || '').trim();
  const groqEnabledFlag = boolFlag(env.NEXA_GROQ_ENABLED, false);
  const groqBaseUrl = String(env.GROQ_BASE_URL || DEFAULT_GROQ_BASE_URL).replace(/\/+$/, '');
  const labMode = boolFlag(env.NEXA_WEBSITE_LAB_LOCAL_MODE, false);
  const labHttpPort = intInRange(env.WEBSITE_LAB_HTTP_PORT, 8899, 1024, 65535);
  const labHttpsPort = intInRange(env.WEBSITE_LAB_HTTPS_PORT, 8898, 1024, 65535);
  return {
    envFile: envLoadResult.present ? envLoadResult.path : null,
    groq: {
      enabled: groqEnabledFlag,
      apiKey,
      configured: Boolean(apiKey && model),
      model: model || null,
      whisperSize: String(env.WHISPER_SIZE || '').trim() || null,
      baseUrl: groqBaseUrl,
      timeoutMs: intInRange(env.GROQ_TIMEOUT_MS, 20000, 1500, 90000),
      maxOutputTokens: intInRange(env.GROQ_MAX_OUTPUT_TOKENS, 1600, 200, 8000),
    },
    websiteLab: {
      labMode,
      allowedLabPorts: parsePortList(env.NEXA_WEBSITE_LAB_PORTS),
      labHttpPort,
      labHttpsPort,
      maxRedirects: 5,
      maxResponseBytes: 512 * 1024,
      requestTimeoutMs: 10000,
      scanTimeoutMs: 45000,
      minRequestIntervalMs: 180,
      maxConcurrentPerSession: 1,
      maxAssessmentsPerWindow: 12,
      rateWindowMs: 10 * 60 * 1000,
      maxExposureProbes: 7,
      osvLive: boolFlag(env.NEXA_WEBSITE_LAB_LIVE_OSV, false),
      osvUrl: 'https://api.osv.dev/v1/query',
    },
  };
}

export function getConfig(env = process.env) {
  return buildConfig(env);
}

/** Safe-to-return metadata for the UI. Never includes credentials. */
export function getPublicConfig(config = getConfig()) {
  const g = config.groq;
  const w = config.websiteLab;
  const groqReady = Boolean(g.enabled && g.configured);
  return {
    envFilePresent: Boolean(envLoadResult.present),
    groq: {
      enabled: Boolean(g.enabled),
      configured: Boolean(g.configured),
      ready: groqReady,
      model: g.model || null,
      whisperSize: g.whisperSize || null,
      status: !g.enabled
        ? 'disabled'
        : !g.configured
          ? 'enabled-missing-configuration'
          : 'enabled',
      note: !g.enabled
        ? 'Groq is disabled by NEXA_GROQ_ENABLED. NEXA uses deterministic local interpretation; all scanner checks run independently.'
        : !g.configured
          ? 'Groq is enabled but GROQ_API_KEY or GROQ_MODEL is missing. NEXA falls back to local deterministic interpretation.'
          : 'Groq is enabled for evidence-grounded interpretation. The API key is read from the server-side environment and never sent to the browser.',
    },
    websiteLab: {
      labMode: Boolean(w.labMode),
      labExamples: w.labMode
        ? [
            { label: 'Vulnerable local lab — HTTP', url: `http://127.0.0.1:${w.labHttpPort}/`, kind: 'http' },
            { label: 'Vulnerable local lab — HTTPS', url: `https://127.0.0.1:${w.labHttpsPort}/`, kind: 'https' },
          ]
        : [],
      note: w.labMode
        ? 'Controlled local laboratory mode is enabled. Only loopback targets (127.0.0.1 / localhost / ::1) are permitted; public targets remain available only through the public-target guard.'
        : 'Public targets only: DNS is resolved and pinned, private/loopback/link-local/metadata addresses are blocked. Local lab mode is disabled unless the server is explicitly started with NEXA_WEBSITE_LAB_LOCAL_MODE=true.',
    },
    voice: {
      mode: 'browser-speech',
      browserSpeech: true,
      whisperConnected: false,
      whisperSize: g.whisperSize || null,
      note: g.whisperSize
        ? `WHISPER_SIZE=${g.whisperSize} is preserved from .env for future server-side transcription. This build uses the existing browser voice console; no Whisper service is connected.`
        : 'This build uses the existing browser voice console; no server-side Whisper service is connected.',
    },
  };
}
