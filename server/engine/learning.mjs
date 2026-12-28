import crypto from 'node:crypto';
import { tokenize } from './textSearch.mjs';

export const LEARNING_ENGINE_INFO = {
  name: 'NEXA document learning workflow',
  kind: 'Deterministic document ingestion, lexical analysis and local retrieval',
  description:
    'Accepts documents you explicitly confirm you are authorised to process, extracts plain text, computes a SHA-256 fingerprint, splits it into sections, calculates word/term statistics, produces an extractive summary and stores the result in the local searchable knowledge base.',
  limitations: [
    'NEXA is not training or fine-tuning a neural model. "Learning" here means deterministic ingestion and retrieval from your approved documents.',
    'Only plain-text, Markdown, JSON, CSV, log, HTML (tags stripped) and similar text formats are supported. PDFs and scanned images are not parsed.',
    'Summaries are extractive (selected sentences) and keyword counts are lexical; neither understands meaning the way a language model might.',
    'Everything is stored unencrypted in the local prototype workspace and can be deleted by you at any time.',
  ],
  honesty: 'Real document processing is performed locally. No simulated learning, pretrained model updates or hidden cloud processing is claimed.',
};

const MAX_FILE_BYTES = 300_000;
const MAX_FILES = 10;

function decodeEntities(text) {
  return text
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'");
}

function cleanText(name, content) {
  let text = String(content ?? '').replace(/\r\n/g, '\n');
  if (/\.(?:html?|xhtml)$/i.test(name)) {
    text = text
      .replace(/<script[\s\S]*?<\/script>/gi, ' ')
      .replace(/<style[\s\S]*?<\/style>/gi, ' ')
      .replace(/<\/(?:p|div|li|h[1-6]|tr|section|article)>/gi, '\n')
      .replace(/<br\s*\/?>/gi, '\n')
      .replace(/<[^>]+>/g, ' ');
    text = decodeEntities(text);
  }
  return text
    .split('\n')
    .map((l) => l.replace(/[ \t]+/g, ' ').trim())
    .join('\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

export function extractKeywords(text, max = 8) {
  const counts = new Map();
  for (const token of tokenize(String(text || '').slice(0, 200_000))) {
    if (token.length < 3) continue;
    counts.set(token, (counts.get(token) || 0) + 1);
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, max)
    .map(([term]) => term);
}

function splitSentences(text) {
  return String(text || '')
    .replace(/^#{1,6}\s+/gm, '')
    .replace(/\n+/g, ' ')
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length >= 25);
}

export function extractiveSummary(text, keywords = [], maxSentences = 3) {
  const sentences = splitSentences(text);
  if (sentences.length === 0) return String(text || '').replace(/\s+/g, ' ').slice(0, 320);
  const kw = new Set(keywords);
  const scored = sentences.map((s, idx) => {
    const lower = s.toLowerCase();
    let score = 0;
    for (const k of kw) if (lower.includes(k)) score += 2;
    // Prefer earlier sentences slightly when scores tie.
    score += Math.max(0, 0.6 - idx * 0.03);
    return { s, score, idx };
  });
  const chosen = scored
    .slice()
    .sort((a, b) => b.score - a.score || a.idx - b.idx)
    .slice(0, maxSentences)
    .sort((a, b) => a.idx - b.idx)
    .map((x) => x.s);
  let summary = chosen.join(' ');
  if (summary.length > 650) summary = `${summary.slice(0, 647)}…`;
  return summary || sentences[0].slice(0, 320);
}

function wordCount(text) {
  return String(text || '').trim().split(/\s+/).filter(Boolean).length;
}

function chunkCount(text, approxWordsPerChunk = 250) {
  const paragraphs = String(text || '')
    .split(/\n{2,}/)
    .map((p) => p.trim())
    .filter(Boolean);
  if (paragraphs.length === 0) return 1;
  let chunks = 0;
  let current = 0;
  for (const p of paragraphs) {
    const words = wordCount(p);
    if (current > 0 && current + words > approxWordsPerChunk) {
      chunks += 1;
      current = 0;
    }
    current += words;
    if (current > approxWordsPerChunk * 2) {
      chunks += Math.ceil(current / approxWordsPerChunk);
      current = 0;
    }
  }
  if (current > 0) chunks += 1;
  return Math.max(1, chunks);
}

function titleFromName(name) {
  return String(name || 'Untitled document')
    .replace(/\.[a-z0-9]{1,8}$/i, '')
    .replace(/[_-]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/\b\w/g, (c) => c.toUpperCase())
    .slice(0, 120) || 'Untitled document';
}

export function processDocument({ name, content }) {
  const cleanName = String(name || 'document.txt').replace(/\\/g, '/').split('/').pop().slice(0, 160) || 'document.txt';
  if (typeof content !== 'string' || !content.trim()) return { error: `"${cleanName}" is empty and was skipped.` };
  const bytes = Buffer.byteLength(content, 'utf8');
  if (bytes > MAX_FILE_BYTES) return { error: `"${cleanName}" exceeds the 300 KB document limit and was skipped.` };
  if (/\.(?:pdf|docx?|pptx?|xlsx?|png|jpe?g|gif|zip)$/i.test(cleanName)) {
    return { error: `"${cleanName}" is not a supported text format (PDF/Office/images are not parsed). Convert it to text or Markdown first.` };
  }
  const text = cleanText(cleanName, content);
  if (text.length < 40) return { error: `"${cleanName}" contains too little extractable text (minimum 40 characters).` };
  const sha256 = crypto.createHash('sha256').update(content, 'utf8').digest('hex');
  const keywords = extractKeywords(text, 8);
  const summary = extractiveSummary(text, keywords, 3);
  const words = wordCount(text);
  const lines = text.split('\n').filter((l) => l.trim()).length;
  return {
    doc: {
      name: cleanName,
      title: titleFromName(cleanName),
      content: text,
      bytes,
      sha256,
      wordCount: words,
      charCount: text.length,
      nonEmptyLines: lines,
      chunkCount: chunkCount(text),
      keywords,
      summary,
    },
  };
}

export function ingestDocuments({ files, approved, store, category, tags = [], note = '' }) {
  if (approved !== true) {
    return { error: 'Explicit approval is required: confirm you are authorised to process these documents before NEXA ingests them.', status: 400 };
  }
  if (!Array.isArray(files) || files.length === 0) return { error: 'At least one text document is required.', status: 400 };
  if (files.length > MAX_FILES) return { error: `Too many documents at once (limit ${MAX_FILES}).`, status: 400 };

  const existing = store.listKnowledge({ limit: 1000 });
  const byHash = new Map(existing.filter((e) => e.metadata?.sha256).map((e) => [e.metadata.sha256, e]));
  const normalizedTags = (Array.isArray(tags) ? tags : String(tags || '').split(',')).map((t) => String(t).trim().toLowerCase()).filter(Boolean).slice(0, 6);
  const documents = [];
  const entries = [];
  let ingested = 0;
  let duplicates = 0;
  let rejected = 0;

  for (const file of files) {
    const processed = processDocument(file || {});
    if (processed.error) {
      rejected += 1;
      documents.push({ status: 'rejected', name: String(file?.name || 'document'), reason: processed.error });
      continue;
    }
    const doc = processed.doc;
    const duplicate = byHash.get(doc.sha256);
    if (duplicate) {
      duplicates += 1;
      documents.push({ status: 'duplicate', name: doc.name, title: duplicate.title, entryId: duplicate.id, sha256Short: doc.sha256.slice(0, 16), reason: 'Identical content is already in your local knowledge library.' });
      continue;
    }
    const result = store.addKnowledge({
      title: doc.title,
      category: category && String(category).trim() ? String(category) : 'Learning & Knowledge',
      tags: ['learned-document', ...doc.keywords.slice(0, 4), ...normalizedTags],
      summary: doc.summary,
      content: doc.content,
      sourceName: `Approved upload: ${doc.name}`,
      kind: 'learned-document',
      metadata: {
        fileName: doc.name,
        sha256: doc.sha256,
        bytes: doc.bytes,
        wordCount: doc.wordCount,
        charCount: doc.charCount,
        chunkCount: doc.chunkCount,
        keywords: doc.keywords,
        ingestedAt: new Date().toISOString(),
        approval: 'User confirmed authorisation before ingestion',
        method: 'Deterministic text extraction, lexical statistics, extractive summary and local knowledge storage. No model training.',
        note: String(note || '').slice(0, 300) || undefined,
      },
    });
    if (result.error) {
      rejected += 1;
      documents.push({ status: 'rejected', name: doc.name, reason: result.error });
      continue;
    }
    byHash.set(doc.sha256, result.entry);
    ingested += 1;
    entries.push(result.entry);
    documents.push({
      status: 'learned',
      name: doc.name,
      title: doc.title,
      entryId: result.entry.id,
      sha256Short: doc.sha256.slice(0, 16),
      sha256: doc.sha256,
      bytes: doc.bytes,
      wordCount: doc.wordCount,
      chunkCount: doc.chunkCount,
      keywords: doc.keywords,
      summary: doc.summary,
    });
  }

  return {
    processedAt: new Date().toISOString(),
    approval: 'explicit-user-confirmation',
    engine: LEARNING_ENGINE_INFO.name,
    documents,
    entries: entries.map((e) => ({ id: e.id, title: e.title, category: e.category, summary: e.summary, keywords: e.metadata?.keywords || [], wordCount: e.metadata?.wordCount, chunkCount: e.metadata?.chunkCount, sha256: e.metadata?.sha256 })),
    summary: {
      submitted: files.length,
      ingested,
      duplicates,
      rejected,
      totalWords: documents.filter((d) => d.status === 'learned').reduce((n, d) => n + (d.wordCount || 0), 0),
      note:
        'Actual document processing occurred locally: text was extracted, fingerprinted, measured, summarised extractively and stored for retrieval. NEXA did not train or update a neural model, and no cloud service received the content. The stored document is a searchable knowledge entry you can delete.',
    },
    limitations: LEARNING_ENGINE_INFO.limitations,
  };
}

export function compareDocuments({ store, idA, idB }) {
  const a = store.getKnowledge(String(idA || ''));
  const b = store.getKnowledge(String(idB || ''));
  if (!a || !b) return { error: 'Both knowledge entries must exist to compare them.', status: 404 };
  if (a.id === b.id) return { error: 'Choose two different entries to compare.', status: 400 };

  const keywordsOf = (e) => (Array.isArray(e.metadata?.keywords) && e.metadata.keywords.length ? e.metadata.keywords : extractKeywords(e.content, 8));
  const ka = new Set(keywordsOf(a));
  const kb = new Set(keywordsOf(b));
  const shared = [...ka].filter((k) => kb.has(k));
  const uniqueA = [...ka].filter((k) => !kb.has(k));
  const uniqueB = [...kb].filter((k) => !ka.has(k));
  const union = new Set([...ka, ...kb]);
  const overlap = union.size ? Math.round((shared.length / union.size) * 100) / 100 : 0;

  const excerpt = (e) => {
    const sentences = splitSentences(e.content);
    return (sentences.slice(0, 2).join(' ') || e.content.slice(0, 240)).slice(0, 340);
  };
  const metaLine = (e) => `${e.kind === 'learned-document' ? 'Learned document' : e.kind === 'curated' ? 'Curated summary' : 'User note'} · ${e.metadata?.wordCount ? `${e.metadata.wordCount} words · ${e.metadata.chunkCount} section(s)` : 'word count not recorded'} · source: ${e.source?.name || 'local knowledge base'}`;

  return {
    comparedAt: new Date().toISOString(),
    a: { id: a.id, title: a.title, kind: a.kind, category: a.category, summary: a.summary, keywords: [...ka], words: a.metadata?.wordCount ?? null, source: a.source?.name || 'Local knowledge base' },
    b: { id: b.id, title: b.title, kind: b.kind, category: b.category, summary: b.summary, keywords: [...kb], words: b.metadata?.wordCount ?? null, source: b.source?.name || 'Local knowledge base' },
    sharedKeywords: shared,
    uniqueA,
    uniqueB,
    overlap,
    rows: [
      { dimension: 'Overview', a: a.summary, b: b.summary },
      { dimension: 'Key terms (lexical)', a: ka.size ? [...ka].join(', ') : 'none extracted', b: kb.size ? [...kb].join(', ') : 'none extracted' },
      { dimension: 'Opening excerpt', a: excerpt(a), b: excerpt(b) },
      { dimension: 'Source & scale', a: metaLine(a), b: metaLine(b) },
      { dimension: 'Local record', a: `${a.id} · ${a.category}`, b: `${b.id} · ${b.category}` },
    ],
    note:
      'This is a lexical comparison of two local records, not a semantic or factual analysis. Shared keywords indicate overlapping vocabulary only. Verify claims and contradictions against the source documents and use the research workflow for curated evidence.',
    engine: 'Deterministic lexical comparison',
  };
}
