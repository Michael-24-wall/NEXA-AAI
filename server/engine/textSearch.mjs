const STOPWORDS = new Set(
  'a an the and or but if then else of to in on for with without from by as at is are was were be been being this that these those it its into about how what why when which who whom does do did can could should would may might will shall we you your our i me my they them their he she his her not no yes vs versus compare comparison difference between explain describe tell show give list please help want need using use used more most less least than also very just some any all each every there here long during while across'.split(
    ' ',
  ),
);

export function tokenize(text) {
  return String(text || '')
    .toLowerCase()
    .split(/[^a-z0-9+#.\-]+/)
    .map((t) => t.replace(/^[.\-]+|[.\-]+$/g, ''))
    .filter((t) => t.length > 1 && !STOPWORDS.has(t));
}

function fieldTokens(text) {
  return new Set(
    String(text || '')
      .toLowerCase()
      .split(/[^a-z0-9+#]+/)
      .filter((t) => t.length > 1),
  );
}

// Token comparison uses exact word matches or conservative prefix matches.
// This avoids accidental substring hits such as "terns" inside "patterns".
function tokenHit(token, tokenSet) {
  if (tokenSet.has(token)) return true;
  if (token.length < 5) return false;
  for (const ft of tokenSet) {
    if (ft.length >= 5 && (ft.startsWith(token) || token.startsWith(ft))) return true;
  }
  return false;
}

export function scoreEntry(entry, query) {
  const tokens = [...new Set(tokenize(query))];
  if (tokens.length === 0) return { score: 0, matchedTerms: [] };
  const titleRaw = String(entry.title || '').toLowerCase();
  const tagsRaw = (entry.tags || []).join(' ').toLowerCase();
  const titleTokens = fieldTokens(titleRaw);
  const tagTokens = fieldTokens(tagsRaw);
  const categoryTokens = fieldTokens(entry.category);
  const summaryTokens = fieldTokens(entry.summary);
  const contentTokens = fieldTokens(entry.content);
  let score = 0;
  const matchedTerms = [];
  const lowerQuery = String(query || '').toLowerCase().trim();
  const countIn = (raw, token) => {
    // Count whole-word occurrences of the token (or a longer word starting with it).
    let count = 0;
    const re = new RegExp(`(^|[^a-z0-9])${token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[a-z0-9]*`, 'g');
    let m;
    while ((m = re.exec(raw)) && count < 4) count++;
    return count;
  };
  for (const token of tokens) {
    let s = 0;
    if (tokenHit(token, titleTokens)) s += 7;
    if (tokenHit(token, tagTokens)) s += 5;
    if (tokenHit(token, categoryTokens)) s += 3;
    const summaryRaw = String(entry.summary || '').toLowerCase();
    const contentRaw = String(entry.content || '').toLowerCase();
    s += Math.min(3, countIn(summaryRaw, token)) * 2;
    s += Math.min(4, countIn(contentRaw, token));
    if (s > 0) {
      matchedTerms.push(token);
      score += s;
    }
  }
  // exact phrase bonus
  if (lowerQuery.length > 3 && (titleRaw.includes(lowerQuery) || tagsRaw.includes(lowerQuery))) score += 8;
  // all tokens matched bonus
  if (tokens.length > 1 && matchedTerms.length === tokens.length) score += 3;
  return { score, matchedTerms };
}

export function searchKnowledge(entries, query = '', { category, limit = 50, minScore = 1 } = {}) {
  let pool = entries;
  if (category && category !== 'All') pool = pool.filter((e) => e.category === category);
  if (!query || !String(query).trim()) {
    return [...pool].sort((a, b) => String(b.updatedAt || b.createdAt).localeCompare(String(a.updatedAt || a.createdAt))).slice(0, limit).map((entry) => ({ ...entry, relevance: 0, matchedTerms: [] }));
  }
  const scored = pool
    .map((entry) => ({ entry, ...scoreEntry(entry, query) }))
    .filter((s) => s.score >= minScore)
    .sort((a, b) => b.score - a.score || String(b.entry.updatedAt || b.entry.createdAt).localeCompare(String(a.entry.updatedAt || a.entry.createdAt)))
    .slice(0, limit);
  return scored.map((s) => ({ ...s.entry, relevance: s.score, matchedTerms: s.matchedTerms }));
}

export function extractRelevantSentences(content, terms, max = 3) {
  const sentences = String(content || '')
    .replace(/\n+/g, ' ')
    .split(/(?<=[.!?])\s+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 30);
  const scored = sentences
    .map((s, idx) => {
      const lower = s.toLowerCase();
      let score = 0;
      for (const t of terms) if (lower.includes(t)) score += 1;
      // Prefer earlier, definitional sentences when scores tie.
      return { s, score, idx };
    })
    .filter((x) => x.score > 0)
    .sort((a, b) => b.score - a.score || a.idx - b.idx)
    .slice(0, max);
  return scored.length ? scored.map((x) => x.s) : sentences.slice(0, Math.min(max, sentences.length));
}
