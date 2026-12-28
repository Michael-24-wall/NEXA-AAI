import { CURATED_REFERENCES } from '../data/knowledge.seed.mjs';
import { searchKnowledge, tokenize, extractRelevantSentences } from './textSearch.mjs';

export const RESEARCH_ENGINE_INFO = {
  name: 'NEXA research workflow',
  kind: 'Controlled retrieval, objective decomposition and structured synthesis',
  description:
    'Decomposes a research question into objectives, retrieves matching entries from the local curated knowledge base, extracts relevant excerpts as evidence, compares concepts when asked, identifies gaps and composes a structured report with citations.',
  limitations: [
    'No live web search, academic database, external LLM or browsing was performed during this run.',
    'Curated references are listed for the reader to consult; they are not fetched or verified live.',
    'Synthesis is deterministic template-based reasoning over retrieved local content, not generative prose from a language model.',
    'The local knowledge base is a small curated demonstration corpus, not a comprehensive research library.',
  ],
};

function cleanTopic(t) {
  return String(t || '')
    .replace(/^[\s"'`]+|[\s"'`?.!]+$/g, '')
    .replace(/^(?:the\s+|a\s+|an\s+)/i, '')
    .replace(/\b(?:for|in|on)\s+(?:a\s+)?(?:small|large|my|our|the)?\s*(?:team|organisation|organization|company|business|beginners?|cybersecurity|security)?\s*$/i, '')
    .trim();
}

function parseComparison(question) {
  const q = question.replace(/\?/g, '').trim();
  let m = q.match(/differences?\s+between\s+(.+?)\s+and\s+(.+)$/i);
  if (!m) m = q.match(/compare\s+(.+?)\s+(?:and|with|to|vs\.?|versus)\s+(.+)$/i);
  if (!m) m = q.match(/^(.+?)\s+(?:vs\.?|versus)\s+(.+)$/i);
  if (!m) m = q.match(/^(.+?)\s+and\s+(.+?)\s+(?:which|what|how)/i);
  if (!m) return null;
  const a = cleanTopic(m[1]);
  const b = cleanTopic(m[2]);
  if (!a || !b) return null;
  return { a, b };
}

function detectIntent(question) {
  const q = String(question || '').toLowerCase();
  const comparison = /\b(compare|comparison|differences? between|versus|\bvs\.?\b)\b/i.test(q) ? parseComparison(question) : null;
  if (comparison) return { type: 'comparison', comparison };
  if (/\b(emerging|latest|recent|trends?|threat landscape|new threats?|2025|2026)\b/i.test(q)) return { type: 'threat-landscape' };
  if (/\b(how (?:do|can|should|would|to)|best practices?|mitigat|protect|defend|secure|prevent|reduce|prepare|harden|improve|implement|respond|recover|detect)\b/i.test(q)) return { type: 'guidance' };
  return { type: 'explanation' };
}

function buildObjectives(question, intent) {
  const objectives = [];
  if (intent.type === 'comparison' && intent.comparison) {
    objectives.push(`Define both concepts in the question — "${intent.comparison.a}" and "${intent.comparison.b}" — using the available local evidence.`);
    objectives.push('Identify the primary risk or failure mode each concept addresses.');
    objectives.push('Compare the defensive practices, strengths and trade-offs recorded in the local knowledge base.');
    objectives.push('Determine which local evidence is sufficient and where corroboration or primary sources are still needed.');
    objectives.push('Translate the comparison into practical selection criteria and next steps.');
  } else if (intent.type === 'guidance') {
    objectives.push(`Clarify the defensive goal and scope implied by: "${question}"`);
    objectives.push('Identify the relevant threat mechanisms and failure modes supported by local evidence.');
    objectives.push('Extract prioritised defensive controls and their limitations from matching knowledge entries.');
    objectives.push('Distinguish what the local evidence establishes from what requires environment-specific validation.');
    objectives.push('Produce a sequenced, human-reviewed action plan.');
  } else if (intent.type === 'threat-landscape') {
    objectives.push(`Define the threat area referenced by: "${question}"`);
    objectives.push('Identify recorded adversary behaviours, indicators or risk themes in the local knowledge base.');
    objectives.push('Separate durable defensive principles from any claims that would require current, live sources.');
    objectives.push('Document sourcing limits, especially the absence of live feeds or current-event verification.');
    objectives.push('Recommend how to validate currency and relevance before acting.');
  } else {
    objectives.push(`Define the core concept and scope in: "${question}"`);
    objectives.push('Identify the principal risks, mechanisms or threat behaviours supported by local evidence.');
    objectives.push('Identify defensive practices and relevant frameworks recorded in the knowledge base.');
    objectives.push('Assess the quality, relevance and limitations of the available local evidence.');
    objectives.push('Summarise the findings and identify what to investigate next.');
  }
  return objectives;
}

function selectReferences(matchedEntries, question, max = 5) {
  const qTokens = tokenize(question);
  const entryTags = new Set(matchedEntries.flatMap((e) => e.tags || []).map((t) => t.toLowerCase()));
  const entryCats = new Set(matchedEntries.map((e) => e.category));
  const scored = CURATED_REFERENCES.map((ref) => {
    let score = 0;
    const hay = `${ref.title} ${ref.category} ${ref.note}`.toLowerCase();
    for (const tok of qTokens) if (hay.includes(tok)) score += 2;
    for (const tag of entryTags) if (hay.includes(tag)) score += 1;
    if (entryCats.has(ref.category)) score += 2;
    return { ref, score };
  }).filter((x) => x.score > 0);
  scored.sort((a, b) => b.score - a.score);
  const picked = scored.slice(0, max).map((x) => x.ref);
  // Ensure at least two authoritative general references are offered when local coverage is thin.
  for (const fallbackId of ['ref-owasp-top10', 'ref-nist-csf']) {
    if (picked.length >= max) break;
    const ref = CURATED_REFERENCES.find((r) => r.id === fallbackId);
    if (ref && !picked.some((p) => p.id === ref.id)) picked.push(ref);
  }
  return picked.map((ref) => ({ ...ref, fetched: false, type: 'curated-reference' }));
}

function sourceCertainty(scored, intent) {
  if (scored.length === 0) return { level: 'none', label: 'No local evidence', note: 'No knowledge entries matched. No topic-specific claim is made.' };
  if (scored.length === 1) return { level: 'low', label: 'Single curated source', note: 'One local entry matched; independent corroboration is absent.' };
  if (scored.length === 2) return { level: 'moderate', label: 'Two local sources', note: 'Two local entries support the synthesis; primary sources still need review.' };
  return { level: 'moderate', label: `${scored.length} local sources`, note: 'Multiple curated entries support the synthesis; this is still secondary, local evidence.' };
}

function buildMarkdown(r) {
  const L = [];
  L.push(`# Research Report — ${r.title}`);
  L.push('');
  L.push(`> **Research question:** ${r.question}`);
  L.push('');
  L.push(`**Generated:** ${r.createdAt} · **Research ID:** ${r.researchId} · **Intent:** ${r.intent.type}`);
  L.push('');
  L.push('## Scope and method');
  L.push(r.scopeNote);
  L.push('');
  L.push('## 1. Research objectives');
  r.objectives.forEach((o, i) => L.push(`${i + 1}. ${o}`));
  L.push('');
  L.push('## 2. Sources consulted');
  if (r.sources.length === 0) L.push('No local knowledge entries matched this question. No evidence was retrieved.');
  else {
    L.push('| Ref | Source | Type | Relevance | Retrieved? |');
    L.push('| --- | --- | --- | --- | --- |');
    r.sources.forEach((s) => L.push(`| [S${s.index}] | ${s.title} — ${s.publisher} | ${s.type} | ${s.relevance} | Yes (local) |`));
  }
  r.references.forEach((ref, i) => L.push(`- [R${i + 1}] ${ref.title} — ${ref.publisher}. ${ref.url} *(curated reference, not fetched during this run)*`));
  L.push('');
  L.push('## 3. Evidence collected');
  if (r.evidence.length === 0) L.push('No evidence excerpts were retrieved from the local knowledge base.');
  else {
    for (const ev of r.evidence) {
      L.push(`### [S${ev.index}] ${ev.title}`);
      L.push(`*Source: ${ev.sourceName}${ev.sourceUrl ? ` — ${ev.sourceUrl}` : ''}*`);
      for (const q of ev.excerpts) L.push(`> ${q} [S${ev.index}]`);
      if (ev.keyTerms?.length) L.push(`Matched terms: ${ev.keyTerms.join(', ')}`);
      L.push('');
    }
  }
  L.push('## 4. Synthesis');
  L.push(r.synthesis);
  L.push('');
  if (r.comparison) {
    L.push('## 5. Comparison');
    if (!r.comparison.available) {
      L.push(r.comparison.note);
    } else {
      L.push(`| Dimension | ${r.comparison.topicLabels?.[0] || r.comparison.topics[0].title} | ${r.comparison.topicLabels?.[1] || r.comparison.topics[1].title} |`);
      L.push('| --- | --- | --- |');
      for (const row of r.comparison.rows) L.push(`| ${row.dimension} | ${String(row.a).replace(/\|/g, '\\|')} | ${String(row.b).replace(/\|/g, '\\|')} |`);
      if (r.comparison.note) L.push('');
      if (r.comparison.note) L.push(r.comparison.note);
    }
    L.push('');
  }
  L.push(`${r.comparison ? '## 6' : '## 5'}. Knowledge gaps and limitations`);
  r.gaps.forEach((g) => L.push(`- ${g}`));
  L.push('');
  L.push(`${r.comparison ? '## 7' : '## 6'}. Recommended next steps`);
  r.nextSteps.forEach((s, i) => L.push(`${i + 1}. ${s}`));
  L.push('');
  L.push(`${r.comparison ? '## 8' : '## 7'}. Evidence confidence`);
  L.push(`**Level:** ${r.confidence.label} — ${r.confidence.note}`);
  L.push('');
  L.push('---');
  L.push('*Produced by the NEXA research workflow: deterministic decomposition, local retrieval and template synthesis. No live web research, external AI model or fabricated sources were used. A human reviewer should validate conclusions against primary sources before consequential decisions.*');
  return L.join('\n');
}

export function runResearch({ question, store }) {
  const started = Date.now();
  const cleanQuestion = String(question || '').replace(/\s+/g, ' ').trim().slice(0, 500);
  const createdAt = new Date().toISOString();
  if (!cleanQuestion) return { error: 'A research question is required.', status: 400 };

  const intent = detectIntent(cleanQuestion);
  const objectives = buildObjectives(cleanQuestion, intent);

  let scored = [];
  let comparison = null;

  if (intent.type === 'comparison' && intent.comparison) {
    const sideA = searchKnowledge(store.listKnowledge({ limit: 200 }), intent.comparison.a, { limit: 3 });
    const sideB = searchKnowledge(store.listKnowledge({ limit: 200 }), intent.comparison.b, { limit: 3 });
    const bestA = sideA[0] && sideA[0].relevance >= 3 ? sideA[0] : null;
    const bestB = sideB[0] && sideB[0].relevance >= 3 ? sideB[0] : null;
    const combined = new Map();
    for (const e of [...sideA.slice(0, 2), ...sideB.slice(0, 2)]) {
      if (!combined.has(e.id) || combined.get(e.id).relevance < e.relevance) combined.set(e.id, e);
    }
    if (bestA && bestB && bestA.id === bestB.id) {
      const entry = bestA;
      const exA = extractRelevantSentences(entry.content, tokenize(intent.comparison.a), 2);
      const exB = extractRelevantSentences(entry.content, tokenize(intent.comparison.b), 2);
      scored = [{ ...entry, matchedTerms: [...new Set([...(entry.matchedTerms || []), ...tokenize(cleanQuestion)])] }];
      comparison = {
        available: true,
        singleSource: true,
        topics: [entry, entry],
        topicLabels: [intent.comparison.a, intent.comparison.b],
        sideExcerpts: [exA, exB],
        sides: intent.comparison,
        rows: [],
      };
    } else if (bestA && bestB) {
      scored = [...combined.values()].sort((a, b) => b.relevance - a.relevance).slice(0, 4).map((e) => ({
        ...e,
        matchedTerms: [...new Set([...(e.matchedTerms || []), ...tokenize(cleanQuestion)])],
      }));
      comparison = { available: true, topics: [bestA, bestB], sides: intent.comparison, rows: [] };
    } else {
      // Fall back to single-topic retrieval for whichever side is known.
      const known = bestA || bestB;
      scored = known ? [{ ...known, matchedTerms: [...new Set([...(known.matchedTerms || []), ...tokenize(cleanQuestion)])] }] : [];
      comparison = {
        available: false,
        sides: intent.comparison,
        note: `The local knowledge base could not match both sides of the comparison ("${intent.comparison.a}" vs "${intent.comparison.b}"). ${known ? `Only "${known.title}" was retrieved for one side.` : 'Neither side matched a local entry.'} No comparative conclusion is drawn; add a research note covering the missing concept or consult the curated references.`,
        topics: [],
        rows: [],
      };
    }
  } else {
    const all = store.listKnowledge({ limit: 200 });
    const results = searchKnowledge(all, cleanQuestion, { limit: 6 });
    scored = results.filter((e, i) => (i === 0 ? e.relevance >= 3 : e.relevance >= 5)).slice(0, 3);
  }

  // Sources (local KB) — S1..Sn
  const kbSources = scored.map((e, i) => ({
    index: i + 1,
    id: e.id,
    title: e.title,
    publisher: e.source?.name || 'NEXA local knowledge base',
    url: e.source?.url || null,
    category: e.category,
    type: 'local-knowledge',
    relevance: e.relevance,
    matchedTerms: e.matchedTerms || [],
    retrieved: true,
    sourceType: e.kind === 'user-note' ? 'User research note (local)' : 'Curated knowledge summary (local)',
  }));

  // Evidence excerpts
  const evidence = scored.map((e, i) => {
    const terms = [...new Set([...(e.matchedTerms || []), ...tokenize(cleanQuestion)])].filter(Boolean);
    const excerpts = extractRelevantSentences(e.content, terms, 3);
    return {
      index: i + 1,
      sourceId: e.id,
      title: e.title,
      sourceName: e.source?.name || 'NEXA local knowledge base',
      sourceUrl: e.source?.url || null,
      category: e.category,
      excerpts,
      keyTerms: (e.matchedTerms || []).slice(0, 8),
    };
  });

  // Comparison rows
  if (comparison && comparison.available && comparison.singleSource) {
    const entry = comparison.topics[0];
    const [exA, exB] = comparison.sideExcerpts;
    const conceptList = (entry.tags || []).slice(0, 6).join(', ');
    comparison.rows = [
      { dimension: 'Recorded description', a: exA[0] || entry.summary, b: exB[0] || entry.summary },
      { dimension: 'Additional detail from local text', a: exA[1] || 'Not separately captured in the matched excerpt.', b: exB[1] || 'Not separately captured in the matched excerpt.' },
      { dimension: 'Key concepts in source', a: conceptList, b: conceptList },
      { dimension: 'Local source', a: `${entry.source?.name || 'Local KB'} [S1]`, b: `${entry.source?.name || 'Local KB'} [S1]` },
    ];
    comparison.note = `Both sides are covered within a single local knowledge entry ("${entry.title}") [S1]. Excerpts were selected by matching each side's terms. This is a within-source comparison; verify specifics in the primary reference.`;
  } else if (comparison && comparison.available) {
    const [A, B] = comparison.topics;
    const evA = evidence.find((e) => e.sourceId === A.id);
    const evB = evidence.find((e) => e.sourceId === B.id);
    const concepts = (e) => (e.tags || []).slice(0, 5).join(', ');
    comparison.rows = [
      { dimension: 'Core focus', a: A.summary, b: B.summary },
      { dimension: 'Evidence excerpt', a: evA?.excerpts[0] || A.summary, b: evB?.excerpts[0] || B.summary },
      { dimension: 'Key concepts', a: concepts(A), b: concepts(B) },
      { dimension: 'Recorded practice / guidance', a: evA?.excerpts[1] || evA?.excerpts[0] || 'Not captured in the matched excerpt.', b: evB?.excerpts[1] || evB?.excerpts[0] || 'Not captured in the matched excerpt.' },
      { dimension: 'Local source', a: `${A.source?.name || 'Local KB'} [S${evA?.index ?? ''}]`, b: `${B.source?.name || 'Local KB'} [S${evB?.index ?? ''}]` },
    ];
    comparison.note = `This comparison is assembled from ${comparison.topics.length} local curated entries [${comparison.topics.map((t) => `S${evidence.find((e) => e.sourceId === t.id)?.index}`).join(', ')}]. Neither concept has been tested against your environment. Verify specifics (licensing, effort, coverage, integration) in the cited primary sources before selecting a control.`;
  }

  // References
  const references = selectReferences(scored, cleanQuestion, 5);

  // Synthesis
  let synthesis;
  let gaps = [];
  if (scored.length === 0) {
    synthesis = `The local knowledge base returned no entry matching "${cleanQuestion}". NEXA therefore cannot provide an evidence-backed synthesis for this topic. No sources are claimed to have been consulted beyond confirming the local corpus had no relevant match, and no live research was performed.`;
    gaps.push('No matching local knowledge entries were found, so this question is outside the current curated corpus.');
  } else {
    const titles = scored.map((e, i) => `${e.title} [S${i + 1}]`);
    const tagCounts = new Map();
    for (const e of scored) for (const t of e.tags || []) tagCounts.set(t, (tagCounts.get(t) || 0) + 1);
    const recurring = [...tagCounts.entries()].filter(([, c]) => c > 1).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([t]) => t);
    if (comparison?.available) {
      synthesis = comparison.singleSource
        ? `Both sides of the comparison are covered within a single local knowledge entry: ${titles[0]}. The table below separates the material that describes "${comparison.topicLabels[0]}" from the material describing "${comparison.topicLabels[1]}" using excerpts selected from that entry. This is a within-source comparison; no independent corroboration or quantitative data exists in the local corpus.`
        : `Two local entries were matched for comparison: ${titles.join(' and ')}. Both address the question at the level of purpose, principal risk and defensive practice. The table below sets out what each source explicitly records; differences are drawn only from that content. Shared themes across the matched material: ${recurring.length ? recurring.join(', ') : 'none recorded across both entries'}. No benchmark, cost or effectiveness comparison is available in the local corpus.`;
    } else if (intent.type === 'guidance') {
      synthesis = `The local corpus connects this question to ${titles.join('; ')}. Together these entries support a defensive approach built from: ${(scored.flatMap((e) => e.tags || []).slice(0, 8)).join(', ')}. The evidence is guidance-oriented (frameworks and curated practice summaries) rather than measured results for a specific environment.${recurring.length ? ` Recurring themes across matched sources: ${recurring.join(', ')}.` : ''} The recommended next steps translate these themes into actions to validate locally.`;
    } else {
      synthesis = `Based on the local knowledge base, "${cleanQuestion}" relates to ${titles.join('; ')}. These sources describe the concept, its main risk mechanisms and the defensive practices recorded in the corpus. They are concise secondary summaries rather than primary research; the excerpts above are the specific supporting evidence used.${recurring.length ? ` Recurring themes across matched entries: ${recurring.join(', ')}.` : ''}`;
    }
  }

  // Gaps
  if (scored.length > 0 && scored.length < 2) gaps.push('Only one local knowledge entry matched, so the findings are not independently corroborated within the corpus.');
  if (scored.length >= 2 && scored.length < 3) gaps.push('Two local entries matched; coverage is partial and may omit important sub-topics or dissenting guidance.');
  if (scored.length >= 3) gaps.push('Several entries matched, but they are curated summaries that share the same local corpus; they do not constitute independent primary research.');
  const genericTerms = new Set(['should', 'prepare', 'prevent', 'protect', 'secure', 'explain', 'compare', 'between', 'difference', 'differences', 'latest', 'recent', 'emerging', 'threat', 'threats', 'security', 'cybersecurity', 'small', 'team', 'organisation', 'organization', 'company', 'business', 'practices', 'guide', 'guidance', 'using', 'against', 'about', 'towards', 'implement', 'improve', 'reduce', 'detect', 'respond', 'recover', 'mitigate', 'harden', 'defend', 'symmetric', 'asymmetric']);
  const keyQueryTerms = [...new Set(tokenize(cleanQuestion).filter((t) => t.length >= 5 && !genericTerms.has(t)))];
  if (scored.length > 0 && keyQueryTerms.length > 0) {
    const coverage = scored.map((e) => `${e.title} ${(e.tags || []).join(' ')} ${e.summary} ${e.content}`).join(' ').toLowerCase();
    const unmatched = keyQueryTerms.filter((t) => !coverage.includes(t));
    if (unmatched.length > 0) gaps.push(`The question term(s) ${unmatched.map((t) => `"${t}"`).join(', ')} were not covered by the matched local entries; any assessment of those aspects is absent rather than inferred.`);
  }
  gaps.push('No live web search, academic database or external AI model was used; curated references were listed but not fetched or verified during this run.');
  if (intent.type === 'threat-landscape') gaps.push('The local corpus has no live threat-feed or current-event data, so claims about emerging, latest or recent threats cannot be substantiated here. Verify against current authoritative advisories.');
  if (comparison) {
    if (!comparison.available) gaps.push(`The comparison is incomplete: the local corpus lacks coverage for at least one of "${intent.comparison.a}" and "${intent.comparison.b}".`);
    else gaps.push('No quantitative performance, cost, effort or detection-coverage data exists in the local corpus, so the comparison is qualitative only.');
  }
  gaps.push('Environment-specific factors (existing controls, budget, regulatory obligations, team capacity) were not supplied and are not assessed.');

  const nextSteps = [];
  nextSteps.push(scored.length > 0 ? `Read the primary references for the matched topics${references.length ? ` (start with ${references.slice(0, 2).map((r) => `${r.title} — ${r.url}`).join('; ')})` : ''}.` : 'Consult the curated references below directly and add a research note once authoritative sources are reviewed.');
  if (intent.type === 'comparison') nextSteps.push('Score both options against your own criteria (coverage, effort, cost, integration, false-positive tolerance) and, if possible, pilot them on an authorised, non-production target.');
  else if (intent.type === 'guidance') nextSteps.push('Map each control to an owner, an implementation step and a verification check in your environment.');
  else nextSteps.push('Validate the concepts against your environment and collect concrete evidence (configurations, logs, architecture) in the relevant NEXA workspace.');
  if (intent.type === 'threat-landscape') nextSteps.push('Check current advisories and authoritative feeds (for example CISA, vendor advisories, ATT&CK updates) before relying on trend claims.');
  nextSteps.push('Record decisions and residual risk with a named human reviewer; do not act on research summaries alone for consequential security changes.');
  nextSteps.push('Capture open questions as a Knowledge & Memory note so future sessions can build on this report.');

  const scopeNote = `This report was produced by a controlled local research workflow. NEXA decomposed the question, searched the local curated knowledge base (${store.listKnowledge({ limit: 500 }).length} entries), extracted the most relevant sentences as evidence and assembled this report deterministically. No live web search, external LLM, commercial threat feed or external data source was queried. References are listed for follow-up and were not fetched.`;

  const title = cleanQuestion.length > 92 ? `${cleanQuestion.slice(0, 89)}…` : cleanQuestion;
  const result = {
    researchId: `res_${Date.now().toString(36)}`,
    createdAt,
    title,
    question: cleanQuestion,
    intent,
    objectives,
    sources: kbSources,
    references,
    evidence,
    comparison,
    synthesis,
    gaps,
    nextSteps,
    confidence: sourceCertainty(scored, intent),
    scopeNote,
    reasoningMode: 'deterministic-retrieval-and-synthesis',
    engine: RESEARCH_ENGINE_INFO,
    elapsedMs: Date.now() - started,
    evidenceUsed: kbSources.map((s) => ({ type: 'knowledge', id: s.id, title: s.title })),
    limitations: RESEARCH_ENGINE_INFO.limitations,
  };
  result.markdown = buildMarkdown({ ...result, title });
  if (store) {
    const saved = store.addReport({
      kind: 'research',
      title: `Research: ${title}`,
      summary: scored.length ? `Local evidence synthesis from ${scored.length} matched knowledge ${scored.length === 1 ? 'entry' : 'entries'}. ${result.confidence.label}.` : 'No matching local knowledge entries were found; report documents the gap rather than fabricating findings.',
      markdown: result.markdown,
      data: { researchId: result.researchId, question: cleanQuestion, sourceIds: scored.map((e) => e.id), confidence: result.confidence, evidenceCount: evidence.length },
      tags: ['research', intent.type, result.confidence.level],
    });
    result.savedReportId = saved.id;
  }
  return result;
}
