import { createGroqClient, GROQ_DISCLOSURE } from '../groq.mjs';

const SEV_WEIGHT = { critical: 100, high: 60, medium: 30, low: 12, informational: 0 };
const VER_WEIGHT = { CONFIRMED: 1, POTENTIAL: 0.7, INFORMATIONAL: 0.2, 'NOT VERIFIED': 0.3 };

const PLAIN_CATEGORY = {
  'HTTPS & TLS': 'the connection between visitors and the site can be intercepted or impersonated.',
  'HTTP Security Headers': 'browsers are missing instructions that reduce the impact of script injection, framing and information leakage.',
  'Cookie Security': 'cookies used by the site lack settings that protect them from scripts or network interception.',
  'DNS & Email Security': 'the domain’s email and DNS policies are weaker than recommended, which makes spoofing the domain easier.',
  'Public Exposure': 'files or endpoints that are meant to stay private may be reachable by anyone on the internet.',
  'Technology & Version Disclosure': 'the site publicly reveals component names or versions, which helps attackers narrow down targets.',
  'Known Vulnerability Intelligence': 'a publicly visible component version matches an advisory range, so it may be vulnerable if that component is actually used in the affected way.',
  'Redirects & Safety': 'a redirect pointed somewhere unexpected or was not followed because of safety limits.',
  'Cookie Security ': 'cookies lack protective attributes.',
};

function findingText(f) {
  return `${f.title} (${String(f.severity).toUpperCase()}, ${f.verification.toLowerCase()})`;
}

function rankedFindings(assessment) {
  return [...(assessment.findings || [])]
    .filter((f) => f.severity !== 'informational')
    .sort((a, b) => (SEV_WEIGHT[b.severity] || 0) * (VER_WEIGHT[b.verification] || 0.5) * (b.confidence || 0.7) - (SEV_WEIGHT[a.severity] || 0) * (VER_WEIGHT[a.verification] || 0.5) * (a.confidence || 0.7));
}

function computeCorrelations(assessment) {
  const findings = assessment.findings || [];
  const correlations = [];
  const byCat = (cat) => findings.filter((f) => f.category === cat);
  const tlsIssues = byCat('HTTPS & TLS');
  const headerIssues = byCat('HTTP Security Headers').filter((f) => f.severity !== 'informational');
  if (tlsIssues.length && headerIssues.length) {
    correlations.push({
      findingIds: [...tlsIssues.slice(0, 2), ...headerIssues.slice(0, 2)].map((f) => f.id),
      insight: 'Transport weaknesses and missing browser security headers compound each other: interception or injection is more likely to succeed when HTTPS/TLS and browser-side protections are both weak.',
    });
  }
  const cookies = byCat('Cookie Security');
  if (cookies.length && headerIssues.some((f) => /Content-Security-Policy|Clickjacking|X-Content-Type/i.test(f.title))) {
    correlations.push({
      findingIds: [...cookies.slice(0, 2), ...headerIssues.slice(0, 2)].map((f) => f.id),
      insight: 'Cookie attribute gaps are more serious alongside weak script/embedding protections, because an injection or framing weakness could interact with cookies that lack HttpOnly or SameSite.',
    });
  }
  const tech = byCat('Technology & Version Disclosure');
  const vuln = byCat('Known Vulnerability Intelligence');
  if (tech.length && vuln.length) {
    correlations.push({
      findingIds: [...vuln.slice(0, 2), ...tech.slice(0, 2)].map((f) => f.id),
      insight: 'Public version disclosure provides the evidence used for the vulnerability-intelligence matches. Treat those matches as leads: confirm the actually deployed version and whether the affected feature is used before acting.',
    });
  }
  const exposure = byCat('Public Exposure');
  if (exposure.length && findings.some((f) => /environment|Backup|Git metadata/i.test(f.title))) {
    correlations.push({
      findingIds: exposure.slice(0, 3).map((f) => f.id),
      insight: 'Multiple public exposure indicators together suggest a broader deployment hygiene issue — production web roots should not contain source-control metadata, environment files or backups.',
    });
  }
  return correlations.slice(0, 4);
}

export function buildLocalInterpretation(assessment) {
  const ranked = rankedFindings(assessment);
  const score = assessment.score;
  const coverage = assessment.coverage;
  const counts = (assessment.findings || []).reduce(
    (acc, f) => {
      acc.confirmed += f.verification === 'CONFIRMED' ? 1 : 0;
      acc.potential += f.verification === 'POTENTIAL' ? 1 : 0;
      acc.info += f.verification === 'INFORMATIONAL' ? 1 : 0;
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    },
    { confirmed: 0, potential: 0, info: 0 },
  );
  const top = ranked.slice(0, 3);
  const summary = score
    ? `${assessment.target?.hostname || 'The target'} scored ${score.value}/100 (${score.rating}) with ${coverage?.percent ?? 0}% check coverage. ${assessment.findings?.length || 0} finding(s): ${counts.confirmed} confirmed, ${counts.potential} potential, ${counts.info} informational.${top.length ? ` Highest-priority items: ${top.map(findingText).join('; ')}.` : ' No qualifying non-informational findings were raised by the completed checks.'}`
    : `${assessment.target?.hostname || 'The target'} was not scored because the assessment did not complete.`;
  const executiveSummary = score
    ? `An external, unauthenticated security assessment of ${assessment.target?.hostname || 'the target'} was completed on ${assessment.completedAt}. The transparent security indicator is ${score.value}/100 (${score.rating}; maximum 95), based on ${coverage?.completed ?? 0} of ${coverage?.planned ?? 0} implemented checks. ${counts.confirmed} finding(s) were directly confirmed and ${counts.potential} are potential leads requiring verification. ${top.length ? `Priority attention: ${top.map((f) => f.title).join('; ')}.` : 'No confirmed or potential non-informational issues were detected by the checks that ran.'} Given the limited scope, this assessment supports prioritisation and should not be treated as proof of security.`
    : `The assessment of ${assessment.target?.hostname || 'the target'} did not complete (${assessment.status}) and no score was produced. Partial findings are preserved for transparency.`;
  const plainBits = [];
  for (const f of ranked.slice(0, 4)) {
    const plain = PLAIN_CATEGORY[f.category];
    plainBits.push(`${f.title} — ${plain || 'this weakness should be reviewed by a technical owner.'} (${f.verification === 'CONFIRMED' ? 'directly observed' : 'needs confirmation'})`);
  }
  const plainLanguage = plainBits.length
    ? `In plain terms: ${plainBits.join(' ')} Fix the confirmed items first, and verify potential items before making changes. A score of ${score?.value ?? 'n/a'} out of 100 is a starting indicator, not a guarantee — the scan only sees a limited external view of the website.`
    : `In plain terms: the checks that ran did not find qualifying problems${score ? ` (score ${score.value}/100, ${coverage?.percent ?? 0}% coverage)` : ''}. That is encouraging but not a guarantee: this was a limited external assessment and some checks could not be performed. Keep software patched, use HTTPS correctly and review configurations regularly.`;

  const priorities = ranked.slice(0, 6).map((f, idx) => ({
    findingId: f.id,
    whyFirst: `${f.severity.toUpperCase()} severity, ${f.verification === 'CONFIRMED' ? 'directly confirmed' : 'potential lead'} (confidence ${Math.round((f.confidence || 0) * 100)}%).${idx === 0 ? ' Address this first because it has the highest weighted risk in this assessment.' : ''}`,
    remediation: f.remediation,
  }));

  const caveats = [
    'This interpretation was produced deterministically from the scanner findings and did not use a generative model.',
    'Potential findings and version-based vulnerability matches are leads, not confirmed exploitation.',
    score ? `The security score is capped at ${score.maxScore} and reflects only the ${coverage?.percent ?? 0}% of implemented checks that completed.` : 'No score was produced because the assessment did not complete.',
    ...(coverage?.notTested ? [`${coverage.notTested} implemented check(s) were not tested (for example DNS email policy on an IP/lab host or a failed probe); see coverage details.`] : []),
  ];

  return {
    provider: 'local-fallback',
    usedGroq: false,
    model: null,
    generatedAt: new Date().toISOString(),
    summary,
    executiveSummary,
    plainLanguage,
    priorities,
    correlations: computeCorrelations(assessment),
    caveats,
    basis: 'Deterministic interpretation over stored scanner findings, score and coverage. No external model was called.',
  };
}

function tokens(text) {
  const stop = new Set('the a an and or of to in on for with is are was were be this that these those it its from by as at what which why how can do does should i we you my our please about explain tell me more most first fix fix first issue issues finding findings website site'.split(' '));
  return [...new Set(String(text || '').toLowerCase().replace(/[^a-z0-9\s.-]/g, ' ').split(/\s+/).filter((t) => t.length > 2 && !stop.has(t)))];
}

export function buildLocalAnswer({ assessment, question }) {
  const q = String(question || '').toLowerCase();
  const ranked = rankedFindings(assessment);
  const findings = assessment.findings || [];
  const caveat = 'Deterministic local answer from stored scanner evidence. No Groq call was made for this response. Potential findings are not confirmed exploitation; verify before acting.';
  const result = (answer, citedFindingIds = [], followUps = []) => ({ provider: 'local-fallback', usedGroq: false, model: null, answer, citedFindingIds: [...new Set(citedFindingIds)].slice(0, 6), followUps: followUps.slice(0, 3), caveat, generatedAt: new Date().toISOString() });

  if (/changed since|previous assessment|compare|comparison|difference from|new issues|resolved/.test(q)) {
    const cmp = assessment.comparison;
    if (!cmp) return result('There is no earlier completed assessment for this target in this session to compare against, so no change analysis is available. Run another assessment later and NEXA will compute new, resolved and persisting findings plus the score delta.', [], ['What are the most serious weaknesses?', 'Which issues should I fix first?']);
    const newList = cmp.newFindings || [];
    const resolvedList = cmp.resolvedFindings || [];
    const persisting = cmp.persistingFindings || [];
    const delta = typeof cmp.scoreDelta === 'number' ? `${cmp.scoreDelta > 0 ? '+' : ''}${cmp.scoreDelta}` : 'n/a';
    return result(
      `Compared with the previous assessment (${cmp.previousReference}), the security score changed by ${delta} points (${cmp.previousScore ?? 'n/a'} → ${cmp.currentScore ?? 'n/a'}). ${newList.length} new finding(s), ${resolvedList.length} apparently resolved finding(s) and ${persisting.length} persisting finding(s) were identified by stable finding IDs.${newList.length ? ` New: ${newList.map((f) => f.title).join('; ')}.` : ''}${resolvedList.length ? ` No longer detected: ${resolvedList.map((f) => f.title).join('; ')}.` : ''} “Resolved” means the check no longer produced the finding; confirm remediation separately.`,
      [...newList.map((f) => f.id), ...persisting.slice(0, 2).map((f) => f.id)],
      ['Which issues should I fix first?', 'Explain this report in simple language'],
    );
  }

  if (/score|coverage|how.*(?:calculated|rated)|rating/.test(q)) {
    const s = assessment.score;
    if (!s) return result('No score was calculated because the assessment did not complete.', [], ['What are the most serious weaknesses?']);
    return result(`The score is ${s.value}/100 (${s.rating}), capped at ${s.maxScore}. ${s.methodologySummary} Coverage was ${assessment.coverage?.percent ?? 0}% (${assessment.coverage?.completed ?? 0}/${assessment.coverage?.planned ?? 0} checks completed). It is an indicator, not proof of security.`, [], ['What are the most serious weaknesses?', 'Which issues should I fix first?']);
  }

  if (/\b(spf|dmarc|dkim|dnssec|dns|email)\b/.test(q)) {
    const d = assessment.dns || {};
    const dnsFindings = findings.filter((f) => f.category === 'DNS & Email Security');
    if (!d.applicable) return result('DNS email policy checks were not applicable for this target (IP address or local loopback laboratory host).', [], ['What are the most serious weaknesses?']);
    return result(`DNS policy observations for ${d.domain}: SPF ${d.spf?.status || 'n/a'}${d.spf?.record ? ` (${d.spf.record})` : ''}; DMARC ${d.dmarc?.status || 'n/a'}${d.dmarc?.record ? ` (${d.dmarc?.policy ? `p=${d.dmarc.policy}` : 'record present'})` : ''}; DKIM ${d.dkim?.found ? `key found at selector ${d.dkim.selector}` : 'not discoverable at common selectors (not conclusive)'}; DNSSEC ${d.dnssec?.status || 'n/a'}. ${dnsFindings.length ? `Findings: ${dnsFindings.map(findingText).join('; ')}.` : 'No DNS findings were raised.'} DNS results depend on resolver state and provider.`, dnsFindings.map((f) => f.id), ['Which issues should I fix first?', 'What are the most serious weaknesses?']);
  }

  if (/simple|plain|non-technical|understand|executive|summary of/.test(q) && !/why|danger/.test(q)) {
    const top = ranked.slice(0, 3);
    return result(assessment.interpretation?.plainLanguage || `In plain terms: ${top.length ? top.map((f) => `${f.title} — this means ${PLAIN_CATEGORY[f.category] || 'a weakness that should be reviewed'}.`).join(' ') : 'the checks did not find qualifying problems, but this is a limited assessment.'}`, top.map((f) => f.id), ['Which issues should I fix first?', 'What are the most serious weaknesses?']);
  }

  if (/report|pdf|json|download/.test(q)) {
    return result(`A full assessment report is available in three formats from the results toolbar: PDF (formatted for sharing), JSON (structured evidence for tooling) and Markdown. All formats include the assessment reference ${assessment.reference}, score methodology, checks, findings, technical evidence, remediation, interpretation (if generated) and limitations — and never include API keys, credentials or cookie values.`, [], ['What are the most serious weaknesses?', 'Explain this report in simple language']);
  }

  // Finding-specific questions via token overlap
  const qTokens = tokens(q);
  if (/why|danger|matter|impact|explain this finding|tell me about/.test(q) && qTokens.length) {
    const scored = findings
      .map((f) => {
        const hay = `${f.title} ${f.category} ${f.ruleId} ${f.cwe || ''} ${f.cve || ''}`.toLowerCase();
        const score = qTokens.reduce((n, t) => n + (hay.includes(t) ? 1 : 0), 0);
        return { f, score };
      })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score);
    if (scored.length) {
      const picked = scored.slice(0, 2).map((x) => x.f);
      const parts = picked.map((f) => `${findingText(f)} — ${f.explanation} Potential impact: ${f.impact} Remediation: ${f.remediation}`);
      return result(parts.join('\n\n'), picked.map((f) => f.id), ['Which issues should I fix first?', 'How can I fix this issue?']);
    }
  }

  if (/fix|remediat|how (?:do|can) i|what should i do|mitigat/.test(q)) {
    const focus = qTokens.length ? findings.filter((f) => qTokens.some((t) => `${f.title} ${f.category}`.toLowerCase().includes(t))) : [];
    const picked = (focus.length ? focus : ranked).slice(0, 3);
    if (!picked.length) return result('No non-informational findings were raised by the completed checks, so there is no specific remediation from this assessment. Keep HTTPS and security headers configured as verified, and re-run after changes.', [], ['What are the most serious weaknesses?']);
    return result(`Recommended remediation order (decision support only — verify each issue):\n${picked.map((f, i) => `${i + 1}. ${f.title} (${f.severity.toUpperCase()}, ${f.verification}): ${f.remediation}`).join('\n')}`, picked.map((f) => f.id), ['Why is the top finding dangerous?', 'What changed since the previous assessment?']);
  }

  if (/most serious|top|worst|priority|priorit|fix first|weakness|issue|finding/.test(q)) {
    if (!ranked.length) return result(`No confirmed or potential non-informational findings were raised by the ${assessment.coverage?.completed ?? 0} completed checks (score ${assessment.score?.value ?? 'n/a'}/100, coverage ${assessment.coverage?.percent ?? 0}%). This is not proof of security — review the limitations and untested checks.`, [], ['Explain this report in simple language', 'What could not be tested?']);
    const picked = ranked.slice(0, 4);
    return result(`The most serious findings from this assessment, in weighted order:\n${picked.map((f, i) => `${i + 1}. ${findingText(f)} · ${f.category} · endpoint ${f.endpoint}\n   ${f.evidenceSummary}`).join('\n')}\n\nVerification matters: CONFIRMED findings were directly observed; POTENTIAL findings (such as exposure probes or version-based vulnerability matches) need confirmation.`, picked.map((f) => f.id), ['Why is the top finding dangerous?', 'Which issues should I fix first?']);
  }

  if (/could not|not tested|limitation|limitations|scope|what.*miss/.test(q)) {
    const notTested = (assessment.checks || []).filter((c) => c.status === 'not-tested');
    return result(`This was a limited external assessment. Not-tested checks: ${notTested.length ? notTested.map((c) => `${c.label} — ${c.detail}`).join('; ') : 'none of the top-level checks (though some sub-checks such as DKIM selectors or DNSSEC may be inconclusive — see limitations)'}.\n\nKey limitations:\n${(assessment.limitations || []).slice(0, 4).map((l) => `• ${l}`).join('\n')}`, [], ['What are the most serious weaknesses?', 'How is the score calculated?']);
  }

  // Default
  const top = ranked.slice(0, 3);
  return result(`For ${assessment.target?.hostname || 'this target'} the assessment scored ${assessment.score?.value ?? 'n/a'}/100 (${assessment.score?.rating || 'not scored'}) with ${assessment.findings?.length || 0} finding(s) across ${assessment.coverage?.percent ?? 0}% check coverage.${top.length ? ` Top findings: ${top.map(findingText).join('; ')}.` : ' No non-informational findings were raised by the completed checks.'} Ask about the score, a specific finding, remediation or what changed since the previous assessment.`, top.map((f) => f.id), ['What are the most serious weaknesses?', 'Which issues should I fix first?', 'What changed since the previous assessment?']);
}

export function createWebsiteIntelligence({ config, fetchImpl = globalThis.fetch } = {}) {
  const groq = createGroqClient(config, { fetchImpl });
  return {
    groqStatus: groq.status,
    disclosure: GROQ_DISCLOSURE,

    async interpret(assessment) {
      let fallbackReason = null;
      if (groq.status.ready) {
        try {
          const res = await groq.interpretAssessment(assessment);
          if (res.ok) return { ...res.interpretation, fallbackReason: null };
          fallbackReason = `${res.errorCode}: ${res.error}`;
        } catch {
          fallbackReason = 'unexpected-error during Groq interpretation';
        }
      } else {
        fallbackReason = groq.status.status === 'disabled' ? 'Groq is disabled by NEXA_GROQ_ENABLED.' : 'Groq configuration is incomplete (API key or model missing).';
      }
      return { ...buildLocalInterpretation(assessment), fallbackReason };
    },

    async answer({ assessment, question }) {
      let fallbackReason = null;
      if (groq.status.ready) {
        try {
          const res = await groq.answerQuestion({ assessment, question });
          if (res.ok) return { ...res.answer, fallbackReason: null };
          fallbackReason = `${res.errorCode}: ${res.error}`;
        } catch {
          fallbackReason = 'unexpected-error during Groq answer';
        }
      } else {
        fallbackReason = groq.status.status === 'disabled' ? 'Groq is disabled by NEXA_GROQ_ENABLED.' : 'Groq configuration is incomplete.';
      }
      return { ...buildLocalAnswer({ assessment, question }), fallbackReason };
    },
  };
}
