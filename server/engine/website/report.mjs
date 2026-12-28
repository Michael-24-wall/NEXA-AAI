import PDFDocument from 'pdfkit';

function safe(value, max = 2000) {
  return String(value ?? '')
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, ' ')
    .trim()
    .slice(0, max);
}

function pdfText(value, max = 4000) {
  return safe(value, max)
    .replace(/[\u2018\u2019]/g, "'")
    .replace(/[\u201c\u201d]/g, '"')
    .replace(/[\u2013\u2014]/g, '-')
    .replace(/\u2026/g, '...')
    .replace(/[^\x09\x0a\x0d\x20-\xff]/g, '?');
}

export function buildWebsiteMarkdown(a, { generatedAt = new Date().toISOString() } = {}) {
  const L = [];
  L.push(`# Website Security Assessment — ${a.target?.hostname || 'Target'}`);
  L.push('');
  L.push(`**Assessment reference:** ${a.reference}  `);
  L.push(`**Target:** ${a.target?.href || a.target?.origin}  `);
  L.push(`**Environment:** ${a.environment === 'local-lab' ? 'Controlled local laboratory (loopback only)' : 'Public website (SSRF-protected)'}  `);
  L.push(`**Assessment date:** ${a.completedAt || a.createdAt}  `);
  L.push(`**Report generated:** ${generatedAt}  `);
  L.push(`**Status:** ${a.status}${a.score ? ` · Security score **${a.score.value}/100 (${a.score.rating})**` : ' · Not scored'}`);
  L.push('');
  L.push('> This is a limited, external, unauthenticated assessment of publicly observable evidence. It is not a penetration test and does not prove the website is secure or insecure. Findings marked POTENTIAL require confirmation. No exploitation was attempted.');
  L.push('');
  L.push('## 1. Scope and method');
  L.push(`- Authorisation confirmed by the requesting user before the assessment started.`);
  L.push(`- Target policy: ${a.target?.policy || 'safety policy'}.`);
  L.push(`- Checks implemented: ${(a.checks || []).map((c) => c.label).join('; ')}.`);
  L.push(`- Validation retries and rate limits: per-origin request spacing; bounded redirects, timeouts and response size; sensitive-file probes use HEAD only and bodies were not downloaded.`);
  L.push(`- Intelligence interpretation: ${a.interpretation ? (a.interpretation.usedGroq ? `Groq-assisted (model ${a.interpretation.model}) using scanner evidence only` : 'Deterministic local interpretation (Groq disabled or unavailable)') : 'Not generated'}. Scanning is performed independently of any language model.`);
  L.push('');
  L.push('## 2. Security score and coverage');
  if (a.score) {
    L.push(`- **Overall score:** ${a.score.value}/100 — **${a.score.rating}** (maximum score ${a.score.maxScore}).`);
    L.push(`- **Method:** ${a.score.methodologySummary}`);
    L.push(`- **Severity distribution:** ${Object.entries(a.score.severityCounts || {}).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(', ') || 'none'}.`);
    L.push(`- **Verification distribution:** ${Object.entries(a.score.verificationCounts || {}).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(', ') || 'none'}.`);
  } else {
    L.push('- No security score was calculated because the assessment did not complete.');
  }
  if (a.coverage) {
    L.push(`- **Checks completed:** ${a.coverage.completed}/${a.coverage.planned} (${a.coverage.percent}% coverage). Not tested: ${a.coverage.notTested}.`);
    L.push(`- **Coverage note:** ${a.coverage.note}`);
  }
  L.push('');
  L.push('## 3. Checks performed');
  for (const c of a.checks || []) L.push(`- **${c.label}** — ${c.status}${c.detail ? `: ${c.detail}` : ''}${c.findingsCount ? ` (${c.findingsCount} finding(s))` : ''}`);
  L.push('');
  L.push(`## 4. Findings (${a.findings?.length || 0})`);
  if (!a.findings?.length) L.push('No qualifying findings were raised by the checks that completed. This does not prove absence of vulnerabilities.');
  for (const f of a.findings || []) {
    L.push(`### [${String(f.severity).toUpperCase()} · ${f.verification}] ${f.title}`);
    L.push(`- **Finding ID:** \`${f.id}\` · **Category:** ${f.category}`);
    L.push(`- **Endpoint / component:** \`${f.endpoint}\``);
    L.push(`- **Verification status:** ${f.verification} · **Confidence:** ${Math.round((f.confidence || 0) * 100)}%`);
    if (f.cwe) L.push(`- **CWE:** ${f.cwe}${f.cve ? ` · **CVE / advisory:** ${f.cve}` : ''}${f.cvss ? ` · **CVSS:** ${f.cvss}` : ''}`);
    L.push(`- **Technical evidence:** ${safe(f.evidenceSummary, 600)}`);
    if (f.explanation) L.push(`- **Explanation:** ${safe(f.explanation, 800)}`);
    if (f.impact) L.push(`- **Potential impact:** ${safe(f.impact, 600)}`);
    if (f.remediation) L.push(`- **Recommended remediation:** ${safe(f.remediation, 800)}`);
    if (f.references?.length) L.push(`- **References:** ${f.references.join(' · ')}`);
    if (f.intelligenceSource) L.push(`- **Intelligence source:** ${f.intelligenceSource}`);
    L.push('');
  }
  L.push('## 5. Evidence appendix');
  if (a.technologies?.length) {
    L.push('### Observed technologies');
    for (const t of a.technologies) L.push(`- ${t.name}${t.version ? ` ${t.version}` : ''} — via ${t.sourceTypes.join(', ')}: ${t.evidence.slice(0, 2).join(' | ')}`);
    L.push('');
  }
  if (a.headers?.security?.length) {
    L.push('### Security header observations');
    L.push('| Header | Present | Value / note |');
    L.push('| --- | --- | --- |');
    for (const h of a.headers.security) L.push(`| ${h.name} | ${h.present ? 'yes' : 'no'} | ${String(h.value || h.note || '').replace(/\|/g, '\\|').slice(0, 140)} |`);
    L.push('');
  }
  if (a.cookies?.length) {
    L.push('### Cookies (values redacted)');
    for (const c of a.cookies) L.push(`- \`${c.name}\` — Secure=${c.secure}, HttpOnly=${c.httpOnly}, SameSite=${c.sameSite || 'unset'}, Path=${c.path || 'unset'}${c.prefix ? `, prefix=${c.prefix}` : ''}`);
    L.push('');
  }
  if (a.tls) {
    L.push('### TLS summary');
    L.push(`- Available: ${a.tls.available} · Authorized: ${a.tls.authorized ?? 'n/a'} · Protocol: ${a.tls.protocol || 'n/a'} · Cipher: ${a.tls.cipher || 'n/a'}`);
    if (a.tls.certificate) L.push(`- Certificate: subject CN=${a.tls.certificate.subjectCN || 'n/a'}, issuer CN=${a.tls.certificate.issuerCN || 'n/a'}, validTo=${a.tls.certificate.validTo || 'n/a'}${a.tls.certificate.daysUntilExpiry !== undefined ? `, days remaining=${a.tls.certificate.daysUntilExpiry}` : ''}`);
    if (a.tls.authorizationError) L.push(`- Authorization error: ${a.tls.authorizationError}`);
    L.push('');
  }
  if (a.dns?.applicable) {
    L.push('### DNS and email policy observations');
    L.push(`- SPF: ${a.dns.spf?.status || 'n/a'}${a.dns.spf?.record ? ` — ${a.dns.spf.record}` : ''}`);
    L.push(`- DMARC: ${a.dns.dmarc?.status || 'n/a'}${a.dns.dmarc?.record ? ` — ${a.dns.dmarc.record}` : ''}`);
    L.push(`- DKIM: ${a.dns.dkim?.found ? `key found at selector ${a.dns.dkim.selector}` : 'not found at common selectors (not conclusive)'}`);
    L.push(`- DNSSEC: ${a.dns.dnssec?.status || 'n/a'} — ${a.dns.dnssec?.detail || ''}`);
    L.push('');
  }
  if (a.exposure) {
    L.push('### Exposure checks');
    for (const p of a.exposure.sensitivePaths || []) L.push(`- \`${p.path}\` — ${p.status === 'error' ? `error: ${p.error}` : `HTTP ${p.status}${p.contentType ? ` · ${p.contentType}` : ''}${p.contentLength ? ` · ${p.contentLength} bytes` : ''} (HEAD only; body not downloaded)`}`);
    for (const d of a.exposure.directories || []) L.push(`- \`${d.path}\` — ${d.status === 'error' ? `error: ${d.error}` : `HTTP ${d.status}${d.listingDetected ? ' · directory listing detected' : ''}`}`);
    for (const m of a.exposure.sourceMaps || []) L.push(`- source map \`${m.url}\` — ${m.status === 'error' ? `error: ${m.error}` : `HTTP ${m.status}${m.validSourceMap ? ` · valid map (${m.sourcesCount} sources)` : ''}`}`);
    if (a.exposure.robots) L.push(`- robots.txt — ${a.exposure.robots.status === 'error' ? `error: ${a.exposure.robots.error}` : a.exposure.robots.status === 200 ? `${a.exposure.robots.disallowCount} Disallow path(s)` : a.exposure.robots.present === false ? 'not present / not usable' : 'checked'}`);
    L.push('');
  }
  if (a.redirects?.length) {
    L.push('### Redirect chain');
    for (const r of a.redirects) L.push(`- ${r.status}: ${r.from} → ${r.to}${r.blocked ? ' (blocked)' : ''}`);
    L.push('');
  }
  if (a.observations?.length) {
    L.push('### Other observations');
    for (const o of a.observations) L.push(`- ${safe(o, 600)}`);
    L.push('');
  }
  if (a.interpretation) {
    const i = a.interpretation;
    L.push('## 6. NEXA intelligence interpretation');
    L.push(`- **Provider:** ${i.usedGroq ? `Groq-assisted interpretation (${i.model})` : 'Deterministic local fallback (no Groq model call)'}${i.fallbackReason ? ` — ${i.fallbackReason}` : ''}`);
    L.push('- **Boundary:** This interpretation is derived only from the scanner evidence in this report. It cannot add findings, change scores or confirm exploitability.');
    L.push('');
    L.push(`### Summary\n${safe(i.summary, 1600)}`);
    L.push('');
    L.push(`### Executive summary\n${safe(i.executiveSummary, 2200)}`);
    L.push('');
    L.push(`### Plain-language view\n${safe(i.plainLanguage, 1800)}`);
    L.push('');
    if (i.priorities?.length) {
      L.push('### Suggested remediation order (decision support)');
      i.priorities.forEach((p, idx) => {
        const finding = (a.findings || []).find((f) => f.id === p.findingId);
        L.push(`${idx + 1}. **${finding ? finding.title : p.findingId}** — ${safe(p.whyFirst, 400)}${p.remediation ? ` _Remediation:_ ${safe(p.remediation, 400)}` : ''}`);
      });
      L.push('');
    }
    if (i.correlations?.length) {
      L.push('### Possible relationships between findings');
      for (const c of i.correlations) {
        const titles = (c.findingIds || []).map((id) => (a.findings || []).find((f) => f.id === id)?.title || id);
        L.push(`- ${titles.join(' · ')} — ${safe(c.insight, 500)}`);
      }
      L.push('');
    }
    if (i.caveats?.length) {
      L.push('### Caveats');
      for (const c of i.caveats) L.push(`- ${safe(c, 400)}`);
      L.push('');
    }
  }
  L.push(`## ${a.interpretation ? '7' : '6'}. Limitations`);
  for (const l of a.limitations || []) L.push(`- ${l}`);
  L.push('');
  L.push('---');
  L.push('*Generated by NEXA AAI Website Security Intelligence Lab. This report contains only evidence collected by the scanner and optional evidence-grounded interpretation. It includes no credentials, cookie values or API keys. Verify findings before making operational decisions.*');
  return L.join('\n');
}

export function buildWebsiteJsonReport(a, { generatedAt = new Date().toISOString() } = {}) {
  return {
    report: { type: 'NEXA Website Security Assessment', version: '1.0', generatedAt, reference: a.reference },
    assessment: {
      reference: a.reference,
      status: a.status,
      createdAt: a.createdAt,
      startedAt: a.startedAt,
      completedAt: a.completedAt,
      durationMs: a.durationMs,
      environment: a.environment,
      target: a.target,
      authorisation: a.authorisation,
      scope: { checks: (a.checks || []).map((c) => ({ id: c.id, label: c.label, status: c.status, detail: c.detail, findingsCount: c.findingsCount })), limitations: a.limitations },
      score: a.score,
      coverage: a.coverage,
      evidenceSummary: a.evidenceSummary,
      findings: a.findings,
      evidence: {
        headers: a.headers,
        cookies: a.cookies,
        tls: a.tls,
        dns: a.dns,
        exposure: a.exposure,
        redirects: a.redirects,
        technologies: a.technologies,
        observations: a.observations,
      },
      interpretation: a.interpretation || null,
      vulnerabilitySnapshot: a.vulnerabilitySnapshot || null,
      error: a.error || null,
    },
    disclaimer:
      'Limited external unauthenticated assessment. Potential findings require confirmation. The security score is an indicator, not proof of security. This report never contains API keys, credentials, cookie values or private file contents.',
  };
}

function heading(doc, text) {
  doc.moveDown(0.6).font('Helvetica-Bold').fontSize(13).fillColor('#0b2545').text(pdfText(text, 200));
  doc.moveDown(0.25).font('Helvetica').fontSize(9.2).fillColor('#222222');
}

function kv(doc, label, value) {
  doc.font('Helvetica-Bold').fillColor('#0b2545').text(`${pdfText(label, 80)}: `, { continued: true }).font('Helvetica').fillColor('#222222').text(pdfText(value, 3500));
}

function ensureSpace(doc, needed = 60) {
  if (doc.y + needed > doc.page.height - doc.page.margins.bottom) doc.addPage();
}

export function buildWebsitePdf(a, { generatedAt = new Date().toISOString() } = {}) {
  return new Promise((resolve, reject) => {
    try {
      const doc = new PDFDocument({ size: 'A4', margin: 50, info: { Title: `NEXA Website Security Assessment ${a.reference}`, Author: 'NEXA AAI Website Security Intelligence Lab', Subject: `Security assessment of ${a.target?.hostname || ''}` } });
      const chunks = [];
      doc.on('data', (c) => chunks.push(c));
      doc.on('end', () => resolve(Buffer.concat(chunks)));
      doc.on('error', reject);

      doc.rect(0, 0, doc.page.width, 92).fill('#070c18');
      doc.fillColor('#f2c94c').font('Helvetica-Bold').fontSize(10).text('NEXA AAI · WEBSITE SECURITY INTELLIGENCE LAB', 50, 30, { characterSpacing: 1.1 });
      doc.fillColor('#ffffff').font('Helvetica-Bold').fontSize(20).text('Website Security Assessment Report', 50, 48);
      doc.fillColor('#d4af37').font('Helvetica').fontSize(9).text('ONE BRAIN. DIFFERENT FUNCTIONALITIES. ONE INTELLIGENCE.', 50, 74, { characterSpacing: 0.8 });
      doc.fillColor('#222222');
      doc.y = 112;

      kv(doc, 'Assessment reference', a.reference);
      kv(doc, 'Target', a.target?.href || a.target?.origin || 'n/a');
      kv(doc, 'Environment', a.environment === 'local-lab' ? 'Controlled local laboratory (loopback only)' : 'Public website (SSRF-protected)');
      kv(doc, 'Assessment date', a.completedAt || a.createdAt || 'n/a');
      kv(doc, 'Report generated', generatedAt);
      kv(doc, 'Status', `${a.status}${a.score ? ` · Score ${a.score.value}/100 (${a.score.rating})` : ' · Not scored'}`);
      doc.moveDown(0.5);
      doc.font('Helvetica-Oblique').fontSize(8.8).fillColor('#444444').text(pdfText('Limited, external, unauthenticated assessment of publicly observable evidence. It is not a penetration test. Findings marked POTENTIAL require confirmation. No exploitation was attempted. This report contains no API keys, credentials or cookie values.', 1200));
      doc.fillColor('#222222').font('Helvetica').fontSize(9.2);

      heading(doc, '1. Security score and coverage');
      if (a.score) {
        kv(doc, 'Overall score', `${a.score.value}/100 — ${a.score.rating} (maximum ${a.score.maxScore})`);
        kv(doc, 'Methodology', a.score.methodologySummary);
        kv(doc, 'Severity distribution', Object.entries(a.score.severityCounts || {}).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(', ') || 'none');
        kv(doc, 'Verification distribution', Object.entries(a.score.verificationCounts || {}).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(', ') || 'none');
      } else {
        kv(doc, 'Overall score', 'Not calculated — assessment did not complete');
      }
      if (a.coverage) kv(doc, 'Coverage', `${a.coverage.percent}% (${a.coverage.completed}/${a.coverage.planned} checks completed; ${a.coverage.notTested} not tested)`);

      heading(doc, '2. Checks performed');
      for (const c of a.checks || []) {
        ensureSpace(doc, 26);
        kv(doc, `${c.label} [${c.status}${c.findingsCount ? `, ${c.findingsCount} finding(s)` : ''}]`, c.detail || '');
      }

      heading(doc, `3. Findings (${a.findings?.length || 0})`);
      if (!a.findings?.length) doc.text('No qualifying findings were raised by the checks that completed. This does not prove the absence of vulnerabilities.');
      for (const f of a.findings || []) {
        ensureSpace(doc, 90);
        doc.moveDown(0.35).font('Helvetica-Bold').fontSize(10.2).fillColor(f.severity === 'high' || f.severity === 'critical' ? '#a61b29' : f.severity === 'medium' ? '#8a5a00' : '#0b2545').text(pdfText(`[${String(f.severity).toUpperCase()} · ${f.verification}] ${f.title}`, 220));
        doc.font('Helvetica').fontSize(8.8).fillColor('#222222');
        kv(doc, 'Finding ID / endpoint', `${f.id} · ${f.endpoint}`);
        kv(doc, 'Category / confidence', `${f.category} · ${Math.round((f.confidence || 0) * 100)}%${f.cwe ? ` · ${f.cwe}` : ''}${f.cve ? ` · ${f.cve}` : ''}${f.cvss ? ` · CVSS ${f.cvss}` : ''}`);
        kv(doc, 'Technical evidence', f.evidenceSummary || '');
        if (f.explanation) kv(doc, 'Explanation', f.explanation);
        if (f.impact) kv(doc, 'Potential impact', f.impact);
        if (f.remediation) kv(doc, 'Recommended remediation', f.remediation);
        if (f.references?.length) kv(doc, 'References', f.references.join(' · '));
        if (f.intelligenceSource) kv(doc, 'Intelligence source', f.intelligenceSource);
      }

      heading(doc, '4. Evidence summary');
      if (a.technologies?.length) {
        doc.font('Helvetica-Bold').text('Observed technologies:');
        doc.font('Helvetica');
        for (const t of a.technologies) doc.text(pdfText(`• ${t.name}${t.version ? ` ${t.version}` : ''} — via ${t.sourceTypes.join(', ')}: ${t.evidence.slice(0, 2).join(' | ')}`, 500), { indent: 8 });
        doc.moveDown(0.2);
      }
      if (a.headers?.security?.length) {
        doc.font('Helvetica-Bold').text('Security headers:');
        doc.font('Helvetica');
        for (const h of a.headers.security) doc.text(pdfText(`• ${h.name}: ${h.present ? `present${h.value ? ` (${String(h.value).slice(0, 140)})` : ''}` : `absent${h.note ? ` — ${h.note}` : ''}`}`, 450), { indent: 8 });
        doc.moveDown(0.2);
      }
      if (a.cookies?.length) {
        doc.font('Helvetica-Bold').text('Cookies (values redacted):');
        doc.font('Helvetica');
        for (const c of a.cookies) doc.text(pdfText(`• ${c.name}: Secure=${c.secure}, HttpOnly=${c.httpOnly}, SameSite=${c.sameSite || 'unset'}, Path=${c.path || 'unset'}${c.prefix ? `, prefix=${c.prefix}` : ''}`, 400), { indent: 8 });
        doc.moveDown(0.2);
      }
      if (a.redirects?.length) {
        doc.font('Helvetica-Bold').text('Redirect chain:');
        doc.font('Helvetica');
        for (const r of a.redirects) doc.text(pdfText(`• ${r.status}: ${r.from} -> ${r.to}${r.blocked ? ' (blocked)' : ''}`, 500), { indent: 8 });
        doc.moveDown(0.2);
      }
      if (a.observations?.length) {
        doc.font('Helvetica-Bold').text('Other observations:');
        doc.font('Helvetica');
        for (const o of a.observations.slice(0, 30)) doc.text(pdfText(`• ${o}`, 500), { indent: 8 });
      }

      if (a.interpretation) {
        const i = a.interpretation;
        heading(doc, '5. NEXA intelligence interpretation');
        kv(doc, 'Provider', i.usedGroq ? `Groq-assisted (${i.model}) — evidence-grounded, cannot alter findings or score` : `Deterministic local fallback — no Groq model call${i.fallbackReason ? ` (${i.fallbackReason})` : ''}`);
        kv(doc, 'Summary', i.summary || '');
        kv(doc, 'Executive summary', i.executiveSummary || '');
        kv(doc, 'Plain-language view', i.plainLanguage || '');
        if (i.priorities?.length) {
          doc.moveDown(0.25).font('Helvetica-Bold').text('Suggested remediation order (decision support):');
          doc.font('Helvetica');
          i.priorities.forEach((p, idx) => {
            const finding = (a.findings || []).find((f) => f.id === p.findingId);
            doc.text(pdfText(`${idx + 1}. ${finding ? finding.title : p.findingId} — ${p.whyFirst}${p.remediation ? ` Remediation: ${p.remediation}` : ''}`, 700), { indent: 8 });
          });
        }
        if (i.correlations?.length) {
          doc.moveDown(0.2).font('Helvetica-Bold').text('Possible relationships:');
          doc.font('Helvetica');
          for (const c of i.correlations) doc.text(pdfText(`• ${(c.findingIds || []).join(', ')} — ${c.insight}`, 500), { indent: 8 });
        }
        if (i.caveats?.length) {
          doc.moveDown(0.2).font('Helvetica-Bold').text('Caveats:');
          doc.font('Helvetica');
          for (const c of i.caveats) doc.text(pdfText(`• ${c}`, 400), { indent: 8 });
        }
      }

      heading(doc, `${a.interpretation ? '6' : '5'}. Scope, evidence and limitations`);
      kv(doc, 'Scope limitation', 'Authorisation was confirmed for this target. Only external, unauthenticated checks listed above were performed. No exploitation, credential attacks, fuzzing or destructive testing occurred.');
      for (const l of a.limitations || []) {
        ensureSpace(doc, 24);
        doc.text(pdfText(`• ${l}`, 700), { indent: 8 });
      }
      ensureSpace(doc, 40);
      doc.moveDown(0.5).font('Helvetica-Oblique').fontSize(8).fillColor('#555555').text(pdfText('Generated by NEXA AAI Website Security Intelligence Lab. Verify findings and potential vulnerability matches before making operational decisions. No API keys, credentials or cookie values are included.', 700));

      doc.end();
    } catch (err) {
      reject(err);
    }
  });
}
