# NEXA Website Security Intelligence Lab — Implementation Audit

**Project:** NEXA AAI — Advanced Cybersecurity Intelligence and Unified AI
**Module:** Website Security Intelligence Lab (`/website-security`)
**Architecture:** ONE BRAIN. DIFFERENT FUNCTIONALITIES. ONE INTELLIGENCE.
**Audit date:** 2026-12-26
**Audit type:** Implementation + verification record. Only claims that were actually built and executed are marked verified.

---

## 1. Implemented features (verified)

### Configuration and secrets
- `server/config.mjs` loads the **existing root `.env` once at backend startup** with a custom parser (quotes, `export`, inline comments, no shell interpolation). Existing `.env` was **not modified or replaced**; no second `.env` was created.
- Supported keys read from `.env`: `GROQ_API_KEY` (server-side only), `GROQ_MODEL`, `NEXA_GROQ_ENABLED`, `WHISPER_SIZE`. Values are never logged or returned.
- `.env.example` created with placeholders only; `.env` remains listed in `.gitignore` (already present).
- `GET /api/website-lab/config` and `/api/health` expose only sanitized metadata: enabled/configured/ready, model name, whisper size, lab policy, and a status note. The API key is never serialized to any API response. Tests assert the public payload does not contain the loaded key.
- Groq disabled (`NEXA_GROQ_ENABLED=false` in the existing `.env`) → zero Groq network calls; all website reasoning uses the deterministic local fallback. Verified by tests.

### Real security assessment engine
- `server/engine/website/safety.mjs`:
  - URL normalisation/validation: http/https only, no embedded credentials or control characters, public mode restricted to ports 80/443.
  - SSRF protection using `ipaddr.js`: public **unicast only**; blocks loopback, private, link-local, metadata (169.254.169.254), CGNAT, multicast, reserved, IPv6 ULA/link-local and mixed public+private DNS answers.
  - `resolveAndValidate` resolves every hostname and rejects mixed/private results; connection uses a **pinned lookup** so the validated IP is the connected IP.
  - Redirect handling is manual: every `Location` is re-normalised, re-resolved and re-validated; blocked redirects are reported as findings and **never contacted**. Max redirects, timeouts, per-origin spacing and response-size caps enforced.
  - Explicit, separately configured loopback **laboratory mode** (`NEXA_WEBSITE_LAB_LOCAL_MODE=true`), restricted to `127.0.0.1` / `localhost` / `::1`, explicit non-privileged ports, optional `NEXA_WEBSITE_LAB_PORTS` allowlist. Not silently enabled.
- `server/engine/website/websiteChecks.mjs` + `server/engine/website/websiteScan.mjs` implement real checks with evidence records:
  - **HTTPS/TLS:** scheme/https availability, plaintext HTTP detection, `tlsSocket` certificate snapshot (subject, issuer, validity, SAN, SHA-256 fingerprint), chain/hostname/expiry validation via Node TLS, self-signed/untrusted/expired/not-yet-valid findings, expiring-soon warning, negotiated protocol/cipher checks, HTTPS→HTTP redirect downgrade detection, public-mode HTTP→HTTPS redirect enforcement check.
  - **HTTP security headers:** CSP presence + unsafe-inline / unsafe-eval / wildcard-source weaknesses; HSTS presence/max-age (not tested on HTTP); X-Content-Type-Options presence/value; X-Frame-Options with CSP frame-ancestors compensation; Referrer-Policy (missing/unsafe-url); Permissions-Policy; CORP informational.
  - **Cookies:** `Set-Cookie` attribute parsing with **value redaction**; missing HttpOnly/Secure/SameSite; `__Host-`/`__Secure-` prefix violations; session-like cookie severity escalation. Cookie values are never stored, returned, sent to Groq or included in reports.
  - **DNS & email security:** SPF (missing, +all permissive, ?all neutral, no-all, >10 lookup mechanisms), DMARC (missing, monitor-only p=none, invalid, enforcing), DKIM key discovery at common selectors (absence stated as inconclusive), DNSSEC delegation via Cloudflare DoH DS query (unverified reported honestly). Loopback/IP targets mark DNS as not tested and reduce coverage.
  - **Public exposure:** fixed-path HEAD-only probes for `/.env`, `/.git/HEAD`, `/backup.zip`, `/db.sql.bak`, `/server-status` (bodies never downloaded; POTENTIAL findings; HTML soft-404 heuristics); directory-listing detection for `/admin/`, `/uploads/`; JavaScript source-map discovery/validation for same-origin scripts; `robots.txt` review.
  - **Fingerprinting:** evidence-based detection from Server / X-Powered-By / X-Generator headers, meta generator, DOM markers, public asset filenames, HTML comments; version recorded only when explicitly observed.
  - **Vulnerability intelligence:** bundled curated snapshot (jQuery <3.5.0 CVE-2020-11022/11023; Bootstrap <3.4.1 CVE-2019-8331) matched only against observed versions and always classified **POTENTIAL**, never confirmed exploitability; optional live OSV API enrichment via `NEXA_WEBSITE_LAB_LIVE_OSV=true` (disabled by default; not exercised live in this environment).
- Finding schema includes all required fields: title, severity, verification status, affected endpoint/component, technical evidence, explanation, potential impact, remediation recommendation, confidence, CWE/CVE/CVSS (where applicable), references and intelligence source.
- **Transparent scoring** (max 95): penalty from severity weight × verification factor × confidence factor, multiplied by a coverage factor; returns score, rating, severity/verification distributions, raw penalty and methodology text. Cancelled/failed assessments receive `score: null`.

### Background jobs, progress, cancellation, history
- In-process job orchestration in `server/engine/website/service.mjs`: queued → running → completed / failed / cancelled; stage/progress/message persisted after each update; UI polls live progress.
- Cancellation aborts the in-flight request via `AbortController` (verified against a delayed HTTP server: cancelled promptly, partial findings kept, `score: null`, no score/report).
- Single active assessment per session (409 on concurrent start); creation rate limit 12 per 10 minutes per session (in-memory); overall scan deadline and per-request timeouts.
- Assessment persistence in `server/store.mjs` (`website-assessments.json` in runtime dir), history summaries and session ownership checks (different session receives 404 for get/ask/interpret/report/compare/delete).
- Deletion of completed/cancelled assessments; running assessments must be cancelled first.
- Comparison with previous completed assessment for the same host/port/environment in the session: score delta, new findings, no-longer-detected findings, persisting findings, stable IDs matched; explicit `/api/website-lab/compare?a=&b=` endpoint. Verified with a server that toggles `X-Content-Type-Options` between runs.
- Completed assessments add a **`website` saved report** (`/api/reports?kind=website`) and (when session memory is enabled) a **session artifact** for brain/voice follow-ups.

### Groq interpretation (optional, server-side)
- `server/engine/groq.mjs`: OpenAI-compatible Groq chat-completions client using `GROQ_MODEL` dynamically, `NEXA_GROQ_ENABLED`, timeout, bounded retry for 429/5xx/network errors, strict JSON parsing, schema validation, dropping unknown finding IDs, disabling key in client responses. No API key in logs, errors or responses. 401/403 no retry.
- Sanitized model evidence builder (`buildModelEvidence`) includes only assessment reference/target, score, coverage, checks, technologies, findings and limitations — no cookie values, raw HTML, response bodies or secrets.
- If Groq is disabled, not configured, times out, returns 401/429/5xx/invalid JSON/invalid schema → deterministic local fallback (`server/engine/website/interpretation.mjs`) covering summary, executive summary, plain language, remediation priorities, rule-based correlations and caveats. Fallback reason recorded and shown in UI/report.
- Groq output cannot modify scanner findings, checks, coverage or score (verified by comparing stored assessment before/after interpret/ask/brain call).
- `POST /api/website-lab/assessments/:id/interpret` caches interpretation; `force: true` regenerates; `POST .../ask` answers follow-ups with validated `citedFindingIds` and follow-up questions.

### Unified NEXA integration
- `server/engine/brain.mjs`: new `website_explain` intent and handler; `website_security` + `groq_reasoning` registry entries; honest disclosure updated (deterministic core, optional Groq only for website evidence). Brain routes website follow-ups ("most serious weaknesses", "why is this finding dangerous", "fix first", "what changed", "explain this report in simple language", score/coverage/limitations questions) to stored assessment evidence via the service. No artifact → explicit clarification, no fabricated assessment, zero tools claimed.
- Dynamic response fields: `modelConnected: true` and `interpretationProvider: { provider: 'groq', model, usedFor: 'website assessment evidence interpretation only' }` when Groq actually answered; otherwise deterministic/local. `toolsUsed` lists `groqInterpretation` or `localWebsiteInterpretation` accordingly.
- Voice integration reuses existing browser Voice Intelligence + shared session: completed assessment artifacts let spoken/text questions route to the same website answer service. `WHISPER_SIZE` preserved in config/public metadata. **No server-side Whisper transcription service exists in this codebase** (see Partially implemented / Limitations).

### Reports
- `server/engine/website/report.mjs`: real **PDF** (PDFKit), **JSON** and **Markdown** report generation with assessment reference, target, date, scope, environment, checks, findings, severity/verification, technical evidence, remediation, score/methodology, coverage, technologies, headers, redacted cookies, TLS/DNS/exposure summaries, interpretation (if present), limitations and disclaimer.
- Endpoint `GET /api/website-lab/assessments/:id/report?format=pdf|json|md` returns attachments for the owning session; validated PDF begins `%PDF-` (>29 KB in lab test). No API key, cookie value or `.env` body in reports (tested).

### Frontend
- `src/pages/WebsiteSecurityLab.tsx` (route `/website-security`, nav "Website Security Lab"): URL input, mandatory authorisation checkbox, start/stop, live progress bar/stage/checks, config strip (Groq status/model/disabled note, target policy, voice/Whisper note), history panel, score gauge, severity/verification/coverage stats, score methodology, comparison card, findings explorer with severity/verification/search filters and expandable evidence cards, checks & evidence tab (headers, TLS, DNS, cookies redacted, exposure, technology, observations), NEXA intelligence tab (provider badge, summary/executive/plain language, priorities, correlations, caveats, regenerate, suggested questions, grounded Q&A with citations/follow-ups), PDF/JSON/Markdown downloads, Ask NEXA integration, "Ask NEXA why this matters", responsive/mobile.
- `scripts/dev.mjs`: `npm run dev:lab` starts API + Vite + synthetic lab targets (loopback only); `npm run lab:website` runs only the lab targets.
- `server/websiteLabTarget.mjs`: intentionally vulnerable HTTP + self-signed HTTPS lab sites (synthetic; loopback only) with cert/key fixture in `server/data/websiteLabTls/` (test-only self-signed certificate).

---

## 2. Partially implemented / limited

| Item | Status and exact limitation |
| --- | --- |
| DNS checks | SPF/DMARC policy parsing covers common configurations (not full RFC validation or DNS lookup count across include trees); DKIM only tries common selectors and may miss custom ones; DNSSEC checks DS presence via a single Cloudflare DoH probe, not full chain validation. Public-domain DNS was unit-tested via injected resolver/rule tests; live public DNS was not exercised during automated tests to keep them offline. |
| TLS inspection | Certificate fields come from the single negotiated Node.js connection; chain validation uses Node's trust store. No Certificate Transparency, OCSP/CRL revocation, full cipher enumeration, HSTS preload list check, or testing of legacy protocols below Node's default minimum. |
| Vulnerability intelligence | Bundle snapshot contains 2 curated advisories (jQuery, Bootstrap). Optional OSV live lookup is implemented for recognised npm-named packages but disabled by default and not tested against the live OSV service. No NVD API or vendor-advisory crawling. |
| Exposure checks | Fixed path list only; no general content discovery, crawling or authenticated routes. Sensitive-file probes use HEAD only (documented POTENTIAL, soft-404 HTML heuristic); some servers reject HEAD and would be recorded as error/observations, not probed via GET. |
| Source maps | Direct `<script src>.map` candidates only (max 3 same-origin scripts); does not parse inline `sourceMappingURL` from fetched JavaScript. |
| Groq live verification | Existing `.env` has `NEXA_GROQ_ENABLED=false`, so **no live Groq API request was made**. All Groq behaviour (success, schema, 401, 429 retry, 5xx retry, timeout, invalid JSON) was verified with injected fetch implementations at unit/service/API level. Real provider latency, quotas and exact `openai/gpt-oss-120b` output adherence remain to be verified once enabled by the owner. |
| Voice / Whisper | Voice follow-ups reuse the existing browser speech console and shared brain session. `WHISPER_SIZE=small` is preserved and exposed as metadata, but there is **no server-side Whisper integration in the existing codebase**; nothing was invented to claim it works. |
| Assessment persistence/jobs | JSON store and in-memory job map. A server restart while an assessment is running will leave the persisted status at its last update rather than resume the job. |
| Rate limiting | Per-process in-memory limits only (single-flight per session + 12 creations/10 min). Not shared across multiple processes. |
| Session ownership | Uses the existing `X-Nexa-Session` header (client-generated local session ID, not authenticated accounts). This prevents cross-session visibility within the prototype but is not production authentication/authorisation. |

---

## 3. Planned (not implemented, not claimed)

- Server-side Whisper transcription for uploaded/generated audio and real voice-note attachments.
- Authenticated user accounts, organisation roles and access control beyond the local session header.
- Database-backed persistence, distributed job queue/workers and restart-safe job recovery.
- Live OSV/NVD/vendor advisory integration with caching and rate-limit handling; broader curated vulnerability dataset (WordPress, CMS plugins, server software versions).
- Certificate Transparency lookup, OCSP stapling/revocation checks, full TLS configuration scan, CAA checks.
- Scheduled re-assessments, continuous monitoring and alerting on changes.
- Phishing/safe-browsing reputation feeds and domain-age/WHOIS enrichment (would require external providers).
- Fine-tuning or custom model hosting — Groq remains an optional interpretation provider, not a training pipeline.

---

## 4. Files changed / added

### New files
- `server/config.mjs`
- `server/engine/groq.mjs`
- `server/engine/website/safety.mjs`
- `server/engine/website/websiteChecks.mjs`
- `server/engine/website/vulnIntel.mjs`
- `server/engine/website/websiteScan.mjs`
- `server/engine/website/interpretation.mjs`
- `server/engine/website/report.mjs`
- `server/engine/website/service.mjs`
- `server/websiteLabTarget.mjs`
- `server/data/websiteLabTls/cert.pem`, `server/data/websiteLabTls/key.pem` (synthetic loopback lab self-signed fixture only)
- `scripts/website-lab-target.mjs`
- `src/pages/WebsiteSecurityLab.tsx`
- `tests/websiteLab.test.mjs`
- `tests/websiteLabGroq.test.mjs`
- `.env.example`
- `docs/NEXA_WEBSITE_SECURITY_LAB_AUDIT.md` (this file)

### Modified files
- `server/app.mjs` — config wiring, website-lab endpoints, report kind `website`, brain website-service injection, safe health/capabilities metadata.
- `server/store.mjs` — website assessment persistence, history/summaries, ownership-scoped retrieval/deletion, stats.
- `server/engine/brain.mjs` — website intent/handler, dynamic Groq/local provider fields, capability registry entries (`website_security`, `groq_reasoning`), disclosure/label accuracy.
- `server/index.mjs` — safe startup mode label (no secrets).
- `scripts/dev.mjs` — `--lab` mode starts local lab target.
- `package.json`, `package-lock.json` — dependencies + `dev:lab`, `lab:website` scripts.
- `README.md` — Website Lab, Groq config, lab commands, API, tests, limitations.
- `src/App.tsx`, `src/components/Layout.tsx` — route + navigation.
- `src/components/ChatThread.tsx`, `src/pages/Overview.tsx`, `src/pages/NexaBrain.tsx`, `src/pages/Reports.tsx`, `src/pages/NexaDemo.tsx`, `src/lib/types.ts` — provider labels, Website Lab discovery cards/route/report kind, Groq disclosure accuracy.

### Unchanged intentionally
- **`.env`** — read-only in this work; values were not edited, printed or committed. `.env` was already git-ignored.
- Existing unrelated NEXA workspaces (code analysis, lab target, network, forensics, threat intelligence, incident response, learning, memory, voice, research, humanoid concept) — preserved; existing test suite still passes.

---

## 5. Dependencies added

Runtime:
- `pdfkit` — real PDF report generation.
- `ipaddr.js` — IP parsing and SSRF range classification.
- `node-html-parser` — HTML parsing for generator/meta/script discovery.

No dependency was added for `.env` loading (custom loader reading the existing file). No external AI SDK was added (Groq is called via Node's built-in `fetch` to its OpenAI-compatible REST endpoint).

---

## 6. Environment variables used

| Variable | Source | Purpose |
| --- | --- | --- |
| `GROQ_API_KEY` | existing `.env` (secret; server-only) | Bearer token for optional Groq interpretation; never returned/logged |
| `GROQ_MODEL` | existing `.env` | Model identifier used dynamically in Groq requests |
| `NEXA_GROQ_ENABLED` | existing `.env` | Enables/disables Groq interpretation; `false` in current `.env` |
| `WHISPER_SIZE` | existing `.env` | Preserved/displayed as configuration for future Whisper; not connected to any service |
| `NEXA_WEBSITE_LAB_LOCAL_MODE` | optional environment (not set in `.env`; used by `dev:lab` and tests) | Enables isolated loopback laboratory target mode |
| `NEXA_WEBSITE_LAB_PORTS`, `WEBSITE_LAB_HTTP_PORT`, `WEBSITE_LAB_HTTPS_PORT` | optional | Lab port allowlist / local target ports |
| `NEXA_WEBSITE_LAB_LIVE_OSV` | optional (default false) | Enables optional live OSV advisory lookup |
| `GROQ_TIMEOUT_MS`, `GROQ_MAX_OUTPUT_TOKENS`, `GROQ_BASE_URL` | optional | Bounded Groq client settings |
| `PORT`, `HOST`, `NEXA_DATA_DIR`, `NEXA_SERVE_STATIC` | pre-existing app config | Unchanged |

No secret values appear in this audit, logs, API responses, browser bundles or reports.

---

## 7. Tests executed and actual results

Environment: Windows, Node v25.9.0, npm 11.12.1, Chrome headless available for UI smoke.

| Command / activity | Result |
| --- | --- |
| `npm test` (`node --test tests/*.test.mjs`) | **60 tests, 60 pass, 0 fail** (audit-time run; re-run after post-implementation verification: **65/65 pass**) |
| `npx tsc --noEmit` | **Pass** (no errors) |
| `npm run build` | **Pass** (Vite production build; only >500 KB chunk warning) |
| Headless-browser smoke of Website Lab + routes (Playwright + local lab targets) | **Pass**: open page, run authorised local HTTP assessment, inspect finding evidence, checks & evidence tab, local deterministic interpretation, Q&A, PDF download validated (`%PDF-`, >5 KB), Ask NEXA drawer grounded answer, history, other routes healthy, mobile layout; **0 console/page errors** |

New automated test files:
- `tests/websiteLab.test.mjs` (8 tests): `.env` loading/secrets safety/env parsing; target/port/scheme/IP validation; DNS private/mixed/rebinding policy; loopback lab scope; SPF/DMARC/cookie-redaction parsers; full real HTTP lab assessment via API (classification, scoring, notifications, redaction, interpretation, Q&A, PDF/JSON/MD reports, saved report/artifact, cross-session isolation); real HTTPS self-signed lab target (certificate finding, TLS metadata, HSTS, no false plaintext finding).
- `tests/websiteLabGroq.test.mjs` (13 tests): Groq disabled zero-call; dynamic model request + structured validation + unknown finding ID filtering; answer validation; 401/429/5xx/timeout handling/retry bounds; local fallback on disabled/failure; Groq service success; public-mode API blocks private/loopback/ports/schemes and DNS-resolved private; blocked redirect never followed; single-flight + cancellation with slow in-flight server; repeated-assessment comparison with resolved finding + score delta; brain website routing with Groq disabled; Groq-enabled API integration verifying scanner-first, evidence-only prompt, filtered citations, unchanged findings/score, no key/cookie leakage; brain no-artifact refusal.

Pre-existing tests: 39 tests continued to pass unchanged after integration (total 60).

Not executed (explicitly):
- No live Groq API call (`NEXA_GROQ_ENABLED=false` in existing `.env`; injected fakes exercised success/failure paths).
- No live OSV API call (optional feature disabled).
- No public-internet website scan was performed; all real checks were exercised against controlled loopback HTTP/HTTPS lab targets and local toggle/slow/redirect servers.

---

## 8. Security limitations (product-level)

- External, unauthenticated black-box view only; cannot prove a website is secure or insecure; score is capped at 95 and is transparent but still heuristic.
- Version-based vulnerability matches and HEAD-only exposure probes are POTENTIAL leads only; no exploitation was attempted; confirm on the authorised target before remediation decisions.
- A UNABLE-TO-ASSESS or not-tested check is not a pass; coverage is displayed separately.
- Header/cookie/DNS observations reflect the single request/resolver path used; CDNs, load balancers, geo-DNS and JS-set cookies can change what an external scanner sees.
- Groq interpretation may contain inaccuracies; it is constrained to supplied finding IDs and must never be treated as scanner evidence.
- Local session header is not authentication; do not use this prototype for multi-tenant or sensitive production assessments.

---

## 9. Remaining production blockers

1. **Real authentication & authorisation**: replace `X-Nexa-Session` with authenticated users/tenants and server-side access control before any hosted use.
2. **Durable storage & job queue**: move assessments, reports, memory and custody to a database/object store; use a persistent worker queue if scans must survive restarts or scale beyond one process.
3. **Distributed rate limiting / abuse controls**: current limits are per-process in-memory; add edge rate limiting, per-user quotas and SSRF egress controls at the network layer (defence in depth).
4. **Live Groq verification**: enable in a controlled run with the owner's key, verify model availability/quota/cost, JSON reliability on `openai/gpt-oss-120b`, prompt-injection resilience on real-world content, and add content logging/redaction policy.
5. **DNS/TLS depth**: add robust DNS validation (SPF include recursion, DMARC alignment, more DKIM selectors), DNSSEC validation, CT/revocation/cipher/TLS config scanning via maintained tooling.
6. **Expanded vulnerability intelligence**: live OSV/NVD/vendor feeds with caching, more tech signatures and version evidence validation; explicit data-source provenance.
7. **Whisper/voice**: implement and test a real server-side transcription service (using configured `WHISPER_SIZE`) if server-side voice is required; browser speech APIs are not equivalent to server transcription.
8. **Report/branding hardening & accessibility review**: complete accessibility audit (contrast/focus/screen readers), PDF font embedding for full Unicode, and retention/deletion policy for reports.
9. **Independent security review**: SSRF/DNS-rebinding threat model review, fuzzing uploads/URL parsing, dependency audit, and legal/abuse policy for public-target scanning terms before launch.

---

*Audit authored from the actual implementation and test runs above; no external model was used to generate this audit.*


---

## Post-implementation verification note (2026-12-26, later same session)

The audit above reflects the point-in-time Website Lab implementation. The follow-up verification run added `tests/verification.test.mjs` (total **65 tests, 65 pass**), repeated typecheck/build, performed an authorised public scan of `https://example.com/` (completed, coverage 100% via Cloudflare DoH TXT/DS fallback, score 49 Weak, 8 findings), made real Groq calls via temporary `NEXA_GROQ_ENABLED=true` env override without editing `.env` (interpretation and Q&A succeeded, with one transient HTTP 400 on an earlier attempt noted), and exercised the Voice console in headless Chrome. Real microphone transcription was not confirmed automatically. See `docs/NEXA_POST_IMPLEMENTATION_VERIFICATION.md` for exact commands, results, labels and remaining limitations. The live online OSV lookup remains unexercised.
