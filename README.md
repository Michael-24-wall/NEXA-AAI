# NEXA AAI — Advanced Cyber Intelligence Prototype

> **ONE BRAIN. DIFFERENT FUNCTIONALITIES. ONE INTELLIGENCE.**

A standalone, working prototype of **NEXA AAI**: one deterministic central intelligence that coordinates specialised defensive cybersecurity capabilities, shared evidence, persistent knowledge, structured research and human-centred explanation.

This is a **local demonstration prototype**, not a production security platform. It is intentionally honest about what works today, what is heuristic or synthetic, and what remains research and development. **The core is deterministic and uses no external LLM.** Optional **Groq** interpretation is integrated for **website-assessment evidence only** (when enabled in the existing `.env`); when disabled or unavailable, NEXA falls back to deterministic local reasoning. The "intelligence" is real, inspectable software: deterministic routing, real local analysis engines (including a real Website Security Intelligence Lab, a local post-quantum cryptographic inventory engine and an adaptive autonomy policy evaluator), retrieval, evidence validation, template-based explanation and validated Groq-assisted interpretation. The agreed enterprise target direction is documented in `docs/NEXA_TARGET_ARCHITECTURE.md` as a roadmap, not as current production capability.

The current frontend is a **narrative prototype about NEXA**: a full-screen intelligence architecture homepage plus Architecture, Capabilities, Roadmap, NEXXA (the humanoid companion) and Demo pages, with no forms or test workspaces exposed. The engine workspaces described below remain in the backend/repository for reference and automated tests.

![NEXA intelligence architecture](docs/screenshots/home-architecture-desktop.png)

> This workspace contains the single standalone NEXA AAI cybersecurity and unified-intelligence prototype.

---

## Quick start

**Prerequisites:** Node.js 20 or newer (developed and tested on Node 25) and npm. Works on Windows, macOS and Linux.

```bash
npm install
npm run dev
```

Open **http://localhost:5173**. The dev script starts:

- the **Vite frontend** on port `5173`, and
- the **NEXA backend + local lab targets** on port `8787` (proxied by Vite under `/api`).

### Production-style run (one server, one port)

```bash
npm run build
npm start
```

Open **http://127.0.0.1:8787**. The Node backend serves the built React application, the API and the loopback lab targets from the same origin.

### Scripts

| Script | What it does |
| --- | --- |
| `npm run dev` | Starts backend (8787) + Vite dev server (5173) together |
| `npm run dev:web` | Vite only (expects backend on 8787) |
| `npm run dev:server` | Backend + lab targets only |
| `npm run build` | TypeScript check (`tsc --noEmit`) + production Vite build |
| `npm start` | Serves `dist/` + API + lab from port 8787 |
| `npm test` | Automated engine and API tests (`node --test`) |
| `npm run test:all` | `typecheck` + `test` + `build` |

### Environment variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `8787` | Backend port (use `npm start` to serve the built UI on this port) |
| `HOST` | `127.0.0.1` | Backend bind address |
| `NEXA_DATA_DIR` | `server/.runtime` | Local JSON store for knowledge, reports, sessions and custody records |
| `NEXA_SERVE_STATIC` | enabled | Set `0` to disable serving `dist/` from the backend |

Persistent state is plain JSON created on first run in `server/.runtime/` (git-ignored). Nothing is sent anywhere.

---

---

## Website Security Intelligence Lab

Route: **`/website-security`** (Cyber Intelligence Centre group).

A working, testable external security assessment system for websites the user owns or is explicitly authorised to test. **All technical evidence is collected independently by the scanner using real network checks** — Groq (when enabled) only interprets the stored evidence afterwards and can never scan, change findings or alter the score.

![Website Security Lab — authorised assessment form and local lab targets](docs/screenshots/website-lab-start.png)
![Website Security Lab — score, findings explorer and evidence-backed results](docs/screenshots/website-lab-results.png)
![Website Security Lab — evidence-grounded Q&A and interpretation](docs/screenshots/website-lab-qa.png)

### What the engine actually does

| Area | Real checks and evidence |
| --- | --- |
| **Transport & TLS** | HTTPS availability, certificate chain/hostname/expiry validation from the Node.js TLS handshake, certificate subject/issuer/validity/SAN/fingerprint metadata, negotiated protocol/cipher, plaintext HTTP detection, HTTP→HTTPS redirect enforcement. |
| **HTTP security headers** | Content-Security-Policy (presence plus unsafe-inline/unsafe-eval/wildcard weakening), HSTS (presence, max-age, includeSubDomains observation), X-Content-Type-Options, X-Frame-Options (with CSP frame-ancestors compensation), Referrer-Policy, Permissions-Policy, Cross-Origin-Resource-Policy (informational). |
| **Cookies** | Parses Set-Cookie attributes on the primary response; flags missing HttpOnly / Secure / SameSite and __Host-/__Secure- prefix violations. **Cookie values are redacted and never stored, returned, sent to Groq or placed in reports.** |
| **DNS & email security** | TXT-based SPF policy evaluation (+all, neutral, no-all, missing, lookup limit), DMARC (missing, p=none, invalid, enforcing), DKIM key discovery at common selectors (inconclusive if absent), DNSSEC delegation via Cloudflare DNS-over-HTTPS DS probe (limitations stated). |
| **Public exposure** | Conservative fixed-path checks: `/.env`, `/.git/HEAD`, `/backup.zip`, `/db.sql.bak`, `/server-status` use **HEAD only** (bodies are never downloaded, findings are POTENTIAL); directory listing detection on `/admin/` and `/uploads/`; JavaScript source-map discovery and validation; `robots.txt` review (informational). |
| **Technology fingerprinting** | Evidence-based detection from Server / X-Powered-By headers, meta generator handles, DOM markers, public asset filenames and HTML comments; explicit version only when observed. |
| **Vulnerability intelligence** | Bundled curated snapshot (jQuery <3.5.0 CVE-2020-11022/11023; Bootstrap <3.4.1 CVE-2019-8331) matched only against observed version evidence and always labelled **POTENTIAL** — never CONFIRMED exploitability. Optional live OSV API enrichment (`NEXA_WEBSITE_LAB_LIVE_OSV=true`). |
| **Scoring** | Transparent formula `clamp((100 − penalty) × coverage factor, 0, 95)` where penalty = Σ severity weight × verification factor × confidence factor. Maximum is 95; coverage, severity distribution, verification distribution and methodology are shown in the UI and every report. |

### Finding classification

Every finding carries: title, severity (`critical`/`high`/`medium`/`low`/`informational`), verification status (`CONFIRMED`, `POTENTIAL`, `NOT VERIFIED`, `NOT TESTED`, `INFORMATIONAL`), affected endpoint, technical evidence summary and evidence records, explanation, potential impact, recommended remediation, confidence, optional CWE/CVE/CVSS and references. `CONFIRMED` findings were directly observed; `POTENTIAL` findings (exposure probes via HEAD, version-based vulnerability matches) require owner confirmation.

### Safety and SSRF protections

- **Authorisation confirmation is mandatory** before an assessment can be created (API rejects without it).
- **Target validation:** only `http://` / `https://`, no embedded credentials or control characters; public mode restricts ports to **80/443**; private, loopback, link-local, metadata, multicast, CGNAT and reserved IP ranges are blocked.
- **DNS pinning & rebinding protection:** hostnames are resolved, **all** returned IPs must be public (a mixed public/private answer is rejected), and the validated IP is pinned for each connection. Every redirect is re-normalised, re-resolved and re-validated before it is followed; blocked redirects are recorded as findings and **never contacted**.
- **Bounded behaviour:** per-request timeout, overall scan deadline, redirect limit, response-size limit (512 KB; source maps 128 KB; directories 64 KB), per-origin request spacing (180 ms), single active assessment per session, assessment creation rate limit (12 per 10 minutes), maximum 10 files elsewhere.
- **No offensive activity:** no exploitation, login attempts, password attacks, brute force, fuzzing, destructive testing or arbitrary port scanning. Sensitive-file probes never download bodies.
- **Separately configured local laboratory mode:** only when the server starts with `NEXA_WEBSITE_LAB_LOCAL_MODE=true` (never silently enabled). Loopback targets are then restricted to `127.0.0.1` / `localhost` / `::1` and an explicit non-privileged port (optionally restricted with `NEXA_WEBSITE_LAB_PORTS`). Public-target SSRF protections remain the default.

### Try it against the controlled local lab

The repository includes an intentionally vulnerable synthetic lab target (HTTP + self-signed HTTPS) plus the NEXA server. No `.env` edits are required:

```bash
npm run dev:lab        # starts API + Vite + synthetic lab targets (loopback only)
```

Open `http://localhost:5173/website-security`, choose a **Vulnerable local lab** example, tick the authorisation confirmation and start. Expected real detections include plaintext HTTP, missing CSP/X-CTO/XFO/Referrer/Permissions headers, insecure cookies, exposed `.env`/`.git/HEAD`/backup/server-status, directory listing, public source map, tech/version disclosure and version-based jQuery/Bootstrap advisory leads. The hardened-style local HTTPS target detects the self-signed certificate and missing HSTS. Alternatively run `npm run lab:website` and start the server with `NEXA_WEBSITE_LAB_LOCAL_MODE=true`.

### Groq integration (optional, configuration-driven)

The existing root **`.env`** is loaded automatically at backend startup (`server/config.mjs`) — no new `.env` is created and no credentials are hardcoded or logged. Supported variables:

```env
GROQ_API_KEY=...
GROQ_MODEL=openai/gpt-oss-120b
NEXA_GROQ_ENABLED=false
WHISPER_SIZE=small
```

- `GROQ_MODEL` is read dynamically; no model name is hardcoded in application code.
- `GROQ_API_KEY` exists only in the backend process. `/api/website-lab/config`, `/api/health`, `/api/capabilities` and all reports never include it.
- `NEXA_GROQ_ENABLED` controls whether Groq is called. When false, missing credentials, invalid keys, timeouts (default 20 s), 429 rate limits or malformed JSON occur, NEXA falls back to deterministic local interpretation and records the fallback reason.
- **Boundary:** Groq receives a sanitised JSON evidence bundle (findings, score, coverage, technologies, limitations — no cookie values, file bodies, raw HTML or API keys) and must return strict JSON. Responses are schema-validated; unknown finding IDs are discarded; priorities/citations can only reference real scanner findings. Interpretation is stored separately and never mutates findings, checks or score.
- Groq is used for: technical summary, executive summary, plain-language explanation, remediation ordering, correlation hints, caveats, and grounded Q&A with cited finding IDs.
- `.env` remains git-ignored; `.env.example` contains placeholders only.

### Voice, memory and unified-brain integration

- Completed assessments are stored as session artifacts (when session memory is enabled) and saved to **Reports** as `website` reports; history is private to the session ID.
- NEXA Brain routes website follow-up questions (`What are the most serious weaknesses?`, `Which issues should I fix first?`, `Why is this finding dangerous?`, `What changed since the previous assessment?`, `Explain this report in simple language`, score/coverage/limitations questions) to the Website Lab service, grounded in stored findings with cited finding IDs.
- **Voice integration:** the existing browser Voice Intelligence console shares the same brain/session; ask questions about a completed assessment by voice where browser speech APIs are supported. `WHISPER_SIZE` is preserved from `.env`, but **no server-side Whisper service is connected in this build** — voice transcription remains browser-based; this is documented rather than claimed.
- Assessment history includes previous-assessments comparison: new findings, no-longer-detected findings, persisting findings and score delta matched by stable finding IDs (plus an explicit `/api/website-lab/compare` endpoint). Comparison is session-scoped.

### Reports and history

- **PDF** (PDFKit), **JSON** and **Markdown** reports downloadable per assessment; include reference, target, date, scope, environment, checks, coverage, score methodology, findings with evidence/verification/remediation, interpretation (if generated), limitations and disclaimer.
- Never includes API keys, credentials, cookie values or sensitive file contents.
- History (`GET /api/website-lab/assessments`), detail, cancel, delete, compare and report downloads all enforce session ownership; another session receives 404 for private records.
- Cancel stops the in-flight request promptly, keeps partial findings for transparency and produces **no score** (`score: null`).

### Website Lab API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/website-lab/config` | Safe configuration metadata (Groq enabled/ready/model, lab mode, voice/Whisper note) — never secrets |
| `POST` | `/api/website-lab/assessments` | `{ url, authorisationConfirmed: true }` → `202` + assessment (rate-limited, single-flight per session) |
| `GET` | `/api/website-lab/assessments` | Session history summaries |
| `GET` | `/api/website-lab/assessments/:id` | Live status/progress + full evidence-results |
| `POST` | `/api/website-lab/assessments/:id/cancel` | Request cancellation of a running assessment |
| `DELETE` | `/api/website-lab/assessments/:id` | Delete a completed/cancelled assessment from history |
| `POST` | `/api/website-lab/assessments/:id/interpret` | Generate/re-generate evidence interpretation (Groq if ready, else local fallback); `{ force: true }` |
| `POST` | `/api/website-lab/assessments/:id/ask` | `{ question }` → evidence-grounded answer with cited finding IDs |
| `GET` | `/api/website-lab/assessments/:id/report?format=pdf\|json\|md` | Download report (completed assessments only) |
| `GET` | `/api/website-lab/compare?a=&b=` | Compare two completed assessments in the same session |

---

## Quantum Security and Adaptive Autonomy (local first slice)

These workspaces are the first local implementation slice of the target architecture in [docs/NEXA_TARGET_ARCHITECTURE.md](docs/NEXA_TARGET_ARCHITECTURE.md). Live SIEM/EDR/IAM/cloud/CA/HSM discovery, shared event-stream infrastructure, tenant isolation, air-gapped packaging and actual response execution remain planned; they are not claimed here.

### Quantum cryptographic intelligence — PQC-IE local slice

Route: **`/quantum-security`** (also reachable from the Cyber Intelligence Centre cards and the sidebar). Engine: `server/engine/quantum.mjs`; samples: `server/data/quantumSamples.mjs`.

- Assesses a declared JSON cryptographic inventory (or a clearly labelled synthetic sample: `legacy-finance`, `hybrid-pilot`, `pqc-ready-reference`) and saves a compact session artifact.
- Deterministically classifies RSA/RS*/PS*, ECC/EdDSA/ES*, finite-field DH/DSA, AES-128/192/256, ChaCha20, SHA-1/MD5, SHA-2/3, FIPS 203 ML-KEM, FIPS 204 ML-DSA, FIPS 205 SLH-DSA, hybrid KEM/signature names and pre-standard PQC labels (Kyber/Dilithium/SPHINCS+/Falcon).
- Produces evidence-linked findings for quantum-vulnerable public-key systems, harvest-now-decrypt-later exposure (sensitive/long-retention confidentiality use), reduced symmetric margin (AES-128; conditional AES-192), deprecated cipher/hash, pre-standard PQC naming, hardcoded cryptography (limited agility) and unrecognised algorithms.
- Returns a transparent 0–100 readiness score/rating, severity counts, unknowns, evidence references and a phased migration plan aligned to **FIPS 203 (ML-KEM)**, **FIPS 204 (ML-DSA)** and **FIPS 205 (SLH-DSA)** with owner approval, interoperability/performance validation and rollback.
- **Hard safety boundaries:** declared inventory only — **no live discovery**, no CA/HSM/cloud/endpoint connectors, **no private key material accepted** (private-key fields, PEM private-key blocks and passphrases reject the inventory with a 400 error), and **no cryptography is changed or rotated**. Samples are synthetic.
- Brain routing: requests such as *“Assess quantum readiness for the legacy finance inventory”* run `assessQuantumInventory`, save a `quantum` artifact and answer from it; *“Explain the quantum findings”* uses the stored artifact. Conceptual questions such as *“What is quantum computing?”* are not routed to the assessment tool.

### Adaptive autonomy policy — evaluation only

Route: **`/autonomy`**. Engine: `server/engine/autonomy.mjs`.

- Implements the five operating levels: **0 Observe**, **1 Analyse**, **2 Recommend**, **3 Controlled action**, **4 Restricted critical action**.
- Evaluates proposed actions against verified evidence + confidence (0.80 gate), incident severity, potential impact, asset criticality, essential-service status, reversibility, explicit response permission and organisational policy ceiling.
- Outcomes: read-only allowed, advisory recommendation, auto-allowed under policy (Level 3 only when every gate passes), human approval required, or denied. Level 4 always requires explicit human approval regardless of confidence; a high-confidence prediction without verified evidence can never auto-authorise a controlled action.
- Returns reasons, safeguards, recovery path and an audit-ready decision record with `executed: false`.
- **Hard safety boundary:** policy evaluation only. There are no EDR, SIEM, identity, firewall, cloud or AI-agent connectors; no action is executed, queued or simulated. The interface can evaluate proposed actions, not perform containment.

---

## What is real, what is heuristic, what is planned

The application exposes this honestly in the UI (Overview, NEXA Brain capability registry, and every workspace's notes).

### Real, implemented and tested

| Capability | Implementation | Honest boundaries |
| --- | --- | --- |
| **NEXA Brain orchestration** | Deterministic intent classifier, capability registry, evidence gathering from session artifacts + local knowledge, real tool invocation, validation, template explanation, 7-stage trace | Not an LLM. Ambiguous phrasing falls back to clarification or the research workflow. |
| **Security Code Analysis** | Built-in pattern/heuristic SAST engine: ~35 rules, comment skipping, confidence, CWE + OWASP mapping, dependency advisory matching | Pattern-based; no AST or data-flow analysis. Multi-line constructs can be missed. Semgrep is detected but never invoked. |
| **Lab Vulnerability Assessment** | Dynamic HTTP GET checks against two synthetic apps served on `127.0.0.1:/lab/`: security headers, cookie flags, exposed dev endpoints (`/.env`, `/server-status`, `/debug`, `/.git/config`), `X-Powered-By`, bundled dependency advisories | Loopback only, benign fixed requests. Safety guard rejects external hosts. No exploitation, fuzzing or port scanning. |
| **Network Security Intelligence** | Static analyser for iptables/ufw, `sshd_config`, `docker-compose.yml` and topology JSON: default-deny, exposed ports, SSH hardening, container privilege, segmentation, legacy protocols | Static review of supplied files only. No packets sent, no live device inspection. |
| **Digital Forensics** | SHA-256 / SHA-1 / MD5 hashing, magic-byte file typing, metadata, syslog + Apache/Nginx combined + ISO timestamp parsing, timeline, indicator extraction, temporal correlation rules, chain-of-custody record | Read-only in-memory processing of uploaded bytes; original unmodified. Correlations are investigative leads, not proof of compromise. |
| **Threat Intelligence** | Refanging, IOC extraction/validation (IPv4, domain, URL, MD5/SHA-1/SHA-256, email, CVE), transparent confidence factors, relationship graph, synthetic campaign matching, optional live DNS | Bundled campaign `SAMPLE-CAMPAIGN-01 “GoldFox”` is **invented synthetic training data** on reserved ranges. No commercial feed, passive DNS, WHOIS/RDAP or reputation API. Live enrichment is DNS only and opt-in. |
| **Incident Response** | Evidence organiser: overview, severity rationale, impact areas, evidence register, timeline, category-mapped containment/recovery recommendations, lessons-learned prompts, human approval gate, saved report | Nothing is executed. Every recommendation requires named human approval. Playbook is fixed defensive mappings. |
| **Research Workflow** | Objective decomposition, local knowledge retrieval with excerpts, concept/same-entry comparison tables, gap detection, curated reference listing, saved markdown report | **No live web search, academic database or external model.** References are listed, not fetched. Synthesis is deterministic templates over retrieved excerpts. |
| **Knowledge & Memory** | Persistent local knowledge library (24 curated entries + user notes with source attribution), saved reports, session artifacts, session facts, custody records | Keyword/token retrieval with exact + conservative prefix matching, not semantic embeddings. Local single-user store, not a database. |
| **Quantum Cryptographic Intelligence (PQC-IE local slice)** | Supplied-inventory algorithm classification, HNDL exposure, AES/hash/cipher and crypto-agility findings, readiness score, FIPS 203/204/205 migration phases, private-key rejection | Declared inventory metadata only. No live discovery, CA/HSM/cloud connectors, private key collection or automatic cryptographic changes. Classification is heuristic from declared names. |
| **Adaptive Autonomy Policy (local slice)** | Five levels, permission/evidence/risk gates, policy ceiling, reasons, safeguards, recovery path and audit-ready decision record | Evaluation only — no action execution, queueing or live connectors. Baseline policy thresholds require organisation-specific governance before real use. |
| **Human Interaction** | One chat in technical or plain language, seven-stage trace, evidence/grounding chips, follow-ups, refusal when evidence is absent, optional browser speech recognition + speech synthesis | Voice is an optional browser API concept; no wake word, biometrics or always-on listening. Explanations are deterministic templates selected for the audience. |
| **NEXA Demo** | Full-screen multi-slide demo with keyboard navigation (`←`/`→`/`Space`/`Home`/`End`/`Esc`), fullscreen toggle, working links into the live prototype | Explicitly states what works, what is synthetic and what remains R&D. No invented partners, commitments or performance statistics. |

### Simulated, synthetic or heuristic — labelled clearly

- **Threat dataset:** `SAMPLE-CAMPAIGN-01 “GoldFox”` is synthetic. Indicators use IANA documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and the reserved `.example` TLD (`RFC 5737`, `RFC 2606`). It is not real threat intelligence.
- **Dependency advisories:** bundled advisory snapshot — a small curated subset of publicly documented CVEs/GHSAs matched with simple version ranges. **Not a live vulnerability feed.** It does not replace `npm audit`, `pip-audit`, OSV or NVD.
- **Explanations:** deterministic natural-language templates, not generative AI. No response is produced by a language model.
- **Code rules:** real rule evaluation over your text, but heuristic. Human review is always required.
- **Severity/risk scores:** transparent rule-based penalties and confidence weights. They are not a business-risk assessment.
- **Forensic correlation:** temporal pattern rules (e.g., failures followed by success, suspicious command, account change). They identify leads to validate, not conclusions.
- **Voice:** browser `SpeechRecognition` / `speechSynthesis` when available; graceful fallback and explanation when unsupported. In the verification run, shared-session text/quick-phrase chat, trace and synthesis invocation worked; real microphone transcription could not be confirmed automatically (browser/OS speech service and microphone required).

### Planned / deliberately absent

- Optional local or provider LLM behind the existing grounding, validation and explanation layer (with evaluation).
- AST/data-flow analysis depth, semantic retrieval and a larger curated corpus.
- Live advisory/passive DNS/reputation enrichment with provenance.
- Formal evaluation harness and benchmark datasets for each engine.
- **Autonomous response execution is deliberately not implemented.** The autonomy policy engine evaluates and explains decisions only; no action is executed or queued. Human approval for consequential actions is a design boundary, not a missing feature.
- Enterprise connectivity and shared cyber data fabric: live SIEM/EDR/IAM/cloud/CI-CD/CA/HSM connectors, event stream, asset graph, tenant-isolated per-organisation brains, approved cross-organisation threat-intelligence sharing and cloud/on-premises/hybrid/air-gapped packaging per `docs/NEXA_TARGET_ARCHITECTURE.md`.

---

## Homepage — NEXA Intelligence Architecture

The root route opens directly into the intelligence architecture (no marketing hero above it). The sidebar and top bar remain the minimal navigation; the architecture fills the available content viewport.

- **Central core:** large glowing gold hexagon labelled **NEXA BRAIN / ONE INTELLIGENCE** with an animated internal neural symbol, pulsing energy rings and orbit lines; clicking or pressing Enter opens `/brain`.
- **15 connected cybersecurity workspaces:** Threat Intelligence, AI Agent Security, Quantum Cryptographic Intelligence, Network Security, Endpoint Security, Identity and Access Security, Vulnerability Intelligence, Security Code Analysis, Digital Forensics, Incident Response, Security Reporting, Security Research, Lab Assessment, Cloud Security and Infrastructure Security.
- **Truthful status and interactions:** blue specialised nodes show implementation status on hover/focus with a short responsibility description and an animated gold-to-blue connection. Live/heuristic/partial nodes navigate to their existing workspaces. Planned nodes (AI Agent Security, Endpoint Security, Identity and Access Security, Cloud Security) open an explicit "Planned capability — not implemented" dialog with roadmap context and working links; no dead buttons.
- **Responsive architecture:** desktop uses a measured radial SVG network with travelling particles and dashed connections; tablet (content width below 980px) repositions the same nodes in a four-column cluster around the brain, preserving measured SVG connections; mobile (below 620px) switches to an accessible scrolling node list with the brain kept prominent instead of shrinking the diagram. No horizontal overflow at tested widths.
- **Motion and accessibility:** nodes are native buttons with keyboard focus/Enter activation, Escape closes the planned-module dialog, and `prefers-reduced-motion` disables rotation, pulsing, dash movement and travelling SVG particles.

Screenshots: `docs/screenshots/home-architecture-desktop.png`, `home-architecture-tablet-portrait.png`, `home-architecture-tablet-landscape.png`, `home-architecture-mobile.png`, `home-architecture-planned-dialog.png`.

---

## Screens

| Route | Workspace | Purpose |
| --- | --- | --- |
| `/` | **NEXA Intelligence Architecture** | Full-viewport interactive homepage: central NEXA Brain with 15 connected cybersecurity workspaces, hover/focus inspector, truthful status, live navigation and planned-module dialogs |
| `/cyber-intelligence` | **Cyber Intelligence Centre** | Hub for the seven defensive modules, session artifacts, reports, tooling status, safety boundaries |
| `/security-analysis` | **Security Analysis** | Tab A: code analysis (samples/upload, source highlighting, findings, dependency advisories). Tab B: local lab assessment |
| `/quantum-security` | **Quantum Security** | Supplied-inventory PQC-IE assessment: readiness score, HNDL/agility findings, inventory table, FIPS 203/204/205 migration plan, optional pasted inventory JSON |
| `/autonomy` | **Adaptive Autonomy** | Levels 0–4 policy evaluator for proposed actions; evidence, permission and risk gates; audit-ready decision record; evaluation only |
| `/website-security` | **Website Security Lab** | Authorised real website assessment: TLS, headers, cookies, DNS email policies, exposure, fingerprinting, vulnerability intelligence, transparent score, history, comparison, PDF/JSON/MD reports, Groq-assisted or local interpretation, Q&A |
| `/network-security` | **Network Security** | Firewall, SSH, container and topology configuration review with checks and findings |
| `/digital-forensics` | **Digital Forensics** | Evidence intake, hashes, timeline, correlation findings, indicators, chain of custody |
| `/threat-intelligence` | **Threat Intelligence** | Indicator input, synthetic dataset, transparent scoring, relationship graph, report |
| `/incident-response` | **Incident Response** | Evidence-grounded incident report builder with human approval gate |
| `/research-lab` | **Research Lab** | Research workflow, comparison tables, gap analysis, saved reports, reference library |
| `/knowledge-memory` | **Knowledge & Memory** | Searchable knowledge library, user notes, memory scopes, session artifacts, facts |
| `/brain` | **NEXA Brain** | Interactive capability map, live pipeline trace, capability registry, engines, disclosure |
| `/human-interaction` | **Human Interaction** | Shared chat in technical/plain language, voice concept, human oversight, quick prompts |
| `/reports` | **Reports** | Saved markdown/JSON reports (including website assessment reports) with filter, read, download, copy and delete |
| `/presentation` | **NEXA Demo** | Dedicated multi-slide NEXA demo experience |
| Any page | **Ask NEXA drawer** | The same chat/session available from the top bar with compact layout |

![Security lab assessment](docs/screenshots/security-analysis-lab.png)
![Digital forensics](docs/screenshots/digital-forensics.png)
![Human interaction](docs/screenshots/human-interaction.png)
![NEXA demo](docs/screenshots/nexa-demo.png)

---

## Architecture

```
React + TypeScript + Tailwind (Vite)
        │  /api  (Vite proxy in dev; same origin in production)
        ▼
Node.js HTTP server (no web framework dependency)
 ├─ server/app.mjs            API routes + static dist serving + synthetic lab targets
 ├─ server/store.mjs          Local JSON persistence: knowledge, reports, sessions, custody
 └─ server/engine/
     ├─ brain.mjs             Intent router · capability registry · evidence gathering ·
     │                        tool orchestration · validation · explanation · 7-stage trace
     ├─ codeAnalysis.mjs      Built-in rule engine + dependency advisory matching
     ├─ labScanner.mjs        Loopback-only HTTP checks
     ├─ networkAudit.mjs      Config parsers + checks
     ├─ forensics.mjs         Hashing, typing, log parsing, correlation, custody
     ├─ threatIntel.mjs       IOC parsing, scoring, graph, optional DNS, report
     ├─ research.mjs          Objectives, retrieval, excerpts, comparison, gaps, report
     ├─ incident.mjs          Incident evidence organiser + playbook + approval gate
     ├─ textSearch.mjs        Token scoring and sentence extraction
     └─ util.mjs              Shared helpers (severity, ranges, loopback checks…)
```

### The seven-stage pipeline

Every NEXA chat response and every Brain trace includes all seven stages with an honest status (`completed`, `limited`, `skipped`, `not-needed`):

1. **Understand the request** — intent signals, entities, audience, pasted content or artifact references.
2. **Identify the required capability** — deterministic routing to a registered capability.
3. **Gather available evidence** — session artifacts, supplied inputs, local knowledge matches, tool availability.
4. **Analyse the evidence** — run the real engine (when applicable) or retrieve local knowledge.
5. **Check findings** — verify file/line/source references, attribute sources, document limits, dedupe.
6. **Explain the results** — technical or plain-language deterministic explanation from retrieved evidence.
7. **Recommend next steps** — concrete, grounded suggestions; consequential actions go to human approval.

**No response claims a tool ran unless it actually ran for that request.** Each response returns `toolsUsed`, `grounding`, `artifactsUsed`, `modelConnected: false` and an `aiDisclosure`. When evidence is absent (for example "explain the findings" with no analysis in the session), NEXA asks for evidence instead of fabricating findings.

### Core API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Service status, tooling (built-in engine, Semgrep availability), storage stats |
| `GET` | `/api/capabilities` | Capability registry, engine summaries, disclosure |
| `GET` | `/api/overview` | Registry + store counts |
| `POST` | `/api/brain/chat` | Main orchestration endpoint (body: `message`, optional `audience`, `sessionId`) |
| `GET` | `/api/samples/code` · `/network` · `/forensics` · `/lab` · `/quantum` | Synthetic sample sets |
| `POST` | `/api/quantum/assess` | `{ sampleId }` or `{ inventory }` → deterministic PQC-IE assessment + saved session artifact; rejects private-key material |
| `GET` | `/api/autonomy/levels` | Autonomy levels 0–4 and proposed-action catalogue |
| `POST` | `/api/autonomy/evaluate` | Evaluate proposed action factors → outcome, reasons, safeguards, audit-ready record (`executed: false`) |
| `POST` | `/api/analyze/code` | Analyse `{ sampleId }` or `{ files: [{ name, content }] }` |
| `POST` | `/api/analyze/lab` | Assess `{ target: 'vuln' \| 'hardened' }` on loopback |
| `POST` | `/api/analyze/network` | Analyse `{ sampleId }` or `{ files }` |
| `POST` | `/api/forensics/analyze` | Analyse `{ sampleId }` or `{ file: { name, contentText \| contentBase64 }, caseId, examiner, note }` |
| `GET` | `/api/forensics/custody` | Custody records |
| `GET` | `/api/threat/dataset` | Synthetic dataset metadata + indicators + relationships |
| `POST` | `/api/threat/analyze` | `{ text, live?: boolean }` → indicators, graph, report markdown |
| `POST` | `/api/incident/generate` | Build/save incident report from session artifacts / manual findings / notes |
| `GET` | `/api/research/references` | Curated reference list (not fetched) |
| `POST` | `/api/research/run` | `{ question }` → structured report + saved report ID |
| `GET`/`POST`/`DELETE` | `/api/knowledge` | Search/list, add user note, delete user note (curated entries read-only) |
| `GET`/`POST`/`DELETE` | `/api/reports` | List, get, save, delete reports |
| `GET`/`POST` | `/api/memory/overview` · `/api/memory/facts` · `/api/memory/sessions` | Memory visibility + session facts |
| `GET`/`POST` | `/lab/vuln/*` · `/lab/hardened/*` | Synthetic lab targets (HTML/JSON/text); only used by the lab scanner and optional “view target” link |

Session scoping uses the `X-Nexa-Session` header (the frontend generates and stores a session ID in `localStorage`). Analysis endpoints persist a compact **artifact** in that session so NEXA can explain or report on it later.

### Local lab targets

The backend serves two synthetic apps on loopback only:

- `/lab/vuln/` — intentionally missing security headers, insecure `session` cookie flags, `X-Powered-By` disclosure, reachable `/.env`, `/server-status`, `/debug`, `/.git/config`, and a vulnerable dependency manifest.
- `/lab/hardened/` — security headers (`CSP`, `HSTS`, `nosniff`, frame protection, referrer policy, permissions policy), flagged cookie on `/login`, no banner, 404 for development paths, non-vulnerable dependency pins.

The scanner validates that the base URL host is loopback (`127.0.0.1`, `::1`, `localhost`) before making any request. Anything else is rejected with HTTP 403. All lab content and credentials are synthetic placeholders.

---

## Security boundaries and safe use

- **Authorised / controlled targets only.** The lab scanner refuses non-loopback targets. Network review sends no packets. No third-party systems are scanned.
- **No offensive tooling.** No malware, credential theft, exploitation, persistence, stealth, brute force or payload injection is implemented.
- **Evidence integrity.** Forensic analysis hashes the received bytes and processes them in memory; originals are never modified. Chain-of-custody records document receipt, hashing and analysis. SHA-256 is the primary integrity value; MD5/SHA-1 are legacy conveniences only.
- **Human approval for consequential decisions.** Incident reports are drafts; every containment/recovery recommendation is marked “requires human approval” and “not executed”. Autonomous containment is deliberately absent.
- **Synthetic data is labelled.** Threat campaign data and lab apps are clearly marked synthetic; documentation ranges and `.example` domains are used.
- **No external AI APIs.** No LLM, embeddings service, cloud database or telemetry is called. Optional live DNS is the only outbound network lookup and only runs when explicitly enabled in the Threat Intelligence workspace for eligible public indicators.
- **Local storage only.** Reports, knowledge, sessions, custody records and website assessment history live as JSON in `server/.runtime` (or `NEXA_DATA_DIR`). Do not enter real secrets, personal data or sensitive evidence into this prototype.
- **Website assessment safety.** Authorised targets only. Public mode is limited to ports 80/443 with DNS pinning, SSRF range blocks, redirect re-validation, timeouts, rate limits and response-size caps. Sensitive files are probed with HEAD only. The local laboratory mode is loopback-only and must be explicitly enabled.
- **Groq boundary.** Optional and server-only; disabled unless `NEXA_GROQ_ENABLED=true` in the existing `.env`. Receives only sanitised assessment evidence; cannot perform checks, change findings or scores. No API keys, cookie values or raw HTML are sent or returned. If unavailable, deterministic local interpretation is used.
- **Honest future labels.** Humanoid embodiment remains a concept only; Whisper is not connected (browser speech is used); no claim of a physical robot, general LLM reasoning or autonomous action is made.

---

## Tests and verification

```bash
npm test        # 73 automated tests: engines, HTTP API, website lab, SSRF guards, Groq handling, memory, restart/trace/voice checks, PQC-IE and autonomy
npm run test:all  # typecheck + tests + production build
```

Coverage highlights (`tests/engines.test.mjs`, `tests/api.test.mjs`, `tests/expansion.test.mjs`, `tests/websiteLab.test.mjs`, `tests/websiteLabGroq.test.mjs`, `tests/verification.test.mjs`, `tests/quantumAutonomy.test.mjs`):

- Code engine detects hardcoded secrets, SQL injection, XSS, unsafe execution, weak hashing, auth/cookie/config issues and dependency advisories with correct file/line evidence; hardened reference produces zero findings.
- Network analyser produces expected firewall/SSH/container/segmentation findings; hardened reference passes all checks.
- Forensics verifies deterministic hashes, 16-event timeline parsing, brute-force + multi-stage correlation, custody fields, PNG magic-byte typing and non-mutation of source text.
- Threat intelligence verifies refanging, extraction, scoring factors, synthetic matches, unmatched handling and report markdown.
- Research verifies objectives, local retrieval, cross-entry and same-entry comparisons, honest zero-match gaps, uncovered-term gaps and saved reports.
- Incident generation verifies evidence structure, timeline construction, approval-gated recommendations and saved markdown.
- Brain verifies 7-stage trace, no-LLM disclosure, pasted-code analysis + follow-up grounding, refusal when evidence is absent, research + saved report, incident creation, memory/fact recall, note persistence, human-centred phishing guidance, plain-language concept answers and threat indicator routing.
- API integration verifies all endpoints, session artifacts, lab vuln vs hardened, CRUD, error handling and the non-loopback safety guard.
- Website Security Lab tests run **real checks** against controlled local HTTP/HTTPS servers: headers, cookies, exposure, directory listing, source map, fingerprinting, version-based advisory matches, HTTPS/self-signed certificate detection, HSTS; assert cookie/secret redaction; verify PDF/JSON/MD report generation.
- SSRF/guard tests cover scheme/credential/port restrictions, private/loopback/link-local/metadata IP blocking, injected-resolver private answers and mixed answers, DNS rebinding re-validation, blocked-redirect non-contact, loopback-only lab scope and allowed-port enforcement.
- Website workflow tests cover authorisation gate, progress/cancellation (real in-flight abort), single-flight/conflict, session-isolated history/report/interpret/ask/delete, comparison with new/resolved findings and score delta via a toggling server.
- Groq tests verify disabled mode (no fetch call), dynamic model, request format, structured output validation, dropping invented finding IDs, 401/429/5xx/timeout handling and bounded retries, deterministic local fallback, API key non-exposure, and that interpretation never changes scanner findings/score.
- Brain integration tests verify website follow-up routing, grounded citations, Groq-assisted vs local provider labels, voice/shared-session compatibility and refusal when no assessment exists.
- Quantum/autonomy tests (`tests/quantumAutonomy.test.mjs`) verify: algorithm classification for classical, symmetric/hash, hybrid and FIPS 203/204/205 PQC; private-key/PEM rejection without echoing secrets; legacy/hybrid/PQC-ready sample scoring and migration plans; custom edge cases; five autonomy levels and controlled-action gates; Level 4 always requiring approval; production-isolation and denied-policy cases; and API/brain/artifact/follow-up integration with zero outbound fetches.
- Post-implementation verification tests (`tests/verification.test.mjs`) verify: no Groq/outbound calls for greetings or ordinary requests while enabled; disabled-mode local fallback; Cloudflare DoH TXT/DS fallback when the local resolver refuses TXT; profile/session memory, isolation and deletions surviving backend restarts; and truthful seven-stage status/details for greeting, concept, pasted-code, research, incident, website-less and no-artifact requests. See `docs/NEXA_POST_IMPLEMENTATION_VERIFICATION.md` for live external-scan, live Groq and browser voice results.

Headless-browser verification of the homepage exercised 1440×900 desktop (radial, 90–100% of available viewport, all 15 nodes inside viewport), 834×1112 tablet portrait and 1024×768 tablet landscape (cluster layout with preserved connections), 390×844 mobile (accessible scrolling list), every live module destination, every planned-module dialog, hover/focus inspector, keyboard activation, reduced-motion behaviour, zero horizontal overflow and zero console errors. Earlier headless-browser smoke runs exercised every route and the primary interactive flows including the full Website Security Lab journey (authorised local lab scan, finding detail, checks tab, local interpretation, grounded Q&A, PDF download, Ask NEXA, history, mobile) with zero console errors. Those scripts require Playwright and are not part of the dependencies.

---

## Project structure

```
nexa-aai/                         (workspace root)
├─ index.html
├─ package.json
├─ vite.config.ts · tailwind.config.js · postcss.config.js · tsconfig*.json
├─ scripts/dev.mjs                  Starts backend + Vite together
├─ server/
│  ├─ index.mjs                     Entry point (PORT defaults to 8787)
│  ├─ app.mjs                       HTTP API, static serving, synthetic lab routes
│  ├─ store.mjs                     Local JSON store (knowledge, reports, sessions, custody)
│  ├─ config.mjs                    Loads existing .env once; server-only Groq config + safe public config
│  ├─ websiteLabTarget.mjs          Controlled synthetic HTTP/HTTPS lab target (intentionally vulnerable)
│  ├─ engine/                       Brain + code, lab, network, forensics, threat, research, incident, learning, quantum, autonomy, website/
│  │  └─ website/                   safety (SSRF/DNS pinning), checks, vulnIntel, scanner, interpretation, reports, service
│  ├─ data/
│  │  ├─ websiteLabTls/             Self-signed cert/key fixture for the loopback HTTPS lab target
│  │  ├─ advisories.mjs             Bundled dependency advisory snapshot
│  │  ├─ knowledge.seed.mjs         24 curated knowledge entries + 16 curated references
│  │  ├─ threatDataset.mjs          Synthetic campaign “GoldFox” (reserved ranges)
│  │  ├─ codeSamples.mjs · networkSamples.mjs · forensicsSamples.mjs · quantumSamples.mjs
│  │  └─ samples/                   Vulnerable/hardened code, network configs, synthetic logs, tiny PNG
│  └─ .runtime/                     Created at runtime (git-ignored)
├─ src/
│  ├─ main.tsx · App.tsx · index.css
│  ├─ lib/                          api client, shared types, AppContext (session, chat, audience, toasts)
│  ├─ components/                   Layout, ChatThread, FindingCard, BrainVisual, Markdown, UI kit
│  └─ pages/                        workspaces + NexaDemo (incl. WebsiteSecurityLab, QuantumSecurity, AdaptiveAutonomy)
├─ tests/                           engines · api · expansion · websiteLab · websiteLabGroq · verification · quantumAutonomy
├─ docs/screenshots/                Screenshots captured from the running prototype
└─ README.md
```

---

## NEXA demo

Open **`/presentation`** (or **NEXA Demo** in the sidebar). The multi-slide demo covers:

1. Title / vision
2. The problem: fragmented tools, ungrounded answers, automation without accountability
3. The one-brain architecture (interactive brain visual)
4. Why cybersecurity first
5. What works today (cards link directly into each workspace)
6. A five-step demonstration route
7. Honest status: implemented / synthetic or heuristic / planned
8. Proposed R&D roadmap phases
9. Open engineering priorities for the next phase
10. Closing vision and calls to action

Keyboard: `←` / `→` / `Space` / `PageUp` / `PageDown` navigate, `Home` / `End` jump, `Esc` exits (or leaves fullscreen).

---

## Known limitations

- **Code analysis** is pattern/heuristic. It is not a replacement for AST/data-flow SAST, manual review or testing.
- **Dependency checks** use a small bundled snapshot; versions are matched with simple range logic. Confirm every match against NVD, OSV or the vendor advisory.
- **Network review** cannot confirm that files match running configuration and only partially models vendor-specific firewall semantics/rule order.
- **Forensics** parses the log formats listed above; unrecognised lines remain unparsed (the summary reports how many). Year-less syslog timestamps are interpreted in UTC with the current year. Binary evidence is hashed and typed but not carved or deeply inspected.
- **Threat intelligence** uses a synthetic dataset and has no live reputation/passive-DNS/WHOIS integration. Live DNS depends on the machine’s resolver and network availability.
- **Research** is limited to the local curated corpus (24 entries + user notes) and curated reference listing. It never claims live research.
- **Knowledge retrieval** uses token scoring (exact + conservative prefix), not semantic embeddings.
- **Voice** uses browser speech APIs when available; support and quality vary by browser and OS. No audio is processed by the backend.
- **Storage** is a local single-user JSON store without encryption or concurrency control, suitable for a laptop demonstration only.
- **Website Security Lab** is limited to external, unauthenticated checks. It cannot test authenticated areas, business logic or post-load client behaviour; version matches are potential leads only; exposure probes are fixed-path and HEAD-only; DNS TXT/DS checks fall back to Cloudflare DoH when the local resolver refuses TXT, but results still depend on resolver/DNS state; the score is an indicator with a maximum of 95, not proof of security.
- **Groq** is optional and used only for website-evidence interpretation. It can still produce inaccurate prose despite schema validation, so citations are restricted to real finding IDs and the local deterministic fallback is used when disabled/unavailable. The configured model must be capable of JSON output.
- **Quantum Security (PQC-IE local slice):** deterministic assessment of supplied inventory JSON or synthetic samples only. No live cryptographic discovery, CA/HSM/KMS/cloud integration, private-key collection or automatic replacement/rotation. Algorithm classification is heuristic from declared names; readiness scores are directional and depend on inventory completeness.
- **Adaptive Autonomy (local slice):** evaluates declared policy factors only. No endpoint/network/identity/cloud/AI-agent connector exists and no action is executed, queued or simulated. Thresholds are a local baseline, not organisation-specific policy or a tamper-evident audit system.
- **Whisper / server-side voice** is not connected. `WHISPER_SIZE` is preserved from `.env` for future work; current voice interaction is browser speech only.
- **General model assistance** beyond optional website-evidence interpretation is planned R&D behind the same grounding and validation layer; the deterministic core does not call an LLM.

---

## Reference sources

Curated public references used for the local knowledge base and listed in the Research Lab (not fetched at runtime): OWASP Top 10, OWASP Cheat Sheet Series, CWE Top 25, NIST SP 800-218 SSDF, NIST SP 800-61 Rev. 2, NIST SP 800-86, NIST SP 800-92, NIST SP 800-207, NIST CSF 2.0, MITRE ATT&CK, CISA KEV, CIS Benchmarks, NVD, OSV, FIRST CVSS v4.0 and the NIST AI Risk Management Framework. Quantum Security uses FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) and the NIST NCCoE migration to post-quantum cryptography guidance as its standards baseline.

**NEXA AAI — ONE BRAIN. DIFFERENT FUNCTIONALITIES. ONE INTELLIGENCE.**
