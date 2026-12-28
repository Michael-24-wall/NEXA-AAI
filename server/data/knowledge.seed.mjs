const CURATED_AT = '2026-01-01T00:00:00.000Z';

function entry(id, title, category, tags, summary, content, sourceName, sourceUrl) {
  return {
    id: `kb-${id}`,
    title,
    category,
    tags,
    summary,
    content: content.trim(),
    source: { name: sourceName, url: sourceUrl },
    kind: 'curated',
    createdAt: CURATED_AT,
    updatedAt: CURATED_AT,
  };
}

export const KNOWLEDGE_SEED = [
  entry(
    'owasp-top10',
    'OWASP Top 10 (2021): the ten most critical web application risks',
    'Web Security',
    ['OWASP', 'web', 'risk', 'injection', 'access control'],
    'Awareness document summarising the ten broad categories of web application security risk and their prevention themes.',
    `The OWASP Top 10 (2021) is a consensus awareness document describing ten broad categories of web application security risk:
A01 Broken Access Control; A02 Cryptographic Failures; A03 Injection; A04 Insecure Design; A05 Security Misconfiguration; A06 Vulnerable and Outdated Components; A07 Identification and Authentication Failures; A08 Software and Data Integrity Failures; A09 Security Logging and Monitoring Failures; A10 Server-Side Request Forgery (SSRF).

The categories are not a complete checklist and do not map one-to-one to every vulnerability class. They are useful for prioritising secure-development training, code review and testing. Technical prevention guidance for each category is maintained in the OWASP Cheat Sheet Series. Findings in NEXA map to the relevant 2021 category in their "owasp" field.`,
    'OWASP Top 10',
    'https://owasp.org/Top10/',
  ),
  entry(
    'sql-injection',
    'SQL injection and parameterised queries',
    'Web Security',
    ['SQL injection', 'CWE-89', 'parameterised queries', 'database', 'A03'],
    'How string-built SQL lets user data change query structure, and why bound parameters prevent it.',
    `SQL injection occurs when untrusted input is concatenated or interpolated into a SQL statement so that data is parsed as SQL syntax. A classic example is building "SELECT * FROM users WHERE name = '" + name + "'" — an attacker supplying a quote can change the WHERE clause, UNION data from other tables, or in some databases invoke stacked queries.

Primary defence: parameterised queries (prepared statements) send SQL code and data separately so the database never treats bound values as syntax. Examples: Python DB-API cursor.execute("... WHERE id = ?", (user_id,)); PostgreSQL "$1" placeholders with node-postgres; ORMs/query builders with bound values. String formatting (f-strings, .format, %, template literals, concatenation) does not provide this separation, even when values are escaped by hand.

Secondary controls: least-privilege database accounts, strict allowlists for dynamic identifiers (table/column names cannot be bound), input validation as defence in depth, error handling that avoids leaking SQL details, and least-privilege logging.`,
    'OWASP SQL Injection Prevention Cheat Sheet · CWE-89',
    'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html',
  ),
  entry(
    'xss',
    'Cross-site scripting (XSS) and output encoding',
    'Web Security',
    ['XSS', 'CWE-79', 'DOM', 'output encoding', 'CSP', 'A03'],
    'Reflected, stored and DOM-based XSS; context-appropriate output encoding and Content-Security-Policy as defence in depth.',
    `Cross-site scripting lets attacker-controlled content be interpreted as script in a victim's browser origin. Three broad forms: reflected (the payload is returned in the response), stored (it is persisted and served to other users) and DOM-based (client-side JavaScript writes attacker data into a dangerous sink such as innerHTML, document.write or eval).

The primary defence is context-appropriate output encoding (HTML entity encoding, attribute encoding, JavaScript/URL encoding) applied at the point of output, preferably through an auto-escaping template framework. Sanitise rich HTML with a maintained allowlist library such as DOMPurify when HTML must be rendered. Avoid dangerous sinks and prefer textContent / framework text binding. Do not disable auto-escaping with Django/Jinja2 "|safe" or equivalent unless the value has been sanitised.

Defence in depth: Content-Security-Policy (avoid unsafe-inline; deploy nonce/hash-based CSP), HttpOnly cookies to protect session identifiers, correct Content-Type and X-Content-Type-Options: nosniff, and regular automated/manual testing.`,
    'OWASP XSS Prevention Cheat Sheet · CWE-79',
    'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html',
  ),
  entry(
    'secrets-management',
    'Secrets management: keeping credentials out of code',
    'Cryptography',
    ['secrets', 'CWE-798', 'credentials', 'rotation', 'vault'],
    'Why hardcoded credentials are dangerous and how to move to runtime secret injection, rotation and scanning.',
    `Hardcoded credentials (passwords, API keys, tokens, private keys, connection strings) leak through source control history, CI logs, container layers, client bundles and error messages. A secret that reaches any of those channels should be treated as compromised.

Defensive practices: load secrets at runtime from a managed secret store or environment injection; keep .env files out of version control and images; scope credentials to the minimum privilege and shortest lifetime; prefer short-lived, identity-based credentials (workload identity, OIDC federation) where possible; rotate regularly and immediately after exposure; use pre-commit secret scanning and CI history scanning.

OWASP recommends a secrets-management lifecycle: centralised secret storage, access control and auditing, automated rotation, and avoiding secret sprawl across configuration files. For browser applications remember that anything shipped to the client is public — server-side proxies should hold API keys instead of embedding them in front-end code.`,
    'OWASP Secrets Management Cheat Sheet · CWE-798',
    'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html',
  ),
  entry(
    'password-storage',
    'Password storage with Argon2id, scrypt or bcrypt',
    'Cryptography',
    ['password', 'Argon2id', 'bcrypt', 'scrypt', 'CWE-916', 'A02'],
    'Use a memory-hard or adaptive password KDF with per-password salts; never use MD5, SHA-1 or plain SHA-256.',
    `Passwords must be stored with a dedicated password hashing function designed to be slow and memory-hard. Recommended options are Argon2id (first choice where available), scrypt or bcrypt, each with a unique random salt per password and work factors tuned to a target verification time. OWASP's Password Storage Cheat Sheet provides concrete parameter guidance.

General-purpose hashes (MD5, SHA-1, SHA-256, SHA-512) are designed to be fast. A leaked database of fast hashes can be attacked at enormous rates with GPUs. Unsalted or globally-salted hashes also enable rainbow-table and cross-account comparison attacks. Password hashes should be upgradeable: store algorithm and parameters with each hash so they can be re-hashed at next login.

Also: cap password length to avoid DoS on the KDF, allow long passphrases, check against breached-password lists, rate-limit and monitor authentication attempts, and do not log password material.`,
    'OWASP Password Storage Cheat Sheet · CWE-916',
    'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html',
  ),
  entry(
    'tls',
    'TLS: certificate validation and transport security',
    'Cryptography',
    ['TLS', 'HTTPS', 'certificate', 'CWE-295', 'HSTS'],
    'Disabling certificate verification breaks the trust model; prefer TLS 1.2+/1.3, HSTS and secure configuration.',
    `TLS protects data in transit and authenticates the server (and optionally the client). Two common implementation failures are disabling certificate verification (for example requests verify=False, rejectUnauthorized: false or NODE_TLS_REJECT_UNAUTHORIZED=0) and allowing obsolete protocol or cipher suites. With verification disabled, any network attacker who can intercept traffic can present a forged certificate and read or modify data.

Use TLS 1.2 or preferably TLS 1.3 with modern cipher suites, valid certificates from a trusted CA, automatic renewal, and HSTS on public HTTPS sites. If internal services use a private CA, distribute and trust that CA explicitly rather than turning verification off. For internal service-to-service traffic, consider mutual TLS. Test configurations with tools such as SSL Labs or testssl.sh on systems you are authorised to assess.

Note that TLS does not hide the destination hostname in most configurations (SNI) and does not protect data at rest. Combine it with secure cookie flags, HSTS preload where appropriate, and correct redirect handling.`,
    'OWASP Transport Layer Security Cheat Sheet',
    'https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html',
  ),
  entry(
    'security-headers',
    'HTTP security headers: CSP, HSTS, nosniff and more',
    'Web Security',
    ['headers', 'CSP', 'HSTS', 'CWE-693', 'helmet'],
    'Response headers that reduce XSS impact, clickjacking, MIME sniffing and referrer leakage.',
    `Security headers are a low-cost defence-in-depth layer configured at the application or reverse proxy. Key headers:
- Content-Security-Policy (CSP): restricts allowed script/style/connect sources; nonce or hash-based CSP avoids unsafe-inline.
- Strict-Transport-Security (HSTS): forces HTTPS for a configured max-age on the host.
- X-Content-Type-Options: nosniff: stops MIME-type sniffing.
- X-Frame-Options / CSP frame-ancestors: limits clickjacking (prefer frame-ancestors).
- Referrer-Policy: limits URL leakage to third parties (e.g. strict-origin-when-cross-origin or no-referrer).
- Permissions-Policy: disables unnecessary browser features (camera, geolocation, etc.).

In Express, helmet applies many of these by default and should be configured deliberately rather than assumed complete. Headers do not fix vulnerabilities such as injection; they reduce exploitability. Verify deployed headers (not only source) with an HTTP header check on an authorised host.`,
    'OWASP HTTP Headers Cheat Sheet · CWE-693',
    'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html',
  ),
  entry(
    'sast',
    'Static application security testing (SAST): strengths and limits',
    'Secure Development',
    ['SAST', 'static analysis', 'code review', 'false positives', 'NIST SSDF'],
    'How pattern, AST and data-flow analysis compare, and why human review remains essential.',
    `Static application security testing analyses source code without executing it. Engines range from pattern/regex rules (fast, easy to understand, prone to false positives and missed multi-line context) to AST matching (syntax aware) and inter-procedural taint/data-flow analysis (tracks untrusted input to dangerous sinks, more precise but heavier and language-specific).

SAST is most effective early in development and as a consistent gate in CI. It complements — not replaces — dependency scanning, secret scanning, dynamic testing (DAST), manual review and threat modelling. Real-world limitations include framework-specific data flow, dynamic/runtime configuration, generated code and business-logic flaws that no generic rule can detect.

Every finding should carry evidence (file, line, snippet), a rule identifier, severity, confidence, remediation guidance and references. Teams should triage findings with context, track false positives, and tune rules. NEXA's built-in rule engine is pattern/heuristic based: it is a genuine analyser over the supplied text, but it does not perform full AST/data-flow analysis.`,
    'OWASP Source Code Analysis Tools · NIST SP 800-218 SSDF',
    'https://owasp.org/www-community/Source_Code_Analysis_Tools',
  ),
  entry(
    'supply-chain',
    'Software supply chain and dependency risk',
    'Secure Development',
    ['dependencies', 'vulnerabilities', 'SBOM', 'lockfile', 'OSV', 'A06'],
    'Outdated or malicious dependencies are a common breach path; use inventories, lockfiles, advisory feeds and pinning.',
    `Modern applications are mostly third-party code. Risks include known vulnerabilities in outdated packages, typosquatting/malicious packages, compromised maintainer accounts and unpinned builds that silently pull different content.

Controls: maintain an inventory (SBOM) of components and versions; use lockfiles with integrity hashes; pin container base images by version/digest; run dependency scanning against live advisory sources (npm audit, pip-audit, OSV-Scanner, Dependabot/Renovate) in CI; establish a patch SLA by severity and exploitability; remove unused dependencies; and review new packages before adoption. CISA's Known Exploited Vulnerabilities (KEV) catalogue helps prioritise vulnerabilities with known exploitation.

NEXA's dependency check uses a small bundled advisory snapshot with simple version-range logic. It is deliberately transparent and limited: it is a demonstration, not a replacement for a live advisory feed.`,
    'NIST SP 800-218 SSDF · OSV / NVD',
    'https://csrc.nist.gov/pubs/sp/800/218/final',
  ),
  entry(
    'network-segmentation',
    'Network segmentation and zero trust architecture',
    'Network Security',
    ['segmentation', 'zero trust', 'DMZ', 'firewall', 'NIST SP 800-207'],
    'Deny-by-default zones, least-privilege flows and continuous verification limit lateral movement.',
    `Flat networks allow one compromised endpoint to reach workstations, management interfaces and databases directly. Segmentation divides the environment into zones (for example internet edge/DMZ, application tier, data tier and management VLAN) with deny-by-default inter-zone policy and explicit allow rules for required flows only.

Good practice: place only the reverse proxy/load balancer in a DMZ; never expose databases or management protocols directly to the internet; route administrative access through a bastion/VPN with MFA; restrict management ports to a dedicated management zone; log and monitor allowed and denied inter-zone traffic; and model the topology so flows can be reviewed.

Zero trust (NIST SP 800-207) extends segmentation with per-request, identity-centric verification: no implicit trust based on network location, least-privilege access, continuous monitoring of assets and users, and policy decisions informed by device and identity posture. Microsegmentation and identity-aware proxies are implementation options, not plug-and-play products.`,
    'NIST SP 800-207 Zero Trust Architecture',
    'https://csrc.nist.gov/pubs/sp/800/207/final',
  ),
  entry(
    'firewall-ssh',
    'Firewall and SSH hardening',
    'Network Security',
    ['firewall', 'iptables', 'ufw', 'SSH', 'sshd_config', 'CIS Benchmarks'],
    'Default-deny firewall policy, least-privilege allow rules and key-only SSH with restricted administration.',
    `Firewall review themes: an explicit default-deny policy on INPUT and FORWARD (with stateful ESTABLISHED,RELATED allow rules); rules restricted by source subnet, interface and destination port; logging of dropped traffic; and no legacy cleartext administration protocols (Telnet, FTP, SNMPv1/v2c where SNMPv3 is feasible). Rule order matters in iptables/nftables — a broad ACCEPT near the top makes later denies ineffective.

SSH review themes (sshd_config): PermitRootLogin no; PermitEmptyPasswords no; PasswordAuthentication no with PubkeyAuthentication yes; AllowUsers/AllowGroups to limit eligible accounts; X11Forwarding no; MaxAuthTries 3–4; LoginGraceTime short; PermitUserEnvironment no; and rate limiting or connection throttling for exposed portals. Put SSH behind the management network/VPN where possible and protect private keys with passphrases or hardware tokens.

Authoritative baseline documents include the CIS Benchmarks and vendor hardening guides. Always validate static configuration review against the running system (e.g. sshd -T) on systems you are authorised to assess.`,
    'CIS Benchmarks · OpenSSH sshd_config documentation',
    'https://www.cisecurity.org/cis-benchmarks',
  ),
  entry(
    'container-security',
    'Container security fundamentals',
    'Defensive Operations',
    ['Docker', 'containers', 'privileged', 'capabilities', 'CIS Docker Benchmark'],
    'Avoid privileged containers, host networking and root users; pin images, drop capabilities and isolate networks.',
    `Containers share the host kernel, so misconfiguration can turn an application compromise into a host compromise. High-risk patterns include privileged: true, mounting /var/run/docker.sock, network_mode: host, broad cap_add (SYS_ADMIN, NET_ADMIN, ALL), running as root, writable root filesystems and images unpinned from :latest.

Hardening practices: run as a dedicated non-root UID; drop all capabilities and add only what is required; use read-only root filesystems with explicit writable volumes; set no-new-privileges; avoid mounting the Docker socket; pin images by version and preferably digest; use user-defined internal networks and publish only necessary ports (bound to a specific interface); interpolate secrets from a secret manager or Docker secrets rather than baking them into compose files; scan images and rebuild regularly; and apply runtime security profiles (seccomp/AppArmor) where supported.

CIS Benchmarks for Docker and Kubernetes provide host and workload configuration baselines.`,
    'OWASP Docker Security Cheat Sheet · CIS Benchmarks',
    'https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html',
  ),
  entry(
    'forensics-custody',
    'Digital forensics and chain of custody',
    'Digital Forensics',
    ['forensics', 'chain of custody', 'hashing', 'NIST SP 800-86', 'evidence'],
    'Preserving evidence integrity: identification, acquisition, hash verification, documented custody and timeline analysis.',
    `Digital forensic work depends on evidence integrity. Core principles from NIST SP 800-86 and common practice:
1. Identify and document the evidence source, scope and authorisation.
2. Preserve originals: analyse copies or read-only images and never modify source evidence. Record hash values (SHA-256 is standard; SHA-1/MD5 may be recorded alongside legacy workflows but should not be relied on alone).
3. Acquire in a defensible manner: document tooling, timestamps (UTC), operator, and collection method.
4. Maintain an unbroken chain of custody: every transfer, access and analysis step is logged with who, what and when.
5. Verify hashes at receipt and before/after analysis; record any discrepancy.
6. Analyse: build timelines, correlate events across sources, extract indicators and document findings with references to evidence locations.
7. Report factually: separate observed facts from inferences, state limitations, and have a human reviewer validate conclusions.

Logs are volatile; prioritise collection by order of volatility. Time synchronisation (NTP) across sources matters for correlation. Synthetic evidence is valuable for training and for demonstrating workflows without touching real personal data.`,
    'NIST SP 800-86 Guide to Integrating Forensic Techniques into Incident Response',
    'https://csrc.nist.gov/pubs/sp/800/86/final',
  ),
  entry(
    'incident-response',
    'Incident response lifecycle',
    'Incident Response',
    ['incident response', 'NIST SP 800-61', 'containment', 'recovery', 'lessons learned'],
    'Preparation, detection and analysis, containment/eradication/recovery, and post-incident activity.',
    `The widely used NIST incident response lifecycle (SP 800-61) has four phases:
1. Preparation: policies, roles, playbooks, asset inventory, logging, backups and exercises.
2. Detection and analysis: identify and validate incidents, assess scope and impact, preserve evidence, prioritise by business impact and escalations.
3. Containment, eradication and recovery: contain the incident (short-term then longer-term), remove the cause, restore systems safely from trusted backups, monitor for recurrence.
4. Post-incident activity: lessons learned, documentation, control improvements and evidence retention.

NIST published SP 800-61 Revision 3 in 2025 as a CSF 2.0 community profile; the phase model above remains a practical operational structure. Key principles: decisions with significant business impact (isolation, shutdown, credential revocation, public disclosure) require human approval under a pre-agreed authority matrix; preserve evidence before remediation; over-communicate during an incident; and record timeline facts with timestamps and sources. Automated recommendations support, but do not replace, an incident commander.`,
    'NIST SP 800-61 Rev. 2 · NIST CSF 2.0',
    'https://csrc.nist.gov/pubs/sp/800/61/r2/final',
  ),
  entry(
    'threat-intel',
    'Threat intelligence: indicators, TTPs and confidence',
    'Threat Intelligence',
    ['threat intelligence', 'IOC', 'TTP', 'MITRE ATT&CK', 'confidence', 'STIX'],
    'Moving from atomic indicators to behaviours, with sourcing, confidence and sharing standards.',
    `Threat intelligence turns observations into decisions. The "pyramid of pain" (David Bianco) ranks indicator types by how much they inconvenience an adversary: hash values and IP addresses are easy to change; domain names and network artefacts cost more; tools, tactics, techniques and procedures (TTPs) are hardest to change. Mature programmes therefore combine atomic IOCs for detection with behavioural analysis mapped to MITRE ATT&CK.

Good intelligence practice: record provenance and collection dates; timestamp indicators and expire short-lived infrastructure; express confidence with explicit factors rather than vague terms; distinguish strategic, operational and tactical intelligence; corroborate indicators from multiple independent sources before blocking; and share using standard formats such as STIX/TAXII or platforms such as MISP. Avoid treating an indicator as proof of compromise — context (who, what, when, which asset) determines relevance.

NEXA's threat workspace demonstrates local parsing, transparent confidence scoring, a bundled synthetic dataset and optional live DNS. It is not a commercial threat feed and does not fabricate reputation data.`,
    'MITRE ATT&CK · CISA · FIRST CVSS',
    'https://attack.mitre.org/',
  ),
  entry(
    'attack',
    'MITRE ATT&CK: adversary tactics and techniques',
    'Threat Intelligence',
    ['MITRE ATT&CK', 'TTP', 'detection', 'tactics', 'techniques'],
    'A knowledge base of adversary behaviour used to structure detection, threat hunting and control coverage.',
    `MITRE ATT&CK is a curated knowledge base of adversary tactics and techniques based on real-world observations. Tactics represent the adversary's goal at a stage of the attack (for example Initial Access, Execution, Persistence, Privilege Escalation, Defense Evasion, Credential Access, Discovery, Lateral Movement, Collection, Command and Control, Exfiltration, Impact); techniques describe how the goal is achieved, with sub-techniques and procedure examples.

Defenders use ATT&CK to map telemetry and detections to behaviours, identify coverage gaps, structure threat-hunting hypotheses and prioritise mitigations. For example, account creation corresponds to Persistence (T1136), scheduled task/job creation to T1053, and command-and-control over web protocols to T1071.001. ATT&CK is not a checklist of vulnerabilities and does not itself detect anything — it is a common language linking intelligence, detection engineering and response.

Always check the current ATT&CK version for exact technique IDs when producing operational mappings.`,
    'MITRE ATT&CK',
    'https://attack.mitre.org/',
  ),
  entry(
    'log-analysis',
    'Security log management and analysis',
    'Defensive Operations',
    ['logs', 'SIEM', 'correlation', 'timeline', 'NIST SP 800-92'],
    'Collect, normalise, protect and correlate logs with synchronised time to detect and investigate incidents.',
    `Logs are the primary evidence of activity on systems and networks. NIST SP 800-92 outlines the log management lifecycle: decide what to log, generate accurate timestamps, transmit and store logs securely, protect integrity and retention, and review/analyse them.

Practical analysis principles: normalise time to UTC and verify clock synchronisation; keep raw logs intact and derive parsed events; establish baselines for normal volume and patterns; look for sequences rather than isolated lines (for example failed authentications followed by success, then privilege use and persistence); correlate across sources using shared identifiers such as IP addresses, usernames, hosts and session IDs; document evidence line numbers; and distinguish correlation from proof.

Common high-value events: authentication success/failure, privilege escalation, account and group changes, scheduled task creation, service changes, security-control tampering, unusual outbound connections, web requests to sensitive paths and error spikes. Logs must themselves be protected from tampering and should not contain secrets or unnecessary personal data.`,
    'NIST SP 800-92 Guide to Computer Security Log Management',
    'https://csrc.nist.gov/pubs/sp/800/92/final',
  ),
  entry(
    'vulnerability-management',
    'Vulnerability management and risk prioritisation',
    'Vulnerability Management',
    ['CVSS', 'CVE', 'KEV', 'prioritisation', 'patching'],
    'Use CVSS v4.0 alongside exploitability and asset context; KEV feeds sharpen prioritisation.',
    `Vulnerability management is a continuous cycle: asset discovery, vulnerability identification, validation, prioritisation, remediation and verification. CVSS (currently v4.0) provides a standard way to score the technical severity of a vulnerability, but the base score is only one input to risk. Context includes whether the asset is internet-facing, the data and business process it supports, whether exploitation is observed in the wild, compensating controls and available exploits.

CISA's Known Exploited Vulnerabilities (KEV) catalogue lists vulnerabilities with evidence of exploitation and is a useful prioritisation signal alongside vendor advisories, NVD and OSV. Set remediation SLAs by risk tier, track exceptions with compensating controls, and verify patches actually applied. Avoid vulnerability-count vanity metrics — measure exposure reduction and time-to-remediate for critical internet-facing assets.

For applications, combine dependency scanning, SAST, DAST and penetration testing against authorised scopes, and feed findings into a tracked risk register. NEXA's lab assessment demonstrates configuration and dependency checks on local synthetic targets only.`,
    'FIRST CVSS v4.0 · CISA KEV catalogue',
    'https://www.first.org/cvss/',
  ),
  entry(
    'ai-security',
    'AI in cybersecurity: useful automation and real limits',
    'AI & Security',
    ['AI', 'LLM', 'automation', 'hallucination', 'prompt injection', 'NIST AI RMF'],
    'Where machine learning helps defenders, where language models fail, and why grounded evidence and human oversight matter.',
    `AI contributes to security through narrowly scoped statistical and rule-learning tasks: spam and phishing classification, anomaly detection, malware family clustering, alert triage ranking and code-pattern detection. These systems are evaluated on measured performance and integrated with human review; they can be wrong and can be adversarially evaded.

Large language models add natural-language interaction, explanation and drafting, but they can hallucinate facts and citations, follow injected instructions found in untrusted content, leak data placed in context and give confidently wrong security advice. For high-consequence security work, an LLM should not be the source of truth: answers must be grounded in tool output and retrieved evidence, show provenance and confidence, and route consequential decisions to a human.

NIST AI RMF (AI 100-1) and its generative-AI profile provide risk-management guidance (govern, map, measure, manage). NEXA's current prototype deliberately uses no external LLM: its conversational layer is a deterministic orchestrator (intent routing, evidence retrieval, template explanation). Future work could add a local or provider model behind the same grounding and validation layer.`,
    'NIST AI Risk Management Framework (AI 100-1)',
    'https://www.nist.gov/itl/ai-risk-management-framework',
  ),
  entry(
    'phishing',
    'Phishing and social engineering defence',
    'Human Factors',
    ['phishing', 'social engineering', 'MFA', 'email authentication', 'DMARC'],
    'Layer technical email controls with phishing-resistant authentication and a positive reporting culture.',
    `Phishing remains a leading initial-access route. It exploits human trust (authority, urgency, familiarity) and is increasingly combined with real-time proxy phishing that defeats one-time codes.

Technical controls: email authentication (SPF, DKIM, DMARC), external-sender warning banners, link isolation/rewriting, attachment sandboxing, web filtering and blocklists. Strong authentication is decisive: passkeys/FIDO2 security keys resist phishing, whereas SMS and push-based MFA can be relayed or fatigued. Enforce MFA everywhere, monitor risky sign-ins and conditional-access policies, and restrict legacy authentication protocols. Disable macros from the internet where feasible.

Human layer: regular, short, realistic awareness exercises (not punitive "gotcha" simulations), an easy one-click report button, rapid triage of reported messages, and feedback to reporters. Incident response should treat a clicked link like any other exposure: reset credentials, revoke sessions/tokens, check mailbox rules and monitor for follow-on activity.`,
    'CISA Phishing Guidance · NIST SP 800-63B',
    'https://www.cisa.gov/resources-tools/resources/cisa-phishing-guidance',
  ),
  entry(
    'ransomware',
    'Ransomware resilience and recovery',
    'Incident Response',
    ['ransomware', 'backups', '3-2-1', 'recovery', 'CISA'],
    'Offline, tested backups and segmentation are essential; recovery is faster and cheaper than paying.',
    `Ransomware actors encrypt data and increasingly exfiltrate it for double extortion. Resilience depends on preparation before an incident: maintained offline, immutable or offsite backups following the 3-2-1 principle (three copies, two media types, one offsite), with at least one copy unreachable from the production network and recovery tested regularly. Backups must be protected by separate credentials and monitored for unauthorised access or deletion.

Reduce blast radius with network segmentation, least privilege, blocking of lateral-movement ports, endpoint detection and response, patch management for internet-facing services and phishing-resistant MFA. Assume-breach monitoring should detect mass file modification, service deletion, backup tampering and unusual privileged activity.

During an incident: isolate affected hosts (with human approval and care to preserve evidence), preserve logs and forensic copies, engage legal/regulatory and law enforcement as appropriate, and restore from known-good backups only after the initial access vector is understood. The CISA #StopRansomware Guide provides checklists for prevention and response.`,
    'CISA #StopRansomware Guide',
    'https://www.cisa.gov/stopransomware/ransomware-guide',
  ),
  entry(
    'threat-modeling',
    'Threat modelling with STRIDE',
    'Secure Development',
    ['threat modeling', 'STRIDE', 'design', 'architecture', 'OWASP'],
    'A structured design-time review: map data flows, enumerate threats with STRIDE, and choose proportionate mitigations.',
    `Threat modelling finds design-level security problems before code exists. OWASP's community approach is practical: define the scope and assets, map components/data flows/trust boundaries, identify threats, and decide mitigations or accept the risk with rationale.

STRIDE is a common mnemonic for threat categories: Spoofing (authentication), Tampering (integrity), Repudiation (non-repudiation/logging), Information disclosure (confidentiality), Denial of service (availability) and Elevation of privilege (authorisation). For each component and data flow crossing a trust boundary, ask which STRIDE categories apply and what could go wrong. Prioritise threats by impact and likelihood in context.

Outputs should be actionable: security requirements, architecture changes, test cases and monitoring ideas, stored alongside the design and revisited when the system changes. Threat modelling complements code-level SAST/DAST and dependency review; it is the main way to catch business-logic and authorisation flaws that pattern tools cannot see.`,
    'OWASP Threat Modeling Cheat Sheet',
    'https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html',
  ),
  entry(
    'dast',
    'Dynamic application security testing (DAST) and penetration testing',
    'Secure Development',
    ['DAST', 'dynamic analysis', 'pentest', 'penetration testing', 'IAST', 'black box'],
    'Testing running applications from the outside; complements SAST by finding runtime and configuration issues.',
    `Dynamic application security testing (DAST) probes a running application from the outside, treating it largely as a black box: it crawls pages and APIs, submits crafted inputs and inspects responses for injection, authentication flaws, insecure configuration, missing headers and information disclosure. Because it exercises the deployed system, it reflects runtime configuration and framework behaviour that static review can miss.

Limitations: coverage depends on crawlability and authenticated test accounts; multi-step business logic and authorisation flaws are hard to automate; false positives and false negatives occur; and active testing must stay within an explicitly authorised scope with agreed rate limits and timing. DAST does not see source-level root causes — pair it with SAST to locate the faulty code.

Related techniques: IAST instruments the running app (agent-based, needs test coverage), SAST examines source, SCA scans dependencies, and manual penetration testing adds human creativity for chained logic issues. For small teams, a practical baseline is SAST + dependency scanning in CI, periodic authenticated DAST against a staging environment, and an annual scoped penetration test of the highest-risk systems.`,
    'OWASP DAST · OWASP WSTG',
    'https://owasp.org/www-project-web-security-testing-guide/',
  ),
  entry(
    'crypto-primitives',
    'Symmetric encryption, asymmetric cryptography and hashing',
    'Cryptography',
    ['encryption', 'symmetric', 'asymmetric', 'AES', 'RSA', 'ECDSA', 'hashing', 'HMAC', 'cryptography'],
    'Which primitive solves which problem: confidentiality with shared keys, key exchange/signatures with key pairs, integrity and passwords with hashes.',
    `Cryptographic primitives solve different problems and should not be substituted for one another.

Symmetric encryption (for example AES-256-GCM, ChaCha20-Poly1305) uses one shared secret for both encryption and decryption. It is fast and suits bulk data encryption at rest and in transit, but key distribution and rotation are the hard part; always use an authenticated mode (AEAD) and never reuse a nonce with the same key.

Asymmetric (public-key) cryptography uses a key pair: a public key for encryption or verification and a private key for decryption or signing. RSA is common for legacy compatibility; elliptic-curve schemes (ECDH, ECDSA, Ed25519) give equivalent security with smaller keys. It is slow for bulk data, so in practice it establishes or protects a symmetric key (hybrid encryption / TLS handshake), or provides digital signatures and key exchange.

Hashing is one-way and provides integrity, not confidentiality. Use SHA-256/SHA-3 for integrity and HMAC with a secret key for authenticated integrity. Passwords require a purpose-built slow, salted KDF (Argon2id, scrypt, bcrypt) — not plain hashes. A signature is not encryption, and an encryption key must never be reused as a signing or password-storage key.`,
    'OWASP Cryptographic Storage Cheat Sheet',
    'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html',
  ),
];

export const CURATED_REFERENCES = [
  { id: 'ref-owasp-top10', title: 'OWASP Top 10 (2021)', publisher: 'OWASP Foundation', category: 'Web Security', url: 'https://owasp.org/Top10/', note: 'Awareness document of the ten most critical web application security risks.' },
  { id: 'ref-owasp-cheatsheets', title: 'OWASP Cheat Sheet Series', publisher: 'OWASP Foundation', category: 'Web Security', url: 'https://cheatsheetseries.owasp.org/', note: 'Practical, maintained prevention guidance for developers and defenders.' },
  { id: 'ref-cwe-top25', title: 'CWE Top 25 Most Dangerous Software Weaknesses', publisher: 'MITRE', category: 'Vulnerability Management', url: 'https://cwe.mitre.org/top25/', note: 'Ranking of the most widespread and impactful software weakness types.' },
  { id: 'ref-nist-ssdf', title: 'NIST SP 800-218 Secure Software Development Framework', publisher: 'NIST', category: 'Secure Development', url: 'https://csrc.nist.gov/pubs/sp/800/218/final', note: 'Recommended secure software development practices.' },
  { id: 'ref-nist-800-61', title: 'NIST SP 800-61 Rev. 2 — Computer Security Incident Handling Guide', publisher: 'NIST', category: 'Incident Response', url: 'https://csrc.nist.gov/pubs/sp/800/61/r2/final', note: 'Lifecycle and practical guidance for incident response.' },
  { id: 'ref-nist-800-86', title: 'NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response', publisher: 'NIST', category: 'Digital Forensics', url: 'https://csrc.nist.gov/pubs/sp/800/86/final', note: 'Forensic process, evidence handling and tooling guidance.' },
  { id: 'ref-nist-800-92', title: 'NIST SP 800-92 — Guide to Computer Security Log Management', publisher: 'NIST', category: 'Defensive Operations', url: 'https://csrc.nist.gov/pubs/sp/800/92/final', note: 'Log management lifecycle and analysis practices.' },
  { id: 'ref-nist-800-207', title: 'NIST SP 800-207 — Zero Trust Architecture', publisher: 'NIST', category: 'Network Security', url: 'https://csrc.nist.gov/pubs/sp/800/207/final', note: 'Principles and deployment models for zero trust.' },
  { id: 'ref-nist-csf', title: 'NIST Cybersecurity Framework (CSF) 2.0', publisher: 'NIST', category: 'Governance', url: 'https://www.nist.gov/cyberframework', note: 'Framework organised around Govern, Identify, Protect, Detect, Respond and Recover.' },
  { id: 'ref-attack', title: 'MITRE ATT&CK', publisher: 'MITRE', category: 'Threat Intelligence', url: 'https://attack.mitre.org/', note: 'Knowledge base of adversary tactics and techniques.' },
  { id: 'ref-cisa-kev', title: 'CISA Known Exploited Vulnerabilities Catalog', publisher: 'CISA', category: 'Vulnerability Management', url: 'https://www.cisa.gov/known-exploited-vulnerabilities-catalog', note: 'Vulnerabilities with evidence of exploitation in the wild.' },
  { id: 'ref-cis', title: 'CIS Benchmarks', publisher: 'Center for Internet Security', category: 'Defensive Operations', url: 'https://www.cisecurity.org/cis-benchmarks', note: 'Consensus configuration hardening baselines for systems and cloud.' },
  { id: 'ref-nvd', title: 'NIST National Vulnerability Database', publisher: 'NIST', category: 'Vulnerability Management', url: 'https://nvd.nist.gov/', note: 'CVE vulnerability records with CVSS scoring and references.' },
  { id: 'ref-osv', title: 'OSV — Open Source Vulnerabilities', publisher: 'Google / Open Source Security', category: 'Vulnerability Management', url: 'https://osv.dev/', note: 'Open database and scanner for open-source package vulnerabilities.' },
  { id: 'ref-cvss', title: 'CVSS v4.0 Specification', publisher: 'FIRST', category: 'Vulnerability Management', url: 'https://www.first.org/cvss/v4.0/specification-document', note: 'The Common Vulnerability Scoring System version 4.0 specification.' },
  { id: 'ref-ai-rmf', title: 'NIST AI Risk Management Framework', publisher: 'NIST', category: 'AI & Security', url: 'https://www.nist.gov/itl/ai-risk-management-framework', note: 'Risk management guidance for trustworthy AI systems.' },
];
