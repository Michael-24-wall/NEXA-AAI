import { analyzeCode, SAST_ENGINE_INFO } from './codeAnalysis.mjs';
import { extractIndicators, analyzeThreatIntel, THREAT_ENGINE_INFO } from './threatIntel.mjs';
import { analyzeForensics, FORENSICS_ENGINE_INFO } from './forensics.mjs';
import { scanLab, LAB_ENGINE_INFO } from './labScanner.mjs';
import { runResearch, RESEARCH_ENGINE_INFO } from './research.mjs';
import { generateIncident, INCIDENT_ENGINE_INFO } from './incident.mjs';
import { searchKnowledge, extractRelevantSentences, tokenize } from './textSearch.mjs';
import { THREAT_DATASET_META } from '../data/threatDataset.mjs';
import { LEARNING_ENGINE_INFO } from './learning.mjs';
import { assessQuantumInventory, QUANTUM_ENGINE_INFO } from './quantum.mjs';
import { AUTONOMY_INFO, AUTONOMY_LEVELS } from './autonomy.mjs';
import { getQuantumSample, listQuantumSamples } from '../data/quantumSamples.mjs';

export const AI_DISCLOSURE =
  'NEXA is a deterministic unified-intelligence prototype: one brain coordinating cybersecurity, voice, memory, learning and research capabilities. No external LLM is used for its core routing, analysis, retrieval or research. Optional Groq interpretation is used only for website-assessment evidence when NEXA_GROQ_ENABLED is true and credentials are configured; otherwise a deterministic local fallback answers. Groq never scans or changes findings. A tool is only reported as executed when it actually ran for this request; future or conceptual capabilities are labelled as such.';

export const BRAIN_STAGES = [
  { step: 1, key: 'understand', title: 'Understand the request' },
  { step: 2, key: 'capability', title: 'Identify the required capability' },
  { step: 3, key: 'gather', title: 'Gather available evidence' },
  { step: 4, key: 'analyse', title: 'Analyse the evidence' },
  { step: 5, key: 'check', title: 'Check findings' },
  { step: 6, key: 'explain', title: 'Explain the results' },
  { step: 7, key: 'recommend', title: 'Recommend next steps' },
];

export const INTERACTION_STYLES = {
  balanced: { label: 'Balanced', description: 'Clear and professional by default, with a measured level of detail.', signoff: '' },
  concise: { label: 'Concise', description: 'Keeps responses short and limits follow-up suggestions.', signoff: '' },
  mentor: { label: 'Mentor', description: 'Walks through the reasoning and offers to go step by step.', signoff: '\n\n*Would you like me to walk through any part of this step by step?*' },
  friendly: { label: 'Friendly', description: 'Warm, approachable phrasing while keeping the evidence unchanged.', signoff: '\n\n*I\'m here if you\'d like to explore any part of this further.*' },
  formal: { label: 'Formal', description: 'Structured, review-oriented wording for professional reporting.', signoff: '\n\n*Prepared for review. Confirm findings against the cited evidence before action.*' },
};

export const PERSONALITY_PRINCIPLES = [
  'One coherent NEXA identity across text, voice and every workspace.',
  'Evidence first: explain what was observed, what was inferred and what is unknown.',
  'Adapt technical depth and tone without changing the underlying facts.',
  'State uncertainty and limitations appropriately; never bluff or invent tools.',
  'Respect user control over memory, privacy and consequential decisions.',
  'Keep humans accountable for high-impact actions.',
];

export const CAPABILITY_REGISTRY = [
  { id: 'context_memory', name: 'Context & persistent memory', group: 'Core intelligence', status: 'implemented', mode: 'Local session store + JSON persistence', summary: 'Tracks session messages, analysis artifacts and facts; knowledge, learned documents and reports persist in the local workspace store.', honesty: 'Persists on this machine only. Retention caps apply; it is not unlimited memory, multi-user or cloud-synchronised.' },
  { id: 'intent_router', name: 'Request understanding & intent routing', group: 'Core intelligence', status: 'implemented', mode: 'Deterministic classifier (keywords + session context)', summary: 'Identifies the requested capability and extracts indicators, pasted code, comparisons and references to prior artifacts.', honesty: 'Deterministic rules, not a language model. Ambiguous phrasing falls back to clarification or the research workflow.' },
  { id: 'memory_identity', name: 'Memory & identity', group: 'Core intelligence', status: 'implemented', mode: 'User-controlled local profile + session/persistent memory', summary: 'Identity profile (display name, communication style), a user-controlled session-memory pause switch, per-item deletion, session clearing, memory export and knowledge organisation.', honesty: 'Local to this machine. Retention is explicitly capped (80 messages, 12 artifacts, 20 facts per session; 200 reports; 100 custody records). Nothing here is unlimited memory, emotion or cloud identity.' },
  { id: 'research', name: 'Autonomous research workflow', group: 'Core intelligence', status: 'implemented', mode: 'Objective decomposition + local retrieval + template synthesis', summary: 'Breaks questions into objectives, retrieves local knowledge, extracts evidence, compares concepts, reports gaps and saves a structured report.', honesty: 'No live web search or external model. References are listed from a curated directory and not fetched.' },
  { id: 'knowledge_retrieval', name: 'Knowledge retrieval & organisation', group: 'Core intelligence', status: 'implemented', mode: 'Token scoring over curated knowledge, user notes & learned documents', summary: 'Searchable local knowledge library with categories, source attribution, filters and user-controlled deletion.', honesty: 'Lexical/token retrieval with exact + conservative prefix matching, not semantic embeddings. Coverage is limited to the local corpus you can see.' },
  { id: 'learning_documents', name: 'Learning from approved documents', group: 'Core intelligence', status: 'implemented', mode: 'Deterministic ingestion + lexical comparison', summary: `${LEARNING_ENGINE_INFO.name}: confirms authorisation, fingerprints and sections approved text documents, produces an extractive summary, stores them for retrieval and compares entries lexically.`, honesty: 'Real document processing, not neural learning, model training or fine-tuning. Text formats only; summaries are extractive; lexical comparison does not understand meaning.' },
  { id: 'explanation', name: 'Audience-adaptive explanation', group: 'Unified interaction', status: 'implemented', mode: 'Deterministic template generation', summary: 'Explains findings and concepts for technical or plain-language audiences, citing the artifact or knowledge entry used.', honesty: 'Deterministic natural-language templates, not generative AI. Content is limited to retrieved evidence.' },
  { id: 'personality_interaction', name: 'Personality & communication styles', group: 'Unified interaction', status: 'implemented', mode: 'Deterministic style and audience adaptation', summary: 'A consistent NEXA identity across text, voice and workspaces with technical/plain modes, five communication styles, uncertainty statements and human-oversight boundaries.', honesty: 'Style changes tone, sign-off and suggested follow-ups only; evidence and findings do not change. NEXA has no feelings, consciousness or hidden persona.' },
  { id: 'voice_intelligence', name: 'Voice intelligence', group: 'Unified interaction', status: 'browser-api', mode: 'Browser SpeechRecognition + speechSynthesis with the shared brain', summary: 'Dedicated voice console with microphone input, spoken replies, selectable voice/rate/pitch/locale and conversation continuity through the same NEXA session and brain.', honesty: 'Speech uses browser APIs only when available; no NEXA cloud voice service, wake word, speaker recognition or voice biometrics. Replies are generated by the same deterministic brain, not a voice model. Full multilingual conversation is not implemented.' },
  { id: 'multilingual_voice', name: 'Multilingual conversation', group: 'Unified interaction', status: 'planned', mode: 'Future localisation research', summary: 'Future goal: matched multilingual understanding, knowledge and speech across languages with evaluation.', honesty: 'Today only the browser voice recognition/synthesis locale can be changed. Reasoning, retrieved knowledge and replies are English — this is a future capability, not a claim.' },
  { id: 'humanoid_embodiment', name: 'Future humanoid embodiment', group: 'Future embodiment', status: 'planned', mode: 'Concept interface only — no physical robot', summary: 'Conceptual holographic interface exploring how NEXA could later inhabit a voice-first humanoid companion with authorised sensors, context awareness and human supervision.', honesty: 'No physical humanoid robot, robotics integration, sensor access or embodied AI exists in this prototype. The interface, telemetry and dialogue shown are conceptual and labelled simulated.' },
  { id: 'code_analysis', name: 'Security code analysis (SAST)', group: 'Cyber Intelligence Centre', status: 'heuristic', mode: 'Built-in pattern + heuristic rule engine', summary: `${SAST_ENGINE_INFO.name}: line-oriented rules with file/line evidence, severity, confidence, CWE/OWASP mapping and dependency advisories.`, honesty: 'Genuine analysis over supplied text, but pattern-based: no full AST or data-flow analysis. Semgrep is used only if available and explicitly enabled (not in this build).' },
  { id: 'lab_assessment', name: 'Vulnerability assessment (local lab)', group: 'Cyber Intelligence Centre', status: 'implemented', mode: 'Dynamic HTTP checks against loopback lab only', summary: 'Checks headers, cookie flags, exposed development endpoints and bundled dependency advisories against two synthetic lab apps.', honesty: 'Loopback-only benign GET requests. No exploitation, fuzzing or external scanning.' },
  { id: 'network_audit', name: 'Network configuration intelligence', group: 'Cyber Intelligence Centre', status: 'heuristic', mode: 'Static configuration review', summary: 'Parses iptables/ufw, sshd_config, docker-compose and topology JSON into checks and evidence-backed findings.', honesty: 'Static review of supplied files only. No packets are sent and the live device is not inspected.' },
  { id: 'forensics', name: 'Digital forensics workspace', group: 'Cyber Intelligence Centre', status: 'implemented', mode: 'Hashing, magic-byte typing, log parsing, timeline correlation', summary: 'SHA-256/SHA-1/MD5 hashing, metadata, syslog/Apache/ISO parsing, indicator extraction, temporal correlation and chain-of-custody record.', honesty: 'Evidence is processed in memory and never modified. Correlations are heuristic leads requiring analyst validation.' },
  { id: 'threat_intel', name: 'Threat intelligence workspace', group: 'Cyber Intelligence Centre', status: 'partially-implemented', mode: 'Parsing/validation + synthetic dataset + optional live DNS', summary: 'IOC extraction with refanging, validation, transparent confidence scoring, relationship graph and campaign matching.', honesty: 'The bundled campaign is synthetic. Optional live enrichment is DNS only; no commercial threat feed is connected.' },
  { id: 'incident_response', name: 'Incident response organiser', group: 'Cyber Intelligence Centre', status: 'implemented', mode: 'Deterministic evidence synthesis + playbook mapping', summary: 'Builds incident reports with evidence references, severity rationale, impact, timeline, containment/recovery recommendations and a human approval gate.', honesty: 'No containment action is executed. Every recommendation requires human approval.' },
  { id: 'website_security', name: 'Website security intelligence lab', group: 'Cyber Intelligence Centre', status: 'implemented', mode: 'Real HTTP/TLS/DNS/exposure checks with SSRF guards + transparent scoring + PDF/JSON/MD reports', summary: 'Runs authorised external assessments: TLS/certificate validation, HTTP security headers, cookie attributes (values redacted), SPF/DMARC/DKIM/DNSSEC, conservative exposure probes, technology fingerprinting, version-based vulnerability intelligence, score/coverage and report downloads.', honesty: 'External unauthenticated checks only; version matches and exposure probes are POTENTIAL leads. Private/loopback/link-local targets are blocked unless the separately configured loopback lab mode is enabled. No exploitation is attempted.' },
  { id: 'quantum_security', name: 'Quantum cryptographic intelligence (PQC-IE local slice)', group: 'Cyber Intelligence Centre', status: 'implemented', mode: 'Deterministic supplied-inventory assessment: algorithm classification, HNDL exposure, crypto-agility and migration plan', summary: 'Assesses a cryptographic inventory JSON or bundled sample: identifies quantum-vulnerable RSA/ECC/DH, harvest-now-decrypt-later exposure, AES margin, weak hash/cipher and hardcoded agility; maps assets to FIPS 203 ML-KEM, FIPS 204 ML-DSA and FIPS 205 SLH-DSA migration phases.', honesty: 'Assessment is based only on declared inventory metadata. No live discovery, certificate/CA/HSM/cloud integration, private-key collection or automatic cryptographic change exists. Algorithm classification is heuristic from declared names and must be validated with authorised discovery.' },
  { id: 'adaptive_autonomy', name: 'Adaptive autonomy policy engine', group: 'Governance boundary', status: 'implemented', mode: 'Deterministic policy evaluation only — no action execution', summary: 'Evaluates proposed defensive actions across Levels 0–4 (observe, analyse, recommend, controlled action, restricted critical) against evidence verification/confidence, severity, impact, asset criticality, essential-service status, reversibility, explicit permission and organisational policy ceiling; returns reasons, safeguards and an audit-ready record.', honesty: 'Evaluation only: no endpoint, network, identity, cloud or AI-agent action is executed or queued, and no live connectors exist. Level 4 always requires explicit human approval; controlled actions auto-allow only within this local policy baseline. Thresholds and permissions need organisation-specific governance before real use.' },
  { id: 'groq_reasoning', name: 'Optional Groq evidence interpretation', group: 'Core intelligence', status: 'implemented', mode: 'Optional provider with validated JSON output + deterministic local fallback', summary: 'When enabled via NEXA_GROQ_ENABLED, Groq interprets already-collected website assessment evidence: summaries, plain language, remediation ordering, correlations and Q&A with cited finding IDs.', honesty: 'Configuration-dependent and never used for scanning or scoring. The API key is server-side only, never sent to the browser. Invalid/timeout/rate-limited responses fall back to deterministic local interpretation. When disabled, the website lab and every other capability work normally.' },
  { id: 'llm_generation', name: 'General generative reasoning (all capabilities)', group: 'Research & development', status: 'planned', mode: 'Broader model assistance — not connected', summary: 'Future option: a local or provider model behind the same grounding, evidence-validation and explanation layer across all capabilities.', honesty: 'Groq is connected only for optional website-evidence interpretation. No general LLM generation is used for routing, research synthesis, memory or other replies.' },
  { id: 'live_feeds', name: 'Live threat intelligence feeds', group: 'Research & development', status: 'planned', mode: 'Not connected', summary: 'Future integrations: commercial/passive DNS, reputation and advisory feeds with provenance.', honesty: 'Only optional DNS resolution exists today; the bundled campaign is synthetic.' },
  { id: 'robotics_sensors', name: 'Authorised sensor awareness & robotics integration', group: 'Future embodiment', status: 'planned', mode: 'Research vision — no hardware or sensor access', summary: 'Long-term research direction for environmental awareness through explicitly authorised sensors and safe robotics integration.', honesty: 'No cameras, microphones beyond browser voice input, LiDAR, IMUs, robotics actuators or environmental sensors are accessed by NEXA. Any sensor/telemetry visuals in this prototype are simulated concepts.' },
  { id: 'autonomous_actions', name: 'Autonomous containment or physical action', group: 'Governance boundary', status: 'not-implemented', mode: 'Prohibited by design in this prototype', summary: 'No system changes, containment, physical movement, isolation, credential revocation or notifications are performed automatically.', honesty: 'Consequential decisions require explicit human approval and, for any future embodiment, additional safety engineering and oversight.' },
];


const PLAIN_CATEGORY = {
  'SQL injection': 'part of the application builds a database command from text supplied by a user, so crafted input can change what the database does.',
  'Hardcoded credentials': 'a password, key or token is written directly into a file. Anyone who can read that file or its history could use it.',
  'Cross-site scripting (XSS)': 'the page can treat user-supplied text as executable content in someone else’s browser.',
  'Dangerous code execution': 'the program can run operating-system commands or dynamic code in a way that untrusted input might influence.',
  'Unsafe input handling': 'the program trusts input (for example a file path or URL) without checking it carefully enough.',
  'Weak cryptography': 'the protection used for passwords or data is too weak or too fast to resist modern cracking.',
  'Insecure authentication': 'the way users prove who they are has a weakness, making impersonation easier.',
  'Insecure cookies': 'a browser cookie holding a session is missing protective settings, so scripts or insecure connections could access it.',
  'Security misconfiguration': 'a setting is enabled or left out that needlessly increases exposure, such as debug mode or missing protective headers.',
  'Missing security headers': 'the site does not send standard browser-protection instructions, so some attacks are easier to carry out.',
  'Exposed development services': 'a debugging or configuration endpoint that should be hidden is reachable from the network.',
  'Insecure protocols': 'an old, unencrypted protocol such as Telnet or FTP is allowed, so credentials and data can be intercepted.',
  'Firewall configuration': 'the firewall accepts more traffic than necessary, leaving services reachable from untrusted networks.',
  'Remote access configuration': 'the remote-login settings (SSH) are weaker than recommended, increasing the chance of unauthorised access.',
  'Container security': 'a container is given more power than it needs, so a compromise inside it can affect the host or other services.',
  'Segmentation & exposure': 'systems that should be isolated can be reached from places they should not be.',
  'Vulnerable dependency': 'the software relies on an outdated third-party component with a publicly documented vulnerability.',
  'Authentication anomaly': 'the logs show a suspicious pattern of login failures and success that may indicate guessing or stolen credentials. It is a lead, not proof.',
  'Web attack indicator': 'a web request contained patterns commonly used to probe or attack an application.',
  'Persistence indicator': 'the logs show an account or access method being changed, which attackers often do to keep access.',
  'Execution indicator': 'a privileged or scheduled command looked suspicious — for example downloading and running a script.',
  'Activity correlation': 'several suspicious events appear in a sequence that could represent stages of an intrusion. This is a correlation, not a confirmed conclusion.',
  'General security finding': 'the analysis surfaced an issue that should be reviewed by a qualified person.',
};

const SEV_PLAIN = { critical: 'critical', high: 'serious', medium: 'moderate', low: 'low', info: 'informational' };

const RE_META = /\b(what can you do|capabilities|who are you|what is nexa|what are you|are you (?:an? )?(?:ai|chatbot|llm|chatgpt|real)|what model|which (?:ai|model|llm)|are you connected|do you use (?:an? )?(?:llm|ai|chatgpt|openai)|how do you work|what is simulated|what'?s real|what is planned|limitations|how do you (?:reason|think))\b/i;
const RE_GREETING = /^(hi|hello|hey|good (?:morning|afternoon|evening)|thanks|thank you|cheers|yo)\b[!.,\s]*$/i;
const RE_REPORT_LIST = /\b(?:list|show|view|open|see|read|what)\b[^.\n]{0,30}\breports?\b|^\s*(?:my |saved )?reports?\s*\??\s*$/i;
const RE_INCIDENT_CREATE = /\b(?:create|generate|draft|prepare|produce|organi[sz]e|make|build|write)\b[^.\n]{0,50}\bincident\b/i;
const RE_GUIDANCE_QUESTION = /^(?:how|what|why|when|should|explain|describe|teach|guide)\b/i;
const RE_EXPLAIN = /\b(explain|summari[sz]e|interpret|review|tell me (?:about|what)|walk me through|help me understand|describe|digest|what(?:'s| is) (?:wrong|the problem|going on))\b/i;
const RE_FINDING_REF = /\b(?:findings?|results?|analysis|scan|my (?:code|app|upload|sample|network|logs?|analysis)|this (?:file|sample|evidence|log|config|analysis|scan|report)|these (?:files|findings|results|logs?|configs?)|uploaded|what did you (?:find|see)|top issues?|latest (?:analysis|scan)|vulnerabilit(?:y|ies) (?:in|found|from|of)|session artifact|artifact)\b/i;
const RE_ARTIFACT_TOPIC = /\b(?:threat intel(?:ligence)?|indicators?|campaign|firewall|sshd|network config|network audit|segmentation|timeline|forensics|evidence summary|lab (?:results|assessment)|assessments?|findings?|results?|issues?|vulnerabilit(?:y|ies))\b/i;
const RE_RESEARCH = /\b(?:research|compare|comparison|versus|\bvs\.?\b|differences? between|best practices?|how (?:do|should|can|would|might) (?:i|we|a|an|my|our|someone|organi[sz]ations?|teams?|companies|small)|how to |threat landscape|emerging threats?|latest threats?|what are the (?:latest|emerging|current|main|key))\b/i;
const RE_HUMAN_CONCERN = /\b(?:i (?:think i )?(?:clicked|entered|opened|downloaded|gave|shared)|suspicious (?:link|email|message)|phishing email|got phished|worried|scared|anxious|help me understand|i'?m new|i am new|teach me|explain (?:like|in simple|in plain)|non-?technical|plain english|simple terms|confused|my (?:team|boss|company|staff|colleagues))\b/i;
const RE_CONCEPT = /\b(?:what is|what are|what does|define|meaning of|how does|why does|why is|teach me about|tell me about|explain|overview of|introduction to)\b/i;
const RE_MEMORY_RECALL = /\b(?:do you remember|what do you remember|what have we (?:discussed|done|found|covered)|show (?:me )?(?:the |our )?session context|what'?s in (?:my|the) memory)\b/i;
const RE_URGENT_CONCERN = /\b(?:i (?:think i )?(?:clicked|entered|opened|downloaded|gave|shared)|suspicious (?:link|email|message)|phishing email|got phished|worried|scared|anxious)\b/i;
const RE_WEBSITE_QUESTION = /\b(?:website (?:assessment|security|scan|findings?|report|score)|assessment (?:results?|findings?|report|score)|most serious (?:weaknesses|issues|findings)|which (?:security )?issues should i fix|what changed since (?:the )?previous|explain (?:this|the) (?:report|assessment)|why is (?:this|that|the)\b[^.?!]{0,90}\bdangerous|how can i fix (?:this|these|the)\b[^.?!]{0,40}\b(?:issue|finding|weakness)|generate (?:a )?professional security report|website security report|how is (?:the )?(?:security )?score(?: calculated)?|what could not be tested|limitations of (?:this|the) assessment)\b/i;
const RE_QUANTUM_TOPIC = /\b(?:quantum|post-?quantum|pqc|ml-?kem|ml-?dsa|slh-?dsa)\b/i;
const RE_AUTONOMY_TOPIC = /\bautonomy\b/i;

const FOCUS_MAP = [
  { id: 'sql', label: 'SQL injection', kb: 'sql-injection', test: /\bsql injection\b|\bsqli\b|parameteri[sz]/i, match: /sql/i },
  { id: 'xss', label: 'Cross-site scripting', kb: 'xss', test: /\bxss\b|cross[- ]site/i, match: /xss|script/i },
  { id: 'secrets', label: 'Hardcoded secrets', kb: 'secrets-management', test: /hardcoded|secret|credential|api ?key|embedded/i, match: /hardcoded|secret|credential|connection string/i },
  { id: 'exec', label: 'Dangerous execution', kb: null, test: /command injection|code execution|shell=True|eval|pickle|deseriali[sz]|os\.system|dangerous execution/i, match: /exec|command|shell|eval|deserial|system/i },
  { id: 'crypto', label: 'Weak cryptography', kb: 'password-storage', test: /weak (?:crypto|hash|password)|md5|sha-?1|password hash|fast hash/i, match: /crypto|hash|password/i },
  { id: 'tls', label: 'TLS / certificate validation', kb: 'tls', test: /\btls\b|certificate verification|ssl|verify=false/i, match: /tls|verif|certificate/i },
  { id: 'jwt', label: 'JWT / token handling', kb: null, test: /\bjwt\b|json web token/i, match: /jwt|token/i },
  { id: 'cookies', label: 'Cookies', kb: 'security-headers', test: /cookie/i, match: /cookie/i },
  { id: 'headers', label: 'Security headers', kb: 'security-headers', test: /\bheaders?\b|helmet|\bcsp\b|\bcors\b/i, match: /header|helmet|cors|security header/i },
  { id: 'network', label: 'Network configuration', kb: 'firewall-ssh', test: /firewall|sshd?\b|iptables|\bports?\b|segmentation|docker|container|privileged/i, match: /firewall|port|ssh|segmentation|compose|docker|container|privileged|network/i },
  { id: 'forensics', label: 'Forensic findings', kb: 'forensics-custody', test: /brute|login|timeline|persistence|account|privilege|custody|log/i, match: /.*/i },
];

function pick(obj, path, fallback) {
  return path.split('.').reduce((acc, k) => (acc == null ? undefined : acc[k]), obj) ?? fallback;
}

function now() {
  return new Date().toISOString();
}

function displayCounts(counts) {
  if (!counts) return 'no severity data';
  const order = ['critical', 'high', 'medium', 'low', 'info'];
  const parts = order.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`);
  return parts.length ? parts.join(', ') : 'none';
}

function extractFencedBlocks(message) {
  const blocks = [];
  const re = /```([a-zA-Z0-9_+-]*)\r?\n([\s\S]*?)```/g;
  let m;
  while ((m = re.exec(message))) {
    blocks.push({ lang: (m[1] || '').toLowerCase(), code: m[2] });
  }
  return blocks;
}

function langToExtension(lang) {
  return { py: 'py', python: 'py', python3: 'py', js: 'js', javascript: 'js', ts: 'ts', typescript: 'ts', jsx: 'jsx', tsx: 'tsx', html: 'html', json: 'json', yml: 'yml', yaml: 'yaml', docker: 'Dockerfile', dockerfile: 'Dockerfile', sh: 'sh', bash: 'sh', env: '.env' }[lang] || 'txt';
}

function looksLikeCode(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  if (lines.length < 3) return false;
  const codeIndicators = lines.filter((l) =>
    /^\s*(?:def |class |import |from .+ import |@app\.|@router\.|function |const |let |var |async function|require\(|app\.(?:get|post|use|run)|cursor\.execute|db\.query|SELECT |INSERT INTO|UPDATE |DELETE FROM|package |func |public class|#include|FROM |RUN |USER |flask|FROM\s+\w)/i.test(l),
  ).length;
  return codeIndicators >= 2;
}

function looksLikeLog(text) {
  const lines = text.split(/\r?\n/).filter((l) => l.trim());
  const logLines = lines.filter((l) => /^(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+\S+|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}|\S+\s+\S+\s+\S+\s+\[\d{2}\/[A-Z][a-z]{2}\/\d{4})/.test(l)).length;
  return logLines >= 2;
}

function detectFocus(message) {
  return FOCUS_MAP.find((f) => f.test.test(message)) || null;
}

function findNameInMessage(message) {
  const m = message.match(/([\w.-]+\.(?:py|js|ts|jsx|tsx|html|yml|yaml|json|env|rules|conf|log|txt|sh))/i);
  return m ? m[1] : null;
}

// ---------------------------------------------------------------------------
// Intent classification
// ---------------------------------------------------------------------------
function classifyIntent(message, artifacts) {
  const text = message.trim();
  const hasArtifacts = artifacts.length > 0;
  const blocks = extractFencedBlocks(text);
  const indicators = extractIndicators(text);

  if (/^(?:save (?:a |this as a |this as )?note|save note)\b/i.test(text)) return 'save_note';
  if (/^(?:remember (?:that )?|note that )/i.test(text)) return 'save_fact';
  if (/\b(?:what have you learned|learning history|learned documents?|what do you know from (?:my|the|these) documents?|what documents have you learned)\b/i.test(text)) return 'learning_recall';
  if (RE_MEMORY_RECALL.test(text)) return 'memory_recall';

  // Pasted code takes priority over describing it.
  if (blocks.some((b) => /^(py|python|js|javascript|ts|typescript|jsx|tsx|html|jsx)$/.test(b.lang)) || (blocks.length > 0 && looksLikeCode(blocks[0].code))) {
    if (!/\b(log|timeline|evidence)\b/i.test(text) || blocks.some((b) => /^(py|python|js|javascript|ts|typescript|jsx|tsx|html)$/.test(b.lang))) return 'pasted_code';
  }
  if (!blocks.length && /\b(?:analy[sz]e|scan|review|check)\b/i.test(text) && /\b(?:code|snippet|script|function|file|python|javascript)\b/i.test(text) && looksLikeCode(text)) return 'pasted_code';
  if (blocks.some((b) => b.code.split(/\r?\n/).filter(Boolean).length >= 2) && looksLikeLog(blocks[0].code)) return 'pasted_log';
  if (looksLikeLog(text) && /\b(?:analy[sz]e|review|check|interpret|what happened|summari[sz]e|investigate|look at)\b/i.test(text)) return 'pasted_log';

  const threatAction = /\b(?:analy[sz]e|check|enrich|look ?up|assess|investigate|threat intel(?:ligence)?|iocs?|indicators?|what do you know about these)\b/i.test(text);
  if (indicators.length > 0 && (threatAction || indicators.length >= 2) && !RE_FINDING_REF.test(text)) return 'threat_action';

  if (/\b(?:run|perform|scan|assess|check|test)\b[^.\n]{0,30}\b(?:lab|local target|vulnerable app|hardened app|vulnerability assessment|local app|local environment)\b/i.test(text) || /\b(?:lab (?:scan|assessment)|scan the (?:vulnerable|hardened) lab)\b/i.test(text)) return 'lab_run';

  if (RE_META.test(text) || RE_GREETING.test(text)) return 'meta';
  if (RE_REPORT_LIST.test(text) && !/incident report/i.test(text)) return 'reports_list';
  if (RE_INCIDENT_CREATE.test(text) && !RE_GUIDANCE_QUESTION.test(text)) return 'incident_create';

  const conceptualStart = /^\s*(?:what is|what are|what does|who are|explain|define|teach me|tell me)\b/i.test(text);
  if (!conceptualStart && RE_QUANTUM_TOPIC.test(text) && /\b(?:assess|assessment|inventory|readiness|migrat\w*|audit|risk|estate|sample|plan|score|findings)\b/i.test(text)) return 'quantum_assess';
  if (!conceptualStart && RE_AUTONOMY_TOPIC.test(text) && /\b(?:adaptive autonomy|evaluate|evaluation|policy|levels?|allowed|may|can nexa|action|for)\b/i.test(text)) return 'autonomy_policy';

  const websiteArtifactPresent = artifacts.some((a) => a.kind === 'website');
  if (RE_WEBSITE_QUESTION.test(text) || (websiteArtifactPresent && /\b(?:findings?|weaknesses?|fix first|security score|what changed|this finding|this issue|the report|assessment|website|site)\b/i.test(text) && !/\b(?:what is|what are|define|meaning of|explain)\b[^.?!]{0,40}\b(?:sql injection|xss|zero trust|phishing|ransomware|encryption|password|malware|firewall)\b/i.test(text))) return 'website_explain';
  const explainish = RE_EXPLAIN.test(text);
  const findingRef = RE_FINDING_REF.test(text);
  if (hasArtifacts && /(?:what should i fix(?: first)?|what to fix first|prioriti[sz]e (?:the |these )?findings|which finding (?:first|should i))/i.test(text)) return 'artifact_explain';
  if (findingRef && (explainish || RE_ARTIFACT_TOPIC.test(text))) return 'artifact_explain';
  if (explainish && hasArtifacts && RE_ARTIFACT_TOPIC.test(text) && !/\bwhat is\b|\bwhat are\b|\bdefine\b|\bmeaning of\b/i.test(text)) return 'artifact_explain';

  if (RE_RESEARCH.test(text) && !/\b(?:teach me about|tell me about)\b/i.test(text)) return 'research';
  if (RE_CONCEPT.test(text)) return 'concept';
  if (RE_HUMAN_CONCERN.test(text)) return 'human_guidance';
  if (/\?$/.test(text)) return 'research';
  return 'fallback';
}

// ---------------------------------------------------------------------------
// Explanation builders
// ---------------------------------------------------------------------------
function technicalFinding(f) {
  const lines = [];
  lines.push(`**[${String(f.severity || 'low').toUpperCase()}] ${f.title}**`);
  lines.push(`- **Location:** \`${f.file || 'target'}${f.line ? `:${f.line}` : ''}\`${f.ruleId ? ` · rule \`${f.ruleId}\`` : ''}`);
  if (f.category) lines.push(`- **Category:** ${f.category}${f.cwe ? ` · ${f.cwe}` : ''}${f.owasp ? ` · ${f.owasp}` : ''}`);
  if (f.confidence !== undefined && f.confidence !== null) lines.push(`- **Confidence:** ${Math.round(f.confidence * 100)}%`);
  if (f.snippet) lines.push(`- **Evidence:** \`${String(f.snippet).slice(0, 220).replace(/`/g, "'")}\``);
  if (f.message) lines.push(`- **Why it matters:** ${f.message}`);
  if (f.remediation) lines.push(`- **Remediation:** ${f.remediation}`);
  return lines.join('\n');
}

function plainFinding(f) {
  const lines = [];
  lines.push(`**${f.title}** — in \`${f.file || 'the target'}${f.line ? ` around line ${f.line}` : ''}\` (${SEV_PLAIN[f.severity] || f.severity || 'note'}).`);
  const plain = PLAIN_CATEGORY[f.category];
  if (plain) lines.push(`*In plain terms:* ${plain}`);
  if (f.remediation) lines.push(`*What to do:* ${f.remediation}`);
  else if (f.message) lines.push(`*Why it matters:* ${f.message}`);
  return lines.join('\n');
}

function severityPlainSummary(counts) {
  if (!counts) return '';
  return `serious: ${counts.high || 0}${counts.critical ? `, critical: ${counts.critical}` : ''} · moderate: ${counts.medium || 0} · low: ${counts.low || 0}`;
}

function summarizeCodeArtifact(a, audience) {
  const s = a.data.summary || {};
  const findings = a.data.findings || [];
  const tech = audience === 'technical';
  const topN = tech ? 5 : 3;
  const top = findings.slice(0, topN);
  const lines = [];
  if (tech) {
    lines.push(`**Code analysis — ${a.title}**`);
    lines.push(`- Files: ${(a.data.files || []).map((f) => `\`${f.name}\``).join(', ') || 'n/a'} · ${s.linesScanned ?? '?'} lines scanned`);
    lines.push(`- Findings: **${s.totalFindings ?? findings.length}** (${displayCounts(s.severityCounts)})`);
    lines.push(`- Risk rating: **${s.riskRating || 'n/a'}** (score ${s.riskScore ?? 'n/a'}/100) · Tool: ${s.analysisTool || SAST_ENGINE_INFO.name}`);
    if (s.advisoriesMatched) lines.push(`- Dependency advisories: ${s.advisoriesMatched} (bundled snapshot, not live)`);
    if (top.length) {
      lines.push('', '**Priority findings**');
      top.forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()}]** ${f.title} — \`${f.file}:${f.line}\` · confidence ${Math.round((f.confidence ?? 0.7) * 100)}%`));
      if (findings.length > top.length) lines.push(`- …and ${findings.length - top.length} more in the analysis.`);
    } else {
      lines.push('', 'No issues were identified by the implemented rules. This does not prove the code is secure.');
    }
  } else {
    lines.push(`I checked **${a.title}** and found **${findings.length}** issue${findings.length === 1 ? '' : 's'} (${severityPlainSummary(s.severityCounts)}).`);
    if (top.length) {
      lines.push('', 'The most important things to look at:');
      top.forEach((f, i) => lines.push(`${i + 1}. ${plainFinding(f)}`));
      if (findings.length > top.length) lines.push(`\n…plus ${findings.length - top.length} lower-priority observation${findings.length - top.length === 1 ? '' : 's'}.`);
    } else {
      lines.push('Nothing matched the checks that ran — that is reassuring, but not a guarantee.');
    }
  }
  lines.push('', `*How this was checked:* ${s.analysisTool || SAST_ENGINE_INFO.name} — pattern/heuristic rules over the supplied text. It is real analysis, but it can miss context-dependent issues and should be reviewed by a person.`);
  return lines.join('\n');
}

function summarizeLabArtifact(a, audience) {
  const s = a.data.summary || {};
  const checks = a.data.checks || [];
  const findings = a.data.findings || [];
  const failed = checks.filter((c) => c.status === 'fail');
  const tech = audience === 'technical';
  const lines = [];
  if (tech) {
    lines.push(`**Local lab assessment — ${a.data.target?.label || a.title}**`);
    lines.push(`- Target: \`${a.data.target?.path || 'lab'}\` (loopback only, ${s.requestsMade ?? '?'} benign GET requests)`);
    lines.push(`- Checks: ${s.checksPassed ?? 0} passed · ${s.checksFailed ?? 0} failed · ${s.checksWarned ?? 0} warnings`);
    lines.push(`- Findings: **${findings.length}** (${displayCounts(s.severityCounts)}) · risk **${s.riskRating || 'n/a'}** (${s.riskScore ?? 'n/a'}/100)`);
    const top = findings.slice(0, 5);
    if (top.length) {
      lines.push('', '**Observed findings**');
      top.forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()}]** ${f.title} — \`${f.file}\`${f.snippet ? ` · \`${String(f.snippet).slice(0, 110).replace(/`/g, "'")}\`` : ''}`));
      if (findings.length > top.length) lines.push(`- …and ${findings.length - top.length} more.`);
    } else lines.push('', 'No issues were identified by the checks that ran against this synthetic target.');
  } else {
    lines.push(`I ran the local laboratory check on **${a.data.target?.label || 'the lab app'}** and found **${findings.length}** issue${findings.length === 1 ? '' : 's'} (${severityPlainSummary(s.severityCounts)}).`);
    if (findings.length) {
      lines.push('', 'The main things we found:');
      findings.slice(0, 3).forEach((f, i) => lines.push(`${i + 1}. ${plainFinding(f)}`));
    } else lines.push('Everything the checks looked for was in place.');
    lines.push('', 'This was a safe, local test application — no outside systems were touched.');
  }
  lines.push('', `*Scope:* ${s.note || LAB_ENGINE_INFO.limitations[0]}`);
  return lines.join('\n');
}

function summarizeNetworkArtifact(a, audience) {
  const s = a.data.summary || {};
  const findings = a.data.findings || [];
  const checks = a.data.checks || [];
  const tech = audience === 'technical';
  const lines = [];
  if (tech) {
    lines.push(`**Network configuration review — ${a.title}**`);
    lines.push(`- Files reviewed: ${(a.data.files || []).map((f) => `\`${f.name}\``).join(', ') || 'n/a'}`);
    lines.push(`- Checks: ${s.checksPassed ?? 0} passed · ${s.checksFailed ?? 0} failed · ${s.checksWarned ?? 0} warnings`);
    lines.push(`- Findings: **${findings.length}** (${displayCounts(s.severityCounts)}) · risk **${s.riskRating || 'n/a'}** (${s.riskScore ?? 'n/a'}/100)`);
    const top = findings.slice(0, 6);
    if (top.length) {
      lines.push('', '**Priority findings**');
      top.forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()}]** ${f.title} — \`${f.file}:${f.line}\` · ${f.category}`));
      if (findings.length > top.length) lines.push(`- …and ${findings.length - top.length} more.`);
    } else lines.push('', 'No issues were identified by the implemented configuration checks.');
  } else {
    lines.push(`I reviewed the network configuration files and found **${findings.length}** issue${findings.length === 1 ? '' : 's'} (${severityPlainSummary(s.severityCounts)}).`);
    if (findings.length) {
      lines.push('', 'The main concerns:');
      findings.slice(0, 3).forEach((f, i) => {
        lines.push(`${i + 1}. **${f.title}** (${SEV_PLAIN[f.severity] || f.severity}). ${PLAIN_CATEGORY[f.category] ? `In plain terms: ${PLAIN_CATEGORY[f.category]}` : ''}`);
      });
      lines.push('', `What to do: ${findings[0].remediation}`);
    } else lines.push('The files put the important protections in place.');
  }
  lines.push('', '*This was a static review of the supplied configuration files: no packets were sent and no live device was changed or probed.*');
  return lines.join('\n');
}

function summarizeForensicsArtifact(a, audience) {
  const d = a.data;
  const s = d.summary || {};
  const findings = d.findings || [];
  const tech = audience === 'technical';
  const lines = [];
  if (tech) {
    lines.push(`**Forensic evidence summary — ${d.evidence?.name || a.title}**`);
    lines.push(`- Type: ${d.evidence?.type} · ${(d.evidence?.sizeBytes ?? 0).toLocaleString()} bytes · SHA-256 \`${(d.evidence?.hashes?.sha256 || '').slice(0, 24)}…\``);
    lines.push(`- Timeline events: ${s.eventCount ?? (d.timeline || []).length}${s.timeframe ? ` · ${s.timeframe.from} → ${s.timeframe.to}` : ''}`);
    lines.push(`- Correlated findings: **${findings.length}** (${findings.filter((f) => f.severity === 'high').length} high)`);
    if (findings.length) {
      lines.push('', '**Correlation findings**');
      findings.slice(0, 5).forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()}]** ${f.title} — evidence line(s) ${f.lineNumbers?.join(', ') || f.line}`));
      if (findings.length > 5) lines.push(`- …and ${findings.length - 5} more.`);
    } else lines.push('', 'No correlation findings were raised by the implemented rules.');
    lines.push('', `*Chain of custody:* ${d.custody?.custodyId || 'recorded'} · original modified: **${d.custody?.originalModified === false ? 'no' : 'unknown'}**. Evidence was hashed and analysed read-only.`);
  } else {
    lines.push(`I examined **${d.evidence?.name || 'the evidence file'}** (${d.evidence?.type}), which looks like ${d.evidence?.type}.`);
    lines.push(`I recorded its SHA-256 fingerprint without changing the file, placed **${s.eventCount ?? 0}** timestamped events on a timeline${s.timeframe ? ` from ${s.timeframe.from} to ${s.timeframe.to}` : ''}, and flagged **${findings.length}** pattern${findings.length === 1 ? '' : 's'} for a person to review.`);
    if (findings.length) {
      lines.push('', 'What stood out:');
      findings.slice(0, 3).forEach((f, i) => lines.push(`${i + 1}. **${f.title}** — ${PLAIN_CATEGORY[f.category] || f.message}`));
      lines.push('', 'These are leads from the logs, not proof on their own — an analyst should confirm them.');
    }
    lines.push('', 'The original file was not changed; its fingerprint is recorded in the chain-of-custody log.');
  }
  lines.push('', `*How this was checked:* ${FORENSICS_ENGINE_INFO.kind}. ${FORENSICS_ENGINE_INFO.limitations[2] || ''}`);
  return lines.join('\n');
}

function summarizeThreatArtifact(a, audience) {
  const d = a.data;
  const s = d.summary || {};
  const inds = d.indicators || [];
  const tech = audience === 'technical';
  const lines = [];
  if (tech) {
    lines.push('**Threat indicator analysis**');
    lines.push(`- Indicators parsed: **${inds.length}**${Object.keys(s.byType || {}).length ? ` (${Object.entries(s.byType).map(([k, v]) => `${v} ${k}`).join(', ')})` : ''}`);
    lines.push(`- Matched bundled synthetic dataset: **${s.datasetMatches ?? 0}** · live DNS: ${d.liveEnrichmentRequested ? 'requested' : 'not requested'}`);
    if (inds.length) {
      lines.push('', '**Indicators**');
      inds.slice(0, 8).forEach((i) => lines.push(`- \`${i.defanged}\` · ${i.type} · confidence **${Math.round(i.confidence * 100)}%** · ${i.datasetMatch ? `match: ${i.datasetMatch.label}` : 'no dataset match'}`));
    }
    lines.push('', `*Sources used:* local parser/validation${s.datasetMatches ? ', bundled synthetic dataset' : ''}${d.liveEnrichmentRequested ? ', optional live DNS' : ''}. No commercial feed, passive DNS or reputation service is connected.`);
  } else {
    lines.push(`I looked for security indicators in what you shared and found **${inds.length}** item${inds.length === 1 ? '' : 's'}.`);
    if (inds.length) {
      lines.push('', inds.slice(0, 5).map((i) => `- \`${i.defanged}\` (${i.type}) — ${i.datasetMatch ? `matches a training example: ${i.datasetMatch.label}` : 'not found in our small local dataset'} · confidence ${Math.round(i.confidence * 100)}%`).join('\n'));
    }
    lines.push('', 'The dataset used here is a synthetic training set, not real threat intelligence, and no live reputation lookups were made. Treat these as practice indicators only.');
  }
  return lines.join('\n');
}

function summarizeResearchArtifact(a, audience) {
  const d = a.data;
  const lines = [];
  lines.push(`**Research report — ${d.question || a.title}**`);
  lines.push(`- Sources matched in local knowledge base: **${(d.sources || []).length}** · confidence: ${d.confidence?.label || 'n/a'}${d.savedReportId ? ` · saved as \`${d.savedReportId}\`` : ''}`);
  if (d.synthesis) lines.push('', d.synthesis);
  if ((d.gaps || []).length) {
    lines.push('', '**Knowledge gaps recorded**');
    d.gaps.slice(0, 4).forEach((g) => lines.push(`- ${g}`));
  }
  lines.push('', '*No live web research or external AI model was used. Curated references are listed in the saved report but were not fetched.*');
  return lines.join('\n');
}

function summarizeArtifact(artifact, audience) {
  switch (artifact.kind) {
    case 'code':
      return summarizeCodeArtifact(artifact, audience);
    case 'lab':
      return summarizeLabArtifact(artifact, audience);
    case 'network':
      return summarizeNetworkArtifact(artifact, audience);
    case 'forensics':
      return summarizeForensicsArtifact(artifact, audience);
    case 'threat':
      return summarizeThreatArtifact(artifact, audience);
    case 'research':
      return summarizeResearchArtifact(artifact, audience);
    case 'quantum': {
      const d = artifact.data || {};
      const s = d.summary || {};
      const findings = d.findings || [];
      const lines = [
        `**Quantum cryptographic assessment — ${d.organisation || artifact.title}**`,
        `Readiness: **${s.score ?? 'n/a'}/100** (${s.rating || 'not rated'}) · ${s.totalAssets ?? 'n/a'} declared assets · ${findings.length} finding(s) · ${s.hndlAssets ?? 0} harvest-now-decrypt-later asset(s).`,
      ];
      const top = findings.slice(0, audience === 'technical' ? 4 : 2);
      if (top.length) {
        lines.push('', '**Priority findings**');
        top.forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()} · ${f.verification || 'ASSESSED FROM INVENTORY'}]** ${f.title} — asset \`${f.assetId}\` (${f.algorithm})`));
      } else {
        lines.push('', 'No findings were raised for the declared inventory. This is a declaration-based check, not proof of cryptographic safety.');
      }
      const plan = (d.migrationPlan || []).slice(0, 3).map((p) => `P${p.phase} ${p.title}`).join(' · ');
      if (plan) lines.push('', `**Migration plan (first phases):** ${plan}`);
      lines.push('', `*Scope: ${d.scope?.source || 'supplied inventory'} only; no live discovery; no private key material collected; no cryptography changed. ${audience === 'plain' ? 'A qualified owner must validate these declared details before making changes.' : 'Algorithm classification is heuristic from declared names and requires authorised validation.'}*`);
      return lines.join('\n');
    }
    case 'website': {
      const d = artifact.data || {};
      const findings = (d.findings || []).filter((f) => f.severity !== 'informational');
      const lines = [`**Website security assessment — ${d.target?.hostname || artifact.title}**`, `Security score: **${d.score?.value ?? 'n/a'}/100** (${d.score?.rating || 'not scored'}) · coverage ${d.coverage?.percent ?? 0}% · ${(d.findings || []).length} finding(s).`];
      if (findings.length) {
        lines.push('', '**Priority findings**');
        findings.slice(0, audience === 'technical' ? 5 : 3).forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()} · ${f.verification}]** ${f.title} — \`${f.endpoint}\``));
      } else lines.push('', 'No non-informational findings were raised by the completed checks. This is not proof of security.');
      lines.push('', `*Reference ${d.reference || ''} · saved report ${d.savedReportId || 'n/a'} · score is an assessment indicator, not proof of security.*`);
      return lines.join('\n');
    }
    case 'incident':
      return `**Incident report — ${artifact.title}**\nSeverity: **${artifact.data.severity || 'n/a'}** · evidence items: ${artifact.data.evidenceCount ?? artifact.data.findingCount ?? 'n/a'} · saved as \`${artifact.data.savedReportId || 'n/a'}\`.\n\nStatus: draft pending **human review and approval**. No containment action has been executed.`;
    default:
      return `**${artifact.title}**\n${artifact.summary || 'No summary available for this artifact.'}`;
  }
}

// ---------------------------------------------------------------------------
// Concept / knowledge answer
// ---------------------------------------------------------------------------
function knowledgeAnswer(query, store, audience, { humanConcern = false, message = '' } = {}) {
  let cleaned = String(query)
    .replace(/\b(?:in simple terms|in plain english|for a non-?technical (?:person|audience)|like i'?m five|please)\b/gi, ' ')
    .trim();
  const all = store.listKnowledge({ limit: 500 });
  const tokens = tokenize(cleaned);
  let results = searchKnowledge(all, cleaned, { limit: 3 });
  results = results.filter((r, i) => (i === 0 ? r.relevance >= 4 : r.relevance >= 8)).slice(0, 2);

  // Direct topic anchors for urgent / human-centred questions.
  if (humanConcern) {
    const anchor = /\b(?:phish|clicked|link|email|message)\b/i.test(message) ? 'kb-phishing' : /\b(?:ransom)\b/i.test(message) ? 'kb-ransomware' : /\b(?:password|mfa|login)\b/i.test(message) ? 'kb-password-storage' : /\b(?:vpn|wifi|network)\b/i.test(message) ? 'kb-network-segmentation' : null;
    if (anchor) {
      const entry = store.getKnowledge(anchor);
      if (entry) results = [{ ...entry, relevance: Math.max(entry.relevance || 0, 10), matchedTerms: tokens }];
    }
  }
  if (results.length === 0) return { found: false, results: [] };
  const top = results[0];
  const terms = [...new Set([...(top.matchedTerms || []), ...tokens])];
  const excerpts = extractRelevantSentences(top.content, terms.length ? terms : tokens, audience === 'technical' ? 3 : 2);
  return { found: true, top, others: results.slice(1), excerpts, tokens };
}

// ---------------------------------------------------------------------------
// Main entry
// ---------------------------------------------------------------------------
export async function handleBrainChat({ message, sessionId = 'default', audience, style, store, websiteService = null, baseUrl, audienceOverride = null }) {
  const started = Date.now();
  const text = String(message || '').trim();
  if (!text) return { error: 'Message is required.', status: 400 };
  if (text.length > 12000) return { error: 'Message is too long for this prototype (12,000 character limit).', status: 400 };

  const requestedStyle = style && INTERACTION_STYLES[style] ? style : null;
  if (requestedStyle || audience) {
    store.updateProfile(sessionId, {
      ...(requestedStyle ? { interactionStyle: requestedStyle } : {}),
      ...(audience ? { audience: audience === 'plain' ? 'plain' : 'technical' } : {}),
    });
  }
  const session = store.getSession(sessionId);
  const memoryEnabled = session.profile?.memoryEnabled !== false;
  const styleKey = requestedStyle || session.profile?.interactionStyle || 'balanced';
  const styleCfg = INTERACTION_STYLES[styleKey] || INTERACTION_STYLES.balanced;
  const effectiveAudience = audienceOverride || audience || session.audience || 'technical';
  const replyAudience = effectiveAudience === 'plain' ? 'plain' : 'technical';
  const tech = replyAudience === 'technical';
  const artifacts = memoryEnabled ? session.artifacts || [] : [];
  const intent = classifyIntent(text, artifacts);

  // Shared trace, finalised into the seven stages.
  const trace = {
    understand: `Parsed a ${text.length}-character message in ${replyAudience === 'technical' ? 'technical' : 'plain-language'} mode.`,
    capability: '',
    gather: '',
    analyse: '',
    check: '',
    explain: '',
    recommend: '',
    stagesOverride: null,
  };
  let capabilityId = 'intent_router';
  let grounding = [];
  let toolsUsed = [];
  let artifactsUsed = [];
  let followUps = [];
  let reply = '';
  let savedReportId = null;
  let generatedArtifactId = null;
  let confidenceNote = null;
  let groqUsed = false;
  let groqModelUsed = null;

  store.appendMessage(sessionId, { role: 'user', content: text, audience: replyAudience });

  const latestArtifact = artifacts[0] || null;
  const latestCode = artifacts.find((a) => a.kind === 'code') || null;

  // ---------------- Save note / fact ----------------
  if (intent === 'save_note') {
    capabilityId = 'context_memory';
    const content = text.replace(/^save (?:a |this as a |this as )?note:?\s*/i, '').trim();
    if (!content) {
      reply = 'Please include the note content, for example: `save note: Review the CSP policy before enabling the new CDN.`';
      trace.stagesOverride = { capability: 'Selected context & memory (note capture).', gather: 'No note content was supplied.', analyse: 'skipped', check: 'skipped' };
    } else {
      const title = content.length > 70 ? `${content.slice(0, 67)}…` : content;
      const res = store.addKnowledge({ title, category: 'Research Notes', tags: ['chat-note', 'user-note'], summary: content.slice(0, 220), content, sourceName: 'User note saved from NEXA chat' });
      if (res.error) reply = `I could not save the note: ${res.error}`;
      else {
        reply = `Saved as a persistent knowledge note: **${res.entry.title}**\n- Entry ID: \`${res.entry.id}\`\n- Category: ${res.entry.category}\n- Stored in the local knowledge library (persistent across sessions on this machine), with source attributed to the user note.\n\nYou can find it under **Knowledge & Memory → Knowledge Library**.`;
        grounding.push({ type: 'knowledge', id: res.entry.id, title: res.entry.title, detail: 'New user note saved to persistent local knowledge store.' });
      }
      trace.capability = 'Selected context & memory (persistent knowledge capture).';
      trace.gather = 'Captured user-authored note text from the message.';
      trace.analyse = 'Validated and wrote the note to the persistent knowledge store.';
      trace.check = 'Confirmed the entry was saved and assigned an ID; marked kind "user-note" so curated entries stay read-only.';
    }
    trace.explain = 'Confirmed what was stored and where it lives.';
    trace.recommend = 'Search the note from Knowledge & Memory or ask about it in a future session.';
    followUps = ['Search my knowledge for that note', 'What is in my knowledge library?'];
  }

  // ---------------- Save fact ----------------
  else if (intent === 'save_fact') {
    capabilityId = 'context_memory';
    const fact = text.replace(/^(?:remember (?:that )?|note that )/i, '').trim();
    if (!fact) reply = 'Please include the fact, for example: `remember that our staging gateway is edge-gw-02.`';
    else if (!memoryEnabled) {
      reply = 'Session memory is currently **paused** in your privacy settings, so I have not stored that fact.\n\nYou can resume session memory in **Memory & Identity → Privacy controls**. Persistent knowledge notes and reports are separate and remain under your explicit control.';
      trace.capability = 'Selected context & memory (session memory paused).';
      trace.gather = 'Captured the supplied fact, but session memory is disabled by your setting.';
      trace.analyse = 'Did not persist the fact because memory is paused.';
      trace.check = 'Respected the user-controlled memory switch; nothing was stored.';
      trace.explain = 'Explained why the fact was not saved and how to change the setting.';
      trace.recommend = 'Resume session memory in Memory & Identity if you want facts retained for this session.';
    } else {
      const s = store.addFact(sessionId, fact);
      reply = `Got it — I've saved that in **session memory** (retained for this session as working context):\n\n> ${fact}\n\nThis is temporary, user-controlled session context, separate from the persistent knowledge library. You can review or delete it in **Memory & Identity**. Use \`save note: …\` if you want it in the persistent knowledge library instead.`;
      trace.capability = 'Selected context & memory (temporary session context).';
      trace.gather = 'Captured a user-supplied fact from the message.';
      trace.analyse = 'Stored the fact with the current session ID.';
      trace.check = 'Confirmed the session store accepted the fact within the capped retention limit.';
      trace.explain = 'Distinguished temporary session memory from persistent knowledge.';
      trace.recommend = 'Use "save note:" for durable knowledge; ask what I remember at any time.';
    }
    followUps = ['What do you remember in this session?', 'Open Memory & Identity controls'];
  }

  // ---------------- Learning recall ----------------
  else if (intent === 'learning_recall') {
    capabilityId = 'learning_documents';
    const docs = store.listKnowledge({ kind: 'learned-document', limit: 20 });
    trace.capability = 'Selected learning history and document knowledge retrieval.';
    trace.gather = `Read ${docs.length} learned document(s) and their ingestion metadata from the local knowledge library.`;
    trace.analyse = 'Summarised stored document metadata, keywords and extractive summaries; no new learning was performed.';
    trace.check = 'Reported only documents actually ingested by the user; marked the distinction from model training.';
    trace.explain = 'Listed learned documents with keywords and source.';
    trace.recommend = 'Open Learning Lab to ingest approved documents, compare entries or delete learned material.';
    if (docs.length === 0) {
      reply = `I haven't learned from any documents yet.\n\n**Learning** here means deterministic ingestion of documents you confirm you are authorised to process: text extraction, SHA-256 fingerprint, word/section statistics, an extractive summary and storage as searchable local knowledge. It is **not** neural training or fine-tuning, and nothing is uploaded.\n\nOpen **Learning Lab** to ingest a text or Markdown document. I can also answer questions from the curated local knowledge base today.`;
      followUps = ['What can you do?', 'How should a small team prepare for ransomware?'];
    } else {
      const lines = [`**Documents learned locally (${docs.length})**`, '', 'These are actual ingested documents you approved. Summaries are extractive and retrieval is lexical — no model was trained.', ''];
      docs.slice(0, 8).forEach((d) => {
        const meta = d.metadata || {};
        lines.push(`- **${d.title}** — \`${d.id}\` · ${meta.wordCount || '?'} words · ${meta.chunkCount || '?'} section(s) · keywords: ${(meta.keywords || []).slice(0, 5).join(', ') || 'n/a'}`);
        if (d.summary) lines.push(`  - ${d.summary.slice(0, 190)}${d.summary.length > 190 ? '…' : ''}`);
      });
      if (docs.length > 8) lines.push(`- …and ${docs.length - 8} more in Learning Lab.`);
      lines.push('', `Knowledge entries are persistent on this machine and can be deleted by you in **Learning Lab** or **Knowledge Library**.`);
      reply = lines.join('\n');
      grounding = docs.slice(0, 5).map((d) => ({ type: 'knowledge', id: d.id, title: d.title, detail: 'Locally ingested document approved by the user.' }));
      followUps = ['Compare two learned entries in Learning Lab', 'What can you do?'];
    }
  }

  // ---------------- Memory recall ----------------
  else if (intent === 'memory_recall') {
    capabilityId = 'context_memory';
    const facts = memoryEnabled ? session.facts || [] : [];
    trace.capability = 'Selected context & memory (session recall).';
    trace.gather = memoryEnabled
      ? `Read ${artifacts.length} session artifact(s) and ${facts.length} stored fact(s).`
      : 'Session memory is paused; checked settings and retained previous context.';
    trace.analyse = 'Summarised retained session context.';
    trace.check = 'Only reported artifacts and facts actually present in the session store; respected the memory switch.';
    const lines = ['**What I retain in this session**', ''];
    if (!memoryEnabled) lines.push('> **Session memory is paused.** New messages, artifacts and facts are not being stored. Anything listed below is previous saved context; you can clear it in **Memory & Identity**.', '');
    lines.push(`- **Session:** \`${session.id}\` · messages stored: ${session.messages.length} · created: ${session.createdAt}`);
    lines.push(`- **Analysis artifacts kept:** ${artifacts.length}`);
    artifacts.slice(0, 6).forEach((a) => lines.push(`  - ${a.title} — \`${a.id}\` (${a.kind}, ${a.createdAt})`));
    if (facts.length) {
      lines.push('- **Session facts you asked me to remember:**');
      facts.slice(-6).forEach((f) => lines.push(`  - ${f.text}`));
    } else lines.push('- **Session facts:** none saved yet.');
    lines.push(`- **Persistent knowledge entries available:** ${store.stats().knowledgeEntries} · **saved reports:** ${store.stats().reports}`);
    lines.push('', 'Session context is temporary working context scoped to this session. Knowledge entries and reports are the persistent layer. I did not consult external sources for this recall.');
    reply = lines.join('\n');
    grounding = artifacts.slice(0, 4).map((a) => ({ type: 'artifact', id: a.id, title: a.title, detail: `${a.kind} artifact in session context` }));
    artifactsUsed = artifacts.slice(0, 4).map((a) => ({ id: a.id, kind: a.kind, title: a.title }));
    trace.explain = 'Listed retained artifacts and facts with storage scope.';
    trace.recommend = 'Ask for a summary of any artifact, or run new analysis to add context.';
    followUps = latestArtifact ? [`Summarise ${latestArtifact.title}`, 'What reports are saved?'] : ['What can you do?', 'Save note: '];
  }

  // ---------------- Pasted code ----------------
  else if (intent === 'pasted_code') {
    capabilityId = 'code_analysis';
    const blocks = extractFencedBlocks(text);
    let files = [];
    const filenameHint = findNameInMessage(text);
    if (blocks.length) {
      blocks.forEach((b, i) => {
        const ext = langToExtension(b.lang);
        const name = blocks.length === 1 && filenameHint ? filenameHint : ext === 'Dockerfile' ? 'Dockerfile' : ext === '.env' ? '.env' : `snippet-${i + 1}.${ext}`;
        files.push({ name, content: b.code });
      });
    } else {
      const lines = text.split(/\r?\n/);
      // Drop a leading instruction line such as "analyze this code:" when present.
      while (lines.length && !/^\s*(?:def |class |import |from |@|function |const |let |var |async function|require\(|app\.|package |#include|public class|SELECT |INSERT |UPDATE |DELETE )/.test(lines[0]) && /^[^=({]*:$/.test(lines[0].trim())) lines.shift();
      const code = lines.join('\n');
      const ext = /\b(?:javascript|node|js)\b/i.test(text) ? 'js' : /\bpython\b/i.test(text) ? 'py' : 'txt';
      files.push({ name: filenameHint || `snippet.${ext}`, content: code });
    }
    const result = analyzeCode({ files });
    const findings = result.findings.slice(0, 80);
    const artifact = {
      id: result.analysisId,
      kind: 'code',
      title: `Pasted code analysis (${result.files.map((f) => f.name).join(', ')})`,
      summary: `${result.summary.totalFindings} findings (${displayCounts(result.summary.severityCounts)}), risk ${result.summary.riskRating}`,
      createdAt: result.generatedAt,
      data: {
        summary: result.summary,
        findings,
        files: result.files,
        engine: result.engine.name,
        analysisId: result.analysisId,
        dependencies: result.dependencies?.advisories?.length || 0,
      },
    };
    const savedArtifact = store.addArtifact(sessionId, artifact);
    generatedArtifactId = savedArtifact.id;
    artifactsUsed = [{ id: savedArtifact.id, kind: 'code', title: savedArtifact.title }];
    toolsUsed = [{ name: 'analyzeCode', engine: SAST_ENGINE_INFO.name, inputSummary: `${files.length} pasted file(s), ${result.summary.linesScanned} lines`, outputSummary: `${result.summary.totalFindings} findings (${displayCounts(result.summary.severityCounts)})` }];
    grounding = [{ type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Fresh analysis of the code supplied in this message.' }];
    reply = `I analysed the code you pasted with the NEXA rule engine.\n\n${summarizeArtifact({ ...savedArtifact, data: artifact.data }, replyAudience)}`;
    trace.capability = 'Selected security code analysis (SAST pattern/heuristic engine).';
    trace.gather = `Received ${files.length} pasted file(s) (${result.summary.linesScanned} lines). No external file was read.`;
    trace.analyse = `Ran the built-in rule engine: ${result.findings.length} raw findings across ${result.files.length} file(s).`;
    trace.check = `Findings carry file, line and evidence snippets; ${findings.length} retained in the session artifact. Reported limitations: pattern-based, no data-flow analysis.`;
    trace.explain = `Summarised the ${replyAudience === 'technical' ? 'technical' : 'plain-language'} view with severity and remediation.`;
    trace.recommend = 'Review the priority findings, open the sample in Security Analysis for full detail, or ask about a specific finding.';
    confidenceNote = 'Findings are deterministic pattern matches with per-finding confidence; human review is still required.';
    followUps = ['Explain the highest-severity finding', 'What is SQL injection?', 'Create an incident report from this analysis'];
  }

  // ---------------- Pasted log ----------------
  else if (intent === 'pasted_log') {
    capabilityId = 'forensics';
    const blocks = extractFencedBlocks(text);
    let logText = blocks.length ? blocks[0].code : text;
    let fileName = findNameInMessage(text);
    if (!fileName) fileName = 'pasted-evidence.log';
    if (!looksLikeLog(logText)) logText = text;
    const result = analyzeForensics({ file: { name: fileName, contentText: logText }, caseId: 'CASE-CHAT-SESSION', examiner: 'NEXA chat session (user-supplied text)', referenceYear: new Date().getFullYear() });
    store.addCustody(result.custody);
    const artifact = {
      id: result.analysisId,
      kind: 'forensics',
      title: `Log analysis (${fileName})`,
      summary: `${result.summary.eventCount} events, ${result.findings.length} correlation findings`,
      createdAt: result.generatedAt,
      data: {
        summary: result.summary,
        evidence: result.evidence,
        findings: result.findings.slice(0, 40),
        timeline: result.timeline.slice(0, 80),
        indicators: result.indicators.slice(0, 30),
        custody: { custodyId: result.custody.custodyId, originalModified: false, hashes: result.evidence.hashes, receivedAt: result.custody.receivedAt },
        engine: result.engine.name,
      },
    };
    const savedArtifact = store.addArtifact(sessionId, artifact);
    generatedArtifactId = savedArtifact.id;
    artifactsUsed = [{ id: savedArtifact.id, kind: 'forensics', title: savedArtifact.title }];
    toolsUsed = [{ name: 'analyzeForensics', engine: FORENSICS_ENGINE_INFO.name, inputSummary: `${fileName} (${result.evidence.sizeBytes} bytes)`, outputSummary: `${result.summary.eventCount} timeline events, ${result.findings.length} findings, SHA-256 ${result.evidence.hashes.sha256.slice(0, 12)}…` }];
    grounding = [{ type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Read-only forensic analysis of the log text supplied in this message; custody recorded.' }];
    reply = `I parsed the log you supplied as forensic evidence (read-only, hashed) — the original text was not modified.\n\n${summarizeArtifact(savedArtifact, replyAudience)}`;
    trace.capability = 'Selected digital forensics (log parsing and temporal correlation).';
    trace.gather = `Received ${result.evidence.sizeBytes} bytes of text; calculated hashes from the received bytes.`;
    trace.analyse = `Parsed ${result.summary.eventCount} timestamped events and ran correlation rules.`;
    trace.check = `Recorded custody ID ${result.custody.custodyId}; ${result.summary.unparsedNote || 'all lines parsed or blank'}`;
    trace.explain = `Summarised findings with evidence line references; ${replyAudience === 'technical' ? 'technical' : 'plain-language'} mode.`;
    trace.recommend = 'Validate the leads against host and identity telemetry, open the Forensics workspace for the full timeline, and create an incident report if escalation is warranted.';
    confidenceNote = 'Temporal correlations are investigative leads, not proof of compromise.';
    followUps = ['Explain the top finding', 'What was the timeline?', 'Create an incident report from this'];
  }

  // ---------------- Threat indicators in chat ----------------
  else if (intent === 'threat_action') {
    capabilityId = 'threat_intel';
    const result = await analyzeThreatIntel({ text, live: false });
    if (result.indicators.length === 0) {
      reply = 'I did not find any valid indicators (IPs, domains, URLs, hashes, emails or CVE IDs) in that message. Send indicators separated by spaces or new lines, or open the Threat Intelligence workspace.';
      trace.capability = 'Selected threat indicator analysis.';
      trace.gather = 'Parsed the message but extracted zero indicators.';
      trace.analyse = 'skipped';
      trace.check = 'skipped';
      trace.recommend = 'Provide defanged or plain indicators, or paste the sample bundle from the Threat Intelligence workspace.';
    } else {
      const artifact = {
        id: result.analysisId,
        kind: 'threat',
        title: `Indicator analysis (${result.indicators.length} indicator${result.indicators.length === 1 ? '' : 's'})`,
        summary: `${result.indicators.length} indicator(s), ${result.summary.datasetMatches} dataset match(es)`,
        createdAt: result.generatedAt,
        data: {
          summary: result.summary,
          indicators: result.indicators,
          relationships: result.relationships,
          campaignMatches: result.campaignMatches,
          liveEnrichmentRequested: false,
          dataset: result.dataset,
          engine: result.engine.name,
        },
      };
      const savedArtifact = store.addArtifact(sessionId, artifact);
      generatedArtifactId = savedArtifact.id;
      artifactsUsed = [{ id: savedArtifact.id, kind: 'threat', title: savedArtifact.title }];
      toolsUsed = [{ name: 'analyzeThreatIntel', engine: THREAT_ENGINE_INFO.name, inputSummary: `${text.length} characters`, outputSummary: `${result.indicators.length} indicators parsed, ${result.summary.datasetMatches} matched synthetic dataset` }];
      grounding = [
        { type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Fresh local indicator parsing and enrichment.' },
        { type: 'dataset', id: 'SAMPLE-CAMPAIGN-01', title: THREAT_DATASET_META.name, detail: 'Bundled synthetic demonstration dataset — not real threat intelligence.' },
      ];
      reply = `I parsed and assessed the indicators locally (no live DNS lookup was requested in chat; enable that option in the Threat Intelligence workspace).\n\n${summarizeThreatArtifact(savedArtifact, replyAudience)}`;
      trace.capability = 'Selected threat intelligence (local parser, validator and bundled synthetic dataset).';
      trace.gather = `Extracted ${result.indicators.length} indicator(s) from the submitted text; optional live DNS not requested.`;
      trace.analyse = 'Validated syntax, classified ranges, matched the bundled synthetic dataset and scored confidence with explicit factors.';
      trace.check = `No live lookups were attempted; ${result.summary.datasetMatches} match(es) against synthetic data; reserved/synthetic indicators flagged.`;
      trace.explain = `Presented indicators, confidence and match status in ${replyAudience === 'technical' ? 'technical' : 'plain-language'} form.`;
      trace.recommend = 'Verify public indicators against authoritative live feeds before blocking; use the workspace for relationship graph, live DNS option and saving a report.';
      confidenceNote = 'Confidence reflects local evidence support only; the bundled campaign is synthetic.';
      followUps = ['What is a TTP?', 'Research threat intelligence fundamentals', 'Save note: review indicators against a live feed'];
    }
  }

  // ---------------- Run the local lab scan ----------------
  else if (intent === 'lab_run') {
    capabilityId = 'lab_assessment';
    const variant = /hardened/i.test(text) ? 'hardened' : 'vuln';
    try {
      const result = await scanLab({ baseUrl, variant });
      const artifact = {
        id: result.analysisId,
        kind: 'lab',
        title: `Lab assessment — ${result.target.label}`,
        summary: `${result.findings.length} findings, ${result.summary.checksFailed} checks failed`,
        createdAt: result.generatedAt,
        data: {
          summary: result.summary,
          findings: result.findings.slice(0, 60),
          checks: result.checks,
          target: result.target,
          headerTable: result.headerTable,
          cookies: result.cookies,
          engine: result.engine.name,
        },
      };
      const savedArtifact = store.addArtifact(sessionId, artifact);
      generatedArtifactId = savedArtifact.id;
      artifactsUsed = [{ id: savedArtifact.id, kind: 'lab', title: savedArtifact.title }];
      toolsUsed = [{ name: 'scanLab', engine: LAB_ENGINE_INFO.name, inputSummary: `loopback target /lab/${variant}/`, outputSummary: `${result.summary.requestsMade} benign GET requests, ${result.findings.length} findings, ${result.summary.checksFailed}/${result.summary.checksRun} checks failed` }];
      grounding = [{ type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Fresh loopback-only dynamic assessment of the synthetic lab target.' }];
      reply = `I ran the local lab assessment against the ${variant === 'hardened' ? 'hardened reference' : 'intentionally vulnerable'} synthetic lab target. Only 127.0.0.1 lab endpoints were contacted with benign GET requests.\n\n${summarizeArtifact(savedArtifact, replyAudience)}`;
      trace.capability = 'Selected vulnerability assessment (controlled loopback lab scanner).';
      trace.gather = `Verified the loopback-only target and sent ${result.summary.requestsMade} fixed benign HTTP GET requests.`;
      trace.analyse = `Evaluated ${result.summary.checksRun} checks (headers, cookies, exposed endpoints, bundled dependency advisories).`;
      trace.check = `Observed evidence recorded per finding; ${result.findings.length} findings with HTTP evidence; safety boundary enforced.`;
      trace.explain = `Summarised ${result.summary.checksFailed} failed and ${result.summary.checksPassed} passed checks for a ${replyAudience} audience.`;
      trace.recommend = 'Review failing checks, compare the vulnerable and hardened targets in the Security Analysis workspace, and use the findings in an incident report exercise if needed.';
      confidenceNote = 'Dynamic checks confirm observed lab responses; dependency findings rely on a bundled advisory snapshot.';
      followUps = ['Run the hardened lab target instead', 'Explain the missing headers finding', 'Create an incident report from this'];
    } catch (err) {
      reply = `I could not complete the lab assessment: ${err.message}\n\nNo findings were produced and no other target was contacted.`;
      trace.capability = 'Selected vulnerability assessment (local lab scanner).';
      trace.gather = 'Attempted to reach the loopback lab target.';
      trace.stageStatus = { analyse: 'limited', check: 'skipped', explain: 'completed' };
      trace.analyse = 'Lab request failed; no evidence was collected.';
      trace.check = 'Safety guard remained active; no external host was contacted.';
      trace.explain = 'Reported the failure instead of fabricating results.';
      trace.recommend = 'Confirm the NEXA backend is running and retry.';
      followUps = ['What can you do?'];
    }
  }

  // ---------------- Meta / greeting / capability questions ----------------
  else if (intent === 'meta') {
    capabilityId = 'intent_router';
    const isGreeting = RE_GREETING.test(text);
    const modelQ = /\b(?:ai|llm|chatgpt|openai|model|chatbot|connected|simulated|real|planned|limitations?|how do you work)\b/i.test(text);
    const stats = store.stats();
    if (isGreeting) {
      reply = `Hello — I'm **NEXA**, a cyber-intelligence prototype built around one deterministic brain with several specialised capabilities.\n\nI'm not a general chatbot. My core is deterministic and uses no external LLM for routing, analysis, research or explanations; optional Groq interpretation is limited to website-assessment evidence when enabled, with a deterministic local fallback. I can run real website security assessments, analyse code, review the local lab target and network configs, examine forensic evidence, assess indicators, organise incident reports, produce research reports from a local knowledge base, and explain what I find in technical or plain language.\n\nTry: *"Analyse this code"* (paste a fenced block), *"Run the lab assessment"*, or *"How should a small team prepare for ransomware?"*`;
      trace.capability = 'Classified as a greeting; answered from the NEXA identity and capability registry.';
      trace.gather = 'No evidence gathering required.';
      trace.stageStatus = { gather: 'not-needed', analyse: 'not-needed', check: 'not-needed' };
      trace.analyse = 'No analysis tool invoked for a greeting.';
      trace.check = 'Did not claim any analysis was performed.';
      trace.explain = 'Introduced the prototype and its working capabilities.';
      trace.recommend = 'Start with a concrete request or open a workspace from the navigation.';
      followUps = ['What can you do?', 'What is real and what is simulated?', 'Run the lab assessment'];
    } else if (modelQ) {
      const counts = { implemented: CAPABILITY_REGISTRY.filter((c) => c.status === 'implemented').length, heuristic: CAPABILITY_REGISTRY.filter((c) => c.status === 'heuristic' || c.status === 'partially-implemented').length, planned: CAPABILITY_REGISTRY.filter((c) => c.status === 'planned').length };
      reply = `**How NEXA works — honestly**\n\n- **Deterministic core, optional narrow Groq interpretation.** There is no LLM behind routing, analysis, research, memory or general explanations. NEXA is a deterministic orchestrator: an intent classifier routes your message, real local analysis engines run where applicable, retrieval pulls from the local knowledge base, and templates compose the explanation from that evidence. When Groq is enabled in configuration, it is used only to interpret already-collected website-assessment evidence; if disabled, rate-limited or unavailable, a deterministic local fallback answers.\n- **What is real today:** code analysis rules, loopback lab checks, network configuration review, forensic hashing/timeline/correlation, local indicator parsing, persistent knowledge and reports, and the research workflow over local knowledge. (${counts.implemented} capabilities marked implemented, ${counts.heuristic} heuristic/partial.)\n- **What is simulated or synthetic:** the threat campaign dataset (SAMPLE-CAMPAIGN-01 “GoldFox”) is invented training data using reserved ranges; explanations are deterministic templates, not generative reasoning; the voice feature uses optional browser speech APIs.\n- **What is planned (${counts.planned}):** optional generative-model assistance behind the same grounding layer, live threat feeds, and richer research connectors. Autonomous containment is deliberately not implemented — consequential actions require human approval.\n- **Limits:** pattern-based code review can miss context; knowledge coverage is a small curated corpus; an unauthenticated website assessment cannot prove a site is secure; I never report a tool as run unless it actually ran for your request.\n\nCurrent workspace: ${stats.knowledgeEntries} knowledge entries, ${stats.reports} saved reports, this session's artifacts: ${artifacts.length}.`;
      trace.capability = 'Classified as an architecture / capability question; answered from the capability registry and disclosure.';
      trace.gather = `Read the capability registry and local store statistics (${stats.knowledgeEntries} knowledge entries).`;
      trace.stageStatus = { analyse: 'not-needed', check: 'completed' };
      trace.analyse = 'No analysis engine was required for this meta question.';
      trace.check = 'Verified status claims against the capability registry; no tool execution was implied.';
      trace.explain = 'Gave a plain statement of real, synthetic, heuristic and planned components.';
      trace.recommend = 'Open NEXA Brain to see the registry and run a request through the pipeline, or ask a domain question.';
      followUps = ['What can you do?', 'Run the research workflow on zero trust', 'Open the NEXA demo'];
    } else {
      const rows = CAPABILITY_REGISTRY.map((c) => `- **${c.name}** — ${c.status.replace(/-/g, ' ')} · ${c.mode}`);
      reply = `**What I can do — grounded in what is actually implemented**\n\n${rows.join('\n')}\n\nFor any request I follow seven visible stages: understand → identify capability → gather evidence → analyse → check findings → explain → recommend. If required evidence is missing I will say so rather than invent it. The core uses no external LLM; optional Groq interpretation is limited to website-assessment evidence and always has a local fallback.`;
      trace.capability = 'Classified as a capabilities question; answered from the capability registry.';
      trace.gather = 'Read the capability registry (no user evidence required).';
      trace.stageStatus = { analyse: 'not-needed', check: 'not-needed' };
      trace.analyse = 'No analysis engine invoked.';
      trace.check = 'Registry statuses match the implemented backend modules.';
      trace.explain = 'Listed each registered capability with its honest implementation status.';
      trace.recommend = 'Pick a workspace from the sidebar or give me a concrete task.';
      followUps = ['Analyse code: paste a fenced snippet', 'Run the lab assessment', 'Compare SAST and DAST'];
    }
  }

  // ---------------- Reports list ----------------
  else if (intent === 'reports_list') {
    capabilityId = 'context_memory';
    const reports = store.listReports();
    trace.capability = 'Selected persistent report retrieval.';
    trace.gather = `Read ${reports.length} saved report(s) from the local workspace store.`;
    trace.analyse = 'Listed reports with kind, severity and identifiers.';
    trace.check = 'Only reported reports present in the store.';
    if (reports.length === 0) {
      reply = 'There are no saved reports yet. Run a research question, analyse evidence, or ask me to generate an incident report, and they will appear here and under **Reports**.';
      followUps = ['How should a small team prepare for ransomware?', 'Run the lab assessment'];
    } else {
      reply = `**Saved reports (${reports.length})**\n\n${reports.slice(0, 12).map((r) => `- **${r.title}** — ${r.kind} · ${String(r.createdAt).slice(0, 10)}${r.kind === 'incident' ? ' · pending human approval' : ''} · \`${r.id}\``).join('\n')}\n\nOpen the **Reports** page to read, download or delete them.`;
      grounding = reports.slice(0, 6).map((r) => ({ type: 'report', id: r.id, title: r.title, detail: `${r.kind} report saved locally.` }));
      followUps = ['Summarise my latest report', 'Run the research workflow on zero trust'];
    }
    trace.explain = `Returned ${Math.min(reports.length, 12)} report summary line(s).`;
    trace.recommend = 'Open Reports to read the full markdown, download or remove reports.';
  }

  // ---------------- Incident report generation ----------------
  else if (intent === 'incident_create') {
    capabilityId = 'incident_response';
    const evidenceArts = artifacts.filter((a) => ['code', 'lab', 'network', 'forensics'].includes(a.kind) && (a.data?.findings?.length || 0) > 0).slice(0, 3);
    if (evidenceArts.length === 0) {
      reply = `I can organise an incident report, but I need something to ground it in — and I will not invent findings.\n\nThis session has no analysis findings yet. Either:\n1. Run a code, lab, network or forensics analysis first (I can run the lab assessment now or analyse pasted code), then ask me to generate the incident report; or\n2. Share the incident title and what you observed in your message, for example: *"Generate an incident report for a suspected SSH compromise — deploy login from 203.0.113.45, isolated gateway under review."*\n\nThe report will mark all recommendations as requiring human approval.`;
      trace.capability = 'Selected incident response organiser.';
      trace.gather = 'No analysis artifacts with findings in this session and no detailed incident narrative supplied.';
      trace.stageStatus = { analyse: 'skipped', check: 'skipped' };
      trace.analyse = 'Did not generate a report because there is no evidence to organise.';
      trace.check = 'Confirmed no findings were fabricated.';
      trace.explain = 'Explained how to provide grounding evidence.';
      trace.recommend = 'Run an analysis first or include details; then ask again.';
      followUps = ['Run the lab assessment', 'Analyse pasted code', 'What can you do?'];
    } else {
      const findings = [];
      for (const a of evidenceArts) {
        for (const f of a.data.findings || []) {
          if (findings.length >= 40) break;
          findings.push({ ...f, source: `${a.title} (${a.id})` });
        }
      }
      const narrative = text.replace(RE_INCIDENT_CREATE, '').replace(/^[\s:–—-]+/, '').trim();
      const titleMatch = text.match(/\bincident(?: report)?\s+(?:for|about|on|of|regarding)\s+(.+)$/i);
      const title = (titleMatch?.[1] || evidenceArts[0].title).trim().slice(0, 140);
      const result = generateIncident(
        {
          title,
          notes: narrative.length > 12 ? narrative : '',
          findings,
          artifacts: evidenceArts.map((a) => ({ id: a.id, kind: a.kind, title: a.title, summary: a.summary, data: a.data })),
          analyst: 'NEXA chat session (pending human sign-off)',
        },
        { store },
      );
      if (result.error) {
        reply = `I could not generate the incident report: ${result.error}`;
      } else {
        savedReportId = result.savedReportId;
        const artifact = {
          id: result.incidentId,
          kind: 'incident',
          title: `Incident report — ${title}`,
          summary: `${result.severity} severity · ${result.evidence.length} evidence items · pending human approval`,
          createdAt: result.createdAt,
          data: { incidentId: result.incidentId, severity: result.severity, savedReportId: result.savedReportId, findingCount: result.evidence.length, humanApprovalStatus: 'pending' },
        };
        const savedArtifact = store.addArtifact(sessionId, artifact);
        generatedArtifactId = savedArtifact.id;
        artifactsUsed = evidenceArts.map((a) => ({ id: a.id, kind: a.kind, title: a.title }));
        toolsUsed = [{ name: 'generateIncident', engine: INCIDENT_ENGINE_INFO.name, inputSummary: `${findings.length} findings from ${evidenceArts.length} artifact(s)${narrative.length > 12 ? ' + narrative' : ''}`, outputSummary: `Incident ${result.incidentId}, severity ${result.severity}, ${result.evidence.length} evidence items` }];
        grounding = [
          { type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Incident report artifact.' },
          { type: 'report', id: result.savedReportId, title: `Incident: ${title}`, detail: 'Saved incident report — draft pending human approval.' },
          ...evidenceArts.map((a) => ({ type: 'artifact', id: a.id, title: a.title, detail: 'Source analysis artifact used as evidence.' })),
        ];
        reply = `I organised the available evidence into an incident report. **No containment action was taken** — every recommendation is marked as requiring human approval.\n\n- **Incident ID:** \`${result.incidentId}\`\n- **Saved report:** \`${result.savedReportId}\` (open it in **Reports**)\n- **Assessed severity:** ${result.severity} — ${result.severityRationale}\n- **Evidence items:** ${result.evidence.length} (from ${evidenceArts.map((a) => a.title).join('; ')})\n- **Potential impact areas:** ${result.impact.areas.map((i) => i.area).join('; ')}\n- **Containment recommendations:** ${result.containment.immediate.length} immediate, ${result.containment.shortTerm.length} short-term — all pending approval\n- **Status:** draft pending human review and sign-off\n\nOpen **Reports → ${result.savedReportId}** for the full overview, timeline, containment/recovery plan and approval checklist.`;
        trace.capability = 'Selected incident response organiser (deterministic evidence synthesis).';
        trace.gather = `Collected ${findings.length} findings from ${evidenceArts.length} session artifact(s) (${evidenceArts.map((a) => a.kind).join(', ')}).`;
        trace.analyse = `Mapped findings to impact areas, built a ${result.timeline.length}-entry timeline, and matched containment playbook steps.`;
        trace.check = `All evidence items retain source references; ${result.impact.unknowns.length} unknowns documented; human approval gate mandatory.`;
        trace.explain = `Summarised severity, scope and approval requirements for a ${replyAudience} audience.`;
        trace.recommend = 'Open the saved report, review evidence and unknowns, and have a named human approve or reject each recommended action before any containment.';
        confidenceNote = 'Report content is limited to supplied evidence; recommendations require human validation.';
        followUps = ['What reports are saved?', 'Explain the top finding', 'What should we do for containment?'];
      }
    }
  }

  // ---------------- Explain artifact / findings ----------------
  else if (intent === 'artifact_explain') {
    const kindHints = [
      { re: /\b(?:quantum|pqc|post-?quantum|crypto(?:graphic)? (?:inventory|agility|readiness)|harvest-now-decrypt|ml-?kem|ml-?dsa|slh-?dsa)\b/i, kind: 'quantum', cap: 'quantum_security' },
      { re: /\b(?:threat|indicator|ioc|campaign|domain|hash)\b/i, kind: 'threat', cap: 'threat_intel' },
      { re: /\b(?:network|firewall|iptables|sshd|ports?|segmentation|container|compose|topology)\b/i, kind: 'network', cap: 'network_audit' },
      { re: /\b(?:forensic|log|timeline|evidence|custody|artefact|artifact|brute|custody|kernel)\b/i, kind: 'forensics', cap: 'forensics' },
      { re: /\b(?:lab|headers?|cookies?|exposed|vulnerability assessment|hardened|target)\b/i, kind: 'lab', cap: 'lab_assessment' },
      { re: /\b(?:research|study|sources?)\b/i, kind: 'research', cap: 'research' },
      { re: /\b(?:code|sql|xss|secret|findings?|vulnerabilit|scan|file|python|javascript)\b/i, kind: 'code', cap: 'code_analysis' },
    ];
    const hint = kindHints.find((h) => h.re.test(text));
    const focus = detectFocus(text);
    const ordered = [...artifacts].sort((a, b) => {
      if (hint) {
        const ah = a.kind === hint.kind ? 1 : 0;
        const bh = b.kind === hint.kind ? 1 : 0;
        if (ah !== bh) return bh - ah;
      }
      return String(b.createdAt).localeCompare(String(a.createdAt));
    });

    if (ordered.length === 0) {
      capabilityId = hint?.cap || 'explanation';
      reply = `I don't have an analysis artifact in this session yet, so I won't pretend to explain findings that don't exist.\n\nI can explain anything you have actually run here. To give me evidence, either:\n- paste a **fenced code block** and ask me to analyse it,\n- ask me to **run the lab assessment**, or\n- upload/select a sample and run it in **Security Analysis**, **Network Security**, **Digital Forensics** or **Threat Intelligence** — then come back and ask about the findings.\n\nFor a conceptual question, ask directly (for example *"What is SQL injection?"*).`;
      trace.capability = `Classified as an explanation request; ${hint ? `expected ${hint.kind} evidence` : 'no specific artifact type hinted'}, but none exists in this session.`;
      trace.gather = 'Checked the session artifact store: 0 artifacts available.';
      trace.stageStatus = { analyse: 'skipped', check: 'limited', explain: 'completed' };
      trace.analyse = 'No analysis was performed for this message.';
      trace.check = 'Confirmed no artifact or evidence exists; refused to fabricate findings.';
      trace.explain = 'Explained the gap and how to supply grounded evidence.';
      trace.recommend = 'Run the lab assessment, paste code to analyse, or paste a log.';
      followUps = ['Run the lab assessment', 'What can you do?', 'How should a small team prepare for ransomware?'];
    } else if (focus) {
      const matches = [];
      for (const a of ordered) {
        for (const f of a.data?.findings || []) {
          const hay = `${f.title || ''} ${f.category || ''} ${f.message || ''} ${f.ruleId || ''}`;
          if (focus.match.test(hay)) matches.push({ artifact: a, finding: f });
        }
      }
      const primaryArtifact = matches[0]?.artifact || ordered[0];
      const cap = matches[0]?.artifact ? { code: 'code_analysis', lab: 'lab_assessment', network: 'network_audit', forensics: 'forensics', threat: 'threat_intel', quantum: 'quantum_security' }[matches[0].artifact.kind] || 'explanation' : hint?.cap || ({ code: 'code_analysis', lab: 'lab_assessment', network: 'network_audit', forensics: 'forensics', threat: 'threat_intel', research: 'research', incident: 'incident_response', quantum: 'quantum_security' }[primaryArtifact.kind] || 'explanation');
      capabilityId = cap;
      if (matches.length > 0) {
        const maxExplain = replyAudience === 'technical' ? 2 : 1;
        const show = matches.slice(0, maxExplain);
        const lines = [`**${focus.label} — from your analysed evidence**`, ''];
        if (replyAudience === 'technical') {
          lines.push(`Found **${matches.length}** matching finding${matches.length === 1 ? '' : 's'} across ${[...new Set(matches.map((m) => m.artifact.title))].join('; ')}.`);
          lines.push('');
          show.forEach((m, i) => {
            lines.push(`### ${i + 1}. ${m.artifact.title}`);
            lines.push(technicalFinding(m.finding));
            lines.push('');
          });
          if (matches.length > show.length) lines.push(`Other matches: ${matches.slice(show.length).map((m) => `${m.finding.title} (${m.finding.file}:${m.finding.line})`).join('; ')}`);
        } else {
          lines.push(`I found ${matches.length} related item${matches.length === 1 ? '' : 's'} in the analysis you ran (${primaryArtifact.title}).`);
          lines.push('');
          show.forEach((m) => {
            lines.push(plainFinding(m.finding));
            lines.push('');
          });
          if (matches.length > show.length) lines.push(`There ${matches.length - show.length === 1 ? 'is 1 more related item' : `are ${matches.length - show.length} more related items`} in the saved analysis.`);
        }
        const kb = focus.kb ? store.getKnowledge(`kb-${focus.kb}`) : null;
        if (kb) {
          const exc = extractRelevantSentences(kb.content, tokenize(`${focus.label} ${text}`), 1);
          const kbLine = replyAudience === 'technical' ? `**Related local knowledge — ${kb.title}:** ${exc[0]}\n*Source: ${kb.source?.name} — ${kb.source?.url || 'local knowledge base'}*` : `*Background in plain terms:* ${exc[0]}\n*From the local knowledge base: ${kb.title}.*`;
          lines.push('', kbLine);
          grounding.push({ type: 'knowledge', id: kb.id, title: kb.title, detail: 'Curated local knowledge entry related to the finding category.' });
        }
        lines.push('', `*Evidence source: session artifact ${primaryArtifact.id} (${primaryArtifact.kind}). ${replyAudience === 'technical' ? 'Finding confidence reflects the rule engine; verify context in the code/config.' : 'An automated check flagged this — a person should confirm it before changes are made.'}*`);
        reply = lines.join('\n');
        artifactsUsed = [...new Map(matches.map((m) => [m.artifact.id, { id: m.artifact.id, kind: m.artifact.kind, title: m.artifact.title }])).values()];
        grounding.unshift(...artifactsUsed.map((a) => ({ type: 'artifact', id: a.id, title: a.title, detail: 'Session analysis artifact containing the matched findings.' })));
        trace.capability = `Selected ${cap.replace(/_/g, ' ')} — explanation of "${focus.label}" using session evidence.`;
        trace.gather = `Searched ${artifacts.length} session artifact(s); ${matches.length} finding(s) matched "${focus.label}" across ${artifactsUsed.length} artifact(s).`;
        trace.analyse = `Selected the relevant finding(s) and aligned them with ${kb ? `local knowledge entry \`${kb.id}\`` : 'the analysis evidence'} for context.`;
        trace.check = `Quoted file, line, severity and confidence directly from the stored finding; did not extrapolate beyond the rule output.`;
        trace.explain = `Explained in ${replyAudience === 'technical' ? 'technical detail' : 'plain language'} with remediation.`;
        trace.recommend = 'Fix the root cause, re-run the analysis to confirm, and escalate to an incident report if the exposure is material.';
        confidenceNote = 'Explanations are grounded in the stored finding; pattern-based findings still need human verification.';
        followUps = ['Create an incident report from this analysis', 'What should I fix first?', `Explain ${matches[0].finding.category || 'the other findings'} in simpler terms`];
        trace.stageStatus = {};
      } else {
        capabilityId = hint?.cap || ({ code: 'code_analysis', lab: 'lab_assessment', network: 'network_audit', forensics: 'forensics', threat: 'threat_intel', research: 'research', incident: 'incident_response', quantum: 'quantum_security' }[primaryArtifact.kind] || 'explanation');
        reply = `I searched the saved analysis (${primaryArtifact.title}) for **${focus.label}** and found no matching finding, so I won't describe one as present. Here is what that analysis does contain:\n\n${summarizeArtifact(primaryArtifact, replyAudience)}`;
        artifactsUsed = [{ id: primaryArtifact.id, kind: primaryArtifact.kind, title: primaryArtifact.title }];
        grounding = [{ type: 'artifact', id: primaryArtifact.id, title: primaryArtifact.title, detail: 'Session artifact searched for a matching finding; no match for the requested topic.' }];
        trace.capability = `Selected ${capabilityId.replace(/_/g, ' ')} — requested topic not found; fell back to artifact summary.`;
        trace.gather = `Searched ${(primaryArtifact.data?.findings || []).length} finding(s) in "${primaryArtifact.title}" for "${focus.label}"; no match.`;
        trace.analyse = 'No matching finding to analyse; retrieved the overall artifact summary instead.';
        trace.check = 'Explicitly reported the absence of a matching finding instead of inventing one.';
        trace.explain = 'Summarised the artifact that actually exists in session context.';
        trace.recommend = 'Ask about a finding category that is present, or run a new analysis on the code/config of interest.';
        followUps = ['Explain the top finding', 'Create an incident report from this analysis'];
      }
    } else {
      const target = ordered.find((a) => a.kind === hint?.kind) || ordered[0];
      capabilityId = hint?.cap && target.kind === hint.kind ? hint.cap : { code: 'code_analysis', lab: 'lab_assessment', network: 'network_audit', forensics: 'forensics', threat: 'threat_intel', research: 'research', incident: 'incident_response', quantum: 'quantum_security' }[target.kind] || 'explanation';
      reply = `${summarizeArtifact(target, replyAudience)}`;
      artifactsUsed = [{ id: target.id, kind: target.kind, title: target.title }];
      grounding = [{ type: 'artifact', id: target.id, title: target.title, detail: 'Session analysis artifact used for this explanation.' }];
      if (target.kind === 'threat') grounding.push({ type: 'dataset', id: 'SAMPLE-CAMPAIGN-01', title: THREAT_DATASET_META.name, detail: 'Bundled synthetic dataset.' });
      trace.capability = `Selected ${capabilityId.replace(/_/g, ' ')} — explanation of existing session artifact "${target.title}".`;
      trace.gather = `Retrieved session artifact \`${target.id}\` (${target.kind}, created ${target.createdAt}) from persistent session memory.`;
      trace.analyse = 'Read the stored analysis output; no new tool was executed for this explanation.';
      trace.check = 'Cited only findings, counts and limitations present in the stored artifact.';
      trace.explain = `Presented a ${replyAudience === 'technical' ? 'technical' : 'plain-language'} summary of the stored results.`;
      trace.recommend = 'Ask about a specific finding for detail, or start a new analysis on fresh evidence.';
      confidenceNote = 'This is an explanation of an existing artifact, not a fresh analysis.';
      followUps = ['Explain the highest-severity finding', 'Create an incident report from this analysis', 'What should I fix first?'];
    }
  }

  // ---------------- Quantum cryptographic intelligence (PQC-IE local slice) ----------------
  else if (intent === 'quantum_assess') {
    capabilityId = 'quantum_security';
    const sampleId = /\bhybrid|pilot|transition\b/i.test(text) ? 'hybrid-pilot' : /\b(?:pqc-ready|reference|ready|clean)\b/i.test(text) ? 'pqc-ready-reference' : 'legacy-finance';
    const sample = getQuantumSample(sampleId) || listQuantumSamples()[0];
    const result = assessQuantumInventory({ inventory: sample.inventory });
    const artifact = {
      id: result.assessmentId,
      kind: 'quantum',
      title: `Quantum crypto assessment — ${result.organisation}`,
      summary: `${result.summary.score}/100 ${result.summary.rating} · ${result.summary.totalAssets} assets · ${result.summary.findingsCount} findings (${result.summary.hndlAssets} HNDL)`,
      createdAt: result.generatedAt,
      data: {
        assessmentId: result.assessmentId,
        organisation: result.organisation,
        inventoryVersion: result.inventoryVersion,
        summary: result.summary,
        findings: result.findings.slice(0, 80),
        assets: result.assets.slice(0, 80),
        migrationPlan: result.migrationPlan,
        unknowns: result.unknowns.slice(0, 40),
        standards: result.standards,
        scope: result.scope,
        limitations: result.limitations,
      },
    };
    const savedArtifact = store.addArtifact(sessionId, artifact);
    generatedArtifactId = savedArtifact.id;
    artifactsUsed = [{ id: savedArtifact.id, kind: 'quantum', title: savedArtifact.title }];
    toolsUsed = [
      {
        name: 'assessQuantumInventory',
        engine: QUANTUM_ENGINE_INFO.name,
        inputSummary: `${result.summary.totalAssets} declared assets from ${sample.title} (bundled synthetic sample)`,
        outputSummary: `${result.summary.score}/100 ${result.summary.rating}, ${result.summary.findingsCount} findings, ${result.summary.hndlAssets} HNDL assets`,
      },
    ];
    grounding = [
      { type: 'artifact', id: savedArtifact.id, title: savedArtifact.title, detail: 'Quantum cryptographic inventory assessment artifact.' },
      ...result.standards.map((s) => ({ type: 'standard', id: s.id, title: `${s.id} — ${s.algorithm}`, detail: s.function })),
    ];
    const top = result.findings.slice(0, replyAudience === 'technical' ? 4 : 3);
    const lines = [];
    lines.push(`**Quantum cryptographic readiness: ${result.summary.score}/100 — ${result.summary.rating}**`);
    lines.push('');
    lines.push(`- **Inventory:** ${result.organisation} · ${result.summary.totalAssets} declared assets · sample: ${sample.title} (synthetic) · version ${result.inventoryVersion}`);
    lines.push(`- **Exposure:** ${result.summary.quantumVulnerableAssets} quantum-vulnerable · ${result.summary.hndlAssets} harvest-now-decrypt-later (HNDL) · ${result.summary.hardcodedAssets} hardcoded-agility · ${result.summary.unknownAssets} unknown`);
    lines.push(`- **PQC/hybrid:** ${result.summary.pqcReadyAssets} PQC-ready · ${result.summary.hybridReadyAssets} hybrid · findings: ${result.summary.findingsCount} (${result.summary.severityCounts.critical || 0}C/${result.summary.severityCounts.high || 0}H/${result.summary.severityCounts.medium || 0}M/${result.summary.severityCounts.low || 0}L)`);
    if (top.length) {
      lines.push('', '**Priority findings**');
      top.forEach((f, i) => lines.push(`${i + 1}. **[${String(f.severity).toUpperCase()}]** ${f.title} — asset \`${f.assetId}\` (${f.algorithm})`));
    } else {
      lines.push('', 'No findings were raised for the declared inventory. This is a declaration-based check, not proof of cryptographic safety.');
    }
    lines.push('', '**Migration phases:**');
    result.migrationPlan.slice(0, 5).forEach((p) => lines.push(`- P${p.phase} (${p.priority}) — ${p.title}${p.assetIds?.length ? `: ${p.assetIds.slice(0, 4).join(', ')}${p.assetIds.length > 4 ? ` +${p.assetIds.length - 4}` : ''}` : ''}`));
    lines.push('', `*Scope: assessed from declared inventory only; no live discovery, no private key material collected, no cryptography changed. Full inventory, findings and migration plan are in the **Quantum Security** workspace and session artifact \`${savedArtifact.id}\`.*`);
    reply = lines.join('\n');
    trace.capability = 'Selected quantum cryptographic intelligence (PQC-IE local slice) over a declared cryptographic inventory.';
    trace.gather = `Loaded ${sample.title} sample inventory (${result.summary.totalAssets} assets; bundled synthetic sample, not collected from live systems).`;
    trace.analyse = `Classified ${result.summary.totalAssets} declared algorithms; ${result.summary.quantumVulnerableAssets} quantum-vulnerable, ${result.summary.hndlAssets} HNDL-exposed, ${result.summary.findingsCount} findings; built a ${result.migrationPlan.length}-phase migration plan.`;
    trace.check = 'Findings cite the declared asset and algorithm; no private key material accepted; no live discovery or cryptographic change was claimed.';
    trace.explain = `Summarised ${result.summary.score}/100 ${result.summary.rating} and priority findings for a ${replyAudience} audience.`;
    trace.recommend = 'Review the migration plan in Quantum Security, validate the inventory and owners, then run an authorised hybrid PQC pilot with rollback before any production change.';
    confidenceNote = 'Readiness reflects only the supplied/sample inventory. Confirm declared algorithms with authorised discovery before relying on the score.';
    followUps = ['Assess quantum readiness for the hybrid pilot inventory', 'Assess quantum readiness for the PQC-ready reference inventory', 'What can you do?'];
  }

  // ---------------- Adaptive autonomy policy ----------------
  else if (intent === 'autonomy_policy') {
    capabilityId = 'adaptive_autonomy';
    reply = `**Adaptive autonomy is governed by risk, evidence and permission — not unlimited self-direction.**\n\n${AUTONOMY_LEVELS.map((l) => `- **Level ${l.level} — ${l.name}:** ${l.behaviour}. Example: ${l.example}. ${l.approval}.`).join('\n')}\n\n**Automated controlled actions (Level 3)** require verified evidence with confidence ≥ 0.80, explicit response permission, an organisational policy that permits it, a non-critical asset, a non-essential service and a reversible action. **Level 4 actions always require explicit human approval**, regardless of confidence.\n\n**In this prototype:** the autonomy policy engine evaluates and explains a proposed action, returns reasons/safeguards and an audit-ready record, and **never executes anything**; there are no live EDR, SIEM, identity or network connectors. Use the **Adaptive Autonomy** workspace or \`POST /api/autonomy/evaluate\` to evaluate a specific proposed action.`;
    trace.capability = 'Selected adaptive autonomy policy explanation (Levels 0–4; evaluation only, no execution).';
    trace.gather = `Read the local autonomy registry: ${AUTONOMY_LEVELS.length} operating levels and the policy gate conditions; no tool or external system was invoked.`;
    trace.analyse = 'Mapped the five operating levels and the evaluation factors (evidence, severity, impact, asset criticality, permissions, reversibility, policy and essential-service status).';
    trace.check = 'Stated the implemented boundary: policy evaluation only; no action execution, queueing or live integration.';
    trace.explain = `Described the levels and gates in ${replyAudience === 'technical' ? 'technical' : 'plain'} language.`;
    trace.recommend = 'Open the Adaptive Autonomy workspace to evaluate a proposed action, and review any real deployment against organisation-specific policy and least-privilege permissions.';
    confidenceNote = 'This explains the local policy baseline; it is not an approval or record for any real-world action.';
    followUps = ['What can you do?', 'Assess quantum readiness for the legacy finance inventory'];
  }

  // ---------------- Research workflow ----------------
  else if (intent === 'research') {
    capabilityId = 'research';
    let question = text.replace(/^(?:please\s+)?(?:research|investigate|study)\s+(?:the\s+topic\s+of\s+|into\s+)?/i, '').trim();
    if (!question) question = text;
    const result = runResearch({ question, store });
    if (result.error) {
      reply = `I couldn't run the research workflow: ${result.error}`;
      trace.capability = 'Selected research workflow.';
      trace.gather = 'Question was empty or invalid.';
      trace.stageStatus = { analyse: 'skipped', check: 'skipped' };
    } else {
      savedReportId = result.savedReportId;
      const artifact = {
        id: result.researchId,
        kind: 'research',
        title: `Research — ${result.title}`,
        summary: `${result.sources.length} local source(s), confidence: ${result.confidence.label}`,
        createdAt: result.createdAt,
        data: {
          researchId: result.researchId,
          question: result.question,
          sources: result.sources,
          confidence: result.confidence,
          gaps: result.gaps,
          synthesis: result.synthesis,
          objectives: result.objectives,
          intent: result.intent.type,
          savedReportId: result.savedReportId,
        },
      };
      const savedArtifact = store.addArtifact(sessionId, artifact);
      generatedArtifactId = savedArtifact.id;
      artifactsUsed = [{ id: savedArtifact.id, kind: 'research', title: savedArtifact.title }];
      toolsUsed = [{ name: 'runResearch', engine: RESEARCH_ENGINE_INFO.name, inputSummary: result.question, outputSummary: `${result.sources.length} local sources matched, ${result.objectives.length} objectives, ${result.gaps.length} gaps documented, report ${result.savedReportId}` }];
      grounding = [
        ...result.sources.map((s) => ({ type: 'knowledge', id: s.id, title: s.title, detail: `Local knowledge source [S${s.index}], relevance ${s.relevance}.` })),
        { type: 'report', id: result.savedReportId, title: `Research: ${result.title}`, detail: 'Structured research report saved locally.' },
      ];
      const lines = [];
      lines.push(`**Research report saved** — \`${savedReportId}\` (open in **Reports**)`);
      lines.push('');
      lines.push(`**Question:** ${result.question}`);
      lines.push(`**Method:** ${result.objectives.length} objectives · searched ${store.stats().knowledgeEntries} local knowledge entries · matched **${result.sources.length}** · intent: ${result.intent.type}${result.comparison ? (result.comparison.available ? ' · comparison built' : ' · comparison incomplete') : ''}`);
      lines.push(`**Evidence confidence:** ${result.confidence.label} — ${result.confidence.note}`);
      lines.push(`**Live web research:** not performed. **External AI model:** not used. Curated references were listed but not fetched.`);
      lines.push('');
      if (result.sources.length) {
        lines.push('**Sources matched (local):**');
        result.sources.forEach((s) => lines.push(`- [S${s.index}] ${s.title} — ${s.publisher} · relevance ${s.relevance}`));
        lines.push('');
        lines.push(`### Synthesis\n${result.synthesis}`);
        if (result.comparison) {
          lines.push('', '### Comparison');
          if (result.comparison.available) {
            const a = result.comparison.topicLabels?.[0] || result.comparison.topics[0].title;
            const b = result.comparison.topicLabels?.[1] || result.comparison.topics[1].title;
            lines.push(`| Dimension | ${a} | ${b} |`, '| --- | --- | --- |');
            result.comparison.rows.forEach((r) => lines.push(`| ${r.dimension} | ${String(r.a).replace(/\|/g, '\\|')} | ${String(r.b).replace(/\|/g, '\\|')} |`));
            lines.push('', `*${result.comparison.note}*`);
          } else lines.push(result.comparison.note);
        }
        lines.push('', '**Knowledge gaps recorded:**');
        result.gaps.slice(0, 5).forEach((g) => lines.push(`- ${g}`));
        if (result.gaps.length > 5) lines.push(`- …and ${result.gaps.length - 5} more in the saved report.`);
        lines.push('', '**Next steps:**');
        result.nextSteps.slice(0, 4).forEach((s, i) => lines.push(`${i + 1}. ${s}`));
        lines.push('', `*Full structured report with objectives, excerpts and references: **Reports → ${savedReportId}**.*`);
      } else {
        lines.push(`**No local knowledge entry matched this question** (threshold: relevance ≥ 2). I have not performed live research and will not invent sources or findings.\n\n${result.synthesis}`);
        lines.push('', '**Knowledge gaps recorded:**');
        result.gaps.forEach((g) => lines.push(`- ${g}`));
        lines.push('', '**Next steps:**');
        result.nextSteps.slice(0, 3).forEach((s, i) => lines.push(`${i + 1}. ${s}`));
        lines.push('', `*The saved report (\`${savedReportId}\`) documents the coverage gap and lists curated references for manual follow-up.*`);
      }
      reply = lines.join('\n');
      trace.capability = 'Selected autonomous research workflow (objective decomposition + local retrieval + template synthesis).';
      trace.gather = `Searched the local knowledge base (${store.stats().knowledgeEntries} entries) for "${result.question}"; matched ${result.sources.length} source(s).`;
      trace.analyse = `Decomposed into ${result.objectives.length} objectives; extracted ${result.evidence.reduce((n, e) => n + e.excerpts.length, 0)} evidence excerpt(s)${result.comparison ? '; built comparison from matched entries' : ''}.`;
      trace.check = `Matched entries carry source attribution; ${result.gaps.length} gaps and limitations documented; confirmed no live web or external model was used.`;
      trace.explain = `Composed a ${replyAudience === 'technical' ? 'technical' : 'plain-language'} summary citing matched local sources; saved the full report.`;
      trace.recommend = 'Read the saved report, consult the primary references, and record follow-up questions as knowledge notes.';
      confidenceNote = 'The report is grounded only in the local curated corpus. Zero matches are reported as a gap, not filled with speculation.';
      followUps = ['Read the saved report in Reports', 'Save note: follow-up question from this research', 'What can you do?'];
    }
  }

  // ---------------- Concept explanation / human guidance ----------------
  else if (intent === 'concept' || intent === 'human_guidance') {
    capabilityId = 'explanation';
    const concern = RE_URGENT_CONCERN.test(text);
    const ans = knowledgeAnswer(text, store, replyAudience, { humanConcern: concern, message: text });
    if (!ans.found) {
      reply = `I couldn't find a matching entry in the local knowledge base for that, so I won't make up an answer or cite a source I didn't use.\n\nNo live web search or external AI model is connected. You can:\n- ask me to **run the research workflow** on the question (it will document any coverage gap), or\n- add a research note in **Knowledge & Memory** once you've checked an authoritative source.\n\nIf you're dealing with a possible security incident (for example, you clicked a suspicious link), tell me what happened and I'll walk you through general safety steps.`;
      trace.capability = 'Selected knowledge retrieval / explanation.';
      trace.gather = 'Searched the local knowledge base: no entry exceeded the relevance threshold.';
      trace.stageStatus = { analyse: 'limited', check: 'completed' };
      trace.analyse = 'No evidence retrieved; no topic-specific claims or citations generated.';
      trace.check = 'Confirmed zero matching entries; refused to fabricate an answer.';
      trace.explain = 'Reported the knowledge gap and offered grounded alternatives.';
      trace.recommend = 'Run the research workflow or add a verified note to the knowledge library.';
      followUps = ['Run the research workflow on this question', 'What can you do?'];
    } else {
      const entry = ans.top;
      const sourceName = entry.source?.name || 'NEXA local knowledge base';
      let body = '';
      if (replyAudience === 'technical') {
        body = `**${entry.title}**\n\n${ans.excerpts.join('\n\n')}\n\n- **Source:** ${sourceName}${entry.source?.url ? ` — ${entry.source.url}` : ''}\n- **Knowledge entry:** \`${entry.id}\` · ${entry.kind === 'user-note' ? 'user research note' : 'curated local summary'} · category: ${entry.category}`;
        if (ans.others.length) body += `\n- **Related local entries:** ${ans.others.map((o) => o.title).join('; ')}`;
      } else {
        body = `Here's a plain-language explanation from our local knowledge base.\n\n**${entry.title}**\n\n${entry.summary}\n\n${ans.excerpts.slice(0, 2).map((e) => `- ${e}`).join('\n')}\n\n*Source: ${sourceName} (local curated summary).*`;
        if (ans.others.length) body += `\n\nRelated reading in the local library: ${ans.others.map((o) => o.title).join('; ')}.`;
      }
      const prefix = concern
        ? `That sounds stressful — let's take it step by step. These are general safety steps (not an assessment of your device or accounts):\n\n1. Stop interacting with the message, link or caller.\n2. Report it to your IT/security team or the service being impersonated straight away.\n3. If you entered a password or code, change the password from a different trusted device and turn on multi-factor authentication.\n4. Watch for unusual sign-in alerts, password-reset emails or messages from people you know.\n5. Don't delete the message — it can help the security team investigate.\n\n`
        : '';
      reply = `${prefix}${body}\n\n*Retrieved from the local knowledge base. No external AI model or live web search was used; ask me to run the research workflow for a fuller structured report.*`;
      grounding = [{ type: 'knowledge', id: entry.id, title: entry.title, detail: `Local knowledge entry (${entry.kind === 'user-note' ? 'user note' : 'curated summary'}) — source: ${sourceName}.` }];
      if (ans.others.length) grounding.push(...ans.others.map((o) => ({ type: 'knowledge', id: o.id, title: o.title, detail: 'Related local knowledge entry.' })));
      trace.capability = 'Selected knowledge retrieval and audience-adaptive explanation.';
      trace.gather = `Searched ${store.stats().knowledgeEntries} local knowledge entries; retrieved "${entry.title}" (relevance ${entry.relevance ?? 'n/a'})${ans.others.length ? ` and ${ans.others.length} related entr${ans.others.length === 1 ? 'y' : 'ies'}` : ''}.`;
      trace.analyse = `Extracted ${ans.excerpts.length} relevant sentence(s) from the retrieved entry; no live retrieval or generation model used.`;
      trace.check = `Attributed claims to \`${entry.id}\` (${sourceName}); no invented sources or tool calls.`;
      trace.explain = `Explained in ${replyAudience === 'technical' ? 'technical detail' : 'plain language'}${concern ? ' with immediate general safety steps' : ''}.`;
      trace.recommend = 'Open the cited source for depth, run a structured research report, or apply the guidance with a human reviewer for consequential decisions.';
      confidenceNote = 'Grounded in a local curated entry; coverage is limited to the corpus and not validated against live sources.';
      followUps = ['Run the research workflow on this', 'What can you do?', 'Save note: follow-up on this topic'];
    }
  }

  // ---------------- Website assessment explanation ----------------
  else if (intent === 'website_explain') {
    capabilityId = 'website_security';
    const wa = artifacts.find((a) => a.kind === 'website');
    if (!wa) {
      reply = `I don't have a completed website assessment in this session's context, so I won't invent results.\n\nOpen the **Website Security Lab** workspace, enter an authorised website URL, confirm you have permission and run an assessment. Once it completes, I can answer follow-ups grounded in the real evidence: most serious weaknesses, why a finding matters, remediation order, what changed since the previous assessment and plain-language summaries.`;
      trace.capability = 'Selected website security explanation; no completed assessment artifact is available in this session.';
      trace.gather = 'Checked the session artifact store for a completed website assessment: none found.';
      trace.stageStatus = { analyse: 'skipped', check: 'limited', explain: 'completed' };
      trace.analyse = 'No analysis was performed; no website evidence was assumed.';
      trace.check = 'Confirmed no stored assessment; refused to fabricate findings.';
      trace.explain = 'Explained how to generate a real, evidence-backed assessment first.';
      trace.recommend = 'Run an authorised assessment in Website Security Lab, then ask a follow-up such as “What are the most serious weaknesses?”.';
      followUps = ['What can you do?', 'How should a small team prepare for ransomware?'];
    } else {
      const data = wa.data || {};
      let answer = null;
      if (websiteService) {
        try {
          const res = await websiteService.askByAssessmentForBrain({ assessmentId: data.assessmentId || wa.id, sessionId, question: text });
          answer = res.answer;
        } catch (err) {
          answer = null;
          trace.check = `Assessment lookup/answer error was handled without fabricating results: ${err?.message || 'unavailable'}.`;
        }
      }
      if (!answer) {
        const top = (data.findings || []).filter((f) => f.severity !== 'informational').slice(0, 3);
        answer = {
          provider: 'local-fallback',
          usedGroq: false,
          model: null,
          answer: `Assessment ${data.reference || wa.id} for ${data.target?.hostname || 'the target'} scored ${data.score?.value ?? 'n/a'}/100 (${data.score?.rating || 'not scored'}) with ${data.coverage?.percent ?? 0}% check coverage and ${(data.findings || []).length} finding(s).${top.length ? ` Top findings: ${top.map((f) => `${f.title} (${f.severity}, ${f.verification})`).join('; ')}.` : ' No non-informational findings were raised by the completed checks.'} Ask about remediation, scoring or comparisons with this assessment.`,
          citedFindingIds: top.map((f) => f.id),
          followUps: ['Which issues should I fix first?', 'Why is the top finding dangerous?', 'Explain this report in simple language'],
          caveat: 'Deterministic local answer from the stored session artifact. Full details are in the Website Security Lab and saved report.',
          fallbackReason: 'Website Lab service was not available in this context.',
        };
      }
      groqUsed = Boolean(answer.usedGroq);
      groqModelUsed = answer.usedGroq ? answer.model : null;
      const providerLine = answer.usedGroq
        ? `*Groq-assisted interpretation (${answer.model}) over the scanner evidence. Groq did not perform the scan and cannot change findings or the score.*`
        : `*Deterministic local interpretation — no Groq model call was made${answer.fallbackReason ? ` (${answer.fallbackReason})` : ''}. Grounded only in assessment ${data.reference || wa.id}.*`;
      const citedLines = (answer.citedFindingIds || [])
        .map((id) => (data.findings || []).find((f) => f.id === id))
        .filter(Boolean)
        .map((f) => `- **${f.title}** — ${f.severity.toUpperCase()} · ${f.verification} · \`${f.endpoint}\``);
      reply = `${answer.answer}\n\n${citedLines.length ? `**Findings cited from assessment ${data.reference || ''}:**\n${citedLines.join('\n')}\n\n` : ''}${providerLine}`;
      artifactsUsed = [{ id: wa.id, kind: 'website', title: wa.title }];
      grounding = [{ type: 'artifact', id: wa.id, title: wa.title, detail: `Completed website assessment ${data.reference || ''} — scorer findings and evidence.` }];
      if (answer.usedGroq) {
        toolsUsed = [{ name: 'groqInterpretation', engine: `Groq (${answer.model})`, inputSummary: `Sanitized evidence from assessment ${data.reference || ''} + user question`, outputSummary: 'Validated JSON answer with cited finding IDs; findings and score unchanged' }];
      } else {
        toolsUsed = [{ name: 'localWebsiteInterpretation', engine: 'NEXA deterministic interpretation', inputSummary: `Stored assessment ${data.reference || ''} findings + coverage + user question`, outputSummary: `Grounded answer citing ${(answer.citedFindingIds || []).length} finding(s); no external model call` }];
      }
      trace.capability = answer.usedGroq ? 'Selected website security intelligence with optional Groq evidence interpretation.' : 'Selected website security intelligence with deterministic local interpretation.';
      trace.gather = `Loaded completed assessment ${data.reference || wa.id} from session context${websiteService ? ' and requested an evidence-grounded answer from the Website Lab service' : ' (artifact-only fallback)'}.`;
      trace.analyse = answer.usedGroq ? 'Sent sanitized scanner findings, score, coverage and question to Groq with strict output validation; findings and score were not modified.' : 'Composed a deterministic answer from stored findings, score and coverage; no external model was called.';
      trace.check = answer.usedGroq ? 'Validated JSON structure and confirmed every cited finding ID exists in the assessment; dropped unknown citations.' : 'Confirmed cited finding IDs exist in the stored assessment and acknowledged potential vs confirmed status.';
      trace.explain = `Delivered a ${replyAudience === 'technical' ? 'technical' : 'plain-language'} answer grounded in the assessment evidence${answer.usedGroq ? ' with Groq-assisted interpretation' : ''}.`;
      trace.recommend = answer.caveat ? `${answer.caveat} Verify potential findings and confirm remediation on the authorised target.` : 'Verify potential findings and confirm remediation on the authorised target.';
      confidenceNote = answer.usedGroq ? `Groq (${answer.model}) interpreted scanner evidence only; scanner findings and score are unchanged. Trial of potential findings is still required.` : 'Interpretation is deterministic and grounded in stored scanner evidence; potential findings are not confirmed exploitation.';
      followUps = [...(answer.followUps || []), 'What changed since the previous assessment?'].slice(0, 4);
    }
  }

  // ---------------- Fallback / clarification ----------------
  else {
    capabilityId = 'intent_router';
    const ans = knowledgeAnswer(text, store, replyAudience, { message: text });
    if (ans.found && ans.top.relevance >= 6) {
      // Use the grounded knowledge explanation rather than a bare clarification.
      const entry = ans.top;
      const sourceName = entry.source?.name || 'NEXA local knowledge base';
      reply = `I matched your message to the local knowledge base.\n\n**${entry.title}**\n\n${ans.excerpts.slice(0, replyAudience === 'technical' ? 3 : 2).join('\n\n')}\n\n*Source: ${sourceName}${entry.source?.url ? ` — ${entry.source.url}` : ''} · local knowledge entry \`${entry.id}\`. No external AI model or live web search was used.*`;
      grounding = [{ type: 'knowledge', id: entry.id, title: entry.title, detail: 'Best local knowledge match for the message.' }];
      trace.capability = 'Fallback: matched the message against local knowledge retrieval.';
      trace.gather = `Searched the local knowledge base; best match "${entry.title}" (relevance ${entry.relevance}).`;
      trace.analyse = `Extracted ${Math.min(3, ans.excerpts.length)} excerpt(s) from the retrieved entry.`;
      trace.check = 'Cited local entry only; no tool execution claimed.';
      trace.explain = 'Presented the retrieved explanation because the request did not map to a specific action.';
      trace.recommend = 'Ask a more specific question or choose a workspace/action for deeper analysis.';
      followUps = ['Run the research workflow on this', 'What can you do?'];
    } else {
      reply = `I don't have enough grounded context to act on that, and I won't invent an answer or claim a tool ran.\n\nHere is what I can do with real evidence:\n- **Paste a fenced code snippet** and I'll run the security rule engine on it.\n- **Paste a log** with timestamps and I'll parse it into a timeline and correlate it.\n- **Share indicators** (IPs, domains, hashes) and I'll parse and enrich them locally.\n- Ask me to **run the lab assessment** against the local synthetic target.\n- Ask a **conceptual or research question** (for example *"What is zero trust?"* or *"How should a small team prepare for ransomware?"*).\n- Upload or select evidence in a workspace first, then ask me to **explain the findings** or **generate an incident report**.\n\nMy core uses no external LLM, and no live web search is connected; optional Groq interpretation applies only to website-assessment evidence when enabled.`;
      trace.capability = 'No specific capability matched with sufficient confidence; fell back to clarification.';
      trace.gather = 'No reliable evidence or artifact matched the request.';
      trace.stageStatus = { analyse: 'skipped', check: 'completed' };
      trace.analyse = 'No analysis executed.';
      trace.check = 'Did not fabricate evidence, sources or tool output.';
      trace.explain = 'Asked for a clearer or better-grounded request and listed real capabilities.';
      trace.recommend = 'Rephrase with a concrete task, paste evidence, or open a workspace from the sidebar.';
      followUps = ['What can you do?', 'Run the lab assessment', 'How should a small team prepare for ransomware?'];
    }
  }

  // ---------------- Finalise ----------------
  const statusOf = (key) => trace.stageStatus?.[key] || (trace[key] ? 'completed' : 'skipped');
  const stages = BRAIN_STAGES.map((s) => ({
    step: s.step,
    key: s.key,
    title: s.title,
    status: statusOf(s.key),
    detail: trace[s.key] || 'Not required for this request.',
  }));

  const capability = CAPABILITY_REGISTRY.find((c) => c.id === capabilityId) || CAPABILITY_REGISTRY[0];
  const dedupeBy = (arr, keyFn) => {
    const seen = new Set();
    return arr.filter((x) => {
      const k = keyFn(x);
      if (seen.has(k)) return false;
      seen.add(k);
      return true;
    });
  };
  grounding = dedupeBy(grounding, (g) => `${g.type}:${g.id}`);
  artifactsUsed = dedupeBy(artifactsUsed, (a) => a.id);
  followUps = [...new Set(followUps)].slice(0, 4);
  if (styleKey === 'concise') {
    followUps = followUps.slice(0, 2);
  }
  if (styleCfg.signoff && reply.trim()) {
    reply = `${reply.trimEnd()}${styleCfg.signoff}`;
  }

  if (audience) {
    try {
      store.setAudience(sessionId, audience === 'plain' ? 'plain' : 'technical');
    } catch {
      /* ignore */
    }
  }

  const timestamp = now();
  store.appendMessage(sessionId, {
    role: 'nexa',
    content: reply,
    capability: capability.id,
    capabilityName: capability.name,
    reasoningMode: 'deterministic-orchestration',
    artifactId: generatedArtifactId || undefined,
    reportId: savedReportId || undefined,
    timestamp,
  });

  return {
    sessionId,
    messageId: `msg_${Date.now().toString(36)}`,
    timestamp,
    intent,
    audience: replyAudience,
    reply,
    capability: { id: capability.id, name: capability.name, group: capability.group, status: capability.status, mode: capability.mode },
    personality: {
      style: styleKey,
      label: styleCfg.label,
      description: styleCfg.description,
      principles: PERSONALITY_PRINCIPLES,
    },
    memory: {
      enabled: memoryEnabled,
      note: memoryEnabled ? 'Session memory is enabled; artifacts and facts are subject to retention caps.' : 'Session memory is paused by the user; new session context is not being stored.',
    },
    reasoningMode: groqUsed ? 'deterministic-orchestration+groq-interpretation' : 'deterministic-orchestration',
    modelConnected: groqUsed,
    aiDisclosure: AI_DISCLOSURE,
    interpretationProvider: groqUsed ? { provider: 'groq', model: groqModelUsed, usedFor: 'website assessment evidence interpretation only' } : { provider: 'local-deterministic', model: null },
    stages,
    grounding,
    toolsUsed,
    artifactsUsed,
    followUps,
    savedReportId,
    generatedArtifactId,
    confidenceNote,
    elapsedMs: Date.now() - started,
  };
}

export const BRAIN_INFO = {
  name: 'NEXA Brain',
  kind: 'Deterministic orchestration layer',
  reasoningMode: 'deterministic-orchestration',
  modelConnected: false,
  description:
    'A single coordinating layer for one evolving intelligence. It routes each request to a registered capability — cybersecurity analysis, quantum cryptographic inventory assessment, adaptive autonomy policy evaluation, website security assessment, voice, research, learning, memory, knowledge, human interaction or the future embodiment concept — gathers evidence from session artifacts and the local knowledge base, runs real engines when required, validates evidence, and composes an audience- and style-appropriate explanation with next steps. Optional Groq interpretation is limited to website-assessment evidence with deterministic fallback.',
  implementedComponents: ['Context & user-controlled memory', 'Identity & communication-style profile', 'Deterministic intent router', 'Capability registry across cyber, quantum, autonomy, website, voice, learning and knowledge', 'Tool orchestration', 'Evidence validation & attribution', 'Audience- and style-adaptive explanation templates', 'Real website security assessment engine with SSRF guards and reports', 'Post-quantum cryptography inventory/risk/migration assessment (PQC-IE local slice)', 'Adaptive autonomy policy evaluator (Levels 0–4, evaluation only)', 'Optional Groq evidence interpretation with validated JSON + local fallback', 'Browser voice interface (where supported)', 'Human approval boundary'],
  notImplemented: ['General-purpose LLM generation across capabilities (Groq used only for optional website-evidence interpretation)', 'Semantic vector retrieval', 'Neural model training or fine-tuning', 'Full multilingual conversation', 'Physical humanoid robotics or sensor integration', 'Autonomous containment, response execution or live EDR/SIEM/cloud connectors', 'Live cryptographic discovery scanners, CA/HSM/cloud connectors or automatic key/certificate changes', 'Live threat intelligence feeds', 'Voice wake-word / speaker recognition'],
  honesty:
    'The brain is deterministic software, not a language model. It is designed so every substantive claim can be traced to a stored artifact, a tool output, or a local knowledge entry. Voice uses browser APIs; humanoid embodiment is a clearly-labelled future concept. Where evidence is absent it asks for it instead of simulating analysis.',
};
