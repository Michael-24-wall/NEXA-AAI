export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type InteractionStyle = 'balanced' | 'concise' | 'mentor' | 'friendly' | 'formal';

export interface Finding {
  id?: string;
  ruleId?: string;
  title: string;
  category: string;
  severity: Severity;
  confidence?: number;
  cwe?: string;
  owasp?: string;
  file?: string;
  line?: number;
  lineNumbers?: number[];
  snippet?: string;
  message?: string;
  description?: string;
  remediation?: string;
  references?: string[];
  evidence?: { line: number; timestamp?: string; excerpt?: string; description?: string; eventId?: string; category?: string }[];
  [key: string]: any;
}

export interface CodeAnalysis {
  analysisId: string;
  generatedAt: string;
  files: { name: string; kind: string; language: string; lines: number; bytes: number }[];
  findings: Finding[];
  dependencies: {
    declared: { package: string; version: string; ecosystem: string; raw?: string; file?: string; matched?: boolean }[];
    advisories: any[];
    snapshot?: { label: string; note: string; sources: string[] };
  };
  summary: {
    riskScore: number;
    riskRating: string;
    severityCounts: Record<string, number>;
    totalFindings: number;
    filesScanned: number;
    linesScanned: number;
    dependenciesScanned: number;
    advisoriesMatched: number;
    categories: Record<string, number>;
    riskStatement: string;
    analysisTool: string;
    tooling: any;
    elapsedMs: number;
  };
  engine: { name: string; kind: string; description: string; limitations: string[] };
  reasoningMode: string;
  artifactId?: string;
}

export interface LabAnalysis {
  analysisId: string;
  generatedAt: string;
  target: { variant: string; label: string; path: string; baseUrl: string; loopbackOnly: boolean };
  scope: any;
  headerTable: Record<string, string | null>;
  cookies: any[];
  evidence: any[];
  findings: Finding[];
  checks: { id: string; label: string; status: 'pass' | 'fail' | 'warn' | 'not-applicable'; detail: string; category: string }[];
  requests: any[];
  summary: any;
  engine: any;
  artifactId?: string;
}

export interface NetworkAnalysis {
  analysisId: string;
  generatedAt: string;
  files: { name: string; kind: string; bytes: number; lines: number }[];
  unrecognized: string[];
  findings: Finding[];
  checks: { id: string; label: string; status: 'pass' | 'fail' | 'warn' | 'not-applicable'; detail: string; category?: string }[];
  summary: any;
  engine: any;
  artifactId?: string;
}

export interface ForensicsAnalysis {
  analysisId: string;
  generatedAt: string;
  caseId: string;
  evidence: {
    name: string;
    sizeBytes: number;
    type: string;
    mime: string;
    kind: string;
    lineCount: number | null;
    hashes: { sha256: string; sha1: string; md5: string };
    receivedAt: string;
    examiner: string;
  };
  custody: {
    custodyId: string;
    caseId: string;
    evidenceId: string;
    receivedAt: string;
    examiner: string;
    originalModified: boolean;
    handling: string;
    integrity: string;
    events: { timestamp: string; action: string; actor: string; detail: string }[];
  };
  timeline: any[];
  findings: Finding[];
  indicators: any[];
  summary: any;
  engine: any;
  artifactId?: string;
}

export interface ThreatAnalysis {
  analysisId: string;
  generatedAt: string;
  liveEnrichmentRequested: boolean;
  indicators: any[];
  relationships: { nodes: any[]; edges: any[]; note: string };
  campaignMatches: any[];
  dataset: any;
  summary: any;
  engine: any;
  report: { title: string; markdown: string };
  artifactId?: string;
}

export interface ResearchReport {
  researchId: string;
  createdAt: string;
  title: string;
  question: string;
  intent: { type: string; comparison?: { a: string; b: string } };
  objectives: string[];
  sources: any[];
  references: any[];
  evidence: any[];
  comparison: any;
  synthesis: string;
  gaps: string[];
  nextSteps: string[];
  confidence: { level: string; label: string; note: string };
  scopeNote: string;
  markdown: string;
  savedReportId?: string;
  artifactId?: string;
  elapsedMs: number;
}

export interface IncidentReport {
  incidentId: string;
  createdAt: string;
  title: string;
  overview: any;
  severity: string;
  severityRationale: string;
  severityCounts: Record<string, number>;
  evidence: any[];
  impact: { areas: any[]; unknowns: string[] };
  timeline: any[];
  containment: { immediate: any[]; shortTerm: any[]; allRequireHumanApproval: boolean };
  eradicationRecovery: string[];
  lessonsLearned: any[];
  humanApproval: any;
  markdown: string;
  savedReportId?: string;
  artifactId?: string;
}

export interface BrainStage {
  step: number;
  key: string;
  title: string;
  status: 'completed' | 'limited' | 'skipped' | 'not-needed' | string;
  detail: string;
}

export interface BrainResponse {
  sessionId: string;
  messageId: string;
  timestamp: string;
  intent: string;
  audience: 'technical' | 'plain';
  reply: string;
  capability: { id: string; name: string; group: string; status: string; mode: string };
  personality?: { style: InteractionStyle; label: string; description: string; principles: string[] };
  memory?: { enabled: boolean; note: string };
  interpretationProvider?: { provider: 'groq' | 'local-deterministic'; model: string | null; usedFor?: string };
  reasoningMode: string;
  modelConnected: boolean;
  aiDisclosure: string;
  stages: BrainStage[];
  grounding: { type: string; id?: string; title?: string; detail?: string }[];
  toolsUsed: { name: string; engine: string; inputSummary: string; outputSummary: string }[];
  artifactsUsed: { id: string; kind: string; title: string }[];
  followUps: string[];
  savedReportId?: string | null;
  generatedArtifactId?: string | null;
  confidenceNote?: string;
  elapsedMs: number;
}

export interface ChatMessage {
  id: string;
  role: 'user' | 'nexa';
  content: string;
  timestamp: string;
  response?: BrainResponse;
  pending?: boolean;
  failed?: boolean;
}

export type Audience = 'technical' | 'plain';

export interface KnowledgeEntry {
  id: string;
  title: string;
  category: string;
  tags: string[];
  summary: string;
  content: string;
  source: { name: string; url?: string };
  kind: 'curated' | 'user-note' | 'learned-document';
  metadata?: {
    fileName?: string;
    sha256?: string;
    bytes?: number;
    wordCount?: number;
    charCount?: number;
    chunkCount?: number;
    keywords?: string[];
    ingestedAt?: string;
    approval?: string;
    method?: string;
    note?: string;
  };
  createdAt: string;
  updatedAt: string;
  relevance?: number;
  matchedTerms?: string[];
}

export interface ReportMeta {
  id: string;
  kind: string;
  title: string;
  summary: string;
  createdBy?: string;
  tags?: string[];
  createdAt: string;
  hasData?: boolean;
  markdown?: string;
  data?: any;
  sessionId?: string;
}

export interface SessionArtifact {
  id: string;
  kind: string;
  title: string;
  summary: string;
  createdAt: string;
  findingCount?: number;
}

export interface MemoryOverview {
  session: { id: string; createdAt: string; updatedAt: string; audience: string };
  profile?: { displayName: string; interactionStyle: InteractionStyle; memoryEnabled: boolean };
  memoryEnabled?: boolean;
  limits?: { messagesKept: number; artifactsKept: number; factsKept: number; reportsKept: number; custodyKept: number };
  conversation: { messageCount: number; userMessages: number; nexaMessages: number; recent: { role: string; content: string; timestamp: string }[] };
  sessionArtifacts: SessionArtifact[];
  facts: { text: string; at: string }[];
  persistent: { knowledgeEntries: number; userNotes: number; learnedDocuments?: number; savedReports: number; custodyRecords: number; storage: string; scope: string };
  temporary: { note: string; sessionIdsSeen: number };
}
