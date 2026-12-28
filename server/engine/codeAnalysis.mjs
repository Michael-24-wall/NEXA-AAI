import { spawnSync } from 'node:child_process';
import { ADVISORIES, ADVISORY_SNAPSHOT_META } from '../data/advisories.mjs';
import { matchesRange as matchRange } from './util.mjs';

const OWASP = {
  A01: 'A01:2021 — Broken Access Control',
  A02: 'A02:2021 — Cryptographic Failures',
  A03: 'A03:2021 — Injection',
  A04: 'A04:2021 — Insecure Design',
  A05: 'A05:2021 — Security Misconfiguration',
  A06: 'A06:2021 — Vulnerable and Outdated Components',
  A07: 'A07:2021 — Identification and Authentication Failures',
  A08: 'A08:2021 — Software and Data Integrity Failures',
  A09: 'A09:2021 — Security Logging and Monitoring Failures',
  A10: 'A10:2021 — Server-Side Request Forgery (SSRF)',
};

const REF = {
  sqli: ['https://cwe.mitre.org/data/definitions/89.html', 'https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html'],
  xss: ['https://cwe.mitre.org/data/definitions/79.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html'],
  secrets: ['https://cwe.mitre.org/data/definitions/798.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html'],
  weakCrypto: ['https://cwe.mitre.org/data/definitions/327.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html'],
  passwordStorage: ['https://cwe.mitre.org/data/definitions/916.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html'],
  exec: ['https://cwe.mitre.org/data/definitions/78.html', 'https://cheatsheetseries.owasp.org/cheatsheets/OS_Command_Injection_Defense_Cheat_Sheet.html'],
  eval: ['https://cwe.mitre.org/data/definitions/95.html'],
  deserial: ['https://cwe.mitre.org/data/definitions/502.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Deserialization_Cheat_Sheet.html'],
  tls: ['https://cwe.mitre.org/data/definitions/295.html'],
  debug: ['https://cwe.mitre.org/data/definitions/489.html'],
  cookie: ['https://cwe.mitre.org/data/definitions/614.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html'],
  cors: ['https://cwe.mitre.org/data/definitions/942.html'],
  jwt: ['https://cwe.mitre.org/data/definitions/347.html', 'https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html'],
  auth: ['https://cwe.mitre.org/data/definitions/522.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html'],
  path: ['https://cwe.mitre.org/data/definitions/22.html'],
  ssrf: ['https://cwe.mitre.org/data/definitions/918.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html'],
  redirect: ['https://cwe.mitre.org/data/definitions/601.html'],
  headers: ['https://cwe.mitre.org/data/definitions/693.html', 'https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html'],
  docker: ['https://cwe.mitre.org/data/definitions/250.html'],
  supply: ['https://cwe.mitre.org/data/definitions/494.html', 'https://cheatsheetseries.owasp.org/cheatsheets/Software_Supply_Chain_Security_Cheat_Sheet.html'],
  config: ['https://cwe.mitre.org/data/definitions/16.html'],
  template: ['https://cwe.mitre.org/data/definitions/1336.html'],
  random: ['https://cwe.mitre.org/data/definitions/338.html'],
};

export const SAST_ENGINE_INFO = {
  name: 'NEXA built-in rule engine',
  kind: 'Pattern + heuristic static analysis',
  description:
    'Line-oriented rule matching with language awareness, comment skipping and per-finding confidence. It does not perform full AST or data-flow analysis, so context-dependent issues can be missed and results should be reviewed by a human.',
  capabilities: ['hardcoded secrets', 'SQL injection patterns', 'XSS sinks', 'unsafe input handling', 'authentication weaknesses', 'weak cryptography', 'dangerous execution', 'misconfiguration', 'dependency advisories'],
  limitations: [
    'Pattern-based; no full AST, taint tracking or inter-procedural data-flow analysis.',
    'Multi-line constructs may be missed when the risky call and its argument span separate lines.',
    'Dependency matches use a bundled advisory snapshot, not a live vulnerability feed.',
  ],
};

let cachedSemgrep;
export function toolAvailability() {
  if (cachedSemgrep !== undefined) return { semgrep: cachedSemgrep };
  try {
    const res = spawnSync(process.platform === 'win32' ? 'semgrep --version' : 'semgrep', process.platform === 'win32' ? [] : ['--version'], {
      timeout: 4000,
      encoding: 'utf8',
      shell: process.platform === 'win32',
    });
    cachedSemgrep = res.status === 0 ? { available: true, version: (res.stdout || '').trim().split('\n')[0] || 'unknown' } : { available: false };
  } catch {
    cachedSemgrep = { available: false };
  }
  return { semgrep: cachedSemgrep };
}

export function detectKind(name = '') {
  const base = String(name).split(/[\\/]/).pop() || '';
  const lower = base.toLowerCase();
  if (/^dockerfile(\..+)?$/.test(lower) || /\.dockerfile$/.test(lower)) return 'docker';
  if (lower === '.env' || lower.startsWith('.env.') || lower.endsWith('.env')) return 'env';
  if (lower === 'package.json' || /(^|\/)(requirements|constraints)([.-][\w.-]+)?\.txt$/i.test(name)) return 'manifest';
  if (/\.(py|pyw)$/.test(lower)) return 'python';
  if (/\.(js|jsx|ts|tsx|mjs|cjs)$/.test(lower)) return 'js';
  if (/\.(html|htm|jinja|jinja2|j2|twig|ejs|hbs|handlebars)$/.test(lower)) return 'html';
  if (/\.(ya?ml|toml|ini|conf|cfg|properties)$/.test(lower)) return 'config';
  if (/\.(sh|bash|zsh|ps1)$/.test(lower)) return 'shell';
  return 'other';
}

export function displayLanguage(kind) {
  return (
    {
      python: 'Python',
      js: 'JavaScript / TypeScript',
      html: 'HTML / Template',
      config: 'Configuration (YAML / INI / TOML)',
      env: 'Environment file',
      docker: 'Dockerfile',
      shell: 'Shell script',
      manifest: 'Dependency manifest',
      other: 'Unknown',
    }[kind] || 'Unknown'
  );
}

const RULES = [
  // ---------- Secrets ----------
  {
    id: 'PY-HARDCODED-SECRET',
    title: 'Hardcoded credential or secret in source code',
    category: 'Hardcoded credentials',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['python'],
    patterns: [/\b([A-Za-z_]\w*)\s*(?::\s*[\w\[\], ]+)?\s*=\s*(['"])([^'"\n]{4,})\2/],
    lineFilter: (line, m) => /^(?:.*_)?(?:password|passwd|pwd|secret|secret_key|secretkey|api_key|apikey|token|access_token|aws_secret_access_key)$/i.test(m[1] || ''),
    message: (line, m) => `A literal value is assigned to a security-sensitive name ("${m[1]}"). Secrets embedded in source can leak through version control, logs, builds and error pages.`,
    remediation: 'Remove the literal from source, revoke/rotate the exposed value, and load secrets at runtime from a secrets manager or environment variables. Add secret scanning and pre-commit checks to prevent recurrence.',
    references: REF.secrets,
  },
  {
    id: 'JS-HARDCODED-SECRET',
    title: 'Hardcoded credential or secret in source code',
    category: 'Hardcoded credentials',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['js'],
    patterns: [/\b(?:const|let|var|export\s+const)?\s*([A-Za-z_$][\w$]*(?:secret|password|passwd|token|api[_-]?key|apikey|client[_-]?secret)[\w$]*)\s*[:=]\s*(['"`])([^'"`$\n]{5,})\2/i],
    message: (line, m) => `A literal value is assigned to a security-sensitive identifier ("${m[1]}"). Secrets in application code can be extracted from source, bundles or logs.`,
    remediation: 'Move the value to an environment variable or secrets manager, rotate the exposed secret, and add secret scanning to CI. Never ship real secrets in browser bundles.',
    references: REF.secrets,
  },
  {
    id: 'CONFIG-HARDCODED-SECRET',
    title: 'Hardcoded secret in configuration or environment file',
    category: 'Hardcoded credentials',
    severity: 'high',
    confidence: 0.82,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['env', 'config'],
    patterns: [/^\s*(?:export\s+)?[\w.-]*(?:password|passwd|secret|token|api[_-]?key|apikey)[\w.-]*\s*[:=]\s*(['"]?)([^\s'"#]{4,})\1\s*(?:#.*)?$/i],
    lineFilter: (line, m) => {
      const value = (m[2] || '').trim();
      if (!value) return false;
      if (/^[$<{(\[]/.test(value)) return false;
      if (/^(?:true|false|null|none|~|required|optional)$/i.test(value)) return false;
      return true;
    },
    message: () => 'A configuration or environment key holds a literal secret value. Files such as .env are frequently committed, copied into images or exposed by misconfigured web servers.',
    remediation: 'Do not commit secret-bearing .env or config files. Inject secrets at deploy time from a managed secret store, restrict file permissions, add .env to .gitignore, and rotate anything that may have been exposed.',
    references: REF.secrets,
  },
  {
    id: 'CRED-IN-CONNECTION-STRING',
    title: 'Password embedded in a connection string',
    category: 'Hardcoded credentials',
    severity: 'high',
    confidence: 0.84,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['python', 'js', 'config', 'env', 'docker', 'shell', 'other'],
    patterns: [/\b(?:mysql|postgres(?:ql)?|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s'"`/@]+:[^@\s'"`/]+@/i],
    lineFilter: (line) => !/\$\{|process\.env|os\.environ|getenv/i.test(line),
    message: () => 'A database or broker connection URI contains an inline username and password literal.',
    remediation: 'Use environment variables or short-lived credentials (e.g., IAM auth / secret manager). Rotate the exposed password and ensure connection strings never appear in logs.',
    references: REF.secrets,
  },

  // ---------- SQL injection ----------
  {
    id: 'PY-SQLI',
    title: 'SQL statement built with string interpolation or concatenation',
    category: 'SQL injection',
    severity: 'high',
    confidence: 0.9,
    cwe: 'CWE-89',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [
      /\b(?:cursor|cur|conn|connection|cxn|db|session)\.execute(?:many)?\s*\(\s*(?:f|rf|fr)["']/i,
      /\b(?:cursor|cur|conn|connection|cxn|db|session)\.execute(?:many)?\s*\(\s*["'][^"']*["']\s*\+/i,
      /\b(?:cursor|cur|conn|connection|cxn|db|session)\.execute(?:many)?\s*\(\s*["'][^"']*["']\s*\.format\s*\(/i,
      /\b(?:cursor|cur|conn|connection|cxn|db|session)\.execute(?:many)?\s*\(\s*["'][^"']*%[sd][^"']*["']\s*%\s*(?:\(|[A-Za-z_])/i,
      /\.raw\s*\(\s*(?:f|rf)["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE)/i,
    ],
    message: () => 'User-controlled data may flow into a SQL statement through an f-string, .format(), % formatting or concatenation, allowing an attacker to alter query logic.',
    remediation: 'Use parameterised queries / prepared statements (e.g., cursor.execute("... WHERE name = ?", (name,))) or an ORM. Never build SQL with string formatting; validate and allowlist input as defence in depth.',
    references: REF.sqli,
  },
  {
    id: 'JS-SQLI',
    title: 'SQL statement built with template literal or concatenation',
    category: 'SQL injection',
    severity: 'high',
    confidence: 0.9,
    cwe: 'CWE-89',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [
      /\.(?:query|execute|raw)\s*\(\s*`[^`]*\$\{/i,
      /\.(?:query|execute|raw)\s*\(\s*(['"])[^'"]*\1\s*\+/i,
      /\b(?:sql|statement|query)\s*=\s*`[^`]*(?:SELECT|INSERT|UPDATE|DELETE)[^`]*\$\{/i,
    ],
    message: () => 'A SQL statement is assembled from a template literal or concatenation, so request data can change the query structure.',
    remediation: 'Use parameterised queries (e.g., db.query("SELECT ... WHERE id = $1", [id])) or an ORM/query builder with bound parameters. Avoid dynamic identifiers unless they are mapped through a strict allowlist.',
    references: REF.sqli,
  },

  // ---------- XSS ----------
  {
    id: 'JS-XSS-INNERHTML',
    title: 'Untrusted content written to a DOM HTML sink',
    category: 'Cross-site scripting (XSS)',
    severity: 'high',
    confidence: 0.8,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/\.(innerHTML|outerHTML)\s*=(?!=)\s*(.+)$/],
    message: (line, m) => `\`.${m[1]}\` is assigned a non-literal value. If that value contains user or network data, scripts can execute in the page origin.`,
    remediation: 'Use textContent for plain text, or sanitise rich HTML with a maintained library such as DOMPurify before insertion. Prefer framework-native escaping and avoid dangerous HTML sinks.',
    references: REF.xss,
    lineFilter: (line, m) => {
      const rhs = (m[2] || '').trim();
      if (/^(['"])(?:(?!\1).)*\1;?$/.test(rhs)) return false;
      if (/^(?:''|""|``);?$/.test(rhs)) return false;
      return true;
    },
  },
  {
    id: 'JS-XSS-DOCUMENT-WRITE',
    title: 'document.write / insertAdjacentHTML used for DOM output',
    category: 'Cross-site scripting (XSS)',
    severity: 'medium',
    confidence: 0.75,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/\bdocument\.write(?:ln)?\s*\(/, /\.insertAdjacentHTML\s*\(/],
    message: () => 'document.write and insertAdjacentHTML parse strings as HTML. Interpolated values can introduce script or markup injection.',
    remediation: 'Build nodes with createElement/textContent, or sanitise HTML with DOMPurify before insertion. Avoid document.write entirely in application code.',
    references: REF.xss,
  },
  {
    id: 'JS-XSS-DANGEROUS-HTML',
    title: 'React dangerouslySetInnerHTML used',
    category: 'Cross-site scripting (XSS)',
    severity: 'medium',
    confidence: 0.7,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/dangerouslySetInnerHTML\s*=\s*\{\s*\{\s*__html\s*:/],
    message: () => 'dangerouslySetInnerHTML bypasses React escaping. Any untrusted content passed through __html can execute scripts.',
    remediation: 'Avoid dangerouslySetInnerHTML; if rich HTML must be rendered, sanitise it with a maintained sanitiser (DOMPurify) and enforce a strict Content-Security-Policy.',
    references: REF.xss,
  },
  {
    id: 'JS-XSS-RES-SEND',
    title: 'HTML response built from template interpolation',
    category: 'Cross-site scripting (XSS)',
    severity: 'high',
    confidence: 0.78,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/res\.(?:send|write|end)\s*\(\s*`[^`]*<[^`]*\$\{/i],
    message: () => 'The server returns HTML containing an interpolated value. If the value comes from request data, the response is vulnerable to reflected XSS.',
    remediation: 'HTML-encode all dynamic values (or use a templating engine with auto-escaping enabled by default) and set a restrictive Content-Security-Policy.',
    references: REF.xss,
  },
  {
    id: 'PY-XSS-FSTRING',
    title: 'HTML built with an f-string that references request data',
    category: 'Cross-site scripting (XSS)',
    severity: 'medium',
    confidence: 0.68,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [/return\s+(?:f|rf)["'][^\n]*<[^\n]*\{[^\n]*\}/i, /(?:Markup|render_template_string)\s*\(\s*(?:f|rf)["']/i],
    lineFilter: (line) => /request|input\(|args|form|param|user/i.test(line),
    message: () => 'HTML is assembled from an f-string that references request or user input, so markup/script characters may not be escaped.',
    remediation: 'Render through a template engine with auto-escaping enabled (e.g., Jinja2 templates in Flask) and pass data as context variables instead of building HTML strings.',
    references: REF.xss,
  },
  {
    id: 'TEMPLATE-UNSAFE-SAFE-FILTER',
    title: 'Template auto-escaping bypassed with safe filter',
    category: 'Cross-site scripting (XSS)',
    severity: 'high',
    confidence: 0.85,
    cwe: 'CWE-79',
    owasp: OWASP.A03,
    kinds: ['html', 'python'],
    patterns: [/\|\s*safe\b/, /autoescape\s*[:=]\s*(?:false|off|False)/i, /\{%\s*autoescape\s+false\s*%\}/i],
    message: () => 'The template disables automatic escaping (|safe or autoescape off). If the value is user-influenced, injected markup and scripts are rendered verbatim.',
    remediation: 'Keep auto-escaping enabled. If HTML must be allowed, sanitise it server-side with an allowlist sanitiser (e.g., Bleach / DOMPurify) before marking it safe.',
    references: REF.xss,
  },
  {
    id: 'PY-SSTI-RENDER-STRING',
    title: 'Dynamic template string rendered from source data',
    category: 'Unsafe input handling',
    severity: 'high',
    confidence: 0.7,
    cwe: 'CWE-1336',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [/render_template_string\s*\(\s*(?:f|rf)["']/, /render_template_string\s*\([^)]*(?:request\.|input\()/i],
    message: () => 'render_template_string with dynamic input can allow server-side template injection, which may lead to data exposure or remote code execution.',
    remediation: 'Use render_template() with static template files. If templates must be dynamic, load them only from a trusted allowlist and never include user input in the template source.',
    references: REF.template,
  },

  // ---------- Dangerous execution ----------
  {
    id: 'PY-OS-SYSTEM',
    title: 'Shell command execution via os.system / os.popen',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-78',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [/\bos\.(?:system|popen)\s*\(/],
    message: () => 'os.system / os.popen invoke a shell and are vulnerable to command injection whenever any part of the command is influenced by input. They also make argument quoting platform-dependent.',
    remediation: 'Use subprocess.run([...], shell=False) with an argument list, validate inputs against an allowlist, and avoid passing user-controlled strings to a shell.',
    references: REF.exec,
  },
  {
    id: 'PY-SUBPROCESS-SHELL-TRUE',
    title: 'subprocess executed with shell=True',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.88,
    cwe: 'CWE-78',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [/\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput)\s*\([^)]*shell\s*=\s*True/i],
    message: () => 'shell=True passes the command through a system shell, re-introducing command-injection risk when arguments contain untrusted data.',
    remediation: 'Pass an argument list with shell=False (e.g., subprocess.run(["git", "status"], shell=False)) and validate any dynamic arguments against an allowlist.',
    references: REF.exec,
  },
  {
    id: 'JS-CHILD-PROCESS-EXEC',
    title: 'Command execution with dynamic input',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.82,
    cwe: 'CWE-78',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/(?:child_process\.|(?<![.\w]))exec(?:Sync)?\s*\(/],
    lineFilter: (line) => /(`[^`]*\$\{|\+\s*[A-Za-z_$]|req\.|user|input|\bcmd\b|\bcommand\b)/i.test(line),
    message: () => 'child_process.exec runs a command in a shell and the call references dynamic input. Untrusted characters can inject additional commands.',
    remediation: 'Use spawn/execFile with a fixed executable and an argument array (shell: false), validate arguments against an allowlist, and never concatenate request data into a command string.',
    references: REF.exec,
  },
  {
    id: 'JS-EVAL',
    title: 'Dynamic code execution via eval / new Function',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.9,
    cwe: 'CWE-95',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/(?<![.\w$])eval\s*\(/, /\bnew\s+Function\s*\(/],
    message: () => 'eval and new Function execute strings as code. Any untrusted influence over the string can result in arbitrary code execution.',
    remediation: 'Remove eval/new Function. Use JSON.parse for data, explicit dispatch maps for behaviour, or a sandboxed interpreter only when unavoidable.',
    references: REF.eval,
  },
  {
    id: 'PY-EVAL-EXEC',
    title: 'Dynamic code execution via eval / exec',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.88,
    cwe: 'CWE-95',
    owasp: OWASP.A03,
    kinds: ['python'],
    patterns: [/(?<![.\w])(?:eval|exec)\s*\(/],
    message: () => 'eval() and exec() execute arbitrary Python code. If input can reach them, an attacker may run code with the application’s privileges.',
    remediation: 'Replace eval/exec with explicit parsing and dispatch (e.g., ast.literal_eval only for trusted literal data, or a dictionary of allowed functions).',
    references: REF.eval,
  },
  {
    id: 'JS-UNSAFE-UNSERIALIZE',
    title: 'Unsafe deserialisation of data',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.8,
    cwe: 'CWE-502',
    owasp: OWASP.A08,
    kinds: ['js'],
    patterns: [/serialize\.unserialize\s*\(/, /node-serialize|require\(\s*['"]node-serialize['"]\s*\)/, /\bvm\.runInNewContext\s*\(/],
    message: () => 'Deserialising objects/functions from untrusted sources can result in code execution or prototype pollution.',
    remediation: 'Use JSON.parse for plain data, validate the schema, and avoid libraries that deserialise executable functions.',
    references: REF.deserial,
  },
  {
    id: 'JS-SHELL-SPAWN',
    title: 'spawn / execFile invoked with shell option',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.82,
    cwe: 'CWE-78',
    owasp: OWASP.A03,
    kinds: ['js'],
    patterns: [/\b(?:spawn|spawnSync|execFile|execFileSync)\s*\([^)]*\{[^}]*shell\s*:\s*(?:true|['"]\/)/i],
    message: () => 'Spawning a process with shell: true enables shell metacharacter interpretation even with an argument array.',
    remediation: 'Remove shell: true. Use an argument array with the executable name and validate dynamic values against an allowlist.',
    references: REF.exec,
  },
  {
    id: 'PY-UNSAFE-DESERIALIZATION',
    title: 'Unsafe deserialisation (pickle / yaml.load)',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.84,
    cwe: 'CWE-502',
    owasp: OWASP.A08,
    kinds: ['python'],
    patterns: [/\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(/, /\byaml\.load\s*\(/],
    lineFilter: (line) => !/SafeLoader|safe_load|CSafeLoader/i.test(line),
    message: () => 'pickle/marshal and yaml.load (without a safe loader) can construct arbitrary objects and execute code when processing attacker-controlled data.',
    remediation: 'Use JSON for interchange. If YAML is required, use yaml.safe_load and never accept pickled data from untrusted sources (signed, trusted channels only).',
    references: REF.deserial,
  },
  {
    id: 'SHELL-PIPE-TO-SHELL',
    title: 'Remote content piped directly into a shell interpreter',
    category: 'Dangerous code execution',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-494',
    owasp: OWASP.A08,
    kinds: ['shell', 'docker', 'config', 'other', 'js', 'python', 'html', 'env'],
    patterns: [/\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/i],
    message: () => 'Downloading a script and piping it straight into a shell executes unreviewed remote code and bypasses integrity checks.',
    remediation: 'Download the script, verify its signature or checksum, review it, then execute it. Pin artifacts in CI and use package managers with lockfiles.',
    references: REF.supply,
  },

  // ---------- Cryptography ----------
  {
    id: 'PY-WEAK-HASH',
    title: 'Weak hash algorithm (MD5 / SHA-1)',
    category: 'Weak cryptography',
    severity: 'medium',
    confidence: 0.84,
    cwe: 'CWE-327',
    owasp: OWASP.A02,
    kinds: ['python'],
    patterns: [/\bhashlib\.(?:md5|sha1)\s*\(/i],
    lineFilter: (line) => !/password|passwd|pwd/i.test(line),
    message: () => 'MD5 and SHA-1 are broken for collision resistance and unsuitable for signatures, integrity or password storage.',
    remediation: 'Use SHA-256/ SHA-3 (or BLAKE2) for integrity, and a memory-hard password hash (Argon2id, scrypt, bcrypt) with a unique salt for passwords.',
    references: REF.weakCrypto,
  },
  {
    id: 'PY-PASSWORD-FAST-HASH',
    title: 'Fast hash used directly for a password',
    category: 'Weak cryptography',
    severity: 'high',
    confidence: 0.84,
    cwe: 'CWE-916',
    owasp: OWASP.A02,
    kinds: ['python'],
    patterns: [/\bhashlib\.(?:md5|sha1|sha256|sha512)\s*\(/i],
    lineFilter: (line) => /password|passwd|pwd/i.test(line),
    message: () => 'General-purpose hashes (MD5/SHA-1/SHA-256/SHA-512) are far too fast for password storage and can be brute-forced at high rates if the database leaks.',
    remediation: 'Use a dedicated password hashing function such as Argon2id, scrypt or bcrypt with a per-password salt and tuned work factors (e.g., werkzeug.security.generate_password_hash or passlib/argon2).',
    references: REF.passwordStorage,
  },
  {
    id: 'PY-PASSWORD-WEAK-KDF',
    title: 'Weak password hashing primitive',
    category: 'Weak cryptography',
    severity: 'medium',
    confidence: 0.72,
    cwe: 'CWE-916',
    owasp: OWASP.A02,
    kinds: ['python'],
    patterns: [/\bhashlib\.pbkdf2_hmac\s*\(/i],
    lineFilter: (line) => /\b(?:1000|10000|10_?000|50000|50_?000)\b/.test(line),
    message: () => 'A low PBKDF2 iteration count was detected. PBKDF2-SHA256 should use a high work factor (hundreds of thousands of iterations or more, per current guidance) or be replaced by Argon2id/scrypt.',
    remediation: 'Increase iterations to current OWASP guidance or migrate to Argon2id/scrypt. Store the parameters alongside the hash so they can be upgraded over time.',
    references: REF.passwordStorage,
  },
  {
    id: 'JS-WEAK-HASH',
    title: 'Weak hash algorithm (MD5 / SHA-1)',
    category: 'Weak cryptography',
    severity: 'medium',
    confidence: 0.84,
    cwe: 'CWE-327',
    owasp: OWASP.A02,
    kinds: ['js'],
    patterns: [/createHash\s*\(\s*['"](?:md5|sha1)['"]\s*\)/i, /\bcrypto\.(?:md5|sha1)\b/i],
    lineFilter: (line) => !/password|passwd|pwd/i.test(line),
    message: () => 'MD5 and SHA-1 are broken for collision resistance and unsuitable for signatures, integrity or password storage.',
    remediation: 'Use SHA-256/SHA-3 (or BLAKE2) for integrity, and Argon2id/scrypt/bcrypt for password hashing.',
    references: REF.weakCrypto,
  },
  {
    id: 'JS-PASSWORD-FAST-HASH',
    title: 'Fast hash used directly for a password',
    category: 'Weak cryptography',
    severity: 'high',
    confidence: 0.82,
    cwe: 'CWE-916',
    owasp: OWASP.A02,
    kinds: ['js'],
    patterns: [/createHash\s*\(\s*['"](?:md5|sha1|sha256|sha512)['"]\s*\)/i],
    lineFilter: (line) => /password|passwd|pwd/i.test(line),
    message: () => 'A fast general-purpose hash is being applied to password material. Such hashes are easily brute-forced if leaked.',
    remediation: 'Use bcrypt, scrypt or Argon2id with a per-password salt and an appropriate cost factor.',
    references: REF.passwordStorage,
  },
  {
    id: 'JS-INSECURE-RANDOM',
    title: 'Math.random used for security-sensitive value',
    category: 'Weak cryptography',
    severity: 'medium',
    confidence: 0.62,
    cwe: 'CWE-338',
    owasp: OWASP.A02,
    kinds: ['js'],
    patterns: [/Math\.random\s*\(\s*\)/],
    lineFilter: (line) => /token|secret|session|password|nonce|api[_-]?key|key/i.test(line),
    message: () => 'Math.random is not cryptographically secure. Tokens, keys and session identifiers generated with it can be predictable.',
    remediation: 'Use crypto.randomBytes / crypto.randomUUID (Node) or crypto.getRandomValues (browser) for all security-sensitive randomness.',
    references: REF.weakCrypto,
  },
  {
    id: 'TLS-VERIFICATION-DISABLED',
    title: 'TLS certificate verification disabled',
    category: 'Weak cryptography',
    severity: 'high',
    confidence: 0.9,
    cwe: 'CWE-295',
    owasp: OWASP.A02,
    kinds: ['python', 'js', 'config', 'env', 'shell'],
    patterns: [
      /\bverify\s*=\s*False\b/,
      /\brejectUnauthorized\s*:\s*false\b/,
      /NODE_TLS_REJECT_UNAUTHORIZED\s*[:=]\s*['"]?0/,
      /ssl\._create_unverified_context\s*\(/,
      /InsecureRequestWarning|CERT_NONE/,
    ],
    message: () => 'Certificate verification is disabled, so encrypted connections can be silently intercepted (machine-in-the-middle).',
    remediation: 'Enable certificate validation. If an internal CA is used, trust that CA explicitly via a configured bundle or system trust store instead of disabling verification.',
    references: REF.tls,
  },

  // ---------- Authentication / cookies ----------
  {
    id: 'JS-COOKIE-INSECURE-FLAGS',
    title: 'Cookie set without recommended security attributes',
    category: 'Insecure cookies',
    severity: 'medium',
    confidence: 0.8,
    cwe: 'CWE-614',
    owasp: OWASP.A05,
    kinds: ['js'],
    patterns: [/\bres\.cookie\s*\(/],
    lineFilter: (line, m) => {
      const missing = ['httpOnly', 'secure', 'sameSite'].filter((k) => !new RegExp(k, 'i').test(line));
      return missing.length > 0;
    },
    message: (line) => {
      const missing = ['httpOnly', 'secure', 'sameSite'].filter((k) => !new RegExp(k, 'i').test(line));
      return `res.cookie() is called without ${missing.join(', ')} on this line. Session cookies without HttpOnly can be read by scripts; without Secure they can travel over HTTP; without SameSite they may be sent cross-site. (Multi-line option objects are not analysed.)`;
    },
    remediation: 'Set session cookies with { httpOnly: true, secure: true, sameSite: "strict" or "lax", path: "/" } and use a signed/encrypted session identifier. Prefer express-session cookie settings configured once.',
    references: REF.cookie,
  },
  {
    id: 'JS-JWT-INSECURE',
    title: 'Insecure JWT verification configuration',
    category: 'Insecure authentication',
    severity: 'high',
    confidence: 0.85,
    cwe: 'CWE-347',
    owasp: OWASP.A07,
    kinds: ['js'],
    patterns: [
      /algorithms\s*:\s*\[[^\]]*['"]none['"]/i,
      /ignoreExpiration\s*:\s*true/i,
      /jwt\.decode\s*\(/i,
    ],
    message: (line, m) => (/jwt\.decode/.test(m[0]) ? 'jwt.decode() reads claims without verifying the signature. If it is used for authorisation, tokens can be forged.' : 'JWT verification is configured to accept unsigned tokens or ignore expiry, undermining authentication integrity.'),
    remediation: 'Use jwt.verify(token, key, { algorithms: ["HS256"] }) (or your approved asymmetric algorithm), never accept "none" in production, always check expiry, and never use jwt.decode for access-control decisions.',
    references: REF.jwt,
  },
  {
    id: 'JS-PLAINTEXT-PASSWORD-COMPARE',
    title: 'Password compared directly (possible plaintext / non-constant-time check)',
    category: 'Insecure authentication',
    severity: 'high',
    confidence: 0.7,
    cwe: 'CWE-522',
    owasp: OWASP.A07,
    kinds: ['js'],
    patterns: [/\.password\s*===?\s*(?:req\.|password\b|[A-Za-z_$][\w$]*\b)/],
    lineFilter: (line) => !/bcrypt|argon|scrypt|compare\s*\(/i.test(line),
    message: () => 'Password material is compared directly. If stored passwords are plaintext or reversible, a data leak exposes credentials; direct equality also lacks the salting and work factor of a password KDF.',
    remediation: 'Store passwords with bcrypt/scrypt/Argon2 and verify with the library’s compare function. If the value is already hashed, ensure it is a dedicated password hash, not SHA-256.',
    references: REF.auth,
  },
  {
    id: 'JS-HARDCODED-PASSWORD-CHECK',
    title: 'Hardcoded password used in an authentication check',
    category: 'Insecure authentication',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['js'],
    patterns: [/\b(?:password|passwd|passcode)\s*===?\s*['"][^'"]{3,}['"]/i],
    message: () => 'A password or passcode literal is compared in code, creating a shared secret that cannot be rotated per user and can be extracted from source.',
    remediation: 'Implement per-user credentials verified against a salted password hash, and load any break-glass/bootstrap credentials from a secret manager with forced rotation.',
    references: REF.secrets,
  },
  {
    id: 'PY-HARDCODED-PASSWORD-CHECK',
    title: 'Hardcoded password used in an authentication check',
    category: 'Insecure authentication',
    severity: 'high',
    confidence: 0.86,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['python'],
    patterns: [/\b(?:password|passwd|passcode)\s*==\s*['"][^'"]{3,}['"]/i],
    message: () => 'A password literal is compared in code, creating a shared secret that cannot be rotated per user and can be extracted from source.',
    remediation: 'Implement per-user credentials verified against a salted password hash (e.g., argon2/bcrypt via werkzeug) and store no shared secret in source.',
    references: REF.secrets,
  },
  {
    id: 'PY-PLAINTEXT-PASSWORD-COMPARE',
    title: 'Password compared directly (possible plaintext check)',
    category: 'Insecure authentication',
    severity: 'medium',
    confidence: 0.6,
    cwe: 'CWE-522',
    owasp: OWASP.A07,
    kinds: ['python'],
    patterns: [/\b(?:user\.)?password\s*==\s*(?:request\.|password\b|[A-Za-z_][\w]*\b)/],
    lineFilter: (line) => !/check_password_hash|bcrypt|argon|scrypt|verify\s*\(|hashlib/i.test(line),
    message: () => 'Password values are compared directly. Verify that passwords are stored with a salted password hash and compared through its verification function rather than plaintext equality.',
    remediation: 'Use werkzeug.security.check_password_hash / bcrypt / argon2-cffi verification. Ensure passwords are never stored or logged in plaintext.',
    references: REF.auth,
  },
  {
    id: 'JS-CORS-PERMISSIVE',
    title: 'Permissive cross-origin resource sharing configuration',
    category: 'Security misconfiguration',
    severity: 'medium',
    confidence: 0.74,
    cwe: 'CWE-942',
    owasp: OWASP.A05,
    kinds: ['js'],
    patterns: [/origin\s*:\s*['"]\*['"]/, /\bapp\.use\s*\(\s*cors\s*\(\s*\)\s*\)/],
    message: () => 'CORS is configured with a wildcard (or default cors() with no allowlist). Any website can call the API from a browser, which is especially risky when credentials are accepted.',
    remediation: 'Configure an explicit allowlist of trusted origins, set credentials: true only when necessary, and keep authentication state out of wildcard-accessible endpoints.',
    references: REF.cors,
  },
  {
    id: 'JS-OPEN-REDIRECT',
    title: 'Redirect target taken directly from request data',
    category: 'Unsafe input handling',
    severity: 'medium',
    confidence: 0.72,
    cwe: 'CWE-601',
    owasp: OWASP.A01,
    kinds: ['js'],
    patterns: [/res\.redirect\s*\(\s*req\.(?:query|params|body)/i],
    message: () => 'res.redirect() uses a request-controlled target, which can be abused for phishing or token leakage.',
    remediation: 'Redirect to relative paths or map an opaque key to a server-side allowlist of destinations.',
    references: REF.redirect,
  },
  {
    id: 'JS-PATH-TRAVERSAL',
    title: 'File path built from request input',
    category: 'Unsafe input handling',
    severity: 'medium',
    confidence: 0.72,
    cwe: 'CWE-22',
    owasp: OWASP.A01,
    kinds: ['js'],
    patterns: [/\b(?:readFile|readFileSync|createReadStream|sendFile|readdirSync)\s*\([^)]*req\.(?:params|query|body)/i, /\b(?:readFile|readFileSync|createReadStream|sendFile)\s*\([^)]*path\.(?:join|resolve)\s*\([^)]*req\.(?:params|query|body)/i],
    message: () => 'A filesystem path is derived from request data. Sequences such as ../ can escape the intended directory and expose arbitrary files.',
    remediation: 'Use an allowlist of file identifiers or path.basename + a fixed base directory, resolve the final path, and verify it still starts with the base directory before reading.',
    references: REF.path,
  },
  {
    id: 'PY-PATH-TRAVERSAL',
    title: 'File path built from request input',
    category: 'Unsafe input handling',
    severity: 'medium',
    confidence: 0.68,
    cwe: 'CWE-22',
    owasp: OWASP.A01,
    kinds: ['python'],
    patterns: [/\bopen\s*\([^)]*(?:request\.(?:args|form|values|files)|input\()/i, /\bsend_file\s*\([^)]*(?:request\.|input\()/i],
    message: () => 'User input is used directly in a filesystem path. Path traversal can expose files outside the intended directory.',
    remediation: 'Use an allowlist of logical names, resolve paths against a fixed base directory with os.path.realpath, and verify the resolved path is contained within that base.',
    references: REF.path,
  },
  {
    id: 'JS-SSRF',
    title: 'Outbound request URL controlled by request input',
    category: 'Unsafe input handling',
    severity: 'medium',
    confidence: 0.68,
    cwe: 'CWE-918',
    owasp: OWASP.A10,
    kinds: ['js'],
    patterns: [/\b(?:fetch|axios\.(?:get|post|put)|got|request)\s*\([^)]*(?:req\.(?:query|body|params)|userInput)/i],
    message: () => 'The server fetches a URL derived from user input. Attackers may reach internal services, cloud metadata endpoints or localhost-only admin interfaces.',
    remediation: 'Validate URLs against an allowlist of schemes/hosts, resolve DNS and block private/link-local/metadata ranges, disable redirects, and isolate outbound fetches on the network.',
    references: REF.ssrf,
  },
  {
    id: 'PY-SSRF',
    title: 'Outbound request to URL derived from request input',
    category: 'Unsafe input handling',
    severity: 'medium',
    confidence: 0.68,
    cwe: 'CWE-918',
    owasp: OWASP.A10,
    kinds: ['python'],
    patterns: [/\brequests\.(?:get|post|put|head|request)\s*\([^)]*request\.(?:args|form|values|json)/i],
    message: () => 'The application requests a URL influenced by user input, enabling server-side request forgery against internal or metadata services.',
    remediation: 'Use an allowlist of permitted hosts/schemes, block private and link-local IP ranges after DNS resolution, and disable automatic redirects.',
    references: REF.ssrf,
  },

  // ---------- Misconfiguration ----------
  {
    id: 'PY-DEBUG-TRUE',
    title: 'Debug mode enabled in application configuration',
    category: 'Security misconfiguration',
    severity: 'medium',
    confidence: 0.85,
    cwe: 'CWE-489',
    owasp: OWASP.A05,
    kinds: ['python'],
    patterns: [/\bdebug\s*=\s*True\b/],
    message: () => 'Debug mode is enabled. Interactive debuggers can expose source code, environment variables and, if misconfigured, allow code execution.',
    remediation: 'Disable debug mode in production (debug=os.environ.get("FLASK_DEBUG") == "1" with a safe default of False) and never expose the debugger to untrusted networks.',
    references: REF.debug,
  },
  {
    id: 'PY-BIND-ALL-INTERFACES',
    title: 'Development server bound to all network interfaces',
    category: 'Security misconfiguration',
    severity: 'low',
    confidence: 0.62,
    cwe: 'CWE-1327',
    owasp: OWASP.A05,
    kinds: ['python'],
    patterns: [/\b(?:app\.run|uvicorn\.run|serve)\s*\([^)]*host\s*=\s*['"]0\.0\.0\.0['"]/i],
    message: () => 'Binding to 0.0.0.0 exposes the service on every interface, often including networks beyond the intended host.',
    remediation: 'Bind to 127.0.0.1 behind a reverse proxy or explicit private interface, use a production WSGI/ASGI server, and restrict access with firewall rules.',
    references: REF.config,
  },
  {
    id: 'JS-INSECURE-SESSION-SECRET',
    title: 'Session middleware configured with weak or literal secret',
    category: 'Insecure authentication',
    severity: 'high',
    confidence: 0.82,
    cwe: 'CWE-798',
    owasp: OWASP.A07,
    kinds: ['js'],
    patterns: [/session\s*\(\s*\{[^}]*secret\s*:\s*['"][^'"]{1,}['"]/i],
    lineFilter: (line) => !/process\.env|env\./.test(line),
    message: () => 'express-session is configured with a literal secret. Session cookies could be forged if the source or config leaks.',
    remediation: 'Load the session secret from a secrets manager/environment (long random value), rotate it periodically, and store session data server-side.',
    references: REF.auth,
  },
  {
    id: 'SHELL-CHMOD-777',
    title: 'World-writable permissions assigned with chmod 777',
    category: 'Security misconfiguration',
    severity: 'medium',
    confidence: 0.8,
    cwe: 'CWE-732',
    owasp: OWASP.A05,
    kinds: ['shell', 'docker'],
    patterns: [/\bchmod\s+(?:-R\s+)?0?777\b/],
    message: () => 'chmod 777 allows any local user to modify or execute the target, which can enable tampering or privilege escalation.',
    remediation: 'Apply least-privilege permissions (e.g., 750/640), set ownership explicitly, and avoid recursive permissive modes.',
    references: REF.config,
  },
];

function lineOfIndex(code, index) {
  return code.slice(0, index).split('\n').length;
}

function isCommentLine(line, kind) {
  const t = line.trim();
  if (!t) return true;
  if (['python', 'config', 'env', 'shell'].includes(kind)) return t.startsWith('#');
  if (kind === 'js') return t.startsWith('//') || t.startsWith('*') || t.startsWith('/*');
  if (kind === 'html') return t.startsWith('<!--');
  return false;
}

function scanLineRules(relName, content, kind) {
  const findings = [];
  const lines = content.split(/\r?\n/);
  for (const rule of RULES) {
    if (!rule.kinds.includes(kind)) continue;
    for (let i = 0; i < lines.length; i++) {
      const rawLine = lines[i];
      if (isCommentLine(rawLine, kind)) continue;
      for (const pattern of rule.patterns) {
        const re = new RegExp(pattern.source, pattern.flags.replace('g', ''));
        const m = re.exec(rawLine);
        if (!m) continue;
        if (rule.lineFilter && !rule.lineFilter(rawLine, m, relName)) continue;
        if (findings.some((f) => f.ruleId === rule.id && f.line === i + 1)) break;
        const message = typeof rule.message === 'function' ? rule.message(rawLine, m) : rule.message;
        findings.push({
          id: `${rule.id}@${relName}:${i + 1}`,
          ruleId: rule.id,
          title: rule.title,
          category: rule.category,
          severity: rule.severity,
          confidence: rule.confidence,
          cwe: rule.cwe,
          owasp: rule.owasp,
          file: relName,
          line: i + 1,
          column: m.index + 1,
          snippet: rawLine.trim().slice(0, 240),
          message,
          remediation: rule.remediation,
          references: rule.references,
          evidenceType: 'pattern-match',
          type: 'code',
        });
        break;
      }
    }
  }
  return findings;
}

function scanFileLevelRules(relName, content, kind) {
  const findings = [];
  const lines = content.split(/\r?\n/);

  if (kind === 'js' && /\bexpress\s*\(|from\s+['"]express['"]|require\(\s*['"]express['"]\s*\)/.test(content)) {
    if (!/\bhelmet\b|Content-Security-Policy|X-Frame-Options/i.test(content)) {
      findings.push({
        id: `JS-NO-HELMET@${relName}:1`,
        ruleId: 'JS-NO-HELMET',
        title: 'No security headers middleware detected in this file',
        category: 'Security misconfiguration',
        severity: 'low',
        confidence: 0.5,
        cwe: 'CWE-693',
        owasp: OWASP.A05,
        file: relName,
        line: 1,
        column: 1,
        snippet: (lines.find((l) => /express\s*\(/.test(l)) || lines[0] || '').trim().slice(0, 240),
        message: 'This Express file does not reference helmet or security header configuration. If headers are not set elsewhere (reverse proxy, another module), responses may lack protections such as CSP, HSTS and nosniff. Verify app-wide before acting.',
        remediation: 'Apply helmet() (or equivalent) at application startup, configure Content-Security-Policy, HSTS, X-Content-Type-Options and frame-ancestors appropriately, and verify with an HTTP header check.',
        references: REF.headers,
        evidenceType: 'file-heuristic',
        type: 'code',
      });
    }
  }

  if (kind === 'docker') {
    const userLines = lines.map((l, i) => ({ l: l.trim(), n: i + 1 })).filter((x) => /^USER\s+/i.test(x.l));
    if (userLines.length === 0) {
      findings.push({
        id: `DOCKER-NO-USER@${relName}:1`,
        ruleId: 'DOCKER-NO-USER',
        title: 'Container image has no non-root USER directive',
        category: 'Security misconfiguration',
        severity: 'medium',
        confidence: 0.68,
        cwe: 'CWE-250',
        owasp: OWASP.A05,
        file: relName,
        line: 1,
        column: 1,
        snippet: (lines.find((l) => /^FROM\s+/i.test(l.trim())) || lines[0] || '').trim().slice(0, 240),
        message: 'No USER directive was found, so the container likely runs as root. A container escape or process compromise then has elevated privileges inside the container namespace.',
        remediation: 'Create a dedicated unprivileged user and switch to it with USER appuser before the final CMD/ENTRYPOINT. Run containers with read-only filesystems and dropped capabilities where possible.',
        references: REF.docker,
        evidenceType: 'file-heuristic',
        type: 'code',
      });
    }
    for (const { l, n } of userLines) {
      if (/^USER\s+(?:root|0)(?::\d+)?\s*$/i.test(l)) {
        findings.push({
          id: `DOCKER-USER-ROOT@${relName}:${n}`,
          ruleId: 'DOCKER-USER-ROOT',
          title: 'Container explicitly runs as root',
          category: 'Security misconfiguration',
          severity: 'medium',
          confidence: 0.85,
          cwe: 'CWE-250',
          owasp: OWASP.A05,
          file: relName,
          line: n,
          column: 1,
          snippet: l.slice(0, 240),
          message: 'The Dockerfile switches to the root user for the runtime process, maximising the impact of any compromise.',
          remediation: 'Remove USER root and use an unprivileged user for runtime. Use multi-stage builds so build-time root access is not carried into the final image.',
          references: REF.docker,
          evidenceType: 'pattern-match',
          type: 'code',
        });
      }
    }
    for (let i = 0; i < lines.length; i++) {
      const l = lines[i];
      if (/^\s*FROM\s+\S+:latest\b/i.test(l) || /^\s*FROM\s+[^@\s:]+(?:\s+AS\s+\w+)?\s*$/i.test(l)) {
        findings.push({
          id: `DOCKER-FROM-UNPINNED@${relName}:${i + 1}`,
          ruleId: 'DOCKER-FROM-UNPINNED',
          title: 'Base image is unpinned (latest or untagged)',
          category: 'Security misconfiguration',
          severity: 'low',
          confidence: 0.62,
          cwe: 'CWE-494',
          owasp: OWASP.A08,
          file: relName,
          line: i + 1,
          column: 1,
          snippet: l.trim().slice(0, 240),
          message: 'Using :latest or no tag makes builds non-reproducible and can silently pull a changed base image.',
          remediation: 'Pin a specific version and, where possible, a digest (FROM image@sha256:...). Rebuild regularly with a controlled update process.',
          references: REF.supply,
          evidenceType: 'pattern-match',
          type: 'code',
        });
      }
      if (/^\s*(?:ENV|ARG)\s+.*(?:SECRET|PASSWORD|TOKEN|API_KEY)\s*[= ]\s*\S+/i.test(l) && !/\$\{?|secrets?|buildkit/i.test(l)) {
        findings.push({
          id: `DOCKER-ENV-SECRET@${relName}:${i + 1}`,
          ruleId: 'DOCKER-ENV-SECRET',
          title: 'Secret-like value baked into image environment',
          category: 'Hardcoded credentials',
          severity: 'high',
          confidence: 0.66,
          cwe: 'CWE-798',
          owasp: OWASP.A07,
          file: relName,
          line: i + 1,
          column: 1,
          snippet: l.trim().slice(0, 240),
          message: 'ENV/ARG instructions are persisted in image metadata and history. Secret-looking values may remain retrievable even if removed in a later layer.',
          remediation: 'Inject secrets at runtime (orchestrator secrets / mounted files), use multi-stage BuildKit secret mounts for build-time needs, and rotate any value baked into an existing image.',
          references: REF.secrets,
          evidenceType: 'pattern-match',
          type: 'code',
        });
      }
      if (/^\s*ADD\s+https?:\/\//i.test(l)) {
        findings.push({
          id: `DOCKER-ADD-REMOTE@${relName}:${i + 1}`,
          ruleId: 'DOCKER-ADD-REMOTE',
          title: 'Remote artifact added without integrity verification',
          category: 'Security misconfiguration',
          severity: 'medium',
          confidence: 0.7,
          cwe: 'CWE-494',
          owasp: OWASP.A08,
          file: relName,
          line: i + 1,
          column: 1,
          snippet: l.trim().slice(0, 240),
          message: 'ADD with a remote URL fetches content during build without checksum pinning, opening a supply-chain risk.',
          remediation: 'Download the artifact with a pinned checksum (RUN curl -fSL ... && echo "<sha256>  file" | sha256sum -c -), or vendor verified artifacts.',
          references: REF.supply,
          evidenceType: 'pattern-match',
          type: 'code',
        });
      }
    }
  }
  return findings;
}

function parsePackageJson(content) {
  try {
    const pkg = JSON.parse(content);
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
    return Object.entries(deps).map(([name, version]) => ({ package: name, version: String(version).replace(/^[\^~>=<\s]+/, ''), raw: String(version), ecosystem: 'npm' }));
  } catch {
    return [];
  }
}

function parseRequirements(content) {
  const out = [];
  for (const raw of content.split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, '').trim();
    if (!line || line.startsWith('-')) continue;
    const m = line.match(/^([A-Za-z0-9_.\-]+)\s*(?:\[[^\]]*\])?\s*==\s*([0-9][0-9A-Za-z.\-+!]*)/);
    if (m) out.push({ package: m[1].toLowerCase().replace(/_/g, '-'), version: m[2], raw: raw.trim(), ecosystem: 'pypi' });
  }
  return out;
}

function scanDependencies(relName, content, kind) {
  if (kind !== 'manifest') return { declared: [], findings: [], advisories: [] };
  const base = relName.split(/[\\/]/).pop().toLowerCase();
  let declared = [];
  if (base === 'package.json') declared = parsePackageJson(content);
  else if (/requirements.*\.txt$/.test(base)) declared = parseRequirements(content);
  const advisories = [];
  for (const dep of declared) {
    for (const adv of ADVISORIES) {
      if (adv.ecosystem !== dep.ecosystem || adv.package !== dep.package) continue;
      if (!matchesRangeSafe(dep.version, adv.range)) continue;
      advisories.push({
        id: `${relName}:${dep.package}@${dep.version}:${adv.id}`,
        package: dep.package,
        ecosystem: dep.ecosystem,
        version: dep.version,
        declaredAs: dep.raw,
        advisoryId: adv.id,
        title: adv.title,
        advisory: adv.advisory,
        affected: adv.affected,
        fixed: adv.fixed,
        severity: adv.severity,
        cwe: adv.cwe,
        remediation: adv.remediation,
        file: relName,
        source: ADVISORY_SNAPSHOT_META.label,
      });
    }
  }
  return {
    declared: declared.map((d) => ({ ...d, matched: advisories.some((a) => a.package === d.package && a.version === d.version) })),
    advisories,
    findings: advisories.map((a) => ({
      id: `${a.advisoryId}@${relName}`,
      ruleId: a.advisoryId,
      title: `Vulnerable dependency: ${a.package} ${a.version}`,
      category: 'Vulnerable dependency',
      severity: a.severity,
      confidence: 0.8,
      cwe: a.cwe,
      owasp: OWASP.A06,
      file: a.file,
      line: 1,
      column: 1,
      snippet: `${a.package}@${a.version} — ${a.advisory}`,
      message: `${a.title}. Declared version ${a.version} falls in the affected range (${a.affected}).`,
      remediation: a.remediation,
      references: ['https://nvd.nist.gov/', 'https://osv.dev/'],
      evidenceType: 'advisory-match',
      type: 'dependency',
      advisory: a,
    })),
  };
}

function matchesRangeSafe(version, range) {
  try {
    return matchRange(version, range);
  } catch {
    return false;
  }
}

function scoreFindings(findings) {
  const weights = { critical: 25, high: 15, medium: 8, low: 3, info: 1 };
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let penalty = 0;
  for (const f of findings) {
    const sev = severityCounts[f.severity] !== undefined ? f.severity : 'low';
    severityCounts[sev] += 1;
    penalty += (weights[sev] || 1) * (0.6 + 0.4 * (f.confidence ?? 0.7));
  }
  // Dependency findings overlap thematically but each counts; cap penalty so one category dominates.
  const score = Math.max(0, Math.min(100, Math.round(100 - penalty)));
  let riskRating = 'Low';
  if (score < 35) riskRating = 'High';
  else if (score < 60) riskRating = 'Elevated';
  else if (score < 80) riskRating = 'Moderate';
  return { riskScore: score, riskRating, severityCounts };
}

function buildSummary(findings, files, dependencies, elapsedMs, tooling) {
  const { riskScore, riskRating, severityCounts } = scoreFindings(findings);
  const categories = {};
  for (const f of findings) categories[f.category] = (categories[f.category] || 0) + 1;
  const linesScanned = files.reduce((n, f) => n + f.lines, 0);
  const risk = findings.length === 0 ? 'No issues were identified by the rules that ran. This does not prove the code is secure.' : severityCounts.high > 0 || severityCounts.critical > 0 ? 'Confirmed pattern-level issues require remediation before production use.' : 'Lower-severity issues or hardening opportunities were identified.';
  return {
    riskScore,
    riskRating,
    severityCounts,
    totalFindings: findings.length,
    filesScanned: files.length,
    linesScanned,
    dependenciesScanned: dependencies.declared.length,
    advisoriesMatched: dependencies.advisories.length,
    categories,
    riskStatement: risk,
    analysisTool: SAST_ENGINE_INFO.name,
    tooling,
    elapsedMs,
  };
}

export function analyzeCode({ files = [] }) {
  const started = Date.now();
  const tooling = toolAvailability();
  const normalized = [];
  const allFindings = [];
  const dependencies = { declared: [], advisories: [] };
  for (const file of files) {
    const name = String(file.name || 'untitled.txt').replace(/\\/g, '/').replace(/^\/+/, '').slice(0, 200) || 'untitled.txt';
    const content = String(file.content ?? '');
    const kind = detectKind(name);
    const lines = content.split(/\r?\n/).length;
    normalized.push({ name, kind, language: displayLanguage(kind), lines, bytes: Buffer.byteLength(content), content });
    if (kind === 'manifest') {
      const dep = scanDependencies(name, content, kind);
      dependencies.declared.push(...dep.declared.map((d) => ({ ...d, file: name })));
      dependencies.advisories.push(...(dep.advisories || []));
      allFindings.push(...dep.findings);
      continue;
    }
    allFindings.push(...scanLineRules(name, content, kind));
    allFindings.push(...scanFileLevelRules(name, content, kind));
  }
  // de-duplicate by ruleId/file/line
  const seen = new Set();
  const findings = allFindings.filter((f) => {
    const key = `${f.ruleId}|${f.file}|${f.line}`;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  });
  const sorted = [...findings].sort((a, b) => {
    const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    return (order[a.severity] ?? 9) - (order[b.severity] ?? 9) || a.file.localeCompare(b.file) || a.line - b.line;
  });
  const elapsedMs = Date.now() - started;
  const summary = buildSummary(sorted, normalized, dependencies, elapsedMs, {
    ruleEngine: SAST_ENGINE_INFO.name,
    ruleCount: RULES.length,
    semgrep: tooling.semgrep,
    externalScannerUsed: false,
    externalScannerNote: tooling.semgrep?.available
      ? 'Semgrep is installed on this machine but was not invoked for this analysis; results come only from the NEXA rule engine.'
      : 'Semgrep is not installed; analysis uses the built-in NEXA rule engine.',
    advisorySnapshot: ADVISORY_SNAPSHOT_META.label,
  });
  return {
    analysisId: `code_${Date.now().toString(36)}`,
    generatedAt: new Date().toISOString(),
    files: normalized.map(({ content, ...rest }) => rest),
    findings: sorted,
    dependencies: {
      declared: dependencies.declared,
      advisories: dependencies.advisories,
      snapshot: ADVISORY_SNAPSHOT_META,
    },
    summary,
    engine: SAST_ENGINE_INFO,
    reasoningMode: 'deterministic-rule-engine',
  };
}
