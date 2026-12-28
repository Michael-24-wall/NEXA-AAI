import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const CODE_ROOT = path.join(HERE, 'samples', 'code');

function collectFiles(dir, prefix = '') {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  const entries = fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...collectFiles(full, rel));
    else out.push({ name: rel, content: fs.readFileSync(full, 'utf8') });
  }
  return out;
}

const SAMPLE_META = [
  {
    id: 'vulnerable-flask',
    title: 'Vulnerable Flask application',
    subtitle: 'Python · templates · .env · Dockerfile · requirements',
    description:
      'Synthetic training target containing intentional hardcoded secrets, SQL string interpolation, unsafe execution, weak password hashing, disabled TLS verification, debug mode, unsafe template output and outdated dependencies.',
    expected: 'Expected: multiple high-severity findings across code, config and dependencies',
    group: 'vulnerable',
  },
  {
    id: 'vulnerable-express',
    title: 'Vulnerable Express service',
    subtitle: 'Node.js · JSON package manifest',
    description:
      'Synthetic training target demonstrating SQL template injection, DOM/reflected XSS, command injection, weak hashing, insecure JWT verification, missing cookie flags, permissive CORS, SSRF, path traversal, open redirect and missing helmet headers.',
    expected: 'Expected: multiple high-severity findings plus outdated dependencies',
    group: 'vulnerable',
  },
  {
    id: 'hardened-reference',
    title: 'Hardened reference application',
    subtitle: 'Python + Node reference patterns',
    description:
      'Synthetic reference showing parameterised queries, environment-loaded secrets, safe deserialisation, secure password hashing, JWT algorithm pinning, cookie flags, helmet headers, allowlists and non-root containers. Useful as a false-positive check.',
    expected: 'Expected: zero findings from the implemented rule set (false-positive reference)',
    group: 'hardened',
  },
];

export function listCodeSamples() {
  return SAMPLE_META.map((meta) => ({
    ...meta,
    files: collectFiles(path.join(CODE_ROOT, meta.id)).map((f) => ({ name: f.name, content: f.content, bytes: Buffer.byteLength(f.content) })),
  }));
}

export function getCodeSample(id) {
  return listCodeSamples().find((s) => s.id === id) || null;
}
