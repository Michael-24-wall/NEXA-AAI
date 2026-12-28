import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const FOR_ROOT = path.join(HERE, 'samples', 'forensics');
const tinyPngBase64 =
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNk+A8AAQUBAScY42YAAAAASUVORK5CYII=';

const META = [
  {
    id: 'sample-auth-log',
    name: 'auth.log',
    title: 'Synthetic SSH authentication log',
    description: 'Edge gateway auth log with failed logins, a successful key login, privileged commands, account creation, cron activity and a later password login.',
    kind: 'text',
    file: 'auth.log',
  },
  {
    id: 'sample-web-log',
    name: 'access.log',
    title: 'Synthetic web access log',
    description: 'Apache-style access log containing a .env probe, path traversal attempt, login failures followed by success and an encoded SQL injection attempt.',
    kind: 'text',
    file: 'access.log',
  },
  {
    id: 'sample-note',
    name: 'incident-note.txt',
    title: 'Synthetic triage notes',
    description: 'ISO-timestamped analyst notes describing triage and recommended containment.',
    kind: 'text',
    file: 'incident-note.txt',
  },
  {
    id: 'sample-capture',
    name: 'synthetic-capture.png',
    title: 'Synthetic binary capture (1×1 PNG)',
    description: 'Tiny PNG used to demonstrate magic-byte type detection, hash calculation and metadata extraction without touching real evidence.',
    kind: 'binary',
    contentBase64: tinyPngBase64,
  },
];

export function listForensicsSamples() {
  return META.map((m) => {
    if (m.kind === 'binary') {
      return {
        id: m.id,
        name: m.name,
        title: m.title,
        description: m.description,
        kind: m.kind,
        contentBase64: m.contentBase64,
        bytes: Buffer.from(m.contentBase64, 'base64').length,
      };
    }
    const content = fs.readFileSync(path.join(FOR_ROOT, m.file), 'utf8');
    return { id: m.id, name: m.name, title: m.title, description: m.description, kind: m.kind, contentText: content, bytes: Buffer.byteLength(content) };
  });
}
