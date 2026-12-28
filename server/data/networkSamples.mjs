import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const NET_ROOT = path.join(HERE, 'samples', 'network');

function readDirFiles(dir, prefix = '') {
  const out = [];
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = path.join(dir, entry.name);
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    if (entry.isDirectory()) out.push(...readDirFiles(full, rel));
    else out.push({ name: rel, content: fs.readFileSync(full, 'utf8') });
  }
  return out;
}

const META = [
  {
    id: 'network-vulnerable',
    title: 'Vulnerable flat network configuration',
    subtitle: 'iptables · sshd_config · docker-compose · topology.json',
    description:
      'Synthetic configuration set with a default-ACCEPT firewall, management and database ports open to any source, legacy Telnet/FTP allowed, weak SSH settings, privileged containers, host networking and a flat network with no management zone.',
    expected: 'Expected: multiple high-severity configuration findings',
    group: 'vulnerable',
  },
  {
    id: 'network-hardened',
    title: 'Segmented hardened reference',
    subtitle: 'Default-deny firewall · key-only SSH · least-privilege compose · zoned topology',
    description:
      'Synthetic reference configuration showing default-deny INPUT, restricted management access, key-only SSH, non-privileged containers, interpolated secrets and clearly separated DMZ / app / data / management zones. Useful as a false-positive check.',
    expected: 'Expected: zero findings from the implemented checks',
    group: 'hardened',
  },
];

export function listNetworkSamples() {
  return META.map((m) => ({
    ...m,
    files: readDirFiles(path.join(NET_ROOT, m.id === 'network-vulnerable' ? 'vulnerable' : 'hardened')).map((f) => ({
      ...f,
      bytes: Buffer.byteLength(f.content),
    })),
  }));
}
