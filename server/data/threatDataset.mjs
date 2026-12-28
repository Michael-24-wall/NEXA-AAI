import crypto from 'node:crypto';

const marker = 'NEXA-AAI synthetic demo marker — not real malware';
const sha256 = crypto.createHash('sha256').update(marker).digest('hex');
const sha1 = crypto.createHash('sha1').update(marker).digest('hex');
const md5 = crypto.createHash('md5').update(marker).digest('hex');

export const THREAT_DATASET_META = {
  id: 'SAMPLE-CAMPAIGN-01',
  name: 'SAMPLE-CAMPAIGN-01 “GoldFox”',
  type: 'Bundled synthetic demonstration dataset',
  synthetic: true,
  disclaimer:
    'This campaign and its indicators were invented for the NEXA prototype. Addresses use IANA documentation ranges (RFC 5737) and domains use the reserved .example TLD (RFC 2606). It is NOT derived from a live threat feed or real telemetry and must not be used for operational blocking decisions.',
  sampleInput: [
    'hxxp://cdn-update-sync[.]example/payload[.]sh',
    '203[.]0[.]113[.]45',
    '198.51.100.23',
    'downloads[.]mail-secure-update.example',
    sha256,
    'CVE-2024-3400',
  ].join('\n'),
  marker,
  syntheticArtifactHashes: { sha256, sha1, md5 },
  sourcesNote: 'Indicator validation, extraction and scoring run locally. No commercial reputation feed or external LLM is connected. Live DNS lookup is optional and only used when explicitly requested.',
};

export const THREAT_INDICATORS = [
  { indicator: 'cdn-update-sync.example', type: 'domain', role: 'command-and-control', label: 'Staging / payload delivery domain', category: 'malware-infrastructure', confidence: 0.78, context: 'Synthetic training indicator used to demonstrate domain enrichment and payload URL correlation.' },
  { indicator: 'mail-secure-update.example', type: 'domain', role: 'initial-access', label: 'Credential phishing landing domain', category: 'phishing', confidence: 0.74, context: 'Synthetic training indicator for a phishing-themed domain used in awareness exercises.' },
  { indicator: '203.0.113.45', type: 'ipv4', role: 'command-and-control', label: 'Synthetic SSH brute-force / payload host', category: 'malware-infrastructure', confidence: 0.72, context: 'Reserved documentation address used in the synthetic scenario; never routable on the public internet.' },
  { indicator: '198.51.100.23', type: 'ipv4', role: 'initial-access', label: 'Synthetic credential-guessing source', category: 'credential-access', confidence: 0.68, context: 'Reserved documentation address representing a source of web login attempts in the synthetic scenario.' },
  { indicator: 'http://cdn-update-sync.example/payload.sh', type: 'url', role: 'payload-delivery', label: 'Synthetic payload download URL', category: 'malware-delivery', confidence: 0.76, context: 'Plain-HTTP URL referenced in the synthetic auth.log sample; downloading and piping to a shell is a common scripted intrusion pattern.' },
  { indicator: sha256, type: 'sha256', role: 'payload', label: 'Synthetic demo hash (cleartext marker digest)', category: 'malware-delivery', confidence: 0.8, context: 'Hash of a public demo marker string. Included so file-hash matching can be exercised safely; it is not a malware sample.' },
];

export const THREAT_RELATIONSHIPS = [
  { from: 'http://cdn-update-sync.example/payload.sh', to: 'cdn-update-sync.example', relation: 'hosted-on', label: 'URL resolves to domain', confidence: 0.9 },
  { from: 'cdn-update-sync.example', to: '203.0.113.45', relation: 'infrastructure-link', label: 'Associated infrastructure (synthetic)', confidence: 0.66 },
  { from: '203.0.113.45', to: '198.51.100.23', relation: 'co-campaign', label: 'Same synthetic campaign', confidence: 0.55 },
  { from: 'mail-secure-update.example', to: '198.51.100.23', relation: 'infrastructure-link', label: 'Phishing infrastructure link (synthetic)', confidence: 0.6 },
];
