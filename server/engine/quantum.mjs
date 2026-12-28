import { uid, nowIso, clamp, sortFindings } from './util.mjs';

export const PQC_STANDARDS = [
  {
    id: 'FIPS 203',
    algorithm: 'ML-KEM',
    name: 'Module-Lattice-Based Key-Encapsulation Mechanism',
    function: 'Post-quantum key establishment',
    url: 'https://csrc.nist.gov/pubs/fips/203/final',
  },
  {
    id: 'FIPS 204',
    algorithm: 'ML-DSA',
    name: 'Module-Lattice-Based Digital Signature Algorithm',
    function: 'Post-quantum digital signatures',
    url: 'https://csrc.nist.gov/pubs/fips/204/final',
  },
  {
    id: 'FIPS 205',
    algorithm: 'SLH-DSA',
    name: 'Stateless Hash-Based Digital Signature Algorithm',
    function: 'Hash-based post-quantum digital signatures',
    url: 'https://csrc.nist.gov/pubs/fips/205/final',
  },
];

export const QUANTUM_ENGINE_INFO = {
  name: 'NEXA PQC intelligence engine (PQC-IE local slice)',
  kind: 'Deterministic cryptographic inventory and migration assessment',
  description:
    'Assesses a supplied cryptographic inventory: classifies declared algorithms, identifies quantum-vulnerable public-key systems and harvest-now-decrypt-later exposure, flags weak crypto-agility and produces a phased, evidence-linked migration plan aligned to FIPS 203/204/205.',
  limitations: [
    'Assessment is based only on the supplied inventory. No live discovery, certificate/CA, HSM, endpoint or cloud connectors are used in this local slice.',
    'Algorithm families are classified from declared names. Actual library configuration, key sizes, protocol negotiation and implementation correctness must be validated with authorised discovery and testing.',
    'No private key material is requested, collected or stored. Inventories containing private-key fields or PEM private-key blocks are rejected.',
    'NEXA does not replace or rotate cryptography automatically. Every migration step requires asset-owner approval, interoperability/performance testing and a rollback plan.',
    'Quantum timelines are uncertain. Findings are directional risk indicators, not predictions of when a cryptographically relevant quantum computer will exist.',
  ],
};

const CATEGORIES = new Set(['tls', 'certificate', 'key-exchange', 'signature', 'data-at-rest', 'application', 'database', 'storage', 'other']);
const SENSITIVITY = new Set(['low', 'moderate', 'high', 'critical']);
const EXPOSURE = new Set(['internet', 'partner', 'internal', 'isolated', 'unknown']);
const AGILITY = new Set(['configurable', 'moderate', 'hardcoded', 'unknown']);
const MAX_ASSETS = 200;
const FORBIDDEN_FIELD = /(?:^|[-_\s])(private[-_\s]?key|secret[-_\s]?key|key[-_\s]?material|passphrase|pfx|p12|jks|keystore)(?:$|[-_\s])|privatekey|secretkey/i;
const PEM_PRIVATE_KEY = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i;

function badRequest(message) {
  return Object.assign(new Error(message), { status: 400 });
}

function clean(value, max = 160) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, max);
}

function assertNoSecretMaterial(value, depth = 0) {
  if (depth > 8) throw badRequest('Inventory nesting is too deep.');
  if (typeof value === 'string') {
    if (PEM_PRIVATE_KEY.test(value)) throw badRequest('Inventory must not contain private key material. Remove PEM private-key blocks before assessment.');
    return;
  }
  if (!value || typeof value !== 'object') return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoSecretMaterial(item, depth + 1);
    return;
  }
  for (const [key, val] of Object.entries(value)) {
    if (FORBIDDEN_FIELD.test(key)) throw badRequest('Inventory must not contain private key material or secret fields. Remove them before assessment.');
    assertNoSecretMaterial(val, depth + 1);
  }
}

function enumValue(value, allowed, fallback, label, index) {
  const raw = value === undefined || value === null || value === '' ? fallback : clean(value, 40).toLowerCase();
  if (!allowed.has(raw)) throw badRequest(`Asset ${index + 1}: ${label} must be one of: ${[...allowed].join(', ')}.`);
  return raw;
}

export function validateQuantumInventory(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) throw badRequest('Inventory must be a JSON object with an "assets" array.');
  assertNoSecretMaterial(raw);
  if (!Array.isArray(raw.assets) || raw.assets.length === 0) throw badRequest('Inventory must include at least one asset.');
  if (raw.assets.length > MAX_ASSETS) throw badRequest(`Inventory exceeds the ${MAX_ASSETS}-asset limit for this local assessment.`);
  const organisation = clean(raw.organization, 120) || 'Unspecified organisation';
  const inventoryVersion = clean(raw.inventoryVersion, 40) || 'not supplied';
  const seenIds = new Set();
  const assets = raw.assets.map((item, i) => {
    if (!item || typeof item !== 'object' || Array.isArray(item)) throw badRequest(`Asset ${i + 1} must be an object.`);
    const title = clean(item.asset ?? item.name, 160);
    const algorithm = clean(item.algorithm, 100);
    if (!title) throw badRequest(`Asset ${i + 1}: "asset" name is required.`);
    if (!algorithm) throw badRequest(`Asset ${i + 1}: "algorithm" is required.`);
    let id = clean(item.id, 80) || `asset-${i + 1}`;
    if (seenIds.has(id)) id = `${id}-${i + 1}`;
    seenIds.add(id);
    const retentionRaw = item.retentionYears === undefined || item.retentionYears === null || item.retentionYears === '' ? 0 : Number(item.retentionYears);
    if (!Number.isFinite(retentionRaw) || retentionRaw < 0 || retentionRaw > 100) throw badRequest(`Asset ${i + 1}: retentionYears must be a number between 0 and 100.`);
    return {
      id,
      asset: title,
      category: enumValue(item.category, CATEGORIES, 'other', 'category', i),
      algorithm,
      usage: clean(item.usage, 80) || 'unspecified',
      protocol: clean(item.protocol, 80) || null,
      library: clean(item.library, 100) || null,
      version: clean(item.version, 40) || null,
      environment: clean(item.environment, 60) || 'unspecified',
      owner: clean(item.owner, 80) || 'unassigned',
      exposure: enumValue(item.exposure, EXPOSURE, 'unknown', 'exposure', i),
      dataSensitivity: enumValue(item.dataSensitivity, SENSITIVITY, 'moderate', 'dataSensitivity', i),
      retentionYears: Math.round(retentionRaw * 10) / 10,
      agility: enumValue(item.agility, AGILITY, 'unknown', 'agility', i),
      keysManagedBy: clean(item.keysManagedBy, 80) || null,
    };
  });
  return { organization: organisation, inventoryVersion, assets };
}

function kind(overrides) {
  return {
    key: 'unknown',
    label: 'Unrecognised algorithm',
    quantumStatus: 'unknown',
    pqcStandard: null,
    recommendation: 'Confirm the exact algorithm, key size and implementation with the asset owner, then re-assess.',
    ...overrides,
  };
}

export function classifyAlgorithm(rawAlgorithm) {
  const upper = String(rawAlgorithm || '').toUpperCase().replace(/\s+/g, ' ').trim();
  const a = upper.replace(/[_]/g, '-');
  if (!a) return kind({});

  const mlKem = /ML-?KEM/.test(a);
  const mlDsa = /ML-?DSA/.test(a);
  const slhDsa = /SLH-?DSA/.test(a);
  const classicalKex = /X25519|X448|ECDH|ECDHE|SECP|P-?256|P-?384|P-?521|^DH|DIFFIE/.test(a);
  const classicalSig = /ECDSA|ED25519|ED448|\bRSA\b|RSA-?\d/.test(a);

  if (mlKem && (classicalKex || classicalSig)) {
    return kind({
      key: 'hybrid-kem',
      label: 'Hybrid post-quantum key establishment',
      quantumStatus: 'hybrid-ready',
      pqcStandard: 'FIPS 203 — ML-KEM (hybrid)',
      recommendation: 'Hybrid KEM retains a classical component for compatibility; continue interoperability and performance testing and plan removal of the classical-only fallback.',
    });
  }
  if ((mlDsa || slhDsa) && classicalSig) {
    return kind({
      key: 'hybrid-signature',
      label: 'Hybrid post-quantum signature',
      quantumStatus: 'hybrid-ready',
      pqcStandard: mlDsa ? 'FIPS 204 — ML-DSA (hybrid)' : 'FIPS 205 — SLH-DSA (hybrid)',
      recommendation: 'Hybrid signature is a transition option; validate verifier support and certificate/HSM lifecycle before retiring classical verification.',
    });
  }
  if (mlKem) {
    return kind({
      key: 'pqc-kem',
      label: 'ML-KEM (FIPS 203)',
      quantumStatus: 'pqc-ready',
      pqcStandard: 'FIPS 203 — ML-KEM',
      recommendation: 'Maintain FIPS-validated implementation and parameter-set discipline; monitor library updates and test interoperability.',
    });
  }
  if (mlDsa) {
    return kind({
      key: 'pqc-signature',
      label: 'ML-DSA (FIPS 204)',
      quantumStatus: 'pqc-ready',
      pqcStandard: 'FIPS 204 — ML-DSA',
      recommendation: 'Maintain FIPS-validated implementation and certificate/protocol support; verify signature size and performance constraints.',
    });
  }
  if (slhDsa) {
    return kind({
      key: 'pqc-signature',
      label: 'SLH-DSA (FIPS 205)',
      quantumStatus: 'pqc-ready',
      pqcStandard: 'FIPS 205 — SLH-DSA',
      recommendation: 'Maintain FIPS-validated implementation; account for larger signatures and slower signing/verification in protocol design.',
    });
  }
  if (/KYBER|DILITHIUM|SPHINCS|FALCON/.test(a)) {
    return kind({
      key: 'pre-standard-pqc',
      label: 'Pre-standard or non-FIPS PQC label',
      quantumStatus: 'pre-standard',
      pqcStandard: null,
      recommendation: 'Replace pre-standard algorithm names with FIPS 203 ML-KEM, FIPS 204 ML-DSA or FIPS 205 SLH-DSA validated implementations; confirm vendor conformance.',
    });
  }
  if (/^(?:RS|PS)(?:256|384|512)$/.test(a) || /RSA/.test(a)) {
    return kind({
      key: 'rsa',
      label: /^(?:RS|PS)/.test(a) ? `RSA-based JWT signature (${a})` : 'RSA (classical public key)',
      quantumStatus: 'quantum-vulnerable',
      recommendation: 'Plan migration: ML-KEM (FIPS 203) for key establishment or ML-DSA/SLH-DSA (FIPS 204/205) for signatures, starting with an authorised hybrid pilot.',
    });
  }
  if (/^ES(?:256|384|512)$/.test(a) || /ECDSA|ECDH|ED25519|ED448|\bECC\b|ELGAMAL|X25519|X448|SECP|P-?256|P-?384|P-?521/.test(a)) {
    return kind({
      key: /ED25519|ED448|ECDSA/.test(a) ? 'classical-signature' : 'ecc',
      label: 'Elliptic-curve / EdDSA public key',
      quantumStatus: 'quantum-vulnerable',
      recommendation: 'Plan migration to ML-KEM (FIPS 203) or ML-DSA/SLH-DSA (FIPS 204/205), using hybrid modes during transition where appropriate.',
    });
  }
  if (/^DSA\b|^DH\b|DIFFIE|HELLMAN|MODP/.test(a)) {
    return kind({
      key: /^DSA/.test(a) ? 'classical-signature' : 'classical-dh',
      label: /^DSA/.test(a) ? 'DSA (classical public key)' : 'Finite-field Diffie-Hellman',
      quantumStatus: 'quantum-vulnerable',
      recommendation: 'Retire finite-field/classical key agreement in favour of ML-KEM (FIPS 203), with a hybrid transition where protocol support allows.',
    });
  }
  if (/AES-?256|AES256|CHACHA20/.test(a)) {
    return kind({
      key: 'symmetric-strong',
      label: 'Strong symmetric cryptography',
      quantumStatus: 'quantum-resistant',
      recommendation: 'Retain AES-256 or ChaCha20-Poly1305; track key-management agility and library versions.',
    });
  }
  if (/AES-?192|AES192/.test(a)) {
    return kind({
      key: 'symmetric-margin',
      label: 'AES-192',
      quantumStatus: 'conditionally-resistant',
      recommendation: 'Consider moving critical long-retention data to AES-256; confirm key-management and library support.',
    });
  }
  if (/AES-?128|AES128/.test(a)) {
    return kind({
      key: 'symmetric-margin',
      label: 'AES-128 (reduced quantum margin)',
      quantumStatus: 'conditionally-resistant',
      recommendation: 'For long-lived or high-sensitivity data, plan migration to AES-256-GCM or ChaCha20-Poly1305 and verify key-management support.',
    });
  }
  if (/3DES|TRIPLE.?DES|\bRC4\b|\bRC2\b|^DES$|^DES-/.test(a)) {
    return kind({
      key: 'symmetric-deprecated',
      label: 'Deprecated symmetric cipher',
      quantumStatus: 'not-recommended',
      recommendation: 'Retire DES/3DES/RC2/RC4 now; migrate to AES-256-GCM or ChaCha20-Poly1305.',
    });
  }
  if (/SHA-?1|MD5/.test(a)) {
    return kind({
      key: 'hash-deprecated',
      label: 'Deprecated hash function',
      quantumStatus: 'not-recommended',
      recommendation: 'Replace SHA-1/MD5 with SHA-256 or stronger for integrity and SHA-384/SHA-512 or SHA-3 where long-term margin is required; signatures must migrate to PQC schemes.',
    });
  }
  if (/SHA-?(?:256|384|512|3-?256|3-?384|3-?512)|BLAKE2|SHA3/.test(a)) {
    return kind({
      key: 'hash-strong',
      label: 'Strong hash function',
      quantumStatus: 'quantum-resistant',
      recommendation: 'Retain SHA-256 or stronger hashing with the right construction (HMAC/KDF/KDF-bound passwords); note that hashes do not provide signatures.',
    });
  }
  return kind({
    key: 'unknown',
    label: 'Unrecognised algorithm',
    recommendation: 'Algorithm name was not recognised. Confirm the exact mechanism, key size and library with the owner and re-assess.',
  });
}

function isSignatureUse(asset) {
  return asset.category === 'signature' || asset.category === 'certificate' || /\bsign/i.test(asset.usage) || /\bcertificate|token signing|signature/i.test(asset.asset);
}

function isConfidentialityUse(asset) {
  return ['tls', 'key-exchange', 'data-at-rest', 'database', 'storage'].includes(asset.category) || /\b(?:key.?exchange|encrypt|data.?at.?rest|confidential|tls|vpn|storage)\b/i.test(asset.usage);
}

function finding(asset, data) {
  return {
    id: `${data.ruleId}@${asset.id}`,
    ruleId: data.ruleId,
    title: data.title,
    category: data.category,
    severity: data.severity,
    confidence: data.confidence,
    verification: 'ASSESSED FROM INVENTORY',
    assetId: asset.id,
    asset: asset.asset,
    algorithm: asset.algorithm,
    evidenceSummary: data.evidenceSummary,
    evidence: [
      { source: 'supplied inventory', assetId: asset.id, field: 'algorithm', value: asset.algorithm },
      { source: 'supplied inventory', assetId: asset.id, field: 'context', value: `category=${asset.category}; usage=${asset.usage}; exposure=${asset.exposure}; sensitivity=${asset.dataSensitivity}; retentionYears=${asset.retentionYears}; agility=${asset.agility}` },
    ],
    explanation: data.explanation,
    impact: data.impact,
    remediation: data.remediation,
    references: data.references || [],
    findingType: 'quantum-inventory',
  };
}

const STD_KEM = ['FIPS 203 — ML-KEM'];
const STD_SIG = ['FIPS 204 — ML-DSA', 'FIPS 205 — SLH-DSA'];
const STD_MIGRATION = ['NIST NCCoE migration to post-quantum cryptography: https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/'];

function retentionLabel(asset) {
  return asset.retentionYears > 0 ? `${asset.retentionYears} year(s)` : 'not stated';
}

function assessAsset(asset) {
  const analysis = classifyAlgorithm(asset.algorithm);
  const findings = [];
  const signatureUse = isSignatureUse(asset);
  const confidentialityUse = isConfidentialityUse(asset);
  const sensitive = asset.dataSensitivity === 'high' || asset.dataSensitivity === 'critical';
  const longLived = asset.retentionYears >= 10;
  const hndlRisk = analysis.quantumStatus === 'quantum-vulnerable' && confidentialityUse && (sensitive || longLived);

  if (hndlRisk) {
    const severity = asset.exposure === 'internet' && asset.dataSensitivity === 'critical' ? 'critical' : 'high';
    findings.push(
      finding(asset, {
        ruleId: 'PQC-HNDL-EXPOSURE',
        title: `Harvest-now-decrypt-later exposure: ${asset.algorithm} protects long-lived ${asset.dataSensitivity}-sensitivity data`,
        category: 'Quantum risk — harvest-now-decrypt-later',
        severity,
        confidence: 0.86,
        evidenceSummary: `${asset.asset} declares ${asset.algorithm} (${asset.category}, ${asset.usage}) with ${asset.exposure} exposure, ${asset.dataSensitivity} data sensitivity and ${retentionLabel(asset)} retention.`,
        explanation:
          'Public-key key establishment or encryption based on RSA, ECC or finite-field Diffie-Hellman is vulnerable to Shor\'s algorithm on a future cryptographically relevant quantum computer. Encrypted traffic or stored data captured now could later be decrypted if it must remain confidential for many years.',
        impact: `Long-lived ${asset.dataSensitivity}-sensitivity data protected by this asset may have harvest-now-decrypt-later exposure.`,
        remediation: `Prioritise this asset for an authorised hybrid PQC pilot: ML-KEM (FIPS 203) combined with the existing key exchange, then migrate to a PQC-preferred mode after interoperability and performance validation. Keep a tested rollback path; no automatic change is made.`,
        references: [...STD_KEM, ...STD_MIGRATION],
      }),
    );
  } else if (analysis.quantumStatus === 'quantum-vulnerable') {
    findings.push(
      finding(asset, {
        ruleId: signatureUse ? 'PQC-SIGNATURE-VULNERABLE' : 'PQC-SHOR-VULNERABLE',
        title: signatureUse
          ? `Quantum-vulnerable signature algorithm: ${asset.algorithm}`
          : `Quantum-vulnerable public-key cryptography: ${asset.algorithm}`,
        category: signatureUse ? 'Quantum risk — signatures' : 'Quantum risk — Shor',
        severity: 'high',
        confidence: 0.9,
        evidenceSummary: `${asset.asset} declares ${asset.algorithm} for ${asset.usage} (${asset.category}, ${asset.environment}, ${asset.exposure} exposure, agility ${asset.agility}).`,
        explanation: signatureUse
          ? 'RSA, ECDSA, EdDSA and DSA signatures rely on the hardness of factoring or discrete logarithms, which Shor\'s algorithm would break on a sufficiently large quantum computer. Signatures are not retroactively decrypted, but future forgery and trust-anchor risk must be planned for.'
          : 'RSA, ECC and finite-field key exchange depend on integer factorisation or discrete logarithms, which Shor\'s algorithm would break on a sufficiently large quantum computer.',
        impact: signatureUse
          ? 'Digital signatures, tokens or certificates using this algorithm would no longer provide trustworthy authentication or integrity once a cryptographically relevant quantum computer exists.'
          : 'Key exchange or public-key protection could be broken by a future quantum computer; assess whether any long-lived sensitive data is also affected.',
        remediation: signatureUse
          ? 'Plan migration to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). Pilot dual/hybrid signing where verifier support allows, validate CA, token, HSM and client compatibility, then retire the classical-only trust path with rollback plans.'
          : 'Plan migration to ML-KEM (FIPS 203) using a hybrid transition where protocol support allows. Validate performance, interoperability and key-management/HSM support before cutover.',
        references: signatureUse ? [...STD_SIG, ...STD_MIGRATION] : [...STD_KEM, ...STD_MIGRATION],
      }),
    );
  } else if (analysis.key === 'pre-standard-pqc' || analysis.quantumStatus === 'pre-standard') {
    findings.push(
      finding(asset, {
        ruleId: 'PQC-PRE-STANDARD',
        title: `Pre-standard or non-FIPS PQC label declared: ${asset.algorithm}`,
        category: 'PQC standards alignment',
        severity: 'medium',
        confidence: 0.88,
        evidenceSummary: `${asset.asset} declares "${asset.algorithm}", which is not one of the FIPS 203/204/205 standard names.`,
        explanation: 'Names such as Kyber, Dilithium, SPHINCS+ or Falcon refer to pre-standard, draft or different schemes. NEXA\'s baseline is FIPS 203 ML-KEM, FIPS 204 ML-DSA and FIPS 205 SLH-DSA.',
        impact: 'The organisation may believe it has standardised PQC while using incompatible or non-validated implementations.',
        remediation: 'Confirm vendor conformance and replace with FIPS-validated ML-KEM, ML-DSA or SLH-DSA implementations; update inventory and interoperability tests.',
        references: [...STD_KEM, ...STD_SIG],
      }),
    );
  } else if (analysis.key === 'symmetric-margin') {
    const isAes192 = /192/.test(analysis.label);
    const needsAttention = isAes192 ? sensitive && asset.retentionYears >= 15 : sensitive || longLived;
    if (needsAttention) {
      findings.push(
        finding(asset, {
          ruleId: 'PQC-SYMMETRIC-MARGIN',
          title: `Reduced symmetric quantum margin: ${asset.algorithm}${sensitive || longLived ? ' protects high-value or long-lived data' : ''}`,
          category: 'Quantum risk — symmetric margin',
          severity: isAes192 ? 'low' : sensitive || longLived ? 'medium' : 'low',
          confidence: 0.78,
          evidenceSummary: `${asset.asset} declares ${asset.algorithm} with ${asset.dataSensitivity} data sensitivity and ${retentionLabel(asset)} retention.`,
          explanation: 'Symmetric cryptography is not broken by Shor\'s algorithm, but Grover\'s algorithm roughly halves the effective key-search security margin. AES-128 leaves a narrow margin for long-lived or high-sensitivity data; AES-192 is stronger but AES-256 is the conservative baseline.',
          impact: 'Reduced long-term confidentiality margin for valuable or long-retained data; this is not an immediate practical break.',
          remediation: 'For long-lived or high-sensitivity data, plan migration to AES-256-GCM or ChaCha20-Poly1305 with authorised key-management changes and performance validation.',
          references: ['FIPS 197 — AES', ...STD_MIGRATION],
        }),
      );
    }
  } else if (analysis.key === 'symmetric-deprecated' || analysis.key === 'hash-deprecated') {
    const isHash = analysis.key === 'hash-deprecated';
    findings.push(
      finding(asset, {
        ruleId: isHash ? 'PQC-DEPRECATED-HASH' : 'PQC-DEPRECATED-CIPHER',
        title: `${isHash ? 'Deprecated hash function' : 'Deprecated symmetric cipher'}: ${asset.algorithm}`,
        category: 'Cryptographic hygiene',
        severity: isHash ? 'medium' : 'high',
        confidence: 0.92,
        evidenceSummary: `${asset.asset} declares ${asset.algorithm} for ${asset.usage}.`,
        explanation: isHash
          ? 'MD5 and SHA-1 are broken for collision resistance and are unsuitable for signatures, integrity or long-term evidence.'
          : 'DES, 3DES, RC2 and RC4 are deprecated and have practical classical weaknesses in addition to long-term quantum concerns.',
        impact: 'Compromise of integrity or confidentiality without waiting for quantum computing.',
        remediation: isHash
          ? 'Replace with SHA-256 or stronger for integrity and SHA-384/SHA-512/SHA-3 where long-term margin is needed. Use dedicated PQC signatures for authenticity.'
          : 'Retire the cipher now; migrate to AES-256-GCM or ChaCha20-Poly1305 with tested key management.',
        references: isHash ? ['FIPS 180-4 — Secure Hash Standard'] : ['FIPS 197 — AES', ...STD_MIGRATION],
      }),
    );
  } else if (analysis.quantumStatus === 'unknown') {
    findings.push(
      finding(asset, {
        ruleId: 'PQC-INVENTORY-UNKNOWN',
        title: `Algorithm requires owner confirmation: ${asset.algorithm}`,
        category: 'Inventory coverage',
        severity: 'low',
        confidence: 0.5,
        evidenceSummary: `${asset.asset} declares "${asset.algorithm}", which could not be mapped to a known classical, symmetric, hash or PQC family.`,
        explanation: 'An inventory entry that cannot be classified may hide a quantum-vulnerable dependency or an incorrectly recorded algorithm.',
        impact: 'Uncertain coverage; the readiness score may be overstated until the algorithm is confirmed.',
        remediation: 'Confirm the exact algorithm, key size, mode and library with the asset owner; update the inventory entry and re-run PQC-IE.',
        references: STD_MIGRATION,
      }),
    );
  }

  if (asset.agility === 'hardcoded') {
    findings.push(
      finding(asset, {
        ruleId: 'PQC-AGILITY-HARDCODED',
        title: `Hardcoded cryptography limits crypto-agility: ${asset.asset}`,
        category: 'Cryptographic agility',
        severity: 'medium',
        confidence: 0.8,
        evidenceSummary: `${asset.asset} is declared with agility "hardcoded" using ${asset.algorithm}${asset.library ? ` (${asset.library}${asset.version ? ` ${asset.version}` : ''})` : ''}.`,
        explanation: 'Hardcoded algorithms, modes or protocol parameters make algorithm replacement slow and risky, which undermines any migration to post-quantum cryptography.',
        impact: 'PQC migration may require application changes and a full release cycle instead of configuration or library updates.',
        remediation: 'Abstract cryptographic providers into configurable, policy-driven components; add inventory/protocol tests and a tested rollback path before migration.',
        references: STD_MIGRATION,
      }),
    );
  }

  const allVulnerable = analysis.quantumStatus === 'quantum-vulnerable';
  const enriched = {
    ...asset,
    algorithmClass: analysis.key,
    algorithmLabel: analysis.label,
    quantumStatus: analysis.quantumStatus,
    pqcStandard: analysis.pqcStandard,
    readiness: analysis.quantumStatus === 'pqc-ready'
      ? 'pqc-ready'
      : analysis.quantumStatus === 'hybrid-ready'
        ? 'hybrid-transition'
        : allVulnerable
          ? hndlRisk ? 'hndl-exposed' : 'quantum-vulnerable'
          : analysis.quantumStatus === 'quantum-resistant'
            ? 'quantum-resistant'
            : analysis.quantumStatus === 'conditionally-resistant'
              ? 'review-margin'
              : analysis.quantumStatus === 'not-recommended'
                ? 'retire-legacy'
                : analysis.quantumStatus === 'pre-standard'
                  ? 'align-standard'
                  : 'needs-confirmation',
    hndlRisk,
    findingIds: findings.map((f) => f.id),
    recommendation: analysis.recommendation,
  };
  return { enriched, findings, analysis };
}

function ratingFor(score) {
  if (score >= 90) return 'Quantum-ready';
  if (score >= 70) return 'Transitioning';
  if (score >= 45) return 'Exposed';
  return 'High exposure';
}

function buildMigrationPlan({ assets, findings }) {
  const byRule = (ruleId) => findings.filter((f) => f.ruleId === ruleId).map((f) => f.assetId);
  const uniq = (arr) => [...new Set(arr)];
  const hndl = [...new Set(byRule('PQC-HNDL-EXPOSURE'))];
  const sig = [...new Set([...byRule('PQC-SIGNATURE-VULNERABLE'), ...byRule('PQC-SHOR-VULNERABLE')].filter((id) => assets.find((a) => a.id === id && isSignatureUse(a))))];
  const other = [...new Set([...byRule('PQC-SHOR-VULNERABLE')].filter((id) => !sig.includes(id)))];
  const preStandard = [...new Set(byRule('PQC-PRE-STANDARD'))];
  const symmetric = [...new Set([...byRule('PQC-SYMMETRIC-MARGIN'), ...byRule('PQC-DEPRECATED-CIPHER'), ...byRule('PQC-DEPRECATED-HASH')])];
  const hardcoded = [...new Set(byRule('PQC-AGILITY-HARDCODED'))];
  const unknown = [...new Set(byRule('PQC-INVENTORY-UNKNOWN'))];
  const phases = [];
  const add = (title, priority, rationale, assetIds, actions, validation, references) => {
    phases.push({
      phase: phases.length + 1,
      title,
      priority,
      rationale,
      assetIds,
      actions,
      validation,
      references,
      ownerApprovalRequired: true,
    });
  };

  add(
    'Validate inventory, ownership and scope',
    'now',
    'Recommendations are only as reliable as the supplied inventory; confirm completeness and accountability before planning cryptographic changes.',
    uniq([...new Set(assets.map((a) => a.id))]).slice(0, 30),
    [
      'Confirm each declared asset, algorithm, key size, protocol, library/version and owner against authorised discovery sources.',
      'Never collect private key material or plaintext secrets; record only metadata and system ownership.',
      `Review the baseline: FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA)${unknown.length ? '; confirm unknown algorithms' : ''}.`,
    ],
    ['Every in-scope asset has a confirmed owner and algorithm; unknowns are resolved or explicitly accepted.'],
    [...STD_KEM, ...STD_SIG],
  );

  if (hndl.length) {
    const list = assets.filter((a) => hndl.includes(a.id));
    add(
      'Protect long-lived confidential data from harvest-now-decrypt-later risk',
      'now',
      `${hndl.length} asset(s) use quantum-vulnerable public-key cryptography to protect high-sensitivity or long-retention data.`,
      hndl,
      [
        `Prioritise ${list.map((a) => `${a.asset} (${a.algorithm}, ${a.dataSensitivity} sensitivity, ${retentionLabel(a)})`).join('; ')}.`,
        'Pilot a hybrid key-establishment mode (for example X25519MLKEM768 or ML-KEM-768 combined with the current key exchange) on a representative, non-critical deployment.',
        'Verify protocol/library/HSM support, latency, interoperability and a tested rollback to the current configuration before wider rollout.',
      ],
      ['Hybrid handshake/pilot validated for interoperability and performance.', 'Rollback procedure exercised; no essential service disruption.', 'Migration evidence recorded per asset.'],
      [...STD_KEM, ...STD_MIGRATION],
    );
  }

  if (sig.length || other.length) {
    const ids = uniq([...sig, ...other]);
    const list = assets.filter((a) => ids.includes(a.id));
    add(
      'Migrate quantum-vulnerable signatures, certificates and remaining public-key systems',
      'next',
      `${ids.length} asset(s) still rely on classical RSA/ECC/DH-style public-key cryptography.`,
      ids,
      [
        `Plan migration for ${list.map((a) => `${a.asset} (${a.algorithm})`).join('; ')}.`,
        isSignatureUse(list[0] || {}) || sig.length
          ? 'Pilot ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) with dual/hybrid signing where verifiers need overlap; validate certificate, CA, token, HSM and client support.'
          : 'Pilot ML-KEM (FIPS 203) for key establishment with hybrid transition.',
        'Define rollback, revocation and trust-anchor transition steps; never replace production cryptography without owner approval.',
      ],
      ['Interoperability matrix with clients, CAs, HSMs and libraries passed.', 'Signature/certificate formats and sizes validated against protocol constraints.', 'Rollback tested.'],
      [...STD_KEM, ...STD_SIG, ...STD_MIGRATION],
    );
  }

  if (symmetric.length) {
    add(
      'Raise symmetric and hash baseline',
      'next',
      `${symmetric.length} asset(s) use a reduced-margin or deprecated symmetric/hash algorithm.`,
      symmetric,
      [
        'Inventory data-retention needs and identify long-lived or high-sensitivity data.',
        'Plan AES-256-GCM or ChaCha20-Poly1305 for symmetric cryptography; SHA-256 or stronger for integrity and SHA-384/SHA-512/SHA-3 for long-term margin.',
        'Update key-management, HSM and backup/restore procedures with performance validation.',
      ],
      ['Re-encryption/migration plan tested on a representative dataset.', 'Backup and recovery validated; data integrity verified.'],
      ['FIPS 197 — AES', 'FIPS 180-4 — Secure Hash Standard', ...STD_MIGRATION],
    );
  }

  if (preStandard.length) {
    add(
      'Align pre-standard PQC labels with FIPS standards',
      'next',
      `${preStandard.length} asset(s) declare pre-standard or non-FIPS PQC algorithm names.`,
      preStandard,
      ['Confirm vendor conformance and map implementations to FIPS 203 ML-KEM, FIPS 204 ML-DSA or FIPS 205 SLH-DSA.', 'Update the inventory and interoperability tests; avoid assuming pre-standard names are equivalent to the final standard.'],
      ['Vendor conformance evidence captured; inventory updated with standard identifiers.'],
      [...STD_KEM, ...STD_SIG],
    );
  }

  if (hardcoded.length || unknown.length) {
    const ids = uniq([...hardcoded, ...unknown]);
    add(
      'Build cryptographic agility and close inventory gaps',
      'later',
      `${hardcoded.length} asset(s) are declared hardcoded and ${unknown.length} asset(s) need algorithm confirmation.`,
      ids,
      [
        'Replace hardcoded algorithms and parameters with configurable, policy-driven cryptographic providers.',
        'Add inventory checks to change-management and CI/CD so algorithms can be discovered and changed safely.',
        unknown.length ? 'Resolve unconfirmed algorithm entries with asset owners and re-assess.' : 'Maintain ownership metadata and library/version tracking.',
      ],
      ['Configuration/policy change tested without application rewrite.', 'Inventory drift check and rollback path documented.'],
      STD_MIGRATION,
    );
  }

  add(
    'Validate migration and re-assess',
    'later',
    'Migration is evidence-driven: confirm each change and re-run PQC-IE on the updated inventory.',
    uniq(assets.map((a) => a.id)).slice(0, 30),
    [
      'Run interoperability, performance and negative tests for each migrated asset.',
      'Update the cryptographic inventory, evidence records and owners; re-run this assessment.',
      'Monitor standards, library advisories and vendor support; residual findings require named owner acceptance.',
    ],
    ['Updated inventory produces fewer or lower-severity findings.', 'Rollback tested and audit evidence retained.'],
    [...STD_KEM, ...STD_SIG, ...STD_MIGRATION],
  );
  return phases;
}

export function assessQuantumInventory({ inventory, organisation } = {}) {
  const parsed = validateQuantumInventory(inventory);
  if (organisation) parsed.organization = clean(organisation, 120) || parsed.organization;
  const createdAt = nowIso();
  const assessed = parsed.assets.map(assessAsset);
  const assets = assessed.map((a) => a.enriched);
  const findings = sortFindings(assessed.flatMap((a) => a.findings));
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) severityCounts[f.severity] = (severityCounts[f.severity] || 0) + 1;
  const weights = { critical: 22, high: 12, medium: 5, low: 2, info: 0 };
  const penalty = findings.reduce((sum, f) => sum + (weights[f.severity] ?? 0), 0);
  const score = clamp(Math.round(100 - penalty), 0, 100);
  const statusCounts = assets.reduce((acc, a) => ({ ...acc, [a.quantumStatus]: (acc[a.quantumStatus] || 0) + 1 }), {});
  const hndlAssets = assets.filter((a) => a.hndlRisk).map((a) => a.id);
  const unknownAssets = assets.filter((a) => a.algorithmClass === 'unknown');
  const summary = {
    totalAssets: assets.length,
    pqcReadyAssets: assets.filter((a) => a.quantumStatus === 'pqc-ready').length,
    hybridReadyAssets: assets.filter((a) => a.quantumStatus === 'hybrid-ready').length,
    quantumVulnerableAssets: assets.filter((a) => a.quantumStatus === 'quantum-vulnerable').length,
    hndlAssets: hndlAssets.length,
    deprecatedAssets: assets.filter((a) => a.quantumStatus === 'not-recommended').length,
    unknownAssets: unknownAssets.length,
    hardcodedAssets: assets.filter((a) => a.agility === 'hardcoded').length,
    findingsCount: findings.length,
    severityCounts,
    statusCounts,
    score,
    rating: ratingFor(score),
  };
  const unknowns = [
    ...unknownAssets.map((a) => ({ assetId: a.id, asset: a.asset, issue: `Declared algorithm "${a.algorithm}" could not be classified.` })),
    ...assets.filter((a) => a.agility === 'unknown').map((a) => ({ assetId: a.id, asset: a.asset, issue: 'Crypto-agility was not stated; confirm whether the algorithm can be changed without rewriting the system.' })),
    ...assets.filter((a) => a.exposure === 'unknown').map((a) => ({ assetId: a.id, asset: a.asset, issue: 'Exposure was not stated; confirm whether the asset is reachable from untrusted networks.' })),
  ];
  return {
    schemaVersion: 'pqc-ie-1',
    assessmentId: uid('pqc'),
    generatedAt: createdAt,
    organisation: parsed.organization,
    inventoryVersion: parsed.inventoryVersion,
    engine: QUANTUM_ENGINE_INFO,
    standards: PQC_STANDARDS,
    scope: {
      source: 'supplied inventory',
      liveDiscovery: false,
      assetsAssessed: assets.length,
      privateKeysCollected: false,
      cryptographyChanged: false,
    },
    summary,
    assets,
    findings,
    migrationPlan: buildMigrationPlan({ assets, findings }),
    unknowns,
    limitations: QUANTUM_ENGINE_INFO.limitations,
    reasoningMode: 'deterministic-pqc-assessment',
    modelConnected: false,
  };
}
