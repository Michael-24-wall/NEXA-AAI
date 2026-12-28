# NEXA AAI — Target Architecture and Phased Roadmap

Status: **target architecture / roadmap**, agreed direction for upcoming work. This document describes where NEXA is going. It is not a claim that the current local prototype already delivers enterprise integrations, autonomous response or a production PQC migration platform.

Date: 2026-12-26

## Direction locked

- **Autonomy: Adaptive** — NEXA investigates and responds automatically only when risk, evidence and permissions allow; high-impact actions require human approval.
- **Cryptography: Quantum-focused** — build for post-quantum cryptographic readiness, discovery, assessment and migration, not only conventional encryption monitoring.
- **Deployment: All** — design cloud, on-premises, hybrid and air-gapped models from the beginning.
- **Organisational intelligence: isolated by default** — each organisation owns its own NEXA brain; only explicitly approved, privacy-preserving threat intelligence is shared between organisations.

NEXA is an **adaptive, post-quantum-ready cybersecurity intelligence and defence platform**.

Central principle:

> **One intelligence core. Multiple specialised cyber-defence capabilities. One governed security fabric.**

NEXA should integrate with an organisation's existing security infrastructure rather than replace its SIEM, endpoint protection, identity provider or network controls.

---

## 1. Architecture — six connected layers

All layers share one intelligence core and one evidence model. They are not six disconnected AI products.

```text
NEXA COMMAND
Unified Cyber Intelligence
Investigation · Risk · Decisions · Response · Governance

  Threat Intelligence        Agentic Defence          Quantum Security
  Detection & Response       Infrastructure Defence   Vulnerability Intelligence

SHARED CYBER DATA FABRIC
Collectors · Normalisation · Event stream · Asset graph · Evidence store · Context engine

ENTERPRISE CONNECTIVITY
SIEM · EDR/XDR · IAM · Firewalls · Cloud · Networks · Source code · Databases · AI agents
```

### Layer 1 — Enterprise connectivity

NEXA plugs into existing organisations through authorised integrations:

- SIEM platforms and central log systems.
- Endpoint detection and response systems.
- Active Directory, Entra ID and other identity providers.
- Firewalls, routers, VPNs and network monitoring.
- AWS, Azure, Google Cloud and private cloud environments.
- GitHub, GitLab, CI/CD pipelines and software repositories.
- Databases, certificate authorities, key-management systems and HSMs.
- Enterprise AI agents, their tools, APIs and audit logs.

**Read before write:** NEXA should initially read and analyse data without taking control of connected systems. Write access and response permissions must be separately granted, scoped and auditable.

### Layer 2 — Shared cyber data fabric

The fabric lets NEXA connect related events instead of showing isolated alerts. Example: an unusual employee login, an identity-provider abnormal-session signal, an endpoint detection, an unexpected AI-agent tool request and a cloud data-access audit event can become one investigation when evidence supports a relationship.

| Component | Responsibility |
| --- | --- |
| Collectors | Gather authorised telemetry |
| Normaliser | Convert different formats into a common schema |
| Event stream | Process incoming security events |
| Asset graph | Connect users, devices, systems, applications and services |
| Evidence store | Preserve original events and supporting evidence |
| Context engine | Establish relationships and investigation context |

Every finding must retain its source, timestamp, confidence, affected assets and supporting evidence.

### Layer 3 — Specialised defence engines

| Engine | Purpose |
| --- | --- |
| **A. Threat detection and intelligence** | Detect unusual behaviour, correlate events, connect findings to recognised threat intelligence, support MITRE ATT&CK mapping and evidence-based investigation. |
| **B. AI Agent Security** | Defend against malicious or compromised AI agents: prompt injection, tool abuse, excessive permissions, memory poisoning, data exfiltration and unsafe agent-to-agent interactions; identify AI-assisted attack patterns. |
| **C. Quantum Cryptographic Intelligence** | Discover cryptographic assets, identify quantum-vulnerable algorithms, assess long-lived sensitive data, monitor certificates/dependencies and manage post-quantum migration. |
| **D. Infrastructure and identity defence** | Monitor endpoint, network, cloud and identity behaviour; detect abnormal access, privilege misuse, suspicious sessions and infrastructure changes. |
| **E. Vulnerability and supply-chain intelligence** | Assess source code, APIs, dependencies, exposed services, configurations and supply chains; prioritise by exploitability, exposure, asset criticality and evidence. |
| **F. Digital forensics and incident response** | Build investigation timelines, preserve evidence, reconstruct incidents, recommend containment and track recovery. |

---

## 2. Quantum cryptographic architecture — PQC-IE

Quantum cryptographic intelligence is its own subsystem, not a checkbox inside vulnerability scanning.

### Post-Quantum Cryptographic Intelligence Engine (PQC-IE)

1. **Cryptographic discovery** — find where encryption, signatures, certificates, key exchange and cryptographic libraries are used.
2. **Cryptographic inventory** — map algorithms, key types, certificates, protocols, software versions, hardware dependencies and system owners. **Never collect private key material.**
3. **Quantum risk assessment** — identify public-key systems exposed to future cryptographically relevant quantum computers; prioritise long-lived confidential data and harvest-now-decrypt-later exposure.
4. **PQC standards intelligence** — assess readiness for standardised post-quantum algorithms and compatible implementations.
5. **Cryptographic agility** — identify hardcoded algorithms and systems that cannot easily change cryptographic mechanisms.
6. **Migration planning** — recommend phased upgrades, interoperability tests, rollback plans and evidence-based validation.

Baseline standards:

| Standard | Function |
| --- | --- |
| FIPS 203 — ML-KEM | Post-quantum key establishment |
| FIPS 204 — ML-DSA | Post-quantum digital signatures |
| FIPS 205 — SLH-DSA | Hash-based digital signatures |

These are established NIST standards; NEXA does not invent new algorithms. Hybrid deployment should be supported where appropriate, with compatibility and performance testing. NEXA must not automatically replace an organisation's cryptography.

Crypto agility — changing algorithms and cryptographic components without rewriting applications — is a core requirement. NIST migration guidance identifies inventory, risk prioritisation and migration tooling as important capabilities. Reference: [NIST NCCoE migration guidance](https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/).

---

## 3. Adaptive autonomy — governed, not unlimited

Adaptive autonomy is risk-aware, evidence-aware and permission-aware.

| Level | NEXA behaviour | Example |
| --- | --- | --- |
| 0 — Observe | Collect and monitor | Watch endpoint events |
| 1 — Analyse | Investigate and correlate | Connect suspicious login and endpoint activity |
| 2 — Recommend | Suggest a response | Recommend revoking a session |
| 3 — Controlled action | Execute pre-approved reversible actions | Isolate a test endpoint under an approved policy |
| 4 — Restricted critical action | Require human approval | Disable production accounts or change critical network controls |

The autonomy engine evaluates:

- Evidence confidence and verification.
- Severity and potential impact.
- Asset criticality.
- User and system permissions.
- Reversibility of the action.
- Organisational policy.
- Risk of interrupting essential services.

Every action must have an audit trail, an accountable identity, an explanation and a recovery path.

**NEXA must never confuse a confident prediction with verified evidence.**

---

## 4. Deployment: cloud, on-premises, hybrid and air-gapped

"All" is a design requirement, not four separate products.

```text
NEXA central management plane
Policy management · Organisation configuration · Analytics · Administration · Updates

  Cloud            On-premises             Hybrid                     Air-gapped
  Managed and      Customer-controlled     Local processing with      Isolated operation with
  elastic          infrastructure          controlled coordination    controlled offline updates

Local NEXA deployment node
Collectors · Detection · Policy engine · Evidence storage · Local intelligence · Response controls
```

- Every deployment uses the same core contracts and security model.
- Air-gapped installations must not depend on a cloud connection for core defence operations.
- Government and sensitive-enterprise deployments require tenant isolation, data residency, local key control, role-based access, signed updates and verifiable audit records from the start.
- Each organisation has its own isolated NEXA brain; sharing is limited to explicitly approved, privacy-preserving threat intelligence.

---

## 5. Recommended implementation foundation

Avoid dozens of microservices at the start. Build a modular core that can be separated as scale demands.

| Area | Recommended foundation |
| --- | --- |
| Core intelligence and APIs | Python, FastAPI (target platform; current prototype is Node.js/TypeScript for the local demonstrator) |
| High-performance collectors | Go or Rust |
| Frontend | React + TypeScript |
| Relational data | PostgreSQL |
| Event processing | Redpanda or Kafka |
| Evidence and artefacts | S3-compatible object storage |
| Search | OpenSearch |
| Asset relationships | PostgreSQL initially; graph database when justified |
| Deployment | Docker; Kubernetes for larger deployments |
| Policy and permissions | Dedicated policy engine with least-privilege controls |

The reasoning core combines deterministic rules, structured evidence correlation and risk models, with optional language-model interpretation. **A language model is never the authority for whether an event is real or whether a critical action is permitted.**

---

## 6. Build sequence

Do not build all engines simultaneously. Build the foundation first.

1. **Phase 1 — NEXA Cyber Core**
   Common event schema, asset graph, evidence store, organisation/tenant model, permissions, audit trail and integration framework.
   *Exit condition:* ingest real authorised data from multiple sources and correlate it into evidence-backed investigations.
2. **Phase 2 — Threat Detection and Agentic Defence**
   Behavioural detection, identity correlation, AI-agent activity monitoring, tool-permission analysis and a controlled defensive simulation environment.
   *Exit condition:* detect and explain controlled attack simulations without fabricated findings.
3. **Phase 3 — Quantum Cryptographic Intelligence**
   Cryptographic discovery, inventory, dependency mapping, quantum-risk prioritisation and migration-readiness assessments.
   *Exit condition:* verifiable cryptographic inventory and prioritised migration plan.
4. **Phase 4 — Infrastructure and Vulnerability Defence**
   Integrate endpoint, network, cloud, code and supply-chain signals.
   *Exit condition:* multiple attack surfaces investigated together.
5. **Phase 5 — Adaptive Response**
   Risk-based response policies, approvals, reversible actions and recovery workflows.
   *Exit condition:* autonomous actions are demonstrably constrained, logged and tested.
6. **Phase 6 — Enterprise Deployment**
   Validate cloud, on-premises, hybrid and isolated installations, including upgrade, backup, disaster recovery and tenant isolation.
   *Exit condition:* organisations deploy NEXA without surrendering control of infrastructure or sensitive data.

---

## 7. What makes NEXA different

NEXA's value is understanding relationships between an organisation's infrastructure, identities, software and vulnerabilities, cryptographic dependencies, AI agents and permissions, the threats targeting those systems, and the defensive actions available.

One event may appear harmless on its own. NEXA should explain when several events form a larger threat, why, what evidence supports it and which response is appropriate.

---

## 8. Foundational decisions to preserve

1. **NEXA's core must work without an external LLM.** Models may assist interpretation; detection, policy, evidence and response remain under NEXA's control.
2. **Every engine uses the same asset, event and evidence model.** No isolated intelligence silos.
3. **Every deployment preserves the same security guarantees.** Cloud, on-premises, hybrid and air-gapped must not become different products with different trust models.
4. **Organisations control their own intelligence by default.** Cross-organisation sharing is explicit, approved and privacy-preserving.

---

## 9. Current prototype vs target — honest implementation map

The current repository is a local React/TypeScript + Node.js single-user demonstrator with deterministic engines and optional Groq interpretation for website evidence. It is not yet an enterprise platform.

| Target element | Current status |
| --- | --- |
| Unified intelligence core and grounded seven-stage traces | Working locally for the existing workspaces |
| Existing-code analysis, network review, forensics, threat intel, website lab, incident reports, research, memory/learning, browser voice | Working local prototype capabilities (tested) |
| Quantum Cryptographic Intelligence (PQC-IE) | **Local first slice implemented:** deterministic inventory/risk/migration assessment from supplied inventory JSON or samples in `server/engine/quantum.mjs`, API `/api/quantum/assess`, workspace `/quantum-security`; no live discovery connectors, no private-key collection and no automatic crypto changes |
| Adaptive autonomy levels 0–4 | **Local first slice implemented:** deterministic policy evaluator in `server/engine/autonomy.mjs`, API `/api/autonomy/evaluate`, workspace `/autonomy`; explains allow / recommend / controlled-action / approval requirements and returns audit-ready records; no live response connectors or action execution |
| Enterprise connectivity (SIEM, EDR/XDR, IAM, cloud, CI/CD, CA/KMS/HSM) | Planned — interfaces and local demonstrator only, no live integrations |
| Shared cyber data fabric (event schema, stream, asset graph) | Planned for Phase 1; current prototype uses local JSON session/evidence storage |
| AI-agent security, infrastructure defence, enterprise vuln/supply chain | Planned or partially represented in the local prototype's existing modules |
| Cloud / on-prem / hybrid / air-gapped deployment | Planned; current prototype runs as a local Node process with local JSON storage |
| Isolated per-organisation brains and approved TI sharing | Planned; current local prototype is a single workspace with session-scoped context, not multi-tenant |

See `docs/NEXA_POST_IMPLEMENTATION_VERIFICATION.md` for what has been verified, and the repository tests for executable evidence of implemented behaviour.
