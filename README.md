<p align="center"><img src="assets/branding/banner.svg" alt="ZERO TRUST — Identity & Trust Infrastructure" width="100%"/></p>

<h1 align="center">ZERO TRUST</h1>
<p align="center"><strong>Identity &amp; Trust Infrastructure for IMPERIAL Core</strong><br/>Never trust. Always verify.</p>

<p align="center"><a href="ARCHITECTURE.md">Architecture</a> · <a href="THREAT_MODEL.md">Threat model</a> · <a href="SECURITY.md">Security</a> · <a href="evidence/LOCAL_TEST_EVIDENCE.md">Evidence</a> · <a href="ROADMAP.md">Roadmap</a></p>

> **Design principle:** Identity is not authority. A verified agent must never acquire permission to act merely because its identity is valid.

**Release posture:** Local tested reference · Independent QA pending · Not production deployed.

## Executive overview

Autonomous AI systems introduce a distinct trust problem: an agent may have a valid identity and still request an unauthorized action. ZERO TRUST is the identity and trust infrastructure component of IMPERIAL Core, designed to separate identity verification, capability description, policy decisions, execution approval and evidence.

The intended architecture supports independent organizations, federated domain orchestrators and dynamically sized teams of Nano Core Agents. No implicit trust is granted by network location, organizational membership or a successful identity check.

## Architecture at a glance

The following diagram describes the target architecture, not a deployed end-to-end system.

```mermaid
flowchart TD
    A["Architect / Owner"] --> H["HANTER"]
    H --> O["Federated Domain Orchestrators"]
    O --> N["Nano Core Agents"]
    N --> P["AI Passport / Enterprise Skills"]
    P --> Z["ZERO TRUST: identity admission"]
    Z --> G["Guardian Core: policy"]
    G --> AG["Approval Gateway: execution permit"]
    AG --> R["Runtime Domain Isolation / resource enforcement"]
    R --> L["Audit Ledger"]
    S["Owner STOP / Architect Veto"] -. deny precedence .-> G
    S -. deny precedence .-> AG
    C["CYBER HAK"] -. monitoring and response .-> R
```

| Control | Responsibility |
| --- | --- |
| AI Passport | Establish workload identity |
| Enterprise Skills | Describe capabilities; do not grant execution authority |
| ZERO TRUST | Verify signed identity and admission constraints |
| Guardian Core | Evaluate deterministic policy |
| Approval Gateway | Control execution permits |
| Runtime Domain Isolation | Enforce execution boundaries in the target architecture |
| Audit Ledger | Record evidence |
| Owner STOP / Architect Veto | Preserve denial precedence; never grant authority |
| CYBER HAK | Threat detection and response |

Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary remain explicit architectural constraints. Deny by default and fail closed at protected boundaries.

## Implementation and assurance

| Capability | Current evidence |
| --- | --- |
| Signed short-lived AI Passport verification | Local reference implementation |
| Expected organization, audience, subject and capability | Local reference implementation |
| Signed revocation snapshots and monotonic epoch floor | Local reference implementation |
| Persistent rollback protection | Local SQLite reference; trusted host and directory required |
| Workload attestation, live revocation, certificate rotation | Not implemented |
| Transport identity and resource-side enforcement | Not implemented |
| Independent QA and production deployment | Not established |

Historical developer-run evidence dated 2026-11-16 records **26/26 local tests and 11/11 integration tests passing**. These are historical results, not a fresh CI run or independent certification. See [test evidence and limitations](evidence/LOCAL_TEST_EVIDENCE.md).

## Standards orientation

[NIST SP 800-207 — Zero Trust Architecture](https://doi.org/10.6028/NIST.SP.800-207) is a useful external reference for evaluating the target design. This repository does not claim NIST compliance, certification or completed control mapping.

## Quick start

Node.js 22.13+; no external dependencies or paid services. The local run in this iteration used Node.js 24.22.1.

```sh
npm test
```

Use `RevocationFloor.admit(...)` for the local signed identity and revocation reference. The lower-level `verifyIdentity(...)` checks identity only and does not establish authority.

- [Architecture and release gates](ARCHITECTURE.md)
- [Threat model](THREAT_MODEL.md)
- [Security policy](SECURITY.md)
- [Source](src/index.mjs) · [Tests](test/reference.test.mjs) · [Local test evidence](evidence/LOCAL_TEST_EVIDENCE.md)
- [Authorship](AUTHORS.md) · [Roadmap](ROADMAP.md)

## Limitations

Workload attestation, certificate rotation, live revocation, transport identity and resource-side enforcement are not implemented.

## Related components

[ZERO TRUST](https://github.com/oromaskevic23-cmd/ZERO-TRUST) · [GUARDIAN CORE](https://github.com/oromaskevic23-cmd/GUARDIAN-CORE) · [APPROVAL GATEWAY](https://github.com/oromaskevic23-cmd/APPROVAL-GATEWAY) · [AUDIT LEDGER](https://github.com/oromaskevic23-cmd/AUDIT-LEDGER) · [CYBER HAK](https://github.com/oromaskevic23-cmd/CYBER-HAK-Public)

## Founder and authorship

<p align="center"><img src="https://raw.githubusercontent.com/oromaskevic23-cmd/oromaskevic23-cmd/main/assets/alexander-romaskevich-portrait-20261110.jpg" alt="Alexander Romaskevich" width="160"/></p>

**Alexander Nikolaevich Romaskevich (RomaskevicH)** — Founder • Owner • CEO, IMPERIAL Core. Architect / Final Architectural Decision Authority.

Public source visibility is not a license grant. See [LICENSE](LICENSE).

**Architecture Before Implementation. Evidence Before Trust.**

## Local rollback protection

[RevocationFloor](src/revocation-floor.mjs) verifies signed revocation snapshots and persists the latest accepted epoch and content per organization. Stale snapshots, authority substitution and changed revocation contents at the same epoch fail closed. A verified identity is still not permission to execute an action. Key rotation, live issuer integration and resource-side authorization are not implemented.

SQLite files are created with owner-only POSIX permissions; existing files with broader permissions and symlinks are rejected on POSIX. Use a trusted directory and protect the database against replacement. Windows ACL enforcement is not implemented or tested. Replacing the database can erase the stored floor.

## Security hardening v0.2

[Implementation](src/revocation.mjs) · [Tests](test/revocation.test.mjs) · [Evidence and limitations](docs/HARDENING_V0_2.md).

## Security composition v0.3

Combined passport and signed revocation admission. Expected scope, pinned keys and monotonic epoch floor must come from a trusted host; no live issuer or revocation service is deployed.

[Implementation](src/admission.mjs) · [Tests](test/admission.test.mjs) · [Scope and evidence](docs/COMPOSITION_V0_3.md).

## Official IMPERIAL Core links

[Official IMPERIAL Core website](https://oromaskevic23-cmd.github.io/oromaskevic23-cmd/imperial-core-preview/) · [Founder on GitHub](https://github.com/oromaskevic23-cmd) · [IMPERIAL Core on Hugging Face](https://huggingface.co/IMPERIAL-Core)
