# ZERO TRUST — Threat model and assurance gates

**Scope:** local identity admission reference and proposed federated enterprise integration. This document is a design and verification contract, not a penetration-test report.

## Assets and trust boundaries

Protected assets include issuer keys, AI Passport claims, revocation epochs, policy state, execution permits and audit evidence. Treat agent inputs, networks and cross-organization requests as untrusted. Trusted host configuration and pinned issuer keys are explicit dependencies, not proof of host integrity.

Preserve organization isolation, Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary. No public fixtures may contain real credentials or biometric data.

## Threat and acceptance matrix

| ID | Threat | Required control | Acceptance criterion | Status |
|---|---|---|---|---|
| T01 | Forged identity | Pinned Ed25519 issuer | Modified signature rejected | Local reference; rerun required |
| T02 | Cross-tenant substitution | Expected organization, subject and audience | Foreign tenant denied | Local reference; rerun required |
| T03 | Capability escalation | Expected capability; separate approval | Identity alone never permits execution | Integration verification required |
| T04 | Expired passport | Bounded validity | Expired credential rejected | Local reference; rerun required |
| T05 | Revocation rollback | Signed monotonic epoch floor | Older epoch and same-epoch mutation denied | Local reference; rerun required |
| T06 | Database replacement | External monotonic trust anchor | Restored stale database cannot restore authority | Open |
| T07 | Replay of execution permit | Resource-bound single-use permit | Duplicate execution denied atomically | Open integration gate |
| T08 | Compromised workload | Workload attestation and isolation | Unattested workload denied | Open |
| T09 | Key compromise | Rotation and emergency revocation | Retired issuer denied after cutover | Open |
| T10 | Network partition | Fail closed at protected boundaries | Missing fresh authority denies protected effect | Open integration gate |
| T11 | Owner STOP bypass | Independent denial enforcement | STOP dominates queued and concurrent approvals | Open integration gate |
| T12 | Audit rewrite | Verifiable evidence and external checkpoint | Tampering detected; protected effect gated on audit | Open integration gate |
| T13 | Transport impersonation | Authenticated workload transport | Wrong peer identity rejected | Open |
| T14 | Direct resource bypass | Resource-side policy enforcement | Direct access without valid permit denied | Open |

## Release gates

1. Reproduce tests at exact commit and record runtime, command and raw results.
2. Validate concurrent admission, replay, tenant isolation, stale state and crash recovery.
3. Integrate Guardian Core, Approval Gateway, Runtime Domain Isolation and Audit Ledger through federated orchestrators; preserve Owner STOP and Architect Veto.
4. Validate external monotonic anchor and key lifecycle independently.
5. Obtain independent security review and operational evidence before production claims.

Residual risk: a compromised trusted host or replacement of local persistence can bypass the laboratory reference. Workload attestation, certificate rotation, live revocation, transport identity and resource-side enforcement are not implemented. Production use is unsupported.

Reference for future control mapping: [NIST SP 800-207](https://doi.org/10.6028/NIST.SP.800-207). No compliance or certification claim.
