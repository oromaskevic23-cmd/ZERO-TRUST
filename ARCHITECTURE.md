# ZERO TRUST — Architecture v0.1

Verifies a signed, short-lived laboratory AI Passport against an explicitly trusted Ed25519 public key, expected organization, audience, subject and capability.

## Architecture contract

Architect / Owner → HANTER → federated domain orchestrators → dynamically sized Nano Core Agents. AI Passport identifies the workload; Enterprise Skills describe capabilities; neither grants execution authority. ZERO TRUST checks identity and resource access, GUARDIAN CORE evaluates deterministic policies, APPROVAL GATEWAY controls execution permits, AUDIT LEDGER records evidence, CYBER HAK detects and responds to threats. ORION is advisory. ProofGraph and independent QA bind claims to evidence. IntentLock binds intent to a target.

Architect Veto Protocol: active veto takes precedence over ordinary approval; a veto denies authority, never grants new authority. Owner Kill Switch remains separate. Real iPhone biometric-gated key enrollment, secure recovery, signed root commands, durable revocation and distributed enforcement require private integration and independent validation. No biometric data, operational secrets or production keys belong here. Preserve Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary. Deny by default; fail closed at protected boundaries.

## Release gates

- Independently reproduce local tests at an exact commit.
- Validate cross-component integration with synthetic identities; exercise stale state, replay, tampering, cross-tenant access and veto precedence.
- Validate persistent transactions, resource-side enforcement, key lifecycle, failure recovery and independent security review.
- Require actual iPhone enrollment and end-to-end Owner authorization before claiming Face ID or production veto.
- Production readiness requires deployment and verified operational evidence; FREE_ONLY until separately authorized.

This repository is an isolated reference, not a deployed service, certification or claim of enterprise production readiness.

## Current boundary

Workload attestation, certificate rotation, live revocation, transport identity and resource-side enforcement are not implemented.

## External monotonic anchor — proposed integration contract

The local revocation floor is not sufficient against database replacement. Integrate the existing IMPERIAL Core external trust anchor rather than creating an independent root authority.

Each checkpoint must bind protocol version, organization, authority generation, epoch and revocation digest using canonical serialization and domain-separated signatures. Require three distinct valid signatures from four explicitly pinned independent anchor identities. Duplicate signers never count. Membership changes require separately authorized governance; an agent cannot change the trust set.

A quorum certificate alone does not prove freshness. Protected admission must obtain a fresh challenge-bound quorum response or deny. Each honest anchor must persist its highest committed checkpoint and refuse conflicting digests at the same epoch or lower epochs. Quorum intersection is two members; safety requires at most one Byzantine member and durable non-equivocation by honest members. A complete consensus and recovery protocol remains necessary; this contract is not such a protocol.

### Acceptance gates

| Scenario | Required outcome |
|---|---|
| Two valid signatures | DENY |
| Duplicate signer or unknown key | DENY |
| Wrong organization or authority generation | DENY |
| Stale or replayed challenge | DENY |
| Same epoch with conflicting digest | DENY |
| Local database restored to older epoch | DENY until verified recovery |
| Anchor unavailable or partitioned | DENY protected admission |
| Owner STOP active | DENY regardless of quorum |
| Valid fresh quorum | Identity admission only; no execution permit |

Resource-side enforcement must independently verify the scoped Approval Gateway permit, current denial state and audit-before-effect requirements. Preserve federated organization isolation, AI Passport, Enterprise Skills, Guardian Core, Audit Ledger, Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary.

**Status: DESIGN ONLY.** No anchor deployment, protocol implementation, integration tests or independent QA is claimed by this section.

## Continuous authorization — proposed resource enforcement contract

Identity admission is not execution authorization. Every protected resource operation requires a fresh, scoped decision from Guardian Core and an Approval Gateway permit. The resource enforcement point must independently validate issuer, organization, workload identity, resource, action, intent digest, expiry, nonce and current revocation/denial state. Enterprise Skills describe capability but cannot grant authority.

The enforcement point must reject missing, malformed, stale or ambiguous state. Owner STOP and Architect Veto dominate ordinary approval. Each organization maintains isolated policy and identity namespaces under its federated orchestrator. No cross-tenant authority is inherited.

### Execution lifecycle

1. Authenticate workload and verify AI Passport.
2. Evaluate current revocation and denial state using the external anchor contract.
3. Evaluate Guardian Core policy and obtain a scoped Approval Gateway permit.
4. Bind permit to exact resource, action and intent; persist audit-before-effect evidence.
5. Atomically consume the permit and enforce the protected effect within the resource's transaction boundary where supported. For external effects, require idempotency and reconciliation; do not claim exactly-once delivery.
6. Recheck authority for subsequent operations and bounded long-running execution checkpoints. On STOP, prevent new effects and initiate authorized cancellation; already committed effects cannot necessarily be reversed.

### Required negative tests

| Case | Expected result |
|---|---|
| Passport revoked after initial admission | Next protected effect denied |
| STOP activated after permit issuance | Uncommitted protected effect denied where atomic fencing is supported |
| Concurrent duplicate permit | At most one local committed effect |
| Resource or intent substituted | Denied |
| Cross-organization permit | Denied |
| Policy or revocation source unavailable | Fail closed |
| Audit persistence unavailable | No protected effect |
| External effect outcome unknown | Reconcile; no blind retry |
| Long-running workload loses authority | Deny subsequent effects; initiate cancellation |

The STOP/effect race requires resource-side fencing and a defined linearization point. A remote check followed by an unguarded write is insufficient. Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary remain mandatory.

**Status: DESIGN ONLY.** No live revocation service, resource enforcement point, transport identity, cancellation integration or independent test result is established by this contract.

## Enterprise workload attestation — proposed contract

Bind each Nano Core Agent AI Passport to an organization-scoped workload identity, ephemeral public key, approved artifact digest and policy version. A trusted verifier must validate challenge-bound evidence against explicitly configured trust roots and reference measurements. Self-reported hashes alone are not attestation. Software-only evidence must not be represented as hardware-backed evidence.

Separate enrollment, evidence verification and authorization. Guardian Core evaluates verified claims; Approval Gateway issues scoped permits; resource enforcement checks current authority. Owner STOP and Architect Veto dominate. ORION remains advisory. No biometric data, production keys or private measurements enter the public repository.

### Key lifecycle and containment

Generate keys within the workload trust boundary; prefer non-exportable keys where supported. Require proof of possession, bounded credential lifetime, authenticated rotation and revocation. Reject retired keys after authorized cutover. On compromise, quarantine the workload, revoke affected authority, preserve audit evidence and require fresh enrollment before recovery. No automatic recovery may override Owner STOP.

| Acceptance case | Required outcome |
|---|---|
| Modified artifact | DENY |
| Replayed evidence or challenge | DENY |
| Untrusted attestation issuer | DENY |
| Wrong tenant or workload binding | DENY |
| Missing proof of key possession | DENY |
| Expired evidence | DENY |
| Retired or revoked key | DENY |
| Verifier unavailable | Fail closed |
| Quarantined workload attempts recovery | DENY until authorized re-enrollment |
| Valid attestation with active STOP | DENY |

Reference architecture: [IETF RFC 9334 — RATS](https://www.rfc-editor.org/rfc/rfc9334.html). Preserve federated orchestration, AI Passport, Enterprise Skills, Guardian Core, Approval Gateway, Audit Ledger, Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary.

**Status: DESIGN ONLY.** No hardware attestation, key rotation implementation, live quarantine service or independent acceptance is claimed. FREE_ONLY remains binding.
