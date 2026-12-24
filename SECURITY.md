# Security policy

## Supported scope

ZERO TRUST is a laboratory reference. Production deployment is unsupported; no security certification or independent assurance is claimed.

## Responsible disclosure

Request a private disclosure channel through the [Founder profile](https://github.com/oromaskevic23-cmd). Do not publish credentials, biometric data, production logs, exploit payloads or sensitive reproduction details in public issues. No response-time SLA or bug bounty is promised.

Provide affected revision, impact, prerequisites, sanitized reproduction steps and suggested mitigation. Test only systems you own or have explicit permission to test.

## Incident handling contract

Proposed workflow: receive report → validate scope → classify impact → contain affected authority → preserve evidence → remediate → reproduce regression tests → independently review → authorize disclosure.

Critical issues include unauthorized execution, cross-tenant access, signature bypass, revocation rollback, Owner STOP bypass and audit integrity loss. Protected operations must fail closed when required authority cannot be verified.

Preserve Owner STOP, Guardian Core, Approval Gateway, Audit Ledger, Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary. No disclosure workflow grants execution authority.

See [threat matrix](THREAT_MODEL.md) and [architecture gates](ARCHITECTURE.md). This policy describes intended handling; it does not establish a staffed incident-response service.
