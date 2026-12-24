# Enterprise release governance

Status: proposed release policy; repository enforcement is not verified.

## Mandatory release gates

- Exact release commit identified; clean checkout; security regression succeeds on both configured Node.js versions.
- SBOM and source integrity manifest generated and independently checked.
- Critical changes to identity, revocation, trust roots, authorization, CI and evidence require independent review and explicit Owner approval.
- Signed provenance verified against the expected repository, workflow, commit and digest before any production release.
- No unresolved critical security defect; no production claim without operational evidence.
- Owner STOP, Guardian Core, Approval Gateway, Audit Ledger, Public/Private Boundary and CRYPTO IMPERIAL Ecosystem Boundary remain mandatory.

## Repository enforcement target

Require pull requests for main, independent approval, dismissal of stale approvals, successful security assurance checks, resolution of review conversations, and restrictions on force pushes and deletion. Avoid routine bypass privileges. Emergency changes require recorded Owner authorization, bounded scope and retrospective review; no emergency path overrides Owner STOP.

## Evidence and rollback

Record release commit, reviewer identities, approval references, CI run, artifact digests, provenance verification and known limitations. Rollback must not restore revoked authority, retired keys or obsolete security policy. Verify recovery before resuming protected operations.

## Current verification boundary

The rulesets listing returned an empty array. The branch protection endpoint returned HTTP 403 for the available integration. Effective branch protection is therefore UNKNOWN. This document does not activate GitHub rulesets or establish mandatory merge checks. Signed provenance and independent production acceptance remain open gates.

FREE_ONLY applies. No secrets or private operational evidence may be published.
