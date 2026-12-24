# Evidence provenance and verification

The CI evidence bundle contains source hashes, CycloneDX SBOM, commit and runtime metadata. Successful CI is not independent security certification.

## Verification procedure

1. Obtain the bundle from the expected repository and successful workflow run.
2. Verify the expected commit independently; compare it to commit.txt.
3. Run `sha256sum -c manifest.sha256` inside the bundle.
4. Check out the expected commit in a clean directory and run `sha256sum -c /absolute/path/to/source.sha256` from its root.
5. Reproduce npm test using the recorded Node and npm versions.
6. Treat unsigned evidence as integrity-only, not authenticated provenance.

## Signed provenance acceptance policy (proposed)

Use a trusted CI identity and an independently verified attestation binding the evidence digest to the repository, workflow identity, commit and protected ref. Reject unknown issuers, wrong repositories, wrong workflow identities, wrong commits, mismatched digests and missing attestations. Do not grant signing privileges to pull request jobs. Separate signing from untrusted code execution. Do not store private signing keys in this public repository.

Before enabling a signing provider, confirm FREE_ONLY availability, action revision integrity and minimum permissions. Audit Ledger integration must record the verified digest, issuer, commit and verification outcome; it must not grant execution authority.

Status: verification procedure published; signed attestation and Audit Ledger integration are not implemented.
