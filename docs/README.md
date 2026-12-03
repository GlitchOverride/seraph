# Seraph Public Verification & Protocol Specification

This canonical document defines the public cryptographic formats, offline verification rules, trust anchors, and MCP interface contracts implemented by `verifier/`, `cli/`, and `mcp/`.

## 1. Canonical Serialization & Domain Separation

1. **Canonical JSON:** Deterministic RFC 8785 JSON (object keys sorted by UTF-16 code units, ECMAScript §6.1.6.1.20 / RFC 8785 §3.2.2.3 IEEE-754 binary64 number parsing and serialization—enabled in Rust via `serde_json` `float_roundtrip`—no insignificant whitespace, normalizes `-0` to `0`, omits `undefined` object properties, and rejects `NaN`/`Infinity`, sparse arrays, non-plain objects, and lone UTF-16 surrogates).
2. **Domain-Separated SHA-256 Framing:** Every hash computes `SHA-256(utf8(domainTag) || 0x00 || payloadBytes)`:
   - `seraph:v1:evidence` — canonical attestation envelope signing pre-image.
   - `seraph:v1:field-commit` — blinded commitment over `{ field, salt, value }` where `salt` is 32 random bytes (64 lowercase hex chars).
   - `seraph:v1:merkle-leaf` — leaf commitment over canonical leaf payload bytes.
   - `seraph:v1:merkle-node` — internal Merkle node over `leftBytes (32B) || rightBytes (32B)`.
3. **Low-Entropy Blinding & Merkle Structure:** Low-entropy values (`tenantId`, `modelId`, `policyVersion`, redaction booleans, approval decisions) MUST be committed with independent 256-bit random salts (`tenantCommitment`, `modelCommitment`, `policyCommitment`, `redactionCommitment`) so observers cannot brute-force or correlate repeated values across runs. Binary Merkle trees promote unpaired odd nodes without duplication (RFC 6962 style) and enforce exact `(leafIndex, treeSize)` step counts and `left`/`right` orientations.

## 2. Signature Profiles & Key Lifecycle

- **Mandatory HSM-backed profile (`ES256`):** NIST P-256 (`prime256v1`) with SHA-256 (`ECC_NIST_P256` on AWS KMS; `EC_SIGN_P256_SHA256` on GCP Cloud KMS `HSM` / `HSM_SINGLE_TENANT`), ASN.1 DER signature encoding (ANSI X9.62 / RFC 3279 §2.2.3). Signatures are verified over canonical claims and are never hashed as leaf identifiers, avoiding ECDSA signature-malleability replay.
- **Opt-in profile (`Ed25519`):** PureEdDSA 64-byte raw signature over the canonical signing payload (<=4096 bytes for AWS KMS `ED25519_SHA_512` `RAW`; note GCP Cloud KMS `EC_SIGN_ED25519` is `SOFTWARE`-only).
- **Claims schema & historical verification:** Every `seraph.audit-packet/v1` envelope binds 12 strictly typed string fields (`tenantCommitment`, `runId`, `policyCommitment`, `modelCommitment`, `redactionCommitment`, `evidenceDigest`, `signerId`, `keyId`, `keyVersion`, `issuedAt`, `authorizationRef`, and optional `humanApprovalRef`). In offline verification, additional RFC 8785 JSON extension claim fields (including finite IEEE-754 numbers) are permitted and canonicalized identically across TypeScript and Rust; API ingestion may enforce a stricter v1 field allowlist. Offline verification enforces strict key-type/curve matching, rejects duplicate `(keyId, keyVersion)` registry entries, verifies `validFrom <= anchorTime`, fails closed on incomplete revocation records, invalidates `compromised` keys at or after the earliest of `compromiseEffectiveAt`/`revokedAt`, and rejects `superseded` keys at or after `revokedAt` while preserving earlier anchored proofs.

## 3. Offline Verification & Trust Anchors

An offline verifier establishes validity only relative to an explicit trust anchor:

1. **Trusted Finalized Chain Checkpoint:** `seraph.audit-packet/v1` binds `(networkId, trustProfile, contractAddress, batchSequence, merkleRoot, anchoredAt, finalizedAt, blockHeight, txId, verifierKeyHash)` against an independently supplied finalized checkpoint. For lossless JSON interoperability across TypeScript and Rust without changing the JSON numeric wire representation, `batchSequence` MUST be an integer in `[1, 2^53 - 1]` and `blockHeight` MUST be an integer in `[0, 2^53 - 1]` (`Number.MAX_SAFE_INTEGER = 9007199254740991`); any future representation beyond 53 bits would require a versioned string-encoded `Uint64` schema.
2. **Enterprise Key Registry Snapshot:** Pinned public keys with `(keyId, keyVersion, algorithm, publicKeyPem, validFrom, revokedAt, revocationReason, compromiseEffectiveAt)` (with `protectionLevel` attestation metadata added in full KMS registry sync).
3. **Contract Maintenance Authority Epoch:** Midnight contract verifier keys can be upgraded by a secp256k1 threshold committee (`maintenance authority`). Full verification packets will bind to the active verifier-key hash at the anchor block height.

## 4. Public Artifact Consumption Boundary

Artifacts imported from `seraph-core` MUST pass allowlist manifest verification (`verifier/src/manifest.ts`):

- Only `network-registry`, `public-schema`, `verifier-interface`, and `verifier-material` kinds are permitted.
- Every artifact is bound to `(schemaVersion, releaseId, sourceCommit, exportedAt, byteLength, sha256)`.
- Any forbidden secret pattern (`mn_shield-esk*`, PEM private keys, AWS/GCP KMS ARNs, raw prompt/output fields) or invented deployed contract address is rejected.

## 5. Public MCP Interface (`mcp/`)

- **Protocol revision vs SDK version:** Targets MCP protocol revision **`2026-07-28`** (stateless Streamable HTTP `POST /mcp`, per-request `MCP-Protocol-Version` and `_meta`, strict `Origin` validation -> `403`) with backwards compatibility for **`2025-11-25`**, distinct from TypeScript SDK major version `v2.4.0`.
- **Authorization:** OAuth 2.1 (`draft-ietf-oauth-v2-1-13`), Bearer tokens (RFC 6750), Protected Resource Metadata (RFC 9728), AS Metadata (RFC 8414), Resource Indicators (RFC 8707), Issuer Identification (RFC 9207), PKCE, and Client ID Metadata Documents (CIMD).
- **Planned Tools:** `attest_agent_run`, `verify_proof`, and `export_packet` (schemas in [`mcp/tools.schema.json`](../mcp/tools.schema.json); never accept or return raw AI prompts, outputs, or customer PII).
- **Registry Metadata:** [`mcp/server.template.json`](../mcp/server.template.json) tracks `https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json` (unpublished template until live endpoints exist).
