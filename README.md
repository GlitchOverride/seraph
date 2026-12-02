# `seraph` (PUBLIC)

Public CLI, TypeScript SDK roadmap, public MCP tool schemas, offline verifier, and public documentation for **Seraph** (by Seraph Labs) — an AI compliance-evidence and audit-trail platform targeting Midnight (Ledger 9).

> **Bootstrap Status:** This repository establishes public specifications, offline verification primitives, MCP schemas, and clean TypeScript + Rust tooling. No contracts are deployed, no live endpoints are published, and no packages are published to npm, crates.io, or the MCP Registry.

## What Seraph Proves (and What It Does Not)

- **Established by offline verification:** canonical payload digest integrity (RFC 8785 JCS + `seraph:v1:*` NUL-delimited domain separation), valid enterprise KMS/signer signature (`P-256` ASN.1 DER mandatory HSM profile or opt-in `Ed25519`, with explicit curve/key-type validation) under a pinned key version and validity/compromise window, and a valid domain-separated Merkle inclusion proof matching a trusted finalized root checkpoint. Full Midnight checkpoint metadata and verifier-key epoch binding activate once `contracts/seraph-anchor` exports release-bound verifier material.
- **NOT established by commitments or signatures alone:** a signed self-report or anchored Merkle leaf does **not** by itself prove that an unmonitored external AI model obeyed policy or that no off-record runs were omitted. Those guarantees require trusted gateway instrumentation, monotonic sequencing, and explicit human approval countersignatures.
- **Selective disclosure boundary:** Midnight wallet viewing keys (`mn_shield-esk*`) decrypt **only** incoming shielded ZSwap coin outputs and cannot decrypt contract private state or compliance evidence. Seraph selective disclosure uses 256-bit salted commitments and scoped off-chain disclosure packets with Merkle inclusion proofs.
- **Regulatory disclaimer:** Regulatory framework mappings (e.g., SOC 2, ISO/IEC 42001, EU AI Act) are **evidence mappings**, never automatic legal certification.

See [`docs/README.md`](docs/README.md) for the full public verification specification, data boundaries, and MCP protocol details.

## Repository Layout & Roadmap

- [`cli/`](cli/Cargo.toml) — Rust offline verifier CLI (`seraph` / `seraph-cli`): supports `seraph verify --packet <file> --key-registry <file> --checkpoint <file> [--allow-local-dev-trust]` (RFC 8785 JCS, P-256 ASN.1 DER & Ed25519 via RustCrypto, key lifecycle, Merkle inclusion, and independent checkpoint binding) plus `hash-leaf` and `verify-merkle`.
- [`verifier/`](verifier/package.json) — TypeScript offline verification library (`@seraph/verifier`: JCS canonicalization, blinded commitments, Merkle inclusion proofs, `ES256`/`Ed25519` signature & key-lifecycle verification, `verifyAuditPacket` with independent trust inputs, and incoming public-artifact manifest boundary checks).
- [`sdk/typescript/`](sdk/typescript/package.json) — Unpublished TypeScript client SDK (`@seraph-labs/sdk`): blinded claims builder, explicit local-development P-256 signing helper, HTTP client for `/v1/attest`, `/v1/batches/:id`, `/v1/verify`, and `/v1/keys`, and offline `verifyAuditPacket` re-exported from `@seraph/verifier`.
- [`mcp/`](mcp/tools.schema.json) — Public MCP tool JSON schemas (`attest_agent_run`, `verify_proof`, `export_packet`) and unpublished official MCP Registry `server.template.json`.
- [`docs/README.md`](docs/README.md) — Canonical public verification and protocol specification.

## Development & Verification

```sh
npm ci
npm run format:check
npm run lint
npm run typecheck
npm test
npm run rust:fmt:check
npm run rust:clippy
npm run rust:test
```
