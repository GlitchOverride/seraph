# Seraph

[Website (seraphlabs.dev)](https://seraphlabs.dev) · [Verification Spec](docs/README.md) · [MCP Schemas](mcp/)

A tamper-evident digital notary for AI audit trails. Seraph lets teams prove their AI records haven't been altered after the fact—without ever exposing raw prompts, outputs, or customer PII on a public ledger.

> **Status:** Offline Rust CLI and TypeScript verifier are ready to run from source today; Midnight Preprod pilot API integration and npm, crates.io, and MCP Registry publishing are in progress.

## Quickstart

Verify a finalized `seraph.audit-packet/v1` offline against an independently supplied key registry and finalized Midnight root checkpoint:

```sh
cargo run --manifest-path cli/Cargo.toml --locked --bin seraph -- \
  verify \
  --packet packet.json \
  --key-registry key-registry.json \
  --checkpoint checkpoint.json
```

Pass `--allow-local-dev-trust` only when verifying packets anchored on a local `undeployed` development network.

In TypeScript (via the workspace `@seraph/verifier` or `@seraph-labs/sdk` packages):

```ts
import { verifyAuditPacket } from "@seraph/verifier";

const result = verifyAuditPacket(packet, { keyRegistry, trustedCheckpoint });
if (!result.ok) throw new Error(result.reasons.join("; "));
```

## Repository Layout

| Directory                            | Purpose                                                                                                                                                                                    |
| ------------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| [`cli/`](cli/)                       | Rust offline verifier CLI (`seraph` / `seraph-cli`) implementing `verify`, `hash-leaf`, and `verify-merkle` with `unsafe_code = "forbid"`.                                                 |
| [`verifier/`](verifier/)             | TypeScript offline verification library (`@seraph/verifier`) for RFC 8785 JCS canonicalization, blinded commitments, Merkle proofs, `ES256`/`Ed25519` signatures, and `verifyAuditPacket`. |
| [`sdk/typescript/`](sdk/typescript/) | TypeScript client SDK (`@seraph-labs/sdk`, unpublished workspace package) for building blinded claims, calling the v1 attestation/verification API, and verifying audit packets offline.   |
| [`mcp/`](mcp/)                       | Public MCP tool JSON schemas (`attest_agent_run`, `verify_proof`, `export_packet`) and unpublished official MCP Registry `server.template.json`.                                           |
| [`docs/`](docs/)                     | Canonical public verification specification, trust anchors, data boundaries, and MCP protocol details ([`docs/README.md`](docs/README.md)).                                                |

## What Seraph Proves (and What It Does Not)

- **Offline cryptographic integrity:** Verifies canonical payload digests, a valid enterprise KMS/signer signature (`ES256` P-256 HSM profile or opt-in `Ed25519`) within its pinned validity and revocation window, and a Merkle inclusion proof against an independently supplied finalized root checkpoint.
- **Not runtime policy enforcement on its own:** A signed record or anchored Merkle leaf proves an attestation was not altered after anchoring—it does not prove an unmonitored AI model obeyed policy or that no off-record runs were omitted. Those guarantees require trusted gateway instrumentation, monotonic sequencing, and human approval countersignatures.
- **Selective disclosure without viewing keys:** Seraph shares scoped audit evidence via 256-bit salted field commitments and off-chain disclosure packets with Merkle proofs, not Midnight wallet viewing keys (which decrypt only incoming shielded ZSwap coin outputs, not contract private state or compliance evidence).
- **Evidence mapping, not legal certification:** Mappings to frameworks such as SOC 2, ISO/IEC 42001, and the EU AI Act organize technical evidence and never constitute automatic legal certification.

See [`docs/README.md`](docs/README.md) for the full RFC 8785 canonicalization rules, `seraph:v1:*` domain framing, key-lifecycle checks, `mn_shield-esk*` boundary details, and MCP protocol specification.

## Development & Verification

```sh
npm ci
npm run format:check
npm run lint
npm run typecheck
npm test
npm run test:parity
npm run rust:fmt:check
npm run rust:clippy
npm run rust:test
```
