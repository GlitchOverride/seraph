# AGENTS.md — `seraph` (PUBLIC)

## Repository Boundary

- `seraphlabs-dev/seraph` is **PUBLIC**. Verify remote visibility (`gh repo view --json visibility`) before pushing.
- Never commit private backend services, DUST sponsor wallet state, KMS credentials or resource ARNs, Compact witnesses, private state, Midnight viewing keys (`mn_shield-esk*`), `.prover` proving material, raw AI prompts/outputs, customer PII, or private deployment configuration.
- Contract addresses and verification material enter this repository only via allowlisted, release-bound, SHA-256-verified export manifests from `seraph-core`. Never invent deployed addresses.

## Governance & Workflow

- Reuse the installed `local-agent-governance` toolchain; do not clone governance code, exceptions, baselines, or runtime evidence into this repository.
- Never edit `.pi/governance.json`, `.pi/governance-baseline.json`, or protected policy paths.
- Follow `archetype-v2` terminal file policy and Markdown anti-proliferation (keep documentation canonical in `README.md`, `AGENTS.md`, `docs/README.md`, and GitHub issues).
- Record `external-required` primary sources as `[S#]` with canonical URL, UTC access time, and version/ref in the task issue before dependent implementation.

## Pinned Public Toolchain

- **TypeScript (`verifier/`, planned `sdk/typescript/`):** Node `>=24.0.0` (CI on Node 24 LTS), `npm` workspaces, strict TypeScript (ESM, `erasableSyntaxOnly`), Prettier, ESLint flat config (`--max-warnings 0`), `node:test`.
- **Rust (`cli/`):** `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`.
- **MCP Public Interface (`mcp/`):** Dual-era `2026-07-28` (primary stateless Streamable HTTP) + `2025-11-25` (compat), OAuth 2.1 + RFC 9728 Protected Resource Metadata, registry schema `2025-12-11`.

## Verification Commands (Report Each Lane Separately)

```sh
npm run format:check
npm run lint
npm run typecheck
npm test
npm run rust:fmt:check
npm run rust:clippy
npm run rust:test
```

- Never publish packages to npm, crates.io, or the MCP Registry without explicit authorization.
