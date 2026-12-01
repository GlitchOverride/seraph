import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import {
  canonicalizeJson,
  evidenceSigningPayload,
  hashMerkleLeaf,
  hashMerkleNode,
  verifyImportedPublicManifest,
  verifySignedEvidencePacket,
  type EvidenceClaims,
  type KeyRegistryEntry,
  type SignedEvidencePacket,
} from "../src/index.ts";

function makeSampleClaims(
  overrides: Partial<EvidenceClaims> = {},
): EvidenceClaims {
  return {
    tenantCommitment: "aa".repeat(32),
    runId: "run-2026-12-01-001",
    policyVersion: "policy-v1",
    modelCommitment: "bb".repeat(32),
    redactionCommitment: "cc".repeat(32),
    signerId: "gateway-prod-1",
    keyId: "enterprise-key-1",
    keyVersion: "v1",
    authorizationRef: "oauth2:sub:agent-1",
    issuedAt: "2026-12-01T23:00:00Z",
    ...overrides,
  };
}

describe("offline evidence signature, key-lifecycle, and Merkle verification", () => {
  it("verifies valid P-256 (ES256 ASN.1 DER) and Ed25519 packets and rejects tampering", () => {
    const ecPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const edPair = generateKeyPairSync("ed25519");

    const claims = makeSampleClaims();
    const payload = evidenceSigningPayload(claims);
    const leafA = hashMerkleLeaf(canonicalizeJson(claims));
    const leafB = hashMerkleLeaf(
      canonicalizeJson(makeSampleClaims({ runId: "run-2026-12-01-002" })),
    );
    const root = hashMerkleNode(leafA, leafB);

    const ecRegistry: KeyRegistryEntry[] = [
      {
        keyId: "enterprise-key-1",
        keyVersion: "v1",
        algorithm: "ES256",
        publicKeyPem: ecPair.publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
        validFrom: "2026-01-01T00:00:00Z",
      },
    ];

    const ecSig = sign("sha256", payload, ecPair.privateKey).toString("base64");
    const ecPacket: SignedEvidencePacket = {
      claims,
      signatureAlgorithm: "ES256",
      signatureEncoding: "asn1-der",
      signatureBase64: ecSig,
      merkleProof: {
        schemaVersion: "seraph.merkle-proof/v1",
        leafHash: leafA,
        leafIndex: 0,
        treeSize: 2,
        root,
        steps: [{ position: "right", hash: leafB }],
      },
      anchorFinalizedAt: "2026-12-01T23:10:00Z",
      trustedCheckpointRoot: root,
    };

    assert.deepEqual(verifySignedEvidencePacket(ecPacket, ecRegistry), {
      ok: true,
      reasons: [],
    });

    // Tampered claim must fail signature and leaf checks.
    const tampered = verifySignedEvidencePacket(
      {
        ...ecPacket,
        claims: makeSampleClaims({ policyVersion: "policy-v99" }),
      },
      ecRegistry,
    );
    assert.equal(tampered.ok, false);
    assert.ok(
      tampered.reasons.some((r) => r.includes("signature verification failed")),
    );

    // Compromised key at anchor time must fail historical verification.
    const compromisedRegistry: KeyRegistryEntry[] = [
      {
        ...ecRegistry[0]!,
        revokedAt: "2026-12-01T23:05:00Z",
        revocationReason: "compromised",
      },
    ];
    const compromisedResult = verifySignedEvidencePacket(
      ecPacket,
      compromisedRegistry,
    );
    assert.equal(compromisedResult.ok, false);
    assert.ok(compromisedResult.reasons.some((r) => r.includes("compromised")));

    // Superseded key AFTER anchor time must preserve historical verification.
    const supersededAfterAnchor: KeyRegistryEntry[] = [
      {
        ...ecRegistry[0]!,
        revokedAt: "2026-12-02T00:00:00Z",
        revocationReason: "superseded",
      },
    ];
    assert.equal(
      verifySignedEvidencePacket(ecPacket, supersededAfterAnchor).ok,
      true,
    );

    // Ed25519 opt-in profile verifies with 64-byte raw encoding.
    const edSig = sign(null, payload, edPair.privateKey).toString("base64");
    const edRegistry: KeyRegistryEntry[] = [
      {
        keyId: "enterprise-key-1",
        keyVersion: "v1",
        algorithm: "Ed25519",
        publicKeyPem: edPair.publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
        validFrom: "2026-01-01T00:00:00Z",
      },
    ];
    assert.equal(
      verifySignedEvidencePacket(
        {
          ...ecPacket,
          signatureAlgorithm: "Ed25519",
          signatureEncoding: "raw-64",
          signatureBase64: edSig,
        },
        edRegistry,
      ).ok,
      true,
    );
  });

  it("matches deterministic cross-language Merkle vector shared with Rust CLI", () => {
    const leaf0 = hashMerkleLeaf('{"run":"r0"}');
    const leaf1 = hashMerkleLeaf('{"run":"r1"}');
    const root = hashMerkleNode(leaf0, leaf1);
    assert.equal(
      leaf0,
      "709055bd17769d8d20bf2f78c037e413cf67ee00c58724d58a210073354ddd8d",
    );
    assert.equal(
      leaf1,
      "ff182e44d54c8da28656cd39d0d0bb3651efd23eddda69525de6c878cfdd539c",
    );
    assert.equal(
      root,
      "a9ed0e740b5c960e1889c7172871ce5f8e898586b4ee02338379344e38612f81",
    );
  });
});

describe("public artifact consumer boundary and MCP schema sanity", () => {
  it("accepts valid imported public manifest and rejects forbidden secret fixtures", () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "seraph-pub-verify-"));
    try {
      const artifactBytes = Buffer.from(
        JSON.stringify({
          networks: {
            preprod: { status: "undeployed", contractAddress: null },
          },
        }),
        "utf8",
      );
      fs.mkdirSync(path.join(dir, "verifier"), { recursive: true });
      fs.writeFileSync(
        path.join(dir, "verifier/network-registry.json"),
        artifactBytes,
      );

      const good = verifyImportedPublicManifest(dir, {
        schemaVersion: "seraph.public-export/v1",
        releaseId: "v0.1.0-bootstrap",
        sourceCommit: "b".repeat(40),
        exportedAt: "2026-12-01T23:45:00Z",
        artifacts: [
          {
            kind: "network-registry",
            sourcePath: "public-artifacts/network-registry.json",
            targetPath: "verifier/network-registry.json",
            byteLength: artifactBytes.byteLength,
            sha256: createHash("sha256").update(artifactBytes).digest("hex"),
          },
        ],
      });
      assert.deepEqual(good, { ok: true, errors: [] });

      // Forbidden viewing key inside an otherwise hash-matching artifact must fail.
      const leakedBytes = Buffer.from(
        '{"leak":"mn_shield-esk_preprod1qqqqqqqqqq"}',
        "utf8",
      );
      fs.writeFileSync(path.join(dir, "verifier/leaked.json"), leakedBytes);
      const bad = verifyImportedPublicManifest(dir, {
        schemaVersion: "seraph.public-export/v1",
        releaseId: "v0.1.0-bootstrap",
        sourceCommit: "b".repeat(40),
        exportedAt: "2026-12-01T23:45:00Z",
        artifacts: [
          {
            kind: "public-schema",
            sourcePath: "public-artifacts/leaked.json",
            targetPath: "verifier/leaked.json",
            byteLength: leakedBytes.byteLength,
            sha256: createHash("sha256").update(leakedBytes).digest("hex"),
          },
        ],
      });
      assert.equal(bad.ok, false);
      assert.ok(bad.errors.some((e) => e.includes("midnight-viewing-key")));
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("validates public MCP tool schemas and registry template JSON", () => {
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const tools = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "mcp/tools.schema.json"), "utf8"),
    ) as {
      properties: { schemaVersion: { const: string } };
      $defs: Record<
        string,
        {
          properties?: {
            inputSchema?: { properties?: Record<string, unknown> };
          };
        }
      >;
    };
    assert.equal(tools.properties.schemaVersion.const, "seraph.mcp-tools/v1");
    const attestInputs =
      tools.$defs.attestAgentRunTool?.properties?.inputSchema?.properties ?? {};
    assert.equal("rawPrompt" in attestInputs, false);
    assert.equal("rawOutput" in attestInputs, false);

    const serverTemplate = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "mcp/server.template.json"), "utf8"),
    ) as { $schema: string; remotes: Array<{ type: string }> };
    assert.equal(
      serverTemplate.$schema,
      "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    );
    assert.equal(serverTemplate.remotes[0]?.type, "streamable-http");
  });
});
