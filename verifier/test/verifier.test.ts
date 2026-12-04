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
  verifyInclusionProof,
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
    policyCommitment: "dd".repeat(32),
    modelCommitment: "bb".repeat(32),
    redactionCommitment: "cc".repeat(32),
    evidenceDigest: "ee".repeat(32),
    signerId: "gateway-prod-1",
    keyId: "enterprise-key-1",
    keyVersion: "v1",
    authorizationRef: "oauth2:sub:agent-1",
    issuedAt: "2026-12-01T23:00:00Z",
    ...overrides,
  };
}

describe("offline evidence signature, key-lifecycle, and Merkle verification", () => {
  it("verifies valid P-256 (ES256 ASN.1 DER) and Ed25519 packets and rejects tampering and lifecycle violations", () => {
    const ecPair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    const p384Pair = generateKeyPairSync("ec", { namedCurve: "secp384r1" });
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

    // Reject curve confusion (P-384 key signed with sha256 under declared ES256).
    const p384Sig = sign("sha256", payload, p384Pair.privateKey).toString(
      "base64",
    );
    const p384Registry: KeyRegistryEntry[] = [
      {
        ...ecRegistry[0]!,
        publicKeyPem: p384Pair.publicKey
          .export({ type: "spki", format: "pem" })
          .toString(),
      },
    ];
    assert.equal(
      verifySignedEvidencePacket(
        { ...ecPacket, signatureBase64: p384Sig },
        p384Registry,
      ).ok,
      false,
    );

    // Reject malformed PEM without throwing uncaught exceptions.
    const badPemResult = verifySignedEvidencePacket(ecPacket, [
      { ...ecRegistry[0]!, publicKeyPem: "not-a-pem" },
    ]);
    assert.equal(badPemResult.ok, false);

    // Reject duplicate (keyId, keyVersion) registry entries.
    assert.equal(
      verifySignedEvidencePacket(ecPacket, [ecRegistry[0]!, ecRegistry[0]!]).ok,
      false,
    );

    // Reject compromised key when anchor falls between compromiseEffectiveAt and revokedAt.
    const compromisedEarlier: KeyRegistryEntry[] = [
      {
        ...ecRegistry[0]!,
        compromiseEffectiveAt: "2026-12-01T23:05:00Z",
        revokedAt: "2026-12-02T00:00:00Z",
        revocationReason: "compromised",
      },
    ];
    const compromisedResult = verifySignedEvidencePacket(
      ecPacket,
      compromisedEarlier,
    );
    assert.equal(compromisedResult.ok, false);
    assert.ok(compromisedResult.reasons.some((r) => r.includes("compromised")));

    // Fail closed if revokedAt is present without revocationReason.
    assert.equal(
      verifySignedEvidencePacket(ecPacket, [
        { ...ecRegistry[0]!, revokedAt: "2026-12-02T00:00:00Z" },
      ]).ok,
      false,
    );

    // Superseded key AFTER anchor time preserves historical proof; at/before anchor fails.
    assert.equal(
      verifySignedEvidencePacket(ecPacket, [
        {
          ...ecRegistry[0]!,
          revokedAt: "2026-12-02T00:00:00Z",
          revocationReason: "superseded",
        },
      ]).ok,
      true,
    );
    assert.equal(
      verifySignedEvidencePacket(ecPacket, [
        {
          ...ecRegistry[0]!,
          revokedAt: "2026-12-01T23:10:00Z",
          revocationReason: "superseded",
        },
      ]).ok,
      false,
    );

    // Reject mutated leafIndex, treeSize, or 0-step spoof on multi-leaf tree.
    assert.equal(
      verifyInclusionProof({ ...ecPacket.merkleProof, leafIndex: 1 }),
      false,
    );
    assert.equal(
      verifyInclusionProof({ ...ecPacket.merkleProof, treeSize: 5 }),
      false,
    );
    assert.equal(
      verifyInclusionProof({
        schemaVersion: "seraph.merkle-proof/v1",
        leafHash: leafA,
        leafIndex: 0,
        treeSize: 2,
        root: leafA,
        steps: [],
      }),
      false,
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

  it("rejects sparse arrays and non-plain objects in canonicalizeJson", () => {
    const sparse = new Array<number>(2);
    sparse[1] = 2;
    assert.throws(() => canonicalizeJson(sparse), /sparse or undefined/);
    assert.throws(() => canonicalizeJson(new Date()), /plain objects/);
  });
});

describe("public artifact consumer boundary and MCP schema sanity", () => {
  it("accepts valid manifest and rejects intermediate symlinks, invented addresses, and leaks", () => {
    const base = fs.mkdtempSync(path.join(os.tmpdir(), "seraph-pub-verify-"));
    const dir = path.join(base, "public-repo");
    const outside = path.join(base, "outside");
    try {
      fs.mkdirSync(path.join(dir, "verifier"), { recursive: true });
      fs.mkdirSync(outside, { recursive: true });

      const artifactBytes = Buffer.from(
        JSON.stringify({
          networks: {
            preprod: { status: "undeployed", contractAddress: null },
          },
        }),
        "utf8",
      );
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

      // Intermediate directory symlink escaping publicRoot must fail.
      const escapedBytes = Buffer.from('{"ok":true}', "utf8");
      fs.writeFileSync(path.join(outside, "escaped.json"), escapedBytes);
      fs.symlinkSync(outside, path.join(dir, "verifier/linked-dir"));
      const symlinkResult = verifyImportedPublicManifest(dir, {
        schemaVersion: "seraph.public-export/v1",
        releaseId: "v0.1.0-bootstrap",
        sourceCommit: "b".repeat(40),
        exportedAt: "2026-12-01T23:45:00Z",
        artifacts: [
          {
            kind: "public-schema",
            sourcePath: "public-artifacts/escaped.json",
            targetPath: "verifier/linked-dir/escaped.json",
            byteLength: escapedBytes.byteLength,
            sha256: createHash("sha256").update(escapedBytes).digest("hex"),
          },
        ],
      });
      assert.equal(symlinkResult.ok, false);
      assert.ok(symlinkResult.errors.some((e) => e.includes("Symbolic link")));

      // Invented deployed contract address in network-registry must fail.
      const deployedBytes = Buffer.from(
        JSON.stringify({
          networks: {
            preprod: { status: "deployed", contractAddress: "0x1234" },
          },
        }),
        "utf8",
      );
      fs.writeFileSync(
        path.join(dir, "verifier/bad-registry.json"),
        deployedBytes,
      );
      const deployedResult = verifyImportedPublicManifest(dir, {
        schemaVersion: "seraph.public-export/v1",
        releaseId: "v0.1.0-bootstrap",
        sourceCommit: "b".repeat(40),
        exportedAt: "2026-12-01T23:45:00Z",
        artifacts: [
          {
            kind: "network-registry",
            sourcePath: "public-artifacts/bad-registry.json",
            targetPath: "verifier/bad-registry.json",
            byteLength: deployedBytes.byteLength,
            sha256: createHash("sha256").update(deployedBytes).digest("hex"),
          },
        ],
      });
      assert.equal(deployedResult.ok, false);
      assert.ok(
        deployedResult.errors.some((e) => e.includes("invented deployed")),
      );

      // Forbidden viewing key & unicode-escaped rawPrompt must fail.
      const leakedBytes = Buffer.from(
        '{"leak":"mn_shield-esk_preprod1qqqqqqqqqq","\\u0072awPrompt":"x"}',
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
      assert.ok(bad.errors.some((e) => e.includes("rawPrompt")));
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });

  it("validates public MCP tool schemas and registry template JSON", () => {
    const repoRoot = path.resolve(import.meta.dirname, "../..");
    const tools = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "mcp/tools.schema.json"), "utf8"),
    ) as {
      properties: { schemaVersion: { const: string } };
      $defs: {
        merkleInclusionProof?: { additionalProperties?: boolean };
        attestAgentRunPayload?: {
          properties?: { input?: { properties?: Record<string, unknown> } };
        };
      };
    };
    assert.equal(tools.properties.schemaVersion.const, "seraph.mcp-tools/v1");
    assert.equal(tools.$defs.merkleInclusionProof?.additionalProperties, false);
    const attestInputs =
      tools.$defs.attestAgentRunPayload?.properties?.input?.properties ?? {};
    assert.equal("policyCommitment" in attestInputs, true);
    assert.equal("rawPrompt" in attestInputs, false);
    assert.equal("rawOutput" in attestInputs, false);

    const serverTemplate = JSON.parse(
      fs.readFileSync(path.join(repoRoot, "mcp/server.template.json"), "utf8"),
    ) as {
      $schema: string;
      name: string;
      description: string;
      repository: { url: string };
      remotes: Array<{ type: string }>;
    };
    assert.equal(
      serverTemplate.$schema,
      "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    );
    assert.equal(serverTemplate.name, "io.github.seraphlabs-dev/seraph");
    assert.equal(
      serverTemplate.repository.url,
      "https://github.com/seraphlabs-dev/seraph",
    );
    assert.ok(
      serverTemplate.description.length >= 1 &&
        serverTemplate.description.length <= 100,
      `MCP server.schema.json (2025-12-11) caps description at 100 chars (got ${serverTemplate.description.length})`,
    );
    assert.equal(serverTemplate.remotes[0]?.type, "streamable-http");
  });
});
