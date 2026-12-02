import assert from "node:assert/strict";
import http from "node:http";
import { describe, it } from "node:test";
import {
  canonicalizeJson,
  createBlindedEvidenceClaims,
  createLocalDevP256Signer,
  hashEvidencePayload,
  hashMerkleLeaf,
  SeraphClient,
  SeraphHttpError,
  verifyAuditPacket,
  type AuditPacket,
  type KeyRegistryEntry,
  type TrustedCheckpoint,
} from "../src/index.ts";

const VK_HASH =
  "876c15a46043cb6bf846d00a6f358b513b336cc0428527fd31ad2dd81a221577";

describe("@seraph-labs/sdk client, blinding, and offline audit-packet verification", () => {
  it("builds blinded claims, signs with explicit local-dev P-256 signer, and verifies audit packet against independent trust inputs", () => {
    const devSigner = createLocalDevP256Signer({
      allowLocalDevSigner: true,
      keyId: "sdk-key-1",
      keyVersion: "v1",
    });
    const digest = hashEvidencePayload({
      eventType: "inference-decision",
      redactedCount: 2,
    });
    const { claims } = createBlindedEvidenceClaims({
      tenantId: "tenant-alpha",
      runId: "run-sdk-001",
      policyVersion: "policy-v2",
      modelId: "approved-model-x",
      piiRedacted: true,
      evidenceDigest: digest,
      signerId: "sdk-agent-1",
      keyId: devSigner.keyId,
      keyVersion: devSigner.keyVersion,
      authorizationRef: "auth-sdk-001",
      issuedAt: "2026-12-02T19:00:00Z",
    });

    const envelope = devSigner.signClaims(claims);
    const leafHash = hashMerkleLeaf(canonicalizeJson(claims));
    const checkpoint: TrustedCheckpoint = {
      networkId: "undeployed",
      trustProfile: "local-undeployed-dev",
      contractAddress: "ab".repeat(32),
      batchSequence: 1,
      merkleRoot: leafHash,
      anchoredAt: "2026-12-02T19:05:00Z",
      finalizedAt: "2026-12-02T19:05:18Z",
      blockHeight: 20,
      txId: "cd".repeat(32),
      verifierKeyHash: VK_HASH,
    };
    const packet: AuditPacket = {
      schemaVersion: "seraph.audit-packet/v1",
      batchId: "batch_001",
      batchStatus: "finalized",
      attestationId: "att_001",
      ...envelope,
      merkleProof: {
        schemaVersion: "seraph.merkle-proof/v1",
        leafHash,
        leafIndex: 0,
        treeSize: 1,
        root: leafHash,
        steps: [],
      },
      anchor: checkpoint,
    };
    const keyRegistry: readonly KeyRegistryEntry[] = [
      {
        keyId: devSigner.keyId,
        keyVersion: devSigner.keyVersion,
        algorithm: "ES256",
        publicKeyPem: devSigner.publicKeyPem,
        validFrom: "2026-01-01T00:00:00Z",
        protectionLevel: "LOCAL_DEV_SOFTWARE",
      },
    ];

    // Fails closed without explicit allowLocalDevTrust=true.
    const rejectedLocal = verifyAuditPacket(packet, {
      keyRegistry,
      trustedCheckpoint: checkpoint,
    });
    assert.equal(rejectedLocal.ok, false);
    assert.ok(
      rejectedLocal.reasons.some((r) => r.includes("allowLocalDevTrust")),
    );

    // Passes with explicit local-dev opt-in and matching trust inputs.
    assert.deepEqual(
      verifyAuditPacket(packet, {
        keyRegistry,
        trustedCheckpoint: checkpoint,
        allowLocalDevTrust: true,
      }),
      { ok: true, reasons: [] },
    );

    // Rejects tampered claim, wrong checkpoint root/network/vk, and compromised key.
    assert.equal(
      verifyAuditPacket(
        { ...packet, claims: { ...claims, runId: "run-tampered" } },
        {
          keyRegistry,
          trustedCheckpoint: checkpoint,
          allowLocalDevTrust: true,
        },
      ).ok,
      false,
    );
    assert.equal(
      verifyAuditPacket(packet, {
        keyRegistry,
        trustedCheckpoint: { ...checkpoint, networkId: "preprod" },
        allowLocalDevTrust: true,
      }).ok,
      false,
    );
    assert.equal(
      verifyAuditPacket(packet, {
        keyRegistry,
        trustedCheckpoint: { ...checkpoint, verifierKeyHash: "00".repeat(32) },
        allowLocalDevTrust: true,
      }).ok,
      false,
    );
    assert.equal(
      verifyAuditPacket(packet, {
        keyRegistry: [
          {
            ...keyRegistry[0]!,
            revokedAt: "2026-12-02T19:06:00Z",
            revocationReason: "compromised",
            compromiseEffectiveAt: "2026-12-02T19:00:00Z",
          },
        ],
        trustedCheckpoint: checkpoint,
        allowLocalDevTrust: true,
      }).ok,
      false,
    );
  });

  it("communicates with v1 HTTP endpoints over localhost with Bearer auth and Idempotency-Key", async () => {
    const seen: Array<{
      method: string;
      url: string;
      auth: string | undefined;
      idem: string | undefined;
    }> = [];
    const server = http.createServer((req, res) => {
      seen.push({
        method: req.method ?? "",
        url: req.url ?? "",
        auth: req.headers.authorization,
        idem: req.headers["idempotency-key"] as string | undefined,
      });
      res.setHeader("content-type", "application/json");
      if (req.url === "/v1/attest") {
        res.statusCode = 202;
        res.end(
          JSON.stringify({
            attestationId: "att_1",
            batchId: "batch_1",
            batchStatus: "pending",
            leafHash: "11".repeat(32),
            idempotentReplay: false,
          }),
        );
        return;
      }
      res.statusCode = 403;
      res.end(JSON.stringify({ error: "Forbidden" }));
    });
    await new Promise<void>((resolve) =>
      server.listen(0, "127.0.0.1", () => resolve()),
    );
    const addr = server.address();
    assert.ok(addr && typeof addr === "object");

    try {
      const client = new SeraphClient({
        baseUrl: `http://127.0.0.1:${addr.port}`,
        apiKey: "test-api-key",
      });
      const devSigner = createLocalDevP256Signer({
        allowLocalDevSigner: true,
        keyId: "k1",
        keyVersion: "v1",
      });
      const { claims } = createBlindedEvidenceClaims({
        tenantId: "t1",
        runId: "r1",
        policyVersion: "p1",
        modelId: "m1",
        piiRedacted: true,
        evidenceDigest: "22".repeat(32),
        signerId: "s1",
        keyId: "k1",
        keyVersion: "v1",
        authorizationRef: "a1",
        issuedAt: "2026-12-02T19:00:00Z",
      });
      const res = await client.attest(devSigner.signClaims(claims), {
        idempotencyKey: "idem-sdk-1",
      });
      assert.equal(res.batchId, "batch_1");
      assert.equal(seen[0]?.auth, "Bearer test-api-key");
      assert.equal(seen[0]?.idem, "idem-sdk-1");

      await assert.rejects(
        () => client.getBatch("batch_forbidden"),
        (err: unknown) => err instanceof SeraphHttpError && err.status === 403,
      );
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
