import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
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

const VK_HASH = "ff".repeat(32);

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

  it("enforces review-hardened trustProfile allowlist, LOCAL_DEV_SOFTWARE gating, strict checkpoint/lifecycle validation, and non-JSON HTTP error handling", async () => {
    const devSigner = createLocalDevP256Signer({
      allowLocalDevSigner: true,
      keyId: "hardened-k1",
      keyVersion: "v1",
    });
    const { claims } = createBlindedEvidenceClaims({
      tenantId: "tenant-h",
      runId: "run-h-1",
      policyVersion: "pol-1",
      modelId: "model-1",
      piiRedacted: true,
      evidenceDigest: "33".repeat(32),
      signerId: "signer-1",
      keyId: "hardened-k1",
      keyVersion: "v1",
      authorizationRef: "auth-1",
      issuedAt: "2026-12-02T19:00:00Z",
    });
    // Rejects duplicate blinding salts (P2).
    assert.throws(
      () =>
        createBlindedEvidenceClaims({
          tenantId: "tenant-h",
          runId: "run-h-2",
          policyVersion: "pol-1",
          modelId: "model-1",
          piiRedacted: true,
          evidenceDigest: "33".repeat(32),
          signerId: "signer-1",
          keyId: "hardened-k1",
          keyVersion: "v1",
          authorizationRef: "auth-1",
          salts: { tenant: "aa".repeat(32), policy: "aa".repeat(32) },
        }),
      /distinct/,
    );
    // Rejects signing claims whose keyId does not match the signer (P2).
    assert.throws(
      () => devSigner.signClaims({ ...claims, keyId: "other-key" }),
      /do not match signer/,
    );

    const envelope = devSigner.signClaims(claims);
    const leafHash = hashMerkleLeaf(canonicalizeJson(claims));
    const prodCheckpoint: TrustedCheckpoint = {
      networkId: "preprod",
      trustProfile: "finalized-network",
      contractAddress: "ab".repeat(32),
      batchSequence: 1,
      merkleRoot: leafHash,
      anchoredAt: "2026-12-02T19:05:00Z",
      finalizedAt: "2026-12-02T19:05:18Z",
      blockHeight: 10,
      txId: "cd".repeat(32),
      verifierKeyHash: VK_HASH,
    };
    const packet: AuditPacket = {
      schemaVersion: "seraph.audit-packet/v1",
      batchId: "batch_h1",
      batchStatus: "finalized",
      attestationId: "att_h1",
      ...envelope,
      merkleProof: {
        schemaVersion: "seraph.merkle-proof/v1",
        leafHash,
        leafIndex: 0,
        treeSize: 1,
        root: leafHash,
        steps: [],
      },
      anchor: prodCheckpoint,
    };
    const devRegistry: readonly KeyRegistryEntry[] = [
      {
        keyId: "hardened-k1",
        keyVersion: "v1",
        algorithm: "ES256",
        publicKeyPem: devSigner.publicKeyPem,
        validFrom: "2026-01-01T00:00:00Z",
        protectionLevel: "LOCAL_DEV_SOFTWARE",
      },
    ];
    const hsmRegistry: readonly KeyRegistryEntry[] = [
      {
        keyId: "hardened-k1",
        keyVersion: "v1",
        algorithm: "ES256",
        publicKeyPem: devSigner.publicKeyPem,
        validFrom: "2026-01-01T00:00:00Z",
        protectionLevel: "AWS_KMS",
      },
    ];

    // P1: LOCAL_DEV_SOFTWARE key rejected under finalized-network even if allowLocalDevTrust=true.
    const devOnProd = verifyAuditPacket(packet, {
      keyRegistry: devRegistry,
      trustedCheckpoint: prodCheckpoint,
      allowLocalDevTrust: true,
    });
    assert.equal(devOnProd.ok, false);
    assert.ok(devOnProd.reasons.some((r) => r.includes("LOCAL_DEV_SOFTWARE")));

    // P0: unknown trustProfile fails closed.
    const unknownProfile = verifyAuditPacket(
      {
        ...packet,
        anchor: {
          ...prodCheckpoint,
          trustProfile: "unfinalized" as unknown as "finalized-network",
        },
      },
      {
        keyRegistry: hsmRegistry,
        trustedCheckpoint: {
          ...prodCheckpoint,
          trustProfile: "unfinalized" as unknown as "finalized-network",
        },
      },
    );
    assert.equal(unknownProfile.ok, false);
    assert.ok(unknownProfile.reasons.some((r) => r.includes("trustProfile")));

    // P1: anchoredAt > finalizedAt rejected.
    const badOrder = verifyAuditPacket(
      {
        ...packet,
        anchor: {
          ...prodCheckpoint,
          anchoredAt: "2026-12-02T19:10:00Z",
        },
      },
      {
        keyRegistry: hsmRegistry,
        trustedCheckpoint: {
          ...prodCheckpoint,
          anchoredAt: "2026-12-02T19:10:00Z",
        },
      },
    );
    assert.equal(badOrder.ok, false);
    assert.ok(badOrder.reasons.some((r) => r.includes("cannot exceed")));

    // P1: compromised with revokedAt < finalizedAt < compromiseEffectiveAt still rejected.
    const revBeforeComp = verifyAuditPacket(packet, {
      keyRegistry: [
        {
          ...hsmRegistry[0]!,
          revocationReason: "compromised",
          revokedAt: "2026-12-02T19:01:00Z",
          compromiseEffectiveAt: "2026-12-02T19:30:00Z",
        },
      ],
      trustedCheckpoint: prodCheckpoint,
    });
    assert.equal(revBeforeComp.ok, false);
    assert.ok(revBeforeComp.reasons.some((r) => r.includes("compromised")));

    // P1: superseded with compromiseEffectiveAt rejected.
    const supersededWithComp = verifyAuditPacket(packet, {
      keyRegistry: [
        {
          ...hsmRegistry[0]!,
          revocationReason: "superseded",
          revokedAt: "2026-12-02T19:30:00Z",
          compromiseEffectiveAt: "2026-12-02T19:30:00Z",
        },
      ],
      trustedCheckpoint: prodCheckpoint,
    });
    assert.equal(supersededWithComp.ok, false);

    // P1: non-object runtime inputs return structured failure instead of throwing TypeError.
    assert.equal(
      verifyAuditPacket(null as unknown as AuditPacket, {
        keyRegistry: hsmRegistry,
        trustedCheckpoint: prodCheckpoint,
      }).ok,
      false,
    );

    // P2: malformed trustProfile ({ toString: 0 }) returns structured failure without throwing TypeError.
    const malformedProfilePacket = JSON.parse(
      '{"anchor":{},"schemaVersion":"seraph.audit-packet/v1","batchId":"b","attestationId":"a","batchStatus":"finalized"}',
    ) as AuditPacket;
    const malformedProfileTrust = JSON.parse(
      '{"keyRegistry":[],"trustedCheckpoint":{"trustProfile":{"toString":0}}}',
    ) as {
      keyRegistry: KeyRegistryEntry[];
      trustedCheckpoint: TrustedCheckpoint;
    };
    const malformedProfileRes = verifyAuditPacket(
      malformedProfilePacket,
      malformedProfileTrust,
    );
    assert.equal(malformedProfileRes.ok, false);
    assert.ok(
      malformedProfileRes.reasons.some((r) =>
        r.includes("unsupported trustedCheckpoint.trustProfile"),
      ),
    );

    // P2: checkpoint safe-integer bounds (2^53 - 1 passes, 2^53 fails) for blockHeight and batchSequence.
    const maxSafeCp: TrustedCheckpoint = {
      ...prodCheckpoint,
      blockHeight: Number.MAX_SAFE_INTEGER,
      batchSequence: Number.MAX_SAFE_INTEGER,
    };
    assert.equal(
      verifyAuditPacket(
        { ...packet, anchor: maxSafeCp },
        { keyRegistry: hsmRegistry, trustedCheckpoint: maxSafeCp },
      ).ok,
      true,
    );
    const unsafeHeightCp: TrustedCheckpoint = {
      ...prodCheckpoint,
      blockHeight: Number.MAX_SAFE_INTEGER + 1,
    };
    assert.equal(
      verifyAuditPacket(
        { ...packet, anchor: unsafeHeightCp },
        { keyRegistry: hsmRegistry, trustedCheckpoint: unsafeHeightCp },
      ).ok,
      false,
    );
    const unsafeSeqCp: TrustedCheckpoint = {
      ...prodCheckpoint,
      batchSequence: Number.MAX_SAFE_INTEGER + 1,
    };
    assert.equal(
      verifyAuditPacket(
        { ...packet, anchor: unsafeSeqCp },
        { keyRegistry: hsmRegistry, trustedCheckpoint: unsafeSeqCp },
      ).ok,
      false,
    );

    // P2: SeraphClient handles non-JSON HTTP error bodies with SeraphHttpError (not SyntaxError) and validates URL/IDs.
    assert.throws(
      () =>
        new SeraphClient({
          baseUrl: "ftp://127.0.0.1:8787",
          apiKey: "valid-key",
        }),
      /http\(s\)/,
    );
    const htmlClient = new SeraphClient({
      baseUrl: "http://127.0.0.1:8787",
      apiKey: "valid-key",
      fetchImpl: () =>
        Promise.resolve(
          new Response("<html>502 Bad Gateway</html>", {
            status: 502,
            headers: { "content-type": "text/html" },
          }),
        ),
    });
    await assert.rejects(
      () => htmlClient.listApiKeys(),
      (err: unknown) =>
        err instanceof SeraphHttpError &&
        err.status === 502 &&
        err.message.includes("502 Bad Gateway"),
    );
    assert.throws(() => htmlClient.getBatch("   "), /non-empty/);
  });

  it("matches built Rust CLI on raw JSON for RFC 8785 Appendix B numeric claims and checkpoint integer bounds (P1/P2)", () => {
    const repoRoot = path.resolve(
      path.dirname(fileURLToPath(import.meta.url)),
      "../../..",
    );
    const cliBin = path.join(repoRoot, "cli/target/debug/seraph");
    const hasCli = fs.existsSync(cliBin);

    const signer = createLocalDevP256Signer({
      allowLocalDevSigner: true,
      keyId: "cli-parity-k",
      keyVersion: "1",
    });
    const registry: readonly KeyRegistryEntry[] = [
      {
        keyId: "cli-parity-k",
        keyVersion: "1",
        algorithm: "ES256",
        publicKeyPem: signer.publicKeyPem,
        validFrom: "2026-01-01T00:00:00Z",
        protectionLevel: "LOCAL_DEV_SOFTWARE",
      },
    ];
    const baseClaims = {
      tenantCommitment: "aa".repeat(32),
      runId: "r-num-parity",
      policyCommitment: "bb".repeat(32),
      modelCommitment: "cc".repeat(32),
      redactionCommitment: "dd".repeat(32),
      evidenceDigest: "ee".repeat(32),
      signerId: "s",
      keyId: "cli-parity-k",
      keyVersion: "1",
      authorizationRef: "a",
      issuedAt: "2026-12-02T19:00:00Z",
    };

    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "seraph-cli-num-"));
    try {
      const regPath = path.join(tmpDir, "registry.json");
      fs.writeFileSync(regPath, JSON.stringify(registry));

      const verifyBoth = (
        packetObj: AuditPacket,
        cpObj: TrustedCheckpoint,
        expectedOk: boolean,
        label: string,
      ) => {
        const tsRes = verifyAuditPacket(packetObj, {
          keyRegistry: registry,
          trustedCheckpoint: cpObj,
          allowLocalDevTrust: true,
        });
        assert.equal(
          tsRes.ok,
          expectedOk,
          `TS mismatch on ${label}: ${tsRes.reasons.join("; ")}`,
        );
        if (hasCli) {
          const pktPath = path.join(tmpDir, "packet.json");
          const cpPath = path.join(tmpDir, "checkpoint.json");
          fs.writeFileSync(pktPath, JSON.stringify(packetObj));
          fs.writeFileSync(cpPath, JSON.stringify(cpObj));
          const proc = spawnSync(
            cliBin,
            [
              "verify",
              "--packet",
              pktPath,
              "--key-registry",
              regPath,
              "--checkpoint",
              cpPath,
              "--allow-local-dev-trust",
            ],
            { encoding: "utf8" },
          );
          if (expectedOk) {
            assert.equal(
              proc.status,
              0,
              `Rust CLI rejected ${label}: ${proc.stderr}`,
            );
            assert.equal(proc.stdout.trim(), "VERIFIED");
          } else {
            assert.notEqual(
              proc.status,
              0,
              `Rust CLI unexpectedly accepted ${label}`,
            );
          }
        }
      };

      const makeSigned = (
        claimsObj: typeof baseClaims & { x?: number },
        cpOverrides: Partial<TrustedCheckpoint> = {},
      ) => {
        const root = hashMerkleLeaf(canonicalizeJson(claimsObj));
        const cp: TrustedCheckpoint = {
          networkId: "undeployed",
          trustProfile: "local-undeployed-dev",
          contractAddress: "ab".repeat(32),
          batchSequence: 1,
          merkleRoot: root,
          anchoredAt: "2026-12-02T19:05:00Z",
          finalizedAt: "2026-12-02T19:05:18Z",
          blockHeight: 15,
          txId: "cd".repeat(32),
          verifierKeyHash: VK_HASH,
          ...cpOverrides,
        };
        const pkt: AuditPacket = {
          schemaVersion: "seraph.audit-packet/v1",
          batchId: "b",
          batchStatus: "finalized",
          attestationId: "a",
          ...signer.signClaims(claimsObj),
          merkleProof: {
            schemaVersion: "seraph.merkle-proof/v1",
            leafHash: root,
            leafIndex: 0,
            treeSize: 1,
            root,
            steps: [],
          },
          anchor: cp,
        };
        return { pkt, cp };
      };

      // 1. Ordinary string-only packet passes both.
      const ordinary = makeSigned(baseClaims);
      verifyBoth(ordinary.pkt, ordinary.cp, true, "ordinary string-only");

      // 2. PM review control: 9.999999999999996e22 passes both; altered 9.999999999999997e22 fails BOTH!
      const control = makeSigned({ ...baseClaims, x: 9.999999999999996e22 });
      verifyBoth(control.pkt, control.cp, true, "signed 9.999999999999996e22");
      verifyBoth(
        {
          ...control.pkt,
          claims: {
            ...control.pkt.claims,
            x: 9.999999999999997e22,
          } as typeof baseClaims,
        },
        control.cp,
        false,
        "altered 9.999999999999997e22",
      );

      // 3. All 19 finite RFC 8785 Appendix B boundary vectors signed by TS verify in built Rust CLI!
      const appendixBVectors = [
        0, -0, 5e-324, 2.225073858507201e-308, 2.2250738585072014e-308,
        0.00000099999999999999995, 9.999999999999997e-7, 0.000001, 0.002, 1e-27,
        1.0, 4.5, 333333333.33333329, 9007199254740991, 9007199254740992,
        999999999999999900000, 9.999999999999996e22, 9.999999999999997e22,
        1.0000000000000001e23, 1e30, 1.7976931348623157e308,
      ];
      for (const val of appendixBVectors) {
        const vec = makeSigned({ ...baseClaims, x: val });
        verifyBoth(vec.pkt, vec.cp, true, `RFC 8785 vector ${String(val)}`);
      }

      // 4. Checkpoint safe-integer boundary parity in both TS and built Rust CLI.
      const safeMax = makeSigned(baseClaims, {
        blockHeight: Number.MAX_SAFE_INTEGER,
        batchSequence: Number.MAX_SAFE_INTEGER,
      });
      verifyBoth(safeMax.pkt, safeMax.cp, true, "checkpoint MAX_SAFE_INTEGER");

      const unsafeHeight = makeSigned(baseClaims, {
        blockHeight: Number.MAX_SAFE_INTEGER + 1,
      });
      verifyBoth(
        unsafeHeight.pkt,
        unsafeHeight.cp,
        false,
        "checkpoint blockHeight=2^53",
      );

      const unsafeSeq = makeSigned(baseClaims, {
        batchSequence: Number.MAX_SAFE_INTEGER + 1,
      });
      verifyBoth(
        unsafeSeq.pkt,
        unsafeSeq.cp,
        false,
        "checkpoint batchSequence=2^53",
      );
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });
});
