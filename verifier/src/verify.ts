import { createHash, createPublicKey, verify } from "node:crypto";

export type DomainTag =
  | "seraph:v1:evidence"
  | "seraph:v1:field-commit"
  | "seraph:v1:merkle-leaf"
  | "seraph:v1:merkle-node";

export type SignatureAlgorithm = "ES256" | "Ed25519";

export interface MerkleProofStep {
  readonly position: "left" | "right";
  readonly hash: string;
}

export interface MerkleInclusionProof {
  readonly schemaVersion: "seraph.merkle-proof/v1";
  readonly leafHash: string;
  readonly leafIndex: number;
  readonly treeSize: number;
  readonly root: string;
  readonly steps: readonly MerkleProofStep[];
}

export interface EvidenceClaims {
  readonly tenantCommitment: string;
  readonly runId: string;
  readonly policyVersion: string;
  readonly modelCommitment: string;
  readonly redactionCommitment: string;
  readonly signerId: string;
  readonly keyId: string;
  readonly keyVersion: string;
  readonly authorizationRef: string;
  readonly issuedAt: string;
}

export interface KeyRegistryEntry {
  readonly keyId: string;
  readonly keyVersion: string;
  readonly algorithm: SignatureAlgorithm;
  readonly publicKeyPem: string;
  readonly validFrom: string;
  readonly revokedAt?: string;
  readonly revocationReason?: "superseded" | "compromised";
}

export interface SignedEvidencePacket {
  readonly claims: EvidenceClaims;
  readonly signatureAlgorithm: SignatureAlgorithm;
  readonly signatureEncoding: "asn1-der" | "raw-64";
  readonly signatureBase64: string;
  readonly merkleProof: MerkleInclusionProof;
  readonly anchorFinalizedAt: string;
  readonly trustedCheckpointRoot: string;
}

export interface VerificationResult {
  readonly ok: boolean;
  readonly reasons: readonly string[];
}

const HEX_64_RE = /^[0-9a-f]{64}$/;

function assertHex32(value: string, label: string): void {
  if (!HEX_64_RE.test(value)) {
    throw new Error(`${label} must be 64 lowercase hex characters`);
  }
}

function serializeCanonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Canonical JSON does not permit NaN or Infinity");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => serializeCanonical(item)).join(",")}]`;
  }
  if (typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = entries.map(
      ([key, entryValue]) =>
        `${JSON.stringify(key)}:${serializeCanonical(entryValue)}`,
    );
    return `{${pairs.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonical JSON: ${typeof value}`);
}

export function canonicalizeJson(value: unknown): string {
  if (value === undefined) {
    throw new Error("Top-level canonical JSON value cannot be undefined");
  }
  return serializeCanonical(value);
}

export function domainHashHex(
  domain: DomainTag,
  payload: string | Uint8Array,
): string {
  const hash = createHash("sha256");
  hash.update(Buffer.from(domain, "utf8"));
  hash.update(Uint8Array.of(0));
  hash.update(
    typeof payload === "string" ? Buffer.from(payload, "utf8") : payload,
  );
  return hash.digest("hex");
}

export function hashMerkleLeaf(canonicalLeafPayload: string): string {
  return domainHashHex("seraph:v1:merkle-leaf", canonicalLeafPayload);
}

export function hashMerkleNode(leftHex: string, rightHex: string): string {
  assertHex32(leftHex, "leftHex");
  assertHex32(rightHex, "rightHex");
  return domainHashHex(
    "seraph:v1:merkle-node",
    Buffer.concat([Buffer.from(leftHex, "hex"), Buffer.from(rightHex, "hex")]),
  );
}

export function evidenceSigningPayload(claims: EvidenceClaims): Buffer {
  return Buffer.from(`seraph:v1:evidence\0${canonicalizeJson(claims)}`, "utf8");
}

export function verifyInclusionProof(proof: MerkleInclusionProof): boolean {
  if (proof.schemaVersion !== "seraph.merkle-proof/v1") return false;
  if (!HEX_64_RE.test(proof.leafHash) || !HEX_64_RE.test(proof.root)) {
    return false;
  }
  if (
    !Number.isInteger(proof.treeSize) ||
    proof.treeSize <= 0 ||
    !Number.isInteger(proof.leafIndex) ||
    proof.leafIndex < 0 ||
    proof.leafIndex >= proof.treeSize
  ) {
    return false;
  }
  let computed = proof.leafHash;
  for (const step of proof.steps) {
    if (!HEX_64_RE.test(step.hash)) return false;
    computed =
      step.position === "left"
        ? hashMerkleNode(step.hash, computed)
        : hashMerkleNode(computed, step.hash);
  }
  return computed === proof.root;
}

function checkKeyLifecycle(
  entry: KeyRegistryEntry,
  anchorMs: number,
  reasons: string[],
): void {
  const validFromMs = Date.parse(entry.validFrom);
  if (!Number.isFinite(validFromMs) || anchorMs < validFromMs) {
    reasons.push("signing key was not yet valid at anchor timestamp");
  }
  if (entry.revokedAt !== undefined) {
    const revokedMs = Date.parse(entry.revokedAt);
    if (!Number.isFinite(revokedMs)) {
      reasons.push("invalid revokedAt timestamp in key registry");
      return;
    }
    if (entry.revocationReason === "compromised" && anchorMs >= revokedMs) {
      reasons.push("signing key was revoked as compromised at anchor time");
    } else if (anchorMs > revokedMs) {
      reasons.push("signing key was already superseded before anchor time");
    }
  }
}

function verifyCryptographicSignature(
  packet: SignedEvidencePacket,
  entry: KeyRegistryEntry,
): boolean {
  const expectedEncoding = entry.algorithm === "ES256" ? "asn1-der" : "raw-64";
  if (packet.signatureEncoding !== expectedEncoding) return false;

  const sigBytes = Buffer.from(packet.signatureBase64, "base64");
  if (entry.algorithm === "Ed25519" && sigBytes.byteLength !== 64) {
    return false;
  }
  const payload = evidenceSigningPayload(packet.claims);
  const publicKey = createPublicKey(entry.publicKeyPem);
  return entry.algorithm === "ES256"
    ? verify("sha256", payload, publicKey, sigBytes)
    : verify(null, payload, publicKey, sigBytes);
}

export function verifySignedEvidencePacket(
  packet: SignedEvidencePacket,
  keyRegistry: readonly KeyRegistryEntry[],
): VerificationResult {
  const reasons: string[] = [];
  const anchorMs = Date.parse(packet.anchorFinalizedAt);
  if (!Number.isFinite(anchorMs)) {
    reasons.push("invalid anchorFinalizedAt timestamp");
  }

  const keyEntry = keyRegistry.find(
    (item) =>
      item.keyId === packet.claims.keyId &&
      item.keyVersion === packet.claims.keyVersion,
  );
  if (!keyEntry) {
    reasons.push("matching keyId/keyVersion not found in trusted key registry");
  } else {
    if (keyEntry.algorithm !== packet.signatureAlgorithm) {
      reasons.push("signatureAlgorithm does not match key registry algorithm");
    }
    if (Number.isFinite(anchorMs)) {
      checkKeyLifecycle(keyEntry, anchorMs, reasons);
    }
    if (!verifyCryptographicSignature(packet, keyEntry)) {
      reasons.push("cryptographic signature verification failed");
    }
  }

  const expectedLeaf = hashMerkleLeaf(canonicalizeJson(packet.claims));
  if (packet.merkleProof.leafHash !== expectedLeaf) {
    reasons.push("merkleProof.leafHash does not match canonical claims");
  }
  if (packet.merkleProof.root !== packet.trustedCheckpointRoot) {
    reasons.push(
      "merkleProof.root does not match trusted finalized checkpoint",
    );
  }
  if (!verifyInclusionProof(packet.merkleProof)) {
    reasons.push("merkle inclusion proof failed verification");
  }

  return { ok: reasons.length === 0, reasons };
}
