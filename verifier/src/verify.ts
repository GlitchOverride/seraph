import {
  createHash,
  createPublicKey,
  verify,
  type KeyObject,
} from "node:crypto";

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
  readonly policyCommitment: string;
  readonly modelCommitment: string;
  readonly redactionCommitment: string;
  readonly evidenceDigest: string;
  readonly signerId: string;
  readonly keyId: string;
  readonly keyVersion: string;
  readonly authorizationRef: string;
  readonly issuedAt: string;
  readonly humanApprovalRef?: string;
}

export type TrustProfile = "local-undeployed-dev" | "finalized-network";

export interface KeyRegistryEntry {
  readonly keyId: string;
  readonly keyVersion: string;
  readonly algorithm: SignatureAlgorithm;
  readonly publicKeyPem: string;
  readonly validFrom: string;
  readonly revokedAt?: string;
  readonly revocationReason?: "superseded" | "compromised";
  readonly compromiseEffectiveAt?: string;
  readonly protectionLevel?: string;
}

export interface TrustedCheckpoint {
  readonly networkId: string;
  readonly trustProfile: TrustProfile;
  readonly contractAddress: string;
  readonly batchSequence: number;
  readonly merkleRoot: string;
  readonly anchoredAt: string;
  readonly finalizedAt: string;
  readonly blockHeight: number;
  readonly txId: string;
  readonly verifierKeyHash: string;
}

export interface AuditPacket {
  readonly schemaVersion: "seraph.audit-packet/v1";
  readonly batchId: string;
  readonly batchStatus: "finalized";
  readonly attestationId: string;
  readonly claims: EvidenceClaims;
  readonly signatureAlgorithm: SignatureAlgorithm;
  readonly signatureEncoding: "asn1-der" | "raw-64";
  readonly signatureBase64: string;
  readonly merkleProof: MerkleInclusionProof;
  readonly anchor: TrustedCheckpoint;
}

export interface VerificationTrustInputs {
  readonly keyRegistry: readonly KeyRegistryEntry[];
  readonly trustedCheckpoint: TrustedCheckpoint;
  readonly allowLocalDevTrust?: boolean;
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
const BASE64_RE =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ISO_UTC_RE =
  /^(\d{4}-\d{2}-\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;

function parseStrictIsoUtc(value: string): number {
  const match = ISO_UTC_RE.exec(value);
  if (!match?.[1]) return NaN;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return NaN;
  return new Date(parsed).toISOString().slice(0, 10) === match[1]
    ? parsed
    : NaN;
}

function assertHex32(value: string, label: string): void {
  if (!HEX_64_RE.test(value)) {
    throw new Error(`${label} must be 64 lowercase hex characters`);
  }
}

function assertNoLoneSurrogates(text: string): void {
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = text.charCodeAt(i + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        throw new Error(
          "Canonical JSON does not permit lone UTF-16 surrogates",
        );
      }
      i++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new Error("Canonical JSON does not permit lone UTF-16 surrogates");
    }
  }
}

function serializeCanonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "string") {
    assertNoLoneSurrogates(value);
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Canonical JSON does not permit NaN or Infinity");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    const items: string[] = [];
    for (let i = 0; i < value.length; i++) {
      if (!(i in value) || value[i] === undefined) {
        throw new Error(
          "Canonical JSON does not permit sparse or undefined array elements",
        );
      }
      items.push(serializeCanonical(value[i]));
    }
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    const proto: unknown = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      throw new Error("Canonical JSON permits only plain objects");
    }
    const entries = Object.entries(value as Record<string, unknown>)
      .filter(([, entryValue]) => entryValue !== undefined)
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const pairs = entries.map(([key, entryValue]) => {
      assertNoLoneSurrogates(key);
      return `${JSON.stringify(key)}:${serializeCanonical(entryValue)}`;
    });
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

export function commitBlindedField(
  fieldName: string,
  value: unknown,
  saltHex: string,
): string {
  if (!fieldName.trim()) {
    throw new Error("fieldName must be a non-empty string");
  }
  assertHex32(saltHex, "saltHex");
  const canonical = canonicalizeJson({
    field: fieldName,
    salt: saltHex,
    value,
  });
  return domainHashHex("seraph:v1:field-commit", canonical);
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

export function expectedStepPositions(
  leafIndex: number,
  treeSize: number,
): readonly ("left" | "right")[] {
  const positions: ("left" | "right")[] = [];
  let cursor = leafIndex;
  let levelSize = treeSize;
  while (levelSize > 1) {
    if (cursor % 2 === 1) {
      positions.push("left");
    } else if (cursor + 1 < levelSize) {
      positions.push("right");
    }
    cursor = Math.floor(cursor / 2);
    levelSize = Math.ceil(levelSize / 2);
  }
  return positions;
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
  const expected = expectedStepPositions(proof.leafIndex, proof.treeSize);
  if (proof.steps.length !== expected.length) return false;

  let computed = proof.leafHash;
  for (let i = 0; i < proof.steps.length; i++) {
    const step = proof.steps[i];
    const expectedPos = expected[i];
    if (!step || step.position !== expectedPos || !HEX_64_RE.test(step.hash)) {
      return false;
    }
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
  const validFromMs = parseStrictIsoUtc(entry.validFrom);
  if (!Number.isFinite(validFromMs) || anchorMs < validFromMs) {
    reasons.push("signing key was not yet valid at anchor timestamp");
  }
  const hasRevocationField =
    entry.revokedAt !== undefined ||
    entry.revocationReason !== undefined ||
    entry.compromiseEffectiveAt !== undefined;
  if (!hasRevocationField) return;

  if (
    entry.revocationReason !== "superseded" &&
    entry.revocationReason !== "compromised"
  ) {
    reasons.push(
      "key revocation record missing explicit valid revocationReason",
    );
    return;
  }
  if (entry.revocationReason === "compromised") {
    const effectiveRaw = entry.compromiseEffectiveAt ?? entry.revokedAt;
    const effectiveMs = effectiveRaw ? parseStrictIsoUtc(effectiveRaw) : NaN;
    if (!Number.isFinite(effectiveMs)) {
      reasons.push("invalid compromiseEffectiveAt/revokedAt timestamp");
      return;
    }
    if (anchorMs >= effectiveMs) {
      reasons.push("signing key was compromised at or before anchor timestamp");
    }
    return;
  }
  const revokedMs = entry.revokedAt ? parseStrictIsoUtc(entry.revokedAt) : NaN;
  if (!Number.isFinite(revokedMs)) {
    reasons.push("invalid revokedAt timestamp for superseded key");
    return;
  }
  if (anchorMs >= revokedMs) {
    reasons.push("signing key was already superseded at anchor time");
  }
}

function matchesAlgorithmKeyType(
  algorithm: SignatureAlgorithm,
  publicKey: KeyObject,
): boolean {
  if (algorithm === "ES256") {
    return (
      publicKey.asymmetricKeyType === "ec" &&
      publicKey.asymmetricKeyDetails?.namedCurve === "prime256v1"
    );
  }
  return publicKey.asymmetricKeyType === "ed25519";
}

function verifyCryptographicSignature(
  packet: SignedEvidencePacket,
  entry: KeyRegistryEntry,
  canonicalClaims: string,
): boolean {
  const expectedEncoding = entry.algorithm === "ES256" ? "asn1-der" : "raw-64";
  if (packet.signatureEncoding !== expectedEncoding) return false;
  if (!packet.signatureBase64 || !BASE64_RE.test(packet.signatureBase64)) {
    return false;
  }
  const sigBytes = Buffer.from(packet.signatureBase64, "base64");
  if (entry.algorithm === "Ed25519" && sigBytes.byteLength !== 64) {
    return false;
  }
  try {
    const publicKey = createPublicKey(entry.publicKeyPem);
    if (!matchesAlgorithmKeyType(entry.algorithm, publicKey)) {
      return false;
    }
    const payload = Buffer.from(
      `seraph:v1:evidence\0${canonicalClaims}`,
      "utf8",
    );
    return entry.algorithm === "ES256"
      ? verify("sha256", payload, publicKey, sigBytes)
      : verify(null, payload, publicKey, sigBytes);
  } catch {
    return false;
  }
}

export function verifySignedEvidencePacket(
  packet: SignedEvidencePacket,
  keyRegistry: readonly KeyRegistryEntry[],
): VerificationResult {
  const reasons: string[] = [];
  const anchorMs = parseStrictIsoUtc(packet.anchorFinalizedAt);
  if (!Number.isFinite(anchorMs)) {
    reasons.push("invalid anchorFinalizedAt UTC ISO-8601 timestamp");
  }
  if (!Number.isFinite(parseStrictIsoUtc(packet.claims.issuedAt))) {
    reasons.push("invalid claims.issuedAt UTC ISO-8601 timestamp");
  }

  let canonicalClaims: string | null = null;
  try {
    canonicalClaims = canonicalizeJson(packet.claims);
  } catch (error) {
    reasons.push(
      `claims canonicalization failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  const matchingKeys = keyRegistry.filter(
    (item) =>
      item.keyId === packet.claims.keyId &&
      item.keyVersion === packet.claims.keyVersion,
  );
  if (matchingKeys.length === 0) {
    reasons.push("matching keyId/keyVersion not found in trusted key registry");
  } else if (matchingKeys.length > 1) {
    reasons.push("duplicate keyId/keyVersion entries in trusted key registry");
  } else {
    const keyEntry = matchingKeys[0]!;
    if (keyEntry.algorithm !== packet.signatureAlgorithm) {
      reasons.push("signatureAlgorithm does not match key registry algorithm");
    }
    if (Number.isFinite(anchorMs)) {
      checkKeyLifecycle(keyEntry, anchorMs, reasons);
    }
    if (
      canonicalClaims === null ||
      !verifyCryptographicSignature(packet, keyEntry, canonicalClaims)
    ) {
      reasons.push("cryptographic signature verification failed");
    }
  }

  if (canonicalClaims !== null) {
    const expectedLeaf = hashMerkleLeaf(canonicalClaims);
    if (packet.merkleProof.leafHash !== expectedLeaf) {
      reasons.push("merkleProof.leafHash does not match canonical claims");
    }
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

function checkTrustedCheckpointBinding(
  packetAnchor: TrustedCheckpoint,
  trusted: TrustedCheckpoint,
  reasons: string[],
): void {
  const bindings: readonly [string, unknown, unknown][] = [
    ["networkId", packetAnchor.networkId, trusted.networkId],
    ["trustProfile", packetAnchor.trustProfile, trusted.trustProfile],
    ["contractAddress", packetAnchor.contractAddress, trusted.contractAddress],
    ["batchSequence", packetAnchor.batchSequence, trusted.batchSequence],
    ["merkleRoot", packetAnchor.merkleRoot, trusted.merkleRoot],
    ["anchoredAt", packetAnchor.anchoredAt, trusted.anchoredAt],
    ["finalizedAt", packetAnchor.finalizedAt, trusted.finalizedAt],
    ["blockHeight", packetAnchor.blockHeight, trusted.blockHeight],
    ["txId", packetAnchor.txId, trusted.txId],
    ["verifierKeyHash", packetAnchor.verifierKeyHash, trusted.verifierKeyHash],
  ];
  for (const [field, actual, expected] of bindings) {
    if (actual !== expected) {
      reasons.push(`anchor.${field} does not match trusted checkpoint`);
    }
  }
}

/**
 * Verifies a finalized `seraph.audit-packet/v1` against independently supplied
 * key-registry and finalized-checkpoint trust inputs. A packet can never
 * authenticate itself by supplying its own root, key registry, or finality.
 */
export function verifyAuditPacket(
  packet: AuditPacket,
  trustInputs: VerificationTrustInputs,
): VerificationResult {
  const reasons: string[] = [];
  if (packet.schemaVersion !== "seraph.audit-packet/v1") {
    reasons.push("unsupported audit packet schemaVersion");
  }
  if (packet.batchStatus !== "finalized") {
    reasons.push("audit packet batchStatus must be finalized");
  }
  const trusted = trustInputs.trustedCheckpoint;
  if (
    trusted.trustProfile === "local-undeployed-dev" &&
    trustInputs.allowLocalDevTrust !== true
  ) {
    reasons.push(
      "local-undeployed-dev trust profile requires explicit allowLocalDevTrust=true",
    );
  }
  if (!HEX_64_RE.test(trusted.merkleRoot)) {
    reasons.push("trustedCheckpoint.merkleRoot must be 64 lowercase hex chars");
  }
  if (!HEX_64_RE.test(trusted.verifierKeyHash)) {
    reasons.push(
      "trustedCheckpoint.verifierKeyHash must be 64 lowercase hex chars",
    );
  }
  checkTrustedCheckpointBinding(packet.anchor, trusted, reasons);

  const inner = verifySignedEvidencePacket(
    {
      claims: packet.claims,
      signatureAlgorithm: packet.signatureAlgorithm,
      signatureEncoding: packet.signatureEncoding,
      signatureBase64: packet.signatureBase64,
      merkleProof: packet.merkleProof,
      anchorFinalizedAt: trusted.finalizedAt,
      trustedCheckpointRoot: trusted.merkleRoot,
    },
    trustInputs.keyRegistry,
  );
  reasons.push(...inner.reasons);
  return { ok: reasons.length === 0, reasons };
}
