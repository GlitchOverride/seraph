import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign as cryptoSign,
  type KeyObject,
} from "node:crypto";
import {
  canonicalizeJson,
  commitBlindedField,
  domainHashHex,
  evidenceSigningPayload,
  hashMerkleLeaf,
  hashMerkleNode,
  parseStrictIsoUtc,
  verifyAuditPacket,
  verifyInclusionProof,
  verifySignedEvidencePacket,
  type AuditPacket,
  type DomainTag,
  type EvidenceClaims,
  type KeyRegistryEntry,
  type MerkleInclusionProof,
  type MerkleProofStep,
  type SignatureAlgorithm,
  type SignedEvidencePacket,
  type TrustedCheckpoint,
  type TrustProfile,
  type VerificationResult,
  type VerificationTrustInputs,
} from "@seraph/verifier";

export {
  canonicalizeJson,
  commitBlindedField,
  domainHashHex,
  evidenceSigningPayload,
  hashMerkleLeaf,
  hashMerkleNode,
  verifyAuditPacket,
  verifyInclusionProof,
  verifySignedEvidencePacket,
  type AuditPacket,
  type DomainTag,
  type EvidenceClaims,
  type KeyRegistryEntry,
  type MerkleInclusionProof,
  type MerkleProofStep,
  type SignatureAlgorithm,
  type SignedEvidencePacket,
  type TrustedCheckpoint,
  type TrustProfile,
  type VerificationResult,
  type VerificationTrustInputs,
};

export type ApiKeyScope = "attest" | "batches:read" | "verify" | "keys:manage";
export type BatchStatus = "pending" | "anchoring" | "finalized" | "failed";

export interface SignedClaimsEnvelope {
  readonly claims: EvidenceClaims;
  readonly signatureAlgorithm: SignatureAlgorithm;
  readonly signatureEncoding: "asn1-der" | "raw-64";
  readonly signatureBase64: string;
}

export interface BlindedClaimsInput {
  readonly tenantId: string;
  readonly runId: string;
  readonly policyVersion: string;
  readonly modelId: string;
  readonly piiRedacted: boolean;
  readonly evidenceDigest: string;
  readonly signerId: string;
  readonly keyId: string;
  readonly keyVersion: string;
  readonly authorizationRef: string;
  readonly issuedAt?: string;
  readonly humanApprovalRef?: string;
  readonly salts?: {
    readonly tenant?: string;
    readonly policy?: string;
    readonly model?: string;
    readonly redaction?: string;
  };
}

export interface BlindedClaimsResult {
  readonly claims: EvidenceClaims;
  readonly salts: {
    readonly tenant: string;
    readonly policy: string;
    readonly model: string;
    readonly redaction: string;
  };
}

const HEX_64_RE = /^[0-9a-f]{64}$/;

function assertNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${label} must be a non-empty string`);
  }
  return value;
}

function randomSaltHex(): string {
  return randomBytes(32).toString("hex");
}

/**
 * Computes SHA-256 hex digest of a canonicalized blinded evidence metadata object.
 */
export function hashEvidencePayload(payload: unknown): string {
  return createHash("sha256")
    .update(canonicalizeJson(payload), "utf8")
    .digest("hex");
}

/**
 * Constructs canonical `EvidenceClaims` with independent 256-bit salts for every
 * low-entropy field so raw tenant, model, policy, or redaction values are never
 * exposed unblinded.
 */
export function createBlindedEvidenceClaims(
  input: BlindedClaimsInput,
): BlindedClaimsResult {
  assertNonEmptyString(input.tenantId, "tenantId");
  assertNonEmptyString(input.runId, "runId");
  assertNonEmptyString(input.policyVersion, "policyVersion");
  assertNonEmptyString(input.modelId, "modelId");
  if (typeof input.piiRedacted !== "boolean") {
    throw new Error("piiRedacted must be a boolean");
  }
  if (
    typeof input.evidenceDigest !== "string" ||
    !HEX_64_RE.test(input.evidenceDigest)
  ) {
    throw new Error("evidenceDigest must be 64 lowercase hex characters");
  }
  assertNonEmptyString(input.signerId, "signerId");
  assertNonEmptyString(input.keyId, "keyId");
  assertNonEmptyString(input.keyVersion, "keyVersion");
  assertNonEmptyString(input.authorizationRef, "authorizationRef");
  if (input.humanApprovalRef !== undefined) {
    assertNonEmptyString(input.humanApprovalRef, "humanApprovalRef");
  }
  const issuedAt = input.issuedAt ?? new Date().toISOString();
  if (
    typeof issuedAt !== "string" ||
    !Number.isFinite(parseStrictIsoUtc(issuedAt))
  ) {
    throw new Error("issuedAt must be a valid UTC ISO-8601 timestamp");
  }
  const salts = {
    tenant: input.salts?.tenant ?? randomSaltHex(),
    policy: input.salts?.policy ?? randomSaltHex(),
    model: input.salts?.model ?? randomSaltHex(),
    redaction: input.salts?.redaction ?? randomSaltHex(),
  };
  if (new Set(Object.values(salts)).size !== 4) {
    throw new Error(
      "Blinding salts for tenant, policy, model, and redaction must be distinct",
    );
  }
  const base: EvidenceClaims = {
    tenantCommitment: commitBlindedField(
      "tenantId",
      input.tenantId,
      salts.tenant,
    ),
    runId: input.runId,
    policyCommitment: commitBlindedField(
      "policyVersion",
      input.policyVersion,
      salts.policy,
    ),
    modelCommitment: commitBlindedField("modelId", input.modelId, salts.model),
    redactionCommitment: commitBlindedField(
      "piiRedacted",
      input.piiRedacted,
      salts.redaction,
    ),
    evidenceDigest: input.evidenceDigest,
    signerId: input.signerId,
    keyId: input.keyId,
    keyVersion: input.keyVersion,
    authorizationRef: input.authorizationRef,
    issuedAt,
  };
  const claims =
    input.humanApprovalRef !== undefined
      ? { ...base, humanApprovalRef: input.humanApprovalRef }
      : base;
  return { claims, salts };
}

export interface LocalDevP256Signer {
  readonly provider: "local-dev-p256";
  readonly protectionLevel: "LOCAL_DEV_SOFTWARE";
  readonly keyId: string;
  readonly keyVersion: string;
  readonly publicKeyPem: string;
  signClaims(claims: EvidenceClaims): SignedClaimsEnvelope;
}

/**
 * Clearly labelled, explicitly opted-in development P-256 signer for offline
 * testing and localhost demos. Never represents an HSM-backed KMS key.
 */
export function createLocalDevP256Signer(options: {
  readonly allowLocalDevSigner: true;
  readonly keyId: string;
  readonly keyVersion: string;
  readonly privateKeyPem?: string;
}): LocalDevP256Signer {
  if (options.allowLocalDevSigner !== true) {
    throw new Error(
      "createLocalDevP256Signer requires explicit allowLocalDevSigner=true",
    );
  }
  assertNonEmptyString(options.keyId, "keyId");
  assertNonEmptyString(options.keyVersion, "keyVersion");
  let privateKey: KeyObject;
  let publicKeyPem: string;
  if (options.privateKeyPem) {
    privateKey = createPrivateKey(options.privateKeyPem);
    const pub = createPublicKey(privateKey);
    if (
      pub.asymmetricKeyType !== "ec" ||
      pub.asymmetricKeyDetails?.namedCurve !== "prime256v1"
    ) {
      throw new Error("privateKeyPem must be a NIST P-256 (prime256v1) key");
    }
    publicKeyPem = pub.export({ format: "pem", type: "spki" }).toString();
  } else {
    const pair = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
    privateKey = pair.privateKey;
    publicKeyPem = pair.publicKey
      .export({ format: "pem", type: "spki" })
      .toString();
  }

  return {
    provider: "local-dev-p256",
    protectionLevel: "LOCAL_DEV_SOFTWARE",
    keyId: options.keyId,
    keyVersion: options.keyVersion,
    publicKeyPem,
    signClaims(claims: EvidenceClaims): SignedClaimsEnvelope {
      if (
        claims.keyId !== options.keyId ||
        claims.keyVersion !== options.keyVersion
      ) {
        throw new Error(
          `Claims keyId/keyVersion (${claims.keyId}/${claims.keyVersion}) do not match signer (${options.keyId}/${options.keyVersion})`,
        );
      }
      const der = cryptoSign(
        "sha256",
        evidenceSigningPayload(claims),
        privateKey,
      );
      return {
        claims,
        signatureAlgorithm: "ES256",
        signatureEncoding: "asn1-der",
        signatureBase64: der.toString("base64"),
      };
    },
  };
}

export interface AttestResponse {
  readonly attestationId: string;
  readonly batchId: string;
  readonly batchStatus: BatchStatus;
  readonly leafHash: string;
  readonly idempotentReplay: boolean;
}

export interface BatchResponse {
  readonly batchId: string;
  readonly tenantId: string;
  readonly status: BatchStatus;
  readonly leafCount: number;
  readonly merkleRoot: string;
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly attemptCount: number;
  readonly error?: string;
  readonly anchor?: TrustedCheckpoint;
  readonly packets?: readonly AuditPacket[];
}

export interface ApiKeyView {
  readonly apiKeyId: string;
  readonly tenantId: string;
  readonly label: string;
  readonly scopes: readonly ApiKeyScope[];
  readonly status: "active" | "revoked";
  readonly createdAt: string;
  readonly revokedAt?: string;
}

export interface CreatedApiKeyResponse extends ApiKeyView {
  readonly apiKey: string;
}

export interface SeraphClientOptions {
  readonly baseUrl: string;
  readonly apiKey: string;
  readonly fetchImpl?: typeof fetch;
}

function formatErrorDetail(status: number, body: unknown): string {
  if (typeof body === "object" && body !== null && "error" in body) {
    const errVal = (body as { error: unknown }).error;
    return typeof errVal === "string" ? errVal : JSON.stringify(errVal);
  }
  if (typeof body === "string" && body.trim()) {
    return body.trim().slice(0, 200);
  }
  return `HTTP ${status}`;
}

export class SeraphHttpError extends Error {
  readonly status: number;
  readonly body: unknown;

  constructor(status: number, body: unknown) {
    super(`Seraph API error (${status}): ${formatErrorDetail(status, body)}`);
    this.name = "SeraphHttpError";
    this.status = status;
    this.body = body;
  }
}

export class SeraphClient {
  readonly #baseUrl: string;
  readonly #apiKey: string;
  readonly #fetch: typeof fetch;

  constructor(options: SeraphClientOptions) {
    let parsed: URL;
    try {
      parsed = new URL(options.baseUrl);
    } catch {
      throw new Error("SeraphClient baseUrl must be a valid http(s) URL");
    }
    if (
      (parsed.protocol !== "http:" && parsed.protocol !== "https:") ||
      parsed.search ||
      parsed.hash
    ) {
      throw new Error(
        "SeraphClient baseUrl must use http(s) without query string or fragment",
      );
    }
    if (
      typeof options.apiKey !== "string" ||
      !options.apiKey.trim() ||
      /[\r\n]/.test(options.apiKey)
    ) {
      throw new Error(
        "SeraphClient apiKey must be a non-empty single-line string",
      );
    }
    this.#baseUrl = parsed.toString().replace(/\/+$/, "");
    this.#apiKey = options.apiKey;
    this.#fetch = options.fetchImpl ?? fetch;
  }

  async #request<T>(
    method: string,
    pathName: string,
    options?: {
      readonly body?: unknown;
      readonly headers?: Readonly<Record<string, string>>;
    },
  ): Promise<T> {
    const headers: Record<string, string> = {
      accept: "application/json",
      ...(options?.headers ?? {}),
      authorization: `Bearer ${this.#apiKey}`,
    };
    const init: RequestInit = { method, headers };
    if (options?.body !== undefined) {
      headers["content-type"] = "application/json";
      init.body = JSON.stringify(options.body);
    }
    const res = await this.#fetch(`${this.#baseUrl}${pathName}`, init);
    const rawText = await res.text();
    let parsed: unknown;
    let isJson = false;
    if (rawText.trim().length > 0) {
      try {
        parsed = JSON.parse(rawText) as unknown;
        isJson = true;
      } catch {
        parsed = rawText;
      }
    }
    if (!res.ok) {
      throw new SeraphHttpError(res.status, parsed ?? rawText);
    }
    if (!isJson) {
      throw new SeraphHttpError(
        res.status,
        rawText || "Empty non-JSON response from Seraph API",
      );
    }
    return parsed as T;
  }

  createApiKey(input: {
    readonly label: string;
    readonly scopes: readonly ApiKeyScope[];
  }): Promise<CreatedApiKeyResponse> {
    return this.#request("POST", "/v1/keys", { body: input });
  }

  listApiKeys(): Promise<{ readonly keys: readonly ApiKeyView[] }> {
    return this.#request("GET", "/v1/keys");
  }

  revokeApiKey(apiKeyId: string): Promise<ApiKeyView> {
    assertNonEmptyString(apiKeyId, "apiKeyId");
    return this.#request("DELETE", `/v1/keys/${encodeURIComponent(apiKeyId)}`);
  }

  registerSignerKey(entry: KeyRegistryEntry): Promise<KeyRegistryEntry> {
    return this.#request("POST", "/v1/keys/signers", { body: entry });
  }

  listSignerKeys(): Promise<{ readonly signers: readonly KeyRegistryEntry[] }> {
    return this.#request("GET", "/v1/keys/signers");
  }

  attest(
    envelope: SignedClaimsEnvelope,
    options?: {
      readonly idempotencyKey?: string;
      readonly anchorNow?: boolean;
    },
  ): Promise<AttestResponse> {
    const headers: Record<string, string> = {};
    if (options?.idempotencyKey) {
      headers["idempotency-key"] = options.idempotencyKey;
    }
    return this.#request("POST", "/v1/attest", {
      headers,
      body:
        options?.anchorNow !== undefined
          ? { ...envelope, anchorNow: options.anchorNow }
          : envelope,
    });
  }

  getBatch(batchId: string): Promise<BatchResponse> {
    assertNonEmptyString(batchId, "batchId");
    return this.#request("GET", `/v1/batches/${encodeURIComponent(batchId)}`);
  }

  anchorBatch(batchId: string): Promise<BatchResponse> {
    assertNonEmptyString(batchId, "batchId");
    return this.#request(
      "POST",
      `/v1/batches/${encodeURIComponent(batchId)}/anchor`,
    );
  }

  verifyPacket(
    packet: AuditPacket,
    options?: {
      readonly trustedCheckpoint?: TrustedCheckpoint;
      readonly allowLocalDevTrust?: boolean;
    },
  ): Promise<VerificationResult> {
    return this.#request("POST", "/v1/verify", {
      body: {
        packet,
        ...(options?.trustedCheckpoint
          ? { trustedCheckpoint: options.trustedCheckpoint }
          : {}),
        ...(options?.allowLocalDevTrust !== undefined
          ? { allowLocalDevTrust: options.allowLocalDevTrust }
          : {}),
      },
    });
  }
}
