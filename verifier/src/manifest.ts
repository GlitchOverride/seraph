import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";

export const ALLOWED_PUBLIC_ARTIFACT_KINDS = [
  "network-registry",
  "public-schema",
  "verifier-interface",
  "verifier-material",
] as const;

export type PublicArtifactKind = (typeof ALLOWED_PUBLIC_ARTIFACT_KINDS)[number];

export interface PublicArtifactEntry {
  readonly kind: PublicArtifactKind;
  readonly sourcePath: string;
  readonly targetPath: string;
  readonly byteLength: number;
  readonly sha256: string;
}

export interface ImportedPublicManifest {
  readonly schemaVersion: "seraph.public-export/v1";
  readonly releaseId: string;
  readonly sourceCommit: string;
  readonly exportedAt: string;
  readonly artifacts: readonly PublicArtifactEntry[];
}

const ALLOWED_KINDS = new Set<string>(ALLOWED_PUBLIC_ARTIFACT_KINDS);
const GIT_SHA_RE = /^[0-9a-f]{40}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;

const FORBIDDEN_CONTENT_PATTERNS: ReadonlyArray<{
  readonly code: string;
  readonly pattern: RegExp;
}> = [
  { code: "midnight-viewing-key", pattern: /\bmn_shield-esk(?:_[a-z0-9]+)?1/i },
  {
    code: "pem-private-key",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/,
  },
  { code: "aws-kms-arn", pattern: /arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:/ },
  {
    code: "gcp-kms-resource",
    pattern:
      /projects\/[^/\s"']+\/locations\/[^/\s"']+\/keyRings\/[^/\s"']+\/cryptoKeys\//,
  },
  {
    code: "prohibited-private-field",
    pattern:
      /"(?:rawPrompt|rawOutput|customerPii|plaintextApiKey|witnessSecret|privateState|provingKey)"\s*:/,
  },
];

function validateEntryFile(
  publicRoot: string,
  entry: PublicArtifactEntry,
  errors: string[],
): void {
  if (!ALLOWED_KINDS.has(entry.kind)) {
    errors.push(`Disallowed artifact kind: ${String(entry.kind)}`);
    return;
  }
  if (!HEX_64_RE.test(entry.sha256)) {
    errors.push(`Invalid sha256 for ${entry.targetPath}`);
    return;
  }
  if (
    path.isAbsolute(entry.targetPath) ||
    entry.targetPath.includes("..") ||
    entry.targetPath.includes("\\")
  ) {
    errors.push(`Unsafe targetPath: ${entry.targetPath}`);
    return;
  }
  const realRoot = fs.realpathSync(publicRoot);
  const fullPath = path.join(realRoot, entry.targetPath);
  if (!fs.existsSync(fullPath)) {
    errors.push(`Missing exported artifact: ${entry.targetPath}`);
    return;
  }
  const stat = fs.lstatSync(fullPath);
  if (stat.isSymbolicLink() || !stat.isFile()) {
    errors.push(
      `Artifact must be a regular non-symlink file: ${entry.targetPath}`,
    );
    return;
  }
  const bytes = fs.readFileSync(fullPath);
  const actualSha = createHash("sha256").update(bytes).digest("hex");
  if (actualSha !== entry.sha256 || bytes.byteLength !== entry.byteLength) {
    errors.push(`Digest or byteLength mismatch for ${entry.targetPath}`);
  }
  const text = bytes.toString("utf8");
  for (const rule of FORBIDDEN_CONTENT_PATTERNS) {
    if (rule.pattern.test(text)) {
      errors.push(
        `Forbidden private material (${rule.code}) in ${entry.targetPath}`,
      );
    }
  }
}

export function verifyImportedPublicManifest(
  publicRoot: string,
  manifest: ImportedPublicManifest,
): { readonly ok: boolean; readonly errors: readonly string[] } {
  const errors: string[] = [];
  if (manifest.schemaVersion !== "seraph.public-export/v1") {
    errors.push(`Unsupported schemaVersion: ${String(manifest.schemaVersion)}`);
  }
  if (!GIT_SHA_RE.test(manifest.sourceCommit)) {
    errors.push("sourceCommit must be a 40-char lowercase Git SHA");
  }
  if (manifest.artifacts.length === 0) {
    errors.push("Manifest must contain at least one allowlisted artifact");
  }
  for (const entry of manifest.artifacts) {
    validateEntryFile(publicRoot, entry, errors);
  }
  return { ok: errors.length === 0, errors };
}
