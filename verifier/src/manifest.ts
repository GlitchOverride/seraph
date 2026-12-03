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
const RELEASE_ID_RE = /^[a-zA-Z0-9._-]+$/;
const ISO_UTC_RE =
  /^(\d{4}-\d{2}-\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d+)?Z$/;
const GLOB_CHAR_RE = /[*?[\]{}]/;

const FORBIDDEN_PATH_SEGMENTS = new Set([
  ".git",
  ".pi",
  "apps",
  "contracts",
  "infra",
  "keys",
  "kms",
  "node_modules",
  "private-state",
  "secrets",
  "services",
  "sponsor",
  "witness",
  "witnesses",
]);

const FORBIDDEN_SEGMENT_PREFIXES = [
  ".env",
  "witness",
  "private-state",
  "sponsor",
];

const FORBIDDEN_EXTENSIONS = new Set([
  ".crt",
  ".env",
  ".key",
  ".p12",
  ".pem",
  ".pfx",
  ".prover",
  ".secret",
]);

const PROHIBITED_NORMALIZED_KEYS = new Set([
  "customerpii",
  "plaintextapikey",
  "privatestate",
  "provingkey",
  "rawoutput",
  "rawprompt",
  "witnesssecret",
]);

const FORBIDDEN_CONTENT_PATTERNS: ReadonlyArray<{
  readonly code: string;
  readonly pattern: RegExp;
}> = [
  { code: "midnight-viewing-key", pattern: /\bmn_shield-esk(?:_[a-z0-9]+)?1/i },
  {
    code: "pem-private-key",
    pattern: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i,
  },
  { code: "aws-kms-arn", pattern: /arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:/i },
  {
    code: "gcp-kms-resource",
    pattern:
      /projects\/[^/\s"']+\/locations\/[^/\s"']+\/keyRings\/[^/\s"']+\/cryptoKeys\//i,
  },
  {
    code: "secret-credential-prefix",
    pattern:
      /\b(?:AKIA[0-9A-Z]{16}|gh[op]_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{10,})\b/,
  },
  {
    code: "prohibited-private-field",
    pattern:
      /"(?:raw[_-]?prompt|raw[_-]?output|customer[_-]?pii|plaintext[_-]?api[_-]?key|witness[_-]?secret|private[_-]?state|proving[_-]?key)"\s*:/i,
  },
];

function isValidIsoUtc(value: string): boolean {
  const match = ISO_UTC_RE.exec(value);
  if (!match?.[1]) return false;
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) return false;
  return new Date(parsed).toISOString().slice(0, 10) === match[1];
}

function validateSafeRelativePath(
  rawPath: string,
  label: string,
): string | null {
  if (!rawPath || rawPath.includes("\0") || rawPath.includes("\\")) {
    return `${label} contains invalid characters: ${rawPath}`;
  }
  if (path.isAbsolute(rawPath) || rawPath.startsWith("/")) {
    return `${label} must be relative: ${rawPath}`;
  }
  if (GLOB_CHAR_RE.test(rawPath)) {
    return `${label} must not contain globs: ${rawPath}`;
  }
  const segments = rawPath.split("/");
  if (segments.some((seg) => seg === "" || seg === "." || seg === "..")) {
    return `${label} must be a normalized relative path: ${rawPath}`;
  }
  for (const segment of segments) {
    const lower = segment.toLowerCase();
    if (
      FORBIDDEN_PATH_SEGMENTS.has(lower) ||
      FORBIDDEN_SEGMENT_PREFIXES.some((prefix) => lower.startsWith(prefix)) ||
      lower.includes(".private.")
    ) {
      return `${label} references forbidden segment "${segment}": ${rawPath}`;
    }
  }
  const ext = path.posix.extname(rawPath).toLowerCase();
  if (FORBIDDEN_EXTENSIONS.has(ext)) {
    return `${label} uses forbidden extension "${ext}": ${rawPath}`;
  }
  return null;
}

function resolveRegularFileInsideRoot(
  publicRoot: string,
  targetPath: string,
):
  | { readonly ok: true; readonly filePath: string }
  | { readonly ok: false; readonly error: string } {
  const realRoot = fs.realpathSync(publicRoot);
  const segments = targetPath.split("/");
  let current = realRoot;
  for (const segment of segments) {
    current = path.join(current, segment);
    if (!fs.existsSync(current)) {
      return { ok: false, error: `Missing exported artifact: ${targetPath}` };
    }
    const stat = fs.lstatSync(current);
    if (stat.isSymbolicLink()) {
      return {
        ok: false,
        error: `Symbolic link is forbidden in public artifact path: ${targetPath}`,
      };
    }
  }
  const finalStat = fs.lstatSync(current);
  if (!finalStat.isFile()) {
    return {
      ok: false,
      error: `Artifact must be a regular non-symlink file: ${targetPath}`,
    };
  }
  const realTarget = fs.realpathSync(current);
  const rel = path.relative(realRoot, realTarget);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    return {
      ok: false,
      error: `Resolved path escapes public root: ${targetPath}`,
    };
  }
  return { ok: true, filePath: realTarget };
}

function scanJsonKeys(
  value: unknown,
  targetPath: string,
  errors: string[],
): void {
  if (Array.isArray(value)) {
    for (const item of value) scanJsonKeys(item, targetPath, errors);
    return;
  }
  if (!value || typeof value !== "object") return;
  for (const [key, nested] of Object.entries(
    value as Record<string, unknown>,
  )) {
    const normalized = key.toLowerCase().replace(/[_-]/g, "");
    if (PROHIBITED_NORMALIZED_KEYS.has(normalized)) {
      errors.push(`Forbidden private field "${key}" in ${targetPath}`);
    }
    scanJsonKeys(nested, targetPath, errors);
  }
}

function validateNetworkRegistry(
  parsed: unknown,
  targetPath: string,
  errors: string[],
): void {
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    errors.push(`network-registry must be a JSON object: ${targetPath}`);
    return;
  }
  const networks = (parsed as { networks?: unknown }).networks;
  if (!networks || typeof networks !== "object" || Array.isArray(networks)) {
    errors.push(`network-registry must define "networks": ${targetPath}`);
    return;
  }
  const entries = Object.entries(networks as Record<string, unknown>);
  if (entries.length === 0) {
    errors.push(
      `network-registry must define at least one network: ${targetPath}`,
    );
    return;
  }
  for (const [name, rawEntry] of entries) {
    if (!rawEntry || typeof rawEntry !== "object" || Array.isArray(rawEntry)) {
      errors.push(`Invalid network entry "${name}" in ${targetPath}`);
      continue;
    }
    const entry = rawEntry as { status?: unknown; contractAddress?: unknown };
    if (entry.status !== "undeployed" || entry.contractAddress !== null) {
      errors.push(
        `Unapproved or invented deployed contract address for "${name}" in ${targetPath}`,
      );
    }
  }
}

function scanEntryContent(
  entry: PublicArtifactEntry,
  bytes: Buffer,
  errors: string[],
): void {
  if (
    (bytes.byteLength >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) ||
    (bytes.byteLength >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) ||
    bytes.includes(0)
  ) {
    errors.push(`Forbidden binary/UTF-16/NUL encoding in ${entry.targetPath}`);
    return;
  }
  const text = bytes.toString("utf8");
  for (const rule of FORBIDDEN_CONTENT_PATTERNS) {
    if (rule.pattern.test(text)) {
      errors.push(
        `Forbidden private material (${rule.code}) in ${entry.targetPath}`,
      );
    }
  }
  if (
    path.posix.extname(entry.targetPath).toLowerCase() === ".json" ||
    entry.kind === "network-registry"
  ) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      errors.push(`Invalid JSON artifact: ${entry.targetPath}`);
      return;
    }
    scanJsonKeys(parsed, entry.targetPath, errors);
    if (entry.kind === "network-registry") {
      validateNetworkRegistry(parsed, entry.targetPath, errors);
    }
  }
}

function validateEntryFile(
  publicRoot: string,
  entry: PublicArtifactEntry,
  seenTargets: Set<string>,
  errors: string[],
): void {
  if (!ALLOWED_KINDS.has(entry.kind)) {
    const kindDesc =
      typeof entry.kind === "string" ? `"${entry.kind}"` : "non-string value";
    errors.push(`Disallowed artifact kind: ${kindDesc}`);
    return;
  }
  if (!HEX_64_RE.test(entry.sha256)) {
    errors.push(`Invalid sha256 for ${entry.targetPath}`);
    return;
  }
  const sourcePathErr = validateSafeRelativePath(
    entry.sourcePath,
    "sourcePath",
  );
  if (sourcePathErr) {
    errors.push(sourcePathErr);
    return;
  }
  const targetPathErr = validateSafeRelativePath(
    entry.targetPath,
    "targetPath",
  );
  if (targetPathErr) {
    errors.push(targetPathErr);
    return;
  }
  if (seenTargets.has(entry.targetPath)) {
    errors.push(`Duplicate targetPath in manifest: ${entry.targetPath}`);
    return;
  }
  seenTargets.add(entry.targetPath);

  const resolved = resolveRegularFileInsideRoot(publicRoot, entry.targetPath);
  if (!resolved.ok) {
    errors.push(resolved.error);
    return;
  }
  const bytes = fs.readFileSync(resolved.filePath);
  const actualSha = createHash("sha256").update(bytes).digest("hex");
  if (actualSha !== entry.sha256 || bytes.byteLength !== entry.byteLength) {
    errors.push(`Digest or byteLength mismatch for ${entry.targetPath}`);
  }
  scanEntryContent(entry, bytes, errors);
}

export function verifyImportedPublicManifest(
  publicRoot: string,
  manifest: ImportedPublicManifest,
): { readonly ok: boolean; readonly errors: readonly string[] } {
  const errors: string[] = [];
  if (manifest.schemaVersion !== "seraph.public-export/v1") {
    const schemaDesc =
      typeof manifest.schemaVersion === "string"
        ? `"${manifest.schemaVersion}"`
        : "non-string value";
    errors.push(`Unsupported schemaVersion: ${schemaDesc}`);
  }
  if (!RELEASE_ID_RE.test(manifest.releaseId)) {
    errors.push(`Invalid releaseId: ${manifest.releaseId}`);
  }
  if (!GIT_SHA_RE.test(manifest.sourceCommit)) {
    errors.push("sourceCommit must be a 40-char lowercase Git SHA");
  }
  if (!isValidIsoUtc(manifest.exportedAt)) {
    errors.push("exportedAt must be a valid UTC ISO-8601 timestamp");
  }
  if (manifest.artifacts.length === 0) {
    errors.push("Manifest must contain at least one allowlisted artifact");
  }
  const seenTargets = new Set<string>();
  for (const entry of manifest.artifacts) {
    validateEntryFile(publicRoot, entry, seenTargets, errors);
  }
  return { ok: errors.length === 0, errors };
}
