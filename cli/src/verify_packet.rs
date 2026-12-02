//! Offline verification of finalized `seraph.audit-packet/v1` audit packets
//! against independently supplied key-registry and finalized-checkpoint trust
//! inputs using maintained `RustCrypto` (`p256`, `ed25519-dalek`) and `serde_json`.

use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{
    Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519VerifyingKey,
};
use p256::ecdsa::{DerSignature, VerifyingKey as P256VerifyingKey};
use p256::pkcs8::DecodePublicKey as _;
use serde::Deserialize;
use serde_json::Value;

use crate::{jcs, merkle, sha256};

const EVIDENCE_DOMAIN: &[u8] = b"seraph:v1:evidence\0";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct KeyRegistryEntry {
    pub key_id: String,
    pub key_version: String,
    pub algorithm: String,
    pub public_key_pem: String,
    pub valid_from: String,
    pub revoked_at: Option<String>,
    pub revocation_reason: Option<String>,
    pub compromise_effective_at: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum KeyRegistryFile {
    List(Vec<KeyRegistryEntry>),
    Wrapped { signers: Vec<KeyRegistryEntry> },
}

#[derive(Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct TrustedCheckpoint {
    pub network_id: String,
    pub trust_profile: String,
    pub contract_address: String,
    pub batch_sequence: u64,
    pub merkle_root: String,
    pub anchored_at: String,
    pub finalized_at: String,
    pub block_height: u64,
    pub tx_id: String,
    pub verifier_key_hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum CheckpointFile {
    Direct(TrustedCheckpoint),
    Wrapped { anchor: TrustedCheckpoint },
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MerkleProofStepJson {
    position: String,
    hash: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct MerkleInclusionProofJson {
    schema_version: String,
    leaf_hash: String,
    leaf_index: u64,
    tree_size: u64,
    root: String,
    steps: Vec<MerkleProofStepJson>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPacket {
    pub schema_version: String,
    pub batch_id: String,
    pub batch_status: String,
    pub attestation_id: String,
    pub claims: Value,
    pub signature_algorithm: String,
    pub signature_encoding: String,
    pub signature_base64: String,
    merkle_proof: MerkleInclusionProofJson,
    pub anchor: TrustedCheckpoint,
}

pub struct VerificationOutcome {
    pub ok: bool,
    pub reasons: Vec<String>,
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> Option<u32> {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap_year(year) { 29 } else { 28 }),
        _ => None,
    }
}

/// Parses strict `YYYY-MM-DDTHH:MM:SS(.fff)?Z` into Unix milliseconds.
pub fn parse_strict_iso_utc_ms(raw: &str) -> Option<i64> {
    let body = raw.strip_suffix('Z')?;
    let (date_part, time_full) = body.split_once('T')?;
    let mut date_iter = date_part.split('-');
    let year: i64 = date_iter.next()?.parse().ok()?;
    let month: u32 = date_iter.next()?.parse().ok()?;
    let day: u32 = date_iter.next()?.parse().ok()?;
    if date_iter.next().is_some() || date_part.len() != 10 {
        return None;
    }
    let max_day = days_in_month(year, month)?;
    if day == 0 || day > max_day {
        return None;
    }

    let (hms, frac_ms) = match time_full.split_once('.') {
        Some((hms_part, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            let padded = format!("{frac:0<3}");
            let ms: i64 = padded[..3].parse().ok()?;
            (hms_part, ms)
        }
        None => (time_full, 0),
    };
    if hms.len() != 8 {
        return None;
    }
    let mut hms_iter = hms.split(':');
    let hour: i64 = hms_iter.next()?.parse().ok()?;
    let minute: i64 = hms_iter.next()?.parse().ok()?;
    let second: i64 = hms_iter.next()?.parse().ok()?;
    if hms_iter.next().is_some() || hour > 23 || minute > 59 || second > 59 {
        return None;
    }

    // Howard Hinnant civil-from-days inverse (exact proleptic Gregorian days since 1970-01-01).
    let adj_year = year - i64::from(month <= 2);
    let era = if adj_year >= 0 {
        adj_year / 400
    } else {
        (adj_year - 399) / 400
    };
    let yoe = adj_year - era * 400;
    let m_i64 = i64::from(month);
    let d_i64 = i64::from(day);
    let doy = (153 * (m_i64 + if m_i64 > 2 { -3 } else { 9 }) + 2) / 5 + d_i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    let total_seconds = days_since_epoch * 86_400 + hour * 3_600 + minute * 60 + second;
    Some(total_seconds * 1_000 + frac_ms)
}

fn check_key_lifecycle(entry: &KeyRegistryEntry, anchor_ms: i64, reasons: &mut Vec<String>) {
    match parse_strict_iso_utc_ms(&entry.valid_from) {
        Some(valid_from_ms) if anchor_ms >= valid_from_ms => {}
        _ => reasons.push("signing key was not yet valid at anchor timestamp".to_string()),
    }
    let has_revocation = entry.revoked_at.is_some()
        || entry.revocation_reason.is_some()
        || entry.compromise_effective_at.is_some();
    if !has_revocation {
        return;
    }
    match entry.revocation_reason.as_deref() {
        Some("compromised") => {
            let effective = entry
                .compromise_effective_at
                .as_deref()
                .or(entry.revoked_at.as_deref());
            match effective.and_then(parse_strict_iso_utc_ms) {
                Some(eff_ms) if anchor_ms >= eff_ms => {
                    reasons.push(
                        "signing key was compromised at or before anchor timestamp".to_string(),
                    );
                }
                Some(_) => {}
                None => {
                    reasons.push("invalid compromiseEffectiveAt/revokedAt timestamp".to_string());
                }
            }
        }
        Some("superseded") => match entry
            .revoked_at
            .as_deref()
            .and_then(parse_strict_iso_utc_ms)
        {
            Some(rev_ms) if anchor_ms >= rev_ms => {
                reasons.push("signing key was already superseded at anchor time".to_string());
            }
            Some(_) => {}
            None => reasons.push("invalid revokedAt timestamp for superseded key".to_string()),
        },
        _ => reasons
            .push("key revocation record missing explicit valid revocationReason".to_string()),
    }
}

fn verify_signature_bytes(
    entry: &KeyRegistryEntry,
    packet: &AuditPacket,
    signing_payload: &[u8],
) -> bool {
    let expected_encoding = if entry.algorithm == "ES256" {
        "asn1-der"
    } else if entry.algorithm == "Ed25519" {
        "raw-64"
    } else {
        return false;
    };
    if packet.signature_algorithm != entry.algorithm
        || packet.signature_encoding != expected_encoding
    {
        return false;
    }
    let Ok(sig_bytes) = BASE64_STD.decode(packet.signature_base64.as_bytes()) else {
        return false;
    };

    if entry.algorithm == "ES256" {
        let Ok(verifying_key) = P256VerifyingKey::from_public_key_pem(&entry.public_key_pem) else {
            return false;
        };
        let Ok(signature) = DerSignature::from_bytes(&sig_bytes) else {
            return false;
        };
        verifying_key.verify(signing_payload, &signature).is_ok()
    } else {
        let Ok(verifying_key) = Ed25519VerifyingKey::from_public_key_pem(&entry.public_key_pem)
        else {
            return false;
        };
        let Ok(raw_sig): Result<[u8; 64], _> = sig_bytes.try_into() else {
            return false;
        };
        let signature = Ed25519Signature::from_bytes(&raw_sig);
        verifying_key.verify(signing_payload, &signature).is_ok()
    }
}

fn check_checkpoint_binding(
    packet_anchor: &TrustedCheckpoint,
    trusted: &TrustedCheckpoint,
    reasons: &mut Vec<String>,
) {
    if packet_anchor.network_id != trusted.network_id {
        reasons.push("anchor.networkId does not match trusted checkpoint".to_string());
    }
    if packet_anchor.trust_profile != trusted.trust_profile {
        reasons.push("anchor.trustProfile does not match trusted checkpoint".to_string());
    }
    if packet_anchor.contract_address != trusted.contract_address {
        reasons.push("anchor.contractAddress does not match trusted checkpoint".to_string());
    }
    if packet_anchor.batch_sequence != trusted.batch_sequence {
        reasons.push("anchor.batchSequence does not match trusted checkpoint".to_string());
    }
    if packet_anchor.merkle_root != trusted.merkle_root {
        reasons.push("anchor.merkleRoot does not match trusted checkpoint".to_string());
    }
    if packet_anchor.anchored_at != trusted.anchored_at {
        reasons.push("anchor.anchoredAt does not match trusted checkpoint".to_string());
    }
    if packet_anchor.finalized_at != trusted.finalized_at {
        reasons.push("anchor.finalizedAt does not match trusted checkpoint".to_string());
    }
    if packet_anchor.block_height != trusted.block_height {
        reasons.push("anchor.blockHeight does not match trusted checkpoint".to_string());
    }
    if packet_anchor.tx_id != trusted.tx_id {
        reasons.push("anchor.txId does not match trusted checkpoint".to_string());
    }
    if packet_anchor.verifier_key_hash != trusted.verifier_key_hash {
        reasons.push("anchor.verifierKeyHash does not match trusted checkpoint".to_string());
    }
}

fn verify_merkle_proof_against_trusted(
    packet: &AuditPacket,
    canonical_claims: &str,
    trusted_root_hex: &str,
    reasons: &mut Vec<String>,
) {
    if packet.merkle_proof.schema_version != "seraph.merkle-proof/v1" {
        reasons.push("unsupported merkleProof schemaVersion".to_string());
        return;
    }
    let expected_leaf = merkle::hash_leaf(canonical_claims.as_bytes());
    let expected_leaf_hex = sha256::to_hex(&expected_leaf);
    if packet.merkle_proof.leaf_hash != expected_leaf_hex {
        reasons.push("merkleProof.leafHash does not match canonical claims".to_string());
    }
    if packet.merkle_proof.root != trusted_root_hex {
        reasons.push("merkleProof.root does not match trusted checkpoint root".to_string());
    }
    let Ok(trusted_root) = sha256::from_hex(trusted_root_hex) else {
        reasons.push("trustedCheckpoint.merkleRoot is not 64 lowercase hex chars".to_string());
        return;
    };
    let mut parsed_steps = Vec::with_capacity(packet.merkle_proof.steps.len());
    for step in &packet.merkle_proof.steps {
        let side = match step.position.as_str() {
            "left" => merkle::Side::Left,
            "right" => merkle::Side::Right,
            _ => {
                reasons.push("invalid merkle proof step position".to_string());
                return;
            }
        };
        let Ok(hash) = sha256::from_hex(&step.hash) else {
            reasons.push("invalid merkle proof step hash".to_string());
            return;
        };
        parsed_steps.push(merkle::ProofStep { side, hash });
    }
    if !merkle::verify_inclusion(
        expected_leaf,
        trusted_root,
        packet.merkle_proof.leaf_index,
        packet.merkle_proof.tree_size,
        &parsed_steps,
    ) {
        reasons.push("merkle inclusion proof failed verification".to_string());
    }
}

pub fn verify_audit_packet(
    packet: &AuditPacket,
    key_registry: &[KeyRegistryEntry],
    trusted: &TrustedCheckpoint,
    allow_local_dev_trust: bool,
) -> VerificationOutcome {
    let mut reasons = Vec::new();
    if packet.schema_version != "seraph.audit-packet/v1" {
        reasons.push("unsupported audit packet schemaVersion".to_string());
    }
    if packet.batch_status != "finalized" {
        reasons.push("audit packet batchStatus must be finalized".to_string());
    }
    if packet.batch_id.trim().is_empty() || packet.attestation_id.trim().is_empty() {
        reasons.push("audit packet batchId and attestationId must be non-empty".to_string());
    }
    if trusted.trust_profile == "local-undeployed-dev" && !allow_local_dev_trust {
        reasons.push(
            "local-undeployed-dev trust profile requires explicit --allow-local-dev-trust"
                .to_string(),
        );
    }
    if sha256::from_hex(&trusted.verifier_key_hash).is_err() {
        reasons
            .push("trustedCheckpoint.verifierKeyHash must be 64 lowercase hex chars".to_string());
    }
    let finalized_ms = parse_strict_iso_utc_ms(&trusted.finalized_at);
    if finalized_ms.is_none() {
        reasons.push("invalid trustedCheckpoint.finalizedAt UTC ISO-8601 timestamp".to_string());
    }
    check_checkpoint_binding(&packet.anchor, trusted, &mut reasons);

    let Some(claims_obj) = packet.claims.as_object() else {
        reasons.push("claims must be a JSON object".to_string());
        return VerificationOutcome { ok: false, reasons };
    };
    let issued_at_ok = claims_obj
        .get("issuedAt")
        .and_then(Value::as_str)
        .and_then(parse_strict_iso_utc_ms)
        .is_some();
    if !issued_at_ok {
        reasons.push("invalid claims.issuedAt UTC ISO-8601 timestamp".to_string());
    }

    let canonical_claims = match jcs::canonicalize(&packet.claims) {
        Ok(val) => val,
        Err(err) => {
            reasons.push(format!("claims canonicalization failed: {err}"));
            return VerificationOutcome { ok: false, reasons };
        }
    };

    let key_id = claims_obj
        .get("keyId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let key_version = claims_obj
        .get("keyVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let matches: Vec<&KeyRegistryEntry> = key_registry
        .iter()
        .filter(|entry| entry.key_id == key_id && entry.key_version == key_version)
        .collect();
    if matches.is_empty() {
        reasons.push("matching keyId/keyVersion not found in trusted key registry".to_string());
    } else if matches.len() > 1 {
        reasons.push("duplicate keyId/keyVersion entries in trusted key registry".to_string());
    } else {
        let entry = matches[0];
        if let Some(ms) = finalized_ms {
            check_key_lifecycle(entry, ms, &mut reasons);
        }
        let mut signing_payload =
            Vec::with_capacity(EVIDENCE_DOMAIN.len() + canonical_claims.len());
        signing_payload.extend_from_slice(EVIDENCE_DOMAIN);
        signing_payload.extend_from_slice(canonical_claims.as_bytes());
        if !verify_signature_bytes(entry, packet, &signing_payload) {
            reasons.push("cryptographic signature verification failed".to_string());
        }
    }

    verify_merkle_proof_against_trusted(
        packet,
        &canonical_claims,
        &trusted.merkle_root,
        &mut reasons,
    );
    VerificationOutcome {
        ok: reasons.is_empty(),
        reasons,
    }
}

pub fn load_and_verify_files(
    packet_path: &Path,
    registry_path: &Path,
    checkpoint_path: &Path,
    allow_local_dev_trust: bool,
) -> Result<VerificationOutcome, String> {
    let packet_raw = fs::read_to_string(packet_path)
        .map_err(|err| format!("failed to read packet file: {err}"))?;
    let registry_raw = fs::read_to_string(registry_path)
        .map_err(|err| format!("failed to read key registry file: {err}"))?;
    let checkpoint_raw = fs::read_to_string(checkpoint_path)
        .map_err(|err| format!("failed to read checkpoint file: {err}"))?;

    let packet: AuditPacket =
        serde_json::from_str(&packet_raw).map_err(|err| format!("invalid packet JSON: {err}"))?;
    let registry_file: KeyRegistryFile = serde_json::from_str(&registry_raw)
        .map_err(|err| format!("invalid key registry JSON: {err}"))?;
    let checkpoint_file: CheckpointFile = serde_json::from_str(&checkpoint_raw)
        .map_err(|err| format!("invalid checkpoint JSON: {err}"))?;

    let keys = match registry_file {
        KeyRegistryFile::List(list) | KeyRegistryFile::Wrapped { signers: list } => list,
    };
    let checkpoint = match checkpoint_file {
        CheckpointFile::Direct(cp) | CheckpointFile::Wrapped { anchor: cp } => cp,
    };
    Ok(verify_audit_packet(
        &packet,
        &keys,
        &checkpoint,
        allow_local_dev_trust,
    ))
}
