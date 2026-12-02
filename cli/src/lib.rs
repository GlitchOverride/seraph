mod jcs;
mod merkle;
mod sha256;
mod verify_packet;

use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

enum CliOutcome {
    Success(String),
    VerifyFailed(String),
    UsageError(String),
}

fn usage_text() -> String {
    format!(
        "seraph {}\nUsage:\n  seraph --help | -h\n  seraph --version | -V\n  seraph verify --packet <file> --key-registry <file> --checkpoint <file> [--allow-local-dev-trust]\n  seraph hash-leaf <canonical-json>\n  seraph verify-merkle <leaf-hex> <expected-root-hex> <leaf-index> <tree-size> [left|right:<hash>]...",
        env!("CARGO_PKG_VERSION")
    )
}

fn run(args: &[String]) -> CliOutcome {
    match args.first().map(String::as_str) {
        Some("--help" | "-h") if args.len() == 1 => CliOutcome::Success(usage_text()),
        Some("--version" | "-V") if args.len() == 1 => {
            CliOutcome::Success(format!("seraph-cli {}", env!("CARGO_PKG_VERSION")))
        }
        Some("verify") => run_verify_packet(&args[1..]),
        Some("hash-leaf") if args.len() == 2 => {
            CliOutcome::Success(sha256::to_hex(&merkle::hash_leaf(args[1].as_bytes())))
        }
        Some("verify-merkle") => run_verify_merkle(&args[1..]),
        _ => CliOutcome::UsageError("invalid command or arguments".to_string()),
    }
}

fn run_verify_packet(args: &[String]) -> CliOutcome {
    let mut packet_path: Option<PathBuf> = None;
    let mut registry_path: Option<PathBuf> = None;
    let mut checkpoint_path: Option<PathBuf> = None;
    let mut allow_local_dev_trust = false;

    let mut idx = 0;
    while idx < args.len() {
        match args[idx].as_str() {
            "--packet" => {
                let Some(val) = args.get(idx + 1) else {
                    return CliOutcome::UsageError("--packet requires a file path".to_string());
                };
                packet_path = Some(PathBuf::from(val));
                idx += 2;
            }
            "--key-registry" => {
                let Some(val) = args.get(idx + 1) else {
                    return CliOutcome::UsageError(
                        "--key-registry requires a file path".to_string(),
                    );
                };
                registry_path = Some(PathBuf::from(val));
                idx += 2;
            }
            "--checkpoint" => {
                let Some(val) = args.get(idx + 1) else {
                    return CliOutcome::UsageError("--checkpoint requires a file path".to_string());
                };
                checkpoint_path = Some(PathBuf::from(val));
                idx += 2;
            }
            "--allow-local-dev-trust" => {
                allow_local_dev_trust = true;
                idx += 1;
            }
            other => {
                return CliOutcome::UsageError(format!("unknown verify option: {other}"));
            }
        }
    }

    let (Some(pkt), Some(reg), Some(cp)) = (packet_path, registry_path, checkpoint_path) else {
        return CliOutcome::UsageError(
            "verify requires --packet, --key-registry, and --checkpoint".to_string(),
        );
    };

    match verify_packet::load_and_verify_files(&pkt, &reg, &cp, allow_local_dev_trust) {
        Ok(outcome) if outcome.ok => CliOutcome::Success("VERIFIED".to_string()),
        Ok(outcome) => {
            CliOutcome::VerifyFailed(format!("FAILED:\n- {}", outcome.reasons.join("\n- ")))
        }
        Err(err) => CliOutcome::VerifyFailed(format!("FAILED: {err}")),
    }
}

fn run_verify_merkle(args: &[String]) -> CliOutcome {
    if args.len() < 4 {
        return CliOutcome::UsageError(
            "verify-merkle requires <leaf-hex> <expected-root-hex> <leaf-index> <tree-size>"
                .to_string(),
        );
    }
    let leaf = match sha256::from_hex(&args[0]) {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    let root = match sha256::from_hex(&args[1]) {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    let Ok(leaf_index) = args[2].parse::<u64>() else {
        return CliOutcome::UsageError("invalid <leaf-index>".to_string());
    };
    let Ok(tree_size) = args[3].parse::<u64>() else {
        return CliOutcome::UsageError("invalid <tree-size>".to_string());
    };
    let steps = match args[4..]
        .iter()
        .map(|raw| merkle::parse_step(raw))
        .collect::<Result<Vec<_>, _>>()
    {
        Ok(val) => val,
        Err(err) => return CliOutcome::UsageError(err),
    };
    if merkle::verify_inclusion(leaf, root, leaf_index, tree_size, &steps) {
        CliOutcome::Success("VERIFIED".to_string())
    } else {
        CliOutcome::VerifyFailed(
            "FAILED: Merkle inclusion proof does not match expected root/index/size".to_string(),
        )
    }
}

pub fn run_cli() -> ExitCode {
    let mut args = Vec::new();
    for raw in env::args_os().skip(1) {
        let Ok(text) = raw.into_string() else {
            eprintln!("error: non-UTF-8 CLI argument is not supported");
            return ExitCode::FAILURE;
        };
        args.push(text);
    }
    match run(&args) {
        CliOutcome::Success(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        CliOutcome::VerifyFailed(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
        CliOutcome::UsageError(err) => {
            eprintln!("error: {err}");
            eprintln!("{}", usage_text());
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STD;
    use p256::ecdsa::{DerSignature, SigningKey, signature::Signer as _};
    use p256::pkcs8::EncodePublicKey as _;
    use serde_json::json;

    use super::{CliOutcome, jcs, merkle, run, sha256, verify_packet};

    fn build_signed_p256_fixture() -> (
        verify_packet::AuditPacket,
        Vec<verify_packet::KeyRegistryEntry>,
        verify_packet::TrustedCheckpoint,
    ) {
        let secret_bytes = [7u8; 32];
        let signing_key = SigningKey::from_bytes((&secret_bytes).into()).expect("valid P-256 key");
        let public_key_pem = signing_key
            .verifying_key()
            .to_public_key_pem(p256::pkcs8::LineEnding::LF)
            .expect("SPKI PEM");

        let claims = json!({
            "tenantCommitment": "aa".repeat(32),
            "runId": "run-rust-001",
            "policyCommitment": "bb".repeat(32),
            "modelCommitment": "cc".repeat(32),
            "redactionCommitment": "dd".repeat(32),
            "evidenceDigest": "ee".repeat(32),
            "signerId": "rust-test-signer",
            "keyId": "p256-key-1",
            "keyVersion": "v1",
            "authorizationRef": "auth-rust-001",
            "issuedAt": "2026-12-02T19:00:00Z"
        });
        let canonical = jcs::canonicalize(&claims).expect("canonical claims");
        let mut signing_payload = b"seraph:v1:evidence\0".to_vec();
        signing_payload.extend_from_slice(canonical.as_bytes());
        let sig: DerSignature = signing_key.sign(&signing_payload);
        let sig_b64 = BASE64_STD.encode(sig.as_bytes());
        let leaf_hex = sha256::to_hex(&merkle::hash_leaf(canonical.as_bytes()));
        let vk_hash = "876c15a46043cb6bf846d00a6f358b513b336cc0428527fd31ad2dd81a221577";

        let checkpoint_json = json!({
            "networkId": "undeployed",
            "trustProfile": "local-undeployed-dev",
            "contractAddress": "12".repeat(32),
            "batchSequence": 1,
            "merkleRoot": leaf_hex,
            "anchoredAt": "2026-12-02T19:05:00Z",
            "finalizedAt": "2026-12-02T19:05:18Z",
            "blockHeight": 15,
            "txId": "34".repeat(32),
            "verifierKeyHash": vk_hash
        });
        let packet_json = json!({
            "schemaVersion": "seraph.audit-packet/v1",
            "batchId": "batch_rust_1",
            "batchStatus": "finalized",
            "attestationId": "att_rust_1",
            "claims": claims,
            "signatureAlgorithm": "ES256",
            "signatureEncoding": "asn1-der",
            "signatureBase64": sig_b64,
            "merkleProof": {
                "schemaVersion": "seraph.merkle-proof/v1",
                "leafHash": leaf_hex,
                "leafIndex": 0,
                "treeSize": 1,
                "root": leaf_hex,
                "steps": []
            },
            "anchor": checkpoint_json
        });
        let registry_json = json!([
            {
                "keyId": "p256-key-1",
                "keyVersion": "v1",
                "algorithm": "ES256",
                "publicKeyPem": public_key_pem,
                "validFrom": "2026-01-01T00:00:00Z"
            }
        ]);
        (
            serde_json::from_value(packet_json).expect("parse packet"),
            serde_json::from_value(registry_json).expect("parse registry"),
            serde_json::from_value(checkpoint_json).expect("parse checkpoint"),
        )
    }

    #[test]
    fn verifies_valid_merkle_proof_and_rejects_spoofed_index_size_and_side() {
        let leaf0 = merkle::hash_leaf(br#"{"run":"r0"}"#);
        let leaf1 = merkle::hash_leaf(br#"{"run":"r1"}"#);
        let root = merkle::hash_node(&leaf0, &leaf1);

        assert_eq!(
            sha256::to_hex(&leaf0),
            "709055bd17769d8d20bf2f78c037e413cf67ee00c58724d58a210073354ddd8d"
        );
        assert_eq!(
            sha256::to_hex(&leaf1),
            "ff182e44d54c8da28656cd39d0d0bb3651efd23eddda69525de6c878cfdd539c"
        );
        assert_eq!(
            sha256::to_hex(&root),
            "a9ed0e740b5c960e1889c7172871ce5f8e898586b4ee02338379344e38612f81"
        );

        let ok = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            "0".to_string(),
            "2".to_string(),
            format!("right:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(matches!(ok, CliOutcome::Success(ref m) if m == "VERIFIED"));

        let zero_step_spoof = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&leaf0),
            "0".to_string(),
            "2".to_string(),
        ]);
        assert!(matches!(zero_step_spoof, CliOutcome::VerifyFailed(_)));

        let bad_side = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            "0".to_string(),
            "2".to_string(),
            format!("left:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(matches!(bad_side, CliOutcome::VerifyFailed(_)));

        assert!(matches!(
            run(&["--help".to_string()]),
            CliOutcome::Success(_)
        ));
        assert!(matches!(
            run(&["--version".to_string(), "extra".to_string()]),
            CliOutcome::UsageError(_)
        ));
    }

    #[test]
    fn verifies_p256_audit_packet_and_enforces_independent_trust_controls() {
        let (packet, registry, checkpoint) = build_signed_p256_fixture();

        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, false).ok);
        let ok = verify_packet::verify_audit_packet(&packet, &registry, &checkpoint, true);
        assert!(ok.ok, "unexpected reasons: {:?}", ok.reasons);

        let mut wrong_cp = verify_packet::TrustedCheckpoint {
            network_id: "preprod".to_string(),
            trust_profile: checkpoint.trust_profile.clone(),
            contract_address: checkpoint.contract_address.clone(),
            batch_sequence: checkpoint.batch_sequence,
            merkle_root: checkpoint.merkle_root.clone(),
            anchored_at: checkpoint.anchored_at.clone(),
            finalized_at: checkpoint.finalized_at.clone(),
            block_height: checkpoint.block_height,
            tx_id: checkpoint.tx_id.clone(),
            verifier_key_hash: checkpoint.verifier_key_hash.clone(),
        };
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &wrong_cp, true).ok);
        wrong_cp.network_id = "undeployed".to_string();
        wrong_cp.verifier_key_hash = "00".repeat(32);
        assert!(!verify_packet::verify_audit_packet(&packet, &registry, &wrong_cp, true).ok);

        let compromised_registry = vec![verify_packet::KeyRegistryEntry {
            key_id: registry[0].key_id.clone(),
            key_version: registry[0].key_version.clone(),
            algorithm: registry[0].algorithm.clone(),
            public_key_pem: registry[0].public_key_pem.clone(),
            valid_from: registry[0].valid_from.clone(),
            revoked_at: Some("2026-12-02T19:06:00Z".to_string()),
            revocation_reason: Some("compromised".to_string()),
            compromise_effective_at: Some("2026-12-02T19:00:00Z".to_string()),
        }];
        assert!(
            !verify_packet::verify_audit_packet(&packet, &compromised_registry, &checkpoint, true)
                .ok
        );
    }
}
