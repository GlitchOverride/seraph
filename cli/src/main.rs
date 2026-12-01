mod merkle;
mod sha256;

use std::env;
use std::process::ExitCode;

fn usage() {
    eprintln!("seraph-cli {}", env!("CARGO_PKG_VERSION"));
    eprintln!("Usage:");
    eprintln!("  seraph-cli --version");
    eprintln!("  seraph-cli hash-leaf <canonical-json>");
    eprintln!("  seraph-cli verify-merkle <leaf-hex> <expected-root-hex> [left|right:<hash>]...");
}

fn run(args: &[String]) -> Result<String, String> {
    match args.first().map(String::as_str) {
        Some("--version" | "-V") => Ok(format!("seraph-cli {}", env!("CARGO_PKG_VERSION"))),
        Some("hash-leaf") => {
            if args.len() != 2 {
                return Err("hash-leaf requires exactly one <canonical-json> argument".to_string());
            }
            Ok(sha256::to_hex(&merkle::hash_leaf(args[1].as_bytes())))
        }
        Some("verify-merkle") => {
            if args.len() < 3 {
                return Err("verify-merkle requires <leaf-hex> and <expected-root-hex>".to_string());
            }
            let leaf = sha256::from_hex(&args[1])?;
            let root = sha256::from_hex(&args[2])?;
            let steps = args[3..]
                .iter()
                .map(|raw| merkle::parse_step(raw))
                .collect::<Result<Vec<_>, _>>()?;
            if merkle::verify_inclusion(leaf, root, &steps) {
                Ok("VERIFIED".to_string())
            } else {
                Err("FAILED: Merkle inclusion proof does not match expected root".to_string())
            }
        }
        _ => Err("unknown command".to_string()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(msg) => {
            println!("{msg}");
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("error: {err}");
            usage();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{merkle, run, sha256};

    #[test]
    fn verifies_valid_merkle_proof_and_rejects_flipped_side() {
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
            format!("right:{}", sha256::to_hex(&leaf1)),
        ]);
        assert_eq!(ok, Ok("VERIFIED".to_string()));

        let bad_side = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            format!("left:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(bad_side.is_err());
    }
}
