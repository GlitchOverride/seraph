mod merkle;
mod sha256;

use std::env;
use std::process::ExitCode;

enum CliOutcome {
    Success(String),
    VerifyFailed(String),
    UsageError(String),
}

fn usage_text() -> String {
    format!(
        "seraph-cli {}\nUsage:\n  seraph-cli --help | -h\n  seraph-cli --version | -V\n  seraph-cli hash-leaf <canonical-json>\n  seraph-cli verify-merkle <leaf-hex> <expected-root-hex> <leaf-index> <tree-size> [left|right:<hash>]...",
        env!("CARGO_PKG_VERSION")
    )
}

fn run(args: &[String]) -> CliOutcome {
    match args.first().map(String::as_str) {
        Some("--help" | "-h") if args.len() == 1 => CliOutcome::Success(usage_text()),
        Some("--version" | "-V") if args.len() == 1 => {
            CliOutcome::Success(format!("seraph-cli {}", env!("CARGO_PKG_VERSION")))
        }
        Some("hash-leaf") if args.len() == 2 => {
            CliOutcome::Success(sha256::to_hex(&merkle::hash_leaf(args[1].as_bytes())))
        }
        Some("verify-merkle") => run_verify_merkle(&args[1..]),
        _ => CliOutcome::UsageError("invalid command or arguments".to_string()),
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

fn main() -> ExitCode {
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
    use super::{CliOutcome, merkle, run, sha256};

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

        // Zero-step spoof for tree_size=2 must fail.
        let zero_step_spoof = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&leaf0),
            "0".to_string(),
            "2".to_string(),
        ]);
        assert!(matches!(zero_step_spoof, CliOutcome::VerifyFailed(_)));

        // Wrong side or wrong leaf index must fail.
        let bad_side = run(&[
            "verify-merkle".to_string(),
            sha256::to_hex(&leaf0),
            sha256::to_hex(&root),
            "0".to_string(),
            "2".to_string(),
            format!("left:{}", sha256::to_hex(&leaf1)),
        ]);
        assert!(matches!(bad_side, CliOutcome::VerifyFailed(_)));

        // Help exits cleanly; --version rejects trailing arguments.
        assert!(matches!(
            run(&["--help".to_string()]),
            CliOutcome::Success(_)
        ));
        assert!(matches!(
            run(&["--version".to_string(), "extra".to_string()]),
            CliOutcome::UsageError(_)
        ));
    }
}
