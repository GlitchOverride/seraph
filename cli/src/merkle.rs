use crate::sha256;

const LEAF_DOMAIN: &[u8] = b"seraph:v1:merkle-leaf\0";
const NODE_DOMAIN: &[u8] = b"seraph:v1:merkle-node\0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Left,
    Right,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProofStep {
    pub side: Side,
    pub hash: [u8; 32],
}

pub fn hash_leaf(canonical_payload: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(LEAF_DOMAIN.len() + canonical_payload.len());
    input.extend_from_slice(LEAF_DOMAIN);
    input.extend_from_slice(canonical_payload);
    sha256::digest(&input)
}

pub fn hash_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::with_capacity(NODE_DOMAIN.len() + 64);
    input.extend_from_slice(NODE_DOMAIN);
    input.extend_from_slice(left);
    input.extend_from_slice(right);
    sha256::digest(&input)
}

pub fn expected_sides(leaf_index: u64, tree_size: u64) -> Vec<Side> {
    let mut sides = Vec::new();
    let mut cursor = leaf_index;
    let mut level_size = tree_size;
    while level_size > 1 {
        if cursor % 2 == 1 {
            sides.push(Side::Left);
        } else if cursor + 1 < level_size {
            sides.push(Side::Right);
        }
        cursor /= 2;
        level_size = level_size.div_ceil(2);
    }
    sides
}

pub fn verify_inclusion(
    leaf: [u8; 32],
    expected_root: [u8; 32],
    leaf_index: u64,
    tree_size: u64,
    steps: &[ProofStep],
) -> bool {
    if tree_size == 0 || leaf_index >= tree_size {
        return false;
    }
    let expected = expected_sides(leaf_index, tree_size);
    if steps.len() != expected.len() {
        return false;
    }
    let mut current = leaf;
    for (step, expected_side) in steps.iter().zip(expected) {
        if step.side != expected_side {
            return false;
        }
        current = match step.side {
            Side::Left => hash_node(&step.hash, &current),
            Side::Right => hash_node(&current, &step.hash),
        };
    }
    current == expected_root
}

pub fn parse_step(arg: &str) -> Result<ProofStep, String> {
    let Some((side_raw, hash_raw)) = arg.split_once(':') else {
        return Err(format!("expected <left|right>:<64-hex>, got \"{arg}\""));
    };
    let side = match side_raw {
        "left" => Side::Left,
        "right" => Side::Right,
        _ => return Err(format!("invalid step position \"{side_raw}\"")),
    };
    let hash = sha256::from_hex(hash_raw)?;
    Ok(ProofStep { side, hash })
}
