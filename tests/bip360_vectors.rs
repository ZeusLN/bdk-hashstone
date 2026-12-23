// SPDX-License-Identifier: CC0-1.0

use std::convert::TryFrom;
use std::str::FromStr;

use bitcoin::hashes::hex::FromHex;
use bitcoin::hashes::Hash as _;
use bitcoin::taproot::TapLeafHash;
use bitcoin::{Network, Script, ScriptBuf};
use miniscript::descriptor::mr::{verify_p2mr_commitment, Mr, MrLeaf, MrTree, P2MR_LEAF_VERSION};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::Value;

const CONSTRUCTION_JSON: &str = include_str!("data/bip360/p2mr_construction.json");
const PQC_CONSTRUCTION_JSON: &str = include_str!("data/bip360/p2mr_pqc_construction.json");
const SAMPLE_XONLY_KEY: &str = "b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007";

fn load_vectors(raw: &str) -> Vec<Value> {
    let parsed: Value = serde_json::from_str(raw).unwrap();
    assert_eq!(parsed["version"].as_u64(), Some(1));
    parsed["test_vectors"].as_array().unwrap().clone()
}

fn decode_hex(hex_str: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex_str).unwrap()
}

fn collect_leaves<'a>(node: &'a Value, out: &mut Vec<&'a Value>) {
    if node.is_object() {
        out.push(node);
    } else if let Some(children) = node.as_array() {
        assert_eq!(children.len(), 2, "binary tree node expected");
        collect_leaves(&children[0], out);
        collect_leaves(&children[1], out);
    } else {
        panic!("unexpected scriptTree node: {}", node);
    }
}

fn parse_pkmr_leaf(node: &Value) -> Option<MrLeaf> {
    if !node.is_object() {
        return None;
    }
    let leaf_ver = u8::try_from(node["leafVersion"].as_u64().unwrap()).unwrap();
    if leaf_ver != P2MR_LEAF_VERSION {
        return None;
    }
    let script_bytes = decode_hex(node["script"].as_str().unwrap());
    if script_bytes.len() != 34 || script_bytes[0] != 0x20 || script_bytes[33] != 0xac {
        return None;
    }
    let leaf = MrLeaf::parse_script(Script::from_bytes(&script_bytes))?;
    if leaf.is_single() && leaf.keys().len() == 1 && leaf.keys()[0].secp256k1().is_some() {
        Some(leaf)
    } else {
        None
    }
}

fn build_pkmr_tree(node: &Value) -> Option<MrTree> {
    if node.is_object() {
        return parse_pkmr_leaf(node).map(MrTree::leaf);
    }
    if let Some(children) = node.as_array() {
        assert_eq!(children.len(), 2, "binary tree node expected");
        let left = build_pkmr_tree(&children[0])?;
        let right = build_pkmr_tree(&children[1])?;
        return Some(MrTree::combine(left, right));
    }
    panic!("unexpected scriptTree node: {}", node);
}

fn flip_control_block_byte(cb: &[u8]) -> Vec<u8> {
    assert!(!cb.is_empty(), "control block must not be empty");
    let mut tampered = cb.to_vec();
    if tampered.len() == 1 {
        tampered[0] ^= 0x01;
    } else {
        tampered[1] ^= 0x01;
    }
    tampered
}

fn check_construction_vectors(vectors: &[Value], expected_counts: (usize, usize, usize)) {
    let mut full_tree_count = 0usize;
    let mut commitment_only_count = 0usize;
    let mut error_count = 0usize;

    for entry in vectors {
        let id = entry["id"].as_str().unwrap();
        let given = &entry["given"];
        let intermediary = &entry["intermediary"];
        let expected = &entry["expected"];

        if expected.get("error").is_some() {
            error_count += 1;
            assert!(given["scriptTree"].is_null(), "{}", id);
            if let Some(internal_pk) = given.get("internalPubkey").and_then(|v| v.as_str()) {
                let key_only = format!("mr({})", internal_pk);
                let key_before_tree = format!("mr({},pk_mr({}))", internal_pk, SAMPLE_XONLY_KEY);
                assert!(
                    Descriptor::<DescriptorPublicKey>::from_str(&key_only).is_err(),
                    "{} key_only",
                    id
                );
                assert!(
                    Descriptor::<DescriptorPublicKey>::from_str(&key_before_tree).is_err(),
                    "{} key_before_tree",
                    id
                );
            } else {
                for bad in ["mr()", "mr({})", "mr({,})"] {
                    assert!(
                        Descriptor::<DescriptorPublicKey>::from_str(bad).is_err(),
                        "{} {}",
                        id,
                        bad
                    );
                }
            }
            continue;
        }

        let script_tree = &given["scriptTree"];
        assert!(!script_tree.is_null(), "{}", id);

        let expected_spk =
            ScriptBuf::from_bytes(decode_hex(expected["scriptPubKey"].as_str().unwrap()));
        let expected_addr = expected["bip350Address"].as_str().unwrap();
        let expected_merkle_root = decode_hex(intermediary["merkleRoot"].as_str().unwrap());
        let expected_leaf_hashes: Vec<Vec<u8>> = intermediary["leafHashes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| decode_hex(h.as_str().unwrap()))
            .collect();
        let expected_cbs: Vec<Vec<u8>> = expected["scriptPathControlBlocks"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| decode_hex(c.as_str().unwrap()))
            .collect();

        let mut raw_leaves = Vec::new();
        collect_leaves(script_tree, &mut raw_leaves);
        assert_eq!(raw_leaves.len(), expected_leaf_hashes.len(), "{}", id);
        assert_eq!(raw_leaves.len(), expected_cbs.len(), "{}", id);

        if let Some(mr_tree) = build_pkmr_tree(script_tree) {
            full_tree_count += 1;
            let mr = Mr::<DescriptorPublicKey>::new(mr_tree.clone()).unwrap();
            let desc_str = format!("mr({})", mr_tree);
            let desc = Descriptor::<DescriptorPublicKey>::from_str(&desc_str)
                .unwrap()
                .at_derivation_index(0)
                .unwrap();

            assert_eq!(mr.script_pubkey(), expected_spk, "{}", id);
            assert_eq!(desc.script_pubkey(), expected_spk, "{}", id);
            assert_eq!(mr.address(Network::Bitcoin).to_string(), expected_addr, "{}", id);
            assert_eq!(
                desc.address(Network::Bitcoin).unwrap().to_string(),
                expected_addr,
                "{}",
                id
            );
            assert_eq!(mr.merkle_root().to_byte_array()[..], expected_merkle_root[..], "{}", id);

            let leaves = mr.leaves();
            assert_eq!(leaves.len(), raw_leaves.len(), "{}", id);
            for (i, info) in leaves.iter().enumerate() {
                assert_eq!(
                    info.leaf_hash.as_byte_array()[..],
                    expected_leaf_hashes[i][..],
                    "{} leaf {}",
                    id,
                    i
                );
                assert_eq!(info.control_block, expected_cbs[i], "{} leaf {}", id, i);
                assert_eq!(
                    verify_p2mr_commitment(&expected_spk, &info.script, &info.control_block),
                    Some(info.leaf_hash),
                    "{} leaf {}",
                    id,
                    i
                );
                let tampered = flip_control_block_byte(&info.control_block);
                assert_eq!(
                    verify_p2mr_commitment(&expected_spk, &info.script, &tampered),
                    None,
                    "{} leaf {} tampered",
                    id,
                    i
                );
            }
        } else {
            commitment_only_count += 1;
            for (i, leaf_val) in raw_leaves.iter().enumerate() {
                let leaf_ver = u8::try_from(leaf_val["leafVersion"].as_u64().unwrap()).unwrap();
                let script_bytes = decode_hex(leaf_val["script"].as_str().unwrap());
                let script = Script::from_bytes(&script_bytes);
                let cb = &expected_cbs[i];
                let got = verify_p2mr_commitment(&expected_spk, script, cb);

                if leaf_ver == P2MR_LEAF_VERSION {
                    let expected_lh = TapLeafHash::from_slice(&expected_leaf_hashes[i]).unwrap();
                    assert_eq!(got, Some(expected_lh), "{} leaf {}", id, i);
                    let tampered = flip_control_block_byte(cb);
                    assert_eq!(
                        verify_p2mr_commitment(&expected_spk, script, &tampered),
                        None,
                        "{} leaf {} tampered",
                        id,
                        i
                    );
                } else {
                    assert_eq!(got, None, "{} leaf {} ver {:#x}", id, i, leaf_ver);
                }
            }
        }
    }

    assert_eq!((full_tree_count, commitment_only_count, error_count), expected_counts);
}

#[test]
fn bip360_construction_vectors() {
    let vectors = load_vectors(CONSTRUCTION_JSON);
    assert_eq!(vectors.len(), 9);
    // Generic BIP 360 vectors all use leaf version 0xc0; Hashstone mr() uses 0xc2.
    check_construction_vectors(&vectors, (0, 7, 2));
}

#[test]
fn bip360_pqc_construction_vectors() {
    let vectors = load_vectors(PQC_CONSTRUCTION_JSON);
    assert_eq!(vectors.len(), 7);
    check_construction_vectors(&vectors, (0, 6, 1));
}
