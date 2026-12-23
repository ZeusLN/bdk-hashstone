// SPDX-License-Identifier: CC0-1.0

use std::str::FromStr;

use bitcoin::consensus::deserialize;
use bitcoin::hashes::hex::FromHex;
use bitcoin::{Script, TxOut};
use miniscript::descriptor::mr::{
    is_p2mr, verify_p2mr_commitment, MrKey, MrLeaf, P2MR_CONTROL_BYTE, P2MR_KEY_VERSION_ECC,
    P2MR_KEY_VERSION_P521, P2MR_KEY_VERSION_SHRINCS,
};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::Value;

const VECTORS_JSON: &str = include_str!("data/hashcover/bip_tapscript_c2_p2mr.json");

fn load_entries() -> Vec<Value> {
    serde_json::from_str(VECTORS_JSON).unwrap()
}

fn entry_witness(entry: &Value) -> Vec<Vec<u8>> {
    let outcome = entry
        .get("success")
        .or_else(|| entry.get("failure"))
        .unwrap();
    outcome["witness"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| Vec::<u8>::from_hex(h.as_str().unwrap()).unwrap())
        .collect()
}

#[test]
fn p2mr_c2_commitments_and_leaf_scripts_match_bip_vectors() {
    let entries = load_entries();
    assert_eq!(entries.len(), 16);

    let mut template_count = 0usize;
    for entry in &entries {
        let comment = entry["comment"].as_str().unwrap();
        let prevouts = entry["prevouts"].as_array().unwrap();
        assert_eq!(prevouts.len(), 1);

        let prevout_bytes = Vec::<u8>::from_hex(prevouts[0].as_str().unwrap()).unwrap();
        let prevout: TxOut = deserialize(&prevout_bytes).unwrap();
        assert!(is_p2mr(&prevout.script_pubkey), "{}", comment);

        let witness = entry_witness(entry);
        let script = Script::from_bytes(&witness[witness.len() - 2]);
        let control_block = &witness[witness.len() - 1];
        assert_eq!(control_block[0], P2MR_CONTROL_BYTE, "{}", comment);

        // Every P2MR 0xc2 vector in bip-tapscript-c2 has a valid 0xc3 commitment.
        let verified = verify_p2mr_commitment(&prevout.script_pubkey, script, control_block);
        assert!(verified.is_some(), "commitment failed for {}", comment);

        // Template leaves (`pk_mr` / `multi_mr`) round-trip through MrLeaf::parse_script.
        if let Some(leaf) = MrLeaf::parse_script(script) {
            template_count += 1;
            assert_eq!(leaf.encode().as_script(), script, "{}", comment);
            assert_eq!(verified, Some(leaf.leaf_hash()), "{}", comment);
            for key in leaf.keys() {
                match key {
                    MrKey::Ecc(..) => assert_eq!(key.key_version(), P2MR_KEY_VERSION_ECC),
                    MrKey::Shrincs(..) => assert_eq!(key.key_version(), P2MR_KEY_VERSION_SHRINCS),
                    MrKey::P521(..) => assert_eq!(key.key_version(), P2MR_KEY_VERSION_P521),
                }
            }
        }
    }

    // 10 of the 16 p2mr/ vectors are standard pk_mr / multi_mr templates:
    // shrincs (3), shrincs2 (1), p521 (2), p521leaf (1), p521nofn (1), design 2-of-3 (2).
    assert_eq!(template_count, 10);
}

#[test]
fn depth_zero_mr_descriptor_produces_c3_control_block_and_verifies() {
    let entries = load_entries();
    let shrincs_entry = entries
        .iter()
        .find(|e| e["comment"] == "p2mr/shrincs: SHRINCS key, stateless signature (5777 bytes)")
        .unwrap();
    let p521_entry = entries
        .iter()
        .find(|e| e["comment"] == "p2mr/p521: P-521 key, valid signature")
        .unwrap();
    let design_entry = entries
        .iter()
        .find(|e| {
            e["comment"]
                == "p2mr/design: 2-of-3 of secp256k1, P-521 and SHRINCS keys: signatures by secp256k1 and shrincs"
        })
        .unwrap();

    for entry in [shrincs_entry, p521_entry, design_entry] {
        let witness = entry_witness(entry);
        let leaf_script = Script::from_bytes(&witness[witness.len() - 2]);
        let leaf = MrLeaf::parse_script(leaf_script).unwrap();

        let desc_str = format!("mr({})", leaf);
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&desc_str).unwrap();
        let derived = desc.at_derivation_index(0).unwrap();
        let mr = match &derived {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let leaves = mr.leaves();
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].depth, 0);
        assert_eq!(leaves[0].control_block, vec![P2MR_CONTROL_BYTE]);
        assert_eq!(leaves[0].script.as_script(), leaf_script);
        assert_eq!(
            verify_p2mr_commitment(
                &derived.script_pubkey(),
                &leaves[0].script,
                &leaves[0].control_block,
            ),
            Some(leaves[0].leaf_hash)
        );
    }
}
