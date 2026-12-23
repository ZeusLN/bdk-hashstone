//! P2MR spending verification against BIP 360's own test vectors.

use std::collections::BTreeSet;

use bdk_wallet::bitcoin::consensus::deserialize;
use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::hex::FromHex;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::taproot::TapLeafHash;
use bdk_wallet::bitcoin::{Amount, Script, ScriptBuf, TapSighashType, Transaction, TxOut};
use bdk_wallet::miniscript::DescriptorPublicKey;
use bdk_wallet::p2mr::{self, Mr, MrKey, MrLeaf, MrTree, P2MR_LEAF_VERSION, VerifyError};
use bdk_wallet::serde::Deserialize as _;
use bdk_wallet::serde_json::{self, Value};

const SPENDING_JSON: &str = include_str!("data/bip360/p2mr_spending.json");

fn load_spending() -> Value {
    let mut de = serde_json::Deserializer::from_str(SPENDING_JSON);
    de.disable_recursion_limit();
    let vectors = Value::deserialize(&mut de).expect("BIP 360 spending vectors");
    assert_eq!(vectors["version"].as_u64(), Some(1));
    vectors
}

fn decode_hex(hex_str: &str) -> Vec<u8> {
    Vec::<u8>::from_hex(hex_str).unwrap()
}

fn parse_utxo(val: &Value) -> TxOut {
    TxOut {
        value: Amount::from_sat(val["amountSats"].as_u64().unwrap()),
        script_pubkey: ScriptBuf::from_bytes(decode_hex(val["scriptPubKey"].as_str().unwrap())),
    }
}

fn find_leaf(node: &Value, target_id: u64) -> Option<&Value> {
    if node.is_object() {
        return (node["id"].as_u64() == Some(target_id)).then_some(node);
    }
    if let Some(children) = node.as_array() {
        for child in children {
            if let Some(found) = find_leaf(child, target_id) {
                return Some(found);
            }
        }
        return None;
    }
    panic!("unexpected scriptTree node: {node}");
}

fn collect_leaf_ids(node: &Value, out: &mut Vec<u64>) {
    if node.is_object() {
        out.push(node["id"].as_u64().unwrap());
    } else if let Some(children) = node.as_array() {
        assert_eq!(children.len(), 2, "binary tree node expected");
        collect_leaf_ids(&children[0], out);
        collect_leaf_ids(&children[1], out);
    } else {
        panic!("unexpected scriptTree node: {node}");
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
    (leaf.is_single() && leaf.keys().len() == 1 && leaf.keys()[0].secp256k1().is_some())
        .then_some(leaf)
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
    panic!("unexpected scriptTree node: {node}");
}

#[test]
fn p2mr_commitments_match_bip360_spending_vectors() {
    let root = load_spending();
    let groups = root["scriptPathSpending"].as_array().unwrap();
    assert_eq!(groups.len(), 3);

    let mut checked = 0usize;
    let mut non_c0 = 0usize;

    for (gi, group) in groups.iter().enumerate() {
        let prevouts: Vec<TxOut> = group["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse_utxo)
            .collect();

        for (ii, inp) in group["inputSpending"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            checked += 1;
            let given = &inp["given"];
            let inter = &inp["intermediary"];
            let txin_index = given["txinIndex"].as_u64().unwrap() as usize;
            let leaf_id = given["leafId"].as_u64().unwrap();
            let leaf = find_leaf(&given["scriptTree"], leaf_id).unwrap();
            let leaf_ver = u8::try_from(leaf["leafVersion"].as_u64().unwrap()).unwrap();
            let script_bytes = decode_hex(leaf["script"].as_str().unwrap());
            let script = Script::from_bytes(&script_bytes);
            let control_block = decode_hex(inter["controlBlock"].as_str().unwrap());
            let expected_lh =
                TapLeafHash::from_slice(&decode_hex(inter["leafHash"].as_str().unwrap())).unwrap();

            let spent_spk = &prevouts[txin_index].script_pubkey;
            assert!(p2mr::is_p2mr(spent_spk), "group {gi} input {ii}");

            let got = p2mr::verify_p2mr_commitment(spent_spk, script, &control_block);
            if leaf_ver == P2MR_LEAF_VERSION {
                assert_eq!(got, Some(expected_lh), "group {gi} input {ii}");
                let mut tampered = control_block.clone();
                if tampered.len() == 1 {
                    tampered[0] ^= 0x01;
                } else {
                    tampered[1] ^= 0x01;
                }
                assert_eq!(
                    p2mr::verify_p2mr_commitment(spent_spk, script, &tampered),
                    None,
                    "group {gi} input {ii} tampered"
                );
            } else {
                non_c0 += 1;
                assert_eq!(got, None, "group {gi} input {ii} ver {leaf_ver:#x}");
            }
        }
    }

    // All 12 BIP 360 generic spending vectors use 0xc0 / non-0xc2 leaves, which Hashstone
    // 0xc2 verify_p2mr_commitment rejects.
    assert_eq!(checked, 12);
    assert_eq!(non_c0, 12);
}

#[test]
fn p2mr_sighashes_match_bip360_spending_vectors() {
    let root = load_spending();
    let groups = root["scriptPathSpending"].as_array().unwrap();
    let secp = Secp256k1::signing_only();

    let mut sighash_checked = 0usize;
    let mut annex_rejected = 0usize;
    let mut seen_hash_types = BTreeSet::new();

    for (gi, group) in groups.iter().enumerate() {
        let prevouts: Vec<TxOut> = group["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse_utxo)
            .collect();
        let unsigned_tx: Transaction = deserialize(&decode_hex(
            group["given"]["rawUnsignedTx"].as_str().unwrap(),
        ))
        .unwrap();
        let signed_tx: Transaction = deserialize(&decode_hex(
            group["auxiliary"]["fullySignedTx"].as_str().unwrap(),
        ))
        .unwrap();

        for (ii, inp) in group["inputSpending"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let given = &inp["given"];
            let inter = &inp["intermediary"];
            let leaf_id = given["leafId"].as_u64().unwrap();
            let leaf_val = find_leaf(&given["scriptTree"], leaf_id).unwrap();
            let leaf_ver = u8::try_from(leaf_val["leafVersion"].as_u64().unwrap()).unwrap();
            if inter["sigHash"].is_null() {
                assert_ne!(
                    leaf_ver, P2MR_LEAF_VERSION,
                    "group {gi} input {ii} missing sigHash for 0xc0 leaf"
                );
                continue;
            }

            let txin_index = given["txinIndex"].as_u64().unwrap() as usize;
            let script = ScriptBuf::from_bytes(decode_hex(leaf_val["script"].as_str().unwrap()));
            let leaf = MrLeaf::parse_script(&script).expect("signed leaf must be MrLeaf");
            let priv_bytes = decode_hex(given["privkey"].as_str().unwrap());
            let keypair = Keypair::from_seckey_slice(&secp, &priv_bytes).unwrap();
            let key = MrKey::Ecc(keypair.x_only_public_key().0);
            assert_eq!(leaf.keys(), &[key], "group {gi} input {ii}");

            let ht_u8 = u8::try_from(given["hashType"].as_u64().unwrap()).unwrap();
            let sighash_type = TapSighashType::from_consensus_u8(ht_u8).unwrap();
            seen_hash_types.insert(ht_u8);

            if !given["annex"].is_null() {
                annex_rejected += 1;
                assert_eq!(
                    p2mr::verify_p2mr_input(&signed_tx, txin_index, &prevouts),
                    Err(VerifyError::AnnexUnsupported),
                    "group {gi} input {ii}"
                );
                continue;
            }

            sighash_checked += 1;
            let expected_lh =
                TapLeafHash::from_slice(&decode_hex(inter["leafHash"].as_str().unwrap())).unwrap();
            let expected_sighash = decode_hex(inter["sigHash"].as_str().unwrap());
            let got = p2mr::p2mr_sighash(
                &unsigned_tx,
                txin_index,
                &Prevouts::All(&prevouts),
                expected_lh,
                &key,
                sighash_type,
            )
            .unwrap();
            assert_eq!(
                got.as_byte_array()[..],
                expected_sighash[..],
                "group {gi} input {ii}"
            );
        }
    }

    assert_eq!(sighash_checked, 9);
    assert_eq!(annex_rejected, 1);
    assert_eq!(seen_hash_types, BTreeSet::from([0, 1, 2, 3, 129, 130, 131]));
}

#[test]
fn p2mr_fully_signed_txs_match_bip360_spending_vectors() {
    let root = load_spending();
    let groups = root["scriptPathSpending"].as_array().unwrap();

    let mut ok_count = 0usize;
    let mut non_ok = Vec::new();

    for (gi, group) in groups.iter().enumerate() {
        let prevouts: Vec<TxOut> = group["given"]["utxosSpent"]
            .as_array()
            .unwrap()
            .iter()
            .map(parse_utxo)
            .collect();
        let unsigned_tx: Transaction = deserialize(&decode_hex(
            group["given"]["rawUnsignedTx"].as_str().unwrap(),
        ))
        .unwrap();
        let signed_tx: Transaction = deserialize(&decode_hex(
            group["auxiliary"]["fullySignedTx"].as_str().unwrap(),
        ))
        .unwrap();
        let mut stripped = signed_tx.clone();
        for txin in &mut stripped.input {
            txin.witness.clear();
        }
        assert_eq!(stripped, unsigned_tx, "group {gi} unsigned mismatch");

        let inputs = group["inputSpending"].as_array().unwrap();
        assert_eq!(signed_tx.input.len(), inputs.len());

        for (ii, inp) in inputs.iter().enumerate() {
            let given = &inp["given"];
            let inter = &inp["intermediary"];
            let txin_index = given["txinIndex"].as_u64().unwrap() as usize;
            let expected_wit: Vec<Vec<u8>> = inp["expected"]["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| decode_hex(w.as_str().unwrap()))
                .collect();
            assert_eq!(
                signed_tx.input[txin_index].witness.to_vec(),
                expected_wit,
                "group {gi} input {ii} witness"
            );
            let leaf_id = given["leafId"].as_u64().unwrap();
            let leaf_val = find_leaf(&given["scriptTree"], leaf_id).unwrap();
            let leaf_ver = u8::try_from(leaf_val["leafVersion"].as_u64().unwrap()).unwrap();
            let script_bytes = decode_hex(leaf_val["script"].as_str().unwrap());
            let is_mr_template = MrLeaf::parse_script(Script::from_bytes(&script_bytes)).is_some();
            let expected_lh =
                TapLeafHash::from_slice(&decode_hex(inter["leafHash"].as_str().unwrap())).unwrap();

            let res = p2mr::verify_p2mr_input(&signed_tx, txin_index, &prevouts);
            if !given["annex"].is_null() {
                assert_eq!(
                    res,
                    Err(VerifyError::AnnexUnsupported),
                    "group {gi} input {ii}"
                );
                non_ok.push((gi, ii, res.unwrap_err()));
            } else if leaf_ver != P2MR_LEAF_VERSION {
                assert_eq!(
                    res,
                    Err(VerifyError::InvalidCommitment),
                    "group {gi} input {ii}"
                );
                non_ok.push((gi, ii, res.unwrap_err()));
            } else if !is_mr_template {
                assert_eq!(
                    res,
                    Err(VerifyError::UnsupportedScript),
                    "group {gi} input {ii}"
                );
                non_ok.push((gi, ii, res.unwrap_err()));
            } else {
                let spend = res.unwrap_or_else(|e| panic!("group {gi} input {ii}: {e:?}"));
                assert_eq!(spend.leaf_hash, expected_lh, "group {gi} input {ii}");
                assert_eq!(
                    spend.signed,
                    vec![true; spend.leaf.keys().len()],
                    "group {gi} input {ii}"
                );
                ok_count += 1;
            }
        }
    }

    // Under Hashstone 0xc2, BIP 360's 0xc0 vectors all fail commitment verification
    // (1 annex unsupported + 11 non-0xc2 leaf versions).
    assert_eq!(ok_count, 0);
    assert_eq!(non_ok.len(), 12);
}

#[test]
fn p2mr_witness_bytes_match_bip360_spending_vectors() {
    let root = load_spending();
    let groups = root["scriptPathSpending"].as_array().unwrap();

    let mut checked_full_mr = 0usize;
    let mut checked_annex = 0usize;

    for (gi, group) in groups.iter().enumerate() {
        for (ii, inp) in group["inputSpending"]
            .as_array()
            .unwrap()
            .iter()
            .enumerate()
        {
            let given = &inp["given"];
            let leaf_id = given["leafId"].as_u64().unwrap();
            let leaf_val = find_leaf(&given["scriptTree"], leaf_id).unwrap();
            let Some(leaf) = parse_pkmr_leaf(leaf_val) else {
                continue;
            };
            if given["privkey"].is_null() {
                continue;
            }

            let expected_wit: Vec<Vec<u8>> = inp["expected"]["witness"]
                .as_array()
                .unwrap()
                .iter()
                .map(|w| decode_hex(w.as_str().unwrap()))
                .collect();
            assert_eq!(
                expected_wit[1],
                leaf.encode().as_bytes(),
                "group {gi} input {ii} script"
            );

            if let Some(annex_hex) = given["annex"].as_str() {
                checked_annex += 1;
                assert_eq!(expected_wit.len(), 4, "group {gi} input {ii}");
                assert_eq!(
                    expected_wit[3],
                    decode_hex(annex_hex),
                    "group {gi} input {ii}"
                );
            } else {
                assert_eq!(expected_wit.len(), 3, "group {gi} input {ii}");
            }

            if let Some(mr_tree) = build_pkmr_tree(&given["scriptTree"]) {
                if given["annex"].is_null() {
                    checked_full_mr += 1;
                }
                let mr = Mr::<DescriptorPublicKey>::new(mr_tree).unwrap();
                let mut leaf_ids = Vec::new();
                collect_leaf_ids(&given["scriptTree"], &mut leaf_ids);
                let pos = leaf_ids.iter().position(|&id| id == leaf_id).unwrap();
                let info = &mr.leaves()[pos];
                assert_eq!(
                    expected_wit[1],
                    info.script.as_bytes(),
                    "group {gi} input {ii}"
                );
                assert_eq!(expected_wit[2], info.control_block, "group {gi} input {ii}");
            }
        }
    }

    // BIP 360 generic spending vectors all use leaf version 0xc0; Hashstone mr() uses 0xc2.
    assert_eq!(checked_full_mr, 0);
    assert_eq!(checked_annex, 0);
}

#[test]
fn p2mr_invalid_spends_are_rejected_by_verify_p2mr_input() {
    let root = load_spending();
    let invalids = root["invalidSpending"].as_array().unwrap();
    assert_eq!(invalids.len(), 11);

    for entry in invalids {
        let id = entry["id"].as_str().unwrap();
        let tx: Transaction =
            deserialize(&decode_hex(entry["given"]["rawTx"].as_str().unwrap())).unwrap();
        let prevouts = vec![parse_utxo(&entry["given"]["utxoSpent"])];
        let expected_err = entry["expected"]["error"].as_str().unwrap();
        let expected_verify_err = match (id, expected_err) {
            ("p2mr_spend_invalid_signature", "invalid signature")
            | ("p2mr_spend_undefined_hash_type", "invalid hash type")
            | ("p2mr_spend_depth_zero_missing_signature", "missing signature")
            | ("p2mr_spend_tampered_merkle_path", "witness program mismatch")
            | ("p2mr_spend_control_byte_low_bit_zero", "invalid control byte")
            | (
                "p2mr_spend_two_elements_ending_in_annex",
                "annex with fewer than two remaining witness elements",
            )
            | ("p2mr_spend_control_block_too_deep", "invalid control block size")
            | ("p2mr_spend_empty_control_block", "invalid control block size")
            | ("p2mr_spend_control_block_bad_length", "invalid control block size") => {
                VerifyError::InvalidCommitment
            }
            ("p2mr_spend_single_witness_element", "fewer than two witness elements")
            | ("p2mr_spend_empty_witness", "empty witness") => VerifyError::WitnessTooShort,
            other => panic!("unexpected invalidSpending vector: {other:?}"),
        };
        assert_eq!(
            p2mr::verify_p2mr_input(&tx, 0, &prevouts),
            Err(expected_verify_err),
            "{id}"
        );
    }
}
