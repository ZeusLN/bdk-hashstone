//! P-521 keys in Pay-to-Merkle-Root outputs (Hashstone): libp521 vectors, the reference
//! implementation's consensus vectors (draft 4), and PSBT spends from a wallet with a fresh
//! secp256k1 key and a fresh P-521 key per address.

use core::str::FromStr;

use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, NetworkKind, Psbt, ScriptBuf, TapSighashType};
use bdk_wallet::miniscript::Descriptor;
use bdk_wallet::p2mr::{
    self, MrKey, P521_DRAFT, P521_HARDENED, P521_HD_DRAFT, P521_SIGNATURE_SIZE, P521Pk,
    VerifyError, p521, p521_hd,
};
use bdk_wallet::shrincs::{self, Structure};
use bdk_wallet::test_utils::get_funded_wallet;
use bdk_wallet::{KeychainKind, Wallet};

const SEED: [u8; 64] = [0x5a; 64];

fn hex(s: &str) -> Vec<u8> {
    use bdk_wallet::bitcoin::hex::FromHex;
    Vec::from_hex(s.trim()).unwrap()
}

struct Keys {
    ecc_master: Xpriv,
    p521_master: p521_hd::hd::Node<p521_hd::SigningKey>,
    shrincs: shrincs::SecretKey,
}

fn keys() -> Keys {
    let shrincs_seed: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(13) ^ 0x21);
    let (shrincs, _) = shrincs::scheme::keygen(&shrincs_seed, Structure::unbalanced(1)).unwrap();
    Keys {
        // Both trees come from the same seed, through unrelated derivations.
        ecc_master: Xpriv::new_master(Network::Regtest, &SEED).unwrap(),
        p521_master: p2mr::p521_master(&SEED).unwrap(),
        shrincs,
    }
}

fn descriptors(keys: &Keys) -> (String, String) {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path).unwrap());
    let ecc_account = format!(
        "[{}/360'/1'/0']{}",
        keys.ecc_master.fingerprint(&secp),
        xpub
    );
    let p521_account = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 0).unwrap();
    p2mr::wallet_descriptors_p521(&ecc_account, &p521_account, &keys.shrincs.public_key())
}

fn setup() -> (Wallet, Keys) {
    let keys = keys();
    let (desc, change) = descriptors(&keys);
    let (wallet, _) = get_funded_wallet(&desc, &change);
    (wallet, keys)
}

// The P-521 key at m/360'/1'/0'/chain/index, derived from the secret root.
fn p521_key(keys: &Keys, chain: u32, index: u32) -> P521Pk {
    let mut node = keys.p521_master.child(P521_HARDENED + 360).unwrap();
    for i in [P521_HARDENED + 1, P521_HARDENED, chain, index] {
        node = node.child(i).unwrap();
    }
    P521Pk::from_hd(node.extended().key.public_key())
}

fn p521_keys_at(wallet: &Wallet, keychain: KeychainKind, index: u32) -> Vec<P521Pk> {
    let Descriptor::Mr(mr) = wallet
        .public_descriptor(keychain)
        .at_derivation_index(index)
        .unwrap()
    else {
        panic!("an mr() descriptor")
    };
    mr.iter_keys().filter_map(|k| k.p521().copied()).collect()
}

fn build_payment(wallet: &mut Wallet, fee_rate: FeeRate, sighash: Option<TapSighashType>) -> Psbt {
    let recipient = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient, Amount::from_sat(20_000))
        .fee_rate(fee_rate)
        .p2mr_p521_spend();
    let mut psbt = builder.finish().unwrap();
    if let Some(ty) = sighash {
        for input in &mut psbt.inputs {
            input.sighash_type = Some(ty.into());
        }
    }
    psbt
}

fn assert_fee_within_one_vbyte(psbt: &Psbt, fee_rate: FeeRate) {
    let fee = psbt.fee().unwrap();
    let tx = psbt.clone().extract_tx_unchecked_fee_rate();
    let min_fee = fee_rate.fee_wu(tx.weight()).unwrap();
    let one_vbyte = fee_rate.fee_vb(1).unwrap();
    assert!(
        fee >= min_fee && fee - min_fee <= one_vbyte,
        "fee {fee} outside [{min_fee}, {}] for weight {}",
        min_fee + one_vbyte,
        tx.weight()
    );
}

#[test]
fn draft_and_signature_size() {
    assert_eq!(
        P521_DRAFT,
        if cfg!(feature = "p521-draft4") { 4 } else { 6 }
    );
    assert_eq!(P521_SIGNATURE_SIZE, if P521_DRAFT == 4 { 132 } else { 131 });
    assert_eq!(
        p2mr::VALIDATION_WEIGHT_P521,
        if P521_DRAFT == 4 { 201 } else { 200 }
    );
}

#[test]
fn every_address_has_its_own_p521_key() {
    let (wallet, keys) = setup();
    let mut seen = Vec::new();
    for keychain in [KeychainKind::External, KeychainKind::Internal] {
        let chain = if keychain == KeychainKind::External {
            0
        } else {
            1
        };
        for index in 0..4 {
            let found = p521_keys_at(&wallet, keychain, index);
            assert_eq!(found, vec![p521_key(&keys, chain, index)]);
            seen.push(found[0]);
            assert!(
                wallet
                    .peek_address(keychain, index)
                    .address
                    .to_string()
                    .starts_with("bcrt1z")
            );
        }
    }
    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len());
}

#[test]
fn ecc_spends_do_not_reveal_shared_keys() {
    // The ECC leaf's control block holds one hash: that of the {P-521, SHRINCS} branch. With a
    // fresh P-521 key per address it differs between addresses, so two ECC spends are not linked
    // by the shared SHRINCS key.
    let (wallet, _) = setup();
    let ecc_control_block = |index| {
        let Descriptor::Mr(mr) = wallet
            .public_descriptor(KeychainKind::External)
            .at_derivation_index(index)
            .unwrap()
        else {
            panic!("an mr() descriptor")
        };
        let ecc = mr
            .leaves()
            .into_iter()
            .find(|leaf| leaf.leaf.keys()[0].secp256k1().is_some())
            .unwrap();
        assert_eq!(ecc.depth, 1);
        ecc.control_block
    };
    assert_ne!(ecc_control_block(0), ecc_control_block(1));
}

#[test]
fn p521_leaf_psbt_spends_default_and_all() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let (mut wallet, keys) = setup();
    let wrong_master = p2mr::p521_master(&[0x77; 64]).unwrap();

    for (sighash, expected_sig_len) in [
        (None, P521_SIGNATURE_SIZE),
        (Some(TapSighashType::All), P521_SIGNATURE_SIZE + 1),
    ] {
        let mut psbt = build_payment(&mut wallet, fee_rate, sighash);

        // The wallet records the libp521 origin of each P-521 key of the input.
        let origins: Vec<_> = psbt.inputs[0]
            .proprietary
            .iter()
            .filter(|(k, _)| {
                k.prefix == p2mr::PSBT_P2MR_PREFIX
                    && k.subtype == p2mr::PSBT_P2MR_P521_ORIGIN_SUBTYPE
            })
            .collect();
        assert_eq!(origins.len(), 1);
        let (fingerprint, path) = p2mr::decode_p521_origin(origins[0].1).unwrap();
        assert_eq!(
            fingerprint,
            P521Pk::from_hd(keys.p521_master.extended().key.public_key()).fingerprint()
        );
        assert_eq!(path[..3], p2mr::p521_account_path(NetworkKind::Test, 0));

        assert!(
            p2mr::sign_p521_xpriv(&mut psbt, &wrong_master, &[0; 32])
                .unwrap()
                .is_empty()
        );
        let signed = p2mr::sign_p521_xpriv(&mut psbt, &keys.p521_master, &[3; 32]).unwrap();
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].size, expected_sig_len);
        assert!(matches!(signed[0].key, MrKey::P521(_)));
        // Already signed: skipped.
        assert!(
            p2mr::sign_p521_xpriv(&mut psbt, &keys.p521_master, &[4; 32])
                .unwrap()
                .is_empty()
        );

        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        let wit = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(wit.len(), 3);
        assert_eq!(wit.nth(0).unwrap().len(), expected_sig_len);
        // <66-byte key> OP_CHECKSIG
        assert_eq!(wit.nth(1).unwrap().len(), 68);
        // 0xc1, then the SHRINCS leaf hash and the ECC leaf hash (depth 2).
        assert_eq!(wit.nth(2).unwrap().len(), 1 + 2 * 32);

        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.signed, [true]);
        assert!(spend.shrincs_signatures.is_empty());
        assert_fee_within_one_vbyte(&psbt, fee_rate);

        // A corrupted signature is rejected as a P-521 signature failure.
        let mut tx = psbt.clone().extract_tx_unchecked_fee_rate();
        let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
        let mut items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(<[u8]>::to_vec).collect();
        items[0][10] ^= 1;
        tx.input[0].witness = items.clone().into();
        assert_eq!(
            p2mr::verify_p2mr_input(&tx, 0, &prevouts).unwrap_err(),
            VerifyError::InvalidP521Signature(0)
        );
        // A signature of the other draft's length is an encoding failure.
        items[0] = vec![1; if P521_DRAFT == 4 { 131 } else { 134 }];
        tx.input[0].witness = items.into();
        assert_eq!(
            p2mr::verify_p2mr_input(&tx, 0, &prevouts).unwrap_err(),
            VerifyError::InvalidSignature(0)
        );
    }
}

#[test]
fn single_key_signer_and_ecc_path() {
    let fee_rate = FeeRate::from_sat_per_vb(2).unwrap();
    let (mut wallet, keys) = setup();

    // sign_p521 with the derived key itself, as a hardware signer holding one key would.
    let mut psbt = build_payment(&mut wallet, fee_rate, None);
    let mut node = keys.p521_master.child(P521_HARDENED + 360).unwrap();
    for i in [P521_HARDENED + 1, P521_HARDENED, 0, 0] {
        node = node.child(i).unwrap();
    }
    let signing = p521::SigningKey::from_bytes(&node.extended().key.to_bytes()).unwrap();
    assert_eq!(
        p2mr::sign_p521(&mut psbt, &signing, &[9; 32])
            .unwrap()
            .len(),
        1
    );
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    assert!(p2mr::verify_finalized_psbt_input(&psbt, 0).is_ok());

    // The ECC leaf of the same three-leaf descriptor still works, and is the cheapest.
    let recipient = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient, Amount::from_sat(20_000))
        .fee_rate(fee_rate)
        .p2mr_ecc_spend();
    let mut psbt = builder.finish().unwrap();
    assert_eq!(
        p2mr::sign_ecc_xpriv(&mut psbt, &keys.ecc_master, &[1; 32])
            .unwrap()
            .len(),
        1
    );
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    assert!(p2mr::verify_finalized_psbt_input(&psbt, 0).is_ok());
    assert_fee_within_one_vbyte(&psbt, fee_rate);
}

// libp521 HD vectors: master from the seed 0..63, then 7', then 42 (private and watch-only).
fn check_hd_vectors(txt: &str) {
    let get = |k: &str| {
        txt.lines()
            .find_map(|l| l.strip_prefix(&format!("{k} ")))
            .map(hex)
            .unwrap()
    };
    let seed: Vec<u8> = (0u8..64).collect();
    let master = p521_hd::hd::Node::master(&seed).unwrap();
    assert_eq!(master.to_private().to_vec(), get("hd/master.private"));
    assert_eq!(
        master.neuter().to_public().to_vec(),
        get("hd/master.public")
    );
    let hard = master.child(P521_HARDENED + 7).unwrap();
    assert_eq!(hard.to_private().to_vec(), get("hd/hardened.private"));
    let normal = hard.child(42).unwrap();
    assert_eq!(normal.to_private().to_vec(), get("hd/normal.private"));
    let watch = hard.neuter().child(42).unwrap();
    assert_eq!(watch.to_public().to_vec(), get("hd/normal.public"));
}

#[test]
fn hd_vectors() {
    if P521_HD_DRAFT == 4 {
        check_hd_vectors(include_str!("data/p521/draft4/hd.txt"));
    } else {
        check_hd_vectors(include_str!("data/p521/draft6/hd.txt"));
    }
}

#[cfg(not(feature = "p521-draft4"))]
mod draft6_vectors {
    use super::*;

    #[test]
    fn schnorr_signature() {
        let rows = include_str!("data/p521/draft6/shake256.txt");
        let get = |k: &str| {
            rows.lines()
                .find_map(|l| l.strip_prefix(&format!("{k} ")))
                .map(hex)
                .unwrap()
        };
        let mut secret = [0; 66];
        secret[65] = 3;
        let key = p521::SigningKey::from_bytes(&secret).unwrap();
        assert_eq!(key.public_key().to_bytes().to_vec(), get("public"));
        let mut aux = [0; 32];
        aux[31] = 4;
        let sig = key.sign(b"libp521", &aux).unwrap();
        assert_eq!(sig.to_vec(), get("signature"));
        assert!(P521Pk::from(key.public_key()).verify(b"libp521", &sig));
    }
}

#[test]
fn single_protection_three_leaf_spends_all_three_paths() {
    use bdk_wallet::shrincs::{MemoryStateStore, ShrincsSigner, StateStore as _};

    let keys = keys();
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/6'").unwrap();
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path).unwrap());
    let ecc_account = format!(
        "[{}/360'/1'/6']{}",
        keys.ecc_master.fingerprint(&secp),
        xpub
    );
    let p521_account = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 2).unwrap();
    let (desc, change) = p2mr::wallet_descriptors_single_protection(
        &ecc_account,
        &p521_account,
        &keys.shrincs.public_key(),
    );

    let (mut wallet, _) = get_funded_wallet(&desc, &change);

    // Control blocks for depth-1 ECC spends must differ across addresses so everyday spends
    // cannot be linked via the shared SHRINCS key.
    let ecc_cb = |index| {
        let Descriptor::Mr(mr) = wallet
            .public_descriptor(KeychainKind::External)
            .at_derivation_index(index)
            .unwrap()
        else {
            panic!("expected mr() descriptor");
        };
        let ecc_leaf = mr
            .leaves()
            .into_iter()
            .find(|info| info.leaf.keys().len() == 1 && info.leaf.keys()[0].secp256k1().is_some())
            .unwrap();
        assert_eq!(ecc_leaf.depth, 1);
        ecc_leaf.control_block
    };
    assert_ne!(ecc_cb(0), ecc_cb(1));

    let recipient = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();

    // 1) Normal everyday spend: depth-1 secp256k1-only leaf.
    {
        let mut builder = wallet.build_tx();
        builder
            .add_recipient(recipient.clone(), Amount::from_sat(10_000))
            .fee_rate(fee_rate)
            .p2mr_ecc_spend();
        let mut psbt = builder.finish().unwrap();
        p2mr::sign_ecc_xpriv(&mut psbt, &keys.ecc_master, &[0x11; 32]).unwrap();
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.leaf.keys().len(), 1);
        assert!(spend.leaf.keys()[0].secp256k1().is_some());
        assert_fee_within_one_vbyte(&psbt, fee_rate);
    }

    // 2) Middle rescue spend (gmaxwell's fallback): depth-2 secp256k1 + P-521 leaf.
    {
        let mut builder = wallet.build_tx();
        builder
            .add_recipient(recipient.clone(), Amount::from_sat(10_000))
            .fee_rate(fee_rate)
            .p2mr_ecc_and_p521_spend();
        let mut psbt = builder.finish().unwrap();
        let signed = p2mr::sign_ecc_and_p521_xpriv(
            &mut psbt,
            &keys.ecc_master,
            &keys.p521_master,
            &[0x22; 32],
            &[0x33; 32],
        )
        .unwrap();
        assert_eq!(signed.len(), 2);
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert!(p2mr::is_ecc_and_p521_leaf(&spend.leaf));
        assert_eq!(spend.leaf.keys().len(), 2);
        assert_eq!(spend.signed, vec![true, true]);
        assert_fee_within_one_vbyte(&psbt, fee_rate);
    }

    // 3) Quantum emergency spend: depth-2 SHRINCS leaf.
    {
        let mut store = MemoryStateStore::new();
        store.register(&keys.shrincs.public_key()).unwrap();
        let mut shrincs_signer = ShrincsSigner::new(keys.shrincs.clone(), store);
        let sig_size = shrincs_signer.max_next_signature_size(1).unwrap();
        let mut builder = wallet.build_tx();
        builder
            .add_recipient(recipient, Amount::from_sat(10_000))
            .fee_rate(fee_rate)
            .shrincs_signature_size(sig_size);
        let mut psbt = builder.finish().unwrap();
        p2mr::sign_shrincs(&mut psbt, &mut shrincs_signer).unwrap();
        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.leaf.keys().len(), 1);
        assert!(spend.leaf.keys()[0].shrincs().is_some());
        assert_eq!(spend.shrincs_signatures.len(), 1);
    }
}

#[cfg(feature = "p521-draft4")]
mod draft4_vectors {
    use bdk_wallet::bitcoin::consensus::deserialize;
    use bdk_wallet::bitcoin::{Transaction, TxOut, Witness};
    use bdk_wallet::serde_json::{self, Value};

    use super::*;

    #[test]
    fn bip_p521_schnorr() {
        let csv = include_str!("data/p521/draft4/bip-p521-schnorr-test-vectors.csv");
        let mut count = 0;
        for line in csv.lines().skip(1) {
            let f: Vec<&str> = line.split(',').collect();
            let (sk, pk, aux, msg, sig, result) = (f[1], f[2], f[3], f[4], f[5], f[6]);
            let msg = hex(msg);
            if !sk.is_empty() {
                let key = p521::SigningKey::from_bytes(&hex(sk).try_into().unwrap()).unwrap();
                assert_eq!(key.public_key().to_bytes().to_vec(), hex(pk), "{line}");
                let signed = key.sign(&msg, &hex(aux).try_into().unwrap()).unwrap();
                assert_eq!(signed.to_vec(), hex(sig), "{line}");
            }
            let verified =
                P521Pk::from_slice(&hex(pk)).is_some_and(|pk| pk.verify(&msg, &hex(sig)));
            assert_eq!(verified, result == "TRUE", "{line}");
            count += 1;
        }
        assert_eq!(count, 19);
    }

    #[test]
    fn reference_implementation_script_assets() {
        let entries: Value =
            serde_json::from_str(include_str!("data/p521/draft4/pq_script_assets_p521.json"))
                .unwrap();
        let entries = entries.as_array().unwrap();
        assert_eq!(entries.len(), 5);
        for e in entries {
            let comment = e["comment"].as_str().unwrap();
            let mut tx: Transaction = deserialize(&hex(e["tx"].as_str().unwrap())).unwrap();
            let prevouts: Vec<TxOut> = e["prevouts"]
                .as_array()
                .unwrap()
                .iter()
                .map(|p| deserialize(&hex(p.as_str().unwrap())).unwrap())
                .collect();
            let index = e["index"].as_u64().unwrap() as usize;
            for (case, valid) in [("success", true), ("failure", false)] {
                let Some(case) = e.get(case) else { continue };
                let items: Vec<Vec<u8>> = case["witness"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|w| hex(w.as_str().unwrap()))
                    .collect();
                tx.input[index].witness = Witness::from_slice(&items);
                let result = p2mr::verify_p2mr_input(&tx, index, &prevouts);
                assert_eq!(result.is_ok(), valid, "{comment}: {result:?}");
            }
        }
    }
}
