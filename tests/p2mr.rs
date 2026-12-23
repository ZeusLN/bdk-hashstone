//! End-to-end PSBT spend tests for hashcover Pay-to-Merkle-Root outputs.

use bdk_wallet::bitcoin::hashes::Hash as _;
use bdk_wallet::bitcoin::secp256k1::{Keypair, Secp256k1};
use bdk_wallet::bitcoin::sighash::Prevouts;
use bdk_wallet::bitcoin::taproot::{LeafVersion, TapLeafHash};
use bdk_wallet::bitcoin::{
    Amount, FeeRate, OutPoint, Psbt, Script, ScriptBuf, TapSighashType, Transaction, TxIn, TxOut,
    Witness, WitnessProgram, WitnessVersion, absolute, transaction,
};
use bdk_wallet::p2mr::{self, MrKey, VerifyError};
use bdk_wallet::shrincs::{
    self, MemoryStateStore, ShrincsSigner, SignatureKind, StateStore, Structure,
};
use bdk_wallet::test_utils::get_funded_wallet_single;
use bdk_wallet::{KeychainKind, Wallet};

fn test_keys(tag: u8) -> (Keypair, shrincs::SecretKey) {
    let ecc_secret: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ tag ^ 0x80);
    let shrincs_seed: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ tag);
    let ecc = Keypair::from_seckey_slice(&Secp256k1::new(), &ecc_secret).unwrap();
    let (shrincs_sk, _) = shrincs::scheme::keygen(&shrincs_seed, Structure::unbalanced(1)).unwrap();
    (ecc, shrincs_sk)
}

fn setup_wallet(tag: u8) -> (Wallet, Keypair, shrincs::SecretKey) {
    let (ecc, shrincs_sk) = test_keys(tag);
    let desc = p2mr::wallet_descriptor(&ecc.x_only_public_key().0, &shrincs_sk.public_key());
    let (wallet, _) = get_funded_wallet_single(&desc);
    (wallet, ecc, shrincs_sk)
}

fn build_payment(
    wallet: &mut Wallet,
    fee_rate: FeeRate,
    ecc_spend: bool,
    sighash: Option<TapSighashType>,
) -> Psbt {
    let recipient = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(recipient, Amount::from_sat(20_000))
        .fee_rate(fee_rate);
    if ecc_spend {
        builder.p2mr_ecc_spend();
    }
    let mut psbt = builder.finish().unwrap();
    if let Some(ty) = sighash {
        psbt.inputs[0].sighash_type = Some(ty.into());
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

fn finalized_tx_and_prevouts(psbt: &Psbt) -> (Transaction, Vec<TxOut>) {
    let prevouts = vec![psbt.inputs[0].witness_utxo.clone().unwrap()];
    let mut tx = psbt.unsigned_tx.clone();
    tx.input[0].witness = psbt.inputs[0].final_script_witness.clone().unwrap();
    (tx, prevouts)
}

#[test]
fn ecc_leaf_psbt_spends_default_and_all() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let (mut wallet, ecc, _) = setup_wallet(1);
    let a0 = wallet.peek_address(KeychainKind::External, 0);
    assert!(a0.address.to_string().starts_with("bcrt1z"));
    assert_eq!(
        a0.address,
        wallet.peek_address(KeychainKind::External, 1).address
    );

    let (wrong_ecc, _) = test_keys(99);
    for (sighash, expected_sig_len) in [(None, 64usize), (Some(TapSighashType::All), 65)] {
        let mut psbt = build_payment(&mut wallet, fee_rate, true, sighash);
        assert!(
            p2mr::sign_ecc(&mut psbt, &wrong_ecc, &[0; 32])
                .unwrap()
                .is_empty()
        );

        let signed = p2mr::sign_ecc(&mut psbt, &ecc, &[7; 32]).unwrap();
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].size, expected_sig_len);
        assert!(signed[0].shrincs.is_none());
        // Already-signed key is skipped on re-signing.
        assert!(
            p2mr::sign_ecc(&mut psbt, &ecc, &[8; 32])
                .unwrap()
                .is_empty()
        );

        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        assert!(psbt.inputs[0].proprietary.is_empty());
        let wit = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(wit.len(), 3);
        assert_eq!(wit.nth(0).unwrap().len(), expected_sig_len);
        assert_eq!(wit.nth(2).unwrap()[0], p2mr::P2MR_CONTROL_BYTE);
        if expected_sig_len == 65 {
            assert_eq!(wit.nth(0).unwrap()[64], TapSighashType::All as u8);
        }

        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.signed, [true]);
        assert!(spend.shrincs_signatures.is_empty());
        assert_fee_within_one_vbyte(&psbt, fee_rate);
    }
}

#[test]
fn shrincs_leaf_psbt_spends_default_and_all() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let (mut wallet, _, shrincs_sk) = setup_wallet(2);
    let (_, wrong_sk) = test_keys(98);

    for (sighash, expected_sig_len) in [
        (None, shrincs::STATELESS_SIGNATURE_SIZE),
        (
            Some(TapSighashType::All),
            shrincs::STATELESS_SIGNATURE_SIZE + 1,
        ),
    ] {
        let mut psbt = build_payment(&mut wallet, fee_rate, false, sighash);
        let mut wrong_signer = ShrincsSigner::stateless(wrong_sk.clone());
        assert!(
            p2mr::sign_shrincs(&mut psbt, &mut wrong_signer)
                .unwrap()
                .is_empty()
        );

        let mut signer = ShrincsSigner::stateless(shrincs_sk.clone());
        let signed = p2mr::sign_shrincs(&mut psbt, &mut signer).unwrap();
        assert_eq!(signed.len(), 1);
        assert_eq!(signed[0].size, expected_sig_len);
        assert_eq!(signed[0].shrincs, Some(SignatureKind::Stateless));
        // Already-signed key is skipped on re-signing.
        assert!(
            p2mr::sign_shrincs(&mut psbt, &mut signer)
                .unwrap()
                .is_empty()
        );

        assert!(wallet.finalize_psbt(&mut psbt).unwrap());
        assert!(psbt.inputs[0].proprietary.is_empty());
        let wit = psbt.inputs[0].final_script_witness.as_ref().unwrap();
        assert_eq!(wit.len(), 3);
        assert_eq!(wit.nth(0).unwrap().len(), expected_sig_len);
        assert_eq!(wit.nth(2).unwrap()[0], p2mr::P2MR_CONTROL_BYTE);
        if expected_sig_len == shrincs::STATELESS_SIGNATURE_SIZE + 1 {
            assert_eq!(
                wit.nth(0).unwrap()[shrincs::STATELESS_SIGNATURE_SIZE],
                TapSighashType::All as u8
            );
        }

        let spend = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
        assert_eq!(spend.signed, [true]);
        assert_eq!(
            spend.shrincs_signatures,
            [(shrincs_sk.public_key(), SignatureKind::Stateless)]
        );
        assert_fee_within_one_vbyte(&psbt, fee_rate);
    }
}

#[test]
fn invalid_p2mr_spends_return_expected_errors() {
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let (mut wallet, ecc, shrincs_sk) = setup_wallet(3);

    // Finalized ECC spend.
    let mut ecc_psbt = build_payment(&mut wallet, fee_rate, true, None);
    p2mr::sign_ecc(&mut ecc_psbt, &ecc, &[1; 32]).unwrap();
    assert!(wallet.finalize_psbt(&mut ecc_psbt).unwrap());
    let (ecc_tx, ecc_prevouts) = finalized_tx_and_prevouts(&ecc_psbt);

    // Finalized stateless SHRINCS spend.
    let mut shrincs_psbt = build_payment(&mut wallet, fee_rate, false, None);
    let mut signer = ShrincsSigner::stateless(shrincs_sk.clone());
    p2mr::sign_shrincs(&mut shrincs_psbt, &mut signer).unwrap();
    assert!(wallet.finalize_psbt(&mut shrincs_psbt).unwrap());
    let (shrincs_tx, shrincs_prevouts) = finalized_tx_and_prevouts(&shrincs_psbt);

    let check_mutated =
        |base: &Transaction, prevouts: &[TxOut], edit: &dyn Fn(&mut Vec<Vec<u8>>)| {
            let mut tx = base.clone();
            let mut items = tx.input[0].witness.to_vec();
            edit(&mut items);
            tx.input[0].witness = Witness::from_slice(&items);
            p2mr::verify_p2mr_input(&tx, 0, prevouts)
        };

    // ECC signature with a byte changed.
    assert_eq!(
        check_mutated(&ecc_tx, &ecc_prevouts, &|w| w[0][0] ^= 1),
        Err(VerifyError::InvalidSecp256k1Signature(0))
    );
    // Explicit sighash byte 0x00 (ECC and SHRINCS).
    assert_eq!(
        check_mutated(&ecc_tx, &ecc_prevouts, &|w| w[0].push(0x00)),
        Err(VerifyError::InvalidSignature(0))
    );
    assert_eq!(
        check_mutated(&shrincs_tx, &shrincs_prevouts, &|w| w[0].push(0x00)),
        Err(VerifyError::InvalidSignature(0))
    );
    // Control block with its lowest bit cleared.
    assert_eq!(
        check_mutated(&ecc_tx, &ecc_prevouts, &|w| w[2][0] &= !1),
        Err(VerifyError::InvalidCommitment)
    );
    // Witness item of 6001 bytes exceeds the 6000-byte 0xc2 stack element limit.
    assert_eq!(
        check_mutated(&ecc_tx, &ecc_prevouts, &|w| w[0] = vec![0u8; 6001]),
        Err(VerifyError::StackElementTooLarge(6001))
    );

    // SHRINCS signature with a byte changed.
    assert_eq!(
        check_mutated(&shrincs_tx, &shrincs_prevouts, &|w| w[0][10] ^= 1),
        Err(VerifyError::InvalidShrincsSignature(0))
    );

    // SHRINCS signature made with key_version 0x00.
    let shrincs_items = shrincs_tx.input[0].witness.to_vec();
    let leaf_ver_c2 = LeafVersion::from_consensus(p2mr::P2MR_LEAF_VERSION).unwrap();
    let shrincs_leaf_hash =
        TapLeafHash::from_script(Script::from_bytes(&shrincs_items[1]), leaf_ver_c2);
    let msg_kv0 = p2mr::p2mr_sighash(
        &shrincs_tx,
        0,
        &Prevouts::All(&shrincs_prevouts),
        shrincs_leaf_hash,
        &MrKey::Ecc(ecc.x_only_public_key().0),
        TapSighashType::Default,
    )
    .unwrap();
    let bad_kv0 = shrincs::scheme::sign(
        msg_kv0.as_byte_array(),
        b"bitcoin/tapscript",
        &shrincs_sk,
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        check_mutated(&shrincs_tx, &shrincs_prevouts, &|w| w[0] = bad_kv0.clone()),
        Err(VerifyError::InvalidShrincsSignature(0))
    );

    // SHRINCS signature made with an empty context.
    let msg_kv3 = p2mr::p2mr_sighash(
        &shrincs_tx,
        0,
        &Prevouts::All(&shrincs_prevouts),
        shrincs_leaf_hash,
        &MrKey::Shrincs(p2mr::ShrincsPk::from_bytes(
            shrincs_sk.public_key().to_bytes(),
        )),
        TapSighashType::Default,
    )
    .unwrap();
    let bad_ctx =
        shrincs::scheme::sign(msg_kv3.as_byte_array(), b"", &shrincs_sk, None, None).unwrap();
    assert_eq!(
        check_mutated(&shrincs_tx, &shrincs_prevouts, &|w| w[0] = bad_ctx.clone()),
        Err(VerifyError::InvalidShrincsSignature(0))
    );

    // Leaf script `<48-byte key> OP_RETURN_210` (legacy OP_CHECKSHRINCS 0xd2) committed in 0xc2.
    let mut bad_script = ScriptBuf::new();
    bad_script.push_slice(shrincs_sk.public_key().as_bytes());
    bad_script.push_opcode(bdk_wallet::bitcoin::opcodes::all::OP_RETURN_210);
    let bad_leaf_hash = TapLeafHash::from_script(&bad_script, leaf_ver_c2);
    let bad_prevout = TxOut {
        value: Amount::from_sat(50_000),
        script_pubkey: ScriptBuf::new_witness_program(
            &WitnessProgram::new(WitnessVersion::V2, bad_leaf_hash.as_byte_array()).unwrap(),
        ),
    };
    let mut bad_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(40_000),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    bad_tx.input[0].witness = Witness::from_slice(&[
        vec![0u8; shrincs::STATELESS_SIGNATURE_SIZE],
        bad_script.into_bytes(),
        vec![p2mr::P2MR_CONTROL_BYTE],
    ]);
    assert_eq!(
        p2mr::verify_p2mr_input(&bad_tx, 0, &[bad_prevout]),
        Err(VerifyError::UnsupportedScript)
    );
}

#[test]
fn highest_used_counter_ignores_non_stateful_and_includes_conflicts() {
    let s = Structure::unbalanced(4);
    let init = |tag: u8| {
        let ecc_sec: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ tag ^ 0x80);
        let sh_seed: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ tag);
        let ecc = Keypair::from_seckey_slice(&Secp256k1::new(), &ecc_sec).unwrap();
        let (sk, pk) = shrincs::scheme::keygen(&sh_seed, s).unwrap();
        let desc = p2mr::wallet_descriptor(&ecc.x_only_public_key().0, &pk);
        (get_funded_wallet_single(&desc).0, ecc, sk, pk)
    };
    let rate = FeeRate::from_sat_per_vb(2).unwrap();
    let foreign = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let spend = |w: &mut Wallet, to: &Script, sat, sz, ty: Option<TapSighashType>, sig: &mut _| {
        let mut b = w.build_tx();
        b.add_recipient(to.to_owned(), Amount::from_sat(sat))
            .fee_rate(rate);
        if let Some(sz) = sz {
            b.shrincs_signature_size(sz);
        }
        let mut psbt = b.finish().unwrap();
        psbt.inputs[0].sighash_type = ty.map(Into::into);
        p2mr::sign_shrincs(&mut psbt, sig).unwrap();
        assert!(w.finalize_psbt(&mut psbt).unwrap());
        psbt.extract_tx_unchecked_fee_rate()
    };

    let (mut w, ecc, sk, pk) = init(10);
    let mut ecc_psbt = build_payment(&mut w, rate, true, None);
    p2mr::sign_ecc(&mut ecc_psbt, &ecc, &[1; 32]).unwrap();
    assert!(w.finalize_psbt(&mut ecc_psbt).unwrap());
    let ecc_tx = ecc_psbt.extract_tx_unchecked_fee_rate();
    let mut sl = ShrincsSigner::stateless(sk.clone());
    let sl_tx = spend(&mut w, &foreign, 20_000, None, None, &mut sl);

    let mut store = MemoryStateStore::new();
    store.register(&pk).unwrap();
    let mut signer = ShrincsSigner::new(sk, store);
    let sf: Vec<Transaction> = [(0, None), (1, None), (2, Some(TapSighashType::All))]
        .into_iter()
        .map(|(i, ty)| {
            let sz = Some(signer.max_next_signature_size(1).unwrap());
            spend(&mut w, &foreign, 20_001 + i, sz, ty, &mut signer)
        })
        .collect();

    w.apply_unconfirmed_txs([(ecc_tx.clone(), 1), (sl_tx.clone(), 2)]);
    assert_eq!(p2mr::highest_used_counter(&w, &pk, s), None);

    let (mut ow, _, osk, opk) = init(11);
    let mut os = MemoryStateStore::new();
    os.resume(&opk, s, 3).unwrap();
    let mut osig = ShrincsSigner::new(osk, os);
    let osz = Some(osig.max_next_signature_size(1).unwrap());
    let spk = w.peek_address(KeychainKind::External, 0).script_pubkey();
    let otx = spend(&mut ow, &spk, 20_000, osz, None, &mut osig);

    w.apply_unconfirmed_txs([
        (sf[2].clone(), 3),
        (sf[1].clone(), 4),
        (sf[0].clone(), 5),
        (otx, 6),
    ]);
    assert_eq!(w.tx_graph().full_txs().count(), 8);
    assert_eq!(p2mr::highest_used_counter(&w, &pk, s), Some(2));
    // `otx` spends `ow`'s output, not `w`'s own output.
    assert_eq!(p2mr::highest_used_counter(&w, &opk, s), None);
}

#[test]
fn highest_used_counter_ignores_fake_signature_spending_foreign_output() {
    let s = Structure::unbalanced(4);
    let ecc_sec: [u8; 32] = core::array::from_fn(|i| (i as u8).wrapping_mul(29) ^ 0x8c);
    let sh_seed: [u8; 48] = core::array::from_fn(|i| (i as u8).wrapping_mul(17) ^ 0x0c);
    let ecc = Keypair::from_seckey_slice(&Secp256k1::new(), &ecc_sec).unwrap();
    let (_, pk) = shrincs::scheme::keygen(&sh_seed, s).unwrap();
    let desc = p2mr::wallet_descriptor(&ecc.x_only_public_key().0, &pk);
    let (mut w, _) = get_funded_wallet_single(&desc);

    let foreign_outpoint =
        OutPoint::new(bdk_wallet::bitcoin::Txid::from_byte_array([0xabu8; 32]), 0);
    let foreign_spk = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    w.insert_txout(
        foreign_outpoint,
        TxOut {
            value: Amount::from_sat(50_000),
            script_pubkey: foreign_spk,
        },
    );

    let last_ctr = s.capacity().unwrap() - 1;
    let (leaf_index, leaf_height) = s.leaf_position(last_ctr).unwrap();
    let leaf_depth = shrincs::scheme::FXMSS_HEIGHT - leaf_height;
    let index_size = usize::from(leaf_depth.min(64)).div_ceil(8);
    let mut fake_sig = vec![0u8; s.signature_size(Some(last_ctr))];
    fake_sig[0] = leaf_height;
    fake_sig[1 + 16..1 + 16 + index_size]
        .copy_from_slice(&leaf_index.to_be_bytes()[8 - index_size..]);
    assert_eq!(
        shrincs::counter_of(s, shrincs::scheme::signature_kind(&fake_sig).unwrap()),
        Some(last_ctr)
    );

    let leaf_script =
        p2mr::MrLeaf::single(MrKey::Shrincs(p2mr::ShrincsPk::from_bytes(pk.to_bytes()))).encode();
    let pay_tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: foreign_outpoint,
            witness: Witness::from_slice(&[
                fake_sig,
                leaf_script.into_bytes(),
                vec![p2mr::P2MR_CONTROL_BYTE],
            ]),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(30_000),
            script_pubkey: w.peek_address(KeychainKind::External, 0).script_pubkey(),
        }],
    };
    let pay_txid = pay_tx.compute_txid();
    w.apply_unconfirmed_txs([(pay_tx, 10)]);
    assert!(w.tx_graph().get_tx(pay_txid).is_some());

    assert!(w.tx_graph().get_txout(foreign_outpoint).is_some());
    assert!(w.spk_index().txout(foreign_outpoint).is_none());
    assert_eq!(p2mr::highest_used_counter(&w, &pk, s), None);
}

#[test]
fn highest_used_counter_follows_address_discovery() {
    use bdk_wallet::KeychainKind::External;
    use bdk_wallet::bitcoin::{
        Network, Txid,
        bip32::{Xpriv, Xpub},
    };
    use bdk_wallet::chain::keychain_txout::DEFAULT_LOOKAHEAD;

    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Regtest, &[42; 32]).unwrap();
    let account = Xpub::from_priv(&secp, &master).to_string();
    let structure = Structure::unbalanced(4);
    let (sk, pk) = shrincs::scheme::keygen(&[7; 48], structure).unwrap();
    let (receive, change) = p2mr::wallet_descriptors(&account, &pk);
    let create_wallet = || {
        Wallet::create(receive.clone(), change.clone())
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .unwrap()
    };
    let mut signing = create_wallet();
    let high = DEFAULT_LOOKAHEAD;
    let _ = signing.reveal_addresses_to(External, high);
    let funding = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([42; 32]), 0),
            ..Default::default()
        }],
        output: [high, 0]
            .into_iter()
            .map(|index| TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: signing.peek_address(External, index).script_pubkey(),
            })
            .collect(),
    };
    signing.apply_unconfirmed_txs([(funding.clone(), 1)]);
    let outpoint = OutPoint::new(funding.compute_txid(), 0);
    let recipient = signing.peek_address(External, 0).script_pubkey();
    let mut store = MemoryStateStore::new();
    store.resume(&pk, structure, 3).unwrap();
    let mut signer = ShrincsSigner::new(sk, store);
    let mut builder = signing.build_tx();
    builder
        .add_utxo(outpoint)
        .unwrap()
        .manually_selected_only()
        .fee_absolute(Amount::from_sat(1000))
        .drain_to(recipient);
    let mut psbt = builder.finish().unwrap();
    p2mr::sign_shrincs(&mut psbt, &mut signer).unwrap();
    assert!(signing.finalize_psbt(&mut psbt).unwrap());
    let valid = p2mr::verify_finalized_psbt_input(&psbt, 0).unwrap();
    assert_eq!(
        shrincs::counter_of(structure, valid.shrincs_signatures[0].1),
        Some(3)
    );
    let spend = psbt.extract_tx().unwrap();
    assert_eq!(spend.input[0].previous_output, outpoint);

    // Output 0 is just beyond the initial lookahead. Output 1 extends it, so the
    // wallet now recognizes both scripts, even if it only indexed the second outpoint.
    let mut observer = create_wallet();
    assert!(!observer.is_mine(funding.output[0].script_pubkey.clone()));
    observer.apply_unconfirmed_txs([(funding, 1), (spend.clone(), 2)]);
    let prevout = observer.tx_graph().get_txout(outpoint).unwrap();
    assert!(observer.is_mine(prevout.script_pubkey.clone()));
    assert!(observer.tx_graph().get_tx(spend.compute_txid()).is_some());
    let live = p2mr::highest_used_counter(&observer, &pk, structure);
    let reloaded = Wallet::load()
        .load_wallet_no_persist(observer.take_staged().unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(
        p2mr::highest_used_counter(&reloaded, &pk, structure),
        Some(3)
    );
    assert_eq!(live, Some(3));
}

#[test]
fn multi_address_wallet_rotates_addresses_and_signs_with_xpriv() {
    use core::str::FromStr;
    use std::collections::BTreeSet;

    use bdk_wallet::bitcoin::Network;
    use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};

    let secp = Secp256k1::new();
    let master = Xpriv::new_master(Network::Regtest, &[0x42u8; 32]).unwrap();
    let fp = master.fingerprint(&secp);
    let acct_path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let acct_xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &acct_path).unwrap());
    let account = format!("[{}/360'/1'/0']{}", fp, acct_xpub);

    let shrincs_seed = shrincs::seed_from_xprv(
        &secp,
        &master,
        &DerivationPath::from_str("m/360'/1'/1'").unwrap(),
    )
    .unwrap();
    let structure = Structure::unbalanced(4);
    let (shrincs_sk, shrincs_pk) = shrincs::scheme::keygen(&shrincs_seed, structure).unwrap();

    let (receive, change) = p2mr::wallet_descriptors(&account, &shrincs_pk);
    let mut wallet = Wallet::create(receive, change)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap();

    let addrs: Vec<_> = (0..5)
        .map(|i| {
            let info = wallet.reveal_next_address(KeychainKind::External);
            assert_eq!(info.index, i);
            assert!(info.address.to_string().starts_with("bcrt1z"));
            info
        })
        .collect();
    let receive_spks: BTreeSet<ScriptBuf> = addrs.iter().map(|a| a.script_pubkey()).collect();
    assert_eq!(receive_spks.len(), 5);

    let make_fund_tx = |lock_time: u32, spk: ScriptBuf, sat: u64| Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::from_consensus(lock_time),
        input: vec![TxIn {
            previous_output: OutPoint::new(
                bdk_wallet::bitcoin::Txid::from_byte_array([lock_time as u8; 32]),
                0,
            ),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(sat),
            script_pubkey: spk,
        }],
    };
    wallet.apply_unconfirmed_txs([
        (make_fund_tx(1, addrs[0].script_pubkey(), 50_000), 1),
        (make_fund_tx(2, addrs[2].script_pubkey(), 60_000), 2),
    ]);
    assert_eq!(wallet.balance().total(), Amount::from_sat(110_000));

    let foreign = ScriptBuf::from_hex("0014c692ecf13534982a9a2834565cbd37add8027140").unwrap();
    let fee_rate = FeeRate::from_sat_per_vb(5).unwrap();
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(foreign.clone(), Amount::from_sat(90_000))
        .p2mr_ecc_spend()
        .fee_rate(fee_rate);
    let mut psbt = builder.finish().unwrap();
    assert_eq!(psbt.inputs.len(), 2);

    let wrong_master = Xpriv::new_master(Network::Regtest, &[0x99u8; 32]).unwrap();
    assert!(
        p2mr::sign_ecc_xpriv(&mut psbt, &wrong_master, &[0; 32])
            .unwrap()
            .is_empty()
    );
    let signed = p2mr::sign_ecc_xpriv(&mut psbt, &master, &[7; 32]).unwrap();
    assert_eq!(signed.len(), 2);
    assert_ne!(signed[0].key, signed[1].key);
    assert!(
        p2mr::sign_ecc_xpriv(&mut psbt, &master, &[8; 32])
            .unwrap()
            .is_empty()
    );
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    assert!(p2mr::verify_finalized_psbt_input(&psbt, 0).is_ok());
    assert!(p2mr::verify_finalized_psbt_input(&psbt, 1).is_ok());
    assert_fee_within_one_vbyte(&psbt, fee_rate);

    let ecc_tx = psbt.extract_tx_unchecked_fee_rate();
    let change_out = ecc_tx
        .output
        .iter()
        .find(|o| o.script_pubkey != foreign)
        .expect("change output");
    assert!(wallet.is_mine(change_out.script_pubkey.clone()));
    assert!(!receive_spks.contains(&change_out.script_pubkey));
    assert_eq!(
        change_out.script_pubkey,
        wallet
            .peek_address(KeychainKind::Internal, 0)
            .script_pubkey()
    );
    wallet.apply_unconfirmed_txs([(ecc_tx, 3)]);

    let mut store = MemoryStateStore::new();
    store.register(&shrincs_pk).unwrap();
    let mut signer = ShrincsSigner::new(shrincs_sk, store);
    let max_sig_len = signer.max_next_signature_size(1).unwrap();
    let mut sh_builder = wallet.build_tx();
    sh_builder
        .add_recipient(foreign, Amount::from_sat(5_000))
        .shrincs_signature_size(max_sig_len)
        .fee_rate(fee_rate);
    let mut sh_psbt = sh_builder.finish().unwrap();
    assert_eq!(sh_psbt.inputs.len(), 1);
    let sh_signed = p2mr::sign_shrincs(&mut sh_psbt, &mut signer).unwrap();
    assert_eq!(sh_signed.len(), 1);
    assert!(matches!(
        sh_signed[0].shrincs,
        Some(SignatureKind::Stateful { .. })
    ));
    assert!(wallet.finalize_psbt(&mut sh_psbt).unwrap());
    assert!(p2mr::verify_finalized_psbt_input(&sh_psbt, 0).is_ok());
    assert_fee_within_one_vbyte(&sh_psbt, fee_rate);

    wallet.apply_unconfirmed_txs([(sh_psbt.extract_tx_unchecked_fee_rate(), 4)]);
    assert_eq!(
        p2mr::highest_used_counter(&wallet, &shrincs_pk, structure),
        Some(0)
    );
}

#[test]
fn wallet_accepts_two_ecc_keys_in_one_multi_mr_leaf() {
    use bdk_wallet::bitcoin::Network;

    let desc = "mr(multi_mr(2,79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5))";
    assert!(
        Wallet::create_single(desc)
            .network(Network::Regtest)
            .create_wallet_no_persist()
            .is_ok()
    );
}
