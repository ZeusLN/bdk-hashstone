//! Shared synthetic keys and spending helpers for the two P-521 regtest backends.
use std::str::FromStr;

use bdk_wallet::Wallet;
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, NetworkKind, Psbt, Transaction};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::p2mr;
use bdk_wallet::shrincs::{self, ShrincsSigner, Structure};

const SEED: [u8; 64] = [0x42; 64];

pub(super) struct Keys {
    pub(super) ecc_master: Xpriv,
    pub(super) p521_master: p2mr::p521_hd::hd::Node<p2mr::p521_hd::SigningKey>,
    pub(super) shrincs: shrincs::SecretKey,
}

pub(super) fn keys() -> Keys {
    let secp = Secp256k1::new();
    let ecc_master = Xpriv::new_master(Network::Regtest, &SEED).unwrap();
    let seed = shrincs::seed_from_xprv(
        &secp,
        &ecc_master,
        &DerivationPath::from_str("m/360'/1'/1'").unwrap(),
    )
    .unwrap();
    let (shrincs, _) = shrincs::scheme::keygen(&seed, Structure::unbalanced(1)).unwrap();
    Keys {
        ecc_master,
        p521_master: p2mr::p521_master(&SEED).unwrap(),
        shrincs,
    }
}

pub(super) fn accounts(keys: &Keys) -> (String, String) {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path).unwrap());
    let ecc = format!("[{}/360'/1'/0']{xpub}", keys.ecc_master.fingerprint(&secp));
    let p521 = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 0).unwrap();
    (ecc, p521)
}

pub(super) fn wallet(keys: &Keys) -> Wallet {
    let (ecc, p521) = accounts(keys);
    let (desc, change) = p2mr::wallet_descriptors_p521(&ecc, &p521, &keys.shrincs.public_key());
    Wallet::create(desc, change)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap()
}

pub(super) fn spend(
    wallet: &mut Wallet,
    keys: &Keys,
    path: &str,
    to: &Address,
    amount: Amount,
) -> Psbt {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(to.script_pubkey(), amount)
        .fee_rate(FeeRate::from_sat_per_vb(2).unwrap());
    match path {
        "ecc" => {
            builder.p2mr_ecc_spend();
        }
        "p521" => {
            builder.p2mr_p521_spend();
        }
        _ => {}
    }
    let mut psbt = builder.finish().unwrap();
    let signed = match path {
        "ecc" => p2mr::sign_ecc_xpriv(&mut psbt, &keys.ecc_master, &[1; 32]).unwrap(),
        "p521" => p2mr::sign_p521_xpriv(&mut psbt, &keys.p521_master, &[2; 32]).unwrap(),
        _ => {
            let mut signer = ShrincsSigner::stateless(keys.shrincs.clone());
            p2mr::sign_shrincs(&mut psbt, &mut signer).unwrap()
        }
    };
    assert_eq!(
        signed.len(),
        psbt.inputs.len(),
        "{path}: one signature per input"
    );
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    for i in 0..psbt.inputs.len() {
        p2mr::verify_finalized_psbt_input(&psbt, i).unwrap();
    }
    psbt
}

pub(super) fn confirmed_height(wallet: &Wallet, tx: &Transaction) -> Option<u32> {
    match wallet.get_tx(tx.compute_txid())?.chain_position {
        ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
        ChainPosition::Unconfirmed { .. } => None,
    }
}
