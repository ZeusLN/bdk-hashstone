//! Live Hashstone spends on SHRINCSnet (<https://shrincsnet.com>), the post-quantum signet.
//!
//! SHRINCSnet enforces P2MR and HashCover (`OP_CHECKSHRINCS`), not bip-p521-tapscript. The test
//! checks what a Hashstone wallet can and cannot do there, with the wallet of
//! `examples/shrincsnet.rs`:
//!
//! * a spend through the ECC leaf and one through the SHRINCS leaf are accepted;
//! * a spend through the P-521 leaf is refused as non-standard (`bad-witness-nonstandard`): to
//!   SHRINCSnet a 66-byte key is an unknown key type.
//!
//! Every spend pays back to the wallet. Fund it first:
//!
//! ```sh
//! cargo run --example shrincsnet --features rusqlite -- address   # then use the faucet link
//! SHRINCSNET_SEED_FILE=shrincsnet-wallet/seed.hex \
//!     cargo test --test p2mr_shrincsnet -- --ignored --nocapture --test-threads=1
//! ```
//!
//! `P2MR_ELECTRUM_URL` overrides the Electrum server (default
//! `ssl://electrs.shrincsnet.com:50002`). Draft 6 (default) and draft 4 builds both work: the
//! P-521 spend is refused before any P-521 verification.

#![allow(clippy::print_stdout)]

use std::str::FromStr;

use bdk_electrum::{BdkElectrumClient, electrum_client};
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Amount, FeeRate, Network, NetworkKind, Transaction};
use bdk_wallet::p2mr;
use bdk_wallet::shrincs::{self, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, Wallet};

struct Keys {
    ecc_master: Xpriv,
    p521_master: p2mr::p521_hd::hd::Node<p2mr::p521_hd::SigningKey>,
    shrincs: shrincs::SecretKey,
}

// The keys of examples/shrincsnet.rs.
fn keys() -> Keys {
    let path = std::env::var("SHRINCSNET_SEED_FILE")
        .unwrap_or_else(|_| "shrincsnet-wallet/seed.hex".to_owned());
    let hex = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("{path}: {e}; run the shrincsnet example first"));
    let hex = hex.trim();
    let seed: [u8; 64] = (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    let secp = Secp256k1::new();
    let ecc_master = Xpriv::new_master(Network::Signet, &seed).unwrap();
    let shrincs_seed = shrincs::seed_from_xprv(
        &secp,
        &ecc_master,
        &DerivationPath::from_str("m/360'/1'/1'").unwrap(),
    )
    .unwrap();
    let (shrincs, _) = shrincs::scheme::keygen(&shrincs_seed, Structure::unbalanced(1)).unwrap();
    Keys {
        ecc_master,
        p521_master: p2mr::p521_master(&seed).unwrap(),
        shrincs,
    }
}

fn wallet(keys: &Keys) -> Wallet {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path).unwrap());
    let ecc = format!("[{}/360'/1'/0']{xpub}", keys.ecc_master.fingerprint(&secp));
    let p521 = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 0).unwrap();
    let (desc, change) = p2mr::wallet_descriptors_p521(&ecc, &p521, &keys.shrincs.public_key());
    Wallet::create(desc, change)
        .network(Network::Signet)
        .create_wallet_no_persist()
        .unwrap()
}

fn signed_self_payment(wallet: &mut Wallet, keys: &Keys, path: &str) -> Transaction {
    let to = wallet.next_unused_address(KeychainKind::External).address;
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(to.script_pubkey(), Amount::from_sat(100_000))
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
        "ecc" => p2mr::sign_ecc_xpriv(&mut psbt, &keys.ecc_master, &rand::random()).unwrap(),
        "p521" => p2mr::sign_p521_xpriv(&mut psbt, &keys.p521_master, &rand::random()).unwrap(),
        _ => {
            let mut signer = ShrincsSigner::stateless(keys.shrincs.clone());
            p2mr::sign_shrincs(&mut psbt, &mut signer).unwrap()
        }
    };
    assert_eq!(signed.len(), psbt.inputs.len());
    assert!(wallet.finalize_psbt(&mut psbt).unwrap());
    for i in 0..psbt.inputs.len() {
        p2mr::verify_finalized_psbt_input(&psbt, i).unwrap();
    }
    psbt.extract_tx().unwrap()
}

#[test]
#[ignore = "spends from a funded wallet on SHRINCSnet, see module docs"]
fn hashstone_paths_on_shrincsnet() {
    let keys = keys();
    let mut wallet = wallet(&keys);
    let url = std::env::var("P2MR_ELECTRUM_URL")
        .unwrap_or_else(|_| "ssl://electrs.shrincsnet.com:50002".to_owned());
    let client = BdkElectrumClient::new(electrum_client::Client::new(&url).unwrap());
    let update = client
        .full_scan(wallet.start_full_scan(), 20, 5, false)
        .unwrap();
    wallet.apply_update(update).unwrap();
    let balance = wallet.balance().total();
    println!("balance: {balance}");
    assert!(
        balance >= Amount::from_sat(500_000),
        "fund the wallet first, see module docs"
    );

    for path in ["ecc", "shrincs"] {
        let tx = signed_self_payment(&mut wallet, &keys, path);
        let txid = client.transaction_broadcast(&tx).unwrap();
        println!("{path}: accepted https://mempool.shrincsnet.com/tx/{txid}");
        wallet.apply_unconfirmed_txs([(tx, 0)]);
    }

    let tx = signed_self_payment(&mut wallet, &keys, "p521");
    let err = client.transaction_broadcast(&tx).unwrap_err().to_string();
    println!("p521: refused: {err}");
    assert!(err.contains("bad-witness-nonstandard"), "{err}");
}
