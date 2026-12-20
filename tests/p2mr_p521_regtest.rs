//! End-to-end Hashstone wallet test against an rbitcoin regtest node that enforces P-521 keys
//! (bip-p521-tapscript, libp521 draft 4), P2MR and `OP_CHECKSHRINCS`.
//!
//! rbitcoin (<https://github.com/rbitcoin-org/rbitcoin>, branch `consensus/pq-2b-p521-tapscript`)
//! enforces P2MR from height 1 and P-521 keys from genesis on regtest. Draft 4 only: build this
//! test with `--features p521-draft4`.
//!
//! ```sh
//! rbitcoin-node --datadir /tmp/rb-hashstone --network regtest --no-seeds --sh-index --rpc \
//!     --electrum-listen
//! RBITCOIN_CLI=/path/to/rbitcoin-cli RBITCOIN_DATADIR=/tmp/rb-hashstone \
//!     cargo test --features p521-draft4 --test p2mr_p521_regtest -- --ignored --nocapture
//! ```
//!
//! Last run: rbitcoin `01d99e3d`, all three paths confirmed and a corrupted P-521 signature
//! refused with `mempool-script-verify-flag-failed (P521_SIG)`.
//!
//! `P2MR_ELECTRUM_URL` overrides the Electrum server (default `tcp://127.0.0.1:50001`).

#![cfg(feature = "p521-draft4")]
#![allow(clippy::print_stdout)]

use std::process::Command;
use std::str::FromStr;

use bdk_electrum::{BdkElectrumClient, electrum_client};
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{
    Address, Amount, FeeRate, Network, NetworkKind, Psbt, ScriptBuf, Transaction, Witness,
};
use bdk_wallet::chain::ChainPosition;
use bdk_wallet::p2mr::{self, MrKey, P521_SIGNATURE_SIZE};
use bdk_wallet::shrincs::{self, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, Wallet};

const SEED: [u8; 64] = [0x42; 64];

struct Keys {
    ecc_master: Xpriv,
    p521_master: p2mr::p521_hd::hd::Node<p2mr::p521_hd::SigningKey>,
    shrincs: shrincs::SecretKey,
}

fn keys() -> Keys {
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

fn wallet(keys: &Keys) -> Wallet {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path).unwrap());
    let ecc = format!("[{}/360'/1'/0']{xpub}", keys.ecc_master.fingerprint(&secp));
    let p521 = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 0).unwrap();
    let (desc, change) = p2mr::wallet_descriptors_p521(&ecc, &p521, &keys.shrincs.public_key());
    Wallet::create(desc, change)
        .network(Network::Regtest)
        .create_wallet_no_persist()
        .unwrap()
}

fn cli(args: &[&str]) -> String {
    let bin = std::env::var("RBITCOIN_CLI").expect("set RBITCOIN_CLI");
    let datadir = std::env::var("RBITCOIN_DATADIR").expect("set RBITCOIN_DATADIR");
    let out = Command::new(bin)
        .args(["--datadir", &datadir, "--network", "regtest"])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "rbitcoin-cli {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn mine_to(script: &ScriptBuf, n: u32) {
    let descriptor = format!("raw({})", script.to_hex_string());
    cli(&["generatetodescriptor", &n.to_string(), &descriptor]);
}

fn mine(n: u32) {
    mine_to(&ScriptBuf::from_hex("51").unwrap(), n);
}

fn electrum() -> BdkElectrumClient<electrum_client::Client> {
    let url =
        std::env::var("P2MR_ELECTRUM_URL").unwrap_or_else(|_| "tcp://127.0.0.1:50001".to_owned());
    BdkElectrumClient::new(electrum_client::Client::new(&url).unwrap())
}

fn sync(wallet: &mut Wallet, client: &BdkElectrumClient<electrum_client::Client>) {
    // The Electrum index follows the tip asynchronously.
    std::thread::sleep(std::time::Duration::from_secs(2));
    let update = client
        .full_scan(wallet.start_full_scan(), 10, 5, false)
        .unwrap();
    wallet.apply_update(update).unwrap();
}

fn spend(wallet: &mut Wallet, keys: &Keys, path: &str, to: &Address, amount: Amount) -> Psbt {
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

fn confirmed_height(wallet: &Wallet, tx: &Transaction) -> Option<u32> {
    match wallet.get_tx(tx.compute_txid())?.chain_position {
        ChainPosition::Confirmed { anchor, .. } => Some(anchor.block_id.height),
        ChainPosition::Unconfirmed { .. } => None,
    }
}

#[test]
#[ignore = "needs an rbitcoin regtest node, see module docs"]
fn spend_every_path_on_a_p521_regtest_node() {
    let keys = keys();
    let mut wallet = wallet(&keys);
    let client = electrum();

    // Fund three addresses with coinbase outputs, then let them mature.
    for i in 0..3 {
        mine_to(
            &wallet
                .peek_address(KeychainKind::External, i)
                .script_pubkey(),
            1,
        );
    }
    mine(100);
    sync(&mut wallet, &client);
    let balance = wallet.balance().confirmed;
    println!("funded: {balance}");
    assert!(balance > Amount::ZERO);

    let to = wallet.peek_address(KeychainKind::External, 10).address;
    for path in ["ecc", "p521", "shrincs"] {
        let psbt = spend(&mut wallet, &keys, path, &to, Amount::from_sat(1_000_000));
        if path == "p521" {
            let wit = psbt.inputs[0].final_script_witness.as_ref().unwrap();
            assert_eq!(wit.nth(0).unwrap().len(), P521_SIGNATURE_SIZE);
            let spent: Vec<MrKey> = p2mr::verify_finalized_psbt_input(&psbt, 0)
                .unwrap()
                .leaf
                .keys()
                .to_vec();
            assert!(matches!(spent[..], [MrKey::P521(_)]));
        }
        let tx = psbt.extract_tx().unwrap();
        let txid = client.transaction_broadcast(&tx).unwrap();
        println!("{path}: {txid}, {} vbytes", tx.weight().to_vbytes_ceil());
        mine(1);
        sync(&mut wallet, &client);
        assert!(
            confirmed_height(&wallet, &tx).is_some(),
            "{path}: not confirmed"
        );
    }

    // A P-521 spend with a corrupted signature is refused by the node.
    let psbt = spend(&mut wallet, &keys, "p521", &to, Amount::from_sat(500_000));
    let mut tx = psbt.extract_tx().unwrap();
    let mut items: Vec<Vec<u8>> = tx.input[0].witness.iter().map(<[u8]>::to_vec).collect();
    items[0][20] ^= 1;
    tx.input[0].witness = Witness::from_slice(&items);
    let err = client.transaction_broadcast(&tx).unwrap_err();
    println!("corrupted P-521 signature: {err}");
    assert!(err.to_string().contains("P521_SIG"), "{err}");
}
