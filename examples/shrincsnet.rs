//! A Hashstone wallet on SHRINCSnet (<https://shrincsnet.com>), the post-quantum signet.
//!
//! Three spending paths per address: a fresh secp256k1 key, a fresh P-521 key and a shared
//! SHRINCS key, `mr({pk_mr(<ecc>/0/*),{pk_mr(p521(<p521>/0/*)),pk_mr(shrincs(<shrincs>))}})`.
//!
//! ```sh
//! # create the wallet (seed in ./shrincsnet-wallet/) and print a receive address
//! cargo run --example shrincsnet --features rusqlite -- address
//! # fund it from https://faucet.shrincsnet.com/?address=<address>, wait for a block, then
//! cargo run --example shrincsnet --features rusqlite -- sync
//! cargo run --example shrincsnet --features rusqlite -- send ecc <address> <sats>
//! cargo run --example shrincsnet --features rusqlite -- send shrincs <address> <sats>
//! cargo run --example shrincsnet --features rusqlite -- send p521 <address> <sats>
//! ```
//!
//! SHRINCSnet runs HashCover (`OP_CHECKSHRINCS` in tapscript, leaf version `0xc0`), so the ECC
//! and SHRINCS paths are enforced. It does not run bip-p521-tapscript: there a 66-byte key under
//! `OP_CHECKSIG` is an unknown key type, which BIP 342 lets succeed with any non-empty signature
//! and nodes refuse to relay. Expect the `p521` spend to be rejected as non-standard, and never
//! rely on the P-521 path on a network that does not enforce it.
//!
//! Test coins only. The seed is stored unencrypted in `./shrincsnet-wallet/seed.hex`. SHRINCS
//! spends are stateless (5,777-byte signatures), so no signing state needs keeping.

#![allow(clippy::print_stdout)]

use std::fs;
use std::path::Path;
use std::str::FromStr;

use anyhow::{Context, anyhow, bail};
use bdk_electrum::{BdkElectrumClient, electrum_client};
use bdk_wallet::bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bdk_wallet::bitcoin::secp256k1::Secp256k1;
use bdk_wallet::bitcoin::{Address, Amount, FeeRate, Network, NetworkKind, Psbt};
use bdk_wallet::p2mr;
use bdk_wallet::rusqlite::Connection;
use bdk_wallet::shrincs::{self, ShrincsSigner, Structure};
use bdk_wallet::{KeychainKind, PersistedWallet, Wallet};
use rand::RngCore;

const DIR: &str = "shrincsnet-wallet";
const NETWORK: Network = Network::Signet;
const DEFAULT_ELECTRUM_URL: &str = "ssl://electrs.shrincsnet.com:50002";
const EXPLORER: &str = "https://mempool.shrincsnet.com";
const STOP_GAP: usize = 20;
const BATCH_SIZE: usize = 5;

struct Keys {
    ecc_master: Xpriv,
    p521_master: p2mr::p521_hd::hd::Node<p2mr::p521_hd::SigningKey>,
    shrincs: shrincs::SecretKey,
}

fn load_or_create_seed() -> anyhow::Result<[u8; 64]> {
    let path = Path::new(DIR).join("seed.hex");
    if let Ok(hex) = fs::read_to_string(&path) {
        let bytes: Vec<u8> = (0..hex.trim().len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex.trim()[i..i + 2], 16))
            .collect::<Result<_, _>>()?;
        return bytes
            .try_into()
            .map_err(|_| anyhow!("seed.hex must hold 64 bytes"));
    }
    fs::create_dir_all(DIR)?;
    let mut seed = [0u8; 64];
    rand::thread_rng().fill_bytes(&mut seed);
    let hex: String = seed.iter().map(|b| format!("{b:02x}")).collect();
    fs::write(&path, hex + "\n")?;
    println!("new seed written to {}", path.display());
    Ok(seed)
}

fn keys(seed: &[u8; 64]) -> anyhow::Result<Keys> {
    let secp = Secp256k1::new();
    let ecc_master = Xpriv::new_master(NETWORK, seed)?;
    // The SHRINCS key comes from a hardened secp256k1 path no other key uses.
    let shrincs_seed = shrincs::seed_from_xprv(
        &secp,
        &ecc_master,
        &DerivationPath::from_str("m/360'/1'/1'")?,
    )?;
    let (shrincs, _) = shrincs::scheme::keygen(&shrincs_seed, Structure::unbalanced(1))
        .map_err(|e| anyhow!("SHRINCS keygen: {e:?}"))?;
    Ok(Keys {
        ecc_master,
        p521_master: p2mr::p521_master(seed).map_err(|e| anyhow!("{e}"))?,
        shrincs,
    })
}

fn descriptors(keys: &Keys) -> anyhow::Result<(String, String)> {
    let secp = Secp256k1::new();
    let path = DerivationPath::from_str("m/360'/1'/0'")?;
    let xpub = Xpub::from_priv(&secp, &keys.ecc_master.derive_priv(&secp, &path)?);
    let ecc_account = format!("[{}/360'/1'/0']{xpub}", keys.ecc_master.fingerprint(&secp));
    let p521_account = p2mr::p521_account_xpub(&keys.p521_master, NetworkKind::Test, 0)
        .map_err(|e| anyhow!("{e}"))?;
    Ok(p2mr::wallet_descriptors_p521(
        &ecc_account,
        &p521_account,
        &keys.shrincs.public_key(),
    ))
}

fn electrum() -> anyhow::Result<BdkElectrumClient<electrum_client::Client>> {
    let url = std::env::var("ELECTRUM_URL").unwrap_or_else(|_| DEFAULT_ELECTRUM_URL.to_owned());
    Ok(BdkElectrumClient::new(electrum_client::Client::new(&url)?))
}

fn sync(wallet: &mut PersistedWallet<Connection>, db: &mut Connection) -> anyhow::Result<()> {
    let client = electrum()?;
    client.populate_tx_cache(wallet.tx_graph().full_txs().map(|tx| tx.tx));
    let update = client.full_scan(wallet.start_full_scan(), STOP_GAP, BATCH_SIZE, false)?;
    wallet.apply_update(update)?;
    wallet.persist(db)?;
    let balance = wallet.balance();
    println!(
        "balance: {} confirmed, {} unconfirmed; {} utxos",
        balance.confirmed,
        balance.trusted_pending + balance.untrusted_pending,
        wallet.list_unspent().count()
    );
    for utxo in wallet.list_unspent() {
        println!(
            "  {} {} ({:?} #{})",
            utxo.outpoint, utxo.txout.value, utxo.keychain, utxo.derivation_index
        );
    }
    Ok(())
}

fn sign(path: &str, psbt: &mut Psbt, keys: &Keys) -> anyhow::Result<usize> {
    let aux: [u8; 32] = rand::random();
    let signed = match path {
        "ecc" => p2mr::sign_ecc_xpriv(psbt, &keys.ecc_master, &aux)?,
        "p521" => p2mr::sign_p521_xpriv(psbt, &keys.p521_master, &aux)?,
        "shrincs" => {
            let mut signer = ShrincsSigner::stateless(keys.shrincs.clone());
            p2mr::sign_shrincs(psbt, &mut signer).map_err(|e| anyhow!("{e:?}"))?
        }
        _ => bail!("path must be ecc, shrincs or p521"),
    };
    Ok(signed.len())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let seed = load_or_create_seed()?;
    let keys = keys(&seed)?;
    let (desc, change) = descriptors(&keys)?;

    let mut db = Connection::open(Path::new(DIR).join("wallet.sqlite"))?;
    let mut wallet = match Wallet::load()
        .descriptor(KeychainKind::External, Some(desc.clone()))
        .descriptor(KeychainKind::Internal, Some(change.clone()))
        .check_network(NETWORK)
        .load_wallet(&mut db)?
    {
        Some(wallet) => wallet,
        None => Wallet::create(desc, change)
            .network(NETWORK)
            .create_wallet(&mut db)?,
    };

    match args.first().map(String::as_str) {
        Some("address") => {
            let address = wallet.next_unused_address(KeychainKind::External);
            wallet.persist(&mut db)?;
            println!("address #{}: {}", address.index, address.address);
            println!(
                "faucet: https://faucet.shrincsnet.com/?address={}",
                address.address
            );
        }
        Some("sync") => sync(&mut wallet, &mut db)?,
        Some("send") => {
            let [_, path, to, sats] = &args[..] else {
                bail!("usage: send <ecc|shrincs|p521> <address> <sats>");
            };
            sync(&mut wallet, &mut db)?;
            let to = Address::from_str(to)?.require_network(NETWORK)?;
            let amount = Amount::from_sat(sats.parse().context("sats")?);

            let mut builder = wallet.build_tx();
            builder
                .add_recipient(to.script_pubkey(), amount)
                .fee_rate(FeeRate::from_sat_per_vb(2).expect("valid fee rate"));
            match path.as_str() {
                "ecc" => {
                    builder.p2mr_ecc_spend();
                }
                "p521" => {
                    builder.p2mr_p521_spend();
                }
                _ => {}
            }
            let mut psbt = builder.finish()?;
            let n = sign(path, &mut psbt, &keys)?;
            println!("{n} signatures through the {path} path");
            if !wallet.finalize_psbt(&mut psbt)? {
                bail!("could not finalize");
            }
            for i in 0..psbt.inputs.len() {
                p2mr::verify_finalized_psbt_input(&psbt, i)
                    .map_err(|e| anyhow!("input {i} fails local verification: {e}"))?;
            }
            let fee = psbt.fee()?;
            let tx = psbt.extract_tx()?;
            println!(
                "tx {}: {} vbytes, fee {fee}",
                tx.compute_txid(),
                tx.weight().to_vbytes_ceil()
            );
            match electrum()?.transaction_broadcast(&tx) {
                Ok(txid) => {
                    wallet.apply_unconfirmed_txs([(tx, 0)]);
                    wallet.persist(&mut db)?;
                    println!("broadcast: {EXPLORER}/tx/{txid}");
                }
                Err(e) => println!("broadcast rejected: {e}"),
            }
        }
        _ => bail!("usage: shrincsnet <address|sync|send <ecc|shrincs|p521> <address> <sats>>"),
    }
    Ok(())
}
