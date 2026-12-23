//! Pay-to-Merkle-Root outputs with secp256k1, SHRINCS and P-521 keys.
//!
//! This module lets a [`Wallet`](crate::Wallet) receive to and spend from Pay-to-Merkle-Root
//! (P2MR, [BIP 360]) outputs under hashcover's rules:
//!
//! * the output is a witness program of version 2 (`OP_2 <32-byte root>`), with no internal key and
//!   no key path;
//! * every leaf uses standard tapscript leaf version `0xc0` and a control block `0xc1 || branch`
//!   (`0 <= m <= 128`);
//! * ECC keys are 32-byte x-only secp256k1 keys checked with `OP_CHECKSIG` / `OP_CHECKSIGADD` and
//!   `key_version` `0x00`, using 64-byte (`SIGHASH_DEFAULT`) or 65-byte BIP 340 signatures;
//! * [SHRINCS] keys are 48-byte keys checked with `OP_CHECKSHRINCS` / `OP_CHECKSHRINCSADD`,
//!   `key_version` `0x03`, and context `b"bitcoin/tapscript"`, with length from the indicator byte
//!   (`5777` stateless, `548..=4619` stateful) plus 1 byte only for an explicit non-zero sighash
//!   type.
//! * P-521 keys (Hashstone, bip-p521-tapscript) are 66-byte packed66 keys checked with
//!   `OP_CHECKSIG` / `OP_CHECKSIGADD` and `key_version` `0x04`, using [`P521_SIGNATURE_SIZE`]-byte
//!   libp521 Schnorr signatures (131 bytes for draft 6, the default; 132 for draft 4 with the
//!   `p521-draft4` feature) plus 1 byte only for an explicit non-zero sighash type. Each costs
//!   [`VALIDATION_WEIGHT_P521`] of the validation weight budget.
//!
//! # Descriptors
//!
//! [`wallet_descriptors`] builds a pair of standard two-leaf wallet descriptors with a BIP 32
//! wildcard ECC branch and a fixed SHRINCS key:
//! `mr({pk_mr(<account>/0/*),pk_mr(shrincs(<shrincs>))})` and
//! `mr({pk_mr(<account>/1/*),pk_mr(shrincs(<shrincs>))})`. Use them with
//! [`Wallet::create`](crate::Wallet::create) so each receive and change address derives a fresh
//! ECC key while reusing the same SHRINCS key across the wallet.
//!
//! [`wallet_descriptors_p521`] adds a fresh P-521 key per address, derived with libp521 HD from
//! the account of [`p521_account_xpub`]:
//! `mr({pk_mr(<ecc>/0/*),{pk_mr(p521(<p521>/0/*)),pk_mr(shrincs(<shrincs>))}})`. Sign its P-521
//! leaf with [`sign_p521_xpriv`] (or [`sign_p521`]) after
//! [`TxBuilder::p2mr_p521_spend`](crate::TxBuilder::p2mr_p521_spend).
//!
//! [`wallet_descriptor`] builds the single-address variant
//! `mr({pk_mr(<ecc>),pk_mr(shrincs(<shrincs>))})` with no wildcard: use it with
//! [`Wallet::create_single`](crate::Wallet::create_single).
//!
//! # Signing
//!
//! 1. build a PSBT with [`Wallet::build_tx`](crate::Wallet::build_tx), calling
//!    [`TxBuilder::p2mr_ecc_spend`](crate::TxBuilder::p2mr_ecc_spend) for ECC spends or
//!    [`TxBuilder::shrincs_signature_size`](crate::TxBuilder::shrincs_signature_size) for stateful
//!    SHRINCS spends;
//! 2. sign with [`sign_ecc`] (single keypair), [`sign_ecc_xpriv`] (HD master key using PSBT key
//!    origins), or [`sign_shrincs`];
//! 3. finalize with [`Wallet::finalize_psbt`](crate::Wallet::finalize_psbt).
//!
//! [`verify_finalized_psbt_input`] checks the result against hashcover's rules.
//!
//! [BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
//! [SHRINCS]: https://github.com/SHRINCS/shrincs-bip

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;
use core::fmt;

use bitcoin::bip32::Xpriv;
use bitcoin::hashes::{Hash as _, HashEngine as _};
use bitcoin::secp256k1::{self, Keypair, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache};
use bitcoin::taproot::{TAPROOT_ANNEX_PREFIX, TapLeafHash};
use bitcoin::{Psbt, Script, TapSighashType, Transaction, TxOut};
pub use miniscript::descriptor::mr::{
    MR_MAX_DEPTH, MR_MAX_KEYS, P2MR_CONTROL_BYTE, P2MR_KEY_VERSION_ECC, P2MR_KEY_VERSION_P521,
    P2MR_KEY_VERSION_SHRINCS, P2MR_LEAF_VERSION, P521_PUBLIC_KEY_SIZE, P521_SIGNATURE_SIZE,
    PSBT_P2MR_LEAF_SCRIPT_SUBTYPE, PSBT_P2MR_P521_ORIGIN_SUBTYPE, PSBT_P2MR_PREFIX,
    PSBT_P2MR_SIG_SUBTYPE, SECP256K1_PUBLIC_KEY_SIZE, SECP256K1_SIGNATURE_SIZE,
    SHRINCS_MAX_SIGNATURE_SIZE, SHRINCS_MIN_SIGNATURE_SIZE, SHRINCS_PUBLIC_KEY_SIZE,
    decode_p521_origin, encode_p521_origin, is_p2mr, psbt_leaf_script_key, psbt_p521_origin_key,
    verify_p2mr_commitment,
};
pub use miniscript::descriptor::p521::{
    P521_DRAFT, P521_HARDENED, P521_HD_DRAFT, P521DescriptorKey, P521KeyOrigin, P521Pk, P521Xpub,
    draft as p521, hd_draft as p521_hd, p521_bitcoin::Error as P521Error,
};
pub use miniscript::descriptor::{Mr, MrKey, MrLeaf, MrLeafInfo, MrTree, ShrincsPk};

use crate::shrincs::{
    PublicKey as ShrincsPublicKey, ShrincsSigner, SignError, SignatureKind, StateStore,
};

mod counters;
pub use counters::highest_used_counter;

const SHRINCS_CONTEXT: &[u8] = b"bitcoin/tapscript";

/// The signature operations validation weight cost of one ECC signature check, as in BIP 342.
pub const SIGOPS_COST: i64 = 50;

const VALIDATION_WEIGHT_SHRINCS_STATEFUL: i64 = 160;
const VALIDATION_WEIGHT_SHRINCS_STATELESS: i64 = 750;

/// The validation weight cost of one non-empty P-521 signature check.
///
/// bip-p521-tapscript sets it to the witness bytes each additional check adds: the signature,
/// its length byte, the 67-byte key push and the opcode. That is `201` for draft 4's 132-byte
/// signatures. No specification covers draft 6 yet: the same rule gives `200` for its 131-byte
/// signatures, which is what this build uses with draft 6.
///
/// PROVISIONAL (bdk-hashstone): the draft 6 value (`200`) is this fork's guess, pending a
/// specification. Only the draft 4 value (`201`) is checked against a node's vectors.
pub const VALIDATION_WEIGHT_P521: i64 = P521_SIGNATURE_SIZE as i64 + 1 + 67 + 1;

/// The BIP 32-style purpose of the libp521 account path of P-521 keys: `m/360'/coin'/account'`.
///
/// PROVISIONAL (bdk-hashstone): not standardized. `360` (the BIP 360 number) is this fork's
/// placeholder; Hashstone wallets must agree on a purpose to restore each other's P-521 keys.
pub const P521_PURPOSE: u32 = 360;

/// Which leaf the wallet assumes a Pay-to-Merkle-Root input will be spent through when it
/// estimates fees. See [`TxBuilder::p2mr_ecc_spend`](crate::TxBuilder::p2mr_ecc_spend),
/// [`TxBuilder::p2mr_p521_spend`](crate::TxBuilder::p2mr_p521_spend), and
/// [`TxBuilder::p2mr_ecc_and_p521_spend`](crate::TxBuilder::p2mr_ecc_and_p521_spend).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum P2mrSpendEstimate {
    /// The most expensive leaf (the default).
    #[default]
    MostExpensive,
    /// The cheapest leaf satisfiable with secp256k1 keys.
    Ecc,
    /// The cheapest leaf satisfiable with P-521 keys.
    P521,
    /// The cheapest leaf requiring both secp256k1 and P-521 keys (and no SHRINCS keys), used for
    /// Double protection normal spends and Single protection middle-fallback spends.
    EccAndP521,
}

fn compact_size_len(n: usize) -> usize {
    match n {
        0..=0xfc => 1,
        0xfd..=0xffff => 3,
        0x1_0000..=0xffff_ffff => 5,
        _ => 9,
    }
}

/// Returns true if `leaf` requires both a secp256k1 key and a P-521 key, and no SHRINCS keys.
pub fn is_ecc_and_p521_leaf(leaf: &MrLeaf) -> bool {
    leaf.keys().iter().any(|k| k.secp256k1().is_some())
        && leaf.keys().iter().any(|k| k.p521().is_some())
        && leaf.keys().iter().all(|k| k.shrincs().is_none())
}

/// Upper bound on the witness weight (in weight units) of spending through `info`, matching
/// `miniscript`'s `Mr::weight_to_satisfy_with_keys`.
pub fn leaf_witness_weight(info: &MrLeafInfo<'_>, shrincs_sig_size: usize) -> bitcoin::Weight {
    let elems = info.leaf.max_satisfaction_witness_elements();
    let sat_len = info.leaf.max_satisfaction_size(shrincs_sig_size);
    let script_len = info.script.len();
    let cb_len = info.control_block.len();
    let wu = (compact_size_len(elems + 2) - compact_size_len(0))
        + sat_len
        + compact_size_len(script_len)
        + script_len
        + compact_size_len(cb_len)
        + cb_len;
    bitcoin::Weight::from_wu(wu as u64)
}

/// The maximum stack element size in a Hashstone `0xc2` tapscript leaf (`bip-tapscript-c2`).
pub const P2MR_MAX_STACK_ELEMENT_SIZE: usize = 6_000;

/// Legacy alias retained for callers referencing the BIP 342 `0xc0` limit.
pub const P2MR_ECC_MAX_STACK_ELEMENT_SIZE: usize = 520;

/// A single-address P2MR descriptor with two depth-1 leaves, ECC first:
/// `mr({pk_mr(<ecc>),pk_mr(shrincs(<shrincs>))})`.
///
/// This descriptor has no wildcard and describes one fixed address; pass it to
/// [`Wallet::create_single`](crate::Wallet::create_single). For an HD wallet that derives a new
/// ECC key per address while keeping one SHRINCS key, use [`wallet_descriptors`].
pub fn wallet_descriptor(ecc: &XOnlyPublicKey, shrincs: &ShrincsPublicKey) -> String {
    format!("mr({{pk_mr({ecc}),pk_mr(shrincs({shrincs}))}})")
}

/// Receive and change P2MR descriptors for a BIP 32 account and a shared SHRINCS key:
/// `mr({pk_mr(<account>/0/*),pk_mr(shrincs(<shrincs>))})` and
/// `mr({pk_mr(<account>/1/*),pk_mr(shrincs(<shrincs>))})`.
///
/// `account` is an extended public key expression (for example `[fingerprint/360'/1'/0']xpub...`).
/// Neither `account` nor the resulting descriptors are parsed or validated here; passing the pair
/// to [`Wallet::create`](crate::Wallet::create) validates them.
pub fn wallet_descriptors(account: &str, shrincs: &ShrincsPublicKey) -> (String, String) {
    let make = |chain| format!("mr({{pk_mr({account}/{chain}/*),pk_mr(shrincs({shrincs}))}})");
    (make(0), make(1))
}

/// Receive and change P2MR descriptors with three spending paths: a fresh secp256k1 key and a
/// fresh P-521 key per address, and a shared SHRINCS key:
/// `mr({pk_mr(<ecc>/0/*),{pk_mr(p521(<p521>/0/*)),pk_mr(shrincs(<shrincs>))}})` and the same
/// with `/1/*`.
///
/// `ecc_account` is a BIP 32 extended public key expression, `p521_account` a libp521 one (see
/// [`p521_account_xpub`]). The ECC leaf is alone on one side of the tree, so an ECC spend reveals
/// only the hash of the `{P-521, SHRINCS}` branch, which differs per address: ECC spends are not
/// linked to each other by the shared SHRINCS key. P-521 and SHRINCS spends still are.
pub fn wallet_descriptors_p521(
    ecc_account: &str,
    p521_account: &str,
    shrincs: &ShrincsPublicKey,
) -> (String, String) {
    let make = |chain| {
        format!(
            "mr({{pk_mr({ecc_account}/{chain}/*),{{pk_mr(p521({p521_account}/{chain}/*)),pk_mr(shrincs({shrincs}))}}}})"
        )
    };
    (make(0), make(1))
}

/// Receive and change P2MR descriptors for Single protection with a middle secp256k1 + P-521
/// fallback before SHRINCS:
/// `mr({pk_mr(<ecc>/0/*),{multi_mr(2,<ecc>/0/*,p521(<p521>/0/*)),pk_mr(shrincs(<shrincs>))}})`
/// and the same with `/1/*`.
///
/// Normal spends use the depth-1 `pk_mr(<ecc>)` leaf without revealing the shared SHRINCS key.
/// If secp256k1 alone is weakened, coins can be rescued through the depth-2
/// `multi_mr(2, <ecc>, p521(<p521>))` leaf (via [`sign_ecc_and_p521_xpriv`]) before falling back
/// to `pk_mr(shrincs(<shrincs>))`.
pub fn wallet_descriptors_single_protection(
    ecc_account: &str,
    p521_account: &str,
    shrincs: &ShrincsPublicKey,
) -> (String, String) {
    let make = |chain| {
        format!(
            "mr({{pk_mr({ecc_account}/{chain}/*),{{multi_mr(2,{ecc_account}/{chain}/*,p521({p521_account}/{chain}/*)),pk_mr(shrincs({shrincs}))}}}})"
        )
    };
    (make(0), make(1))
}

/// The libp521 root key of a seed (for example a 64-byte BIP 39 seed), under [`P521_HD_DRAFT`].
/// Keep it secret.
///
/// The P-521 tree is derived from the seed, never from secp256k1 key material, so that a break of
/// secp256k1 does not reveal P-521 keys.
pub fn p521_master(seed: &[u8]) -> Result<p521_hd::hd::Node<p521_hd::SigningKey>, P521Error> {
    p521_hd::hd::Node::master(seed)
}

fn coin_type(network: bitcoin::NetworkKind) -> u32 {
    match network {
        bitcoin::NetworkKind::Main => 0,
        bitcoin::NetworkKind::Test => 1,
    }
}

/// The libp521 account path `m/360'/coin'/account'` of [`P521_PURPOSE`].
pub fn p521_account_path(network: bitcoin::NetworkKind, account: u32) -> [u32; 3] {
    [
        P521_HARDENED + P521_PURPOSE,
        P521_HARDENED + coin_type(network),
        P521_HARDENED + account,
    ]
}

/// The extended public key expression of a libp521 account, with its origin:
/// `[<fingerprint>/360'/<coin>'/<account>']<292 hex>`, for [`wallet_descriptors_p521`].
pub fn p521_account_xpub(
    master: &p521_hd::hd::Node<p521_hd::SigningKey>,
    network: bitcoin::NetworkKind,
    account: u32,
) -> Result<String, P521Error> {
    let path = p521_account_path(network, account);
    let mut node = master.child(path[0])?;
    for index in &path[1..] {
        node = node.child(*index)?;
    }
    let fingerprint = P521Pk::from_hd(master.extended().key.public_key()).fingerprint();
    let origin = P521DescriptorKey::XPub {
        origin: Some(P521KeyOrigin {
            fingerprint,
            path: path.to_vec(),
        }),
        xpub: P521Xpub::from(&node.neuter()),
        path: Vec::new(),
        wildcard: false,
    };
    Ok(origin.to_string())
}

/// The error returned when the signature message of an input cannot be computed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SighashError {
    /// The input index is out of range.
    InputIndexOutOfRange(usize),
    /// The PSBT does not hold the previous output of this input, which the signature commits to.
    MissingPrevout(usize),
    /// The PSBT's sighash type for the input is not a taproot sighash type.
    InvalidSighashType,
    /// The transaction data cannot be signed with this sighash type, for example `SIGHASH_SINGLE`
    /// without a corresponding output.
    Unsignable,
}

impl fmt::Display for SighashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InputIndexOutOfRange(i) => write!(f, "input index {i} is out of range"),
            Self::MissingPrevout(i) => write!(f, "missing previous output of input {i}"),
            Self::InvalidSighashType => f.write_str("not a taproot sighash type"),
            Self::Unsignable => {
                f.write_str("the transaction cannot be signed with this sighash type")
            }
        }
    }
}

impl core::error::Error for SighashError {}

fn psbt_prevouts(psbt: &Psbt) -> Result<Vec<TxOut>, SighashError> {
    psbt.unsigned_tx
        .input
        .iter()
        .enumerate()
        .map(|(i, txin)| {
            let input = psbt.inputs.get(i).ok_or(SighashError::MissingPrevout(i))?;
            if let Some(txout) = &input.witness_utxo {
                return Ok(txout.clone());
            }
            input
                .non_witness_utxo
                .as_ref()
                .filter(|tx| tx.compute_txid() == txin.previous_output.txid)
                .and_then(|tx| tx.output.get(txin.previous_output.vout as usize))
                .cloned()
                .ok_or(SighashError::MissingPrevout(i))
        })
        .collect()
}

fn psbt_sighash_type(psbt: &Psbt, input_index: usize) -> Result<TapSighashType, SighashError> {
    let input = psbt
        .inputs
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?;
    match input.sighash_type {
        None => Ok(TapSighashType::Default),
        Some(ty) => ty
            .taproot_hash_ty()
            .map_err(|_| SighashError::InvalidSighashType),
    }
}

/// The signature message of a P2MR spend: that of BIP 342 for the leaf `leaf_hash`, with
/// `key_version` set by the key ([`MrKey::key_version`]).
pub fn p2mr_sighash<T: core::borrow::Borrow<TxOut>>(
    tx: &Transaction,
    input_index: usize,
    prevouts: &Prevouts<T>,
    leaf_hash: TapLeafHash,
    key: &MrKey,
    sighash_type: TapSighashType,
) -> Result<bitcoin::TapSighash, SighashError> {
    if input_index >= tx.input.len() {
        return Err(SighashError::InputIndexOutOfRange(input_index));
    }
    let mut data = Vec::with_capacity(256);
    SighashCache::new(tx)
        .taproot_encode_signing_data_to(
            &mut data,
            input_index,
            prevouts,
            None,
            Some((leaf_hash, 0xFFFF_FFFF)),
            sighash_type,
        )
        .map_err(|_| SighashError::Unsignable)?;
    // The extension ends with `tapleaf_hash (32) || key_version (1) || codesep_pos (4)`.
    let key_version_pos = data.len() - 5;
    debug_assert_eq!(data[key_version_pos], 0);
    debug_assert_eq!(
        &data[key_version_pos - 32..key_version_pos],
        leaf_hash.as_byte_array()
    );
    data[key_version_pos] = key.key_version();

    let mut engine = bitcoin::TapSighash::engine();
    engine.input(&data);
    Ok(bitcoin::TapSighash::from_engine(engine))
}

/// A P2MR leaf of a PSBT input which the spent output commits to.
struct InputLeaf {
    leaf: MrLeaf,
    leaf_hash: TapLeafHash,
}

// The leaves of a PSBT input which follow a known template and are committed to by the output
// the input spends. Anything else is ignored, so that a signer is never led to sign, and to
// spend state, for a leaf which cannot be used.
fn input_leaves(psbt: &Psbt, input_index: usize, prevout: &TxOut) -> Vec<InputLeaf> {
    let Some(input) = psbt.inputs.get(input_index) else {
        return Vec::new();
    };
    input
        .proprietary
        .iter()
        .filter(|(key, _)| {
            key.prefix == PSBT_P2MR_PREFIX && key.subtype == PSBT_P2MR_LEAF_SCRIPT_SUBTYPE
        })
        .filter_map(|(key, script)| {
            let script = Script::from_bytes(script);
            let leaf_hash = verify_p2mr_commitment(&prevout.script_pubkey, script, &key.key)?;
            Some(InputLeaf {
                leaf: MrLeaf::parse_script(script)?,
                leaf_hash,
            })
        })
        .collect()
}

fn has_leaves(psbt: &Psbt, input_index: usize) -> bool {
    psbt.inputs[input_index]
        .proprietary
        .keys()
        .any(|key| key.prefix == PSBT_P2MR_PREFIX && key.subtype == PSBT_P2MR_LEAF_SCRIPT_SUBTYPE)
}

fn is_finalized(psbt: &Psbt, input_index: usize) -> bool {
    let input = &psbt.inputs[input_index];
    input.final_script_witness.is_some() || input.final_script_sig.is_some()
}

/// A signature added to a PSBT by [`sign_ecc`], [`sign_ecc_xpriv`] or [`sign_shrincs`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct P2mrSigned {
    /// The index of the signed input.
    pub input_index: usize,
    /// The hash of the leaf the signature is for.
    pub leaf_hash: TapLeafHash,
    /// The key which signed.
    pub key: MrKey,
    /// The signing path of the SHRINCS signature, if the key is a SHRINCS key.
    pub shrincs: Option<SignatureKind>,
    /// The size of the signature as it will appear in the witness, including its sighash type
    /// byte, if any.
    pub size: usize,
}

fn sign_matching_keys<K, E>(
    psbt: &mut Psbt,
    match_key: impl FnMut(&bitcoin::psbt::Input, &MrKey) -> Option<K>,
    make_sig: impl FnMut(&mut K, &[u8; 32]) -> Result<(Vec<u8>, Option<SignatureKind>), E>,
) -> Result<Vec<P2mrSigned>, E>
where
    E: From<SighashError>,
{
    sign_matching_keys_where(psbt, |_| true, match_key, make_sig)
}

fn sign_matching_keys_where<K, E>(
    psbt: &mut Psbt,
    mut match_leaf: impl FnMut(&MrLeaf) -> bool,
    mut match_key: impl FnMut(&bitcoin::psbt::Input, &MrKey) -> Option<K>,
    mut make_sig: impl FnMut(&mut K, &[u8; 32]) -> Result<(Vec<u8>, Option<SignatureKind>), E>,
) -> Result<Vec<P2mrSigned>, E>
where
    E: From<SighashError>,
{
    let verify_secp = Secp256k1::verification_only();
    let mut signed = Vec::new();
    for input_index in 0..psbt.inputs.len().min(psbt.unsigned_tx.input.len()) {
        if is_finalized(psbt, input_index) || !has_leaves(psbt, input_index) {
            continue;
        }
        let prevouts = psbt_prevouts(psbt)?;
        let sighash_type = psbt_sighash_type(psbt, input_index)?;
        for InputLeaf { leaf, leaf_hash } in input_leaves(psbt, input_index, &prevouts[input_index])
        {
            if !match_leaf(&leaf) {
                continue;
            }
            for key in leaf.keys() {
                let Some(mut key_data) = match_key(&psbt.inputs[input_index], key) else {
                    continue;
                };
                let message = p2mr_sighash(
                    &psbt.unsigned_tx,
                    input_index,
                    &Prevouts::All(&prevouts),
                    leaf_hash,
                    key,
                    sighash_type,
                )?
                .to_byte_array();
                let psbt_key = key.psbt_sig_key(&leaf_hash);

                // Never sign the same message twice: keep a signature which is already valid.
                if let Some(existing) = psbt.inputs[input_index].proprietary.get(&psbt_key) {
                    let valid = check_signature(&verify_secp, key, existing, |ty| {
                        (ty == sighash_type).then_some(message)
                    });
                    if valid.is_ok() {
                        continue;
                    }
                }

                let (mut signature, shrincs) = make_sig(&mut key_data, &message)?;
                if sighash_type != TapSighashType::Default {
                    signature.push(sighash_type as u8);
                }
                signed.push(P2mrSigned {
                    input_index,
                    leaf_hash,
                    key: *key,
                    shrincs,
                    size: signature.len(),
                });
                psbt.inputs[input_index]
                    .proprietary
                    .insert(psbt_key, signature);
            }
        }
    }
    Ok(signed)
}

/// Signs, with `keypair`, every committed leaf of every unfinalized input of `psbt` that has this
/// ECC key.
///
/// Skips keys that already have a valid signature for the input's sighash type (`SIGHASH_DEFAULT`
/// when unset, adding no trailing byte). `aux` is the auxiliary randomness for BIP 340 signing.
pub fn sign_ecc(
    psbt: &mut Psbt,
    keypair: &Keypair,
    aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, SighashError> {
    let target = MrKey::Ecc(keypair.x_only_public_key().0);
    let secp = Secp256k1::signing_only();
    sign_matching_keys(
        psbt,
        |_, key| (*key == target).then_some(()),
        |_, message| {
            let sig = secp.sign_schnorr_with_aux_rand(
                &secp256k1::Message::from_digest(*message),
                keypair,
                aux,
            );
            Ok((sig.as_ref().to_vec(), None))
        },
    )
}

/// Signs every committed leaf of every unfinalized input of `psbt` whose ECC key has a BIP 32
/// origin under `master` in the input's `tap_key_origins`.
///
/// For each ECC key in a committed leaf, looks up its entry in `tap_key_origins`. If its
/// fingerprint matches `master`, derives the child key at that path, verifies that the derived
/// x-only key matches the leaf key, and adds a BIP 340 signature (unless a valid signature for
/// the input's sighash type is already present). `aux` is the auxiliary randomness for BIP 340
/// signing.
pub fn sign_ecc_xpriv(
    psbt: &mut Psbt,
    master: &Xpriv,
    aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, SighashError> {
    let secp = Secp256k1::new();
    let master_fp = master.fingerprint(&secp);
    sign_matching_keys(
        psbt,
        |input, key| {
            let MrKey::Ecc(ecc_pk) = key else {
                return None;
            };
            let (_, (fp, path)) = input.tap_key_origins.get(ecc_pk)?;
            if *fp != master_fp {
                return None;
            }
            let child = master.derive_priv(&secp, path).ok()?;
            let keypair = Keypair::from_secret_key(&secp, &child.private_key);
            (keypair.x_only_public_key().0 == *ecc_pk).then_some(keypair)
        },
        |keypair, message| {
            let sig = secp.sign_schnorr_with_aux_rand(
                &secp256k1::Message::from_digest(*message),
                keypair,
                aux,
            );
            Ok((sig.as_ref().to_vec(), None))
        },
    )
}

/// Signs, with `signer`, every committed leaf of every unfinalized input of `psbt` that has this
/// SHRINCS key, under context `b"bitcoin/tapscript"`.
///
/// Skips keys that already have a valid signature for the input's sighash type (`SIGHASH_DEFAULT`
/// when unset, adding no trailing byte) so re-running does not consume state.
pub fn sign_shrincs<S: StateStore>(
    psbt: &mut Psbt,
    signer: &mut ShrincsSigner<S>,
) -> Result<Vec<P2mrSigned>, SignError<S::Error>> {
    let target = MrKey::Shrincs(ShrincsPk::from_bytes(signer.public_key().to_bytes()));
    sign_matching_keys(
        psbt,
        |_, key| (*key == target).then_some(()),
        |_, message| {
            let sig = signer.sign_message(message, SHRINCS_CONTEXT)?;
            let kind = bdk_shrincs::signature_kind(&sig);
            Ok((sig, kind))
        },
    )
}

/// The error returned by [`sign_p521`] and [`sign_p521_xpriv`].
#[derive(Debug, PartialEq, Eq)]
pub enum P521SignError {
    /// The signature message could not be computed.
    Sighash(SighashError),
    /// libp521 failed to sign.
    P521(P521Error),
}

impl fmt::Display for P521SignError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "{e}"),
            Self::P521(e) => write!(f, "{e}"),
        }
    }
}

impl core::error::Error for P521SignError {}

impl From<SighashError> for P521SignError {
    fn from(e: SighashError) -> Self {
        Self::Sighash(e)
    }
}

fn p521_sign(
    key: &p521::SigningKey,
    message: &[u8; 32],
    aux: &[u8; 32],
) -> Result<(Vec<u8>, Option<SignatureKind>), P521SignError> {
    let sig = key.sign(message, aux).map_err(P521SignError::P521)?;
    Ok((sig.to_vec(), None))
}

/// Signs, with the P-521 `key`, every committed leaf of every unfinalized input of `psbt` that
/// has its public key, as libp521 draft [`P521_DRAFT`] Schnorr signatures of the BIP 342 message
/// with `key_version` [`P2MR_KEY_VERSION_P521`].
///
/// Skips keys that already have a valid signature for the input's sighash type. `aux` is the
/// auxiliary randomness mixed into the nonce.
pub fn sign_p521(
    psbt: &mut Psbt,
    key: &p521::SigningKey,
    aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, P521SignError> {
    let target = MrKey::P521(P521Pk::from(key.public_key()));
    sign_matching_keys(
        psbt,
        |_, k| (*k == target).then_some(()),
        |_, message| p521_sign(key, message, aux),
    )
}

/// Signs every committed leaf of every unfinalized input of `psbt` whose P-521 key has a libp521
/// origin under `master` (see [`p521_master`]).
///
/// For each P-521 key in a committed leaf, reads its origin from the input's
/// [`PSBT_P2MR_P521_ORIGIN_SUBTYPE`] field, which the wallet fills in from the descriptor. If the
/// fingerprint is that of `master`, derives the child key at that path, checks that it is the
/// leaf key, and signs as [`sign_p521`] does. Keys are derived under [`P521_HD_DRAFT`] and sign
/// under [`P521_DRAFT`], which differ only with the `p521-hd-draft4` feature.
pub fn sign_p521_xpriv(
    psbt: &mut Psbt,
    master: &p521_hd::hd::Node<p521_hd::SigningKey>,
    aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, P521SignError> {
    let master_fp = P521Pk::from_hd(master.extended().key.public_key()).fingerprint();
    sign_matching_keys(
        psbt,
        |input, key| {
            let MrKey::P521(pk) = key else {
                return None;
            };
            let value = input.proprietary.get(&psbt_p521_origin_key(pk))?;
            let (fp, path) = decode_p521_origin(value)?;
            if fp != master_fp {
                return None;
            }
            let child = path.iter().try_fold(
                None::<p521_hd::hd::Node<p521_hd::SigningKey>>,
                |node, i| {
                    match &node {
                        None => master.child(*i),
                        Some(node) => node.child(*i),
                    }
                    .ok()
                    .map(Some)
                },
            )?;
            let signing = match child {
                Some(node) => node.extended().key.to_bytes(),
                None => master.extended().key.to_bytes(),
            };
            let signing = p521::SigningKey::from_bytes(&signing).ok()?;
            (P521Pk::from(signing.public_key()) == *pk).then_some(signing)
        },
        |signing, message| p521_sign(signing, message, aux),
    )
}

/// Signs every committed leaf of every unfinalized input of `psbt` that requires both a
/// secp256k1 key and a P-521 key (and no SHRINCS key), using `ecc_master` and `p521_master`.
///
/// Standalone `pk_mr(<ecc>)` leaves are intentionally skipped so that finalization on a
/// [`wallet_descriptors_single_protection`] input selects the middle `multi_mr(2, <ecc>, p521)`
/// fallback leaf instead of the smaller single-ECC leaf.
pub fn sign_ecc_and_p521_xpriv(
    psbt: &mut Psbt,
    ecc_master: &Xpriv,
    p521_master: &p521_hd::hd::Node<p521_hd::SigningKey>,
    ecc_aux: &[u8; 32],
    p521_aux: &[u8; 32],
) -> Result<Vec<P2mrSigned>, P521SignError> {
    let secp = Secp256k1::new();
    let ecc_fp = ecc_master.fingerprint(&secp);
    let mut signed = sign_matching_keys_where(
        psbt,
        is_ecc_and_p521_leaf,
        |input, key| {
            let MrKey::Ecc(ecc_pk) = key else {
                return None;
            };
            let (_, (fp, path)) = input.tap_key_origins.get(ecc_pk)?;
            if *fp != ecc_fp {
                return None;
            }
            let child = ecc_master.derive_priv(&secp, path).ok()?;
            let keypair = Keypair::from_secret_key(&secp, &child.private_key);
            (keypair.x_only_public_key().0 == *ecc_pk).then_some(keypair)
        },
        |keypair, message| {
            let sig = secp.sign_schnorr_with_aux_rand(
                &secp256k1::Message::from_digest(*message),
                keypair,
                ecc_aux,
            );
            Ok::<_, SighashError>((sig.as_ref().to_vec(), None))
        },
    )?;

    let p521_fp = P521Pk::from_hd(p521_master.extended().key.public_key()).fingerprint();
    let p521_signed = sign_matching_keys_where(
        psbt,
        is_ecc_and_p521_leaf,
        |input, key| {
            let MrKey::P521(pk) = key else {
                return None;
            };
            let value = input.proprietary.get(&psbt_p521_origin_key(pk))?;
            let (fp, path) = decode_p521_origin(value)?;
            if fp != p521_fp {
                return None;
            }
            let child = path.iter().try_fold(
                None::<p521_hd::hd::Node<p521_hd::SigningKey>>,
                |node, i| {
                    match &node {
                        None => p521_master.child(*i),
                        Some(node) => node.child(*i),
                    }
                    .ok()
                    .map(Some)
                },
            )?;
            let signing = match child {
                Some(node) => node.extended().key.to_bytes(),
                None => p521_master.extended().key.to_bytes(),
            };
            let signing = p521::SigningKey::from_bytes(&signing).ok()?;
            (P521Pk::from(signing.public_key()) == *pk).then_some(signing)
        },
        |signing, message| p521_sign(signing, message, p521_aux),
    )?;
    signed.extend(p521_signed);
    Ok(signed)
}

/// Why a signature check failed: see [`check_signature`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SignatureFailure {
    /// The size, or the sighash type, of the signature.
    Encoding,
    Secp256k1,
    Shrincs,
    P521,
}

pub(super) fn split_sig_and_sighash(
    element: &[u8],
    expected_len: usize,
) -> Option<(&[u8], TapSighashType)> {
    if element.len() == expected_len {
        Some((element, TapSighashType::Default))
    } else if element.len() == expected_len + 1 {
        let (ty, sig) = element.split_last()?;
        if *ty == TapSighashType::Default as u8 {
            return None;
        }
        let ty = TapSighashType::from_consensus_u8(*ty).ok()?;
        Some((sig, ty))
    } else {
        None
    }
}

/// Checks the non-empty witness signature `element` of `key`, as the node does: its size and
/// sighash type, then the signature message (`sighash` returns `None` if it cannot be computed
/// for that sighash type), then the scheme signature check.
fn check_signature(
    secp: &Secp256k1<secp256k1::VerifyOnly>,
    key: &MrKey,
    element: &[u8],
    sighash: impl FnOnce(TapSighashType) -> Option<[u8; 32]>,
) -> Result<Option<SignatureKind>, SignatureFailure> {
    use SignatureFailure::*;

    let expected_len = match key {
        MrKey::Ecc(..) => SECP256K1_SIGNATURE_SIZE,
        MrKey::P521(..) => P521_SIGNATURE_SIZE,
        MrKey::Shrincs(..) => {
            let &indicator = element.first().ok_or(Encoding)?;
            bdk_shrincs::signature_len_from_indicator(indicator)
        }
    };
    let (signature, sighash_type) = split_sig_and_sighash(element, expected_len).ok_or(Encoding)?;
    let message = sighash(sighash_type).ok_or(Encoding)?;

    match key {
        MrKey::P521(pk) => {
            if pk.verify(&message, signature) {
                Ok(None)
            } else {
                Err(P521)
            }
        }
        MrKey::Ecc(pk) => {
            let sig =
                secp256k1::schnorr::Signature::from_slice(signature).map_err(|_| Secp256k1)?;
            secp.verify_schnorr(&sig, &secp256k1::Message::from_digest(message), pk)
                .map_err(|_| Secp256k1)?;
            Ok(None)
        }
        MrKey::Shrincs(pk) => {
            let pk = ShrincsPublicKey::from_bytes(pk.to_bytes());
            bdk_shrincs::verify(&message, signature, SHRINCS_CONTEXT, &pk)
                .then(|| bdk_shrincs::signature_kind(signature))
                .flatten()
                .map(Some)
                .ok_or(Shrincs)
        }
    }
}

/// The error returned by [`verify_p2mr_input`] and [`verify_finalized_psbt_input`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The signature message could not be computed.
    Sighash(SighashError),
    /// The spent output is not a P2MR output.
    NotP2mr,
    /// The input is not finalized.
    NotFinalized,
    /// The witness has fewer than two elements.
    WitnessTooShort,
    /// The witness has an annex, which this crate does not evaluate.
    AnnexUnsupported,
    /// The control block is malformed, has an unknown leaf version, or does not prove that the
    /// script is a leaf of the output.
    InvalidCommitment,
    /// The script is not one of the leaf templates of [`MrLeaf`].
    UnsupportedScript,
    /// The witness does not have one element per key of the leaf.
    WrongStackSize {
        /// The number of keys of the leaf.
        expected: usize,
        /// The number of elements before the script.
        found: usize,
    },
    /// A witness element exceeds the 6,000-byte stack element limit of leaf version `0xc2`.
    StackElementTooLarge(usize),
    /// The signature for the key at this position of the leaf has the wrong size or an invalid
    /// sighash type, or its signature message cannot be computed (`SIGHASH_SINGLE` without a
    /// corresponding output).
    InvalidSignature(usize),
    /// The secp256k1 signature for the key at this position of the leaf is not a valid BIP 340
    /// signature of the signature message.
    InvalidSecp256k1Signature(usize),
    /// The SHRINCS signature for the key at this position of the leaf is not valid.
    InvalidShrincsSignature(usize),
    /// The P-521 signature for the key at this position of the leaf is not valid.
    InvalidP521Signature(usize),
    /// The number of signatures is not the threshold of the leaf.
    WrongSignatureCount {
        /// The threshold of the leaf.
        expected: usize,
        /// The number of signatures.
        found: usize,
    },
    /// The signature checks exceed the budget which the witness size allows.
    SigopsBudgetExceeded,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sighash(e) => write!(f, "{e}"),
            Self::NotP2mr => f.write_str("the spent output is not a P2MR output"),
            Self::NotFinalized => f.write_str("the input is not finalized"),
            Self::WitnessTooShort => f.write_str("the witness has fewer than two elements"),
            Self::AnnexUnsupported => f.write_str("witnesses with an annex are not supported"),
            Self::InvalidCommitment => {
                f.write_str("the control block does not prove a leaf of the output")
            }
            Self::UnsupportedScript => f.write_str("the script is not a pk_mr or multi_mr leaf"),
            Self::WrongStackSize { expected, found } => {
                write!(
                    f,
                    "expected {expected} witness elements for the keys, found {found}"
                )
            }
            Self::StackElementTooLarge(size) => {
                write!(f, "a witness element of {size} bytes is too large")
            }
            Self::InvalidSignature(i) => write!(
                f,
                "the signature for key {i} has an invalid size or sighash type"
            ),
            Self::InvalidSecp256k1Signature(i) => {
                write!(f, "the secp256k1 signature for key {i} is not valid")
            }
            Self::InvalidShrincsSignature(i) => {
                write!(f, "the SHRINCS signature for key {i} is not valid")
            }
            Self::InvalidP521Signature(i) => {
                write!(f, "the P-521 signature for key {i} is not valid")
            }
            Self::WrongSignatureCount { expected, found } => {
                write!(f, "expected {expected} signatures, found {found}")
            }
            Self::SigopsBudgetExceeded => f.write_str("signature operations budget exceeded"),
        }
    }
}

impl core::error::Error for VerifyError {}

impl From<SighashError> for VerifyError {
    fn from(e: SighashError) -> Self {
        Self::Sighash(e)
    }
}

/// A valid P2MR spend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P2mrSpend {
    /// The leaf which was spent.
    pub leaf: MrLeaf,
    /// The hash of the leaf.
    pub leaf_hash: TapLeafHash,
    /// For each key of the leaf, in script order, whether it signed.
    pub signed: Vec<bool>,
    /// The SHRINCS keys which signed, with the signing path and one-time key each used.
    ///
    /// A stateful signature reveals the position of its one-time key. Seeing the same position
    /// twice for one key in different transactions means its state was reused.
    pub shrincs_signatures: Vec<(ShrincsPublicKey, SignatureKind)>,
}

/// Verifies input `input_index` of `tx` as a P2MR spend under hashcover's rules.
///
/// `prevouts` are the outputs spent by all inputs of `tx`, in order.
///
/// Only the leaf templates of [`MrLeaf`] are evaluated: any other script gives
/// [`VerifyError::UnsupportedScript`]. Checks follow the node's order: commitment, script
/// template, stack limits (elements over 520 bytes allowed only with `OP_CHECKSHRINCS*`),
/// validation weight (`50 + witness_size` budget, costing `50` ECC, `75` SHRINCS stateful, `750`
/// SHRINCS stateless, [`VALIDATION_WEIGHT_P521`] P-521), signature size/sighash, and signature
/// verification.
pub fn verify_p2mr_input(
    tx: &Transaction,
    input_index: usize,
    prevouts: &[TxOut],
) -> Result<P2mrSpend, VerifyError> {
    let txin = tx
        .input
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?;
    let prevout = prevouts
        .get(input_index)
        .ok_or(SighashError::MissingPrevout(input_index))?;
    if !is_p2mr(&prevout.script_pubkey) {
        return Err(VerifyError::NotP2mr);
    }

    let items: Vec<&[u8]> = txin.witness.iter().collect();
    if items.len() < 2 {
        return Err(VerifyError::WitnessTooShort);
    }
    if items.len() >= 3 && items[items.len() - 1].first() == Some(&TAPROOT_ANNEX_PREFIX) {
        return Err(VerifyError::AnnexUnsupported);
    }
    let script = Script::from_bytes(items[items.len() - 2]);
    let leaf_hash = verify_p2mr_commitment(&prevout.script_pubkey, script, items[items.len() - 1])
        .ok_or(VerifyError::InvalidCommitment)?;
    let leaf = MrLeaf::parse_script(script).ok_or(VerifyError::UnsupportedScript)?;

    let stack = &items[..items.len() - 2];
    if let Some(item) = stack
        .iter()
        .find(|item| item.len() > P2MR_MAX_STACK_ELEMENT_SIZE)
    {
        return Err(VerifyError::StackElementTooLarge(item.len()));
    }
    if stack.len() != leaf.keys().len() {
        return Err(VerifyError::WrongStackSize {
            expected: leaf.keys().len(),
            found: stack.len(),
        });
    }

    let mut sigops_budget = 50 + bitcoin::consensus::encode::serialize(&txin.witness).len() as i64;
    let all_prevouts = Prevouts::All(prevouts);
    let secp = Secp256k1::verification_only();
    let mut signed = Vec::with_capacity(leaf.keys().len());
    let mut shrincs_signatures = Vec::new();

    for (i, key) in leaf.keys().iter().enumerate() {
        let element = stack[stack.len() - 1 - i];
        if element.is_empty() {
            signed.push(false);
            continue;
        }
        let cost = match key {
            MrKey::Ecc(..) => SIGOPS_COST,
            MrKey::P521(..) => VALIDATION_WEIGHT_P521,
            MrKey::Shrincs(..) => {
                if element[0] == bdk_shrincs::FXMSS_HEIGHT {
                    VALIDATION_WEIGHT_SHRINCS_STATELESS
                } else {
                    VALIDATION_WEIGHT_SHRINCS_STATEFUL
                }
            }
        };
        sigops_budget -= cost;
        if sigops_budget < 0 {
            return Err(VerifyError::SigopsBudgetExceeded);
        }
        let sighash = |sighash_type| {
            p2mr_sighash(tx, input_index, &all_prevouts, leaf_hash, key, sighash_type)
                .ok()
                .map(|sighash| sighash.to_byte_array())
        };
        match check_signature(&secp, key, element, sighash) {
            Ok(Some(kind)) => {
                let pk = key
                    .shrincs()
                    .expect("a SHRINCS signature has a SHRINCS key");
                shrincs_signatures.push((ShrincsPublicKey::from_bytes(pk.to_bytes()), kind));
            }
            Ok(None) => {}
            Err(SignatureFailure::Encoding) => return Err(VerifyError::InvalidSignature(i)),
            Err(SignatureFailure::Secp256k1) => {
                return Err(VerifyError::InvalidSecp256k1Signature(i));
            }
            Err(SignatureFailure::Shrincs) => {
                return Err(VerifyError::InvalidShrincsSignature(i));
            }
            Err(SignatureFailure::P521) => {
                return Err(VerifyError::InvalidP521Signature(i));
            }
        }
        signed.push(true);
    }

    let found = signed.iter().filter(|s| **s).count();
    if found != leaf.k() {
        return Err(VerifyError::WrongSignatureCount {
            expected: leaf.k(),
            found,
        });
    }
    Ok(P2mrSpend {
        leaf,
        leaf_hash,
        signed,
        shrincs_signatures,
    })
}

/// Verifies a finalized input of `psbt` as a P2MR spend. See [`verify_p2mr_input`].
pub fn verify_finalized_psbt_input(
    psbt: &Psbt,
    input_index: usize,
) -> Result<P2mrSpend, VerifyError> {
    let prevouts = psbt_prevouts(psbt)?;
    let witness = psbt
        .inputs
        .get(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?
        .final_script_witness
        .clone()
        .ok_or(VerifyError::NotFinalized)?;
    let mut tx = psbt.unsigned_tx.clone();
    tx.input
        .get_mut(input_index)
        .ok_or(SighashError::InputIndexOutOfRange(input_index))?
        .witness = witness;
    verify_p2mr_input(&tx, input_index, &prevouts)
}

#[cfg(test)]
mod test {
    use bitcoin::taproot::LeafVersion;
    use bitcoin::{Amount, OutPoint, ScriptBuf, TxIn, absolute, transaction};

    use super::*;

    #[test]
    fn key_version_zero_matches_bip342_and_shrincs_uses_three() {
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::null(),
                    ..Default::default()
                },
                TxIn::default(),
            ],
            output: vec![TxOut {
                value: Amount::from_sat(5),
                script_pubkey: ScriptBuf::new(),
            }],
        };
        let prevouts = vec![
            TxOut {
                value: Amount::from_sat(10),
                script_pubkey: ScriptBuf::from(vec![0x51]),
            },
            TxOut {
                value: Amount::from_sat(20),
                script_pubkey: ScriptBuf::from(vec![0x52]),
            },
        ];
        let prevouts = Prevouts::All(&prevouts);
        let script = ScriptBuf::from(vec![0xac]);
        let leaf_ver = LeafVersion::from_consensus(P2MR_LEAF_VERSION).unwrap();
        let lh = TapLeafHash::from_script(&script, leaf_ver);
        let ecc_key = MrKey::Ecc(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
                .parse()
                .unwrap(),
        );
        let shrincs_key = MrKey::Shrincs(ShrincsPk::from_bytes([0x01; 48]));
        for (index, ty) in [
            (1, TapSighashType::Default),
            (1, TapSighashType::All),
            (1, TapSighashType::NonePlusAnyoneCanPay),
            (0, TapSighashType::SinglePlusAnyoneCanPay),
        ] {
            let expected = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(index, &prevouts, lh, ty)
                .unwrap();
            assert_eq!(
                p2mr_sighash(&tx, index, &prevouts, lh, &ecc_key, ty).unwrap(),
                expected
            );
            let shrincs = p2mr_sighash(&tx, index, &prevouts, lh, &shrincs_key, ty).unwrap();
            assert_ne!(shrincs, expected);
        }
        assert_eq!(
            p2mr_sighash(&tx, 2, &prevouts, lh, &shrincs_key, TapSighashType::Default),
            Err(SighashError::InputIndexOutOfRange(2))
        );
        assert_eq!(
            p2mr_sighash(&tx, 1, &prevouts, lh, &shrincs_key, TapSighashType::Single),
            Err(SighashError::Unsignable)
        );
    }
}
