// SPDX-License-Identifier: CC0-1.0

//! Pay-to-Merkle-Root (P2MR) descriptors with secp256k1, SHRINCS and P-521 keys.
//!
//! A P2MR output ([BIP 360]) is a witness program of version 2 (`OP_2 <32-byte Merkle root>`)
//! with no internal key and no key path. Every leaf uses standard Tapscript leaf version `0xc0`,
//! and its control block starts with `0xc1` followed by `32 * m` bytes of Merkle branch
//! (`0 <= m <= 128`, so single-leaf trees with `m = 0` are valid).
//!
//! Three key kinds are supported, without key-type bytes (the length tells them apart):
//!
//! | Key | Syntax | Bytes in script | Opcodes | `key_version` |
//! |:--|:--|:--|:--|:--|
//! | ECC | `<64 hex>` | 32-byte x-only secp256k1 key | `OP_CHECKSIG` / `OP_CHECKSIGADD` | `0x00` |
//! | SHRINCS | `shrincs(<96 hex>)` | 48-byte [SHRINCS] key | `OP_CHECKSHRINCS` / `OP_CHECKSHRINCSADD` | `0x03` |
//! | P-521 | `p521(KEY)` | 66-byte packed66 P-521 key | `OP_CHECKSIG` / `OP_CHECKSIGADD` | `0x04` |
//!
//! P-521 keys follow bip-p521-tapscript (Hashstone). `KEY` is a packed66 key or a libp521
//! extended public key with a path and wildcard; see [`super::p521`].
//!
//! Neither is a miniscript context, so a leaf is one of two fixed templates, a [`MrLeaf`]:
//!
//! * `pk_mr(KEY)`: `<KEY> OP_CHECKSIG` or `<KEY> OP_CHECKSHRINCS`;
//! * `multi_mr(k,KEY_1,...,KEY_n)`:
//!   `<KEY_1> OP_CHECK* <KEY_2> OP_CHECK*ADD ... <KEY_n> OP_CHECK*ADD <k> OP_NUMEQUAL`,
//!
//! where each key uses its own kind's opcode (`OP_CHECKSIG*` for 32-byte ECC keys and
//! `OP_CHECKSHRINCS*` for 48-byte SHRINCS keys). Both key kinds may be mixed in one `multi_mr`.
//!
//! The descriptor is `mr(TREE)`, where `TREE` is a leaf or `{TREE,TREE}`:
//!
//! ```text
//! mr({pk_mr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798),pk_mr(shrincs(8f2a...))})
//! ```
//!
//! # What to know
//!
//! * An ECC key in a descriptor string may be any [`DescriptorPublicKey`](crate::DescriptorPublicKey)
//!   (such as a 64-hex x-only key, an extended public key with optional `[fingerprint/path]`
//!   origin and non-hardened wildcard `/*`, or a BIP 389 multipath step `<0;1>/*`), while SHRINCS
//!   keys stay concrete (`shrincs(<96 hex>)`). Concrete leaf/tree APIs ([`MrKey`], [`MrLeaf`],
//!   [`MrTree`]) hold resolved 32-byte x-only ECC keys and 48-byte SHRINCS keys.
//! * This library does not sign or verify. A [`Satisfier`] supplies signatures through
//!   [`Satisfier::lookup_mr_sig`]; for a PSBT they are read from proprietary input fields, see
//!   [`PSBT_P2MR_PREFIX`].
//! * Both ECC and SHRINCS signatures omit the trailing sighash type byte for `SIGHASH_DEFAULT`
//!   (64 bytes for ECC; 5,777 bytes for stateless SHRINCS or 548..=4,619 bytes for stateful
//!   SHRINCS) and append 1 byte for an explicit, non-zero sighash type.
//!
//! [BIP 360]: https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki
//! [SHRINCS]: https://github.com/SHRINCS/shrincs-bip

use core::convert::{TryFrom, TryInto};
use core::fmt;
use core::str::FromStr;

use bitcoin::hashes::Hash as _;
use bitcoin::opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_NUMEQUAL};
use bitcoin::opcodes::{self, Opcode};
use bitcoin::script::{self, Instruction, PushBytesBuf};
use bitcoin::secp256k1::{self, XOnlyPublicKey};
use bitcoin::taproot::{LeafVersion, TapLeafHash, TapNodeHash};
use bitcoin::{Address, Network, Script, ScriptBuf, Weight, WitnessProgram, WitnessVersion};
use sync::Arc;

use super::checksum::{self, verify_checksum};
use super::key::{ConversionError, DefiniteDescriptorKey};
pub use super::p521::{
    P521DescriptorKey, P521Pk, P2MR_KEY_VERSION_P521, P521_PUBLIC_KEY_SIZE, P521_SIGNATURE_SIZE,
};
use crate::miniscript::context::ScriptContextError;
use crate::policy::semantic::Policy;
use crate::policy::Liftable;
use crate::prelude::*;
use crate::util::{varint_len, witness_size};
use crate::{
    expression, Error, ForEachKey, FromStrKey, MiniscriptKey, Satisfier, Threshold, ToPublicKey,
    TranslateErr, TranslatePk, Translator,
};

/// The consensus value of the tapscript leaf version used by P2MR (`0xc0`).
pub const P2MR_LEAF_VERSION: u8 = 0xc0;
/// The first byte of every P2MR control block (`0xc0 | 1`).
pub const P2MR_CONTROL_BYTE: u8 = P2MR_LEAF_VERSION | 1;
/// The tapscript opcode `OP_CHECKSHRINCS` (`0xd2`, redefining `OP_SUCCESS210`).
pub const OP_CHECKSHRINCS: Opcode = opcodes::all::OP_RETURN_210;
/// The tapscript opcode `OP_CHECKSHRINCSVERIFY` (`0xd3`, redefining `OP_SUCCESS211`).
pub const OP_CHECKSHRINCSVERIFY: Opcode = opcodes::all::OP_RETURN_211;
/// The tapscript opcode `OP_CHECKSHRINCSADD` (`0xd4`, redefining `OP_SUCCESS212`).
pub const OP_CHECKSHRINCSADD: Opcode = opcodes::all::OP_RETURN_212;
/// The `key_version` of the signature message for an ECC (x-only secp256k1) key.
pub const P2MR_KEY_VERSION_ECC: u8 = 0x00;
/// The `key_version` of the signature message for a SHRINCS key.
pub const P2MR_KEY_VERSION_SHRINCS: u8 = 0x03;
/// The byte size of an x-only secp256k1 public key.
pub const SECP256K1_PUBLIC_KEY_SIZE: usize = 32;
/// The byte size of a BIP 340 Schnorr signature over secp256k1, without a sighash type byte.
pub const SECP256K1_SIGNATURE_SIZE: usize = 64;
/// The maximum number of keys in a `multi_mr`.
pub const MR_MAX_KEYS: usize = 999;
/// The maximum depth of a leaf in the script tree.
pub const MR_MAX_DEPTH: usize = 128;
/// The PSBT proprietary key prefix of the P2MR input fields.
///
/// Two subtypes are defined:
///
/// * [`PSBT_P2MR_LEAF_SCRIPT_SUBTYPE`]: the key data is the control block of a leaf (the byte
///   `0xc1`, then the Merkle branch), the value is the leaf script. This is
///   `PSBT_IN_TAP_LEAF_SCRIPT` of BIP 371 for a control block without an internal key.
/// * [`PSBT_P2MR_SIG_SUBTYPE`]: the key data is the public key as the script pushes it (32, 48 or
///   66 bytes), then the 32-byte leaf hash; the value is the signature as it goes in the witness.
/// * [`PSBT_P2MR_P521_ORIGIN_SUBTYPE`] (inputs and outputs): the key data is a 66-byte P-521 key,
///   the value is the libp521 fingerprint of its root key (4 bytes), then each index of the path
///   from the root as a 4-byte little-endian integer. This is `PSBT_IN_TAP_BIP32_DERIVATION`
///   without the leaf hashes, for libp521 HD keys, which BIP 32 fields cannot hold.
pub const PSBT_P2MR_PREFIX: &[u8] = b"p2mr";
/// The PSBT proprietary subtype of a P2MR leaf script. See [`PSBT_P2MR_PREFIX`].
pub const PSBT_P2MR_LEAF_SCRIPT_SUBTYPE: u8 = 0x00;
/// The PSBT proprietary subtype of a P2MR signature. See [`PSBT_P2MR_PREFIX`].
pub const PSBT_P2MR_SIG_SUBTYPE: u8 = 0x01;
/// The PSBT proprietary subtype of the origin of a P-521 key. See [`PSBT_P2MR_PREFIX`].
///
/// PROVISIONAL (bdk-hashstone): a field of this fork only, until a PSBT extension for libp521 HD
/// keys is specified.
pub const PSBT_P2MR_P521_ORIGIN_SUBTYPE: u8 = 0x02;

/// The PSBT proprietary key under which the origin of the P-521 key `pk` is stored.
pub fn psbt_p521_origin_key(pk: &P521Pk) -> bitcoin::psbt::raw::ProprietaryKey {
    bitcoin::psbt::raw::ProprietaryKey {
        prefix: PSBT_P2MR_PREFIX.to_vec(),
        subtype: PSBT_P2MR_P521_ORIGIN_SUBTYPE,
        key: pk.as_bytes().to_vec(),
    }
}

/// Encodes a P-521 key origin as the value of [`psbt_p521_origin_key`].
pub fn encode_p521_origin(fingerprint: [u8; 4], path: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 4 * path.len());
    out.extend_from_slice(&fingerprint);
    for index in path {
        out.extend_from_slice(&index.to_le_bytes());
    }
    out
}

/// Decodes the value of [`psbt_p521_origin_key`]. `None` if it is malformed.
pub fn decode_p521_origin(value: &[u8]) -> Option<([u8; 4], Vec<u32>)> {
    if value.len() < 4 || value.len() % 4 != 0 {
        return None;
    }
    let fingerprint = value[..4].try_into().ok()?;
    let path = value[4..]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    Some((fingerprint, path))
}

fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return None;
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    };
    let mut out = [0u8; N];
    for (i, pair) in b.chunks(2).enumerate() {
        out[i] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Some(out)
}

/// The byte size of a SHRINCS public key.
pub const SHRINCS_PUBLIC_KEY_SIZE: usize = 48;
/// The maximum byte size of a SHRINCS signature (a stateless signature).
pub const SHRINCS_MAX_SIGNATURE_SIZE: usize = 5777;
/// The minimum byte size of a SHRINCS signature (the first stateful signature).
pub const SHRINCS_MIN_SIGNATURE_SIZE: usize = 548;

/// A 48-byte SHRINCS public key: `pk_seed || sl_root || sf_root`.
///
/// This crate treats the key as opaque bytes; it performs no SHRINCS cryptography.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ShrincsPk([u8; SHRINCS_PUBLIC_KEY_SIZE]);

impl ShrincsPk {
    /// Wraps a serialized SHRINCS public key.
    pub const fn from_bytes(bytes: [u8; SHRINCS_PUBLIC_KEY_SIZE]) -> Self { ShrincsPk(bytes) }

    /// Parses a SHRINCS public key from a slice of exactly 48 bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        <[u8; SHRINCS_PUBLIC_KEY_SIZE]>::try_from(bytes)
            .ok()
            .map(ShrincsPk)
    }

    /// The serialized public key.
    pub const fn to_bytes(self) -> [u8; SHRINCS_PUBLIC_KEY_SIZE] { self.0 }

    /// The serialized public key.
    pub const fn as_bytes(&self) -> &[u8; SHRINCS_PUBLIC_KEY_SIZE] { &self.0 }
}

impl fmt::Display for ShrincsPk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{:02x}", b)?;
        }
        Ok(())
    }
}

impl fmt::Debug for ShrincsPk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

impl FromStr for ShrincsPk {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        parse_hex(s)
            .map(ShrincsPk)
            .ok_or_else(|| Error::Unexpected(format!("invalid SHRINCS public key `{}`", s)))
    }
}

/// A public key in a P2MR leaf.
///
/// A new kind of key may be added in a future version: match with a wildcard arm, or use the
/// accessors ([`MrKey::secp256k1`], [`MrKey::shrincs`], [`MrKey::p521`], [`MrKey::key_version`]).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MrKey {
    /// A 32-byte x-only secp256k1 key.
    Ecc(XOnlyPublicKey),
    /// A 48-byte SHRINCS key.
    Shrincs(ShrincsPk),
    /// A 66-byte packed66 P-521 key, checked by `OP_CHECKSIG*` (bip-p521-tapscript).
    P521(P521Pk),
}

impl MrKey {
    /// The `key_version` of the signature message (the BIP 342 message extension) for this key:
    /// [`P2MR_KEY_VERSION_ECC`] (`0x00`) for secp256k1 and [`P2MR_KEY_VERSION_SHRINCS`] (`0x03`)
    /// for SHRINCS.
    pub fn key_version(&self) -> u8 {
        match self {
            MrKey::Ecc(..) => P2MR_KEY_VERSION_ECC,
            MrKey::Shrincs(..) => P2MR_KEY_VERSION_SHRINCS,
            MrKey::P521(..) => P2MR_KEY_VERSION_P521,
        }
    }

    /// The SHRINCS key, if the key has one.
    pub fn shrincs(&self) -> Option<&ShrincsPk> {
        match self {
            MrKey::Shrincs(pk) => Some(pk),
            MrKey::Ecc(..) | MrKey::P521(..) => None,
        }
    }

    /// The x-only secp256k1 key, if the key has one.
    pub fn secp256k1(&self) -> Option<&XOnlyPublicKey> {
        match self {
            MrKey::Ecc(pk) => Some(pk),
            MrKey::Shrincs(..) | MrKey::P521(..) => None,
        }
    }

    /// The P-521 key, if the key has one.
    pub fn p521(&self) -> Option<&P521Pk> {
        match self {
            MrKey::P521(pk) => Some(pk),
            MrKey::Ecc(..) | MrKey::Shrincs(..) => None,
        }
    }

    /// Whether the key is checked with `OP_CHECKSIG` / `OP_CHECKSIGADD` (secp256k1 and P-521)
    /// rather than `OP_CHECKSHRINCS` / `OP_CHECKSHRINCSADD`.
    pub fn uses_checksig(&self) -> bool { !matches!(self, MrKey::Shrincs(..)) }

    /// The size of the key as pushed in script, excluding the push opcode.
    pub fn encoded_len(&self) -> usize {
        match self {
            MrKey::Ecc(..) => SECP256K1_PUBLIC_KEY_SIZE,
            MrKey::Shrincs(..) => SHRINCS_PUBLIC_KEY_SIZE,
            MrKey::P521(..) => P521_PUBLIC_KEY_SIZE,
        }
    }

    /// The key bytes as pushed in script.
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            MrKey::Ecc(pk) => pk.serialize().to_vec(),
            MrKey::Shrincs(pk) => pk.as_bytes().to_vec(),
            MrKey::P521(pk) => pk.as_bytes().to_vec(),
        }
    }

    /// Parses a key as pushed in a leaf script (`32` bytes for an x-only secp256k1 key, `48` bytes
    /// for a SHRINCS key, `66` bytes for a P-521 key). Returns `None` for keys of any other size
    /// or keys which are not valid points.
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        match bytes.len() {
            SECP256K1_PUBLIC_KEY_SIZE => XOnlyPublicKey::from_slice(bytes).ok().map(MrKey::Ecc),
            SHRINCS_PUBLIC_KEY_SIZE => ShrincsPk::from_slice(bytes).map(MrKey::Shrincs),
            P521_PUBLIC_KEY_SIZE => P521Pk::from_slice(bytes).map(MrKey::P521),
            _ => None,
        }
    }

    /// The maximum size of a signature by this key as it goes in the witness, without its length
    /// prefix, assuming SHRINCS signatures (including their optional sighash type byte) are at most
    /// `shrincs_sig_size` bytes.
    ///
    /// ECC and P-521 signatures are counted with an explicit sighash type byte (`65` bytes, and
    /// [`P521_SIGNATURE_SIZE`]` + 1`).
    pub fn max_sig_size(&self, shrincs_sig_size: usize) -> usize {
        match self {
            MrKey::Ecc(..) => SECP256K1_SIGNATURE_SIZE + 1,
            MrKey::Shrincs(..) => shrincs_sig_size,
            MrKey::P521(..) => P521_SIGNATURE_SIZE + 1,
        }
    }

    /// The PSBT proprietary key under which a signature by this key for `leaf_hash` is stored.
    pub fn psbt_sig_key(&self, leaf_hash: &TapLeafHash) -> bitcoin::psbt::raw::ProprietaryKey {
        let mut key = self.to_bytes();
        key.extend_from_slice(leaf_hash.as_byte_array());
        bitcoin::psbt::raw::ProprietaryKey {
            prefix: PSBT_P2MR_PREFIX.to_vec(),
            subtype: PSBT_P2MR_SIG_SUBTYPE,
            key,
        }
    }
}

// Parses 64 hex characters of an x-only secp256k1 key, which must be a valid point.
fn parse_secp256k1(s: &str) -> Result<XOnlyPublicKey, Error> {
    parse_hex::<SECP256K1_PUBLIC_KEY_SIZE>(s)
        .and_then(|bytes| XOnlyPublicKey::from_slice(&bytes).ok())
        .ok_or_else(|| Error::Unexpected(format!("invalid x-only secp256k1 public key `{}`", s)))
}

impl fmt::Display for MrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MrKey::Ecc(pk) => write!(f, "{}", pk),
            MrKey::Shrincs(pk) => write!(f, "shrincs({})", pk),
            MrKey::P521(pk) => write!(f, "p521({})", pk),
        }
    }
}

impl fmt::Debug for MrKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

// The opcode that checks `key` in a leaf: the first key's opcode, or the `ADD` form after it.
fn leaf_opcode(key: &MrKey, first: bool) -> Opcode {
    match (key.uses_checksig(), first) {
        (true, true) => OP_CHECKSIG,
        (true, false) => OP_CHECKSIGADD,
        (false, true) => OP_CHECKSHRINCS,
        (false, false) => OP_CHECKSHRINCSADD,
    }
}

fn leaf_script_size(encoded_lens: impl Iterator<Item = usize>, k: Option<usize>) -> usize {
    let keys: usize = encoded_lens
        .map(|len| (if len < 76 { 1 } else { 2 }) + len + 1)
        .sum();
    match k {
        None => keys,
        Some(k) => keys + script::Builder::new().push_int(k as i64).len() + 1,
    }
}

fn leaf_max_satisfaction_size(max_sig_sizes: impl Iterator<Item = usize>, k: usize) -> usize {
    let mut sizes: Vec<usize> = max_sig_sizes.map(|size| varint_len(size) + size).collect();
    sizes.sort_unstable_by(|a, b| b.cmp(a));
    // Keys which do not sign take an empty witness item, which is one byte.
    sizes[..k].iter().sum::<usize>() + (sizes.len() - k)
}

fn leaf_witness_size_parts(depth: usize, script_len: usize, elems: usize, sat_len: usize) -> usize {
    let cb_len = 1 + 32 * depth;
    // Witness item count varint difference over an empty witness (already counted without witness).
    (varint_len(elems + 2) - varint_len(0))
        + sat_len
        + varint_len(script_len)
        + script_len
        + varint_len(cb_len)
        + cb_len
}

fn check_multi_leaf<K: PartialEq + fmt::Display>(k: usize, keys: &[K]) -> Result<(), Error> {
    if k == 0 || k > keys.len() || keys.len() > MR_MAX_KEYS {
        return Err(Error::Unexpected(format!(
            "invalid multi_mr threshold {} of {}",
            k,
            keys.len()
        )));
    }
    for (i, key) in keys.iter().enumerate() {
        if keys[..i].contains(key) {
            return Err(Error::Unexpected(format!("duplicate key {} in multi_mr", key)));
        }
    }
    Ok(())
}

fn fmt_leaf<K: fmt::Display>(
    f: &mut fmt::Formatter<'_>,
    k: Option<usize>,
    keys: &[K],
) -> fmt::Result {
    match k {
        None => write!(f, "pk_mr({})", keys[0]),
        Some(k) => {
            write!(f, "multi_mr({}", k)?;
            for key in keys {
                write!(f, ",{}", key)?;
            }
            f.write_str(")")
        }
    }
}

/// A P2MR leaf: a single key or a `k`-of-`n` threshold. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MrLeaf {
    /// `None` for `pk_mr`, the threshold for `multi_mr`.
    k: Option<usize>,
    keys: Vec<MrKey>,
}

impl MrLeaf {
    /// A `pk_mr(KEY)` leaf: `<KEY> OP_CHECKSIG` or `<KEY> OP_CHECKSHRINCS`.
    pub fn single(key: MrKey) -> Self { MrLeaf { k: None, keys: vec![key] } }

    /// A `multi_mr(k,KEY_1,...,KEY_n)` leaf.
    ///
    /// Errors unless `1 <= k <= n <= MR_MAX_KEYS` and all keys are distinct.
    pub fn multi(k: usize, keys: Vec<MrKey>) -> Result<Self, Error> {
        check_multi_leaf(k, &keys)?;
        Ok(MrLeaf { k: Some(k), keys })
    }

    /// The number of signatures required.
    pub fn k(&self) -> usize { self.k.unwrap_or(1) }

    /// The keys, in script order.
    pub fn keys(&self) -> &[MrKey] { &self.keys }

    /// Whether this is a `pk_mr` leaf, as opposed to a `multi_mr` leaf.
    pub fn is_single(&self) -> bool { self.k.is_none() }

    /// The tapscript leaf version of this leaf (`0xc0`).
    pub fn leaf_version(&self) -> LeafVersion { LeafVersion::TapScript }

    /// The size in bytes of the leaf script.
    pub fn script_size(&self) -> usize {
        leaf_script_size(self.keys.iter().map(MrKey::encoded_len), self.k)
    }

    /// The number of witness stack elements consumed by the script: one per key.
    pub fn max_satisfaction_witness_elements(&self) -> usize { self.keys.len() }

    /// The maximum size in bytes of the witness items satisfying the script, including their
    /// length prefixes, assuming SHRINCS signatures (including their optional sighash type byte)
    /// are at most `shrincs_sig_size` bytes.
    pub fn max_satisfaction_size(&self, shrincs_sig_size: usize) -> usize {
        leaf_max_satisfaction_size(
            self.keys
                .iter()
                .map(|key| key.max_sig_size(shrincs_sig_size)),
            self.k(),
        )
    }

    /// Encodes the leaf script.
    pub fn encode(&self) -> ScriptBuf {
        let mut builder = script::Builder::new();
        for (i, key) in self.keys.iter().enumerate() {
            let push = PushBytesBuf::try_from(key.to_bytes()).expect("keys are short");
            let op = leaf_opcode(key, i == 0);
            builder = builder.push_slice(push).push_opcode(op);
        }
        if let Some(k) = self.k {
            builder = builder.push_int(k as i64).push_opcode(OP_NUMEQUAL);
        }
        builder.into_script()
    }

    /// The leaf hash of the script under leaf version `0xc0`.
    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.encode(), self.leaf_version())
    }

    /// Builds the witness stack items which satisfy the script (excluding the script and control
    /// block), using the signatures `satisfier` has for the leaf. If more than `k` signatures are
    /// available the smallest ones are used. Returns `None` if fewer than `k` are available.
    pub fn satisfy<Pk, S>(&self, satisfier: &S) -> Option<Vec<Vec<u8>>>
    where
        Pk: MiniscriptKey + ToPublicKey,
        S: Satisfier<Pk>,
    {
        let leaf_hash = self.leaf_hash();
        let mut sigs: Vec<Option<Vec<u8>>> = self
            .keys
            .iter()
            .map(|key| satisfier.lookup_mr_sig(key, &leaf_hash))
            .collect();

        // Keep the `k` smallest signatures; an empty item means "this key does not sign".
        let mut available: Vec<(usize, usize)> = sigs
            .iter()
            .enumerate()
            .filter_map(|(i, sig)| sig.as_ref().map(|sig| (sig.len(), i)))
            .collect();
        if available.len() < MrLeaf::k(self) {
            return None;
        }
        available.sort_unstable();
        for (_, i) in available.drain(MrLeaf::k(self)..) {
            sigs[i] = None;
        }
        // The signature for the first key is consumed first, so it is the top of the stack.
        Some(
            sigs.into_iter()
                .rev()
                .map(Option::unwrap_or_default)
                .collect(),
        )
    }

    /// Parses a leaf script of version `0xc0` which follows one of the two templates.
    /// Returns `None` for any other script, including mismatched key-size and opcode pairs.
    pub fn parse_script(script: &Script) -> Option<Self> {
        let mut instructions = script.instructions_minimal();
        let mut keys = Vec::new();
        loop {
            let key = match instructions.next()?.ok()? {
                Instruction::PushBytes(bytes) if !keys.is_empty() => {
                    match MrKey::from_bytes(bytes.as_bytes()) {
                        Some(key) => key,
                        // Not a key: this must be the threshold.
                        None => {
                            let k = script::read_scriptint(bytes.as_bytes()).ok()?;
                            return Self::parse_tail(k, keys, instructions);
                        }
                    }
                }
                Instruction::PushBytes(bytes) => MrKey::from_bytes(bytes.as_bytes())?,
                Instruction::Op(op) if !keys.is_empty() => {
                    let k = Instruction::Op(op).script_num()?;
                    return Self::parse_tail(k, keys, instructions);
                }
                Instruction::Op(..) => return None,
            };
            let expected = leaf_opcode(&key, keys.is_empty());
            if instructions.next()?.ok()?.opcode()? != expected {
                return None;
            }
            keys.push(key);
            if instructions.as_script().is_empty() {
                // `<KEY> OP_CHECKSIG` or `<KEY> OP_CHECKSHRINCS` only: a pk_mr leaf.
                return if keys.len() == 1 {
                    Some(Self::single(keys.remove(0)))
                } else {
                    None
                };
            }
        }
    }

    fn parse_tail(
        k: i64,
        keys: Vec<MrKey>,
        mut instructions: script::Instructions<'_>,
    ) -> Option<Self> {
        if instructions.next()?.ok()?.opcode()? != OP_NUMEQUAL || instructions.next().is_some() {
            return None;
        }
        let k = usize::try_from(k).ok()?;
        Self::multi(k, keys).ok()
    }

    fn from_tree(top: &expression::Tree) -> Result<Self, Error> {
        let leaf = MrTreeLeaf::from_tree_with(top, parse_secp256k1)?;
        let keys: Vec<MrKey> = leaf
            .keys
            .into_iter()
            .map(|k| match k {
                MrTreeKey::Ecc(pk) => Ok(MrKey::Ecc(pk)),
                MrTreeKey::Shrincs(pk) => Ok(MrKey::Shrincs(pk)),
                MrTreeKey::P521(key) => key.definite_key().map(MrKey::P521).ok_or_else(|| {
                    Error::Unexpected(format!("P-521 key `{}` is not concrete", key))
                }),
            })
            .collect::<Result<_, _>>()?;
        match leaf.k {
            None => Ok(Self::single(keys.into_iter().next().expect("single leaf has 1 key"))),
            Some(k) => Self::multi(k, keys),
        }
    }
}

impl FromStr for MrLeaf {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        expression::check_valid_chars(s)?;
        let tree = expression::Tree::from_str(s)?;
        Self::from_tree(&tree)
    }
}

impl fmt::Display for MrLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt_leaf(f, self.k, &self.keys)
    }
}

impl fmt::Debug for MrLeaf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

/// The script tree of a P2MR output.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum MrTree {
    /// A leaf.
    Leaf(Arc<MrLeaf>),
    /// Two subtrees.
    Branch(Arc<MrTree>, Arc<MrTree>),
}

impl MrTree {
    /// A tree of one leaf.
    pub fn leaf(leaf: MrLeaf) -> Self { MrTree::Leaf(Arc::new(leaf)) }

    /// A tree of two subtrees.
    pub fn combine(left: MrTree, right: MrTree) -> Self {
        MrTree::Branch(Arc::new(left), Arc::new(right))
    }

    /// The depth of the deepest leaf: zero for a tree of a single leaf.
    pub fn height(&self) -> usize {
        match self {
            MrTree::Leaf(..) => 0,
            MrTree::Branch(left, right) => 1 + core::cmp::max(left.height(), right.height()),
        }
    }

    // The hash of the node, and every leaf below it with its Merkle branch up to the node.
    fn walk<'a>(&'a self, leaves: &mut Vec<(&'a MrLeaf, Vec<TapNodeHash>)>) -> TapNodeHash {
        match self {
            MrTree::Leaf(leaf) => {
                leaves.push((leaf, Vec::new()));
                TapNodeHash::from(leaf.leaf_hash())
            }
            MrTree::Branch(left, right) => {
                let start = leaves.len();
                let left_hash = left.walk(leaves);
                let mid = leaves.len();
                let right_hash = right.walk(leaves);
                for (_, branch) in &mut leaves[start..mid] {
                    branch.push(right_hash);
                }
                for (_, branch) in &mut leaves[mid..] {
                    branch.push(left_hash);
                }
                TapNodeHash::from_node_hashes(left_hash, right_hash)
            }
        }
    }
}

impl fmt::Display for MrTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MrTree::Leaf(leaf) => write!(f, "{}", leaf),
            MrTree::Branch(left, right) => write!(f, "{{{},{}}}", left, right),
        }
    }
}

impl fmt::Debug for MrTree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

/// Whether `script_pubkey` is a P2MR output: `OP_2 <32 bytes>`.
pub fn is_p2mr(script_pubkey: &Script) -> bool {
    let bytes = script_pubkey.as_bytes();
    bytes.len() == 34 && bytes[0] == 0x52 && bytes[1] == 0x20
}

/// Checks that a serialized control block proves that `script` is a `0xc0` leaf of the P2MR
/// output `script_pubkey`, and returns the leaf hash.
///
/// Returns `None` if the output is not P2MR, if the control block is malformed (`first != 0xc1`,
/// branch length not a multiple of 32, or depth above [`MR_MAX_DEPTH`]), or if the Merkle root
/// does not match. Single-leaf trees (`control_block == [0xc1]`, depth `0`) are valid.
pub fn verify_p2mr_commitment(
    script_pubkey: &Script,
    script: &Script,
    control_block: &[u8],
) -> Option<TapLeafHash> {
    if !is_p2mr(script_pubkey) {
        return None;
    }
    let (&first, branch) = control_block.split_first()?;
    if first != P2MR_CONTROL_BYTE || branch.len() % 32 != 0 || branch.len() / 32 > MR_MAX_DEPTH {
        return None;
    }
    let leaf_hash = TapLeafHash::from_script(script, LeafVersion::TapScript);
    let mut node = TapNodeHash::from(leaf_hash);
    for sibling in branch.chunks_exact(32) {
        node = TapNodeHash::from_node_hashes(node, TapNodeHash::from_slice(sibling).ok()?);
    }
    if node.as_byte_array()[..] == script_pubkey.as_bytes()[2..] {
        Some(leaf_hash)
    } else {
        None
    }
}

/// The PSBT proprietary key under which the leaf script proven by `control_block` is stored.
pub fn psbt_leaf_script_key(control_block: &[u8]) -> bitcoin::psbt::raw::ProprietaryKey {
    bitcoin::psbt::raw::ProprietaryKey {
        prefix: PSBT_P2MR_PREFIX.to_vec(),
        subtype: PSBT_P2MR_LEAF_SCRIPT_SUBTYPE,
        key: control_block.to_vec(),
    }
}

/// A leaf of an [`Mr`] descriptor with what a spend through it needs.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MrLeafInfo<'a> {
    /// The leaf.
    pub leaf: &'a MrLeaf,
    /// The depth of the leaf in the tree.
    pub depth: usize,
    /// The leaf script.
    pub script: ScriptBuf,
    /// The leaf hash.
    pub leaf_hash: TapLeafHash,
    /// The serialized control block: `0xc1`, then the Merkle branch.
    pub control_block: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MrTreeKey<Pk> {
    Ecc(Pk),
    Shrincs(ShrincsPk),
    P521(P521DescriptorKey),
}

impl<Pk: fmt::Display> fmt::Display for MrTreeKey<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MrTreeKey::Ecc(pk) => pk.fmt(f),
            MrTreeKey::Shrincs(pk) => write!(f, "shrincs({})", pk),
            MrTreeKey::P521(key) => write!(f, "p521({})", key),
        }
    }
}

impl<Pk> MrTreeKey<Pk> {
    fn from_tree_with<F>(tree: &expression::Tree, parse_ecc: F) -> Result<Self, Error>
    where
        F: FnOnce(&str) -> Result<Pk, Error>,
    {
        if tree.name == "shrincs" {
            if tree.args.len() != 1 {
                return Err(Error::Unexpected("shrincs() takes exactly one key".to_string()));
            }
            expression::terminal(&tree.args[0], ShrincsPk::from_str).map(MrTreeKey::Shrincs)
        } else if tree.name == "p521" {
            if tree.args.len() != 1 {
                return Err(Error::Unexpected("p521() takes exactly one key".to_string()));
            }
            expression::terminal(&tree.args[0], P521DescriptorKey::from_str).map(MrTreeKey::P521)
        } else if tree.args.is_empty() {
            expression::terminal(tree, parse_ecc).map(MrTreeKey::Ecc)
        } else {
            Err(Error::Unexpected(format!(
                "{}[#{} args] while parsing a P2MR key: expected a key, shrincs(KEY) or p521(KEY)",
                tree.name,
                tree.args.len()
            )))
        }
    }

    fn encoded_len(&self) -> usize {
        match self {
            MrTreeKey::Ecc(..) => SECP256K1_PUBLIC_KEY_SIZE,
            MrTreeKey::Shrincs(..) => SHRINCS_PUBLIC_KEY_SIZE,
            MrTreeKey::P521(..) => P521_PUBLIC_KEY_SIZE,
        }
    }

    fn max_sig_size(&self, shrincs_sig_size: usize) -> usize {
        match self {
            MrTreeKey::Ecc(..) => SECP256K1_SIGNATURE_SIZE + 1,
            MrTreeKey::Shrincs(..) => shrincs_sig_size,
            MrTreeKey::P521(..) => P521_SIGNATURE_SIZE + 1,
        }
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
struct MrTreeLeaf<Pk> {
    k: Option<usize>,
    keys: Vec<MrTreeKey<Pk>>,
}

impl<Pk: PartialEq + fmt::Display> MrTreeLeaf<Pk> {
    fn new(k: Option<usize>, keys: Vec<MrTreeKey<Pk>>) -> Result<Self, Error> {
        if let Some(k) = k {
            check_multi_leaf(k, &keys)?;
        }
        Ok(MrTreeLeaf { k, keys })
    }

    fn from_tree_with<F>(top: &expression::Tree, mut parse_ecc: F) -> Result<Self, Error>
    where
        F: FnMut(&str) -> Result<Pk, Error>,
    {
        match (top.name, top.args.len()) {
            ("pk_mr", 1) => {
                Ok(Self { k: None, keys: vec![MrTreeKey::from_tree_with(&top.args[0], parse_ecc)?] })
            }
            ("multi_mr", n) if n >= 2 => {
                let k = expression::terminal(&top.args[0], expression::parse_num)? as usize;
                let keys = top.args[1..]
                    .iter()
                    .map(|arg| MrTreeKey::from_tree_with(arg, &mut parse_ecc))
                    .collect::<Result<Vec<_>, _>>()?;
                Self::new(Some(k), keys)
            }
            _ => Err(Error::Unexpected(format!(
                "{}[#{} args] while parsing a P2MR leaf: expected pk_mr(KEY) or multi_mr(k,KEY,...)",
                top.name,
                top.args.len()
            ))),
        }
    }
}

impl<Pk: fmt::Display> fmt::Display for MrTreeLeaf<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt_leaf(f, self.k, &self.keys) }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum MrTreeNode<Pk> {
    Leaf(Arc<MrTreeLeaf<Pk>>),
    Branch(Arc<MrTreeNode<Pk>>, Arc<MrTreeNode<Pk>>),
}

impl<Pk: MiniscriptKey> MrTreeNode<Pk> {
    fn from_concrete(tree: &MrTree) -> Self
    where
        Pk: From<XOnlyPublicKey>,
    {
        match tree {
            MrTree::Leaf(leaf) => {
                let keys = leaf.keys().iter().map(|k| match k {
                    MrKey::Ecc(xonly) => MrTreeKey::Ecc(Pk::from(*xonly)),
                    MrKey::Shrincs(pk) => MrTreeKey::Shrincs(*pk),
                    MrKey::P521(pk) => MrTreeKey::P521(P521DescriptorKey::from(*pk)),
                }).collect();
                MrTreeNode::Leaf(Arc::new(MrTreeLeaf { k: leaf.k, keys }))
            }
            MrTree::Branch(l, r) => {
                MrTreeNode::Branch(Arc::new(Self::from_concrete(l)), Arc::new(Self::from_concrete(r)))
            }
        }
    }

    fn build_concrete<F>(&self, convert: &mut F) -> Result<Option<MrTree>, Error>
    where
        F: FnMut(&Pk) -> Result<Option<XOnlyPublicKey>, Error>,
    {
        match self {
            MrTreeNode::Leaf(leaf) => {
                let mut keys = Vec::with_capacity(leaf.keys.len());
                for key in &leaf.keys {
                    match key {
                        MrTreeKey::Ecc(pk) => match convert(pk)? {
                            Some(xonly) => keys.push(MrKey::Ecc(xonly)),
                            None => return Ok(None),
                        },
                        MrTreeKey::Shrincs(pk) => keys.push(MrKey::Shrincs(*pk)),
                        MrTreeKey::P521(key) => match key.definite_key() {
                            Some(pk) => keys.push(MrKey::P521(pk)),
                            None => return Ok(None),
                        },
                    }
                }
                let concrete = match leaf.k {
                    None => MrLeaf::single(keys.into_iter().next().expect("1 key")),
                    Some(k) => MrLeaf::multi(k, keys)?,
                };
                Ok(Some(MrTree::leaf(concrete)))
            }
            MrTreeNode::Branch(l, r) => match (l.build_concrete(convert)?, r.build_concrete(convert)?) {
                (Some(l), Some(r)) => Ok(Some(MrTree::combine(l, r))),
                _ => Ok(None),
            },
        }
    }

    fn try_concrete(&self) -> Result<Option<MrTree>, Error> {
        let secp = secp256k1::Secp256k1::verification_only();
        self.build_concrete(&mut |pk| {
            let def = match DefiniteDescriptorKey::from_str(&pk.to_string()) {
                Ok(def) => def,
                Err(_) => return Ok(None),
            };
            Ok(def.derive_public_key(&secp).ok().map(|p| XOnlyPublicKey::from(p.inner)))
        })
    }

    fn height(&self) -> usize {
        match self {
            MrTreeNode::Leaf(..) => 0,
            MrTreeNode::Branch(l, r) => 1 + core::cmp::max(l.height(), r.height()),
        }
    }

    fn collect_leaves<'a>(&'a self, depth: usize, out: &mut Vec<(usize, &'a MrTreeLeaf<Pk>)>) {
        match self {
            MrTreeNode::Leaf(leaf) => out.push((depth, leaf)),
            MrTreeNode::Branch(l, r) => {
                l.collect_leaves(depth + 1, out);
                r.collect_leaves(depth + 1, out);
            }
        }
    }

    fn for_each_key<'a, F: FnMut(&'a Pk) -> bool>(&'a self, pred: &mut F) -> bool {
        match self {
            MrTreeNode::Leaf(leaf) => leaf.keys.iter().all(|key| match key {
                MrTreeKey::Ecc(pk) => pred(pk),
                MrTreeKey::Shrincs(..) | MrTreeKey::P521(..) => true,
            }),
            MrTreeNode::Branch(l, r) => l.for_each_key(pred) && r.for_each_key(pred),
        }
    }

    fn translate_pk<T, Q, E>(&self, t: &mut T) -> Result<MrTreeNode<Q>, TranslateErr<E>>
    where
        T: Translator<Pk, Q, E>,
        Q: MiniscriptKey,
    {
        match self {
            MrTreeNode::Leaf(leaf) => {
                let keys = leaf.keys.iter().map(|key| match key {
                    MrTreeKey::Ecc(pk) => t.pk(pk).map(MrTreeKey::Ecc),
                    MrTreeKey::Shrincs(pk) => Ok(MrTreeKey::Shrincs(*pk)),
                    MrTreeKey::P521(key) => Ok(MrTreeKey::P521(key.clone())),
                }).collect::<Result<Vec<_>, _>>()?;
                Ok(MrTreeNode::Leaf(Arc::new(MrTreeLeaf { k: leaf.k, keys })))
            }
            MrTreeNode::Branch(l, r) => {
                Ok(MrTreeNode::Branch(Arc::new(l.translate_pk(t)?), Arc::new(r.translate_pk(t)?)))
            }
        }
    }

    fn p521_at_derivation_index(&self, index: u32) -> Result<Self, ConversionError> {
        match self {
            MrTreeNode::Leaf(leaf) => {
                let keys = leaf
                    .keys
                    .iter()
                    .map(|key| match key {
                        MrTreeKey::P521(key) => key.at_derivation_index(index).map(MrTreeKey::P521),
                        other => Ok(other.clone()),
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(MrTreeNode::Leaf(Arc::new(MrTreeLeaf { k: leaf.k, keys })))
            }
            MrTreeNode::Branch(l, r) => Ok(MrTreeNode::Branch(
                Arc::new(l.p521_at_derivation_index(index)?),
                Arc::new(r.p521_at_derivation_index(index)?),
            )),
        }
    }

    fn has_p521_wildcard(&self) -> bool {
        match self {
            MrTreeNode::Leaf(leaf) => leaf
                .keys
                .iter()
                .any(|key| matches!(key, MrTreeKey::P521(k) if k.has_wildcard())),
            MrTreeNode::Branch(l, r) => l.has_p521_wildcard() || r.has_p521_wildcard(),
        }
    }
}

impl<Pk: FromStrKey> MrTreeNode<Pk> {
    fn from_tree(tree: &expression::Tree) -> Result<Self, Error> {
        match tree {
            expression::Tree { name, args } if !name.is_empty() && args.is_empty() => {
                expression::check_valid_chars(name)?;
                let parsed = expression::Tree::from_str(name)?;
                let leaf = MrTreeLeaf::from_tree_with(&parsed, |s| {
                    Pk::from_str(s).map_err(|e| Error::Unexpected(e.to_string()))
                })?;
                Ok(MrTreeNode::Leaf(Arc::new(leaf)))
            }
            expression::Tree { name, args } if name.is_empty() && args.len() == 2 => {
                Ok(MrTreeNode::Branch(Arc::new(Self::from_tree(&args[0])?), Arc::new(Self::from_tree(&args[1])?)))
            }
            _ => Err(Error::Unexpected(
                "unknown format for the script tree while parsing a P2MR descriptor".to_string(),
            )),
        }
    }
}

impl<Pk: MiniscriptKey> fmt::Display for MrTreeNode<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            MrTreeNode::Leaf(leaf) => write!(f, "{}", leaf),
            MrTreeNode::Branch(l, r) => write!(f, "{{{},{}}}", l, r),
        }
    }
}

impl<Pk: MiniscriptKey> fmt::Debug for MrTreeNode<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

/// A Pay-to-Merkle-Root descriptor: `mr(TREE)`. See the [module documentation](self).
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mr<Pk: MiniscriptKey> {
    tree: MrTreeNode<Pk>,
    concrete: Option<MrTree>,
}

impl<Pk: MiniscriptKey> Mr<Pk> {
    /// Creates a P2MR descriptor from its concrete script tree.
    ///
    /// Errors if the tree is deeper than [`MR_MAX_DEPTH`]. Single-leaf trees (depth `0`) are valid.
    pub fn new(tree: MrTree) -> Result<Self, Error>
    where
        Pk: From<XOnlyPublicKey>,
    {
        if tree.height() > MR_MAX_DEPTH {
            Err(Error::MaxRecursiveDepthExceeded)
        } else {
            Ok(Mr { tree: MrTreeNode::from_concrete(&tree), concrete: Some(tree) })
        }
    }

    fn from_tree_node(tree: MrTreeNode<Pk>) -> Result<Self, Error> {
        if tree.height() > MR_MAX_DEPTH {
            return Err(Error::MaxRecursiveDepthExceeded);
        }
        let (mut num_paths, mut path_mismatch, mut uncompressed) = (None, false, false);
        tree.for_each_key(&mut |pk| {
            uncompressed |= pk.is_uncompressed();
            match pk.num_der_paths() {
                0 | 1 => {}
                n => match num_paths {
                    None => num_paths = Some(n),
                    Some(prev) if prev != n => path_mismatch = true,
                    Some(_) => {}
                },
            }
            true
        });
        if uncompressed {
            return Err(Error::ContextError(ScriptContextError::UncompressedKeysNotAllowed));
        }
        if path_mismatch {
            return Err(Error::MultipathDescLenMismatch);
        }
        let concrete = tree.try_concrete()?;
        Ok(Mr { tree, concrete })
    }

    fn concrete_tree(&self) -> &MrTree {
        self.concrete
            .as_ref()
            .expect("P2MR descriptor contains non-concrete or wildcard keys; derive an index first")
    }

    fn leaves_from(tree: &MrTree) -> Vec<MrLeafInfo<'_>> {
        let mut leaves = Vec::new();
        tree.walk(&mut leaves);
        leaves
            .into_iter()
            .map(|(leaf, branch)| {
                let mut control_block = Vec::with_capacity(1 + 32 * branch.len());
                control_block.push(P2MR_CONTROL_BYTE);
                for hash in &branch {
                    control_block.extend_from_slice(hash.as_byte_array());
                }
                MrLeafInfo {
                    leaf,
                    depth: branch.len(),
                    script: leaf.encode(),
                    leaf_hash: leaf.leaf_hash(),
                    control_block,
                }
            })
            .collect()
    }

    pub(crate) fn leaf_ecc_keys(&self) -> Vec<Vec<Option<&Pk>>> {
        let mut leaves = Vec::new();
        self.tree.collect_leaves(0, &mut leaves);
        leaves
            .into_iter()
            .map(|(_, leaf)| {
                leaf.keys
                    .iter()
                    .map(|k| match k {
                        MrTreeKey::Ecc(pk) => Some(pk),
                        MrTreeKey::Shrincs(..) | MrTreeKey::P521(..) => None,
                    })
                    .collect()
            })
            .collect()
    }

    /// The P-521 descriptor keys of each leaf in depth-first order, `None` for other keys: the
    /// counterpart of [`Mr::leaves`] for filling in PSBT key origins.
    pub fn leaf_p521_keys(&self) -> Vec<Vec<Option<&P521DescriptorKey>>> {
        let mut leaves = Vec::new();
        self.tree.collect_leaves(0, &mut leaves);
        leaves
            .into_iter()
            .map(|(_, leaf)| {
                leaf.keys
                    .iter()
                    .map(|k| match k {
                        MrTreeKey::P521(key) => Some(key),
                        MrTreeKey::Ecc(..) | MrTreeKey::Shrincs(..) => None,
                    })
                    .collect()
            })
            .collect()
    }

    /// Whether a P-521 key of the descriptor ends in a wildcard.
    pub fn has_p521_wildcard(&self) -> bool { self.tree.has_p521_wildcard() }

    /// Replaces the wildcard of every P-521 key with `index`. ECC keys are left as they are:
    /// [`Descriptor::at_derivation_index`](crate::Descriptor::at_derivation_index) calls this,
    /// then derives the ECC keys at the same index.
    pub fn p521_at_derivation_index(&self, index: u32) -> Result<Self, ConversionError> {
        let tree = self.tree.p521_at_derivation_index(index)?;
        let concrete = tree.try_concrete().map_err(|_| ConversionError::HardenedChild)?;
        Ok(Mr { tree, concrete })
    }

    /// The concrete script tree. Panics on underived wildcard descriptors.
    pub fn tree(&self) -> &MrTree { self.concrete_tree() }

    /// The Merkle root of the script tree: the witness program. Panics on underived wildcards.
    pub fn merkle_root(&self) -> TapNodeHash { self.concrete_tree().walk(&mut Vec::new()) }

    /// The leaves in depth-first order, each with its script, leaf hash and control block.
    pub fn leaves(&self) -> Vec<MrLeafInfo<'_>> { Self::leaves_from(self.concrete_tree()) }

    /// Iterates over every key of every leaf, in depth-first order.
    pub fn iter_keys(&self) -> impl Iterator<Item = MrKey> + '_ {
        self.leaves()
            .into_iter()
            .flat_map(|info| info.leaf.keys().to_vec())
    }

    fn witness_program(&self) -> WitnessProgram {
        WitnessProgram::new(WitnessVersion::V2, self.merkle_root().as_byte_array())
            .expect("a 32-byte program is valid for witness version 2")
    }

    /// The scriptPubKey: `OP_2 <32-byte Merkle root>`. Panics on underived wildcards.
    pub fn script_pubkey(&self) -> ScriptBuf {
        ScriptBuf::new_witness_program(&self.witness_program())
    }

    /// The address: the bech32m encoding of the witness program. Panics on underived wildcards.
    pub fn address(&self, network: Network) -> Address {
        Address::from_witness_program(self.witness_program(), network)
    }

    /// Checks the structure of the descriptor. Every [`Mr`] passes: the constructors check it.
    pub fn sanity_check(&self) -> Result<(), Error> { Ok(()) }

    /// An upper bound on the weight of the witness needed to spend the output, assuming every
    /// SHRINCS signature is a stateless one with an explicit sighash type byte (`5778` bytes).
    pub fn max_weight_to_satisfy(&self) -> Result<Weight, Error> {
        self.max_weight_to_satisfy_with_shrincs_sig_size(SHRINCS_MAX_SIGNATURE_SIZE + 1)
    }

    /// Like [`Mr::max_weight_to_satisfy`], assuming that every SHRINCS signature (including its
    /// optional sighash type byte) is at most `shrincs_sig_size` bytes.
    ///
    /// The bound is that of the most expensive leaf, as for a taproot descriptor.
    pub fn max_weight_to_satisfy_with_shrincs_sig_size(
        &self,
        shrincs_sig_size: usize,
    ) -> Result<Weight, Error> {
        let mut leaves = Vec::new();
        self.tree.collect_leaves(0, &mut leaves);
        let wu = leaves
            .iter()
            .map(|(depth, leaf)| {
                let script_len = leaf_script_size(leaf.keys.iter().map(MrTreeKey::encoded_len), leaf.k);
                let sat_len = leaf_max_satisfaction_size(
                    leaf.keys.iter().map(|key| key.max_sig_size(shrincs_sig_size)),
                    leaf.k.unwrap_or(1),
                );
                leaf_witness_size_parts(*depth, script_len, leaf.keys.len(), sat_len)
            })
            .max()
            .expect("a tree has a leaf");
        Ok(Weight::from_wu(wu as u64))
    }

    /// The weight of the witness of a spend through the cheapest leaf made only of keys for which
    /// `can_sign` returns true, under the assumption of
    /// [`Mr::max_weight_to_satisfy_with_shrincs_sig_size`]. `None` if no leaf can be satisfied
    /// with those keys. Panics on underived wildcards.
    pub fn weight_to_satisfy_with_keys<F>(
        &self,
        shrincs_sig_size: usize,
        mut can_sign: F,
    ) -> Option<Weight>
    where
        F: FnMut(&MrKey) -> bool,
    {
        self.leaves()
            .iter()
            .filter(|info| {
                info.leaf.keys().iter().filter(|key| can_sign(key)).count() >= info.leaf.k()
            })
            .map(|info| Self::leaf_witness_size(info, shrincs_sig_size))
            .min()
            .map(|wu| Weight::from_wu(wu as u64))
    }

    fn leaf_witness_size(info: &MrLeafInfo<'_>, shrincs_sig_size: usize) -> usize {
        leaf_witness_size_parts(
            info.depth,
            info.script.len(),
            info.leaf.max_satisfaction_witness_elements(),
            info.leaf.max_satisfaction_size(shrincs_sig_size),
        )
    }

    /// Converts the descriptor to one over another key type, translating ECC keys via `t`.
    pub fn translate_pk<T, Q, E>(&self, t: &mut T) -> Result<Mr<Q>, TranslateErr<E>>
    where
        T: Translator<Pk, Q, E>,
        Q: MiniscriptKey,
    {
        let tree = self.tree.translate_pk(t)?;
        Mr::from_tree_node(tree).map_err(TranslateErr::OuterError)
    }
}

impl<Pk: MiniscriptKey + ToPublicKey> Mr<Pk> {
    /// Returns the smallest witness which spends the output using the signatures `satisfier`
    /// has, with an empty `scriptSig`.
    pub fn get_satisfaction<S>(&self, satisfier: &S) -> Result<(Vec<Vec<u8>>, ScriptBuf), Error>
    where
        S: Satisfier<Pk>,
    {
        let owned;
        let tree = match &self.concrete {
            Some(tree) => tree,
            None => {
                owned = self
                    .tree
                    .build_concrete(&mut |pk| Ok(Some(pk.to_x_only_pubkey())))?
                    .expect("ToPublicKey conversion is infallible");
                &owned
            }
        };
        Self::leaves_from(tree)
            .into_iter()
            .filter_map(|info| {
                let mut wit = info.leaf.satisfy(satisfier)?;
                wit.push(info.script.into_bytes());
                wit.push(info.control_block);
                Some(wit)
            })
            .min_by_key(|wit| witness_size(wit))
            .map(|wit| (wit, ScriptBuf::new()))
            .ok_or(Error::CouldNotSatisfy)
    }
}

impl<P, Q> TranslatePk<P, Q> for Mr<P>
where
    P: MiniscriptKey,
    Q: MiniscriptKey,
{
    type Output = Mr<Q>;

    fn translate_pk<T, E>(&self, t: &mut T) -> Result<Self::Output, TranslateErr<E>>
    where
        T: Translator<P, Q, E>,
    {
        Mr::translate_pk(self, t)
    }
}

impl<Pk: FromStrKey> expression::FromTree for Mr<Pk> {
    fn from_tree(top: &expression::Tree) -> Result<Self, Error> {
        if top.name == "mr" && top.args.len() == 1 {
            Mr::from_tree_node(MrTreeNode::from_tree(&top.args[0])?)
        } else {
            Err(Error::Unexpected(format!(
                "{}[#{} args] while parsing a P2MR descriptor",
                top.name,
                top.args.len()
            )))
        }
    }
}

impl<Pk: FromStrKey> FromStr for Mr<Pk> {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let desc_str = verify_checksum(s)?;
        expression::check_valid_chars(desc_str)?;
        if desc_str.len() > 4 && desc_str.starts_with("mr(") && desc_str.ends_with(')') {
            let (tree, rest) =
                expression::Tree::from_slice_delim(&desc_str[3..desc_str.len() - 1], 1, '{')?;
            if rest.is_empty() {
                return Mr::from_tree_node(MrTreeNode::from_tree(&tree)?);
            }
        }
        Err(Error::Unexpected("invalid P2MR descriptor".to_string()))
    }
}

impl<Pk: MiniscriptKey> fmt::Debug for Mr<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result { write!(f, "mr({:?})", self.tree) }
}

impl<Pk: MiniscriptKey> fmt::Display for Mr<Pk> {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        use fmt::Write;
        let mut wrapped_f = checksum::Formatter::new(f);
        write!(wrapped_f, "mr({})", self.tree)?;
        wrapped_f.write_checksum_if_not_alt()
    }
}

impl<Pk: MiniscriptKey> Liftable<Pk> for Mr<Pk> {
    // The policy language has no atom for a key of another signature scheme, so each key is
    // lifted as a trivially satisfied condition. This overstates who can spend rather than
    // hiding a spending path.
    fn lift(&self) -> Result<Policy<Pk>, Error> {
        fn lift_tree<Pk: MiniscriptKey>(tree: &MrTreeNode<Pk>) -> Result<Policy<Pk>, Error> {
            match tree {
                MrTreeNode::Leaf(leaf) => {
                    let keys = (0..leaf.keys.len())
                        .map(|_| Arc::new(Policy::Trivial))
                        .collect();
                    Threshold::new(leaf.k.unwrap_or(1), keys)
                        .map(Policy::Thresh)
                        .map_err(|e| Error::Unexpected(e.to_string()))
                }
                MrTreeNode::Branch(left, right) => Ok(Policy::Thresh(Threshold::or(
                    Arc::new(lift_tree(left)?),
                    Arc::new(lift_tree(right)?),
                ))),
            }
        }
        Ok(lift_tree(&self.tree)?.normalized())
    }
}

impl<Pk: MiniscriptKey> ForEachKey<Pk> for Mr<Pk> {
    fn for_each_key<'a, F: FnMut(&'a Pk) -> bool>(&'a self, mut pred: F) -> bool {
        self.tree.for_each_key(&mut pred)
    }
}

#[cfg(test)]
mod tests {
    use bitcoin::taproot::TapNodeHash;

    use super::*;
    use crate::{Descriptor, DescriptorPublicKey};

    fn shrincs(tag: u8) -> String { format!("{:02x}", tag).repeat(48) }

    // The x coordinates of G, 2G and 3G: valid x-only secp256k1 keys.
    const SECP_1: &str = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    const SECP_2: &str = "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5";
    const SECP_3: &str = "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9";
    // Not an x-only key: x is not below the field size.
    const SECP_INVALID: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    struct Sigs(Vec<(MrKey, Vec<u8>)>);

    impl<Pk: MiniscriptKey + ToPublicKey> Satisfier<Pk> for Sigs {
        fn lookup_mr_sig(&self, key: &MrKey, _: &TapLeafHash) -> Option<Vec<u8>> {
            self.0
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, sig)| sig.clone())
        }
    }

    #[test]
    fn leaf_scripts() {
        let s = format!("pk_mr(shrincs({}))", shrincs(0xab));
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        assert_eq!(leaf.leaf_version(), LeafVersion::TapScript);
        assert_eq!(leaf.keys()[0].key_version(), P2MR_KEY_VERSION_SHRINCS);
        let script = leaf.encode();
        // <48-byte key> OP_CHECKSHRINCS
        assert_eq!(script.len(), 1 + 48 + 1);
        assert_eq!(script.as_bytes()[..2], [48, 0xab]);
        assert_eq!(script.as_bytes()[49], OP_CHECKSHRINCS.to_u8());
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf));

        let s = format!("pk_mr({})", SECP_1);
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        assert_eq!(leaf.leaf_version(), LeafVersion::TapScript);
        assert_eq!(leaf.keys()[0].key_version(), P2MR_KEY_VERSION_ECC);
        let script = leaf.encode();
        // <32-byte key> OP_CHECKSIG
        assert_eq!(script.len(), 1 + 32 + 1);
        assert_eq!(script.as_bytes()[0], 32);
        assert_eq!(script.as_bytes()[33], OP_CHECKSIG.to_u8());
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf));

        // Mixed ECC and SHRINCS in multi_mr, starting with SHRINCS and starting with ECC.
        let s = format!("multi_mr(2,shrincs({}),{},shrincs({}))", shrincs(4), SECP_1, shrincs(7));
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        assert_eq!(leaf.k(), 2);
        let script = leaf.encode();
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf));

        let s = format!("multi_mr(1,{},shrincs({}),{})", SECP_1, shrincs(5), SECP_2);
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        let script = leaf.encode();
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf));

        // Mismatched key lengths and opcodes are rejected by parse_script.
        let bad_ecc = script::Builder::new()
            .push_slice(XOnlyPublicKey::from_str(SECP_1).unwrap().serialize())
            .push_opcode(OP_CHECKSHRINCS)
            .into_script();
        assert_eq!(MrLeaf::parse_script(&bad_ecc), None);

        let bad_shrincs = script::Builder::new()
            .push_slice([1u8; SHRINCS_PUBLIC_KEY_SIZE])
            .push_opcode(OP_CHECKSIG)
            .into_script();
        assert_eq!(MrLeaf::parse_script(&bad_shrincs), None);

        let bad_mixed_1 = script::Builder::new()
            .push_slice(XOnlyPublicKey::from_str(SECP_1).unwrap().serialize())
            .push_opcode(OP_CHECKSIG)
            .push_slice([1u8; SHRINCS_PUBLIC_KEY_SIZE])
            .push_opcode(OP_CHECKSIGADD)
            .push_int(1)
            .push_opcode(OP_NUMEQUAL)
            .into_script();
        assert_eq!(MrLeaf::parse_script(&bad_mixed_1), None);

        let bad_mixed_2 = script::Builder::new()
            .push_slice(XOnlyPublicKey::from_str(SECP_1).unwrap().serialize())
            .push_opcode(OP_CHECKSIG)
            .push_slice(XOnlyPublicKey::from_str(SECP_2).unwrap().serialize())
            .push_opcode(OP_CHECKSHRINCSADD)
            .push_int(1)
            .push_opcode(OP_NUMEQUAL)
            .into_script();
        assert_eq!(MrLeaf::parse_script(&bad_mixed_2), None);

        // Wrong key lengths and invalid x-only keys are rejected by MrKey::from_bytes.
        assert!(MrKey::from_bytes(&[1u8; 31]).is_none());
        assert!(MrKey::from_bytes(&[1u8; 49]).is_none());
        assert!(MrKey::from_bytes(&[0xffu8; 32]).is_none());
    }

    #[test]
    fn invalid() {
        MrLeaf::from_str("pk_mr()").unwrap_err();
        MrLeaf::from_str(&format!("pk_mr({})", shrincs(1))).unwrap_err();
        MrLeaf::from_str(&format!("pk_mr(shrincs({}))", "ab".repeat(47))).unwrap_err();
        MrLeaf::from_str(&format!("pk_mr(shrincs({},{}))", shrincs(1), SECP_1)).unwrap_err();
        MrLeaf::from_str(&format!("pk_mr({})", SECP_INVALID)).unwrap_err();
        MrLeaf::from_str(&format!("pk_mr({})", &SECP_1[..62])).unwrap_err();
        MrLeaf::from_str(&format!("pk_mr({}00)", SECP_1)).unwrap_err();
        MrLeaf::from_str(&format!("multi_mr(0,shrincs({}))", shrincs(1))).unwrap_err();
        MrLeaf::from_str(&format!("multi_mr(2,shrincs({}))", shrincs(1))).unwrap_err();
        MrLeaf::from_str(&format!("multi_mr(1,shrincs({0}),shrincs({0}))", shrincs(1)))
            .unwrap_err();
        MrLeaf::from_str(&format!("multi_mr(1,{0},{0})", SECP_1)).unwrap_err();

        type Desc = Descriptor<DescriptorPublicKey>;
        Desc::from_str("mr()").unwrap_err();
        Desc::from_str(&format!("mr({{pk_mr(shrincs({})),pk(A)}})", shrincs(1))).unwrap_err();
        Desc::from_str(&format!("mr({{pk_mr(shrincs({}))}})", shrincs(1))).unwrap_err();

        // Depth > MR_MAX_DEPTH is rejected.
        let base = MrLeaf::from_str(&format!("pk_mr({})", SECP_1)).unwrap();
        let mut deep = MrTree::leaf(base.clone());
        for _ in 0..=MR_MAX_DEPTH {
            deep = MrTree::combine(deep, MrTree::leaf(base.clone()));
        }
        assert!(Mr::<DescriptorPublicKey>::new(deep).is_err());
    }

    #[test]
    fn descriptor() {
        // Single-leaf trees (depth 0) are valid under hashcover.
        let single_s = format!("mr(pk_mr({}))", SECP_1);
        let single_desc = Descriptor::<DescriptorPublicKey>::from_str(&single_s).unwrap();
        assert_eq!(format!("{:#}", single_desc), single_s);
        let single_derived = single_desc.at_derivation_index(0).unwrap();
        let single_mr = match &single_desc {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let single_leaves = single_mr.leaves();
        assert_eq!(single_leaves.len(), 1);
        assert_eq!(single_leaves[0].depth, 0);
        assert_eq!(single_leaves[0].control_block, vec![P2MR_CONTROL_BYTE]);
        assert_eq!(
            verify_p2mr_commitment(
                &single_derived.script_pubkey(),
                &single_leaves[0].script,
                &[P2MR_CONTROL_BYTE],
            ),
            Some(single_leaves[0].leaf_hash)
        );
        assert!(single_derived
            .address(Network::Regtest)
            .unwrap()
            .to_string()
            .starts_with("bcrt1z"));

        let s = format!(
            "mr({{pk_mr(shrincs({})),{{pk_mr({}),multi_mr(1,{},shrincs({}))}}}})",
            shrincs(1),
            SECP_1,
            SECP_2,
            shrincs(2)
        );
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&s).unwrap();
        assert_eq!(format!("{:#}", desc), s);
        assert_eq!(Descriptor::<DescriptorPublicKey>::from_str(&desc.to_string()).unwrap(), desc);
        desc.sanity_check().unwrap();
        assert!(!desc.has_wildcard());
        assert_eq!(desc.desc_type(), crate::descriptor::DescriptorType::Mr);
        let derived = desc.at_derivation_index(0).unwrap();

        let mr = match &desc {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let leaves = mr.leaves();
        assert_eq!(leaves.len(), 3);
        assert_eq!(leaves.iter().map(|l| l.depth).collect::<Vec<_>>(), [1, 2, 2]);

        // The root, computed by hand.
        let h: Vec<TapNodeHash> = leaves.iter().map(|l| l.leaf_hash.into()).collect();
        let root = TapNodeHash::from_node_hashes(h[0], TapNodeHash::from_node_hashes(h[1], h[2]));
        assert_eq!(mr.merkle_root(), root);
        let spk = derived.script_pubkey();
        assert_eq!(spk.as_bytes()[..2], [0x52, 0x20]);
        assert_eq!(&spk.as_bytes()[2..], root.as_byte_array());
        assert!(is_p2mr(&spk));
        assert!(derived
            .address(Network::Signet)
            .unwrap()
            .to_string()
            .starts_with("tb1z"));
        assert!(derived
            .address(Network::Bitcoin)
            .unwrap()
            .to_string()
            .starts_with("bc1z"));

        // Each control block uses 0xc1 and proves its leaf.
        for info in &leaves {
            let cb = &info.control_block;
            assert_eq!(cb.len(), 1 + 32 * info.depth);
            assert_eq!(cb[0], 0xc1);
            assert_eq!(
                verify_p2mr_commitment(&spk, &info.script, cb),
                Some(info.leaf_hash)
            );
        }

        // The cheapest leaf with a signature is used.
        let keys: Vec<MrKey> = mr.iter_keys().collect();
        let mr = match &derived {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let none = Sigs(vec![]);
        assert!(mr.get_satisfaction(&none).is_err());
        let sigs = Sigs(vec![(keys[0], vec![1; 548]), (keys[1], vec![2; 64])]);
        let (wit, script_sig) = mr.get_satisfaction(&sigs).unwrap();
        assert!(script_sig.is_empty());
        assert_eq!(wit.len(), 3);
        assert_eq!(wit[0], vec![2; 64]);
        assert_eq!(wit[1], leaves[1].script.to_bytes());
        assert_eq!(wit[2], leaves[1].control_block);
        let sigs = Sigs(vec![(keys[0], vec![1; 5777])]);
        let (wit, _) = mr.get_satisfaction(&sigs).unwrap();
        assert_eq!(wit[1], leaves[0].script.to_bytes());

        // Weights: elements count, signature, script, control block.
        let max = desc.max_weight_to_satisfy().unwrap().to_wu() as usize;
        // Leaf 2 (depth 2, mixed 1-of-2): (3 + 5778) + 1 (empty) + (1 + 86) + (1 + 65) = 5934.
        // Leaf 0 (depth 1, single SHRINCS): (3 + 5778) + (1 + 50) + (1 + 33) = 5866.
        // Leaf 2 is larger: 5782 + 86 + 66 = 5934.
        assert_eq!(leaves[2].script.len(), 1 + 32 + 1 + 1 + 48 + 1 + 1 + 1);
        assert_eq!(max, (3 + 5778) + 1 + (1 + 86) + (1 + 65));
        // Passing 5777 does not force +1 for a sighash byte.
        let stateless_default = desc
            .max_weight_to_satisfy_with_shrincs_sig_size(SHRINCS_MAX_SIGNATURE_SIZE)
            .unwrap()
            .to_wu() as usize;
        assert_eq!(stateless_default, (3 + 5777) + 1 + (1 + 86) + (1 + 65));
        let stateful = desc
            .max_weight_to_satisfy_with_shrincs_sig_size(SHRINCS_MIN_SIGNATURE_SIZE)
            .unwrap()
            .to_wu() as usize;
        assert_eq!(stateful, (3 + 548) + 1 + (1 + 86) + (1 + 65));
        let ecc = mr
            .weight_to_satisfy_with_keys(SHRINCS_MAX_SIGNATURE_SIZE, |key| {
                matches!(key, MrKey::Ecc(..))
            })
            .unwrap()
            .to_wu() as usize;
        assert_eq!(ecc, (1 + 65) + (1 + 34) + (1 + 65));
        let mixed_ecc = mr
            .weight_to_satisfy_with_keys(SHRINCS_MAX_SIGNATURE_SIZE, |key| key == &keys[2])
            .unwrap()
            .to_wu() as usize;
        // Two elements and the larger signature (SHRINCS) in the mixed leaf, plus an empty item.
        assert_eq!(mixed_ecc, (3 + SHRINCS_MAX_SIGNATURE_SIZE) + 1 + (1 + 86) + (1 + 65));
    }

    #[test]
    fn psbt_update_and_finalize() {
        use bitcoin::{absolute, transaction, Amount, OutPoint, Psbt, Transaction, TxIn, TxOut};

        use crate::psbt::{PsbtExt, PsbtInputExt, PsbtOutputExt};

        // Single-leaf PSBT update and finalize (depth 0, control block [0xc1]).
        let single_desc =
            Descriptor::<DescriptorPublicKey>::from_str(&format!("mr(pk_mr({}))", SECP_1))
                .unwrap();
        let single_derived = single_desc.at_derivation_index(0).unwrap();
        let single_spk = single_derived.script_pubkey();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::null(), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(1000), script_pubkey: single_spk.clone() }],
        };
        let mut single_psbt = Psbt::from_unsigned_tx(tx).unwrap();
        single_psbt.inputs[0].witness_utxo =
            Some(TxOut { value: Amount::from_sat(2000), script_pubkey: single_spk });
        single_psbt.inputs[0]
            .update_with_descriptor_unchecked(&single_derived)
            .unwrap();
        let single_mr = match &single_desc {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let single_leaf = &single_mr.leaves()[0];
        assert_eq!(single_leaf.control_block, vec![0xc1]);
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        single_psbt.inputs[0].proprietary.insert(
            single_leaf.leaf.keys()[0].psbt_sig_key(&single_leaf.leaf_hash),
            vec![4; 64],
        );
        single_psbt.finalize_mut(&secp).unwrap();
        assert_eq!(
            single_psbt.inputs[0]
                .final_script_witness
                .as_ref()
                .unwrap()
                .to_vec(),
            [vec![4; 64], single_leaf.script.to_bytes(), vec![0xc1]]
        );

        let s = format!(
            "mr({{pk_mr(shrincs({})),multi_mr(2,{},shrincs({}))}})",
            shrincs(1),
            SECP_3,
            shrincs(2)
        );
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&s).unwrap();
        let derived = desc.at_derivation_index(0).unwrap();
        let spk = derived.script_pubkey();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::null(), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(1000), script_pubkey: spk.clone() }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
        psbt.inputs[0].witness_utxo =
            Some(TxOut { value: Amount::from_sat(2000), script_pubkey: spk.clone() });
        psbt.inputs[0]
            .update_with_descriptor_unchecked(&derived)
            .unwrap();
        psbt.outputs[0]
            .update_with_descriptor_unchecked(&derived)
            .unwrap();

        // The input has both leaves, the output nothing.
        let mr = match &desc {
            Descriptor::Mr(mr) => mr,
            _ => unreachable!(),
        };
        let leaves = mr.leaves();
        assert_eq!(psbt.inputs[0].proprietary.len(), 2);
        assert!(psbt.outputs[0].proprietary.is_empty());
        for info in &leaves {
            assert_eq!(
                psbt.inputs[0].proprietary[&psbt_leaf_script_key(&info.control_block)],
                info.script.to_bytes()
            );
            assert_eq!(
                verify_p2mr_commitment(&spk, &info.script, &info.control_block),
                Some(info.leaf_hash)
            );
        }
        // Reject wrong control blocks, unset parity bit, non-0xc0 leaf versions, or wrong length.
        assert_eq!(verify_p2mr_commitment(&spk, &leaves[0].script, &leaves[1].control_block), None);
        assert_eq!(verify_p2mr_commitment(&spk, &leaves[0].script, &[0xc0]), None);
        let mut bad_cb = leaves[0].control_block.clone();
        bad_cb[0] = 0xc3;
        assert_eq!(verify_p2mr_commitment(&spk, &leaves[0].script, &bad_cb), None);
        bad_cb[0] = 0xc5;
        assert_eq!(verify_p2mr_commitment(&spk, &leaves[0].script, &bad_cb), None);
        bad_cb[0] = 0xc1;
        bad_cb.push(0);
        assert_eq!(verify_p2mr_commitment(&spk, &leaves[0].script, &bad_cb), None);

        // Without a signature the input cannot be finalized.
        assert!(psbt.clone().finalize_mut(&secp).is_err());

        // Single-leaf SHRINCS witness (stateless 5777 B).
        let k0 = leaves[0].leaf.keys()[0];
        assert_eq!(k0.psbt_sig_key(&leaves[0].leaf_hash).key.len(), 48 + 32);
        let mut pqc = psbt.clone();
        pqc.inputs[0]
            .proprietary
            .insert(k0.psbt_sig_key(&leaves[0].leaf_hash), vec![1; SHRINCS_MAX_SIGNATURE_SIZE]);
        pqc.finalize_mut(&secp).unwrap();
        assert_eq!(
            pqc.inputs[0].final_script_witness.as_ref().unwrap().to_vec(),
            [
                vec![1; SHRINCS_MAX_SIGNATURE_SIZE],
                leaves[0].script.to_bytes(),
                leaves[0].control_block.clone()
            ]
        );

        // 2-of-2 mixed leaf: ECC (65 B explicit) + SHRINCS (548 B stateful).
        let (k1, k2) = (leaves[1].leaf.keys()[0], leaves[1].leaf.keys()[1]);
        assert_eq!(k1.psbt_sig_key(&leaves[1].leaf_hash).key.len(), 32 + 32);
        assert_eq!(k2.psbt_sig_key(&leaves[1].leaf_hash).key.len(), 48 + 32);
        psbt.inputs[0]
            .proprietary
            .insert(k1.psbt_sig_key(&leaves[1].leaf_hash), vec![2; 65]);
        assert!(psbt.clone().finalize_mut(&secp).is_err());
        psbt.inputs[0]
            .proprietary
            .insert(k2.psbt_sig_key(&leaves[1].leaf_hash), vec![3; SHRINCS_MIN_SIGNATURE_SIZE]);
        psbt.finalize_mut(&secp).unwrap();
        assert_eq!(
            psbt.inputs[0].final_script_witness.as_ref().unwrap().to_vec(),
            [
                vec![3; SHRINCS_MIN_SIGNATURE_SIZE],
                vec![2; 65],
                leaves[1].script.to_bytes(),
                leaves[1].control_block.clone()
            ]
        );
    }

    #[test]
    fn extended_and_wildcard() {
        use core::str::FromStr;

        use bitcoin::bip32::{ChildNumber, DerivationPath, Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;

        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &[7u8; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let acct_path = DerivationPath::from_str("m/360'/1'/0'").unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &acct_path).unwrap());
        let xpub2 = Xpub::from_priv(
            &secp,
            &Xpriv::new_master(Network::Regtest, &[9u8; 32]).unwrap(),
        );
        let sh = shrincs(0x42);

        let rec_str = format!("mr({{pk_mr([{}/360'/1'/0']{}/0/*),pk_mr(shrincs({}))}})", fp, xpub, sh);
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&rec_str).unwrap();
        assert!(desc.has_wildcard() && !desc.is_multipath());
        assert_eq!(format!("{:#}", desc), rec_str);
        assert_eq!(Descriptor::<DescriptorPublicKey>::from_str(&desc.to_string()).unwrap(), desc);
        let (parsed, _) = Descriptor::<DescriptorPublicKey>::parse_descriptor(&secp, &desc.to_string()).unwrap();
        assert_eq!(parsed, desc);
        let mut ecc_count = 0;
        assert!(desc.for_each_key(|_| { ecc_count += 1; true }));
        assert_eq!(ecc_count, 1);
        assert!(desc.max_weight_to_satisfy().is_ok());

        // Derive indices 0, 1, 7 and match hand-derived concrete descriptors (including multi_mr).
        let multi_str = format!("mr({{multi_mr(2,{}/0/*,shrincs({})),pk_mr({})}})", xpub2, sh, SECP_1);
        let multi_desc = Descriptor::<DescriptorPublicKey>::from_str(&multi_str).unwrap();
        for i in [0u32, 1, 7] {
            let child_path = DerivationPath::from(vec![
                ChildNumber::from_normal_idx(0).unwrap(),
                ChildNumber::from_normal_idx(i).unwrap(),
            ]);
            let child_xonly = xpub.derive_pub(&secp, &child_path).unwrap().to_x_only_pub();
            let hand = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "mr({{pk_mr({}),pk_mr(shrincs({}))}})", child_xonly, sh
            )).unwrap();
            let at = desc.at_derivation_index(i).unwrap();
            let drv = desc.derived_descriptor(&secp, i).unwrap();
            assert_eq!(at.script_pubkey(), hand.script_pubkey());
            assert_eq!(drv.script_pubkey(), hand.script_pubkey());
            assert_eq!(at.address(Network::Regtest).unwrap(), hand.address(Network::Regtest).unwrap());
            assert_eq!(drv.address(Network::Regtest).unwrap(), hand.address(Network::Regtest).unwrap());
            let c2 = xpub2.derive_pub(&secp, &child_path).unwrap().to_x_only_pub();
            let hand_multi = Descriptor::<DefiniteDescriptorKey>::from_str(&format!(
                "mr({{multi_mr(2,{},shrincs({})),pk_mr({})}})", c2, sh, SECP_1
            )).unwrap();
            assert_eq!(multi_desc.derived_descriptor(&secp, i).unwrap().script_pubkey(), hand_multi.script_pubkey());
        }

        // Multipath <0;1>/* round-trip and split.
        let mp_str = format!("mr({{pk_mr([{}/360'/1'/0']{}/<0;1>/*),pk_mr(shrincs({}))}})", fp, xpub, sh);
        let mp = Descriptor::<DescriptorPublicKey>::from_str(&mp_str).unwrap();
        assert!(mp.has_wildcard() && mp.is_multipath());
        assert_eq!(format!("{:#}", mp), mp_str);
        assert_eq!(Descriptor::<DescriptorPublicKey>::from_str(&mp.to_string()).unwrap(), mp);
        let singles = mp.into_single_descriptors().unwrap();
        assert_eq!(singles.len(), 2);
        assert_eq!(singles[0], desc);

        // Refused descriptors & derivation attempts.
        for bad in [
            format!("mr(pk_mr(shrincs({})/0/*))", sh),
            format!("mr(pk_mr(shrincs({})/*))", sh),
            format!("mr(pk_mr(shrincs({}/0/*)))", sh),
            format!("mr(pk_mr([deadbeef]shrincs({})))", sh),
            format!("mr({{pk_mr({}/<0;1>/*),pk_mr({}/<0;1;2>/*)}})", xpub, xpub2),
            "mr(pk_mr(0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8))".to_string(),
        ] {
            assert!(Descriptor::<DescriptorPublicKey>::from_str(&bad).is_err(), "accepted bad desc: {}", bad);
        }
        for hard_wc in [format!("mr(pk_mr({}/0/*'))", xpub), format!("mr(pk_mr({}/0/*h))", xpub)] {
            let d = Descriptor::<DescriptorPublicKey>::from_str(&hard_wc).unwrap();
            assert!(d.at_derivation_index(0).is_err());
            assert!(d.derived_descriptor(&secp, 0).is_err());
            assert!(Descriptor::<DefiniteDescriptorKey>::from_str(&hard_wc).is_err());
        }
        let hard_step = Descriptor::<DescriptorPublicKey>::from_str(&format!("mr(pk_mr({}/0'/*))", xpub)).unwrap();
        assert!(hard_step.derived_descriptor(&secp, 0).is_err());
    }

    #[test]
    fn psbt_key_origins() {
        use core::str::FromStr;

        use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
        use bitcoin::secp256k1::Secp256k1;
        use bitcoin::{absolute, transaction, Amount, OutPoint, Psbt, Transaction, TxIn, TxOut};

        use crate::psbt::PsbtExt;

        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &[5u8; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let xpub = Xpub::from_priv(
            &secp,
            &master.derive_priv(&secp, &DerivationPath::from_str("m/360'/1'/0'").unwrap()).unwrap(),
        );
        let sh = shrincs(0x55);
        // Repeat the same derived ECC key across two leaves to verify sorted leaf hashes.
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "mr({{pk_mr([{}/360'/1'/0']{}/0/*),multi_mr(2,[{}/360'/1'/0']{}/0/*,shrincs({}))}})",
            fp, xpub, fp, xpub, sh
        )).unwrap();
        let derived = desc.at_derivation_index(7).unwrap();
        let mr = match &derived.derived_descriptor(&secp).unwrap() {
            Descriptor::Mr(mr) => mr.clone(),
            _ => unreachable!(),
        };
        let spk = derived.script_pubkey();
        let tx = Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::null(), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(1000), script_pubkey: spk.clone() }],
        };
        let mut psbt = Psbt::from_unsigned_tx(tx.clone()).unwrap();
        psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(2000), script_pubkey: spk });
        psbt.update_input_with_descriptor(0, &derived).unwrap();
        psbt.update_output_with_descriptor(0, &derived).unwrap();

        let full_path = DerivationPath::from_str("m/360'/1'/0'/0/7").unwrap();
        let expected_xonly = xpub.derive_pub(&secp, &DerivationPath::from_str("m/0/7").unwrap()).unwrap().to_x_only_pub();
        let mut expected_hashes: Vec<_> = mr.leaves().into_iter().map(|l| l.leaf_hash).collect();
        expected_hashes.sort();
        assert_eq!(psbt.inputs[0].tap_key_origins.get(&expected_xonly), Some(&(expected_hashes.clone(), (fp, full_path.clone()))));
        assert_eq!(psbt.outputs[0].tap_key_origins.get(&expected_xonly), Some(&(expected_hashes, (fp, full_path))));
        assert!(psbt.inputs[0].bip32_derivation.is_empty() && psbt.outputs[0].bip32_derivation.is_empty());
        assert!(!psbt.inputs[0].proprietary.is_empty());
        let rt = Psbt::deserialize(&psbt.serialize()).unwrap();
        assert_eq!(rt.inputs[0].tap_key_origins, psbt.inputs[0].tap_key_origins);
        assert_eq!(rt.outputs[0].tap_key_origins, psbt.outputs[0].tap_key_origins);

        // Concrete descriptor without key origin keeps tap_key_origins and bip32_derivation empty.
        let conc = Descriptor::<DefiniteDescriptorKey>::from_str(&format!("mr(pk_mr({}))", SECP_1)).unwrap();
        let mut conc_psbt = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn { previous_output: OutPoint::null(), ..Default::default() }],
            output: vec![TxOut { value: Amount::from_sat(1000), script_pubkey: conc.script_pubkey() }],
        }).unwrap();
        conc_psbt.inputs[0].witness_utxo = Some(TxOut { value: Amount::from_sat(2000), script_pubkey: conc.script_pubkey() });
        conc_psbt.update_input_with_descriptor(0, &conc).unwrap();
        conc_psbt.update_output_with_descriptor(0, &conc).unwrap();
        assert!(conc_psbt.inputs[0].tap_key_origins.is_empty() && conc_psbt.outputs[0].tap_key_origins.is_empty());
        assert!(conc_psbt.inputs[0].bip32_derivation.is_empty() && conc_psbt.outputs[0].bip32_derivation.is_empty());
    }

    #[test]
    fn translate_multi_mr_to_same_string_succeeds_and_duplicate_parse_fails() {
        use core::convert::Infallible;

        struct ConstantTranslator;
        impl Translator<DescriptorPublicKey, String, Infallible> for ConstantTranslator {
            fn pk(&mut self, _: &DescriptorPublicKey) -> Result<String, Infallible> {
                Ok(String::new())
            }

            fn sha256(
                &mut self,
                _: &<DescriptorPublicKey as MiniscriptKey>::Sha256,
            ) -> Result<String, Infallible> {
                Ok(String::new())
            }

            fn hash256(
                &mut self,
                _: &<DescriptorPublicKey as MiniscriptKey>::Hash256,
            ) -> Result<String, Infallible> {
                Ok(String::new())
            }

            fn ripemd160(
                &mut self,
                _: &<DescriptorPublicKey as MiniscriptKey>::Ripemd160,
            ) -> Result<String, Infallible> {
                Ok(String::new())
            }

            fn hash160(
                &mut self,
                _: &<DescriptorPublicKey as MiniscriptKey>::Hash160,
            ) -> Result<String, Infallible> {
                Ok(String::new())
            }
        }

        let desc = Descriptor::<DescriptorPublicKey>::from_str(&format!(
            "mr(multi_mr(2,{},{}))",
            SECP_1, SECP_2
        ))
        .unwrap();
        assert!(desc.translate_pk(&mut ConstantTranslator).is_ok());

        let dup = format!("mr(multi_mr(2,{0},{0}))", SECP_1);
        assert!(Descriptor::<DescriptorPublicKey>::from_str(&dup).is_err());
    }
}

#[cfg(test)]
mod p521_tests {
    use core::str::FromStr;

    use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
    use bitcoin::secp256k1::Secp256k1;

    use super::super::p521::{hd_draft, P521Xpub, P521_HARDENED};
    use super::*;
    use crate::{Descriptor, DescriptorPublicKey};

    fn shrincs(tag: u8) -> String { format!("{:02x}", tag).repeat(48) }

    // The libp521 account node m/360'/1'/0' of a fixed test seed.
    fn p521_account() -> hd_draft::hd::Node<hd_draft::SigningKey> {
        let mut node = hd_draft::hd::Node::master(&[11u8; 64]).unwrap();
        for i in [360, 1, 0] {
            node = node.child(P521_HARDENED + i).unwrap();
        }
        node
    }

    fn p521_key(i: u32) -> P521Pk {
        P521Pk::from_hd(p521_account().neuter().child(0).unwrap().child(i).unwrap().extended().key)
    }

    #[test]
    fn p521_leaf_scripts() {
        let pk = p521_key(0);
        let s = format!("pk_mr(p521({}))", pk);
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        assert_eq!(leaf.keys()[0], MrKey::P521(pk));
        assert_eq!(leaf.keys()[0].key_version(), P2MR_KEY_VERSION_P521);
        let script = leaf.encode();
        // <66-byte key> OP_CHECKSIG
        assert_eq!(script.len(), 1 + 66 + 1);
        assert_eq!(script.as_bytes()[0], 66);
        assert_eq!(script.as_bytes()[67], OP_CHECKSIG.to_u8());
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf.clone()));
        assert_eq!(
            leaf.max_satisfaction_size(0),
            1 + P521_SIGNATURE_SIZE + 1,
            "length prefix, signature, sighash type byte"
        );

        // A P-521 key under OP_CHECKSHRINCS is not a template leaf.
        let bad = script::Builder::new()
            .push_slice(pk.to_bytes())
            .push_opcode(OP_CHECKSHRINCS)
            .into_script();
        assert_eq!(MrLeaf::parse_script(&bad), None);

        // All three kinds in one multi_mr: P-521 shares OP_CHECKSIGADD with secp256k1.
        let s = format!(
            "multi_mr(2,p521({}),79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798,shrincs({}))",
            pk,
            shrincs(3)
        );
        let leaf = MrLeaf::from_str(&s).unwrap();
        assert_eq!(leaf.to_string(), s);
        let script = leaf.encode();
        assert_eq!(script.len(), leaf.script_size());
        assert_eq!(MrLeaf::parse_script(&script), Some(leaf));

        // A 66-byte push that is not a point is neither a key nor a threshold.
        let mut not_point = pk.to_bytes();
        not_point[0] |= 0x02;
        assert!(MrKey::from_bytes(&not_point).is_none());
    }

    #[test]
    fn p521_wildcard_descriptor() {
        let secp = Secp256k1::new();
        let master = Xpriv::new_master(Network::Regtest, &[7u8; 32]).unwrap();
        let fp = master.fingerprint(&secp);
        let path = DerivationPath::from_str("m/86'/1'/0'").unwrap();
        let xpub = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap());
        let account = p521_account();
        let p521_xpub = P521Xpub::from(&account.neuter());
        let p521_fp = P521Pk::from_hd(hd_draft::hd::Node::master(&[11u8; 64]).unwrap().neuter().extended().key)
            .fingerprint();
        let p521_fp_hex: String = p521_fp.iter().map(|b| format!("{:02x}", b)).collect();
        let sh = shrincs(0x42);

        let s = format!(
            "mr({{pk_mr([{}/86'/1'/0']{}/0/*),{{pk_mr(p521([{}/360'/1'/0']{}/0/*)),pk_mr(shrincs({}))}}}})",
            fp, xpub, p521_fp_hex, p521_xpub, sh
        );
        let desc = Descriptor::<DescriptorPublicKey>::from_str(&s).unwrap();
        assert!(desc.has_wildcard());
        assert_eq!(format!("{:#}", desc), s);
        assert_eq!(Descriptor::<DescriptorPublicKey>::from_str(&desc.to_string()).unwrap(), desc);
        assert!(desc.max_weight_to_satisfy().is_ok());

        for i in [0u32, 1, 9] {
            let at = desc.at_derivation_index(i).unwrap();
            let derived = desc.derived_descriptor(&secp, i).unwrap();
            assert_eq!(at.script_pubkey(), derived.script_pubkey());
            let Descriptor::Mr(mr) = &derived else { panic!("mr") };
            let p521: Vec<P521Pk> = mr.iter_keys().filter_map(|k| k.p521().copied()).collect();
            assert_eq!(p521, vec![p521_key(i)], "index {}", i);
        }
        // Different indices give different P-521 keys, so different branch hashes.
        assert_ne!(
            desc.at_derivation_index(0).unwrap().script_pubkey(),
            desc.at_derivation_index(1).unwrap().script_pubkey()
        );

        // A descriptor whose only wildcard is the P-521 key is still ranged.
        let only_p521 = format!(
            "mr({{pk_mr(79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798),pk_mr(p521({}/0/*))}})",
            p521_xpub
        );
        let only = Descriptor::<DescriptorPublicKey>::from_str(&only_p521).unwrap();
        assert!(only.has_wildcard());
        assert_ne!(
            only.at_derivation_index(0).unwrap().script_pubkey(),
            only.at_derivation_index(1).unwrap().script_pubkey()
        );
        assert!(only.at_derivation_index(P521_HARDENED).is_err());
    }
}
