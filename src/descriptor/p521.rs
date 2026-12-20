// SPDX-License-Identifier: CC0-1.0

//! P-521 keys for `mr()` descriptors (Hashstone, bip-p521-tapscript).
//!
//! A P-521 key is a 66-byte packed66 point (libp521: y parity in the top bit of byte 0, six
//! reserved zero bits, then the 521-bit x coordinate). In a leaf it is checked with the ordinary
//! `OP_CHECKSIG` / `OP_CHECKSIGADD`: the node tells it apart from a secp256k1 key by its length.
//! It signs the BIP 342 signature message with `key_version` [`P2MR_KEY_VERSION_P521`].
//!
//! The key format is settled: packed66 with an explicit parity bit in every draft (x-only keys
//! are out). Drafts differ in the signature (131 or 132 bytes) and in HD derivation.
//!
//! # Drafts
//!
//! The signature scheme and the HD derivation are those of a libp521 draft, implemented by
//! [`p521_bitcoin`]. The draft is chosen at compile time and re-exported as [`draft`]:
//!
//! | Cargo feature | Draft | Final signature | Notes |
//! |:--|:--|:--|:--|
//! | (default) | 6 | 131 bytes | libp521 `main`: 256-bit challenge, packed response bit, 521-bit draws |
//! | `p521-draft4` | 4 | 132 bytes | what bip-p521-tapscript, libsecp521r1 and rbitcoin verify today |
//! | `p521-hd-draft4` | 4 keys, 6 signatures | 131 bytes | to follow a switch from draft 4 to 6 |
//!
//! Keys derived from the same seed differ between drafts, and signatures of one draft never
//! verify under another. HD derivation follows the signing draft, unless the `p521-hd-draft4`
//! feature keeps it at draft 4 under draft 6 signatures ([`hd_draft`], [`P521_HD_DRAFT`]): keys
//! are points with the same encoding in every draft, so draft 4 keys can sign with draft 6. The 146-byte extended keys carry the draft number, so an extended key
//! of the other draft is rejected when a descriptor is parsed.
//!
//! # Descriptor syntax
//!
//! PROVISIONAL (bdk-hashstone): no standard defines how a libp521 extended key is written in a
//! descriptor. This fork writes the raw 146-byte envelope as 292 hex characters, with no network
//! marker and no checksum of its own (the descriptor checksum covers it). Expect this to change
//! once a format is agreed (for example base58check or bech32m with a network prefix).
//!
//! `p521(KEY)` inside `pk_mr()` or `multi_mr()`, where `KEY` is one of:
//!
//! * `<132 hex>`: a packed66 public key, optionally with an origin `[fingerprint/path]`;
//! * `[fingerprint/path]<292 hex>/0/*`: a libp521 extended public key (146 bytes), then
//!   non-hardened steps and an optional non-hardened wildcard.
//!
//! The fingerprint is libp521's: the first 4 bytes of `D(32, "hd/id", packed66(pk))` of the key
//! the path starts from. It is not a BIP 32 fingerprint.

use core::convert::{TryFrom, TryInto};
use core::fmt;
use core::str::FromStr;

pub use p521_bitcoin;
#[cfg(feature = "p521-draft4")]
pub use p521_bitcoin::v4 as draft;
/// The libp521 draft of HD derivation: [`draft`], or draft 4 with the `p521-hd-draft4` feature.
#[cfg(any(feature = "p521-draft4", feature = "p521-hd-draft4"))]
pub use p521_bitcoin::v4 as hd_draft;
#[cfg(not(feature = "p521-draft4"))]
pub use p521_bitcoin::v6 as draft;
/// The libp521 draft of HD derivation: [`draft`], or draft 4 with the `p521-hd-draft4` feature.
#[cfg(not(any(feature = "p521-draft4", feature = "p521-hd-draft4")))]
pub use p521_bitcoin::v6 as hd_draft;

use crate::prelude::*;
use crate::Error;

/// The libp521 draft this build signs, verifies and derives keys with.
pub const P521_DRAFT: u8 = if cfg!(feature = "p521-draft4") { 4 } else { 6 };

/// The libp521 draft this build derives HD keys with, and whose extended keys it reads: draft 4
/// with the `p521-draft4` or `p521-hd-draft4` feature, else draft 6.
///
/// It differs from [`P521_DRAFT`] only with `p521-hd-draft4` alone: draft 4 keys signed with
/// draft 6 signatures. That is how a wallet follows a network that switches from draft 4 to
/// draft 6 signatures at some height: the keys, and so the outputs, stay the same.
pub const P521_HD_DRAFT: u8 = if cfg!(any(feature = "p521-draft4", feature = "p521-hd-draft4")) {
    4
} else {
    6
};

/// The `key_version` of a P-521 signature message (bip-p521-tapscript).
pub const P2MR_KEY_VERSION_P521: u8 = 0x04;

/// The byte size of a packed66 P-521 public key.
pub const P521_PUBLIC_KEY_SIZE: usize = 66;

/// The byte size of a P-521 signature with `SIGHASH_DEFAULT` under [`P521_DRAFT`]: 131 for
/// draft 6, 132 for draft 4. An explicit sighash type adds one byte.
pub const P521_SIGNATURE_SIZE: usize = core::mem::size_of::<draft::Signature>();

/// The byte size of a libp521 extended key envelope.
pub const P521_XKEY_SIZE: usize = 146;

/// The first hardened child index.
pub const P521_HARDENED: u32 = 1 << 31;

pub(crate) fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn parse_hex_vec(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if b.len() % 2 != 0 {
        return None;
    }
    b.chunks(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

fn write_hex(f: &mut fmt::Formatter<'_>, bytes: &[u8]) -> fmt::Result {
    for b in bytes {
        write!(f, "{:02x}", b)?;
    }
    Ok(())
}

fn err(msg: &str, s: &str) -> Error { Error::Unexpected(format!("{} `{}`", msg, s)) }

/// A packed66 P-521 public key that is a point on the curve.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P521Pk([u8; P521_PUBLIC_KEY_SIZE]);

impl P521Pk {
    /// Parses a packed66 key. `None` unless it is canonical and on the curve.
    pub fn from_bytes(bytes: [u8; P521_PUBLIC_KEY_SIZE]) -> Option<Self> {
        draft::PublicKey::from_bytes(&bytes)
            .ok()
            .map(|_| P521Pk(bytes))
    }

    /// Parses a packed66 key from a slice of exactly 66 bytes.
    pub fn from_slice(bytes: &[u8]) -> Option<Self> { Self::from_bytes(bytes.try_into().ok()?) }

    /// The packed66 encoding.
    pub const fn to_bytes(self) -> [u8; P521_PUBLIC_KEY_SIZE] { self.0 }

    /// The packed66 encoding.
    pub const fn as_bytes(&self) -> &[u8; P521_PUBLIC_KEY_SIZE] { &self.0 }

    /// The key as a [`draft::PublicKey`].
    pub fn to_public_key(&self) -> draft::PublicKey {
        draft::PublicKey::from_bytes(&self.0).expect("checked on construction")
    }

    /// libp521's fingerprint of the key: the first 4 bytes of its `hd/id` identifier under
    /// [`P521_HD_DRAFT`].
    pub fn fingerprint(&self) -> [u8; 4] {
        hd_draft::hd::identifier(
            hd_draft::PublicKey::from_bytes(&self.0).expect("checked on construction"),
        )[..4]
            .try_into()
            .expect("4 bytes")
    }

    /// Verifies a [`P521_SIGNATURE_SIZE`]-byte signature over `msg` (no sighash type byte).
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> bool {
        let Ok(sig) = <&draft::Signature>::try_from(sig) else {
            return false;
        };
        self.to_public_key().verify(msg, sig).is_ok()
    }
}

impl From<draft::PublicKey> for P521Pk {
    fn from(pk: draft::PublicKey) -> Self { P521Pk(pk.to_bytes()) }
}

impl P521Pk {
    /// The key of an [`hd_draft`] public key (the same type as [`draft::PublicKey`] unless only
    /// `p521-hd-draft4` is set).
    pub fn from_hd(pk: hd_draft::PublicKey) -> Self { P521Pk(pk.to_bytes()) }
}

impl fmt::Display for P521Pk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write_hex(f, &self.0) }
}

impl fmt::Debug for P521Pk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

impl FromStr for P521Pk {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        parse_hex_vec(s)
            .and_then(|bytes| P521Pk::from_slice(&bytes))
            .ok_or_else(|| err("invalid P-521 public key", s))
    }
}

/// A libp521 extended public key of [`P521_HD_DRAFT`]: a 146-byte envelope.
///
/// PROVISIONAL: displayed and parsed as 292 hex characters, a format of this fork only (see the
/// [module documentation](self)). The envelope itself is libp521's provisional format.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct P521Xpub([u8; P521_XKEY_SIZE]);

impl P521Xpub {
    /// Parses a public envelope of this build's draft.
    pub fn from_bytes(bytes: [u8; P521_XKEY_SIZE]) -> Option<Self> {
        hd_draft::hd::Node::from_public(&bytes)
            .ok()
            .map(|_| P521Xpub(bytes))
    }

    /// The envelope.
    pub const fn to_bytes(self) -> [u8; P521_XKEY_SIZE] { self.0 }

    /// The envelope as a [`hd_draft::hd::Node`].
    pub fn to_node(&self) -> hd_draft::hd::Node<hd_draft::PublicKey> {
        hd_draft::hd::Node::from_public(&self.0).expect("checked on construction")
    }

    /// The key at this node.
    pub fn public_key(&self) -> P521Pk {
        P521Pk::from_slice(&self.0[80..]).expect("checked on construction")
    }

    /// libp521's fingerprint of the key at this node.
    pub fn fingerprint(&self) -> [u8; 4] { self.public_key().fingerprint() }

    /// Derives the key at `path` below this node. Every step must be non-hardened.
    pub fn derive(&self, path: &[u32]) -> Result<P521Pk, Error> {
        let mut node = self.to_node();
        for &index in path {
            node = node
                .child(index)
                .map_err(|e| Error::Unexpected(format!("P-521 derivation: {}", e)))?;
        }
        Ok(P521Pk::from_hd(node.extended().key))
    }
}

impl From<&hd_draft::hd::Node<hd_draft::PublicKey>> for P521Xpub {
    fn from(node: &hd_draft::hd::Node<hd_draft::PublicKey>) -> Self { P521Xpub(node.to_public()) }
}

// PROVISIONAL: hex encoding of the envelope, without a network marker. See the module docs.
impl fmt::Display for P521Xpub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write_hex(f, &self.0) }
}

impl fmt::Debug for P521Xpub {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

/// Where a P-521 key comes from: the fingerprint of the key a path starts from, and the path.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct P521KeyOrigin {
    /// libp521's fingerprint of the root key.
    pub fingerprint: [u8; 4],
    /// The path from the root key, with the hardened bit in each index.
    pub path: Vec<u32>,
}

/// A path as it is written in a descriptor, without a leading `m`: `/360'/0'/0`.
pub fn fmt_path(f: &mut fmt::Formatter<'_>, path: &[u32]) -> fmt::Result {
    for &index in path {
        if index >= P521_HARDENED {
            write!(f, "/{}'", index - P521_HARDENED)?;
        } else {
            write!(f, "/{}", index)?;
        }
    }
    Ok(())
}

fn parse_index(s: &str) -> Option<u32> {
    let (num, hardened) = match s.strip_suffix('\'').or_else(|| s.strip_suffix('h')) {
        Some(num) => (num, true),
        None => (s, false),
    };
    if num.is_empty() || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let index: u32 = num.parse().ok()?;
    if index >= P521_HARDENED {
        return None;
    }
    Some(if hardened {
        index + P521_HARDENED
    } else {
        index
    })
}

/// A P-521 key in a descriptor.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum P521DescriptorKey {
    /// A single key.
    Single {
        /// Where the key comes from, if known.
        origin: Option<P521KeyOrigin>,
        /// The key.
        key: P521Pk,
    },
    /// An extended public key with non-hardened steps below it.
    XPub {
        /// Where the extended key comes from, if known.
        origin: Option<P521KeyOrigin>,
        /// The extended key.
        xpub: P521Xpub,
        /// Non-hardened steps below `xpub`.
        path: Vec<u32>,
        /// Whether a final non-hardened wildcard step `/*` follows `path`.
        wildcard: bool,
    },
}

impl P521DescriptorKey {
    /// Whether the key ends in a wildcard.
    pub fn has_wildcard(&self) -> bool {
        matches!(self, P521DescriptorKey::XPub { wildcard: true, .. })
    }

    /// Replaces the wildcard, if any, with `index`.
    pub fn at_derivation_index(&self, index: u32) -> Result<Self, super::ConversionError> {
        match self {
            P521DescriptorKey::XPub { origin, xpub, path, wildcard: true } => {
                if index >= P521_HARDENED {
                    return Err(super::ConversionError::HardenedChild);
                }
                let mut path = path.clone();
                path.push(index);
                Ok(P521DescriptorKey::XPub {
                    origin: origin.clone(),
                    xpub: *xpub,
                    path,
                    wildcard: false,
                })
            }
            other => Ok(other.clone()),
        }
    }

    /// The key, if it has no wildcard.
    pub fn definite_key(&self) -> Option<P521Pk> {
        match self {
            P521DescriptorKey::Single { key, .. } => Some(*key),
            P521DescriptorKey::XPub { wildcard: true, .. } => None,
            P521DescriptorKey::XPub { xpub, path, .. } => xpub.derive(path).ok(),
        }
    }

    /// Whether the key has origin information to put in a PSBT: an explicit origin, or an
    /// extended key (which is its own root).
    pub fn has_origin(&self) -> bool {
        match self {
            P521DescriptorKey::Single { origin, .. } => origin.is_some(),
            P521DescriptorKey::XPub { .. } => true,
        }
    }

    /// The fingerprint of the root key: that of the origin, or else of the key itself.
    pub fn master_fingerprint(&self) -> [u8; 4] {
        match self {
            P521DescriptorKey::Single { origin: Some(o), .. }
            | P521DescriptorKey::XPub { origin: Some(o), .. } => o.fingerprint,
            P521DescriptorKey::Single { key, .. } => key.fingerprint(),
            P521DescriptorKey::XPub { xpub, .. } => xpub.fingerprint(),
        }
    }

    /// The full path from the root key. `None` while there is a wildcard.
    pub fn full_derivation_path(&self) -> Option<Vec<u32>> {
        match self {
            P521DescriptorKey::Single { origin, .. } => {
                Some(origin.as_ref().map(|o| o.path.clone()).unwrap_or_default())
            }
            P521DescriptorKey::XPub { wildcard: true, .. } => None,
            P521DescriptorKey::XPub { origin, path, .. } => {
                let mut full = origin.as_ref().map(|o| o.path.clone()).unwrap_or_default();
                full.extend_from_slice(path);
                Some(full)
            }
        }
    }
}

impl From<P521Pk> for P521DescriptorKey {
    fn from(key: P521Pk) -> Self { P521DescriptorKey::Single { origin: None, key } }
}

impl fmt::Display for P521DescriptorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let origin = match self {
            P521DescriptorKey::Single { origin, .. } | P521DescriptorKey::XPub { origin, .. } => {
                origin
            }
        };
        if let Some(o) = origin {
            f.write_str("[")?;
            write_hex(f, &o.fingerprint)?;
            fmt_path(f, &o.path)?;
            f.write_str("]")?;
        }
        match self {
            P521DescriptorKey::Single { key, .. } => write!(f, "{}", key),
            P521DescriptorKey::XPub { xpub, path, wildcard, .. } => {
                write!(f, "{}", xpub)?;
                fmt_path(f, path)?;
                if *wildcard {
                    f.write_str("/*")?;
                }
                Ok(())
            }
        }
    }
}

impl fmt::Debug for P521DescriptorKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(self, f) }
}

impl FromStr for P521DescriptorKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let (origin, rest) = if let Some(inner) = s.strip_prefix('[') {
            let close = inner
                .find(']')
                .ok_or_else(|| err("unclosed P-521 key origin", s))?;
            let mut parts = inner[..close].split('/');
            let fingerprint = parse_hex_vec(parts.next().unwrap_or(""))
                .and_then(|v| <[u8; 4]>::try_from(v).ok())
                .ok_or_else(|| err("invalid P-521 origin fingerprint", s))?;
            let path = parts
                .map(parse_index)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| err("invalid P-521 origin path", s))?;
            (Some(P521KeyOrigin { fingerprint, path }), &inner[close + 1..])
        } else {
            (None, s)
        };

        let mut steps = rest.split('/');
        let key_hex = steps.next().unwrap_or("");
        match key_hex.len() {
            n if n == 2 * P521_PUBLIC_KEY_SIZE => {
                if steps.next().is_some() {
                    return Err(err("a single P-521 key takes no derivation steps", s));
                }
                Ok(P521DescriptorKey::Single { origin, key: P521Pk::from_str(key_hex)? })
            }
            n if n == 2 * P521_XKEY_SIZE => {
                let xpub = parse_hex_vec(key_hex)
                    .and_then(|v| <[u8; P521_XKEY_SIZE]>::try_from(v).ok())
                    .and_then(P521Xpub::from_bytes)
                    .ok_or_else(|| {
                        Error::Unexpected(format!(
                            "invalid P-521 extended public key (this build expects libp521 draft {}) `{}`",
                            P521_HD_DRAFT, s
                        ))
                    })?;
                let steps: Vec<&str> = steps.collect();
                let (steps, wildcard) = match steps.split_last() {
                    Some((&"*", init)) => (init, true),
                    Some((last, _)) if last.starts_with('*') => {
                        return Err(err("P-521 keys support only a non-hardened wildcard", s))
                    }
                    _ => (&steps[..], false),
                };
                let path = steps
                    .iter()
                    .map(|step| parse_index(step).filter(|i| *i < P521_HARDENED))
                    .collect::<Option<Vec<_>>>()
                    .ok_or_else(|| {
                        err("steps below a P-521 extended public key must be non-hardened", s)
                    })?;
                Ok(P521DescriptorKey::XPub { origin, xpub, path, wildcard })
            }
            _ => Err(err("invalid P-521 key", s)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn account() -> hd_draft::hd::Node<hd_draft::PublicKey> {
        let seed = [7u8; 64];
        hd_draft::hd::Node::master(&seed)
            .unwrap()
            .child(P521_HARDENED + 360)
            .unwrap()
            .child(P521_HARDENED)
            .unwrap()
            .child(P521_HARDENED)
            .unwrap()
            .neuter()
    }

    #[test]
    fn hd_keys_sign_with_the_signing_draft() {
        // A key derived under P521_HD_DRAFT signs and verifies under P521_DRAFT.
        let child = hd_draft::hd::Node::master(&[3u8; 64])
            .unwrap()
            .child(P521_HARDENED)
            .unwrap()
            .child(7)
            .unwrap();
        let signing = draft::SigningKey::from_bytes(&child.extended().key.to_bytes()).unwrap();
        let pk = P521Pk::from_hd(child.extended().key.public_key());
        assert_eq!(P521Pk::from(signing.public_key()), pk);
        let sig = signing.sign(&[9u8; 32], &[1u8; 32]).unwrap();
        assert_eq!(sig.len(), P521_SIGNATURE_SIZE);
        assert!(pk.verify(&[9u8; 32], &sig));
    }

    #[test]
    fn signature_size_follows_draft() {
        assert_eq!(P521_SIGNATURE_SIZE, if P521_DRAFT == 4 { 132 } else { 131 });
    }

    #[test]
    fn xpub_round_trip_and_derivation() {
        let node = account();
        let xpub = P521Xpub::from(&node);
        let s = format!("[01020304/360'/0'/0']{}/0/*", xpub);
        let key = P521DescriptorKey::from_str(&s).unwrap();
        assert_eq!(key.to_string(), s);
        assert!(key.has_wildcard());
        assert_eq!(key.definite_key(), None);
        assert_eq!(key.full_derivation_path(), None);

        let at5 = key.at_derivation_index(5).unwrap();
        assert!(!at5.has_wildcard());
        let expected = P521Pk::from_hd(node.child(0).unwrap().child(5).unwrap().extended().key);
        assert_eq!(at5.definite_key(), Some(expected));
        assert_eq!(
            at5.full_derivation_path().unwrap(),
            vec![P521_HARDENED + 360, P521_HARDENED, P521_HARDENED, 0, 5]
        );
        assert_eq!(at5.master_fingerprint(), [1, 2, 3, 4]);
        assert!(key.at_derivation_index(P521_HARDENED).is_err());
    }

    #[test]
    fn rejects_bad_keys() {
        let xpub = P521Xpub::from(&account()).to_string();
        // Hardened step or wildcard below an xpub.
        assert!(P521DescriptorKey::from_str(&format!("{}/0'/*", xpub)).is_err());
        assert!(P521DescriptorKey::from_str(&format!("{}/0/*'", xpub)).is_err());
        // Another draft's envelope: patch the version byte (offset 4).
        let mut bytes = P521Xpub::from(&account()).to_bytes();
        bytes[4] = if P521_HD_DRAFT == 4 { 6 } else { 4 };
        assert!(P521Xpub::from_bytes(bytes).is_none());
        // A reserved bit set, and x = p.
        let mut key = account().extended().key.to_bytes();
        key[0] |= 0x02;
        assert!(P521Pk::from_bytes(key).is_none());
        let mut xp = [0xffu8; 66];
        xp[0] = 0x01;
        assert!(P521Pk::from_bytes(xp).is_none());
        // A single key takes no steps.
        let pk = P521Pk::from_hd(account().extended().key).to_string();
        assert!(P521DescriptorKey::from_str(&format!("{}/0", pk)).is_err());
    }
}
