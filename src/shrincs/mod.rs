//! SHRINCS post-quantum signatures and signing state management.
//!
//! [SHRINCS] is a hash-based signature scheme proposed for Bitcoin (`OP_CHECKSHRINCS`). Its
//! security rests only on SHA-256, and it pairs compact _stateful_ signatures (from 548 bytes)
//! with a _stateless_ fallback (5777 bytes) under one 48-byte public key.
//!
//! # State
//!
//! The compact signing path needs a counter which must never be reused or rolled back; see
//! [`state`]. A [`ShrincsSigner`] without trustworthy state signs statelessly: larger, but safe.
//!
//! For Pay-to-Merkle-Root PSBT signing and verification, see [`p2mr`](crate::p2mr).
//!
//! [SHRINCS]: https://github.com/SHRINCS/shrincs-bip

pub use bdk_shrincs::{
    self as scheme, MAX_SIGNATURE_SIZE, PUBLIC_KEY_SIZE, PublicKey, STATEFUL_SIGNATURE_SIZE_MIN,
    STATELESS_SIGNATURE_SIZE, SecretKey, Shape, SignatureKind, Structure,
};
use bitcoin::bip32::{DerivationPath, Xpriv};
use bitcoin::hashes::{Hash, HashEngine, Hmac, HmacEngine, sha512};
use bitcoin::secp256k1::{Secp256k1, Signing};

mod signer;
pub mod state;

pub use signer::{ShrincsSigner, SignError};
#[cfg(feature = "std")]
pub use state::{FileStateStore, FileStateStoreError};
pub use state::{KeyState, MemoryStateStore, StateStore};

/// Derives a SHRINCS key generation seed from a BIP 32 extended private key.
///
/// The seed is the first 48 bytes of `HMAC-SHA512(key = "bdk SHRINCS seed", msg = k)`, where `k`
/// is the 32-byte private key at `path`. Use a path made only of hardened steps which is not used
/// for anything else, such as `m/360'/0'/0'`.
///
/// This derivation is specific to this crate: no standard for deriving hash-based keys from a
/// BIP 32 seed exists yet. A key derived this way can be regenerated from the wallet seed, but
/// its signing state cannot: a regenerated key signs statelessly until its counter is
/// [resumed](StateStore::resume).
pub fn seed_from_xprv<C: Signing>(
    secp: &Secp256k1<C>,
    xprv: &Xpriv,
    path: &DerivationPath,
) -> Result<[u8; bdk_shrincs::SEED_SIZE], bitcoin::bip32::Error> {
    let child = xprv.derive_priv(secp, path)?;
    let mut engine = HmacEngine::<sha512::Hash>::new(b"bdk SHRINCS seed");
    engine.input(&child.private_key.secret_bytes());
    let mac = Hmac::<sha512::Hash>::from_engine(engine);
    let mut seed = [0u8; bdk_shrincs::SEED_SIZE];
    seed.copy_from_slice(&mac.as_byte_array()[..bdk_shrincs::SEED_SIZE]);
    Ok(seed)
}

/// Returns the state counter for a signature's leaf position in `structure`, if it is a stateful
/// signature at a position `structure` holds.
///
/// Inverse of [`Structure::leaf_position`]: returns `Some(c)` precisely when
/// `structure.leaf_position(c) == Some((leaf_index, leaf_height))`. Returns `None` for
/// [`SignatureKind::Stateless`].
pub fn counter_of(structure: Structure, kind: SignatureKind) -> Option<u64> {
    let SignatureKind::Stateful {
        leaf_height,
        leaf_index,
    } = kind
    else {
        return None;
    };
    let depth = structure.depth();
    if depth == 0 {
        return None;
    }
    let bottom_height = bdk_shrincs::FXMSS_HEIGHT - depth;
    match structure.shape() {
        Shape::Unbalanced => {
            if leaf_index == 0 && leaf_height == bottom_height {
                Some(depth as u64)
            } else if leaf_index == 1 {
                let counter = (bdk_shrincs::FXMSS_HEIGHT - 1).checked_sub(leaf_height)? as u64;
                (counter < depth as u64).then_some(counter)
            } else {
                None
            }
        }
        Shape::Balanced => {
            if leaf_height != bottom_height {
                return None;
            }
            if depth >= bdk_shrincs::BXMSS_MAX_DEPTH || leaf_index < (1u64 << depth) {
                Some(leaf_index)
            } else {
                None
            }
        }
        Shape::ClosingBalanced => {
            if depth >= bdk_shrincs::BXMSS_MAX_DEPTH {
                return None;
            }
            let commit_cap = 1u64 << depth;
            let commit_height = bdk_shrincs::FXMSS_HEIGHT - 1 - depth;
            if leaf_height == commit_height && leaf_index < commit_cap {
                return Some(leaf_index);
            }
            let c = bdk_shrincs::CLOSING_BALANCED_CLOSE_LEAVES;
            let last_height = bdk_shrincs::FXMSS_HEIGHT - c;
            if leaf_height == last_height && leaf_index == (1u64 << (c - 1)) {
                return Some(commit_cap + (c - 1) as u64);
            }
            let k = (bdk_shrincs::FXMSS_HEIGHT - 2).checked_sub(leaf_height)?;
            if k + 1 < c && leaf_index == (1u64 << (k + 1)) + 1 {
                Some(commit_cap + k as u64)
            } else {
                None
            }
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn counter_of_inverts_leaf_position_for_unbalanced_and_balanced_trees() {
        let kind = |(leaf_index, leaf_height)| SignatureKind::Stateful {
            leaf_height,
            leaf_index,
        };
        let u = [0, 1, 8, 255].into_iter().map(Structure::unbalanced);
        let b = [0, 1, 10]
            .into_iter()
            .map(|d| Structure::balanced(d).unwrap());
        let cb = [1, 4, 8]
            .into_iter()
            .map(|d| Structure::closing_balanced(d).unwrap());
        for s in u.chain(b).chain(cb) {
            assert_eq!(counter_of(s, SignatureKind::Stateless), None);
            for c in 0..s.capacity().unwrap() {
                assert_eq!(counter_of(s, kind(s.leaf_position(c).unwrap())), Some(c));
            }
        }
        let full = Structure::balanced(64).unwrap();
        for c in [0, 1, 1u64 << 63, u64::MAX] {
            assert_eq!(
                counter_of(full, kind(full.leaf_position(c).unwrap())),
                Some(c)
            );
        }
        for (s, h, i) in [
            (Structure::unbalanced(0), 255, 0),
            (Structure::unbalanced(0), 254, 1),
            (Structure::balanced(0).unwrap(), 255, 0),
            (Structure::unbalanced(8), 247, 2),
            (Structure::unbalanced(8), 248, 0),
            (Structure::unbalanced(8), 246, 1),
            (Structure::unbalanced(8), 255, 1),
            (Structure::balanced(10).unwrap(), 245, 1024),
            (Structure::balanced(10).unwrap(), 244, 0),
        ] {
            assert_eq!(counter_of(s, kind((i, h))), None);
        }
    }
}
