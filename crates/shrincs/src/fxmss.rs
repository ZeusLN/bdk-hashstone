#![allow(missing_docs)]
//! FXMSS: the flexible (balanced, unbalanced, or closing-balanced) XMSS tree of WOTS+C leaves
//! used by the stateful path, plus a bounded-RAM cached tree for O(1) / sub-ms signing.

use alloc::vec;
use alloc::vec::Vec;

use crate::hash::{Adrs, Hasher, Node, N};
use crate::wots::{self, WOTS_C_SIGNATURE_SIZE};
use crate::{
    CLOSING_BALANCED_CLOSE_LEAVES, FXMSS_HEIGHT, FXMSS_SHAPE_BALANCED,
    FXMSS_SHAPE_CLOSING_BALANCED, FXMSS_SHAPE_UNBALANCED,
};

/// Maximum depth stored in the flat upper Merkle cache (`2^14 = 16,384` nodes at the bottom cache
/// layer -> `<= 512 KiB` RAM even for depth-20 funding keys).
pub const MAX_CACHE_DEPTH: u8 = 14;

/// `x >> s`, yielding zero when `s` reaches the integer width (as an unbounded integer would).
fn shr(x: u64, s: u32) -> u64 {
    x.checked_shr(s).unwrap_or(0)
}

/// Computes all nodes of the right unbalanced closing chain for `Shape::ClosingBalanced`.
///
/// Returns `(spine, close_leaves)` where:
/// - `spine[k]` (`0 <= k < C`) is at `(height = 254 - k, index = 1 << k)`, with `spine[0]` being
///   the right child of the FXMSS root `(254, 1)` and `spine[C - 1]` being the final closing leaf.
/// - `close_leaves[k]` (`0 <= k < C - 1`) is the right child of `spine[k]` at
///   `(height = 253 - k, index = (1 << (k + 1)) + 1)` (depth `k + 2`).
pub fn closing_chain_nodes(h: &Hasher, sk_seed: &Node, commit_depth: u8) -> (Vec<Node>, Vec<Node>) {
    let c = CLOSING_BALANCED_CLOSE_LEAVES as usize;
    let mut spine = vec![[0u8; N]; c];
    let mut close_leaves = vec![[0u8; N]; c - 1];

    // Bottom left leaf: k = C - 1 at height = 255 - C, index = 1 << (C - 1).
    let bottom_height = FXMSS_HEIGHT - CLOSING_BALANCED_CLOSE_LEAVES;
    let bottom_index = 1u64 << (CLOSING_BALANCED_CLOSE_LEAVES - 1);
    spine[c - 1] = wots::wots_c_pubkey_gen(
        h,
        sk_seed,
        bottom_height,
        bottom_index,
        FXMSS_SHAPE_CLOSING_BALANCED,
        commit_depth,
    );

    for k in (0..(c - 1)).rev() {
        let leaf_height = FXMSS_HEIGHT - 2 - k as u8;
        let leaf_index = (1u64 << (k + 1)) + 1;
        close_leaves[k] = wots::wots_c_pubkey_gen(
            h,
            sk_seed,
            leaf_height,
            leaf_index,
            FXMSS_SHAPE_CLOSING_BALANCED,
            commit_depth,
        );
        let parent_height = FXMSS_HEIGHT - 1 - k as u8;
        let parent_index = 1u64 << k;
        spine[k] = h.h2(
            &Adrs::fxmss_tree(parent_height, parent_index),
            &spine[k + 1],
            &close_leaves[k],
        );
    }

    (spine, close_leaves)
}

/// Computes a node inside a balanced subtree whose leaves sit at `leaf_height`.
fn balanced_subtree_node(
    h: &Hasher,
    sk_seed: &Node,
    node_index: u64,
    node_height: u8,
    leaf_height: u8,
    shape_tag: u8,
    tree_depth: u8,
) -> Node {
    if node_height == leaf_height {
        return wots::wots_c_pubkey_gen(h, sk_seed, node_height, node_index, shape_tag, tree_depth);
    }
    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = balanced_subtree_node(
        h,
        sk_seed,
        lchild_index,
        child_height,
        leaf_height,
        shape_tag,
        tree_depth,
    );
    let rchild = balanced_subtree_node(
        h,
        sk_seed,
        lchild_index + 1,
        child_height,
        leaf_height,
        shape_tag,
        tree_depth,
    );
    h.h2(&Adrs::fxmss_tree(node_height, node_index), &lchild, &rchild)
}

/// `fxmss_node`: the node at (`node_index`, `node_height`), computed from scratch.
pub fn fxmss_node(
    h: &Hasher,
    sk_seed: &Node,
    node_index: u64,
    node_height: u8,
    shape_tag: u8,
    tree_depth: u8,
) -> Node {
    if shape_tag == FXMSS_SHAPE_CLOSING_BALANCED {
        let leaf_height = FXMSS_HEIGHT - 1 - tree_depth;
        if node_height == FXMSS_HEIGHT && node_index == 0 {
            let left = balanced_subtree_node(
                h,
                sk_seed,
                0,
                FXMSS_HEIGHT - 1,
                leaf_height,
                shape_tag,
                tree_depth,
            );
            let (spine, _) = closing_chain_nodes(h, sk_seed, tree_depth);
            return h.h2(&Adrs::fxmss_tree(FXMSS_HEIGHT, 0), &left, &spine[0]);
        }
        let node_depth = FXMSS_HEIGHT - node_height;
        // Determine whether this node lives in the left balanced subtree (top bit 0) or the right
        // unbalanced closing chain (top bit 1).
        let in_right = node_depth > 0 && shr(node_index, (node_depth - 1) as u32) == 1;
        if !in_right {
            return balanced_subtree_node(
                h,
                sk_seed,
                node_index,
                node_height,
                leaf_height,
                shape_tag,
                tree_depth,
            );
        }
        let (spine, close_leaves) = closing_chain_nodes(h, sk_seed, tree_depth);
        let k = (node_depth - 1) as usize;
        if node_index == (1u64 << k) {
            return spine[k];
        }
        // Right child leaf of spine[k - 1]
        return close_leaves[k - 1];
    }

    let tree_balanced = shape_tag == FXMSS_SHAPE_BALANCED;
    let node_depth = FXMSS_HEIGHT - node_height;
    // Leaves are at the bottom layer or right children on the unbalanced spine.
    if node_depth == tree_depth || (!tree_balanced && node_index == 1) {
        return wots::wots_c_pubkey_gen(h, sk_seed, node_height, node_index, shape_tag, tree_depth);
    }
    let lchild_index = node_index << 1;
    let child_height = node_height - 1;
    let lchild = fxmss_node(
        h,
        sk_seed,
        lchild_index,
        child_height,
        shape_tag,
        tree_depth,
    );
    let rchild = fxmss_node(
        h,
        sk_seed,
        lchild_index + 1,
        child_height,
        shape_tag,
        tree_depth,
    );
    h.h2(&Adrs::fxmss_tree(node_height, node_index), &lchild, &rchild)
}

/// `fxmss_sign`. Appends the WOTS+C signature and authentication path to `out`. Returns `None` if
/// WOTS+C grinding was exhausted.
#[allow(clippy::too_many_arguments)]
pub fn fxmss_sign(
    h: &Hasher,
    message_digest: &[u8; 32],
    sk_seed: &Node,
    leaf_index: u64,
    leaf_height: u8,
    shape_tag: u8,
    tree_depth: u8,
    out: &mut Vec<u8>,
) -> Option<()> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    wots::wots_c_sign(
        h,
        message_digest,
        sk_seed,
        leaf_height,
        leaf_index,
        shape_tag,
        tree_depth,
        out,
    )?;
    for level in 0..leaf_depth {
        let sibling_index = shr(leaf_index, level as u32) ^ 1;
        let sibling_height = leaf_height + level;
        let node = fxmss_node(
            h,
            sk_seed,
            sibling_index,
            sibling_height,
            shape_tag,
            tree_depth,
        );
        out.extend_from_slice(&node);
    }
    Some(())
}

/// Bounded-RAM cached FXMSS tree supporting `Balanced`, `Unbalanced`, and `ClosingBalanced`
/// shapes with O(1) / sub-ms signing even at depths up to 20.
#[derive(Clone, Debug)]
pub struct CachedFxmssTree {
    pub shape_tag: u8,
    pub tree_depth: u8,
    /// Depth cached inside the balanced tree (or balanced left subtree for `ClosingBalanced`).
    /// For `Unbalanced`, `cache_depth == 0` and `balanced_nodes` is empty.
    pub cache_depth: u8,
    /// Flat 0-indexed binary heap of size `(1 << (cache_depth + 1)) - 1` for the balanced tree
    /// (for `Balanced`, index 0 is root `(255, 0)`; for `ClosingBalanced`, index 0 is `(254, 0)`).
    pub balanced_nodes: Vec<Node>,
    /// For `ClosingBalanced`: right spine `(254, 1)` .. `(239, 32768)`.
    /// For `Unbalanced`: spine nodes `(255, 0)` .. `(255 - d, 0)`.
    pub spine: Vec<Node>,
    /// For `ClosingBalanced`: closing leaves `0..C-1`.
    /// For `Unbalanced`: right-child leaves at depths `1..=d`.
    pub right_leaves: Vec<Node>,
    /// Cached FXMSS root (`sf_root`).
    pub root: Node,
}

impl CachedFxmssTree {
    /// Builds the cached tree (parallelizing the balanced subtree across threads under `std`
    /// when there are at least 256 leaves).
    pub fn build(h: &Hasher, sk_seed: &Node, shape_tag: u8, tree_depth: u8) -> Self {
        match shape_tag {
            FXMSS_SHAPE_UNBALANCED => {
                let d = tree_depth as usize;
                let mut spine = vec![[0u8; N]; d + 1];
                let mut right_leaves = vec![[0u8; N]; d];
                spine[d] = wots::wots_c_pubkey_gen(
                    h,
                    sk_seed,
                    FXMSS_HEIGHT - tree_depth,
                    0,
                    shape_tag,
                    tree_depth,
                );
                for k in (0..d).rev() {
                    let leaf_h = FXMSS_HEIGHT - 1 - k as u8;
                    right_leaves[k] =
                        wots::wots_c_pubkey_gen(h, sk_seed, leaf_h, 1, shape_tag, tree_depth);
                    let parent_h = FXMSS_HEIGHT - k as u8;
                    spine[k] = h.h2(
                        &Adrs::fxmss_tree(parent_h, 0),
                        &spine[k + 1],
                        &right_leaves[k],
                    );
                }
                let root = spine[0];
                Self {
                    shape_tag,
                    tree_depth,
                    cache_depth: 0,
                    balanced_nodes: Vec::new(),
                    spine,
                    right_leaves,
                    root,
                }
            }
            FXMSS_SHAPE_BALANCED | FXMSS_SHAPE_CLOSING_BALANCED => {
                let is_closing = shape_tag == FXMSS_SHAPE_CLOSING_BALANCED;
                let subtree_root_height = if is_closing {
                    FXMSS_HEIGHT - 1
                } else {
                    FXMSS_HEIGHT
                };
                let leaf_height = subtree_root_height - tree_depth;
                let cache_depth = tree_depth.min(MAX_CACHE_DEPTH);
                let bottom_count = 1usize << cache_depth;
                let bottom_height = subtree_root_height - cache_depth;

                let mut bottom_nodes = vec![[0u8; N]; bottom_count];

                #[cfg(feature = "std")]
                {
                    let total_leaves = 1u64.checked_shl(tree_depth as u32).unwrap_or(u64::MAX);
                    let threads = if total_leaves >= 256 {
                        std::thread::available_parallelism()
                            .map(|n| n.get())
                            .unwrap_or(1)
                            .min(bottom_count)
                    } else {
                        1
                    };
                    if threads > 1 {
                        let chunk_size = bottom_count.div_ceil(threads);
                        std::thread::scope(|s| {
                            for (chunk_idx, chunk) in
                                bottom_nodes.chunks_mut(chunk_size).enumerate()
                            {
                                let start = chunk_idx * chunk_size;
                                s.spawn(move || {
                                    for (offset, slot) in chunk.iter_mut().enumerate() {
                                        let idx = (start + offset) as u64;
                                        *slot = balanced_subtree_node(
                                            h,
                                            sk_seed,
                                            idx,
                                            bottom_height,
                                            leaf_height,
                                            shape_tag,
                                            tree_depth,
                                        );
                                    }
                                });
                            }
                        });
                    } else {
                        for (idx, slot) in bottom_nodes.iter_mut().enumerate() {
                            *slot = balanced_subtree_node(
                                h,
                                sk_seed,
                                idx as u64,
                                bottom_height,
                                leaf_height,
                                shape_tag,
                                tree_depth,
                            );
                        }
                    }
                }

                #[cfg(not(feature = "std"))]
                {
                    for (idx, slot) in bottom_nodes.iter_mut().enumerate() {
                        *slot = balanced_subtree_node(
                            h,
                            sk_seed,
                            idx as u64,
                            bottom_height,
                            leaf_height,
                            shape_tag,
                            tree_depth,
                        );
                    }
                }

                let total_cached = (1usize << (cache_depth + 1)) - 1;
                let mut balanced_nodes = vec![[0u8; N]; total_cached];
                let bottom_offset = (1usize << cache_depth) - 1;
                balanced_nodes[bottom_offset..].copy_from_slice(&bottom_nodes);

                // Build upper layers bottom-up.
                for level in (0..cache_depth).rev() {
                    let level_start = (1usize << level) - 1;
                    let level_count = 1usize << level;
                    let node_height = subtree_root_height - level;
                    for i in 0..level_count {
                        let heap_idx = level_start + i;
                        let left = balanced_nodes[2 * heap_idx + 1];
                        let right = balanced_nodes[2 * heap_idx + 2];
                        balanced_nodes[heap_idx] =
                            h.h2(&Adrs::fxmss_tree(node_height, i as u64), &left, &right);
                    }
                }

                if is_closing {
                    let (spine, right_leaves) = closing_chain_nodes(h, sk_seed, tree_depth);
                    let root = h.h2(
                        &Adrs::fxmss_tree(FXMSS_HEIGHT, 0),
                        &balanced_nodes[0],
                        &spine[0],
                    );
                    Self {
                        shape_tag,
                        tree_depth,
                        cache_depth,
                        balanced_nodes,
                        spine,
                        right_leaves,
                        root,
                    }
                } else {
                    let root = balanced_nodes[0];
                    Self {
                        shape_tag,
                        tree_depth,
                        cache_depth,
                        balanced_nodes,
                        spine: Vec::new(),
                        right_leaves: Vec::new(),
                        root,
                    }
                }
            }
            _ => unreachable!("validated FXMSS shape"),
        }
    }

    /// Returns a node from the balanced subtree using the cache when within `cache_depth`, or
    /// computing only the small micro-subtree below `cache_depth`.
    fn balanced_node(&self, h: &Hasher, sk_seed: &Node, depth_in_subtree: u8, index: u64) -> Node {
        if depth_in_subtree <= self.cache_depth {
            let heap_idx = ((1usize << depth_in_subtree) - 1) + index as usize;
            return self.balanced_nodes[heap_idx];
        }
        let subtree_root_height = if self.shape_tag == FXMSS_SHAPE_CLOSING_BALANCED {
            FXMSS_HEIGHT - 1
        } else {
            FXMSS_HEIGHT
        };
        let leaf_height = subtree_root_height - self.tree_depth;
        let node_height = subtree_root_height - depth_in_subtree;
        balanced_subtree_node(
            h,
            sk_seed,
            index,
            node_height,
            leaf_height,
            self.shape_tag,
            self.tree_depth,
        )
    }

    /// Signs with the cached authentication path.
    pub fn sign_leaf(
        &self,
        h: &Hasher,
        message_digest: &[u8; 32],
        sk_seed: &Node,
        leaf_index: u64,
        leaf_height: u8,
        out: &mut Vec<u8>,
    ) -> Option<()> {
        wots::wots_c_sign(
            h,
            message_digest,
            sk_seed,
            leaf_height,
            leaf_index,
            self.shape_tag,
            self.tree_depth,
            out,
        )?;
        let leaf_depth = FXMSS_HEIGHT - leaf_height;
        match self.shape_tag {
            FXMSS_SHAPE_UNBALANCED => {
                for level in 0..leaf_depth {
                    let sib_depth = (leaf_depth - level) as usize;
                    let sib_index = shr(leaf_index, level as u32) ^ 1;
                    let node = if sib_index == 0 {
                        self.spine[sib_depth]
                    } else {
                        self.right_leaves[sib_depth - 1]
                    };
                    out.extend_from_slice(&node);
                }
            }
            FXMSS_SHAPE_BALANCED => {
                for level in 0..leaf_depth {
                    let sib_depth = leaf_depth - level;
                    let sib_index = shr(leaf_index, level as u32) ^ 1;
                    let node = self.balanced_node(h, sk_seed, sib_depth, sib_index);
                    out.extend_from_slice(&node);
                }
            }
            FXMSS_SHAPE_CLOSING_BALANCED => {
                let in_right = shr(leaf_index, (leaf_depth - 1) as u32) == 1;
                if !in_right {
                    // Commitment leaf inside the left balanced subtree.
                    for level in 0..self.tree_depth {
                        let depth_in_subtree = self.tree_depth - level;
                        let sib_index = shr(leaf_index, level as u32) ^ 1;
                        let node = self.balanced_node(h, sk_seed, depth_in_subtree, sib_index);
                        out.extend_from_slice(&node);
                    }
                    // Final sibling at depth 1 is the right closing chain root `spine[0]`.
                    out.extend_from_slice(&self.spine[0]);
                } else {
                    // Closing leaf on the right unbalanced spine.
                    for level in 0..(leaf_depth - 1) {
                        let sib_depth = (leaf_depth - level) as usize;
                        let sib_index = shr(leaf_index, level as u32) ^ 1;
                        let k = sib_depth - 1;
                        let node = if sib_index == (1u64 << k) {
                            self.spine[k]
                        } else {
                            self.right_leaves[k - 1]
                        };
                        out.extend_from_slice(&node);
                    }
                    // Final sibling at depth 1 is the left balanced subtree root.
                    out.extend_from_slice(&self.balanced_nodes[0]);
                }
            }
            _ => unreachable!("validated FXMSS shape"),
        }
        Some(())
    }

    /// Serializes the cached upper tree nodes for fast reload across restarts.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            3 + N
                + 4
                + self.balanced_nodes.len() * N
                + 4
                + self.spine.len() * N
                + 4
                + self.right_leaves.len() * N,
        );
        out.push(self.shape_tag);
        out.push(self.tree_depth);
        out.push(self.cache_depth);
        out.extend_from_slice(&self.root);
        out.extend_from_slice(&(self.balanced_nodes.len() as u32).to_le_bytes());
        for n in &self.balanced_nodes {
            out.extend_from_slice(n);
        }
        out.extend_from_slice(&(self.spine.len() as u32).to_le_bytes());
        for n in &self.spine {
            out.extend_from_slice(n);
        }
        out.extend_from_slice(&(self.right_leaves.len() as u32).to_le_bytes());
        for n in &self.right_leaves {
            out.extend_from_slice(n);
        }
        out
    }

    /// Deserializes a cached tree produced by [`Self::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 3 + N + 12 {
            return None;
        }
        let shape_tag = bytes[0];
        let tree_depth = bytes[1];
        let cache_depth = bytes[2];
        let mut root = [0u8; N];
        root.copy_from_slice(&bytes[3..3 + N]);
        let mut pos = 3 + N;
        let read_nodes = |pos: &mut usize| -> Option<Vec<Node>> {
            if *pos + 4 > bytes.len() {
                return None;
            }
            let count = u32::from_le_bytes(bytes[*pos..*pos + 4].try_into().ok()?) as usize;
            *pos += 4;
            let byte_len = count.checked_mul(N)?;
            if *pos + byte_len > bytes.len() {
                return None;
            }
            let mut nodes = Vec::with_capacity(count);
            for chunk in bytes[*pos..*pos + byte_len].chunks_exact(N) {
                let mut n = [0u8; N];
                n.copy_from_slice(chunk);
                nodes.push(n);
            }
            *pos += byte_len;
            Some(nodes)
        };
        let balanced_nodes = read_nodes(&mut pos)?;
        let spine = read_nodes(&mut pos)?;
        let right_leaves = read_nodes(&mut pos)?;
        if pos != bytes.len() {
            return None;
        }
        Some(Self {
            shape_tag,
            tree_depth,
            cache_depth,
            balanced_nodes,
            spine,
            right_leaves,
            root,
        })
    }
}

/// `fxmss_pubkey_from_sig`. The caller must have checked that `signature` holds a WOTS+C signature
/// followed by exactly `FXMSS_HEIGHT - leaf_height` nodes, and that `leaf_index` is in range.
pub fn fxmss_pubkey_from_sig(
    h: &Hasher,
    leaf_index: u64,
    leaf_height: u8,
    signature: &[u8],
    message_digest: &[u8; 32],
) -> Option<Node> {
    let leaf_depth = FXMSS_HEIGHT - leaf_height;
    let (wots_sig, auth) = signature.split_at(WOTS_C_SIGNATURE_SIZE);
    debug_assert_eq!(auth.len(), leaf_depth as usize * N);
    let mut node =
        wots::wots_c_pubkey_from_sig(h, wots_sig, message_digest, leaf_height, leaf_index)?;
    for level in 0..leaf_depth {
        let ancestor_index = shr(leaf_index, level as u32);
        let parent = Adrs::fxmss_tree(leaf_height + level + 1, ancestor_index >> 1);
        let mut sibling = [0u8; N];
        sibling.copy_from_slice(&auth[level as usize * N..(level as usize + 1) * N]);
        node = if ancestor_index % 2 == 0 {
            h.h2(&parent, &node, &sibling)
        } else {
            h.h2(&parent, &sibling, &node)
        };
    }
    Some(node)
}
