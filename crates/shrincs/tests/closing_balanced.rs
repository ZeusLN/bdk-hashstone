use bdk_shrincs::{
    keygen, sign, signature_kind, verify, CachedSigner, SignatureKind, Structure,
    CLOSING_BALANCED_CLOSE_LEAVES, DEFAULT_MAX_LEAVES, SEED_SIZE, STATELESS_SIGNATURE_SIZE,
};

const CTX: &[u8] = b"bitcoin/tapscript";

#[test]
fn closing_balanced_commit_and_closing_leaves_verify_and_match_sizes() {
    let seed = [0x42u8; SEED_SIZE];
    let structure = Structure::closing_balanced(4).expect("valid structure");
    assert_eq!(structure.commit_capacity(), Some(16));
    assert_eq!(
        structure.capacity(),
        Some(16 + CLOSING_BALANCED_CLOSE_LEAVES as u64)
    );

    let (sk, pk) = keygen(&seed, structure).expect("keygen");
    let cached = CachedSigner::keygen(&seed, structure, DEFAULT_MAX_LEAVES).expect("cached keygen");
    assert_eq!(cached.public_key(), pk);
    assert_eq!(cached.secret_key().to_bytes(), sk.to_bytes());

    // Round-trip cache serialization.
    let cache_bytes = cached.to_cache_bytes();
    let restored = CachedSigner::from_secret_key_and_cache(sk.clone(), &cache_bytes)
        .expect("restore from cache");
    assert_eq!(restored.public_key(), pk);

    // Every commitment leaf 0..16 verifies and matches uncached signing byte-for-byte.
    for n in 0..16u64 {
        let msg = [n as u8; 32];
        let sig_uncached = sign(&msg, CTX, &sk, Some(n), None).expect("uncached sign");
        let sig_cached = restored
            .sign(&msg, CTX, Some(n), None)
            .expect("cached sign");
        assert_eq!(sig_uncached, sig_cached);
        assert!(verify(&msg, &sig_cached, CTX, &pk));
        assert!(matches!(
            signature_kind(&sig_cached),
            Some(SignatureKind::Stateful { leaf_index, .. }) if leaf_index == n
        ));
    }

    // Every cooperative-close leaf 0..16 verifies with exact shallow sizes:
    // close #0 = depth 2 -> 564 B, close #1 = depth 3 -> 580 B, close #2 = depth 4 -> 596 B.
    let expected_first_three = [564usize, 580, 596];
    for attempt in 0..CLOSING_BALANCED_CLOSE_LEAVES {
        let ctr = structure.closing_counter(attempt).expect("closing counter");
        let msg = [0xa0u8.wrapping_add(attempt); 32];
        let sig_uncached = sign(&msg, CTX, &sk, Some(ctr), None).expect("uncached close sign");
        let sig_cached = restored
            .sign(&msg, CTX, Some(ctr), None)
            .expect("cached close sign");
        assert_eq!(sig_uncached, sig_cached);
        if (attempt as usize) < expected_first_three.len() {
            assert_eq!(sig_cached.len(), expected_first_three[attempt as usize]);
        }
        assert!(verify(&msg, &sig_cached, CTX, &pk));
    }

    // Out-of-range counter falls back to stateless (5,777 B) and verifies.
    let stateless_sig = restored
        .sign(&[0xffu8; 32], CTX, Some(999), None)
        .expect("stateless fallback");
    assert_eq!(stateless_sig.len(), STATELESS_SIGNATURE_SIZE);
    assert!(verify(&[0xffu8; 32], &stateless_sig, CTX, &pk));
}

#[test]
fn cached_signer_matches_balanced_and_unbalanced_shapes() {
    let seed = [0x11u8; SEED_SIZE];
    for structure in [Structure::balanced(4).unwrap(), Structure::unbalanced(6)] {
        let (sk, pk) = keygen(&seed, structure).expect("keygen");
        let cached = CachedSigner::keygen(&seed, structure, DEFAULT_MAX_LEAVES).expect("cached");
        assert_eq!(cached.public_key(), pk);
        for ctr in 0..4u64 {
            let msg = [ctr as u8 + 7; 32];
            let s1 = sign(&msg, CTX, &sk, Some(ctr), None).unwrap();
            let s2 = cached.sign(&msg, CTX, Some(ctr), None).unwrap();
            assert_eq!(s1, s2);
            assert!(verify(&msg, &s2, CTX, &pk));
        }
    }
}

#[test]
fn closing_balanced_depth_16_sub_cache_signing_verifies() {
    let seed = [0x99u8; SEED_SIZE];
    let structure = Structure::closing_balanced(16).expect("depth 16");
    let t0 = std::time::Instant::now();
    let cached =
        CachedSigner::keygen(&seed, structure, (1u64 << 16) + 32).expect("depth 16 keygen");
    let keygen_ms = t0.elapsed().as_millis();
    let pk = cached.public_key();

    // Sign several commitment leaves across subtrees and closing leaf 0.
    let t1 = std::time::Instant::now();
    for &ctr in &[0u64, 1, 7, 1024, 65535] {
        let msg = ctr.to_le_bytes();
        let sig = cached
            .sign(&msg, CTX, Some(ctr), None)
            .expect("sign commit");
        assert!(verify(&msg, &sig, CTX, &pk));
        // Depth 17 -> 531 + 3 + 16*17 = 806 bytes.
        assert_eq!(sig.len(), 806);
    }
    let close_ctr = structure.closing_counter(0).unwrap();
    let close_sig = cached
        .sign(b"coop-close-0", CTX, Some(close_ctr), None)
        .expect("sign close");
    assert_eq!(close_sig.len(), 564);
    assert!(verify(b"coop-close-0", &close_sig, CTX, &pk));
    let sign_ms = t1.elapsed().as_millis();
    eprintln!(
        "depth-16 ClosingBalanced keygen={}ms, 6 cached signs={}ms",
        keygen_ms, sign_ms
    );
}
