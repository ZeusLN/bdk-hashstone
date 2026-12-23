struct Vector {
    pubkey: String,
    msg: String,
    ctx: String,
    sig: String,
    valid: bool,
    comment: String,
}

fn decode_hex(hex: &str) -> Vec<u8> {
    assert_eq!(hex.len() % 2, 0, "odd-length hex string");
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("valid hex byte"))
        .collect()
}

fn parse_vectors(raw: &str) -> Vec<Vector> {
    let b = raw.as_bytes();
    let mut i = 0;
    let skip_ws = |i: &mut usize| {
        while *i < b.len() && b[*i].is_ascii_whitespace() {
            *i += 1;
        }
    };
    let read_str = |i: &mut usize| -> String {
        skip_ws(i);
        assert_eq!(b[*i], b'"', "expected string at byte {}", *i);
        *i += 1;
        let start = *i;
        while b[*i] != b'"' {
            assert_ne!(b[*i], b'\\', "unexpected escape in vectors json");
            *i += 1;
        }
        let s = std::str::from_utf8(&b[start..*i]).expect("utf8").to_owned();
        *i += 1;
        s
    };

    skip_ws(&mut i);
    assert_eq!(b[i], b'[');
    i += 1;
    let mut out = Vec::new();
    loop {
        skip_ws(&mut i);
        if b[i] == b']' {
            break;
        }
        assert_eq!(b[i], b'{');
        i += 1;
        let (mut pubkey, mut msg, mut ctx, mut sig, mut valid, mut comment) =
            (None, None, None, None, None, None);
        loop {
            let key = read_str(&mut i);
            skip_ws(&mut i);
            assert_eq!(b[i], b':');
            i += 1;
            match key.as_str() {
                "pubkey" => pubkey = Some(read_str(&mut i)),
                "msg" => msg = Some(read_str(&mut i)),
                "ctx" => ctx = Some(read_str(&mut i)),
                "sig" => sig = Some(read_str(&mut i)),
                "comment" => comment = Some(read_str(&mut i)),
                "valid" => {
                    skip_ws(&mut i);
                    if b[i..].starts_with(b"true") {
                        valid = Some(true);
                        i += 4;
                    } else if b[i..].starts_with(b"false") {
                        valid = Some(false);
                        i += 5;
                    } else {
                        panic!("expected boolean at byte {i}");
                    }
                }
                other => panic!("unexpected key {other}"),
            }
            skip_ws(&mut i);
            match b[i] {
                b',' => i += 1,
                b'}' => {
                    i += 1;
                    break;
                }
                c => panic!("unexpected byte {c} at {i}"),
            }
        }
        out.push(Vector {
            pubkey: pubkey.expect("pubkey"),
            msg: msg.expect("msg"),
            ctx: ctx.expect("ctx"),
            sig: sig.expect("sig"),
            valid: valid.expect("valid"),
            comment: comment.expect("comment"),
        });
        skip_ws(&mut i);
        if b[i] == b',' {
            i += 1;
        }
    }
    out
}

#[test]
fn node_vectors_give_the_same_verdict() {
    let entries = parse_vectors(include_str!("data/shrincs_vectors.json"));
    assert_eq!(entries.len(), 44, "expected 44 vectors");
    let valid_count = entries.iter().filter(|e| e.valid).count();
    assert_eq!(valid_count, 31, "expected 31 valid vectors");

    let mut mismatches = Vec::new();
    for entry in &entries {
        let pk_bytes = decode_hex(&entry.pubkey);
        let msg = decode_hex(&entry.msg);
        let ctx = decode_hex(&entry.ctx);
        let sig = decode_hex(&entry.sig);

        let pk = bdk_shrincs::PublicKey::from_slice(&pk_bytes).expect("48-byte pubkey");
        let actual = bdk_shrincs::verify(&msg, &sig, &ctx, &pk);
        if actual != entry.valid {
            mismatches.push(format!(
                "{} (expected {}, got {actual})",
                entry.comment, entry.valid
            ));
        }
    }

    assert!(
        mismatches.is_empty(),
        "SHRINCS vector mismatches:\n{}",
        mismatches.join("\n")
    );
}
