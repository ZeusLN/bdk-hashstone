# bdk-hashstone

A fork of BDK's wallet library, [`bdk_wallet`](https://github.com/bitcoindevkit/bdk_wallet), that receives to and spends from Pay-to-Merkle-Root outputs (P2MR, BIP 360) with secp256k1, SHRINCS and P-521 keys, under the rules of the [Hashstone](https://hashstone.org/) proposal: Hashcover (P2MR and `OP_CHECKSHRINCS`) plus P-521 keys in `OP_CHECKSIG`.

It is [SatoshiPortal/bdk-hashcover](https://github.com/SatoshiPortal/bdk-hashcover) (commit `30a15c6`, with its full history) plus P-521. Everything else is BDK as of upstream commit `a34ca30c173fdeb945035c229526ddc7d410f721`. The crate keeps the name `bdk_wallet`.

## Status

Experimental, unaudited, and not for real funds. SHRINCS has no published security proof, the opcode byte `0xd2` of `OP_CHECKSHRINCS` is provisional, the P-521 drafts change from week to week, and the rules can still change.

P-521 support raises the minimum Rust version to 1.88 and needs `std` (no `no_std` or WASM builds).

## P-521 drafts

P-521 keys are 66-byte packed66 points, checked by `OP_CHECKSIG` / `OP_CHECKSIGADD` (the node tells them from secp256k1 keys by their length), signing the BIP 342 message with `key_version` `0x04` (bip-p521-tapscript). The signature scheme and the HD derivation are those of a [libp521](https://github.com/Roasbeef/libp521) draft, implemented by [libp521-rs](https://github.com/darioAnongba/libp521-rs) (pure Rust, pinned by commit). The draft is chosen at build time:

| Build | libp521 draft | Signature | Verified today by |
|---|---|---|---|
| default | 6 | 131 bytes | nobody yet: libp521 `main` (256-bit challenge, packed response bit, 521-bit draws), the direction of hashstone.org |
| `--features p521-draft4` | 4 | 132 bytes | bip-p521-tapscript drafts, libsecp521r1, rbitcoin and its Bitcoin Core branch |

| `--features p521-hd-draft4` | keys of draft 4, signatures of draft 6 | 131 bytes | for a network that switches from draft 4 to draft 6 signatures at some height: the wallet keeps finding its draft 4 keys and signs with draft 6 |

The key format is settled: 66-byte packed66 points with an explicit y parity bit, the same in every draft (x-only keys are out). Only the signature (131 or 132 bytes) and the HD derivation differ between drafts, so an output to a P-521 key created under draft 4 stays spendable with a draft 6 signature.

The same seed gives different P-521 keys under the two drafts, and their signatures never verify under the other. Extended keys carry the draft number, so a descriptor with the other draft's extended key fails to parse. Back up the draft with the seed. Regtest against a node needs `p521-draft4` until a node verifies draft 6.

The validation weight of a P-521 check is 201 under draft 4 (bip-p521-tapscript). No specification covers draft 6; this build applies the same rule (the witness bytes a check adds) and charges 200.

## Provisional parameters

[Hashstone](https://hashstone.org/) is a proposal, and its P-521 parts are not fully specified yet. Where no specification exists, this fork picks a value so that it can work end to end. These choices are marked `PROVISIONAL` in the code, are not agreed with other implementations, and will change:

| Parameter | This fork's value | Where | Why provisional |
|---|---|---|---|
| Validation weight of a P-521 check, draft 6 | `200` (draft 4: `201`) | `p2mr::VALIDATION_WEIGHT_P521` | bip-p521-tapscript only covers draft 4 (`201`). For draft 6 this fork applies the same rule (the witness bytes a check adds) to its 131-byte signatures. |
| P-521 account path | `m/360'/coin'/account'` | `p2mr::P521_PURPOSE`, `p2mr::p521_account_path` | No standard purpose exists. Wallets must agree on one to restore each other's P-521 keys. |
| Extended key encoding in descriptors | the 146-byte libp521 envelope as 292 hex characters, no network marker | `miniscript` branch, `descriptor::p521` | No descriptor format exists for libp521 keys, and the envelope itself is provisional in libp521. |
| PSBT field for P-521 key origins | proprietary `p2mr` / `0x02` | `miniscript` branch, `descriptor::mr::PSBT_P2MR_P521_ORIGIN_SUBTYPE` | BIP 32 fields cannot hold libp521 keys, and no PSBT extension is specified. |

The default libp521 draft (6, 131-byte signatures) is itself a moving target: see [P-521 drafts](#p-521-drafts).

## What it adds

- `crates/shrincs` (`bdk_shrincs`): SHRINCS keys and signatures, on the compact stateful path (548 bytes and up) and the stateless path (5,777 bytes).
- `bdk_wallet::p2mr`:
  - `wallet_descriptors_p521` builds a receive and a change descriptor with three spending paths, `mr({pk_mr(<ecc account>/0/*),{pk_mr(p521(<p521 account>/0/*)),pk_mr(shrincs(<shrincs>))}})` and the same with `/1/*`. Every address gets a new secp256k1 key and a new P-521 key, and shares one SHRINCS key.
  - `p521_master` derives the libp521 root of a seed, and `p521_account_xpub` the account `m/360'/coin'/account'` with its origin. The P-521 tree comes from the seed, never from secp256k1 keys, so a secp256k1 break does not reveal P-521 keys. The purpose `360'` is a placeholder until wallets agree on one.
  - `sign_p521_xpriv` (root key, using the PSBT origins the wallet writes) and `sign_p521` (one key) sign PSBTs. `TxBuilder::p2mr_p521_spend` estimates fees for a P-521 spend.
  - As in bdk-hashcover: `wallet_descriptors` (ECC and SHRINCS), `wallet_descriptor` (one fixed address), `sign_ecc_xpriv`, `sign_ecc`, `sign_shrincs`, and `verify_p2mr_input`, which checks a spend with secp256k1, SHRINCS or P-521 keys as the node does.
- `bdk_wallet::shrincs`: the SHRINCS signer and its state stores. A stateful SHRINCS signature uses a one-time key that must never be used twice, so the signer records each one before it signs, and signs statelessly when it has no state.

### Privacy

The SHRINCS key is shared, so a SHRINCS spend reveals it, and a spend through a leaf next to the SHRINCS leaf reveals its hash. In the layout of `wallet_descriptors_p521` the ECC leaf is alone on one side of the tree: an ECC spend reveals only the hash of the `{P-521, SHRINCS}` branch, which differs per address, so ECC spends are not linked to each other. P-521 and SHRINCS spends are linked to all of the wallet's other spends through those paths. With `wallet_descriptors` (no P-521), every spend reveals the SHRINCS leaf hash or key, and all of a wallet's spends are linked.

### PSBT fields

P2MR fields are proprietary, under the prefix `p2mr`: `0x00` leaf script, `0x01` signature, and `0x02` (new) the libp521 origin of a P-521 key (key: the 66-byte key; value: the 4-byte libp521 fingerprint of the root, then each path index as a 4-byte little-endian integer). BIP 32 fields cannot hold libp521 keys.

## The miniscript branch

BDK's wallet takes its descriptors from rust-miniscript, which has no descriptor for P2MR outputs. The `miniscript` branch of this repository is rust-miniscript 12.3.8 with an `mr()` descriptor and P-521 keys, and `Cargo.toml` pins it by commit.

Miniscript support inside `mr()` is limited: a leaf is either `pk_mr(KEY)`, one key, or `multi_mr(k,KEY,...)`, k of n keys that may mix ECC, SHRINCS and P-521. A P-521 key is `p521(<132 hex>)` or `p521([<fingerprint>/<path>]<292 hex extended key>/<steps>/*)`, with non-hardened steps and wildcard only; BIP 389 multipath `<0;1>` is not supported for P-521 keys. Other miniscript, such as timelocks (`older`, `after`), hash locks and `and`/`or` combinations, is not supported in P2MR leaves. Every other descriptor type works as in rust-miniscript 12.3.8. The branch depends on libp521-rs, so it needs `std`.


## Tests

```sh
cargo test --workspace
cargo test --workspace --features p521-draft4
```

`tests/p2mr_p521.rs` checks P-521 keys: libp521 HD and signature vectors for the draft built, bip-p521-schnorr's vectors and the reference implementation's P2MR consensus vectors under draft 4, per-address keys, and PSBT spends through the P-521 and ECC leaves of the three-leaf descriptor. See `tests/data/p521/README.md` for where the vectors come from.

The [Core RPC test](tests/p2mr_p521_core.rs) starts a fresh regtest node with
P2P disabled and standard relay policy enabled. Point `P521_BITCOIND` at a
`bitcoind` built from [SHRINCSnet #120](https://github.com/shrincsnet/bitcoin-dev/pull/120)
at [dce96a59](https://github.com/shrincsnet/bitcoin-dev/tree/dce96a5918a795d4e46e14d90bab58685b46ff9e).
The node can be built without wallet support.

```sh
export P521_BITCOIND=/path/to/build/bin/bitcoind
cargo test --features p521-draft4 --test p2mr_p521_core -- --ignored
cargo test --test p2mr_p521_core -- --ignored
cargo test --features p521-hd-draft4 --test p2mr_p521_core -- --ignored
```

The test sets P2MR and HashCover to height 1 and P-521 to height 105.
Before activation, mempool policy refuses the P-521 spend. After activation,
draft 4 must confirm and both draft 6 signing configurations must fail the
signature size check. These heights are local to the test.

The draft 4 run also spends a separate two-leaf wallet through a
`multi_mr(3,...)` fallback. Three signers exchange serialized PSBTs.
The fallback requires secp256k1, P-521 and stateless SHRINCS together.

`tests/p2mr_p521_regtest.rs` (ignored by default, `--features p521-draft4`) spends through all three leaves on an rbitcoin regtest node that enforces P-521 keys, and `tests/p2mr_shrincsnet.rs` (ignored by default) spends from a funded wallet on [SHRINCSnet](https://shrincsnet.com/): ECC and SHRINCS spends are accepted, and the P-521 spend is refused as non-standard, because SHRINCSnet does not enforce bip-p521-tapscript. `examples/shrincsnet.rs` is a small command-line wallet for SHRINCSnet. The file headers say how to run them.

`tests/p2mr_vectors.rs` and `crates/shrincs/tests/node_vectors.rs` check addresses, signature hashes and signatures against the Hashcover node's test vectors. `tests/p2mr.rs` spends both paths through a PSBT. See `tests/data/README.md` for where the vectors come from.

`tests/bip360_vectors.rs` checks P2MR spends against BIP 360's test vectors (see `tests/data/bip360/README.md`). `tests/p2mr_regtest.rs` (a Hashcover regtest node) and `tests/p2mr_electrum.rs` (SHRINCSnet over Electrum) are ignored by default; their file headers say how to run them.

## Credits

- **BDK:** `bdk_wallet`, and everything in this repository not listed below, by the Bitcoin Dev Kit contributors (`https://github.com/bitcoindevkit/bdk_wallet`).
- **bdk-hashcover:** SatoshiPortal (`https://github.com/SatoshiPortal/bdk-hashcover`), which this repository continues.
- **P2MR and SHRINCS in BDK, `bdk_shrincs`, and the `mr()` descriptor:** by Portland.HODL, with `bdk_shrincs` brought to SHRINCS 0.2.0 by russeree (`https://github.com/shrincsnet/bdk-dev`, commit `6c7e049a3416cc3ff1b635511419d62daefa0aec`, and `https://github.com/shrincsnet/rust-miniscript-dev`, branch `p2mr`, commit `5365f5e14b8cd98ed564e226441faf93ed03565c`).
- **P2MR (BIP 360):** specified by Hunter Beast, Ethan Heilman and Isabel Foxen Duke.
- **SHRINCS:** specified by conduition, Ethan Heilman, Mikhail Kudinov, Oleksandr Kurbatov, Jonas Nick and remix7531 (draft BIP, `https://github.com/SHRINCS`).
- **`OP_CHECKSHRINCS`:** specified by Brandon Black (`https://github.com/bitcoin-hashcover/bips`, branch `p2mr-checkshrincs`).
- **P-521 keys in tapscript and P-521 Schnorr (bip-p521-tapscript, bip-p521-schnorr):** `https://github.com/rbitcoin-org/bips`, branch `p521-tapscript`.
- **libp521 (packed66 keys, Schnorr, HD derivation):** by Olaoluwa Osuntokun (`https://github.com/Roasbeef/libp521`); **libp521-rs:** by Dario Anongba (`https://github.com/darioAnongba/libp521-rs`).
- **Test vectors:** from the Hashcover node (`https://github.com/bitcoin-hashcover/bitcoin`, commit `81b42da2ec52a6f0a7514cc5867e3a6d68ec232b`), a fork of Bitcoin Core. Portland.HODL contributed its SHRINCS verification and the SHRINCS vectors. P-521 vectors from rbitcoin, libsecp521r1, bip-p521-schnorr and libp521-rs (see `tests/data/p521/README.md`).
- **BIP 360 test vectors:** by the authors of BIP 360 (`https://github.com/bitcoin/bips`, commit `c1adae92e056679a24d0849d46a9909e5f3cbf93`, folder `bip-0360/ref-impl/common/tests/data/`).
- **rust-miniscript, rust-bitcoin and rust-secp256k1:** by their contributors.

## Licence

MIT or Apache-2.0, at your option, as BDK (`LICENSE`, `LICENSE-MIT`, `LICENSE-APACHE`). The Hashcover node's and rbitcoin's vectors are under their MIT licences; the BIP 360 vectors are under the 3-clause BSD licence (text in `tests/data/bip360/README.md`).
