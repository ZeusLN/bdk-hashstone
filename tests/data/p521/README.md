# P-521 vectors

Test data for P-521 keys (Hashstone, bip-p521-tapscript), copied unchanged unless noted. `tests/p2mr_p521.rs` reads the files of the libp521 draft the build uses: `draft6/` by default, `draft4/` with the `p521-draft4` feature.

## `draft4/` (132-byte signatures)

| File | Source | SHA-256 |
|---|---|---|
| `bip-p521-schnorr-test-vectors.csv` | `bip-p521-schnorr/test-vectors.csv` of `https://github.com/rbitcoin-org/bips`, branch `p521-tapscript`, commit `e763b36efe1c661eb56c678a6bf3048065a2375f` | `7a8be2e7eb2e11489282696bf7a7e332ca7c255bac942debf3c8cb4c6b1bef32` |
| `hd.txt` | `p521/vectors/roasbeef_packed66/hd.txt` of `https://github.com/rbitcoin-org/libsecp521r1`, commit `5576d1da62415864b2046e0e208ad63f89d95258` (libp521 `848ce8e4`) | `77bb13926e6fa9b60f2087e01bcd54970d635b34ebcbd29412dff3fef37ddf10` |
| `pq_script_assets_p521.json` | the 5 entries whose comment starts with `p2mr/p521` or `p2mr/reuse: four P-521` of `crates/rbitcoin-consensus/tests/fixtures/pq_script_assets/pq_script_assets.json` of `https://github.com/rbitcoin-org/rbitcoin`, branch `consensus/pq-2b-p521-tapscript`, commit `01d99e3da1e812cc76d1cfe9f932d3f49293b380` (source SHA-256 `3c2ef72e854a3b143cd20dc30164f66fc66874d41b7077ee471286975eae2aaa`), in source order, one `json.dumps(entry, sort_keys=True)` per line | `81eaa0767fd007928312ee73e7d68c485446519f8fbd7318530be40fe57641b2` |

The script-asset entries are the reference implementation's (`rbitcoin-org/bitcoin`, branch `p521-tapscript`) consensus vectors for P-521 keys in P2MR leaves, under MIT.

## `draft6/` (131-byte signatures)

No consensus implementation verifies draft 6 yet, so there are no script-level vectors.

| File | Source | SHA-256 |
|---|---|---|
| `hd.txt` | `tests/vectors/v6/hd.txt` of `https://github.com/darioAnongba/libp521-rs`, commit `b0ebfb30214c458ed277214ae7bb60de092d40e4` (from libp521 `a19d6d29`) | `16e57125d3bcd09df0aca4b0e9eed9e6aef3711012ec8a22a60861e8ebfcda40` |
| `shake256.txt` | `tests/vectors/v6/shake256.txt` of the same commit: keys, chain codes and a signature (secret key 3, auxiliary bytes ending in 4, message `libp521`) | `9e0cedb2d9edf0f14b36042ad48a20582469fdb9b330b5f852a0dc1201bd4c65` |
