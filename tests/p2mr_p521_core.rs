//! Exercise the P-521 deployment boundary on shrincsnet/bitcoin-dev#120 at
//! dce96a5918a795d4e46e14d90bab58685b46ff9e. The test starts a fresh, isolated
//! regtest chain. It needs only bitcoind, without a wallet or an Electrum server.
//!
//! ```sh
//! P521_BITCOIND=/path/to/bitcoind cargo test --features p521-draft4 \
//!     --test p2mr_p521_core -- --ignored
//! ```
//!
//! The default and p521-hd-draft4 builds exercise the expected refusal of a
//! 131-byte signature. The activation heights below apply only to this test.

#[path = "support/p521.rs"]
mod p521;

use std::net::TcpListener;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use bdk_bitcoind_rpc::bitcoincore_rpc::{Auth, Client, RpcApi};
use bdk_wallet::bitcoin::{Amount, BlockHash, Script, Transaction, Witness};
use bdk_wallet::p2mr::{P521_DRAFT, P521_SIGNATURE_SIZE};
use bdk_wallet::{KeychainKind, Wallet};
use serde_json::{Value, json};
use tempfile::TempDir;

const ACTIVATION: u32 = 105;

// Reap the test process even if startup or an assertion fails.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

struct Node {
    rpc: Client,
    daemon: Daemon,
    _dir: TempDir,
}

impl Node {
    fn start() -> Self {
        let bin = std::env::var_os("P521_BITCOIND").expect("set P521_BITCOIND");
        let dir = tempfile::tempdir().unwrap();
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut daemon = Daemon(
            Command::new(bin)
                .args([
                    "-regtest",
                    "-networkactive=0",
                    "-listen=0",
                    "-dnsseed=0",
                    "-discover=0",
                    "-acceptnonstdtxn=0",
                    "-printtoconsole=0",
                    "-testactivationheight=p2mr@1",
                    "-testactivationheight=hashcover@1",
                ])
                .arg(format!("-testactivationheight=p521@{ACTIVATION}"))
                .arg(format!("-datadir={}", dir.path().display()))
                .arg(format!("-rpcport={}", addr.port()))
                .spawn()
                .unwrap(),
        );
        let cookie = dir.path().join("regtest/.cookie");
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = daemon.0.try_wait().unwrap() {
                panic!("bitcoind exited during startup: {status}");
            }
            if let Ok(rpc) =
                Client::new(&format!("http://{addr}"), Auth::CookieFile(cookie.clone()))
                && rpc.get_block_count().is_ok()
            {
                return Self {
                    rpc,
                    daemon,
                    _dir: dir,
                };
            }
            assert!(Instant::now() < deadline, "timed out waiting for bitcoind");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn stop(mut self) {
        self.rpc.stop().unwrap();
        assert!(self.daemon.0.wait().unwrap().success());
    }

    fn active(&self) -> bool {
        let info: Value = self.rpc.call("getdeploymentinfo", &[]).unwrap();
        let rule = &info["deployments"]["p521"];
        assert_eq!(rule["height"], ACTIVATION);
        rule["active"].as_bool().unwrap()
    }

    // Apply exactly the blocks generated here, including the coinbase funding.
    fn mine(&self, wallet: &mut Wallet, n: u32, script: &Script) {
        let hashes: Vec<BlockHash> = self
            .rpc
            .call(
                "generatetodescriptor",
                &[json!(n), json!(format!("raw({})", script.to_hex_string()))],
            )
            .unwrap();
        assert_eq!(hashes.len(), n as usize);
        for hash in hashes {
            let block = self.rpc.get_block(&hash).unwrap();
            let height = wallet.latest_checkpoint().height() + 1;
            wallet.apply_block(&block, height).unwrap();
        }
    }

    fn reject(&self, tx: &Transaction, reason: &str) {
        let results = self.rpc.test_mempool_accept(&[tx]).unwrap();
        let [result] = results.as_slice() else {
            panic!("expected one mempool result")
        };
        assert!(!result.allowed, "unexpected admission: {result:?}");
        assert!(
            result
                .reject_reason
                .as_deref()
                .is_some_and(|s| s.contains(reason)),
            "expected {reason}: {result:?}"
        );
    }

    fn confirm(&self, wallet: &mut Wallet, tx: &Transaction) {
        let txid = self.rpc.send_raw_transaction(tx).unwrap();
        assert_eq!(txid, tx.compute_txid());
        self.mine(wallet, 1, Script::from_bytes(&[0x51]));
        assert_eq!(
            p521::confirmed_height(wallet, tx),
            Some(wallet.latest_checkpoint().height())
        );
        let tip = self.rpc.get_best_block_hash().unwrap();
        assert!(self.rpc.get_block(&tip).unwrap().txdata.contains(tx));
    }
}

#[test]
#[ignore = "requires bitcoin-dev #120, see module docs"]
fn p521_activation() {
    let node = Node::start();
    let keys = p521::keys();
    let mut wallet = p521::wallet(&keys);
    for i in 0..3 {
        let script = wallet
            .peek_address(KeychainKind::External, i)
            .script_pubkey();
        node.mine(&mut wallet, 1, &script);
    }
    node.mine(&mut wallet, 100, Script::from_bytes(&[0x51]));
    let to = wallet.peek_address(KeychainKind::External, 10).address;
    let amount = Amount::from_sat(1_000_000);
    let tx = p521::spend(&mut wallet, &keys, "p521", &to, amount)
        .extract_tx()
        .unwrap();
    let mut stack = tx.input[0].witness.to_vec();
    assert_eq!(stack[0].len(), P521_SIGNATURE_SIZE);

    // The same signed transaction is evaluated on both sides of activation.
    assert!(!node.active());
    node.reject(&tx, "Public key version reserved");
    node.mine(&mut wallet, 1, Script::from_bytes(&[0x51]));
    assert!(node.active());
    if P521_DRAFT == 6 {
        assert_eq!(P521_SIGNATURE_SIZE, 131);
        node.reject(&tx, "Invalid P-521 signature size");
    } else {
        assert_eq!(P521_DRAFT, 4);
        assert_eq!(P521_SIGNATURE_SIZE, 132);
        let mut bad = tx.clone();
        stack[0][20] ^= 1;
        bad.input[0].witness = Witness::from_slice(&stack);
        node.reject(&bad, "Invalid P-521 signature");
        node.confirm(&mut wallet, &tx);
        for path in ["ecc", "shrincs"] {
            let signed = p521::spend(&mut wallet, &keys, path, &to, amount);
            node.confirm(&mut wallet, &signed.extract_tx().unwrap());
        }
    }
    node.stop();
}
