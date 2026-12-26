//! Failure tests for the replicated `/v1/keys` store: real clusters of the
//! compiled binary on loopback, with nodes killed, links cut, disks damaged
//! and members removed. Needs `curl` on PATH, like integration.rs.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const TOKEN: &str = "cluster-test-token";
static SEQ: AtomicU64 = AtomicU64::new(0);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn cli(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_rym-storage")).args(args).output().unwrap();
    assert!(out.status.success(), "{args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

fn after<'a>(text: &'a str, label: &str) -> &'a str {
    let line = text.lines().find(|l| l.contains(label)).unwrap_or_else(|| panic!("no {label:?} in {text}"));
    line.rsplit(' ').next().unwrap()
}

fn wait_until(what: &str, timeout: Duration, mut ok: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while !ok() {
        assert!(Instant::now() < deadline, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Content that differs per seed and doesn't repeat between chunks.
fn data(seed: u8, len: usize) -> Vec<u8> {
    let mut x = seed as u32 + 1;
    (0..len)
        .map(|_| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 24) as u8
        })
        .collect()
}

struct Node {
    dir: PathBuf,
    peer_id: String,
    listen: u16,
    api: u16,
    extra: Vec<String>,
    child: Option<Child>,
}

impl Node {
    fn start(&mut self) {
        let child = Command::new(env!("CARGO_BIN_EXE_rym-storage"))
            .args(["run", "--data-dir", self.dir.to_str().unwrap(), "--api-token", TOKEN])
            .args(["--listen", &format!("/ip4/127.0.0.1/tcp/{}", self.listen)])
            .args(["--api-listen", &format!("127.0.0.1:{}", self.api)])
            .args(&self.extra)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        self.child = Some(child);
        wait_until("the node is up", Duration::from_secs(10), || self.call("GET", "/healthz", None).0 == 200);
    }

    /// SIGKILL: no chance to flush or say goodbye.
    fn kill(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }

    fn call(&self, method: &str, path: &str, body: Option<&[u8]>) -> (u16, Vec<u8>) {
        let mut cmd = Command::new("curl");
        cmd.args(["-s", "-m", "60", "-w", "%{http_code}", "-H", &format!("Authorization: Bearer {TOKEN}")]);
        if method == "HEAD" {
            cmd.arg("-I").args(["-o", "/dev/null"]);
        } else {
            cmd.args(["-X", method]);
        }
        if body.is_some() {
            cmd.args(["--data-binary", "@-"]);
        }
        let mut child = cmd
            .arg(format!("http://127.0.0.1:{}{path}", self.api))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let _ = stdin.write_all(body.unwrap_or_default());
        drop(stdin);
        let mut out = child.wait_with_output().unwrap().stdout;
        let status = String::from_utf8(out.split_off(out.len().saturating_sub(3))).unwrap_or_default();
        (status.parse().unwrap_or(0), out)
    }

    fn put(&self, key: &str, body: &[u8]) -> u16 {
        self.call("PUT", &format!("/v1/keys/{key}?ttl_seconds=3600"), Some(body)).0
    }

    fn get(&self, key: &str) -> (u16, Vec<u8>) {
        self.call("GET", &format!("/v1/keys/{key}"), None)
    }

    fn assert_has(&self, key: &str, want: &[u8]) {
        let (status, got) = self.get(key);
        assert_eq!(status, 200, "{key}: {}", String::from_utf8_lossy(&got[..got.len().min(200)]));
        assert!(got == want, "{key} came back different ({} bytes, wanted {})", got.len(), want.len());
    }

    /// A number from `/readyz`.
    fn ready(&self, field: &str) -> i64 {
        let text = String::from_utf8(self.call("GET", "/readyz", None).1).unwrap_or_default();
        let Some(i) = text.find(&format!("\"{field}\":")) else { return -1 };
        text[i + field.len() + 3..].split([',', '}']).next().unwrap().parse().unwrap_or(-1)
    }

    /// This node holds `n` live objects, with all their data on its own disk.
    fn wait_holding(&self, n: i64) {
        wait_until("the node holds everything", Duration::from_secs(30), || {
            self.ready("objects") == n && self.ready("incomplete") == 0
        });
    }
}

struct Cluster {
    root: PathBuf,
    nodes: Vec<Node>,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        self.nodes.iter_mut().for_each(Node::kill);
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// Create a cluster without starting it. `advertised` overrides the port a
/// node is listed under, to put something in between.
fn cluster(n: usize, extra: &[&str], advertised: &[u16]) -> Cluster {
    let root = std::env::temp_dir().join(format!(
        "rym-cluster-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&root).unwrap();
    let dirs: Vec<PathBuf> = (0..n).map(|i| root.join(format!("n{i}"))).collect();
    let init = cli(&["init", "--data-dir", dirs[0].to_str().unwrap()]);
    let mut nodes = Vec::new();
    for (i, dir) in dirs.into_iter().enumerate() {
        let peer_id = if i == 0 {
            after(&init, "node peer id").to_string()
        } else {
            let out = cli(&[
                "join",
                "--data-dir",
                dir.to_str().unwrap(),
                "--swarm-key",
                after(&init, "swarm-key "),
                "--object-key",
                after(&init, "object-key "),
                "--admin-verify-key",
                after(&init, "admin-verify-key"),
            ]);
            after(&out, "node peer id").to_string()
        };
        let extra = extra.iter().map(|s| s.to_string()).collect();
        nodes.push(Node { dir, peer_id, listen: free_port(), api: free_port(), extra, child: None });
    }
    let addr = |i: usize| format!("/ip4/127.0.0.1/tcp/{}", advertised.get(i).copied().unwrap_or(nodes[i].listen));
    for i in 1..n {
        cli(&[
            "add-peer",
            "--data-dir",
            nodes[0].dir.to_str().unwrap(),
            "--peer-id",
            &nodes[i].peer_id,
            "--addr",
            &addr(i),
            "--self-addr",
            &addr(0),
        ]);
    }
    Cluster { root, nodes }
}

impl Cluster {
    fn started(n: usize, extra: &[&str]) -> Self {
        let mut c = cluster(n, extra, &[]);
        c.nodes.iter_mut().for_each(Node::start);
        c.wait_connected();
        c
    }

    fn wait_connected(&self) {
        let up: Vec<&Node> = self.nodes.iter().filter(|n| n.child.is_some()).collect();
        for n in &up {
            wait_until("the nodes are connected", Duration::from_secs(30), || {
                n.ready("members") == self.nodes.len() as i64 && n.ready("reachable") == up.len() as i64
            });
        }
    }
}

#[test]
fn an_acknowledged_write_survives_losing_the_server_that_took_it() {
    let mut c = Cluster::started(3, &[]);
    let (small, large) = (data(1, 1000), data(2, 9_500_000));
    assert_eq!(c.nodes[0].put("small", &small), 201);
    assert_eq!(c.nodes[0].put("large", &large), 201);
    c.nodes[0].kill(); // the instant it says "stored"
    for n in &c.nodes[1..] {
        n.assert_has("small", &small);
        n.assert_has("large", &large);
    }
    // Two of three left: still a majority, so writes carry on.
    assert_eq!(c.nodes[1].put("after", b"still working"), 201);
}

#[test]
fn a_server_that_was_down_catches_up_by_itself() {
    let mut c = Cluster::started(3, &[]);
    c.nodes[2].kill();
    let files: Vec<Vec<u8>> = (0..12).map(|i| data(i, 300_000 + 700_000 * i as usize)).collect();
    for (i, f) in files.iter().enumerate() {
        assert_eq!(c.nodes[0].put(&format!("f{i}"), f), 201);
    }
    assert_eq!(c.nodes[0].call("DELETE", "/v1/keys/f0", None).0, 204);
    c.nodes[2].start();
    c.nodes[2].wait_holding(11);
    // Prove the data is really there, not fetched on demand.
    c.nodes[0].kill();
    c.nodes[1].kill();
    for (i, f) in files.iter().enumerate().skip(1) {
        c.nodes[2].assert_has(&format!("f{i}"), f);
    }
}

#[test]
fn deletes_reach_every_server_including_one_that_was_down() {
    let mut c = Cluster::started(3, &[]);
    assert_eq!(c.nodes[0].put("k", b"secret"), 201);
    c.nodes[2].wait_holding(1);
    c.nodes[2].kill();
    assert_eq!(c.nodes[1].call("DELETE", "/v1/keys/k", None).0, 204);
    assert_eq!(c.nodes[0].get("k").0, 404);
    assert_eq!(c.nodes[1].call("DELETE", "/v1/keys/k", None).0, 404);
    c.nodes[2].start();
    c.nodes[2].wait_holding(0);
    assert_eq!(c.nodes[2].get("k").0, 404);
    std::thread::sleep(Duration::from_secs(6)); // a full sync round
    assert_eq!(c.nodes[0].get("k").0, 404, "the returning server must not bring it back");
}

#[test]
fn a_cut_off_server_refuses_writes_and_never_claims_a_file_is_gone() {
    let mut c = Cluster::started(3, &[]);
    assert_eq!(c.nodes[0].put("k", b"v"), 201);
    c.nodes[0].wait_holding(1);
    c.nodes[1].kill();
    c.nodes[2].kill();
    wait_until("it notices", Duration::from_secs(20), || c.nodes[0].call("GET", "/readyz", None).0 == 503);
    assert_eq!(c.nodes[0].put("new", b"v"), 503);
    assert_eq!(c.nodes[0].call("DELETE", "/v1/keys/k", None).0, 503);
    assert_eq!(c.nodes[0].get("other").0, 503, "it can't know, so it must not say 404");
    c.nodes[0].assert_has("k", b"v");
    c.nodes[1].start();
    c.nodes[2].start();
    c.wait_connected();
    assert_eq!(c.nodes[0].put("new", b"v"), 201);
    assert_eq!(c.nodes[0].get("other").0, 404);
}

#[test]
fn objects_expire_everywhere() {
    let c = Cluster::started(3, &[]);
    assert_eq!(c.nodes[0].call("PUT", "/v1/keys/k?ttl_seconds=4", Some(b"v")).0, 201);
    c.nodes[1].assert_has("k", b"v");
    std::thread::sleep(Duration::from_secs(5));
    for n in &c.nodes {
        assert_eq!(n.get("k").0, 404);
        assert_eq!(n.call("HEAD", "/v1/keys/k", None).0, 404);
    }
    assert_eq!(c.nodes[0].call("PUT", "/v1/keys/k?ttl_seconds=0", Some(b"v")).0, 400);
}

#[test]
fn a_damaged_file_is_found_and_repaired() {
    let c = Cluster::started(3, &["--scrub-interval", "2"]);
    let body = data(5, 6_000_000);
    assert_eq!(c.nodes[0].put("k", &body), 201);
    c.nodes[1].wait_holding(1);
    let blobs: Vec<PathBuf> =
        std::fs::read_dir(c.nodes[1].dir.join("blobs")).unwrap().map(|e| e.unwrap().path()).collect();
    assert_eq!(blobs.len(), 3, "root and two chunks");
    std::fs::write(&blobs[0], b"bit rot").unwrap();
    std::fs::remove_file(&blobs[1]).unwrap();
    wait_until("it is repaired", Duration::from_secs(30), || {
        blobs.iter().all(|b| {
            let name = b.file_name().unwrap().to_str().unwrap();
            std::fs::read(b).is_ok_and(|d| blake3::hash(&d).to_hex().as_str() == name)
        })
    });
    c.nodes[1].assert_has("k", &body);
}

/// Forwards `port` to `target` until told to stop, then drops everything.
fn link(port: u16, target: u16, up: Arc<AtomicBool>) {
    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        for client in listener.incoming().flatten() {
            let Ok(server) = TcpStream::connect(("127.0.0.1", target)) else { continue };
            if !up.load(Ordering::SeqCst) {
                continue;
            }
            for (mut from, mut to) in [
                (client.try_clone().unwrap(), server.try_clone().unwrap()),
                (server.try_clone().unwrap(), client.try_clone().unwrap()),
            ] {
                let up = up.clone();
                from.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
                std::thread::spawn(move || {
                    let mut buf = [0; 65536];
                    while up.load(Ordering::SeqCst) {
                        match from.read(&mut buf) {
                            Ok(0) => break,
                            Ok(n) if to.write_all(&buf[..n]).is_err() => break,
                            Err(e) if !matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                            _ => {}
                        }
                    }
                    let _ = from.shutdown(std::net::Shutdown::Both);
                    let _ = to.shutdown(std::net::Shutdown::Both);
                });
            }
        }
    });
}

#[test]
fn servers_reconnect_after_the_link_between_them_drops() {
    let ports: Vec<u16> = (0..3).map(|_| free_port()).collect();
    let mut c = cluster(3, &[], &ports);
    let up = Arc::new(AtomicBool::new(true));
    for (port, n) in ports.iter().zip(&c.nodes) {
        link(*port, n.listen, up.clone());
    }
    c.nodes.iter_mut().for_each(Node::start);
    c.wait_connected();
    up.store(false, Ordering::SeqCst);
    wait_until("the cut is noticed", Duration::from_secs(10), || c.nodes[0].ready("reachable") == 1);
    assert_eq!(c.nodes[0].put("k", b"v"), 503);
    up.store(true, Ordering::SeqCst);
    c.wait_connected();
    assert_eq!(c.nodes[0].put("k", b"v"), 201);
}

#[test]
fn a_removed_server_is_locked_out() {
    let mut c = Cluster::started(3, &[]);
    assert_eq!(c.nodes[0].put("k", b"v"), 201);
    let (admin, gone) = (c.nodes[0].dir.clone(), c.nodes[2].peer_id.clone());
    cli(&["remove-peer", "--data-dir", admin.to_str().unwrap(), "--peer-id", &gone]);
    for n in &c.nodes[..2] {
        wait_until("both others drop it", Duration::from_secs(40), || n.ready("members") == 2 && n.ready("reachable") == 2);
    }
    // It has the swarm key and keeps dialing, but is never let back in.
    c.nodes[2].kill();
    c.nodes[2].start();
    std::thread::sleep(Duration::from_secs(7));
    assert_eq!(c.nodes[2].call("GET", "/readyz", None).0, 503);
    assert_eq!(c.nodes[0].put("later", b"not for you"), 201);
    assert_ne!(c.nodes[2].get("later").0, 200);
}

/// A rotation proof used to work only on the exact config the rotation
/// produced, so a node that missed that one refused every later config.
#[test]
fn a_node_that_misses_admin_key_rotations_still_catches_up() {
    let mut c = Cluster::started(2, &[]);
    let admin = c.nodes[0].dir.to_str().unwrap().to_string();
    let rotate_then_edit = |name: &str| {
        cli(&["admin-rotate", "--data-dir", &admin]);
        cli(&["add-dataset", "--data-dir", &admin, "--name", name, "--writer-verify-key", &"ab".repeat(32)]);
    };
    let wait_for_config = |n: &Node, version: u64| {
        wait_until("the latest config arrives", Duration::from_secs(45), || {
            let metrics = String::from_utf8(n.call("GET", "/metrics", None).1).unwrap();
            metrics.lines().any(|l| l == format!("rym_config_version {version}"))
        });
    };

    // Both running, but the edit follows too soon for either to see the rotation.
    rotate_then_edit("one");
    c.nodes.iter().for_each(|n| wait_for_config(n, 3));

    // Down for two rotations and the edits after them.
    c.nodes[1].kill();
    rotate_then_edit("two");
    rotate_then_edit("three");
    c.nodes[1].start();
    c.nodes.iter().for_each(|n| wait_for_config(n, 7));
}

/// A dataset file over 4 MiB used to be written from its last chunk alone,
/// or not at all, on nodes that received it over the network.
#[test]
fn a_dataset_file_bigger_than_one_chunk_replicates_intact() {
    let mut c = cluster(2, &[], &[]);
    let a = c.nodes[0].dir.to_str().unwrap().to_string();
    let writer = cli(&["dataset-init", "--data-dir", &a, "--name", "db"]);
    let key = writer.split(|ch: char| !ch.is_ascii_hexdigit()).find(|w| w.len() == 64).unwrap();
    cli(&["add-dataset", "--data-dir", &a, "--name", "db", "--writer-verify-key", key]);
    let mut body = data(3, 5_200_000);
    body[4 * 1024 * 1024] = 0; // the last chunk then parses as a whole small object
    let src = c.root.join("src.bin");
    std::fs::write(&src, &body).unwrap();
    cli(&["dataset-publish", "--data-dir", &a, "--name", "db", "--file", &format!("{}:f.bin", src.display())]);
    c.nodes.iter_mut().for_each(Node::start);
    let copy = c.nodes[1].dir.join("datasets-materialized/db/f.bin");
    wait_until("the file arrives", Duration::from_secs(45), || copy.exists());
    assert!(std::fs::read(&copy).unwrap() == body, "the replica must match the source");
}

/// `gc` runs as a separate process and must know about replicated objects.
#[test]
fn garbage_collection_keeps_replicated_objects() {
    let mut c = Cluster::started(1, &["--gc-interval", "1", "--gc-min-age-secs", "0"]);
    let body = data(4, 5_000_000);
    assert_eq!(c.nodes[0].put("k", &body), 201);
    std::thread::sleep(Duration::from_secs(3));
    c.nodes[0].kill();
    cli(&["gc", "--data-dir", c.nodes[0].dir.to_str().unwrap(), "--min-age-secs", "0"]);
    c.nodes[0].start();
    c.nodes[0].assert_has("k", &body);
}
