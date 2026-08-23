//! Black-box integration tests: spawn the real compiled `rym-storage`
//! binary (one or two nodes) and exercise it over the same interfaces a
//! real user/operator would — the HTTP API via `curl`, and other
//! subcommands via the CLI — rather than calling internal functions
//! directly. This is deliberately the same style of testing this project
//! was verified with by hand throughout its early development (see
//! README's "Status" section); these tests just make that repeatable.
//!
//! Requires `curl` on PATH (a dev-time-only dependency — the built binary
//! itself never uses it). Uses ephemeral high ports and unique temp
//! directories per test, so tests are safe to run concurrently (the
//! `cargo test` default).

use std::io::Write;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_rym-storage"))
}

/// Bind an ephemeral port and immediately release it. Small race window
/// between this and the node binding it for real (something else could
/// grab it first) — acceptable for a local test suite; retried implicitly
/// by the fact each test picks its own fresh port.
fn free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    listener.local_addr().unwrap().port()
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "rym-storage-inttest-{name}-{}-{}",
        std::process::id(),
        rand_u64()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn rand_u64() -> u64 {
    // Avoid pulling `rand` into this test binary's dependency surface just
    // for a directory-name salt — time + pid is unique enough here.
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos() as u64
}

/// Kills the wrapped node process when dropped — including on test panic —
/// so a failing assertion never leaks a `run` process bound to its port.
struct ChildGuard(Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_cmd(args: &[&str]) -> std::process::Output {
    Command::new(bin()).args(args).output().expect("spawn rym-storage")
}

fn assert_success(label: &str, output: &std::process::Output) {
    assert!(
        output.status.success(),
        "{label} failed (status {:?})\nstdout: {}\nstderr: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}

fn spawn_run(data_dir: &PathBuf, listen_port: u16, api_port: u16, token: &str) -> ChildGuard {
    spawn_run_with_extra_args(data_dir, listen_port, api_port, token, &[])
}

fn spawn_run_with_extra_args(data_dir: &PathBuf, listen_port: u16, api_port: u16, token: &str, extra: &[&str]) -> ChildGuard {
    let child = Command::new(bin())
        .args([
            "run",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--listen",
            &format!("/ip4/127.0.0.1/tcp/{listen_port}"),
            "--api-listen",
            &format!("127.0.0.1:{api_port}"),
            "--api-token",
            token,
        ])
        .args(extra)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn `run`");
    ChildGuard(child)
}

fn wait_for_healthz(api_port: u16, timeout: Duration) {
    wait_for_healthz_scheme("http", api_port, false, timeout)
}

fn wait_for_healthz_scheme(scheme: &str, api_port: u16, insecure: bool, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        let mut cmd = Command::new("curl");
        cmd.args(["-s", "-o", "/dev/null", "-w", "%{http_code}"]);
        if insecure {
            cmd.arg("-k");
        }
        cmd.arg(format!("{scheme}://127.0.0.1:{api_port}/healthz"));
        let ok = cmd.output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "200").unwrap_or(false);
        if ok {
            return;
        }
        if Instant::now() >= deadline {
            panic!("node on port {api_port} never became healthy within {timeout:?} ({scheme})");
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Runs `curl`, returning (http status code, response body). Splits on a
/// marker appended via `-w`, rather than parsing headers, to keep this
/// trivially correct for both text and binary bodies.
fn curl(args: &[&str]) -> (u16, Vec<u8>) {
    let output = Command::new("curl")
        .args(["-s", "-w", "\n<<<STATUS:%{http_code}>>>"])
        .args(args)
        .output()
        .expect("spawn curl");
    let marker = b"\n<<<STATUS:";
    let pos = output
        .stdout
        .windows(marker.len())
        .rposition(|w| w == marker)
        .expect("curl output missing status marker");
    let body = output.stdout[..pos].to_vec();
    let status_str = String::from_utf8_lossy(&output.stdout[pos + marker.len()..]);
    let status: u16 = status_str.trim_end_matches(">>>\n").trim_end_matches(">>>").trim().parse().expect("parse http status");
    (status, body)
}

fn curl_put(api_port: u16, token: &str, body: &[u8]) -> (u16, Vec<u8>) {
    curl_put_scheme("http", api_port, token, body, false)
}

fn curl_put_scheme(scheme: &str, api_port: u16, token: &str, body: &[u8], insecure: bool) -> (u16, Vec<u8>) {
    let mut args: Vec<String> = vec![
        "-s".into(),
        "-w".into(),
        "\n<<<STATUS:%{http_code}>>>".into(),
        "-X".into(),
        "POST".into(),
        format!("{scheme}://127.0.0.1:{api_port}/v1/objects"),
        "-H".into(),
        format!("Authorization: Bearer {token}"),
        "--data-binary".into(),
        "@-".into(),
    ];
    if insecure {
        args.push("-k".into());
    }
    let mut child = Command::new("curl")
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn curl PUT");
    child.stdin.take().unwrap().write_all(body).unwrap();
    let output = child.wait_with_output().unwrap();
    let marker = b"\n<<<STATUS:";
    let pos = output.stdout.windows(marker.len()).rposition(|w| w == marker).expect("status marker");
    let resp_body = output.stdout[..pos].to_vec();
    let status_str = String::from_utf8_lossy(&output.stdout[pos + marker.len()..]);
    let status: u16 = status_str.trim_end_matches(">>>\n").trim_end_matches(">>>").trim().parse().unwrap();
    (status, resp_body)
}

fn extract_hash(put_response_json: &[u8]) -> String {
    let text = String::from_utf8_lossy(put_response_json);
    // {"hash":"<64 hex chars>"} — no serde_json dependency needed for a shape this fixed.
    let key = "\"hash\":\"";
    let start = text.find(key).expect("hash field in PUT response") + key.len();
    let end = text[start..].find('"').expect("closing quote") + start;
    text[start..end].to_string()
}

/// Blob filenames currently on disk — `BlobStore` names each file exactly
/// `hex::encode(hash)`, so diffing this set across a publish is a robust,
/// dependency-free way to identify "the blob that publish just added"
/// without needing to decode `manifest.toml`'s `hash = [u8; 32]` field
/// (which TOML serializes as an array of decimal integers, not hex).
fn blob_filenames(blobs_dir: &PathBuf) -> std::collections::HashSet<String> {
    std::fs::read_dir(blobs_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn single_node_put_get_head_delete_roundtrip() {
    let data_dir = temp_dir("single");
    let listen_port = free_port();
    let api_port = free_port();
    let token = "test-token-123";

    assert_success("init", &run_cmd(&["init", "--data-dir", data_dir.to_str().unwrap()]));

    let _node = spawn_run(&data_dir, listen_port, api_port, token);
    wait_for_healthz(api_port, Duration::from_secs(10));

    let content = b"integration test object content, nothing fancy";
    let (status, body) = curl_put(api_port, token, content);
    assert_eq!(status, 201, "PUT should 201; body: {}", String::from_utf8_lossy(&body));
    let hash = extract_hash(&body);
    assert_eq!(hash.len(), 64, "hash should be 64 hex chars (blake3)");

    let get_url = format!("http://127.0.0.1:{api_port}/v1/objects/{hash}");
    let (status, body) = curl(&[&get_url, "-H", &format!("Authorization: Bearer {token}")]);
    assert_eq!(status, 200);
    assert_eq!(body, content, "GET must return exactly what was PUT");

    let (status, _) = curl(&["-I", &get_url, "-H", &format!("Authorization: Bearer {token}")]);
    assert_eq!(status, 200, "HEAD should confirm local presence");

    // Wrong/missing token must be rejected.
    let (status, _) = curl(&[&get_url, "-H", "Authorization: Bearer wrong-token"]);
    assert_eq!(status, 401);

    // DELETE unregisters it as a protected root; the blob itself isn't
    // gone yet (that's `gc`'s job — see the gc test below), but a second
    // DELETE of the same hash should now report "not found" since it's no
    // longer tracked.
    let (status, _) = curl(&["-X", "DELETE", &get_url, "-H", &format!("Authorization: Bearer {token}")]);
    assert_eq!(status, 204);
    let (status, _) = curl(&["-X", "DELETE", &get_url, "-H", &format!("Authorization: Bearer {token}")]);
    assert_eq!(status, 404, "deleting an already-unregistered hash should 404");

    std::fs::remove_dir_all(&data_dir).ok();
}

#[test]
fn two_node_dataset_replicates_and_materializes_automatically() {
    let dir_a = temp_dir("two-node-a");
    let dir_b = temp_dir("two-node-b");
    let listen_a = free_port();
    let api_a = free_port();
    let listen_b = free_port();
    let api_b = free_port();
    let token = "shared-test-token";

    let init_out = run_cmd(&["init", "--data-dir", dir_a.to_str().unwrap()]);
    assert_success("init A", &init_out);
    let init_text = String::from_utf8_lossy(&init_out.stdout);
    let extract = |label: &str| -> String {
        init_text
            .lines()
            .find(|l| l.contains(label))
            .and_then(|l| l.split(':').nth(1))
            .map(|s| s.trim().to_string())
            .unwrap_or_else(|| panic!("couldn't find '{label}' in init output:\n{init_text}"))
    };
    let swarm_key = extract("swarm-key");
    let object_key = extract("object-key");
    let admin_verify_key = extract("admin-verify-key");

    assert_success(
        "join B",
        &run_cmd(&[
            "join",
            "--data-dir",
            dir_b.to_str().unwrap(),
            "--swarm-key",
            &swarm_key,
            "--object-key",
            &object_key,
            "--admin-verify-key",
            &admin_verify_key,
        ]),
    );

    // Get B's peer id by inspecting the node identity via a throwaway run
    // is overkill — `join`'s stdout already printed it.
    let join_out = run_cmd(&[
        "join",
        "--data-dir",
        dir_b.to_str().unwrap(),
        "--swarm-key",
        &swarm_key,
        "--object-key",
        &object_key,
        "--admin-verify-key",
        &admin_verify_key,
    ]);
    let join_text = String::from_utf8_lossy(&join_out.stdout);
    let b_peer_id = join_text
        .lines()
        .find(|l| l.contains("node peer id"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .expect("B's peer id in join output");

    assert_success(
        "add-peer",
        &run_cmd(&[
            "add-peer",
            "--data-dir",
            dir_a.to_str().unwrap(),
            "--peer-id",
            &b_peer_id,
            "--addr",
            &format!("/ip4/127.0.0.1/tcp/{listen_b}"),
            "--self-addr",
            &format!("/ip4/127.0.0.1/tcp/{listen_a}"),
        ]),
    );

    let dataset_init_out = run_cmd(&["dataset-init", "--data-dir", dir_a.to_str().unwrap(), "--name", "testds"]);
    assert_success("dataset-init", &dataset_init_out);
    let writer_key_text = String::from_utf8_lossy(&dataset_init_out.stdout);
    let writer_verify_key = writer_key_text
        .lines()
        .find(|l| l.to_lowercase().contains("verify-key"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .expect("writer verify key in dataset-init output");

    assert_success(
        "add-dataset",
        &run_cmd(&[
            "add-dataset",
            "--data-dir",
            dir_a.to_str().unwrap(),
            "--name",
            "testds",
            "--writer-verify-key",
            &writer_verify_key,
        ]),
    );

    let source_file = dir_a.join("source.txt");
    std::fs::write(&source_file, b"dataset content for HA replication test").unwrap();
    assert_success(
        "dataset-publish",
        &run_cmd(&[
            "dataset-publish",
            "--data-dir",
            dir_a.to_str().unwrap(),
            "--name",
            "testds",
            "--file",
            &format!("{}:file.txt", source_file.to_str().unwrap()),
        ]),
    );

    let _node_a = spawn_run(&dir_a, listen_a, api_a, token);
    let _node_b = spawn_run(&dir_b, listen_b, api_b, token);
    wait_for_healthz(api_a, Duration::from_secs(10));
    wait_for_healthz(api_b, Duration::from_secs(10));

    // B needs to connect to A, sync the config (which now knows about the
    // dataset), sync the dataset manifest, then materialize it — poll
    // datasets-materialized/ directly rather than the API, so this test
    // doesn't also depend on JSON parsing.
    let materialized_path = dir_b.join("datasets-materialized").join("testds").join("file.txt");
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if materialized_path.exists() {
            let content = std::fs::read(&materialized_path).unwrap();
            assert_eq!(content, b"dataset content for HA replication test");
            break;
        }
        if Instant::now() >= deadline {
            panic!("node B never materialized the dataset within 30s (checked {})", materialized_path.display());
        }
        std::thread::sleep(Duration::from_millis(200));
    }

    // Health endpoint should agree.
    let (status, body) = curl(&[
        &format!("http://127.0.0.1:{api_b}/v1/datasets/testds"),
        "-H",
        &format!("Authorization: Bearer {token}"),
    ]);
    assert_eq!(status, 200);
    let text = String::from_utf8_lossy(&body);
    assert!(text.contains("\"fully_materialized\":true"), "expected fully_materialized:true, got: {text}");

    std::fs::remove_dir_all(&dir_a).ok();
    std::fs::remove_dir_all(&dir_b).ok();
}

#[test]
fn gc_preserves_direct_puts_and_current_manifest_but_reclaims_superseded_blob() {
    let data_dir = temp_dir("gc");
    let listen_port = free_port();
    let api_port = free_port();
    let token = "gc-test-token";

    assert_success("init", &run_cmd(&["init", "--data-dir", data_dir.to_str().unwrap()]));

    let node = spawn_run(&data_dir, listen_port, api_port, token);
    wait_for_healthz(api_port, Duration::from_secs(10));

    // A standalone, directly-PUT object — must survive GC forever (until
    // explicitly DELETEd), same as it always has, since nothing else in
    // the system tracks it.
    let (status, body) = curl_put(api_port, token, b"a precious standalone backup");
    assert_eq!(status, 201);
    let put_hash = extract_hash(&body);

    let dataset_init_out = run_cmd(&["dataset-init", "--data-dir", data_dir.to_str().unwrap(), "--name", "gcds"]);
    assert_success("dataset-init", &dataset_init_out);
    let writer_key_text = String::from_utf8_lossy(&dataset_init_out.stdout);
    let writer_verify_key = writer_key_text
        .lines()
        .find(|l| l.to_lowercase().contains("verify-key"))
        .and_then(|l| l.split(':').nth(1))
        .map(|s| s.trim().to_string())
        .expect("writer verify key");
    assert_success(
        "add-dataset",
        &run_cmd(&[
            "add-dataset",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--name",
            "gcds",
            "--writer-verify-key",
            &writer_verify_key,
        ]),
    );

    let blobs_dir = data_dir.join("blobs");
    let blobs_before_v1 = blob_filenames(&blobs_dir);

    let source = data_dir.join("v1.txt");
    std::fs::write(&source, b"version 1 content, about to be superseded").unwrap();
    assert_success(
        "dataset-publish v1",
        &run_cmd(&[
            "dataset-publish",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--name",
            "gcds",
            "--file",
            &format!("{}:file.txt", source.to_str().unwrap()),
        ]),
    );
    let blobs_after_v1 = blob_filenames(&blobs_dir);
    let v1_new: Vec<String> = blobs_after_v1.difference(&blobs_before_v1).cloned().collect();
    assert_eq!(v1_new.len(), 1, "expected exactly one new blob from publishing v1, got {v1_new:?}");
    let v1_hash = v1_new[0].clone();

    std::fs::write(&source, b"version 2, completely different content, longer than v1 was").unwrap();
    assert_success(
        "dataset-publish v2",
        &run_cmd(&[
            "dataset-publish",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--name",
            "gcds",
            "--file",
            &format!("{}:file.txt", source.to_str().unwrap()),
        ]),
    );
    let blobs_after_v2 = blob_filenames(&blobs_dir);
    let v2_new: Vec<String> = blobs_after_v2.difference(&blobs_after_v1).cloned().collect();
    assert_eq!(v2_new.len(), 1, "expected exactly one new blob from publishing v2, got {v2_new:?}");
    let v2_hash = v2_new[0].clone();

    // Stop the node before running `gc` — this test's job is to prove GC's
    // *selection logic* is safe end-to-end through the real CLI/manifest
    // files, not to also prove concurrent run+gc safety (that's what the
    // min-age grace period is for, covered by gc.rs's own unit tests).
    drop(node);
    std::thread::sleep(Duration::from_millis(200));

    let dry = run_cmd(&["gc", "--data-dir", data_dir.to_str().unwrap(), "--dry-run", "--min-age-secs", "0"]);
    assert_success("gc --dry-run", &dry);
    let count_before = std::fs::read_dir(&blobs_dir).unwrap().count();
    assert!(blobs_dir.join(&v1_hash).exists(), "dry-run must not have deleted anything");

    let real = run_cmd(&["gc", "--data-dir", data_dir.to_str().unwrap(), "--min-age-secs", "0"]);
    assert_success("gc", &real);
    let stdout = String::from_utf8_lossy(&real.stdout);
    assert!(stdout.contains("1 deleted"), "expected exactly one reclaimed blob, got: {stdout}");

    let count_after = std::fs::read_dir(&blobs_dir).unwrap().count();
    assert_eq!(count_after, count_before - 1, "the real run should remove exactly one blob");

    assert!(!blobs_dir.join(&v1_hash).exists(), "superseded v1 blob should have been reclaimed");
    assert!(blobs_dir.join(&v2_hash).exists(), "current (v2) dataset blob must survive GC");
    assert!(blobs_dir.join(&put_hash).exists(), "direct PUT must survive GC");

    // Sanity: the current (v2) manifest's blob must still be readable —
    // re-fetch it by restarting the node and materializing fresh.
    std::fs::remove_dir_all(data_dir.join("datasets-materialized")).ok();
    let node2 = spawn_run(&data_dir, listen_port, free_port(), token);
    let materialized = data_dir.join("datasets-materialized").join("gcds").join("file.txt");
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if materialized.exists() {
            assert_eq!(std::fs::read(&materialized).unwrap(), b"version 2, completely different content, longer than v1 was");
            break;
        }
        if Instant::now() >= deadline {
            panic!("current dataset content did not survive GC + rematerialize");
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    drop(node2);

    std::fs::remove_dir_all(&data_dir).ok();
}

#[test]
fn https_self_signed_put_get_roundtrip() {
    let data_dir = temp_dir("tls");
    let listen_port = free_port();
    let api_port = free_port();
    let token = "tls-test-token";

    assert_success("init", &run_cmd(&["init", "--data-dir", data_dir.to_str().unwrap()]));

    let _node = spawn_run_with_extra_args(&data_dir, listen_port, api_port, token, &["--tls-self-signed"]);
    wait_for_healthz_scheme("https", api_port, true, Duration::from_secs(10));

    // The cert should have been generated once and be sitting under
    // --data-dir/tls/, reused (not regenerated) on a future restart.
    assert!(data_dir.join("tls").join("cert.pem").exists());
    assert!(data_dir.join("tls").join("key.pem").exists());

    let content = b"content that must never be observable in plaintext on the wire";
    let (status, body) = curl_put_scheme("https", api_port, token, content, true);
    assert_eq!(status, 201, "PUT over HTTPS should 201; body: {}", String::from_utf8_lossy(&body));
    let hash = extract_hash(&body);

    let get_url = format!("https://127.0.0.1:{api_port}/v1/objects/{hash}");
    let (status, body) = curl(&["-k", &get_url, "-H", &format!("Authorization: Bearer {token}")]);
    assert_eq!(status, 200);
    assert_eq!(body, content, "GET over HTTPS must return exactly what was PUT");

    // Without -k (i.e. real certificate verification), curl must refuse a
    // self-signed cert it doesn't already trust — this is the expected,
    // correct failure mode (see tls.rs's module docs on what self-signed
    // does and doesn't protect against), not a bug to work around.
    let strict = Command::new("curl")
        .args(["-s", "-o", "/dev/null", "-w", "%{http_code}", &get_url, "-H", &format!("Authorization: Bearer {token}")])
        .output()
        .unwrap();
    let strict_status = String::from_utf8_lossy(&strict.stdout).trim().to_string();
    assert_ne!(strict_status, "200", "an unpinned client must NOT silently accept the self-signed cert");

    std::fs::remove_dir_all(&data_dir).ok();
}
