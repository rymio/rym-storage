# rym-storage

Self-controlled encrypted object storage, distributed over a private libp2p
swarm. Built as a deliberate alternative to IPFS (public DHT, no
encryption-by-default, pinning is your problem) and MinIO (an S3-compatible


Builds and runs; no automated test suite yet, but manually exercised end
to end, repeatedly, on localhost:

- **Single node**: `init` → `run` → HTTP `PUT`/`GET`/`HEAD` round-trip,
  auth rejection, malformed/oversized-hash rejection, path-traversal
  attempts.
- **Multi-node** (2 and 3 nodes): `init` → `join` → `add-peer` → `run`,
  config-sync propagation, bidirectional cross-node `GET` over the blob
  protocol, a node independently restarting and re-establishing the
  cluster on its own, and a third node added after the fact picking up
  the full peer list — including peers it was never directly told about
  — purely by cascading through config-sync.
- **Dataset replication (phase 1 — see "Dataset replication" below)**:
  `dataset-init` → `add-dataset` → `dataset-publish` → gossip adoption on
  a second node, a version bump propagating without restarting either
  side, and a tampered/forged manifest being rejected rather than
  silently accepted.

That process caught, and this codebase now has fixes for, real bugs
rather than just untested paths — most notably `libp2p::swarm::Config`
defaulting `idle_connection_timeout` to zero (every peer connection was
being torn down within milliseconds of forming and never retried, so
cross-node `GET` and config-sync were silently no-ops), the peer-list
isolation issue described under "Bootstrap UX" below, world-readable key
material, non-atomic config writes, and a running node having no way to
notice `add-peer`/`dataset-publish` run against its own data-dir.

Not yet exercised: a real multi-machine deployment (only localhost so
far), admin-key rotation, and object deletion/GC (not implemented — see
Known limitations). Dataset replication phase 1 has no filesystem watcher
and no materializer yet — see "Dataset replication."

## Design goals (why it looks like this)

1. **No public network dependency.** Peer membership is a signed,
   versioned config file, not a DHT. A node that doesn't know your swarm
   key can't complete the transport handshake with you at all, regardless
   of whether it can reach you on the network.
2. **Encryption is not optional.** There's no code path that writes
   plaintext to disk or sends it over the wire. The HTTP API only accepts
   plaintext at the boundary (from the trusted caller, e.g. sigs.au) and
   immediately encrypts before anything else happens.
3. **Two keys, two jobs, never confused.** The *swarm key* controls who
   can join the network at all (transport-level, via `libp2p-pnet`). The
   *object key* controls who can read stored content (application-level,
   XChaCha20-Poly1305). Rotating one doesn't require rotating the other.
4. **Config replicates itself.** Run `add-peer` against any one node in
   the cluster and every other node picks up the change automatically the
   next time it connects to (or is connected to by) a node that has it —
   no DHT, no manual file copying, no restart required on the receiving
   end. See "Config replication" below for exactly how.
5. **Small enough to audit.** No dependency on anything that isn't either
   a well-known crypto primitive (`chacha20poly1305`, `ed25519-dalek`,
   `blake3`) or libp2p itself. The HTTP layer is one file.

## Architecture

```
                         ┌─────────────────────────┐
   HTTP client   ──────▶ │   api.rs (axum)          │
   (sigs.au)             │   bearer-token auth       │
                         └───────────┬──────────────┘
                                     │ mpsc::Sender<ApiCommand>
                                     │ (Put / Get / HasLocal)
                                     ▼
                         ┌─────────────────────────┐
                         │   main.rs event loop      │
                         │   owns the Swarm           │
                         │   owns the ClusterConfig   │
                         └──┬──────────────┬─────────┘
                            │              │
                 encrypt/decrypt      libp2p request-response
                 (storage.rs)          protocols:
                            │            - /rym-storage/blob/1.0.0
                            ▼            - /rym-storage/config-sync/1.0.0
                     local blob store               │
                     (content-addressed              ▼
                      by ciphertext hash)     other cluster nodes
```

The `Swarm` and the live `ClusterConfig` are owned by a single task (the
loop in `cmd_run`). Nothing else touches them directly — the HTTP handlers
in `api.rs` run as separate tokio tasks and only ever communicate via the
`ApiCommand` channel + `oneshot` replies. This sidesteps `Swarm` not being
cheaply shareable across tasks, and means there's exactly one place that
needs to reason about concurrent mutation of cluster state.

### Files

| File | Responsibility |
|---|---|
| `main.rs` | CLI (`init`/`join`/`add-peer`/`dataset-init`/`add-dataset`/`dataset-publish`/`run`), transport/swarm setup, the event loop, network blob-fetch retry logic |
| `config.rs` | `ClusterConfig`: signed + versioned swarm key, object key, peer list, dataset descriptors. Load/save/sign/verify/merge |
| `dataset.rs` | `DatasetManifest`: signed + versioned path→hash map for a replicated dataset (see "Dataset replication") |
| `identity.rs` | Persistent node keypair (libp2p identity), admin signing key, and per-dataset writer keys, generated on first use |
| `fsutil.rs` | Atomic, owner-only-permission file writes — used for every file under a data-dir that carries key material or signed state |
| `protocol.rs` | Wire message types for the three request-response protocols |
| `storage.rs` | `BlobStore` (content-addressed local disk storage) + encrypt/decrypt helpers |
| `api.rs` | HTTP API: routes, auth, translating HTTP calls into `ApiCommand`s |

## Security model

Three keys, three jobs:

| Key | Held by | Controls | Rotate by |
|---|---|---|---|
| **swarm key** (`swarm_key_hex`) | every node | who can join the private network at all | `add-peer`/re-sign with a new key, then roll every node |
| **object key** (`object_key_hex`) | every node | who can decrypt stored objects | same — replicated via config-sync like everything else in `ClusterConfig` |
| **admin key** (`admin.key`, local file, not in config) | whoever runs `init`/`add-peer` | who can authorize changes to the peer list / config version bump | generate a new one; every node needs the new `admin_verify_key_hex` (this currently requires re-`join`ing nodes — see Known limitations) |

Every `ClusterConfig` is signed by the admin key and carries the admin's
*public* verify key inline. A node only accepts a config replicated to it
if the signature checks out against the verify key already baked into its
own config — a malicious peer can't just broadcast a higher `version`
with peers of its choosing.

### On-disk persistence

Everything under `--data-dir` that carries key material or signed cluster
state (`admin.key`, `node_identity.key`, `cluster.toml`) is written
owner-only (`0600`) and atomically — a temp file in the same directory,
written and `chmod`'d, then `rename`'d over the target (see
`fsutil::write_private_atomic`). That means: other local users on the box
can't read the swarm key / object key / admin key off disk, and a crash
or kill mid-write can never leave a truncated `cluster.toml` that fails
to parse on the next `run` — the rename is atomic, so the file is either
the old complete version or the new complete version, never a partial
write.

A running node also polls `cluster.toml`'s mtime every 5s and adopts
out-of-band changes it verifies (same acceptance rule as a peer-synced
config: newer version, valid signature). This specifically covers running
`add-peer` directly against a node's own data-dir while that node is
already `run`ning — which the CLI reference above describes as the normal
way to do it — since otherwise the running process has no way to learn
about a change made straight to its own file on disk (it isn't a peer of
itself, so it never receives its own edit via config-sync).

**What this does NOT protect against:** a compromised node that's
legitimately in the cluster can read every object (it has the object
key) and can see the full peer list. This is a trusted-cluster model, not
a zero-trust one. If you need per-peer read scoping, that's the "wrap a
per-object key to each authorized peer's pubkey" design mentioned in the
original architecture discussion — not implemented here, bigger lift.

Each libp2p connection is also independently encrypted via Noise
(forward-secret per-session keys) on top of the swarm-key handshake — so
even within the private network, one node can't passively snoop another
pair's traffic.

## Config replication

This is the mechanism that makes `add-peer` propagate without a DHT:

1. On every new connection, and every 30s for already-connected peers,
   a node sends `ConfigSyncRequest { our_version }`.
2. The receiving node replies with `Some(config)` if its version is
   higher, else `None`.
3. On receiving a `Some(config)`, the node verifies the signature, and if
   it's genuinely newer, adopts it wholesale, persists it to disk, and
   dials any newly-learned peers it isn't already connected to.

So: `add-peer` on node A bumps A's version and re-signs. The next time A
talks to B (or B talks to A), B pulls A's config, verifies it, adopts it,
and starts dialing whatever peers it just learned about. This cascades
through the whole connected graph within a couple of sync intervals.

## Dataset replication

**Phase 1 of a larger design — see the module docs at the top of
`dataset.rs`.** This layers a named, mutable, replicated pointer on top of
the otherwise-immutable content-addressed blob store, for things like
sigs.au's database files that need to exist as a durable, current copy on
every node, not just be fetchable-on-demand from wherever they were
originally written.

- A **dataset** is admin-authorized, like a peer: `add-dataset` registers
  a `{name, writer_verify_key_hex}` pair into `ClusterConfig.datasets`,
  which rides along on the existing config-sync gossip for free. The admin
  key is only involved here, once — not on every subsequent update.
- A **manifest** (`path → content hash`, versioned, signed by the
  dataset's *writer* key — not the admin key) is the mutable pointer
  itself. It gossips on its own protocol, `dataset-sync`, structurally
  identical to config-sync: request `{dataset_name, our_version}` on
  connect and every 30s per connected peer, reply with `Some(manifest)` if
  newer, adopt-if-newer-and-verifies on receipt. A node's own live
  `cluster.toml`-style reload also applies to manifests — `dataset-publish`
  run against a node's own already-`run`ning data-dir is picked up within
  ~5s, no restart needed, same as `add-peer` is (see "On-disk persistence"
  above).
- **What phase 1 does NOT do yet**: no filesystem watcher (`dataset-publish`
  is manual/scripted for now), and no materializer — a node that adopts a
  newer manifest verifies and persists it, but doesn't fetch the blobs it
  references or write them to a local file path. The blobs are already
  fetchable cross-node via the existing blob protocol/`GET` endpoint (same
  peer-fallback logic as any other object) — adopting nodes just don't do
  that fetch-and-write automatically yet. Next up: a poll-and-debounce
  watcher (deliberately not the `notify` crate — see module docs for why)
  producing SQLite-consistent snapshots via `VACUUM INTO`, then the
  fetch-missing-blobs-and-write-to-disk materializer, then retention/GC
  (the blob store has no delete yet, so every published version's blob
  accumulates forever until that lands).

## CLI reference

```
rym-storage init [--data-dir DIR]
    New cluster. Generates node identity, admin key, and a fresh signed
    config (version 0, empty peer list, random swarm+object keys).
    Prints the three hex values a `join`-ing node needs.

rym-storage join --data-dir DIR --swarm-key HEX --object-key HEX \
                  --admin-verify-key HEX
    Sets up a node to join an existing cluster. Only generates a node
    identity; the peer list fills in automatically via config-sync once
    this node connects to any existing member (see add-peer below).

rym-storage add-peer --data-dir DIR --peer-id ID --addr MULTIADDR
                      [--self-addr MULTIADDR]
    Requires admin.key in DIR. Adds a peer, bumps version, re-signs.
    Run this against any node that already has admin.key — typically
    the node you ran `init` on. --self-addr registers *this* node's own
    dialable address in the peer list, the first time it's missing —
    without it, config-sync propagates a peer list that never mentions
    this node, and anyone who syncs it has no way to dial back here
    after their own restart (see "Bringing up a 2-node cluster" below).

rym-storage dataset-init --data-dir DIR --name NAME
    Generates this dataset's writer signing key locally (in DIR). Prints
    the writer-verify-key for the admin to register with add-dataset. Run
    wherever you'll `dataset-publish` from — see "Dataset replication".

rym-storage add-dataset --data-dir DIR --name NAME --writer-verify-key HEX
    Admin-authorized (requires admin.key), like add-peer. Registers the
    dataset in the cluster config; replicates via config-sync.

rym-storage dataset-publish --data-dir DIR --name NAME
                             --file LOCAL_PATH:REL_PATH [--file ... repeatable]
    Requires this dataset's writer key (dataset-init) and the dataset to
    already be registered (add-dataset, synced here). Encrypts+stores each
    file, signs a new manifest version naming ALL of them (full
    replacement, not a diff), saves it locally.

rym-storage run --data-dir DIR [--listen /ip4/0.0.0.0/tcp/4001]
                 [--api-listen 127.0.0.1:8787] [--api-token TOKEN]
    Starts the node: libp2p swarm (dials configured peers, serves blob
    + config-sync + dataset-sync protocols) and the HTTP API. --api-token
    is required unless RYM_API_TOKEN is set in the environment.
```

### Bringing up a 2-node cluster

```bash
# On node A:
rym-storage init --data-dir ./node-a
# note the printed swarm-key / object-key / admin-verify-key

# On node B (can be the same machine for testing):
rym-storage join --data-dir ./node-b \
    --swarm-key <from A> --object-key <from A> --admin-verify-key <from A>
# note B's printed peer id

# Back on node A's machine (needs admin.key, which only exists in ./node-a):
# --self-addr registers A's own address too, not just B's — see below for why.
rym-storage add-peer --data-dir ./node-a \
    --peer-id <B's peer id> --addr /ip4/<B's IP>/tcp/4001 \
    --self-addr /ip4/<A's IP>/tcp/4001

# Start both:
rym-storage run --data-dir ./node-a --listen /ip4/0.0.0.0/tcp/4001 \
    --api-token $TOKEN
rym-storage run --data-dir ./node-b --listen /ip4/0.0.0.0/tcp/4002 \
    --api-token $TOKEN
```

Pass `--self-addr` on that `add-peer` call. `init` starts a node with an
empty peer list, and `add-peer` only ever adds "the other guy" — so
without `--self-addr`, A never appears in its own peer list, and that
peer list is exactly what gets replicated wholesale to B via
config-sync. B would end up with a config that never mentions A, so on
B's *own* next restart (independent of A) it dials nobody and stays
permanently disconnected — the one working connection would have
existed only because A happened to dial B first on that initial run.
With `--self-addr`, A's entry rides along in the same synced config, so
either node can dial the other after any restart, in any order.

## HTTP API reference

All `/v1/*` routes require `Authorization: Bearer <token>`.

### `POST /v1/objects`
Body: raw bytes (any content, up to 64MiB). Encrypts and stores locally.

```
→ 201 {"hash": "<64 hex chars, blake3 of ciphertext>"}
→ 400 empty body
→ 401 missing/bad token
→ 413 body over 64MiB
```

### `GET /v1/objects/:hash`
`:hash` is the 64-hex-char value returned from PUT. Checks local disk
first; if absent, asks connected peers one at a time (with per-request
timeout and automatic fallback to the next peer — see `dispatch_next_candidate`
in main.rs) before giving up.

```
→ 200 <raw decrypted bytes>, Content-Type: application/octet-stream
→ 400 malformed hash
→ 401 missing/bad token
→ 404 not found locally or on any connected peer
```

### `HEAD /v1/objects/:hash`
Local-only existence check, no network fan-out.
```
→ 200 present locally
→ 404 not present locally (may still exist on a peer — use GET to find out)
```

### `GET /healthz`
No auth required. `200 ok`.

## Known limitations / next steps

Roughly in priority order if you're picking this back up:

1. ~~**Bootstrap UX for new clusters is clunky**~~ Fixed: `add-peer`
   now takes an optional `--self-addr` to register the admin node's own
   address alongside the peer being added (see the 2-node walkthrough
   above), so the peer list that replicates via config-sync mentions
   every member, in both directions, from the start. Still manual (the
   operator has to remember to pass it, and it's not auto-detected) —
   a `--bootstrap-peer` flag on `join`/`run` for "dial this address once
   even if it's not in my config yet" would remove the last bit of
   manual coordination, but the permanent-isolation failure mode this
   used to cause is gone.
2. **No admin-key rotation support.** Changing `admin.key` currently
   means every node needs a fresh `join` (their embedded
   `admin_verify_key_hex` is what gates config replication). A proper
   rotation would need a transition period where both old and new
   signatures are accepted.
3. **Network GetObject only tries currently-connected peers.** If the
   object exists only on a peer you're not connected to (but is in your
   config), it won't be found. Could extend to dial-then-try for peers
   in `cfg.peers` that aren't yet connected.
4. **No object deletion/GC.** Blobs accumulate forever. Fine for now,
   won't be eventually.
5. **No automated test suite.** Everything under "Status" above has been
   verified by hand, repeatedly, but there's no `cargo test` codifying
   any of it yet — regressions would currently only surface by re-running
   the manual walkthroughs.
6. **`ClusterConfig` uses TOML for its signable byte representation**
   (see the comment in `config.rs::signable_bytes`) — stable enough
   within this codebase but not a canonical encoding; don't reuse the
   signature scheme cross-language without switching to something
   explicitly canonical (e.g. a fixed manual byte layout or CBOR with a
   deterministic-encoding library).
7. **Dataset replication (see "Dataset replication" above) is phase 1
   only** — no filesystem watcher, no materializer (adopted manifests
   aren't fetched-and-written to a local file path yet), no retention/GC
   for old dataset versions.

## Building

Needs a reasonably current Rust toolchain (developed against `libp2p` 0.53
+ current `axum` 0.7 — anything from the last ~18 months should be fine).
No unusual system dependencies. `cargo build`, `cargo run -- <subcommand>`.

If you're building on something with an old rustc (pre-2025) you may hit
a wall of `edition2024`/MSRV errors from transitive dependencies picking
up newer minimum-Rust-version releases over time — not a problem with
this code, just pin the offending crate(s) with `cargo update -p <crate>
--precise <older-version>` until it builds. Shouldn't come up on a
current toolchain.

## License

MIT — see [LICENSE](LICENSE).
