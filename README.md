# rym-storage

Self-controlled encrypted object storage, distributed over a private libp2p
swarm. Built as a deliberate alternative to IPFS (public DHT, no
encryption-by-default, pinning is your problem) and MinIO (an S3-compatible
service you inherit the full admin/auth/console surface of). Nothing here
talks to a public network, a bootstrap node, or a third-party service.

If you're picking this up in Claude Code: the whole project is small enough
to read end to end (~700 lines across 6 files). Start with "Architecture"
below, then `src/main.rs` — everything else hangs off it.

## Status

Builds and runs. Manually smoke-tested: `init` → `run` → HTTP `PUT`/`GET`/
`HEAD` round-trip works, auth rejection works. NOT tested: multi-node
config replication in practice (the logic is implemented and reviewed but
only exercised on a single node so far), network blob fetch across nodes
(implemented with peer-fallback + timeout handling, untested against a
real second node), and the `join`/`add-peer` flow end-to-end. Do that
next if you continue this.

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
| `main.rs` | CLI (`init`/`join`/`add-peer`/`run`), transport/swarm setup, the event loop, network blob-fetch retry logic |
| `config.rs` | `ClusterConfig`: signed + versioned swarm key, object key, peer list. Load/save/sign/verify/merge |
| `identity.rs` | Persistent node keypair (libp2p identity) and admin signing key, generated on first use |
| `protocol.rs` | Wire message types for the two request-response protocols |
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
    Requires admin.key in DIR. Adds a peer, bumps version, re-signs.
    Run this against any node that already has admin.key — typically
    the node you ran `init` on.

rym-storage run --data-dir DIR [--listen /ip4/0.0.0.0/tcp/4001]
                 [--api-listen 127.0.0.1:8787] [--api-token TOKEN]
    Starts the node: libp2p swarm (dials configured peers, serves blob
    + config-sync protocols) and the HTTP API. --api-token is required
    unless RYM_API_TOKEN is set in the environment.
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
rym-storage add-peer --data-dir ./node-a \
    --peer-id <B's peer id> --addr /ip4/<B's IP>/tcp/4001

# Start both:
rym-storage run --data-dir ./node-a --listen /ip4/0.0.0.0/tcp/4001 \
    --api-token $TOKEN
rym-storage run --data-dir ./node-b --listen /ip4/0.0.0.0/tcp/4002 \
    --api-token $TOKEN
```

A also needs to know how to reach B, or B needs to dial A — currently
only A's `add-peer` was run, which tells *the cluster* about B, but B's
own config still starts with an empty peer list until it syncs. In
practice: also run `add-peer` for A's own address against B once B is up
(or just have B dial A directly first — B will get A's full peer list,
including itself, via the first config-sync). Worth smoothing over — see
Known limitations.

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

1. **Bootstrap UX for new clusters is clunky** (see the 2-node walkthrough
   above — both sides need `add-peer`'d or one needs to dial the other
   directly). Consider a `rym-storage add-peer` that also writes a
   reciprocal entry, or a `--bootstrap-peer` flag on `join`/`run` for
   "dial this address once even if it's not in my config yet."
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
5. **No integration/multi-node test yet** — see "Status" above. Spin up
   two `run` processes on localhost with different ports/data-dirs and
   verify config-sync + cross-node GET actually work as designed.
6. **`ClusterConfig` uses TOML for its signable byte representation**
   (see the comment in `config.rs::signable_bytes`) — stable enough
   within this codebase but not a canonical encoding; don't reuse the
   signature scheme cross-language without switching to something
   explicitly canonical (e.g. a fixed manual byte layout or CBOR with a
   deterministic-encoding library).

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
