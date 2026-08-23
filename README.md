# rym-storage

Self-controlled encrypted object storage, distributed over a private libp2p
swarm. Built as a deliberate alternative to IPFS (public DHT, no
encryption-by-default, pinning is your problem) and MinIO (an S3-compatible
object store you still have to run, secure, and replicate yourself — this
bakes private-network membership and encryption-at-rest in from the start,
at the cost of being a much smaller, single-purpose piece of software).

Builds and runs; no automated test suite yet, but manually exercised end
to end, repeatedly, on localhost:

- **Single node**: `init` → `run` → HTTP `PUT`/`GET`/`HEAD` round-trip,
  auth rejection, malformed/oversized-hash rejection, path-traversal
  attempts, an object well over the old 2MiB/64MiB HTTP caps (both since
  removed — see "Object chunking & streaming").
- **Multi-node** (2 and 3 nodes): `init` → `join` → `add-peer` → `run`,
  config-sync propagation, bidirectional cross-node `GET` over the blob
  protocol — including a 50MB object split into 13 chunks, fetched
  cross-node, verified byte-for-byte, then served again from the fetching
  node's own disk cache after the original node was killed — a node
  independently restarting and re-establishing the cluster on its own, and
  a third node added after the fact picking up the full peer list —
  including peers it was never directly told about — purely by cascading
  through config-sync.
- **Dataset replication and HA materialization (see "Dataset replication"
  below)**: `dataset-init` → `add-dataset` → `dataset-watch` against a live
  SQLite database mutated concurrently with real writes — a plain-file
  target correctly held back for the full `--quiet-period` under rapid
  churn while a `--sqlite-file` target published on the very next tick
  regardless (`VACUUM INTO`'s job) — gossip adoption on a second node with
  *no GET ever issued against it*, that node proactively fetching and
  writing a byte-identical, directly-`sqlite3`-queryable replica to
  `datasets-materialized/`, `GET /v1/datasets` correctly reporting
  materialization health end to end, a file dropped from a later manifest
  version pruned from disk rather than left stale, a path-traversal
  attempt in a manifest entry (`../../../../tmp/escaped.txt`) rejected by
  the materializer and surfaced as `materialized: false` in the status
  endpoint rather than silently written outside the target directory, and
  — the actual HA scenario this exists for — the origin node killed
  outright with the standby left holding a complete, current, independently
  queryable copy of the database.

That process caught, and this codebase now has fixes for, real bugs
rather than just untested paths — most notably `libp2p::swarm::Config`
defaulting `idle_connection_timeout` to zero (every peer connection was
being torn down within milliseconds of forming and never retried, so
cross-node `GET` and config-sync were silently no-ops), the peer-list
isolation issue described under "Bootstrap UX" below, world-readable key
material, non-atomic config writes, a running node having no way to
notice `add-peer`/`dataset-publish` run against its own data-dir, a
10MiB-per-blob hard limit in the vendored libp2p request-response codec
that made cross-node sync of anything backup-sized outright impossible
(fixed by chunking — see "Object chunking & streaming"), every stage
of PUT/GET holding a full copy of the object in memory (fixed by
streaming both directions — same section), and dataset manifests only
ever propagating as metadata with no automatic mechanism to keep either
their source files or their on-disk replicas current (fixed by
`dataset-watch` and the materializer — see "Dataset replication").

Not yet exercised: a real multi-machine deployment (only localhost so
far), admin-key rotation, and object/blob deletion (not implemented — see
Known limitations).

## Design goals (why it looks like this)

1. **No public network dependency.** Peer membership is a signed,
   versioned config file, not a DHT. A node that doesn't know your swarm
   key can't complete the transport handshake with you at all, regardless
   of whether it can reach you on the network.
2. **Encryption is not optional.** Nothing this node sends over the wire
   (blob content, config, manifests) is ever unencrypted. The HTTP API only
   accepts plaintext at the boundary (from the trusted caller, e.g.
   sigs.au) — one caveat: a streamed PUT spools that plaintext to a temp
   file under `--data-dir/tmp-uploads` while the body is still arriving,
   before it's read back and encrypted (see "Object chunking & streaming").
   That file is owner-only (`0600`) and deleted the moment the request
   finishes, same handling as every other sensitive file under
   `--data-dir` — but it does mean disk encryption / physical security of
   the data-dir matters for data briefly in flight, not only for what's
   permanently stored.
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
| `storage.rs` | `BlobStore` (content-addressed local disk storage), encrypt/decrypt helpers, and the chunking envelope (see "Object chunking & streaming") |
| `api.rs` | HTTP API: routes, auth, streaming PUT/GET, dataset status, translating HTTP calls into `ApiCommand`s |
| `watch.rs` | `dataset-watch`: directory walking + ignore rules, SQLite `VACUUM INTO` snapshotting, poll/debounce scheduling, shared with `dataset-publish` via `publish_dataset_version` |

## Network ports

Two listeners per node, both configurable on `run`:

| Port | Flag | Default | Direction | Protected by |
|---|---|---|---|---|
| libp2p swarm | `--listen` | `/ip4/0.0.0.0/tcp/4001` | Inbound, from other cluster members (and outbound to them — every node dials every peer in its config) | The swarm-key `pnet` handshake — a TCP connection from anyone without the swarm key completes the TCP handshake but never gets past the private-network handshake, so the port can be internet-facing without exposing anything to non-members. Noise then encrypts the session on top of that. |
| HTTP API | `--api-listen` | `127.0.0.1:8787` | Inbound, from whatever app calls this node (e.g. sigs.au) | A single static bearer token only (see "HTTP API reference") — no mTLS, no per-client identity. The loopback-only default is deliberate; if you need it reachable from another host, put it behind something that adds real transport security (a reverse proxy with TLS, a private network / VPN, an SSH tunnel) rather than exposing `--api-listen` directly. |

Each node needs its libp2p port reachable by every other node in the
cluster (see `add-peer`'s `--addr`/`--self-addr` and the 2-node walkthrough
below) — that's the only cross-host traffic this software generates. The
HTTP API port is per-node, local to wherever the calling app runs; nothing
about the cluster requires it to be reachable from other nodes at all.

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

`--data-dir/tmp-uploads` holds in-flight PUT bodies (owner-only
permissions, same as everything else above) while they stream in from an
HTTP client — see "Object chunking & streaming". Each file is deleted as
soon as its request finishes, and the whole directory is wiped on every
`run` startup, since anything still there is from a request that never
completed (client disconnected mid-upload, or the process was killed) —
nothing resumes from a leftover temp file, so it's always safe to discard.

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

## Object chunking & streaming

Objects PUT through this node can be any size — there's no cap in this
codebase, and axum's own default (2MiB) is explicitly disabled. That's
meant to cover the actual target workload: multi-gigabyte backup files,
not just small records.

Getting there took two changes:

**Chunking.** The vendored `libp2p-request-response` cbor codec this
project uses hard-caps a single request/response message at 10MiB
(`RESPONSE_SIZE_MAXIMUM`), and that constant isn't configurable through
the `request_response::cbor::Behaviour` type this code uses. Any object
sent whole over the blob protocol — the mechanism behind cross-node `GET`
and, eventually, dataset materialization — would silently and permanently
fail above that size. So every stored object is represented as one small
**root blob**: either `Inline` (the object itself, if it's ≤ 4MiB) or
`Chunked` (an ordered list of chunk hashes, each chunk stored as its own
ordinary blob, also ≤ 4MiB). The hash callers use everywhere — the PUT
response, a dataset manifest entry — is always the root's hash; small
objects still resolve in a single round trip (fetch the root, see
`Inline`, done), and the chunking is invisible to callers either way. See
`storage::{Envelope, CHUNK_SIZE, seal_and_store}`.

A useful side effect: a GET that needs to fetch chunks from a peer caches
each one to local disk *as it arrives*, rather than only holding it in
memory. That means a second fetch of the same object never needs the
network again — but it also means storage usage grows on every node that
ever fetches a large object cross-node, not only the node it was
originally published to. Combined with there being no GC yet (see "Known
limitations"), a cluster where every node ends up pulling the same
multi-GB backups will accumulate that many copies over time.

**Streaming.** Buffering a whole multi-gigabyte object in memory —
axum's body buffer, a plaintext `Vec`, a ciphertext `Vec`, all alive at
once, on every concurrent request — doesn't scale even once the size cap
is gone. So neither PUT nor GET does that:

- **PUT** streams the incoming HTTP body straight to a temp file on disk
  as it arrives (see "On-disk persistence"), then reads *that* file back
  in `CHUNK_SIZE` pieces to encrypt+store — never more than one chunk in
  memory regardless of the object's total size. `dataset-publish` seals
  straight from the source file path the same way, no in-memory read at
  all.
- **GET** streams the HTTP response the same way in reverse: one chunk is
  read, decrypted, and handed to the client at a time, through a small
  bounded channel that provides real backpressure — the read side can't
  race ahead of what the client is actually consuming. `Content-Length` is
  set correctly up front, since the total size is known from the root
  blob before streaming starts.

Net effect, measured, not just claimed: fetching and re-serving a 50MB
cross-node object left the receiving node's RSS at ~14MB.

## Dataset replication

Layers a named, mutable, replicated pointer on top of the otherwise-immutable
content-addressed blob store, for things like sigs.au's database files that
need to exist as a durable, *current*, locally-readable copy on every node —
the actual mechanism behind using this as a files replica for HA: every node
that runs it ends up with its own up-to-date copy of the data, ready to serve
from immediately, not just fetchable on demand if asked.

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
- **`dataset-watch`** is what actually keeps a manifest current without a
  human running `dataset-publish` by hand every time a source file changes
  — see "Automatic republishing (dataset-watch)" below.
- **Materialization** is automatic and proactive: whenever a node adopts a
  newer manifest for a dataset — via gossip, its own out-of-band reload, or
  at startup for whatever it already knows — it fetches (from peers, if
  needed; chunked and cached the same way any other object is, see "Object
  chunking & streaming") and writes every entry out to
  `--data-dir/datasets-materialized/<name>/<path>`, atomically and
  owner-only (`0600`), *without waiting to be asked via GET*. A file
  dropped from a later manifest version is pruned from disk, not left
  behind stale. This is what makes a node usable as a live HA standby: by
  the time you'd fail over to it, it already has the data, rather than
  needing to fetch it at the moment you need it.
- **Sync health is queryable**, not just inferred from logs — see
  `GET /v1/datasets` / `GET /v1/datasets/:name` in the HTTP API reference.
  `fully_materialized: false` on a node means its on-disk replica hasn't
  caught up with what it knows the dataset should currently contain (a
  fetch still in flight, or failing — check the entry list and node logs).

### Automatic republishing (`dataset-watch`)

`dataset-publish` is one-shot — `dataset-watch` polls one or more local
files/directories and runs the equivalent of `dataset-publish` automatically
whenever they change, which is what you actually want for something like a
live, growing database file:

```bash
rym-storage dataset-watch --data-dir ./node-a --name sigsau-db \
    --sqlite-file /var/lib/sigsau/sigsau.db:sigsau.db \
    --interval 5 --quiet-period 10
```

Poll-based (mtime+size on `--interval`), not an OS file-change-notification
crate (`notify`) — behaves identically across platforms, keeps working over
network filesystems where inotify/FSEvents/ReadDirectoryChangesW are
unreliable, and stays auditable. The tradeoff is reaction time bounded by
`--interval` rather than immediate.

Three kinds of target, all repeatable and combinable in one invocation:

- **`--file LOCAL:REL`** — a plain file. Published once it's stopped
  changing for `--quiet-period` — the best available consistency signal
  without knowing the file's format, but not a hard guarantee (a writer
  could pause mid-record).
- **`--sqlite-file LOCAL:REL`** — a SQLite database. Snapshotted via
  `sqlite3 <path> "VACUUM INTO '<tmp>';"` before publishing, which SQLite
  documents as safe against concurrent writers (it runs inside its own read
  transaction) — so unlike a plain file, this **doesn't wait for
  quiet-period at all**, reacting on the next `--interval` tick instead.
  This is the scenario the tool exists for: a live, growing database that
  must never be replicated mid-write, and shouldn't have to go quiet first.
  Requires the `sqlite3` CLI on `PATH` — the only optional runtime
  dependency this project has (see "Building").
- **`--dir LOCAL:REL_PREFIX`** — a whole directory, walked recursively.
  Skips `.git`, `node_modules`, `target`, `__pycache__`, `.venv`, `venv`,
  `dist`, `build` by default, plus anything matching a `--ignore PATTERN`
  (an exact name, `*suffix`, `prefix*`, or `*substring*` glob — no
  external glob crate). Files re-discovered fresh on every publish, so
  adding/removing a file from the directory is reflected automatically.
  A `.db`/`.sqlite`/`.sqlite3` file found this way gets the same
  `VACUUM INTO` treatment as an explicit `--sqlite-file`, automatically.

Every publish still names every file in the dataset (full replacement, not
a diff — same as `dataset-publish`), so a mixed dataset (say, a database
plus a few plain config files) is published as one internally-consistent
version, not piecemeal — the debounce logic waits for every *non-SQLite*
target to be quiet before publishing, but doesn't make SQLite entries wait
on that, so a dataset made entirely of `--sqlite-file`/auto-detected
targets reacts on every tick a change is seen, no debounce delay at all.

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

rym-storage dataset-watch --data-dir DIR --name NAME
    [--file LOCAL:REL ...] [--sqlite-file LOCAL:REL ...] [--dir LOCAL:REL ...]
    [--ignore PATTERN ...] [--interval SECS=5] [--quiet-period SECS=10]
    Runs dataset-publish automatically whenever the given files/directories
    change, instead of you running it by hand — see "Automatic republishing"
    above for the full contract (SQLite VACUUM INTO handling, directory
    ignore rules, debounce behavior).

rym-storage run --data-dir DIR [--listen /ip4/0.0.0.0/tcp/4001]
                 [--api-listen 127.0.0.1:8787] [--api-token TOKEN]
    Starts the node: libp2p swarm (dials configured peers, serves blob
    + config-sync + dataset-sync protocols) and the HTTP API. --api-token
    is required unless RYM_API_TOKEN is set in the environment.

rym-storage deploy --data-dir DIR --deploy-ip IP --remote-path DIR
                    [--ssh-user USER] [--ssh-port 22]
                    [--listen-port 4001] [--api-port 8787]
                    [--api-token TOKEN] [--self-addr MULTIADDR]
    Requires admin.key, like add-peer — this collapses join + add-peer +
    getting the binary onto a new machine into one step, run from the
    admin's own machine. Generates a fresh node identity for the new node
    locally (so its peer id is known up front), registers it in the
    cluster config (bumped + re-signed, same as add-peer), then ships
    that identity + the signed config + the current binary + a start.sh
    to IP:DIR over ssh/scp. The local config is only updated once the
    copy actually succeeds — a failed deploy leaves nothing new
    registered, so a retry starts clean. See "Deploying a new node"
    below.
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

### Deploying a new node over ssh/scp

`deploy` is the same end result as `join` + `add-peer` + manually copying
the binary across, done in one command from an existing member that holds
`admin.key`. It needs passwordless (key-based) ssh access to the target
machine — nothing else has to be pre-installed or pre-configured there:

```bash
rym-storage deploy --data-dir ./node-a \
    --deploy-ip 10.0.0.7 --remote-path /opt/rym-storage \
    --ssh-user ubuntu --listen-port 4001 --api-port 8787 \
    --self-addr /ip4/10.0.0.1/tcp/4001
```

This mints a node identity for the new node, adds it to node A's cluster
config (bumping and re-signing it, same as `add-peer`), then copies the
identity, that signed config, the currently-running `rym-storage` binary,
and a generated `start.sh` (with a random `--api-token` baked in) to
`ubuntu@10.0.0.7:/opt/rym-storage`. The command prints the exact `ssh ...
start.sh` line to run next. Once started, the new node comes up already a
full cluster member — no `join`/`add-peer` needed on that end — and begins
fetching and materializing every registered dataset automatically the
moment it connects back to node A (or any other member), per "Automatic
republishing" above.

## HTTP API reference

All `/v1/*` routes require `Authorization: Bearer <token>`.

### `POST /v1/objects`
Body: raw bytes, any content, **no size limit** — streamed to disk as it
arrives, chunked and encrypted from there (see "Object chunking &
streaming"), not buffered in memory.

```
→ 201 {"hash": "<64 hex chars, blake3 of the root blob's ciphertext>"}
→ 400 empty body
→ 401 missing/bad token
```

### `GET /v1/objects/:hash`
`:hash` is the 64-hex-char value returned from PUT. Checks local disk
first; if absent, asks connected peers one at a time (with per-request
timeout and automatic fallback to the next peer — see `dispatch_next_candidate`
in main.rs) before giving up, caching each fetched chunk to local disk
along the way. The response streams as it's read — memory use stays on
the order of one chunk regardless of the object's size.

```
→ 200 <raw decrypted bytes>, Content-Type: application/octet-stream, Content-Length: <exact size>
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

### `GET /v1/datasets`
Sync/materialization health for every dataset this node knows about — see
"Dataset replication". `200` always (empty array if none registered).
```json
[{
  "name": "sigsau-db",
  "version": 3,
  "fully_materialized": true,
  "materialized_entries": 1,
  "total_entries": 1,
  "entries": [{"path": "sigsau.db", "size": 8192, "hash": "<64 hex chars>", "materialized": true}]
}]
```

### `GET /v1/datasets/:name`
Same shape as one element of the list above, for one dataset by name.
```
→ 200 <DatasetStatus JSON>
→ 401 missing/bad token
→ 404 dataset not known to this node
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
   won't be eventually — and chunking (see "Object chunking & streaming")
   makes this a bit more pressing than it used to be: a large object is
   now several blobs (root + chunks) instead of one, and every node that
   ever cross-node `GET`s that object caches a full copy of all of them
   locally, so the same backup can end up stored many times over across
   the cluster with nothing yet cleaning any of it up.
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
7. **Materialization retries are event-driven, not scheduled.** If a
   dataset entry can't be fetched from any currently-connected peer (all
   offline, or none of them have that chunk yet), materialization for that
   entry just stops — it's retried the next time *something* triggers
   materialization again for that dataset (a newer manifest version, a
   reconnect-triggered gossip cycle, or a restart), not on a fixed timer.
   `GET /v1/datasets/:name` will keep showing `fully_materialized: false`
   for that entry in the meantime, so it's visible, just not
   self-healing on its own schedule. A dedicated retry-with-backoff loop
   would close this.
8. **No retention/GC for old dataset *blob* versions.** Materialization
   itself stays in sync with the current manifest (a file dropped from a
   later publish is pruned from `datasets-materialized/`, not left
   behind — see "Dataset replication"), but the underlying blobs from
   every past version remain in the content-addressed store forever, on
   every node that ever fetched them (see #4 above) — this is the same
   "no GC" gap, just also reachable via datasets now, not only direct PUTs.
9. **`deploy` ships the literal running binary, not a build.** It works
   as long as the target machine matches the admin machine's OS/CPU
   architecture (the common case: a fleet of same-arch Linux boxes). It
   will not work deploying e.g. from a Mac to a different-arch Linux host
   — cross-compile the binary for the target first and run `deploy` from
   somewhere that binary itself runs (there's no `--binary PATH` override
   yet to substitute a different build without doing that).

## Building

Needs a reasonably current Rust toolchain (developed against `libp2p` 0.53
+ current `axum` 0.7 — anything from the last ~18 months should be fine).
No unusual *build*-time dependencies. `cargo build`, `cargo run -- <subcommand>`.

Two optional *runtime* dependencies, each needed only for one specific
command: `dataset-watch --sqlite-file` (and auto-detected
`.db`/`.sqlite`/`.sqlite3` files under `--dir`) shells out to the `sqlite3`
CLI for `VACUUM INTO` snapshotting; `deploy` shells out to `ssh`/`scp`
(with key-based auth already set up to the target host) to copy itself
onto a new node. Neither is needed for `run`, `dataset-publish`, or any
other command.

If you're building on something with an old rustc (pre-2025) you may hit
a wall of `edition2024`/MSRV errors from transitive dependencies picking
up newer minimum-Rust-version releases over time — not a problem with
this code, just pin the offending crate(s) with `cargo update -p <crate>
--precise <older-version>` until it builds. Shouldn't come up on a
current toolchain.

## License

MIT — see [LICENSE](LICENSE).
