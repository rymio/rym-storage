# rym-storage

Self-controlled encrypted object storage, distributed over a private libp2p
swarm. Built as a deliberate alternative to IPFS (public DHT, no
encryption-by-default, pinning is your problem) and MinIO (an S3-compatible
object store you still have to run, secure, and replicate yourself — this
bakes private-network membership and encryption-at-rest in from the start,
at the cost of being a much smaller, single-purpose piece of software).

Builds and runs. `cargo test` covers it two ways (see "Testing" below):
62 unit tests for the pure/security-relevant logic (encryption and
tamper-detection, chunk envelope encode/decode + exact-boundary chunking,
config/manifest signature verification including forged-signature,
wrong-admin-key, and forged/replayed-rotation rejection, path-traversal
rejection, GC's live-set selection, TLS cert generation, Prometheus output
formatting, CLI arg parsing), plus 8 black-box integration tests that
spawn the real binary — one, two, or three nodes — and drive it over the
actual HTTP API and CLI the way an operator would: a single-node
PUT/GET/HEAD/DELETE round-trip (plain HTTP and HTTPS), two-node dataset
replication with automatic materialization and health-endpoint reporting,
GC reclaiming a superseded dataset blob while leaving a direct PUT and the
current dataset content untouched, a GetObject fetching from a cluster
peer it had genuinely never connected to before, both admin-key recovery
paths (`admin-rotate` propagating automatically via gossip,
`admin-force-trust` recovering without losing a node's peer list), and
`/metrics` reflecting real request/byte counts after actual traffic. On
top of that, it's also been manually exercised end to end, repeatedly, on
localhost:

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
far).

## Design goals (why it looks like this)

1. **No public network dependency.** Peer membership is a signed,
   versioned config file, not a DHT. A node that doesn't know your swarm
   key can't complete the transport handshake with you at all, regardless
   of whether it can reach you on the network.
2. **Encryption is not optional** for node-to-node traffic. Nothing this
   node sends to another node over the wire (blob content, config,
   manifests) is ever unencrypted. The HTTP API is the boundary where it
   accepts plaintext from the trusted caller (e.g. sigs.au) — that
   boundary itself is plain HTTP unless `run` is given `--tls-cert`/
   `--tls-key` or `--tls-self-signed` (see "TLS" under Security model);
   it's opt-in rather than mandatory because loopback-only is the default
   and the caller is usually on the same host. One more caveat regardless
   of TLS there: a streamed PUT spools that plaintext to a temp file under
   `--data-dir/tmp-uploads` while the body is still arriving, before it's
   read back and encrypted (see "Object chunking & streaming"). That file
   is owner-only (`0600`) and deleted the moment the request finishes,
   same handling as every other sensitive file under `--data-dir` — but it
   does mean disk encryption / physical security of the data-dir matters
   for data briefly in flight, not only for what's permanently stored.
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
                            │            - /rym-storage/blob/2.0.0
                            ▼            - /rym-storage/config-sync/1.0.0
                                         - /rym-storage/{replicate,key-sync}/1.0.0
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
| `keys.rs` | `KeyStore`: the named, expiring objects behind `/v1/keys` and their on-disk records (see "Replicated objects") |
| `replication.rs` | `Replicator`: majority writes, reconnecting, catch-up, repair |
| `watch.rs` | `dataset-watch`: directory walking + ignore rules, SQLite `VACUUM INTO` snapshotting, poll/debounce scheduling, shared with `dataset-publish` via `publish_dataset_version` |

## Network ports

Two listeners per node, both configurable on `run`:

| Port | Flag | Default | Direction | Protected by |
|---|---|---|---|---|
| libp2p swarm | `--listen` | `/ip4/0.0.0.0/tcp/4001` | Inbound, from other cluster members (and outbound to them — every node dials every peer in its config) | The swarm-key `pnet` handshake — a TCP connection from anyone without the swarm key completes the TCP handshake but never gets past the private-network handshake, so the port can be internet-facing without exposing anything to non-members. Noise then encrypts the session on top of that. |
| HTTP API | `--api-listen` | `127.0.0.1:8787` | Inbound, from whatever app calls this node (e.g. sigs.au) | A single static bearer token (see "HTTP API reference"), plus optional TLS — plain HTTP unless `run` is given `--tls-cert`/`--tls-key` or `--tls-self-signed` (see "TLS" below). No per-client identity either way. The loopback-only default is deliberate; if you need it reachable from another host, enable TLS (self-signed is fine on a private network you control) rather than exposing plain `--api-listen` directly — or put it behind a reverse proxy / VPN / SSH tunnel if you'd rather terminate TLS there instead. |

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
| **admin key** (`admin.key`, local file, not in config) | whoever runs `init`/`add-peer` | who can authorize changes to the peer list / config version bump | `admin-rotate` (if you still hold the old key) — propagates automatically. `admin-force-trust` (if you don't) — run once per node, no auto-propagation possible. See "Admin key rotation & recovery" below. |

Every `ClusterConfig` is signed by the admin key and carries the admin's
*public* verify key inline. A node only accepts a config replicated to it
if the signature checks out against the verify key already baked into its
own config — a malicious peer can't just broadcast a higher `version`
with peers of its choosing.

### Admin key rotation & recovery

Two commands, for two different situations:

**You still have the old key — `admin-rotate`.** Generates a fresh admin
key, has the OLD key sign a rotation proof for it (a signature over the
new key + the version the rotation takes effect at — see
`ClusterConfig::rotate_admin`), and saves a config carrying both. Every
other node adopts it automatically the same way it adopts any other config
change — `ClusterConfig::merge_incoming` treats "a config claiming a
different admin key" as acceptable *only* if it carries a rotation proof
that verifies against the OLD key the node already trusts; without a valid
proof, a self-consistent config for a brand new key is rejected regardless
of its version, precisely to stop anyone who can mint their own keypair
from getting it adopted just by claiming a higher version number.
The config keeps the proof of every rotation so far, so a node that was
offline for several, or for other changes made since, still follows them
from the key it trusts to the current one. Upgrade every node before
rotating: builds that keep only the latest proof can't read this history
and will refuse the config.

**The old key is gone (lost, or compromised) — `admin-force-trust`.** No
rotation proof is possible without the old key, so this can't propagate
itself — there is no way around that without breaking the reason an admin
key exists at all. What it fixes relative to the old "re-`join` every
node" recovery path: it doesn't need the old key, and it preserves the
node's existing peer list/datasets/swarm+object keys instead of wiping
them back to empty (`join` resets peers to empty; this doesn't touch them).
Two steps:

```bash
# 1. On ONE node — the new admin machine — generate a fresh key here and
#    force this node to trust (and self-sign with) it:
rym-storage admin-force-trust --data-dir ./node-a --force
# prints the new admin-verify-key

# 2. On every OTHER node — force it to trust that same key, without
#    holding it (this node's config goes unsigned until it syncs a
#    properly-signed version from step 1, same bootstrap state as a
#    freshly-`join`ed node — but its peers/datasets survive intact):
rym-storage admin-force-trust --data-dir ./node-b \
    --new-admin-verify-key <hex from step 1> --force
```

`--force` is required and isn't a formality — it's confirming you've
established the new key's legitimacy some other way (directly from
whoever now holds it), since this step bypasses the cryptographic
verification everything else here relies on. Once every node has been
through step 2, they converge to the fully-signed config from step 1 the
normal way, over ordinary config-sync, once they reconnect — no further
manual action needed. One implementation detail worth knowing if you're
touching this code: only step 1 bumps the config version; step 2 leaves
each node's version exactly as it was. If both bumped independently,
two nodes that started at the same version could land on the same version
again with different (signed vs. unsigned) content, and config-sync's
plain "higher version wins" comparison has no way to break that tie — this
was caught by this project's own integration test for the recovery path,
not by inspection.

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

### TLS

The libp2p side has always been encrypted (Noise, above); the HTTP API
side is plain HTTP unless `run` gets one of:

- **`--tls-cert PATH --tls-key PATH`** — a cert/key pair you already have
  (CA-issued or otherwise). The correct choice whenever server
  authentication actually matters — a client verifying against a real CA
  is protected against an active machine-in-the-middle, not just passive
  observation.
- **`--tls-self-signed`** (optionally with `--tls-self-signed-host NAME`,
  repeatable, for extra SANs beyond `localhost`/`127.0.0.1`) — generates a
  self-signed certificate the first time `run` starts and reuses it
  (stored at `--data-dir/tls/{cert,key}.pem`, owner-only + atomic write,
  same as every other key file — see "On-disk persistence") on every
  restart after that, rather than regenerating it. Genuinely useful, not
  just a toy, for the common case here: nodes on a private network you
  control, where getting a CA-issued cert for an internal address is more
  friction than it's worth. It stops the bearer token and every object's
  plaintext from being readable by anything passively observing the wire.
  It does **not** authenticate the server to a client that hasn't pinned
  this specific certificate's fingerprint — a caller that disables
  verification to talk to it (`curl -k`, `InsecureSkipVerify`, ...) is
  still exposed to an active MITM on the network path, same as plain HTTP
  would be against that specific threat. Pin the fingerprint if that
  matters for your deployment, or bring a real cert instead.

Neither flag changes the default: with neither passed, `run` serves plain
HTTP exactly as it always has, and logs a warning at startup saying so.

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

## Replicated objects (`/v1/keys`)

`POST /v1/objects` stores an object on one node and leaves the rest to
fetch it on demand, so losing that node before anyone asks loses the
object. `/v1/keys/:key` is for data that must survive a lost server: files
under a name you choose, with an optional expiry, copied to every node.

- **Writes are confirmed by a majority.** `PUT` returns `201` only once a
  majority of the cluster's members (2 of 3, 3 of 5) have the object
  synced to disk. The remaining nodes get it moments later. Without a
  majority the answer is `503`; the write may or may not have been kept,
  so retry it (repeating a `PUT` is harmless). `--min-copies N` overrides
  the majority; setting it below a majority trades safety for uptime.
- **`404` means gone, `503` means "can't tell".** A node that lacks a key
  asks the others, and only says `404` once enough of them have answered.
- **Nodes heal themselves.** Every 5s a node redials missing members and
  compares its holdings with connected ones, fetching whatever it lacks.
  Every `--scrub-interval` (default daily) it re-reads its own blobs and
  replaces missing or damaged ones from another node.
- **Deletes and expiry** apply on every node, including ones that were
  offline at the time. A deleted key is remembered for at least 30 days;
  **a node offline for longer than that must be wiped and rejoined**, or it
  may bring deleted objects back.

What it is not:

- **Not a database.** Two simultaneous writes to one key resolve by
  timestamp, last write wins, with no transactions or conditional writes.
  Clocks must be synchronised (NTP): a write stamped more than 10 minutes
  ahead of a node's own clock is refused.
- **Not sharded.** Every node stores every object, so capacity is that of
  the smallest disk. More nodes add safety, not space.
- **Two nodes are worse than one for writes**: a majority of 2 is 2, so
  losing either stops writes. Use 3 or 5.

Upgrading from a build without this: the blob protocol is now `2.0.0`,
which older nodes don't speak, so upgrade all nodes together.

### Using it for sigs.au media

`media-store` stores attachments here when started with:

```
MEDIA_BACKEND=rym
RYM_STORAGE_URLS=http://127.0.0.1:8787
RYM_STORAGE_TOKEN=<this node's API token>
```

`RYM_STORAGE_URLS` takes a comma-separated list, tried in order. Keep to
the node on the same host unless the others are reached over `https://` or
a private network, because the token and the file cross that link. All
nodes in the list must share one token.

Run the node as a service, with the token in a root-owned `0600` file
rather than on the command line, where `ps` shows it:

```ini
[Unit]
Description=rym-storage
After=network-online.target
Wants=network-online.target

[Service]
User=rym
EnvironmentFile=/etc/rym-storage.env
# /etc/rym-storage.env contains: RYM_API_TOKEN=...
ExecStart=/usr/local/bin/rym-storage run --data-dir /var/lib/rym-storage \
    --listen /ip4/0.0.0.0/tcp/4001 --api-listen 127.0.0.1:8787 \
    --gc-interval 3600
Restart=always
RestartSec=2

[Install]
WantedBy=multi-user.target
```

Expired and deleted attachments are removed from disk by themselves, about
10 minutes later. `--gc-interval` mops up what that can miss: pieces left
by an interrupted upload, or by a restart inside those 10 minutes.

## Garbage collection

Blobs used to accumulate forever with no way to reclaim any of them. `gc`
(the standalone subcommand, or `run --gc-interval` to do it automatically)
now reclaims exactly one thing: blobs left behind by a dataset's
*previous* manifest version(s) — content `dataset-publish`/`dataset-watch`
superseded with a later publish. It reclaims nothing else. Specifically,
it never reclaims a blob you `PUT` directly via the HTTP API, no matter
how old or apparently unreferenced — every successful `PUT /v1/objects`
registers its hash in a small persistent "keep forever" list (see
`gc::RootRegistry` in `src/gc.rs`), and that's the only thing that ever
removes an entry from it (see `DELETE /v1/objects/:hash` below). There's
no reference counting for direct PUTs beyond that registry, so without it
GC would have no way to distinguish a standalone backup you still need
from truly orphaned dataset history — this is why "no GC" and "no
deletion API" were listed as one limitation for as long as they were: the
first wasn't safe to build without the second.

Two extra guards worth understanding before turning on `--gc-interval` in
production:

- **A grace period (`--min-age-secs`, default 3600).** A blob younger
  than this is never reclaimed, live-set or not. `gc` doesn't coordinate
  with a running node in any way — a multi-gigabyte PUT or
  `dataset-publish` writes several chunk blobs to disk *before* the root
  blob that makes them reachable even exists (see "Object chunking &
  streaming"), and the direct-PUT registry entry is only written after
  that. A sweep landing inside that window would see a chunk that looks
  orphaned and isn't. Aging every blob out by its own mtime before it's
  sweep-eligible closes that race without needing any actual locking
  between `gc` and `run`.
- **It only knows about datasets this node has already synced.** `gc`
  reads `cluster.toml` and each dataset's local `manifest.toml` directly
  off disk — the same files a `run`ning node on this data-dir would have
  loaded — not a network round-trip. If this node hasn't picked up a
  dataset's latest version yet, `gc` protects whatever *local* version it
  does know about (never less safe than that), it just might not reclaim
  as much as a fully-synced node's `gc` run would.

`--dry-run` runs the identical scan and prints identical stats without
deleting anything — always worth running once against a real data
directory before trusting `--gc-interval` unattended.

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

rym-storage remove-peer --data-dir DIR --peer-id ID
    Requires admin.key. Removes a member, bumps version, re-signs. The
    others disconnect it and refuse it from then on, even though it still
    has the swarm key. It also still has the object key and everything on
    its disk, so wipe the machine if you can.

rym-storage admin-rotate --data-dir DIR
    Requires admin.key. Generates a fresh admin key, has the OLD key sign a
    rotation proof for it, bumps + saves the config. Propagates to every
    other node automatically via config-sync, same as add-peer — no manual
    per-node action needed. Only works while you still hold the old key;
    see admin-force-trust below for after it's lost or leaked.

rym-storage admin-force-trust --data-dir DIR --force
                               [--new-admin-verify-key HEX]
    Emergency recovery when the old admin.key is gone and admin-rotate
    isn't possible. Without --new-admin-verify-key: generates a fresh
    admin key HERE, forces this node to trust it, self-signs (this becomes
    the new admin machine). With --new-admin-verify-key HEX: forces THIS
    node to trust that key without holding it (unsigned/bootstrap state,
    like a fresh join, but keeps this node's existing peers/datasets
    instead of wiping them). Must be run once per node either way — see
    "Admin key rotation & recovery" for why that's inherent, not a gap.
    --force is required and is not a formality: this bypasses normal
    signature verification.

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
                 [--gc-interval SECS] [--gc-min-age-secs 3600]
                 [--min-copies N] [--scrub-interval 86400]
                 [--tls-cert PATH --tls-key PATH | --tls-self-signed
                  [--tls-self-signed-host NAME ...]]
    Starts the node: libp2p swarm (dials configured peers, serves blob
    + config-sync + dataset-sync protocols) and the HTTP API. --api-token
    is required unless RYM_API_TOKEN is set in the environment. --gc-interval
    is opt-in (absent = disabled, the default, unchanged from before GC
    existed) — set it to run a GC sweep automatically on that cadence
    instead of needing a cron job calling the standalone `gc` subcommand;
    see "Garbage collection" below either way before turning it on. TLS is
    also opt-in (absent = plain HTTP, logged as a warning at startup) —
    bring a cert/key pair, or use --tls-self-signed to generate and reuse
    one automatically; see "TLS" in the Security model section for the
    tradeoff between the two before choosing. --min-copies and
    --scrub-interval (0 = never) are explained in "Replicated objects".

rym-storage deploy --data-dir DIR --deploy-ip IP --remote-path DIR
                    [--ssh-user USER] [--ssh-port 22]
                    [--listen-port 4001] [--api-port 8787]
                    [--api-token TOKEN] [--self-addr MULTIADDR]
                    [--tls-self-signed]
    Requires admin.key, like add-peer — this collapses join + add-peer +
    getting the binary onto a new machine into one step, run from the
    admin's own machine. Generates a fresh node identity for the new node
    locally (so its peer id is known up front), registers it in the
    cluster config (bumped + re-signed, same as add-peer), then ships
    that identity + the signed config + the current binary + a start.sh
    to IP:DIR over ssh/scp. The local config is only updated once the
    copy actually succeeds — a failed deploy leaves nothing new
    registered, so a retry starts clean. --tls-self-signed bakes
    --tls-self-signed into the generated start.sh — worth defaulting to
    for a real remote host (see "TLS" in Security model). See "Deploying a
    new node" below.

rym-storage gc --data-dir DIR [--dry-run] [--min-age-secs 3600]
    Reclaims blobs nothing references any more — superseded content from a
    dataset's previous manifest version(s), specifically. Never touches a
    blob PUT directly via the HTTP API unless it's since been DELETEd (see
    HTTP API reference) — those are tracked separately (see
    `gc::RootRegistry`) and kept forever until then. A blob younger than
    --min-age-secs is never reclaimed regardless of whether it's
    referenced, so a concurrent in-flight PUT or dataset-publish on a
    `run`ning node can't have its not-yet-referenced blobs swept out from
    under it — see "Garbage collection" below for why this matters.
    --dry-run reports what would happen without deleting anything. `run`
    also has an opt-in `--gc-interval` flag to do this automatically
    instead of needing a cron job.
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
    --self-addr /ip4/10.0.0.1/tcp/4001 --tls-self-signed
```

This mints a node identity for the new node, adds it to node A's cluster
config (bumping and re-signing it, same as `add-peer`), then copies the
identity, that signed config, the currently-running `rym-storage` binary,
and a generated `start.sh` (with a random `--api-token` baked in, and
`--tls-self-signed` if you passed it here — the remote node generates and
reuses its own cert on first start, nothing more to ship for it) to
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

### `DELETE /v1/objects/:hash`
Unregisters `hash` from the "keep forever" list a successful PUT put it
on (see "Garbage collection") — it does **not** free any disk space
itself. The blob is actually reclaimed the next time `gc` runs, and only
once nothing else (e.g. a dataset manifest) still references it and it's
aged past GC's grace period. A hash that was never PUT directly on this
node (or was, but has already been deleted) 404s — there's nothing to
unregister.
```
→ 204 unregistered — will become GC-eligible, not deleted yet
→ 400 malformed hash
→ 401 missing/bad token
→ 404 not a directly-PUT object on this node, or already deleted
```

### `/v1/keys/:key`
See "Replicated objects". A key is 1–200 characters from
`A-Z a-z 0-9 . _ - :`.
```
PUT    [?ttl_seconds=N]  → 201 {"key", "size", "created_at", "expires_at", "copies"}  (times in ms)
GET                      → 200 <bytes>, with x-created-at and x-expires-at headers
HEAD                     → 200, the same headers without the body
DELETE                   → 204
any    → 400 bad key or ttl, 401 bad token, 404 no such object (not PUT),
         503 not enough servers reachable to be sure; retry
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

### `GET /metrics`
Prometheus text exposition format (`Content-Type: text/plain; version=0.0.4`).
Requires the bearer token, unlike `/healthz` — a scrape endpoint reporting
peer counts and dataset names isn't something to leave open to whatever
can reach this port; Prometheus's `bearer_token` scrape-config option
handles this without extra work. See "Observability" below for what's
exposed and the design tradeoffs.
```
→ 200 <Prometheus text format>
→ 401 missing/bad token
```

### `GET /healthz`
No auth required. `200 ok`. Only says the process is up.

### `GET /readyz`
Requires the bearer token. `200` if this node can currently take
`/v1/keys` writes, otherwise `503`. The JSON body includes `members`,
`reachable`, `objects` and `incomplete` (objects this node knows of but
doesn't fully hold yet). Point a load balancer or uptime check here.

## Observability

`GET /metrics` (see above) exposes, hand-rolled with no metrics client
dependency (see `metrics.rs`'s module docs for why — the project's "small
enough to audit" goal applies here too):

- **HTTP-layer counters**: `rym_http_{put,get,head,delete}_requests_total`,
  `rym_http_{put,get}_errors_total`, `rym_http_get_not_found_total`,
  `rym_http_{put,get}_bytes_total`, `rym_http_delete_not_found_total`,
  `rym_http_dataset_status_requests_total`. `rym_http_get_not_found_total`
  is worth watching in particular — after the GetObject dial-around fix
  (see "Known limitations" below), a sustained nonzero rate here means an
  object genuinely isn't anywhere reachable, not just "wasn't connected to
  the right peer yet."
- **Storage**: `rym_blobs_count`, `rym_blobs_bytes` — computed fresh from
  a directory listing on every scrape, not tracked incrementally, so
  there's no in-memory counter that can drift from what's actually on
  disk. This is the number to watch to confirm GC (`gc`/`--gc-interval`)
  is actually keeping pace with what's being written, rather than SSHing
  in to run `du` on the data dir.
- **Cluster state**: `rym_connected_peers`, `rym_known_peers`,
  `rym_config_version`, `rym_pending_gets` (in-flight object fetches not
  yet resolved — a number that's persistently high suggests fetches are
  stalling, e.g. a peer that's known but unreachable).
- **Replicated objects**: `rym_key_objects`, `rym_key_objects_incomplete`
  (alert if it stays above zero), `rym_write_quorum`.
- **Per-dataset gauges**, labeled `{name="..."}`: `rym_dataset_materialized`
  (0/1), `rym_dataset_version`, `rym_dataset_entries_total`,
  `rym_dataset_entries_materialized` — the same data `/v1/datasets`
  reports, in a form a time-series database can alert on directly instead
  of needing something to poll and parse JSON.

What's deliberately not here: latency histograms/percentiles (the coarse
request/error/byte counters above answer "is it working and how much
traffic," which is what's actually alerted on for a service at this
scale — add histograms if p99 latency specifically becomes a question
worth answering), and GC run history (`rym_blobs_bytes` over time already
shows whether GC is keeping pace, without needing a separate "time since
last sweep" gauge).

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
2. ~~**No admin-key rotation support.**~~ Fixed: `admin-rotate` (old key
   still available — propagates automatically via a rotation proof the old
   key signs, checked in `ClusterConfig::merge_incoming`) and
   `admin-force-trust` (old key gone — run once per node, no
   cryptographic way around that) — see "Admin key rotation & recovery".
   The `join`-every-node story this item used to describe is gone; the
   remaining per-node touch in the force-trust case is inherent to losing
   the key, not a gap in the tooling around it.
3. ~~**Network GetObject only tries currently-connected peers.**~~ Fixed:
   it now also tries every other peer in the cluster config that isn't
   connected yet, registering its address with the swarm so
   `send_request` dials it on demand (see `candidate_peers` in main.rs) —
   connected peers are still tried first as the fast path. Covered by an
   integration test that specifically engineers a "known cluster member,
   never actually connected" state (not just disconnected) to prove this
   isn't relying on some other proactive dial happening to have already
   connected them.
4. ~~**No object deletion/GC.**~~ Fixed: `DELETE /v1/objects/:hash` plus
   the `gc` subcommand (or `run --gc-interval` to do it automatically) —
   see "Garbage collection". Deliberately conservative rather than
   complete: GC only ever reclaims a dataset's superseded blobs, never a
   direct PUT unless it's been explicitly `DELETE`d first, since there was
   never any reference tracking for direct PUTs to safely reclaim them
   automatically. That's real coverage for the case chunking made more
   pressing (a dataset republish leaving old root+chunk blobs behind on
   every node that ever fetched them), not a general "nothing accumulates
   ever" guarantee — a direct PUT you never explicitly delete still lives
   forever, same as before this existed.
5. ~~**No automated test suite.**~~ Fixed: `cargo test` now runs 38 unit
   tests (encryption/tamper-detection, chunk envelope + exact-boundary
   chunking, config/manifest signature verification, path-traversal
   rejection, GC live-set selection, arg parsing) plus 3 black-box
   integration tests that spawn the real binary and drive it over the
   actual HTTP API/CLI — see "Testing". Codifies the highest-risk paths
   from the manual walkthroughs above, not all of them; growing it further
   as new behavior gets added is still worthwhile, not "done."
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
8. ~~**No retention/GC for old dataset *blob* versions.**~~ Fixed by the
   same GC work as #4 — this was really the same gap, just specifically
   about datasets. Materialization already kept `datasets-materialized/`
   in sync with the current manifest (a file dropped from a later publish
   was pruned, not left behind); now the underlying blobs from superseded
   versions are reclaimed too, on every node that fetched them, once `gc`
   runs — see "Garbage collection".
9. **`deploy` ships the literal running binary, not a build.** It works
   as long as the target machine matches the admin machine's OS/CPU
   architecture (the common case: a fleet of same-arch Linux boxes). It
   will not work deploying e.g. from a Mac to a different-arch Linux host
   — cross-compile the binary for the target first and run `deploy` from
   somewhere that binary itself runs (there's no `--binary PATH` override
   yet to substitute a different build without doing that).
10. **The swarm and object keys can't be rotated in practice.** There is
    no command for it, and existing objects would have to be re-encrypted.
    A node that has been removed or compromised keeps the object key.
11. **Dataset publishing re-sends whole files.** Changing one row of a
    database stores and copies the entire file again, and a standby can be
    behind by the publish interval. Fine for backups, not a substitute for
    a replicated database.

## Testing

```bash
cargo test
```

Runs all three suites:

- **Unit tests**, `#[cfg(test)] mod tests` inside the relevant source file
  (`storage.rs`, `config.rs`, `watch.rs`, `deploy.rs`, `gc.rs`, `tls.rs`,
  `metrics.rs`, and a `safe_materialize_path_tests`/`arg_parsing_tests`
  module in `main.rs`) — fast, in-process, no network or spawned processes.
  Focused
  on correctness of pure logic and on the security-relevant properties
  that matter most here: a tampered or wrong-key ciphertext must fail to
  decrypt, a config/manifest signed by the wrong key must fail to verify,
  an admin-key rotation must be rejected without a valid proof from the
  OLD key (including a replayed proof for a different key), a manifest
  entry path must not be able to traverse outside
  `datasets-materialized/`, and GC's live-set selection must never mark a
  direct PUT or the current dataset content as reclaimable.
- **Integration tests**, `tests/integration.rs` — spawns the actual
  compiled `rym-storage` binary (one, two, or three nodes, on ephemeral
  loopback ports so tests are safe to run concurrently) and drives it
  exactly the way an operator would: `curl` against the real HTTP API
  (plain and TLS), the real CLI for
  `init`/`join`/`add-peer`/`dataset-publish`/`gc`/`admin-rotate`/
  `admin-force-trust`. Requires `curl` on `PATH` (test-only — the shipped
  binary never uses it). Covers a single-node PUT/GET/HEAD/DELETE
  round-trip over both HTTP and HTTPS (including confirming an unpinned
  client correctly refuses the self-signed cert — not just that the happy
  path works), two-node dataset replication with automatic materialization
  and `/v1/datasets` health reporting, GC reclaiming a superseded blob
  while a direct PUT and the current dataset content both survive, a
  GetObject fetching from a peer it had genuinely never connected to
  before (engineered so the fix is actually exercised, not just plausibly
  exercised — see the test's doc comment for how), `admin-rotate`
  propagating to another node purely via gossip, and `admin-force-trust`
  recovering a lost admin key without losing a node's peer list — this
  last one caught a real bug during development (both force-trust
  invocations bumping the config version independently could leave two
  nodes tied at the same version with different signed/unsigned content,
  which config-sync's version-only comparison can't break the tie on; see
  the fix in `cmd_admin_force_trust`'s doc comment) that no amount of
  reading the code would have surfaced as reliably as actually running it,
  and `/metrics` requiring auth and its counters reflecting a real PUT and
  GET (request counts, byte totals, blob count) rather than just staying
  at their zero-value defaults.

- **Cluster failure tests**, `tests/cluster.rs` — `/v1/keys` on real
  clusters with nodes killed the instant a write is confirmed, links cut
  and restored, blobs corrupted on disk, members removed, and nodes
  returning after missing writes and deletes. Also covers a dataset file
  over 4MiB, which used to materialize wrongly or not at all.

The suites take about half a minute; the integration suite is
what would catch a regression in the exact scenarios "Status" above was
manually verified against, without needing to re-run them by hand.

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
