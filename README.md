# Proof of Storage Based Anti-Spam Protocol

This is an anti-spam system based on proof of storage instead of typical identity-based limiting. The idea is to allow identities to be created anonymously, instead of being based on personal information, while still preventing any one actor from creating and holding too many.

This is not intended to be a general-purpose security protocol. It does not try to provide confidentiality, identity, payment-grade Sybil resistance, or cryptographic storage guarantees against a well-funded adversary. The current defaults are aimed at making spam materially harder by forcing clients to build and keep a large data structure.

If you intend to use this design in a production deployment, keep in mind that I am neither a cybersecurity expert nor a cryptography expert. I've had classes on both and am recreationally interested, but if you actually plan to use this, get someone qualified to check it and do a proper implementation.

## Project Layout

| File | Purpose |
| --- | --- |
| `protocol.c` | Native protocol primitives: label graph, Merkle tree, index derivation, proof of work, and HMAC helpers. |
| `protocol.h` | C API for the native protocol library. |
| `protocol.py` | Python `ctypes` wrapper plus higher-level proof builders and verifiers. |
| `server.py` | FastAPI server that issues challenges, verifies registration audits, stores sessions, and runs later storage challenges. |
| `client.py` | Example client that registers, stores labels/tree data, and answers challenges. |
| `Makefile` | Builds `libprotocol.so` from `protocol.c`. |
| `pyproject.toml` | Python project metadata and runtime dependencies. |

## Default Parameters

| Parameter | Default | Meaning |
| --- | ---: | --- |
| Label size | 32 bytes | Each graph vertex stores one SHA-256-sized label. |
| Merkle node size | 8 bytes | Internal Merkle nodes are truncated for lower storage overhead. This is acceptable only for the anti-spam threat model. |
| Number of labels | `2^23` | The client stores 8,388,608 labels. |
| Label storage | 256 MiB | `2^23 * 32` bytes. |
| Merkle tree storage | About 64 MiB | Internal nodes only, at 8 bytes per node. |
| Total client storage | About 320 MiB | Label file plus Merkle tree file. |
| Hashes per label | 20 | Each label computation performs 20 SHA-256 steps. |
| Registration audit samples | 80 | Number of graph-label consistency checks during commit. |
| Session challenge samples | 16 | Number of random Merkle openings per challenge. |
| PoW difficulty | 20 leading zero bits | Roughly `2^20` hash attempts expected per registration. |
| PoW challenge TTL | 300 seconds | Client must solve the server-issued PoW before expiry. |
| Registration epoch TTL | 3600 seconds | Seed/epoch material must be committed within one hour. |
| Session inactivity TTL | 7 days | In-memory sessions expire after this much inactivity. |

The 320 MiB storage target is the default, not a requirement. The constants can be changed as needed.

## Protocol Summary

The server first issues a signed proof-of-work challenge. The client solves it with a fresh nonce and counter, then receives a server-derived seed. That seed defines a deterministic directed graph labeling problem. The client computes all labels, builds a Merkle tree over them, and commits to the Merkle root.

The server then derives random audit indices from the committed root and a server secret. For each audited vertex, the client proves:

1. The vertex label is included under the committed Merkle root.
2. For nonzero vertices, the linear parent `v - 1` is included under the same root.
3. For nonzero vertices, the (deterministic) long-range parent is included under the same root.
4. Recomputing the vertex label from the seed and parent labels produces the committed label.

If the audit passes, the server creates a session. Later challenges require the client to open random labels under the same root. This makes the session useful only if the client can continue producing random pieces of the committed data. The protected action is intentionally left to the integrating service: account creation, posting, messaging, API calls, or any other operation that benefits from an added anti-spam cost.

## Label Graph

The stored data is a deterministic labeling of a DRSample-style graph.

| Vertex | Parents | Label computation |
| --- | --- | --- |
| `v = 0` | Zero linear parent and zero long-range parent | `label[0] = H(seed, "label", 0, zero, zero)`, iterated for the configured hash count. |
| `v > 0` | Linear parent `v - 1` and long-range parent `lr(seed, v)` | `label[v] = H(seed, "label", v, label[v - 1], label[lr])`, iterated for the configured hash count. |

The long-range parent is always before `v`, so labels must be built in order. This gives registration a sequential CPU cost and gives a reason to keep the resulting label array, since recomputing it on the fly if any significant portion is deleted would take too long.

## Merkle Commitment

The client commits to the label array with a Merkle root.

| Component | Description |
| --- | --- |
| Leaves | The 32-byte labels. |
| Internal nodes | Truncated SHA-256 hashes, currently 8 bytes each. |
| Padding | Missing leaves are treated as zero labels when the leaf count is not a power of two. The default count is already a power of two. |
| Root | The final 8-byte Merkle node sent to the server. |
| Paths | A path starts with a 32-byte sibling leaf, then uses 8-byte internal siblings for the rest of the tree. |

The short internal node size is a deliberate anti-spam tradeoff. Increase it before using this as a stronger cryptographic commitment, but probably don't do that: the rest of the protocol was not designed for that either.

## Full Protocol Walkthrough

| Step | Phase | Client action | Server action | Purpose |
| ---: | --- | --- | --- | --- |
| 1 | PoW challenge request | `POST /pow-challenge` with no body. | Generates a 16-byte challenge, sets an expiry, signs both with the current server key, and returns `challenge_hex`, `expiry`, and `sig_hex`. | Prevents clients from precomputing registration puzzles entirely offline. |
| 2 | PoW solve | Generates a fresh 32-byte nonce and searches for a counter where `SHA256("pow" || challenge || expiry || nonce || counter)` has `POW_BITS` leading zero bits. | No server work during the search. | Adds a small CPU price before the server issues a storage seed. |
| 3 | Seed request | `POST /seed` with the signed PoW challenge, expiry, nonce, and solved counter. | Verifies the challenge signature against the keyring, checks expiry, verifies the PoW, rejects already consumed `(nonce, counter)` pairs, derives `seed = HMAC(server_key, "seed" || nonce || counter)`, signs an epoch, and returns the seed, label count, epoch, and epoch signature. | Binds the storage work to a fresh server-issued seed. |
| 4 | Label generation | Computes `2^23` labels from the seed. Each label depends on the previous label and a deterministic long-range parent. | No server work. | Forces the client to pay the main sequential setup cost. |
| 5 | Merkle build | Builds a Merkle tree over all labels and stores both labels and tree locally. | No server work. | Produces a compact root commitment while preserving later random-open checks. |
| 6 | Precommit | `POST /precommit` with nonce, counter, epoch, epoch signature, and Merkle root. | Verifies the epoch signature, checks the epoch window, rejects consumed `(nonce, counter)` pairs, derives `audit_seed = HMAC(server_key, "audit-seed" || nonce || counter || root)`, and returns it. | Freezes the root before audit indices are known. |
| 7 | Audit preparation | Derives 80 audit indices from `SHA256("audit" || audit_seed)`. For each index, prepares the vertex label, its Merkle path, and, for nonzero vertices, both parent labels and parent paths. | No server work. | Produces evidence that sampled labels are consistent with the committed graph. |
| 8 | Commit | `POST /commit` with nonce, counter, epoch, epoch signature, root, and audit responses. | Re-derives the seed and audit indices, verifies every Merkle path, recomputes sampled labels from parent labels, rejects failures, marks `(nonce, counter)` consumed, and creates a session id plus session token. | Converts a passing storage audit into an authenticated service session. |
| 9 | Initial or later challenge | `POST /challenge/{session_id}` with `X-Session-Token`. | Authenticates the session, creates a random 32-byte challenge seed, stores it as pending for that session, updates activity, and returns it. | Starts a liveness check for the committed storage. |
| 10 | Challenge response build | Derives 16 challenge indices from `SHA256("chal" || challenge_seed)` and opens each requested label under the committed Merkle root. | No server work while the client reads local storage. | Requires access to random parts of the committed label/tree data. |
| 11 | Challenge response | `POST /respond/{session_id}` with `X-Session-Token` and the label/path openings. | Pops the pending challenge, re-derives indices, verifies each opening against the stored root, and returns `{"ok": true}` or `{"ok": false}`. | Confirms the client can still produce random openings for the committed session. |
| 12 | Session continuation | Keeps `storage.bin`, `storage.bin.tree`, and `storage.bin.meta.json` for future challenges. | Keeps session state in memory until inactivity expiry or server restart. | Makes continued service use depend on retaining the committed data and session credential. |

## API Objects

| Endpoint | Request fields | Response fields |
| --- | --- | --- |
| `POST /pow-challenge` | None | `challenge_hex`, `expiry`, `sig_hex` |
| `POST /seed` | `pow_challenge_hex`, `pow_expiry`, `pow_sig_hex`, `nonce_hex`, `counter` | `seed_hex`, `num_labels`, `epoch`, `epoch_sig_hex` |
| `POST /precommit` | `nonce_hex`, `counter`, `epoch`, `epoch_sig_hex`, `root_hex` | `audit_seed_hex` |
| `POST /commit` | `nonce_hex`, `counter`, `epoch`, `epoch_sig_hex`, `root_hex`, `audit_responses` | `session_id`, `session_token_hex` |
| `POST /challenge/{session_id}` | `X-Session-Token` header | `challenge_seed_hex` |
| `POST /respond/{session_id}` | `X-Session-Token` header, `responses` | `ok` |

## Running Locally

You can run the demo locally if you want, but as above, don't use this for anything serious as-is.

Build the native protocol library:

```bash
make
```

Install the Python dependencies, then start the server:

```bash
uv run python server.py
```

In another terminal, register a client and immediately run one challenge:

```bash
uv run python client.py --server http://127.0.0.1:8000 --store storage.bin
```

Run another challenge against the saved session:

```bash
uv run python client.py --server http://127.0.0.1:8000 --store storage.bin --challenge
```

Test audit failure behavior by committing all-zero labels:

```bash
uv run python client.py --server http://127.0.0.1:8000 --store storage.bin --cheat
```
