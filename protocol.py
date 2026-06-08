"""Proof-of-Storage ctypes wrapper"""
import ctypes
import hashlib
import hmac as _hmac
import pathlib

# shared library
_here = pathlib.Path(__file__).resolve().parent
_lib = ctypes.CDLL(str(_here / "libprotocol.so"))

"""Constants"""
# bytes per label, standard SHA256 length at 32
LABEL_BYTES = 32

# merkle internal nodes are truncated to 8 bytes to reduce storage size of tree to 1/4 that of the directed graph
# NOTE: it's fine for the spam threat model, but a wider the threat model would require increasing this constant
TREE_NODE_BYTES = 8

POW_CHALLENGE_BYTES = 16
ZERO_LABEL = b"\x00" * LABEL_BYTES
DEFAULT_NUM_LABELS = 1 << 23 # 256 MiB
K_AUDIT = 80
K_CHALLENGE = 16
POW_BITS = 20
EPOCH_TTL_SECONDS = 3600
AUDIT_TTL_SECONDS = 120
POW_CHALLENGE_TTL_SECONDS = 300
SESSION_INACTIVITY_TTL_DAYS = 7

HASHES_PER_STEP = 20

class _CP(ctypes.Structure):
    _fields_ = [
        ("hashes_per_step", ctypes.c_uint32),
    ]

def _cp():
    return _CP(hashes_per_step=HASHES_PER_STEP)

_u8p = ctypes.c_char_p
_intp = ctypes.POINTER(ctypes.c_int)

_lib.pos_build_labeling.argtypes = [_u8p, ctypes.c_int, ctypes.POINTER(_CP), _u8p]
_lib.pos_build_labeling.restype = None

_lib.pos_compute_label.argtypes = [_u8p, ctypes.c_int, _u8p, _u8p, ctypes.POINTER(_CP), _u8p]
_lib.pos_compute_label.restype = None

_lib.pos_long_range_parent.argtypes = [_u8p, ctypes.c_int]
_lib.pos_long_range_parent.restype = ctypes.c_int

_lib.pos_tree_height.argtypes = [ctypes.c_int]
_lib.pos_tree_height.restype = ctypes.c_int

_lib.pos_tree_internal_nodes.argtypes = [ctypes.c_int]
_lib.pos_tree_internal_nodes.restype = ctypes.c_size_t

_lib.pos_merkle_levels.argtypes = [_u8p, ctypes.c_int, _u8p]
_lib.pos_merkle_levels.restype = None

_lib.pos_merkle_root.argtypes = [_u8p, ctypes.c_int, _u8p]
_lib.pos_merkle_root.restype = None

_lib.pos_derive_indices.argtypes = [_u8p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, _intp]
_lib.pos_derive_indices.restype = None

_lib.pos_verify_pow.argtypes = [_u8p, ctypes.c_uint64, _u8p, ctypes.c_uint64, ctypes.c_int]
_lib.pos_verify_pow.restype = ctypes.c_int

_lib.pos_find_pow_solution.argtypes = [_u8p, ctypes.c_uint64, _u8p, ctypes.c_int]
_lib.pos_find_pow_solution.restype = ctypes.c_uint64

_lib.pos_sign_pow_challenge.argtypes = [_u8p, _u8p, ctypes.c_uint64, _u8p]
_lib.pos_sign_pow_challenge.restype = None

_lib.pos_verify_pow_challenge.argtypes = [_u8p, _u8p, ctypes.c_uint64, _u8p]
_lib.pos_verify_pow_challenge.restype = ctypes.c_int

_lib.pos_derive_seed.argtypes = [_u8p, _u8p, ctypes.c_uint64, _u8p]
_lib.pos_derive_seed.restype = None

_lib.pos_sign_epoch.argtypes = [_u8p, ctypes.c_uint64, _u8p, ctypes.c_uint64, _u8p]
_lib.pos_sign_epoch.restype = None

_lib.pos_verify_epoch_sig.argtypes = [_u8p, ctypes.c_uint64, _u8p, ctypes.c_uint64, _u8p]
_lib.pos_verify_epoch_sig.restype = ctypes.c_int

def _h(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts: h.update(p)
    return h.digest()

def _h_tree(*parts: bytes) -> bytes:
    return _h(*parts)[:TREE_NODE_BYTES]

def _check_len(name: str, data: bytes, expected: int) -> None:
    """Raise ValueError if `data` is not exactly `expected` bytes long.

    Wrappers that pass bytes through ctypes to fixed-size C buffers MUST
    validate length first — ctypes.c_char_p has no length encoding, so a
    short Python bytes object causes the C side to read past the end.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError(f"{name} must be bytes, got {type(data).__name__}")
    if len(data) != expected:
        raise ValueError(f"{name} must be {expected} bytes, got {len(data)}")

def long_range_parent(seed: bytes, v: int) -> int:
    _check_len("seed", seed, LABEL_BYTES)
    return _lib.pos_long_range_parent(seed, v)

def compute_label(seed: bytes, v: int, lin: bytes, lr: bytes) -> bytes:
    _check_len("seed", seed, LABEL_BYTES)
    _check_len("lin", lin, LABEL_BYTES)
    _check_len("lr", lr, LABEL_BYTES)
    out = ctypes.create_string_buffer(LABEL_BYTES)
    cp = _cp()
    _lib.pos_compute_label(seed, v, lin, lr, ctypes.byref(cp), out)
    return out.raw

def build_labeling(seed: bytes, n: int) -> list[bytes]:
    _check_len("seed", seed, LABEL_BYTES)
    print(f"  generating {n} labels ({HASHES_PER_STEP} SHA-256 iterations/label)...")
    buf = ctypes.create_string_buffer(n * LABEL_BYTES)
    cp = _cp()
    _lib.pos_build_labeling(seed, n, ctypes.byref(cp), buf)
    raw = buf.raw
    return [raw[i * LABEL_BYTES:(i + 1) * LABEL_BYTES] for i in range(n)]

def _tree_height(n: int) -> int:
    return _lib.pos_tree_height(n)

def merkle_levels(leaves: list[bytes]) -> list[list[bytes]]:
    n = len(leaves)
    flat_leaves = b"".join(leaves)
    num_nodes = _lib.pos_tree_internal_nodes(n)
    buf = ctypes.create_string_buffer(num_nodes * TREE_NODE_BYTES)
    _lib.pos_merkle_levels(flat_leaves, n, buf)
    raw = buf.raw

    height = _tree_height(n)
    if height == 0: return [[raw[:TREE_NODE_BYTES]]]
    levels = []
    offset, size = 0, (1 << height) >> 1
    while size >= 1:
        level = [raw[offset + i * TREE_NODE_BYTES: offset + (i + 1) * TREE_NODE_BYTES] for i in range(size)]
        offset += size * TREE_NODE_BYTES
        levels.append(level)
        size >>= 1
    return levels

def merkle_root(levels: list[list[bytes]]) -> bytes:
    return levels[-1][0]

def merkle_path(labels: list[bytes], levels: list[list[bytes]], index: int) -> list[bytes]:
    n, height = len(labels), _tree_height(len(labels))
    if height == 0: return []
    path = []
    sib = index ^ 1
    path.append(labels[sib] if sib < n else ZERO_LABEL)
    index //= 2
    for level in levels[:-1]:
        path.append(level[index ^ 1])
        index //= 2
    return path

def verify_merkle_path(root: bytes, leaf: bytes, index: int, path: list[bytes], n: int) -> bool:
    height = _tree_height(n)
    if len(path) != height: return False
    if len(root) != TREE_NODE_BYTES: return False
    if len(leaf) != LABEL_BYTES: return False
    cur = leaf
    for i, sibling in enumerate(path):
        expected = LABEL_BYTES if i == 0 else TREE_NODE_BYTES
        if len(sibling) != expected: return False
        cur = _h_tree(sibling, cur) if index & 1 else _h_tree(cur, sibling)
        index >>= 1
    return cur == root

def derive_indices(seed: bytes, count: int, modulus: int) -> list[int]:
    if count <= 0 or modulus <= 0: return []
    arr = (ctypes.c_int * count)()
    _lib.pos_derive_indices(seed, len(seed), count, modulus, arr)
    return list(arr)

def derive_audit_indices(audit_seed: bytes, n: int) -> list[int]:
    return derive_indices(_h(b"audit", audit_seed), K_AUDIT, n)

def derive_challenge_indices(challenge_seed: bytes, n: int) -> list[int]:
    return derive_indices(_h(b"chal", challenge_seed), K_CHALLENGE, n)

def verify_pow(challenge: bytes, expiry: int, nonce: bytes, counter: int) -> bool:
    _check_len("pow_challenge", challenge, POW_CHALLENGE_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    return bool(_lib.pos_verify_pow(challenge, expiry, nonce, counter, POW_BITS))

def find_pow_solution(challenge: bytes, expiry: int, nonce: bytes) -> int:
    _check_len("pow_challenge", challenge, POW_CHALLENGE_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    return int(_lib.pos_find_pow_solution(challenge, expiry, nonce, POW_BITS))

def sign_pow_challenge(server_key: bytes, challenge: bytes, expiry: int) -> bytes:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("pow_challenge", challenge, POW_CHALLENGE_BYTES)
    out = ctypes.create_string_buffer(LABEL_BYTES)
    _lib.pos_sign_pow_challenge(server_key, challenge, expiry, out)
    return out.raw

def verify_pow_challenge(server_key: bytes, challenge: bytes, expiry: int, sig: bytes) -> bool:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("pow_challenge", challenge, POW_CHALLENGE_BYTES)
    _check_len("pow_sig", sig, LABEL_BYTES)
    return bool(_lib.pos_verify_pow_challenge(server_key, challenge, expiry, sig))

def derive_seed(server_key: bytes, nonce: bytes, counter: int) -> bytes:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    out = ctypes.create_string_buffer(LABEL_BYTES)
    _lib.pos_derive_seed(server_key, nonce, counter, out)
    return out.raw

def sign_epoch(server_key: bytes, epoch: int, nonce: bytes, counter: int) -> bytes:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    out = ctypes.create_string_buffer(LABEL_BYTES)
    _lib.pos_sign_epoch(server_key, epoch, nonce, counter, out)
    return out.raw

def verify_epoch_sig(server_key: bytes, epoch: int, nonce: bytes, counter: int, sig: bytes) -> bool:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    _check_len("epoch_sig", sig, LABEL_BYTES)
    return bool(_lib.pos_verify_epoch_sig(server_key, epoch, nonce, counter, sig))

def derive_audit_seed(server_key: bytes, nonce: bytes, counter: int, root: bytes) -> bytes:
    _check_len("server_key", server_key, LABEL_BYTES)
    _check_len("nonce", nonce, LABEL_BYTES)
    _check_len("root", root, TREE_NODE_BYTES)
    msg = b"audit-seed" + nonce + counter.to_bytes(8, "big") + root
    return _hmac.new(server_key, msg, "sha256").digest()

def augment_key(server_key: bytes, key_id: int) -> bytes:
    _check_len("server_key", server_key, LABEL_BYTES)
    if not (0 <= key_id < 256):
        raise ValueError("key_id must fit in a byte (0-255)")
    return _hmac.new(server_key, b"key-id" + bytes([key_id]), "sha256").digest()

def build_audit_response(seed: bytes, labels: list[bytes], levels: list[list[bytes]], v: int) -> dict:
    entry = {"v": v, "label": labels[v].hex(), "path": [s.hex() for s in merkle_path(labels, levels, v)]}
    if v != 0:
        lr = long_range_parent(seed, v)
        entry["lin_label"] = labels[v-1].hex()
        entry["lin_path"] = [s.hex() for s in merkle_path(labels, levels, v-1)]
        entry["lr_label"] = labels[lr].hex()
        entry["lr_path"] = [s.hex() for s in merkle_path(labels, levels, lr)]
    return entry

def build_audit_responses(seed: bytes, labels: list[bytes], levels: list[list[bytes]], indices: list[int]) -> list[dict]:
    return [build_audit_response(seed, labels, levels, v) for v in indices]

def verify_audit_responses(seed: bytes, root: bytes, n: int, indices: list[int], responses: list[dict]) -> bool:
    if len(responses) != len(indices): return False
    for v, entry in zip(indices, responses):
        try:
            if entry["v"] != v: return False
            label_v = bytes.fromhex(entry["label"])
            path_v = [bytes.fromhex(s) for s in entry["path"]]
        except (KeyError, ValueError, TypeError): return False
        if len(label_v) != LABEL_BYTES: return False
        if not verify_merkle_path(root, label_v, v, path_v, n): return False

        if v == 0:
            if compute_label(seed, 0, ZERO_LABEL, ZERO_LABEL) != label_v: return False
            continue

        try:
            lin_label, lr_label = bytes.fromhex(entry["lin_label"]), bytes.fromhex(entry["lr_label"])
            lin_path, lr_path = [bytes.fromhex(s) for s in entry["lin_path"]], [bytes.fromhex(s) for s in entry["lr_path"]]
        except (KeyError, ValueError, TypeError): return False
        if len(lin_label) != LABEL_BYTES or len(lr_label) != LABEL_BYTES: return False
        lr = long_range_parent(seed, v)
        if not verify_merkle_path(root, lin_label, v-1, lin_path, n): return False
        if not verify_merkle_path(root, lr_label, lr, lr_path, n): return False
        if compute_label(seed, v, lin_label, lr_label) != label_v: return False
    return True

def build_challenge_responses(labels: list[bytes], levels: list[list[bytes]], indices: list[int]) -> list[dict]:
    return [{"label": labels[v].hex(), "path": [s.hex() for s in merkle_path(labels, levels, v)]} for v in indices]

def verify_challenge_responses(root: bytes, n: int, indices: list[int], responses: list[dict]) -> bool:
    if len(responses) != len(indices): return False
    for v, entry in zip(indices, responses):
        try:
            label, path = bytes.fromhex(entry["label"]), [bytes.fromhex(s) for s in entry["path"]]
        except (KeyError, ValueError, TypeError): return False
        if len(label) != LABEL_BYTES: return False
        if not verify_merkle_path(root, label, v, path, n): return False
    return True
