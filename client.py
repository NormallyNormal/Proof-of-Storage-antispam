import argparse
import json
import secrets
import time
import httpx

import protocol


def meta_path(store: str) -> str:
    return store + ".meta.json"


def tree_path(store: str) -> str:
    return store + ".tree"


def store_labels(path: str, labels: list[bytes]) -> None:
    with open(path, "wb") as f:
        for label in labels:
            f.write(label)


def load_labels(path: str, n: int) -> list[bytes]:
    with open(path, "rb") as f:
        data = f.read()
    return [data[i * protocol.LABEL_BYTES : (i + 1) * protocol.LABEL_BYTES] for i in range(n)]


def save_meta(store: str, info: dict) -> None:
    with open(meta_path(store), "w") as f:
        json.dump(info, f)
    # session token is a credential keep it owner readable only
    try:
        import os
        os.chmod(meta_path(store), 0o600)
    except OSError:
        pass


def load_meta(store: str) -> dict:
    with open(meta_path(store)) as f:
        return json.load(f)


def store_tree(path: str, levels: list[list[bytes]]) -> None:
    with open(path, "wb") as f:
        for level in levels:
            for node in level:
                f.write(node)


def load_tree(path: str, n: int) -> list[list[bytes]]:
    height = protocol._tree_height(n)
    if height == 0:
        with open(path, "rb") as f:
            return [[f.read(protocol.TREE_NODE_BYTES)]]
    with open(path, "rb") as f:
        data = f.read()
    levels = []
    offset = 0
    size = (1 << height) >> 1
    while size >= 1:
        level = [
            data[offset + i * protocol.TREE_NODE_BYTES : offset + (i + 1) * protocol.TREE_NODE_BYTES]
            for i in range(size)
        ]
        offset += size * protocol.TREE_NODE_BYTES
        levels.append(level)
        size //= 2
    return levels


def _tree_node_offset(height: int, level: int, index: int) -> int:
    level_start = ((1 << height) - (1 << (height - level))) * protocol.TREE_NODE_BYTES
    return level_start + index * protocol.TREE_NODE_BYTES


def _read_at(f, offset: int, size: int) -> bytes:
    f.seek(offset)
    return f.read(size)


def build_responses_from_files(
    store_path: str, n: int, indices: list[int],
) -> list[dict]:
    height = protocol._tree_height(n)
    responses = []
    with open(store_path, "rb") as lf, open(tree_path(store_path), "rb") as tf:
        for v in indices:
            label = _read_at(lf, v * protocol.LABEL_BYTES, protocol.LABEL_BYTES)
            path: list[bytes] = []
            if height > 0:
                # leaf sibling from labels file
                sib = v ^ 1
                if sib < n:
                    path.append(_read_at(lf, sib * protocol.LABEL_BYTES, protocol.LABEL_BYTES))
                else:
                    path.append(protocol.ZERO_LABEL)
                # internal siblings from tree file
                idx = v // 2
                for lev in range(height - 1):
                    path.append(_read_at(tf, _tree_node_offset(height, lev, idx ^ 1), protocol.TREE_NODE_BYTES))
                    idx //= 2
            responses.append({
                "label": label.hex(),
                "path": [s.hex() for s in path],
            })
    return responses


def run_one_challenge(
    client: httpx.Client, session_id: str, session_token_hex: str,
    store_path: str, n: int,
    labels: list[bytes] | None = None, levels: list[list[bytes]] | None = None,
) -> None:
    auth = {"X-Session-Token": session_token_hex}
    r = client.post(f"/challenge/{session_id}", headers=auth)
    r.raise_for_status()
    challenge_seed = bytes.fromhex(r.json()["challenge_seed_hex"])
    indices = protocol.derive_challenge_indices(challenge_seed, n)

    t0 = time.perf_counter()
    if labels is not None and levels is not None:
        responses = protocol.build_challenge_responses(labels, levels, indices)
    else:
        responses = build_responses_from_files(store_path, n, indices)
    t_build = time.perf_counter() - t0

    t0 = time.perf_counter()
    r = client.post(f"/respond/{session_id}", json={"responses": responses}, headers=auth)
    r.raise_for_status()
    t_verify = time.perf_counter() - t0

    if r.json()["ok"]:
        print(f"  challenge PASS — opened {len(indices)} in {t_build*1000:.1f}ms, "
              f"server verify {t_verify*1000:.1f}ms")
    else:
        print("  challenge FAIL")


def run_register(args) -> None:
    nonce = secrets.token_bytes(32)
    with httpx.Client(base_url=args.server, timeout=600.0) as client:
        # fetch a server-bound PoW challenge so the puzzle cannot be precomputed
        r = client.post("/pow-challenge")
        r.raise_for_status()
        pc = r.json()
        pow_challenge = bytes.fromhex(pc["challenge_hex"])
        pow_expiry = pc["expiry"]
        pow_sig_hex = pc["sig_hex"]

        print(f"computing PoW (target {protocol.POW_BITS} leading zero bits)...")
        t0 = time.perf_counter()
        counter = protocol.find_pow_solution(pow_challenge, pow_expiry, nonce)
        print(f"  counter={counter} found in {time.perf_counter() - t0:.2f}s")

        r = client.post("/seed", json={
            "pow_challenge_hex": pow_challenge.hex(),
            "pow_expiry": pow_expiry,
            "pow_sig_hex": pow_sig_hex,
            "nonce_hex": nonce.hex(),
            "counter": counter,
        })
        r.raise_for_status()
        sr = r.json()
        seed = bytes.fromhex(sr["seed_hex"])
        n = sr["num_labels"]
        epoch = sr["epoch"]
        epoch_sig_hex = sr["epoch_sig_hex"]
        size_mib = n * protocol.LABEL_BYTES / 1024 / 1024
        print(f"  got seed; labeling {n} vertices ({size_mib:.2f} MiB)")

        if args.cheat:
            print("  (cheat: committing all-zero labels instead of computing labeling)")
            labels = [protocol.ZERO_LABEL] * n
        else:
            t0 = time.perf_counter()
            labels = protocol.build_labeling(seed, n)
            print(f"  labeled in {time.perf_counter() - t0:.2f}s")

        t0 = time.perf_counter()
        levels = protocol.merkle_levels(labels)
        root = protocol.merkle_root(levels)
        print(f"  merkle tree built in {time.perf_counter() - t0:.2f}s; "
              f"root={root.hex()[:16]}…")

        store_labels(args.store, labels)
        store_tree(tree_path(args.store), levels)

        t0 = time.perf_counter()
        r = client.post("/precommit", json={
            "nonce_hex": nonce.hex(),
            "counter": counter,
            "epoch": epoch,
            "epoch_sig_hex": epoch_sig_hex,
            "root_hex": root.hex(),
        })
        if r.status_code != 200:
            print(f"  precommit FAILED: {r.status_code} {r.text}")
            return
        audit_seed = bytes.fromhex(r.json()["audit_seed_hex"])
        print(f"  precommit ok in {time.perf_counter() - t0:.2f}s; "
              f"audit_seed={audit_seed.hex()[:16]}…")

        audit_indices = protocol.derive_audit_indices(audit_seed, n)
        audit_responses = protocol.build_audit_responses(seed, labels, levels, audit_indices)

        t0 = time.perf_counter()
        r = client.post("/commit", json={
            "nonce_hex": nonce.hex(),
            "counter": counter,
            "epoch": epoch,
            "epoch_sig_hex": epoch_sig_hex,
            "root_hex": root.hex(),
            "audit_responses": audit_responses,
        })
        if r.status_code != 200:
            print(f"  commit FAILED: {r.status_code} {r.text}")
            return
        commit = r.json()
        session_id = commit["session_id"]
        session_token_hex = commit["session_token_hex"]
        print(f"  audit + commit in {time.perf_counter() - t0:.2f}s; "
              f"session_id={session_id}")

        save_meta(args.store, {
            "session_id": session_id,
            "session_token_hex": session_token_hex,
            "n": n,
            "root_hex": root.hex(),
        })
        run_one_challenge(client, session_id, session_token_hex, args.store, n, labels=labels, levels=levels)


def run_challenge(args) -> None:
    info = load_meta(args.store)
    session_id = info["session_id"]
    session_token_hex = info["session_token_hex"]
    n = info["n"]
    print(f"challenging session {session_id} (n={n})")
    with httpx.Client(base_url=args.server, timeout=600.0) as client:
        run_one_challenge(client, session_id, session_token_hex, args.store, n)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--server", default="http://127.0.0.1:8000")
    parser.add_argument("--store", default="storage.bin")
    parser.add_argument("--cheat", action="store_true",
                        help="commit garbage labels and watch the audit catch it")
    parser.add_argument("--challenge", action="store_true",
                        help="run a challenge against an existing session")
    args = parser.parse_args()
    if args.challenge:
        run_challenge(args)
    else:
        run_register(args)


if __name__ == "__main__":
    main()
