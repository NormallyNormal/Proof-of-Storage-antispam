import argparse
import hmac
import secrets
import threading
import time
from typing import Annotated

import uvicorn
from dataclasses import dataclass, field
from fastapi import FastAPI, Header, HTTPException
from pydantic import BaseModel, Field, StringConstraints

import protocol

# hex string max lengths for payloads (2 chars per byte)
HEX_NONCE_MAX = protocol.LABEL_BYTES * 2
HEX_LABEL_MAX = protocol.LABEL_BYTES * 2
HEX_TREE_NODE_MAX = protocol.TREE_NODE_BYTES * 2
HEX_POW_CHAL_MAX = protocol.POW_CHALLENGE_BYTES * 2
HEX_SESSION_TOKEN_MAX = 32 * 2

UINT64_LT = 2**64

# max merkle-path length for the configured number of labels
# list has exactly tree_height(n) entries.
MAX_PATH_LEN = protocol._tree_height(protocol.DEFAULT_NUM_LABELS)

HexHash = Annotated[str, StringConstraints(max_length=HEX_LABEL_MAX)]

# defaults
DEFAULT_SESSION_INACTIVITY_TTL_DAYS = protocol.SESSION_INACTIVITY_TTL_DAYS
CLEANUP_INTERVAL_SECONDS = 60

# session data for tracking clients
@dataclass
class Session:
    seed: bytes
    root: bytes
    n: int
    session_token: bytes
    last_activity: float

# maximum number of keys retained in the keyring
MAX_KEYRING_SIZE = 4

class ServerState:
    def __init__(self, session_inactivity_ttl_days: int):
        self.keyring: list[tuple[int, bytes]] = [(0, secrets.token_bytes(32))]
        self.next_key_id: int = 1
        self.lock = threading.Lock()
        self.sessions: dict[str, Session] = {}
        self.pending_challenges: dict[str, bytes] = {}
        self.consumed: set[tuple[bytes, int]] = set()
        self.session_inactivity_ttl_seconds = session_inactivity_ttl_days * 86400

    def current(self) -> tuple[int, bytes]:
        return self.keyring[0]

    def rotate_key(self) -> int:
        with self.lock:
            new_kid = self.next_key_id % 256
            existing_ids = {kid for kid, _ in self.keyring}
            while new_kid in existing_ids:
                self.next_key_id += 1
                new_kid = self.next_key_id % 256
            self.next_key_id += 1
            self.keyring.insert(0, (new_kid, secrets.token_bytes(32)))
            if len(self.keyring) > MAX_KEYRING_SIZE:
                self.keyring.pop()
            return new_kid

state = ServerState(session_inactivity_ttl_days=DEFAULT_SESSION_INACTIVITY_TTL_DAYS)
app = FastAPI(title="Proof-of-Storage Server")

# API
class PowChallengeResponse(BaseModel):
    challenge_hex: str
    expiry: int
    sig_hex: str

class SeedRequest(BaseModel):
    pow_challenge_hex: str = Field(..., max_length=HEX_POW_CHAL_MAX)
    pow_expiry: int = Field(..., ge=0, lt=UINT64_LT)
    pow_sig_hex: str = Field(..., max_length=HEX_LABEL_MAX)
    nonce_hex: str = Field(..., max_length=HEX_NONCE_MAX)
    counter: int = Field(..., ge=0, lt=UINT64_LT)

class SeedResponse(BaseModel):
    seed_hex: str
    num_labels: int
    epoch: int
    epoch_sig_hex: str

class PrecommitRequest(BaseModel):
    nonce_hex: str = Field(..., max_length=HEX_NONCE_MAX)
    counter: int = Field(..., ge=0, lt=UINT64_LT)
    epoch: int = Field(..., ge=0, lt=UINT64_LT)
    epoch_sig_hex: str = Field(..., max_length=HEX_LABEL_MAX)
    root_hex: str = Field(..., max_length=HEX_TREE_NODE_MAX)

class PrecommitResponse(BaseModel):
    audit_seed_hex: str

class AuditEntry(BaseModel):
    v: int = Field(..., ge=0)
    label: HexHash
    path: list[HexHash] = Field(..., max_length=MAX_PATH_LEN)
    # Optional for v == 0 (no linear or long-range parent at the source vertex).
    lin_label: HexHash | None = None
    lin_path: list[HexHash] | None = Field(default=None, max_length=MAX_PATH_LEN)
    lr_label: HexHash | None = None
    lr_path: list[HexHash] | None = Field(default=None, max_length=MAX_PATH_LEN)

class ChallengeEntry(BaseModel):
    label: HexHash
    path: list[HexHash] = Field(..., max_length=MAX_PATH_LEN)

class CommitRequest(BaseModel):
    nonce_hex: str = Field(..., max_length=HEX_NONCE_MAX)
    counter: int = Field(..., ge=0, lt=UINT64_LT)
    epoch: int = Field(..., ge=0, lt=UINT64_LT)
    epoch_sig_hex: str = Field(..., max_length=HEX_LABEL_MAX)
    root_hex: str = Field(..., max_length=HEX_TREE_NODE_MAX)
    audit_responses: list[AuditEntry] = Field(..., max_length=protocol.K_AUDIT)

class CommitResponse(BaseModel):
    session_id: str
    session_token_hex: str

class ChallengeResponse(BaseModel):
    challenge_seed_hex: str

class RespondRequest(BaseModel):
    responses: list[ChallengeEntry] = Field(..., max_length=protocol.K_CHALLENGE)

class RespondResponse(BaseModel):
    ok: bool

# helpers
def _parse_hex_fixed(value: str, expected_bytes: int, field_name: str) -> bytes:
    try:
        out = bytes.fromhex(value)
    except ValueError:
        raise HTTPException(400, f"Invalid hex in {field_name}")
    if len(out) != expected_bytes:
        raise HTTPException(400, f"{field_name} must be {expected_bytes} bytes")
    return out

def _verify_against_keyring(verify_fn) -> tuple[int, bytes] | None:
    with state.lock:
        keys = list(state.keyring)
    for kid, key in keys:
        aug = protocol.augment_key(key, kid)
        if verify_fn(aug):
            return (kid, aug)
    return None

def _current_augmented() -> tuple[int, bytes]:
    with state.lock:
        kid, key = state.current()
    return kid, protocol.augment_key(key, kid)

def _augmented_for_kid(kid: int) -> bytes | None:
    with state.lock:
        for k, key in state.keyring:
            if k == kid:
                return protocol.augment_key(key, kid)
    return None

def _authenticate_session(session_id: str, token_hex: str | None) -> Session:
    if token_hex is None:
        raise HTTPException(401, "Missing session token")
    try:
        token = bytes.fromhex(token_hex)
    except ValueError:
        raise HTTPException(400, "Invalid session token hex")
    sess = state.sessions.get(session_id)
    if not sess:
        raise HTTPException(404, "Unknown session")
    if not hmac.compare_digest(token, sess.session_token):
        raise HTTPException(403, "Invalid session token")
    return sess

def _cleanup_loop():
    while True:
        time.sleep(CLEANUP_INTERVAL_SECONDS)
        now = time.time()
        with state.lock:
            cutoff = state.session_inactivity_ttl_seconds
            for sid in list(state.sessions):
                if now - state.sessions[sid].last_activity > cutoff:
                    del state.sessions[sid]
                    state.pending_challenges.pop(sid, None)

# api endpoints
@app.post("/pow-challenge", response_model=PowChallengeResponse)
def pow_challenge_endpoint():
    # NOTE: unauthenticated and unmetered. a production deployment should put a per-IP rate limit
    challenge = secrets.token_bytes(protocol.POW_CHALLENGE_BYTES)
    expiry = int(time.time()) + protocol.POW_CHALLENGE_TTL_SECONDS
    _, aug = _current_augmented()
    sig = protocol.sign_pow_challenge(aug, challenge, expiry)
    return PowChallengeResponse(
        challenge_hex=challenge.hex(),
        expiry=expiry,
        sig_hex=sig.hex(),
    )

@app.post("/seed", response_model=SeedResponse)
def seed_endpoint(req: SeedRequest):
    pow_challenge = _parse_hex_fixed(req.pow_challenge_hex, protocol.POW_CHALLENGE_BYTES, "pow_challenge")
    pow_sig = _parse_hex_fixed(req.pow_sig_hex, protocol.LABEL_BYTES, "pow_sig")
    nonce = _parse_hex_fixed(req.nonce_hex, protocol.LABEL_BYTES, "nonce")
    
    match = _verify_against_keyring(
        lambda aug: protocol.verify_pow_challenge(aug, pow_challenge, req.pow_expiry, pow_sig)
    )
    if match is None:
        raise HTTPException(403, "Invalid PoW challenge signature")
    if int(time.time()) > req.pow_expiry:
        raise HTTPException(403, "PoW challenge expired")
    if not protocol.verify_pow(pow_challenge, req.pow_expiry, nonce, req.counter):
        raise HTTPException(400, "Invalid Proof-of-Work")

    # one labeling backs at most one session
    with state.lock:
        if (nonce, req.counter) in state.consumed:
            raise HTTPException(409, "This (nonce, counter) has already been used to register a session")

    _, aug_current = _current_augmented()
    seed = protocol.derive_seed(aug_current, nonce, req.counter)
    epoch = int(time.time())
    sig = protocol.sign_epoch(aug_current, epoch, nonce, req.counter)

    return SeedResponse(
        seed_hex=seed.hex(),
        num_labels=protocol.DEFAULT_NUM_LABELS,
        epoch=epoch,
        epoch_sig_hex=sig.hex(),
    )

def _authenticate_registration(
    nonce_hex: str, counter: int, epoch: int, epoch_sig_hex: str,
) -> tuple[bytes, bytes]:
    nonce = _parse_hex_fixed(nonce_hex, protocol.LABEL_BYTES, "nonce")
    sig = _parse_hex_fixed(epoch_sig_hex, protocol.LABEL_BYTES, "epoch_sig")

    match = _verify_against_keyring(
        lambda aug: protocol.verify_epoch_sig(aug, epoch, nonce, counter, sig)
    )
    if match is None:
        raise HTTPException(403, "Invalid epoch signature")
    _, aug = match

    delta = int(time.time()) - epoch
    if delta < -60 or delta > protocol.EPOCH_TTL_SECONDS:
        raise HTTPException(403, "Epoch out of bounds")
    return nonce, aug

@app.post("/precommit", response_model=PrecommitResponse)
def precommit_endpoint(req: PrecommitRequest):
    nonce, aug = _authenticate_registration(
        req.nonce_hex, req.counter, req.epoch, req.epoch_sig_hex,
    )
    root = _parse_hex_fixed(req.root_hex, protocol.TREE_NODE_BYTES, "root")

    with state.lock:
        if (nonce, req.counter) in state.consumed:
            raise HTTPException(409, "This (nonce, counter) has already been used to register a session")

    audit_seed = protocol.derive_audit_seed(aug, nonce, req.counter, root)
    return PrecommitResponse(audit_seed_hex=audit_seed.hex())

@app.post("/commit", response_model=CommitResponse)
def commit_endpoint(req: CommitRequest):
    nonce, aug = _authenticate_registration(
        req.nonce_hex, req.counter, req.epoch, req.epoch_sig_hex,
    )
    root = _parse_hex_fixed(req.root_hex, protocol.TREE_NODE_BYTES, "root")

    key = (nonce, req.counter)
    with state.lock:
        if key in state.consumed:
            raise HTTPException(409, "This (nonce, counter) has already been used to register a session")

    seed = protocol.derive_seed(aug, nonce, req.counter)
    audit_seed = protocol.derive_audit_seed(aug, nonce, req.counter, root)
    indices = protocol.derive_audit_indices(audit_seed, protocol.DEFAULT_NUM_LABELS)

    audit_dicts = [r.model_dump() for r in req.audit_responses]
    if not protocol.verify_audit_responses(seed, root, protocol.DEFAULT_NUM_LABELS, indices, audit_dicts):
        raise HTTPException(403, "Audit failed")

    session_id = secrets.token_hex(16)
    session_token = secrets.token_bytes(32)
    with state.lock:
        if key in state.consumed:
            raise HTTPException(409, "This (nonce, counter) has already been used to register a session")
        state.consumed.add(key)
        state.sessions[session_id] = Session(
            seed=seed,
            root=root,
            n=protocol.DEFAULT_NUM_LABELS,
            session_token=session_token,
            last_activity=time.time(),
        )

    return CommitResponse(session_id=session_id, session_token_hex=session_token.hex())

@app.post("/challenge/{session_id}", response_model=ChallengeResponse)
def challenge_endpoint(session_id: str, x_session_token: str | None = Header(default=None)):
    with state.lock:
        sess = _authenticate_session(session_id, x_session_token)
        challenge_seed = secrets.token_bytes(32)
        state.pending_challenges[session_id] = challenge_seed
        sess.last_activity = time.time()
    return ChallengeResponse(challenge_seed_hex=challenge_seed.hex())

@app.post("/respond/{session_id}", response_model=RespondResponse)
def respond_endpoint(session_id: str, req: RespondRequest, x_session_token: str | None = Header(default=None)):
    with state.lock:
        sess = _authenticate_session(session_id, x_session_token)
        challenge_seed = state.pending_challenges.pop(session_id, None)
        if challenge_seed is not None:
            sess.last_activity = time.time()

    if not challenge_seed:
        raise HTTPException(404, "No pending challenge")

    indices = protocol.derive_challenge_indices(challenge_seed, sess.n)
    challenge_dicts = [r.model_dump() for r in req.responses]
    ok = protocol.verify_challenge_responses(sess.root, sess.n, indices, challenge_dicts)
    return RespondResponse(ok=ok)

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--session-inactivity-ttl-days", type=int,
        default=DEFAULT_SESSION_INACTIVITY_TTL_DAYS,
        help="Sessions with no activity for this many days are evicted (default: %(default)s)",
    )
    args = parser.parse_args()

    state.session_inactivity_ttl_seconds = args.session_inactivity_ttl_days * 86400
    threading.Thread(target=_cleanup_loop, daemon=True).start()
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
