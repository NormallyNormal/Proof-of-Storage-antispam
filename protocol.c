/*  Proof-of-Storage protocol primitives
 *  GCC Build: gcc -O3 -march=native -shared -fPIC -o libprotocol.so protocol.c -lcrypto
 */
#include "protocol.h"
#include <string.h>
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>

/* OpenSSL 3.x deprecation warnings */
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

#define LB POS_LABEL_BYTES

static const uint8_t ZERO[LB] = {0};


// helpers
static inline void enc64(uint8_t out[8], uint64_t v) {
    for (int i = 7; i >= 0; i--) { out[i] = (uint8_t)(v & 0xff); v >>= 8; }
}

static inline uint64_t dec64(const uint8_t b[8]) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | b[i];
    return v;
}

static void sha256v(uint8_t out[LB], int nparts,
                    const void *const *p, const size_t *l) {
    SHA256_CTX ctx;
    SHA256_Init(&ctx);
    for (int i = 0; i < nparts; i++)
        SHA256_Update(&ctx, p[i], l[i]);
    SHA256_Final(out, &ctx);
}

void pos_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    SHA256(data, len, out);
}

static inline void h2(uint8_t out[LB],
                       const void *a, size_t al,
                       const void *b, size_t bl) {
    const void *p[] = {a, b};
    size_t l[] = {al, bl};
    sha256v(out, 2, p, l);
}

static inline void h2_tree(uint8_t out[POS_TREE_NODE_BYTES],
                           const void *a, size_t al,
                           const void *b, size_t bl) {
    const void *p[] = {a, b};
    size_t l[] = {al, bl};
    uint8_t full[32];
    sha256v(full, 2, p, l);
    memcpy(out, full, POS_TREE_NODE_BYTES);
}

// DRSample Graph

int pos_long_range_parent(const uint8_t seed[32], int v) {
    if (v <= 1) return 0;
    uint8_t vb[8];
    enc64(vb, (uint64_t)v);

    // i bucket
    const void *pi[] = {seed, "\x00""drs-i", vb};
    size_t li[] = {LB, 6, 8};
    uint8_t hi[LB];
    sha256v(hi, 3, pi, li);

    int log_v = 0;
    { int tmp = v; while (tmp >>= 1) log_v++; }
    uint64_t raw_i = dec64(hi);
    int i = (int)(raw_i % (uint64_t)log_v) + 1;

    // delta
    const void *pd[] = {seed, "\x01""drs-d", vb};
    size_t ld[] = {LB, 6, 8};
    uint8_t hd[LB];
    sha256v(hd, 3, pd, ld);

    uint64_t range_size = (uint64_t)1 << (i - 1);
    uint64_t delta = range_size + (dec64(hd) % range_size);
    return v - (int)delta;
}

// drsample labeling
void pos_compute_label(const uint8_t seed[32], int v,
                       const uint8_t lin[32], const uint8_t lr[32],
                       const pos_compute_params *cp, uint8_t out[32]) {
    uint8_t vb[8];
    enc64(vb, (uint64_t)v);

    const void *p[] = {seed, "label", vb, lin, lr};
    size_t l[] = {LB, 5, 8, LB, LB};
    uint8_t tmp[32];
    sha256v(tmp, 5, p, l);

    uint32_t iters = cp->hashes_per_step > 0 ? cp->hashes_per_step : 1;
    for (uint32_t i = 1; i < iters; i++) {
        uint8_t next[32];
        SHA256(tmp, 32, next);
        memcpy(tmp, next, 32);
    }
    memcpy(out, tmp, LB);
}

void pos_build_labeling(const uint8_t seed[32], int n,
                        const pos_compute_params *cp, uint8_t *out) {
    pos_compute_label(seed, 0, ZERO, ZERO, cp, out);
    for (int v = 1; v < n; v++) {
        int lr = pos_long_range_parent(seed, v);
        pos_compute_label(seed, v, out + (v - 1) * LB, out + lr * LB, cp, out + v * LB);
    }
}

//merkle Tree
int pos_tree_height(int n) {
    if (n <= 1) return 0;
    int h = 0, m = n - 1;
    while (m) { h++; m >>= 1; }
    return h;
}

size_t pos_tree_internal_nodes(int n) {
    int h = pos_tree_height(n);
    if (h == 0) return 1;
    return ((size_t)1 << h) - 1;
}

static inline const uint8_t *leaf_or_zero(const uint8_t *leaves, int n, int i) {
    return (i < n) ? leaves + (size_t)i * LB : ZERO;
}

static inline size_t lvl_off(int height, int level) {
    return (size_t)((1 << height) - (1 << (height - level)));
}

void pos_merkle_levels(const uint8_t *leaves, int n, uint8_t *tree) {
    int height = pos_tree_height(n);
    if (height == 0) {
        memcpy(tree, (n > 0) ? leaves : ZERO, POS_TREE_NODE_BYTES);
        return;
    }
    int padded = 1 << height;

    size_t off0 = 0;
    for (int i = 0; i < padded; i += 2) {
        h2_tree(tree + off0 * POS_TREE_NODE_BYTES,
                leaf_or_zero(leaves, n, i),     LB,
                leaf_or_zero(leaves, n, i + 1), LB);
        off0++;
    }

    size_t prev_start = 0;
    size_t prev_count = (size_t)(padded >> 1);
    for (int lev = 1; lev < height; lev++) {
        size_t cur_start = lvl_off(height, lev);
        size_t cur_count = prev_count >> 1;
        for (size_t j = 0; j < cur_count; j++) {
            h2_tree(tree + (cur_start + j) * POS_TREE_NODE_BYTES,
                    tree + (prev_start + 2 * j)     * POS_TREE_NODE_BYTES, POS_TREE_NODE_BYTES,
                    tree + (prev_start + 2 * j + 1) * POS_TREE_NODE_BYTES, POS_TREE_NODE_BYTES);
        }
        prev_start = cur_start;
        prev_count = cur_count;
    }
}

void pos_merkle_root(const uint8_t *tree, int n, uint8_t root[POS_TREE_NODE_BYTES]) {
    size_t total = pos_tree_internal_nodes(n);
    memcpy(root, tree + (total - 1) * POS_TREE_NODE_BYTES, POS_TREE_NODE_BYTES);
}

int pos_merkle_path(const uint8_t *labels, const uint8_t *tree,
                    int n, int index, uint8_t *path_out) {
    int height = pos_tree_height(n);
    if (height == 0) return 0;

    int sib = index ^ 1;
    memcpy(path_out, (sib < n) ? labels + (size_t)sib * LB : ZERO, LB);
    path_out += LB;
    index >>= 1;

    for (int lev = 0; lev < height - 1; lev++) {
        size_t off = lvl_off(height, lev) + (size_t)(index ^ 1);
        memcpy(path_out, tree + off * POS_TREE_NODE_BYTES, POS_TREE_NODE_BYTES);
        path_out += POS_TREE_NODE_BYTES;
        index >>= 1;
    }
    return height;
}

// idx derivation

// bound stack scratch so callers can't kill the stack
#define POS_DERIVE_INDICES_MAX 4096

void pos_derive_indices(const uint8_t *seed, size_t seed_len,
                        int count, int modulus, int *out) {
    if (count <= 0 || modulus <= 0) return;
    if (count > POS_DERIVE_INDICES_MAX) return;
    size_t need = (size_t)count * 8;
    uint8_t *buf = (uint8_t *)__builtin_alloca(need);

    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_shake256(), NULL);
    EVP_DigestUpdate(ctx, seed, seed_len);
    EVP_DigestFinalXOF(ctx, buf, need);
    EVP_MD_CTX_free(ctx);

    for (int i = 0; i < count; i++)
        out[i] = (int)(dec64(buf + (size_t)i * 8) % (uint64_t)modulus);
}

// proof of work
static void pow_digest(const uint8_t challenge[16], uint64_t expiry,
                       const uint8_t nonce[32], uint64_t counter, uint8_t out[LB]) {
    uint8_t eb[8], cb[8];
    enc64(eb, expiry);
    enc64(cb, counter);
    const void *p[] = {"pow", challenge, eb, nonce, cb};
    size_t l[] = {3, 16, 8, 32, 8};
    sha256v(out, 5, p, l);
}

static int has_leading_zeros(const uint8_t *d, int bits) {
    if (bits <= 0) return 0; //stupid 0 puzzles bad
    int full = bits / 8, rem = bits % 8;
    for (int i = 0; i < full; i++) if (d[i]) return 0;
    if (rem && (d[full] >> (8 - rem)) != 0) return 0;
    return 1;
}

int pos_verify_pow(const uint8_t challenge[16], uint64_t expiry,
                   const uint8_t nonce[32], uint64_t counter, int pow_bits) {
    uint8_t d[LB];
    pow_digest(challenge, expiry, nonce, counter, d);
    return has_leading_zeros(d, pow_bits);
}

uint64_t pos_find_pow_solution(const uint8_t challenge[16], uint64_t expiry,
                               const uint8_t nonce[32], int pow_bits) {
    uint64_t counter = 0;
    while (!pos_verify_pow(challenge, expiry, nonce, counter, pow_bits)) counter++;
    return counter;
}

// HMAC and seed derivation
void pos_sign_pow_challenge(const uint8_t key[32], const uint8_t challenge[16],
                            uint64_t expiry, uint8_t out[32]) {
    uint8_t msg[8 + 16 + 8];
    memcpy(msg, "pow-chal", 8);
    memcpy(msg + 8, challenge, 16);
    enc64(msg + 24, expiry);
    unsigned int olen = 32;
    HMAC(EVP_sha256(), key, 32, msg, sizeof(msg), out, &olen);
}

int pos_verify_pow_challenge(const uint8_t key[32], const uint8_t challenge[16],
                             uint64_t expiry, const uint8_t sig[32]) {
    uint8_t expected[LB];
    pos_sign_pow_challenge(key, challenge, expiry, expected);
    volatile int diff = 0;
    for (int i = 0; i < LB; i++) diff |= expected[i] ^ sig[i];
    return diff == 0;
}

void pos_derive_seed(const uint8_t key[32], const uint8_t nonce[32],
                     uint64_t counter, uint8_t out[32]) {
    uint8_t msg[4 + 32 + 8];
    memcpy(msg, "seed", 4);
    memcpy(msg + 4, nonce, 32);
    enc64(msg + 36, counter);
    unsigned int olen = 32;
    HMAC(EVP_sha256(), key, 32, msg, sizeof(msg), out, &olen);
}

void pos_sign_epoch(const uint8_t key[32], uint64_t epoch,
                    const uint8_t nonce[32], uint64_t counter, uint8_t out[32]) {
    uint8_t msg[5 + 8 + 32 + 8];
    memcpy(msg, "epoch", 5);
    enc64(msg + 5, epoch);
    memcpy(msg + 13, nonce, 32);
    enc64(msg + 45, counter);
    unsigned int olen = 32;
    HMAC(EVP_sha256(), key, 32, msg, sizeof(msg), out, &olen);
}

int pos_verify_epoch_sig(const uint8_t key[32], uint64_t epoch,
                         const uint8_t nonce[32], uint64_t counter,
                         const uint8_t sig[32]) {
    uint8_t expected[LB];
    pos_sign_epoch(key, epoch, nonce, counter, expected);
    volatile int diff = 0;
    for (int i = 0; i < LB; i++) diff |= expected[i] ^ sig[i];
    return diff == 0;
}
