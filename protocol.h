#ifndef PROTOCOL_H
#define PROTOCOL_H

#include <stdint.h>
#include <stddef.h>

#define POS_LABEL_BYTES 32
#define POS_TREE_NODE_BYTES 8

typedef struct {
    uint32_t hashes_per_step;
} pos_compute_params;

/* SHA-256 of a single buffer */
void pos_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* labeling */
int  pos_long_range_parent(const uint8_t seed[32], int v);
void pos_compute_label(const uint8_t seed[32], int v,
                       const uint8_t lin[32], const uint8_t lr[32],
                       const pos_compute_params *cp, uint8_t out[32]);
void pos_build_labeling(const uint8_t seed[32], int n,
                        const pos_compute_params *cp, uint8_t *labels_out);

/* merkle tree */
int    pos_tree_height(int n);
size_t pos_tree_internal_nodes(int n);
void   pos_merkle_levels(const uint8_t *leaves, int n, uint8_t *tree_out);
void   pos_merkle_root(const uint8_t *tree, int n, uint8_t root_out[POS_TREE_NODE_BYTES]);
int    pos_merkle_path(const uint8_t *labels, const uint8_t *tree,
                       int n, int index, uint8_t *path_out);

/* idx derivation (SHAKE-256) */
void pos_derive_indices(const uint8_t *seed, size_t seed_len,
                        int count, int modulus, int *indices_out);

/* proof of work (server-issued challenge) to prevent DoS */
int      pos_verify_pow(const uint8_t challenge[16], uint64_t expiry,
                        const uint8_t nonce[32], uint64_t counter, int pow_bits);
uint64_t pos_find_pow_solution(const uint8_t challenge[16], uint64_t expiry,
                               const uint8_t nonce[32], int pow_bits);

/* HMAC */
void pos_sign_pow_challenge(const uint8_t key[32], const uint8_t challenge[16],
                            uint64_t expiry, uint8_t out[32]);
int  pos_verify_pow_challenge(const uint8_t key[32], const uint8_t challenge[16],
                              uint64_t expiry, const uint8_t sig[32]);

void pos_derive_seed(const uint8_t key[32], const uint8_t nonce[32],
                     uint64_t counter, uint8_t out[32]);
void pos_sign_epoch(const uint8_t key[32], uint64_t epoch,
                    const uint8_t nonce[32], uint64_t counter, uint8_t out[32]);
int  pos_verify_epoch_sig(const uint8_t key[32], uint64_t epoch,
                          const uint8_t nonce[32], uint64_t counter,
                          const uint8_t sig[32]);

#endif
