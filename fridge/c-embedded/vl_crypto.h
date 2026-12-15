/*
 * VelvetLock Protocol v1 (VL1) - Zero-Malloc Embedded C99 Cryptographic Core
 *
 * Pure ISO C99, zero external crypto libraries, zero dynamic heap allocation.
 * Designed for embedded Smart Fridge / IoT / RTOS display controllers.
 */
#ifndef VL_CRYPTO_H
#define VL_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

#define VL_KEY_LEN       32
#define VL_NONCE_LEN     12
#define VL_TAG_LEN       16
#define VL_HEADER_LEN    40
#define VL_MAX_SKIP      64
#define VL_SAFETY_NUM_SZ 72 /* 12 * 5 digits + 11 spaces + NUL */

#define VL_FLAG_X3DH_INIT 0x01
#define VL_FLAG_CHAFF     0x02

#define VL_ONION_FORWARD  0x01
#define VL_ONION_DELIVER  0x02

/* Canonical 32-entry VL1 safety emoji table (UTF-8) */
extern const char * const VL_EMOJI_TABLE[32];

/* Memory safety & constant-time helpers */
void vl_memzero(void *ptr, size_t len);
int  vl_ct_eq(const uint8_t *a, const uint8_t *b, size_t len);

/* CSPRNG (/dev/urandom) */
int vl_random_bytes(uint8_t *out, size_t len);

/* Hex encoding / decoding */
void vl_hex_encode(char *out_hex, const uint8_t *in, size_t len);
int  vl_hex_decode(uint8_t *out, size_t out_cap, const char *hex, size_t *out_len);

/* SHA-256 (FIPS 180-4) */
typedef struct {
    uint32_t state[8];
    uint64_t total_len;
    uint8_t  buf[64];
    size_t   buf_used;
} vl_sha256_ctx_t;

void vl_sha256_init(vl_sha256_ctx_t *ctx);
void vl_sha256_update(vl_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void vl_sha256_final(vl_sha256_ctx_t *ctx, uint8_t out[32]);
void vl_sha256(uint8_t out[32], const uint8_t *data, size_t len);

/* Streaming HMAC-SHA256 (RFC 2104) */
typedef struct {
    vl_sha256_ctx_t inner;
    vl_sha256_ctx_t outer;
} vl_hmac_ctx_t;

void vl_hmac_init(vl_hmac_ctx_t *ctx, const uint8_t *key, size_t key_len);
void vl_hmac_update(vl_hmac_ctx_t *ctx, const uint8_t *data, size_t len);
void vl_hmac_final(vl_hmac_ctx_t *ctx, uint8_t out[32]);
void vl_hmac_sha256(uint8_t out[32], const uint8_t *key, size_t key_len,
                    const uint8_t *data, size_t data_len);

/* HKDF-SHA256 (RFC 5869) */
void vl_hkdf_extract(uint8_t prk[32], const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len);
int  vl_hkdf_expand(uint8_t *okm, size_t okm_len, const uint8_t prk[32],
                    const uint8_t *info, size_t info_len);
int  vl_hkdf_sha256(uint8_t *okm, size_t okm_len,
                    const uint8_t *salt, size_t salt_len,
                    const uint8_t *ikm, size_t ikm_len,
                    const uint8_t *info, size_t info_len);

/* PBKDF2-HMAC-SHA256 (RFC 2898) */
int vl_pbkdf2_hmac_sha256(uint8_t *dk, size_t dk_len,
                          const uint8_t *password, size_t password_len,
                          const uint8_t *salt, size_t salt_len,
                          uint32_t iterations);

/* X25519 (RFC 7748, TweetNaCl 16-limb constant-time ladder) */
int vl_x25519_scalarmult(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32]);
int vl_x25519_base(uint8_t pub[32], const uint8_t priv[32]);
int vl_x25519_keygen(uint8_t priv[32], uint8_t pub[32]);

/* ChaCha20-Poly1305 AEAD (RFC 8439 IETF) - supports in-place out == in */
int vl_aead_encrypt(uint8_t *ct_and_tag, const uint8_t *pt, size_t pt_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t key[32], const uint8_t nonce[12]);
int vl_aead_decrypt(uint8_t *pt, const uint8_t *ct_and_tag, size_t ct_and_tag_len,
                    const uint8_t *aad, size_t aad_len,
                    const uint8_t key[32], const uint8_t nonce[12]);

/* VL1 Fixed-Bucket Traffic Padding */
size_t vl_padded_len(size_t plain_len);
int    vl_pad(uint8_t *out, size_t out_cap, const uint8_t *in, size_t in_len,
              int deterministic, size_t *out_len);
int    vl_unpad(const uint8_t *in, size_t in_len, const uint8_t **out_ptr, size_t *out_len);

/* VL1 Identity, Blinded Mailbox & Safety Numbers */
void vl_mailbox_id(uint8_t out[32], const uint8_t ik_pub[32]);
int  vl_safety_number(char out_num[VL_SAFETY_NUM_SZ], uint8_t out_emoji_idx[8],
                      const uint8_t ik_a[32], const uint8_t ik_b[32]);

/* VL1 Double Ratchet (zero-malloc fixed ring buffer of VL_MAX_SKIP keys) */
typedef struct {
    uint8_t  dh_pub[32];
    uint32_t n;
    uint8_t  mk[32];
    uint8_t  used;
} vl_skipped_key_t;

typedef struct {
    uint8_t          rk[32];
    uint8_t          dhs_priv[32];
    uint8_t          dhs_pub[32];
    uint8_t          dhr[32];
    uint8_t          cks[32];
    uint8_t          ckr[32];
    uint32_t         ns;
    uint32_t         nr;
    uint32_t         pn;
    uint8_t          has_dhr;
    uint8_t          has_cks;
    uint8_t          has_ckr;
    vl_skipped_key_t skipped[VL_MAX_SKIP];
    uint32_t         skip_write_idx;
} vl_ratchet_t;

int  vl_x3dh_rk0(uint8_t rk0[32],
                 const uint8_t ik_priv[32], const uint8_t ek_or_spk_priv[32],
                 const uint8_t peer_ik_pub[32], const uint8_t peer_spk_or_ek_pub[32],
                 const uint8_t *psk32, int is_initiator);

int  vl_ratchet_init_initiator(vl_ratchet_t *st,
                               const uint8_t ik_priv[32], const uint8_t *ek_priv_opt,
                               const uint8_t peer_ik_pub[32], const uint8_t peer_spk_pub[32],
                               const uint8_t *psk32);

int  vl_ratchet_init_responder(vl_ratchet_t *st,
                               const uint8_t ik_priv[32], const uint8_t spk_priv[32],
                               const uint8_t peer_ik_pub[32], const uint8_t peer_ek_pub[32],
                               const uint8_t *psk32);

int  vl_ratchet_encrypt(vl_ratchet_t *st,
                        const uint8_t *pt, size_t pt_len,
                        uint8_t *out, size_t out_cap, size_t *out_len,
                        int deterministic_pad);

int  vl_ratchet_decrypt_ex(vl_ratchet_t *st,
                           const uint8_t *msg, size_t msg_len,
                           uint8_t *out, size_t out_cap, size_t *out_len,
                           const uint8_t *forced_next_dhs_priv);

int  vl_ratchet_decrypt(vl_ratchet_t *st,
                        const uint8_t *msg, size_t msg_len,
                        uint8_t *out, size_t out_cap, size_t *out_len);

void vl_ratchet_wipe(vl_ratchet_t *st);

/* VL1 Sealed Sender (VL1S) */
int vl_seal_ex(uint8_t *out, size_t out_cap, size_t *out_len,
               const uint8_t recipient_ik_pub[32],
               const uint8_t sender_ik_pub[32],
               uint8_t flags,
               const uint8_t *inner_msg, size_t inner_len,
               const uint8_t *forced_eph_priv,
               int deterministic_pad);

int vl_seal(uint8_t *out, size_t out_cap, size_t *out_len,
            const uint8_t recipient_ik_pub[32],
            const uint8_t sender_ik_pub[32],
            uint8_t flags,
            const uint8_t *inner_msg, size_t inner_len);

int vl_unseal(uint8_t *out, size_t out_cap, size_t *out_len,
              uint8_t *out_flags, uint8_t out_sender_ik_pub[32],
              const uint8_t recipient_ik_priv[32], const uint8_t recipient_ik_pub[32],
              const uint8_t *blob, size_t blob_len);

/* VL1 Multi-Hop Onion Routing (VL1O) */
int vl_onion_wrap_deliver_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                             const uint8_t relay_pub[32],
                             const uint8_t dest_mailbox[32],
                             const uint8_t *inner_vl1s, size_t inner_vl1s_len,
                             const uint8_t *forced_eph_priv);

int vl_onion_wrap_deliver(uint8_t *out, size_t out_cap, size_t *out_len,
                          const uint8_t relay_pub[32],
                          const uint8_t dest_mailbox[32],
                          const uint8_t *inner_vl1s, size_t inner_vl1s_len);

int vl_onion_wrap_forward_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                             const uint8_t relay_pub[32],
                             const char *next_addr, uint8_t next_addr_len,
                             const uint8_t *inner_vl1o, size_t inner_vl1o_len,
                             const uint8_t *forced_eph_priv);

int vl_onion_unwrap(uint8_t *out, size_t out_cap, size_t *out_len,
                    uint8_t *out_mode, uint8_t out_dest_mailbox[32],
                    char out_next_addr[256],
                    const uint8_t relay_priv[32], const uint8_t relay_pub[32],
                    const uint8_t *blob, size_t blob_len);

/* VL1 Encrypted Local Vault (VL1V) */
int vl_vault_encrypt_ex(uint8_t *out, size_t out_cap, size_t *out_len,
                        const uint8_t *password, size_t password_len,
                        const uint8_t salt[16], uint32_t iterations,
                        const uint8_t nonce[12],
                        const uint8_t *pt, size_t pt_len);

int vl_vault_encrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                     const uint8_t *password, size_t password_len,
                     uint32_t iterations,
                     const uint8_t *pt, size_t pt_len);

int vl_vault_decrypt(uint8_t *out, size_t out_cap, size_t *out_len,
                     const uint8_t *password, size_t password_len,
                     const uint8_t *blob, size_t blob_len);

#endif /* VL_CRYPTO_H */
