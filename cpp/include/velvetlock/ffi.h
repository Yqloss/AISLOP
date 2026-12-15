#ifndef VELVETLOCK_FFI_H
#define VELVETLOCK_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(_WIN32) || defined(__CYGWIN__)
  #ifdef VELVETLOCK_EXPORTS
    #define VL_API __declspec(dllexport)
  #else
    #define VL_API
  #endif
#elif defined(__GNUC__) && __GNUC__ >= 4
  #define VL_API __attribute__((visibility("default")))
#else
  #define VL_API
#endif

#define VL_OK                    0
#define VL_ERR_INVALID_ARG      -1
#define VL_ERR_CRYPTO           -2
#define VL_ERR_BUFFER_TOO_SMALL -3
#define VL_ERR_INIT             -4

#define VL_KEY_LEN              32u
#define VL_NONCE_LEN            12u
#define VL_TAG_LEN              16u
#define VL_MAILBOX_LEN          32u
#define VL_SAFETY_NUM_MIN_CAP   72u   /* 60 digits + 11 spaces + NUL */
#define VL_SAFETY_EMOJI_MIN_CAP 128u  /* 8 UTF-8 emojis + 7 spaces + NUL */

/* Initialize cryptographic subsystem (libsodium). Safe to call multiple times. */
VL_API int vl_init(void);

/* Return static library version string (e.g., "1.0.0"). */
VL_API const char *vl_version(void);

/* Constant-time memory zeroization. */
VL_API void vl_memzero(void *ptr, size_t len);

/* Generate a fresh X25519 keypair (32-byte private key, 32-byte public key). */
VL_API int vl_keygen(uint8_t priv_out[32], uint8_t pub_out[32]);

/* Derive X25519 public key from 32-byte private scalar. */
VL_API int vl_x25519_pub_from_priv(const uint8_t priv[32], uint8_t pub_out[32]);

/* Compute X25519 shared secret; fails with VL_ERR_CRYPTO if all-zero. */
VL_API int vl_x25519_shared(const uint8_t priv[32],
                            const uint8_t pub[32],
                            uint8_t shared_out[32]);

/* Compute SHA-256 digest. */
VL_API int vl_sha256(const uint8_t *data, size_t data_len, uint8_t out[32]);

/* Compute HMAC-SHA256 tag. */
VL_API int vl_hmac_sha256(const uint8_t *key,
                          size_t key_len,
                          const uint8_t *data,
                          size_t data_len,
                          uint8_t out[32]);

/* Compute HKDF-SHA256 output keying material. Empty salt uses 32 zero bytes. */
VL_API int vl_hkdf_sha256(const uint8_t *salt,
                          size_t salt_len,
                          const uint8_t *ikm,
                          size_t ikm_len,
                          const uint8_t *info,
                          size_t info_len,
                          uint8_t *out,
                          size_t out_len);

/* Compute PBKDF2-HMAC-SHA256 derived key. */
VL_API int vl_pbkdf2_hmac_sha256(const uint8_t *password,
                                 size_t password_len,
                                 const uint8_t *salt,
                                 size_t salt_len,
                                 uint32_t iterations,
                                 uint8_t *out,
                                 size_t out_len);

/*
 * ChaCha20-Poly1305 IETF encrypt.
 * On entry *out_len is the capacity of out; on exit *out_len is bytes written
 * (or required bytes if VL_ERR_BUFFER_TOO_SMALL is returned).
 */
VL_API int vl_aead_encrypt(const uint8_t key[32],
                           const uint8_t nonce[12],
                           const uint8_t *aad,
                           size_t aad_len,
                           const uint8_t *pt,
                           size_t pt_len,
                           uint8_t *out,
                           size_t *out_len);

/*
 * ChaCha20-Poly1305 IETF decrypt.
 * Returns VL_ERR_CRYPTO on authentication failure.
 */
VL_API int vl_aead_decrypt(const uint8_t key[32],
                           const uint8_t nonce[12],
                           const uint8_t *aad,
                           size_t aad_len,
                           const uint8_t *ct,
                           size_t ct_len,
                           uint8_t *out,
                           size_t *out_len);

/* Derive 32-byte blinded mailbox ID from 32-byte identity public key. */
VL_API int vl_mailbox_id(const uint8_t ik_pub[32], uint8_t mailbox_out[32]);

/*
 * Compute canonical 60-digit space-separated safety number string (NUL-terminated).
 * out_cap must be >= VL_SAFETY_NUM_MIN_CAP (72).
 */
VL_API int vl_safety_number(const uint8_t ik_a[32],
                            const uint8_t ik_b[32],
                            char *out_buf,
                            size_t out_cap);

/*
 * Compute space-separated 8-emoji visual SAS string (UTF-8, NUL-terminated).
 */
VL_API int vl_safety_emojis(const uint8_t ik_a[32],
                            const uint8_t ik_b[32],
                            char *out_buf,
                            size_t out_cap);

/*
 * Seal an inner ratchet message (or chaff) into a VL1S outer envelope.
 * If out == NULL or *out_len is too small, writes required size to *out_len
 * and returns VL_ERR_BUFFER_TOO_SMALL.
 */
VL_API int vl_seal_envelope(const uint8_t recipient_ik_pub[32],
                            const uint8_t sender_ik_pub[32],
                            uint8_t flags,
                            const uint8_t *ratchet_msg,
                            size_t ratchet_msg_len,
                            uint8_t *out,
                            size_t *out_len);

/*
 * Unseal a VL1S envelope with recipient's identity private key.
 * Writes version, flags, 32-byte sender_ik_pub, and inner payload.
 */
VL_API int vl_unseal_envelope(const uint8_t recipient_ik_priv[32],
                              const uint8_t *sealed_blob,
                              size_t sealed_blob_len,
                              uint8_t *version_out,
                              uint8_t *flags_out,
                              uint8_t sender_ik_pub_out[32],
                              uint8_t *payload_out,
                              size_t *payload_len);

/*
 * Encrypt plaintext bytes into a VL1V password-protected vault blob.
 * If iterations == 0, defaults to 100000.
 */
VL_API int vl_vault_encrypt(const char *password,
                            size_t password_len,
                            const uint8_t *plaintext,
                            size_t plaintext_len,
                            uint32_t iterations,
                            uint8_t *out,
                            size_t *out_len);

/*
 * Decrypt a VL1V vault blob using the given password.
 */
VL_API int vl_vault_decrypt(const char *password,
                            size_t password_len,
                            const uint8_t *vault_blob,
                            size_t vault_blob_len,
                            uint8_t *out,
                            size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* VELVETLOCK_FFI_H */
