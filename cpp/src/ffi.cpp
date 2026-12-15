#include <velvetlock/ffi.h>
#include <velvetlock/crypto.hpp>

#include <cstring>
#include <span>
#include <string>
#include <string_view>

using namespace velvetlock;

namespace {

int write_output_buffer(const Bytes& src, uint8_t* out, size_t* out_len) noexcept {
    if (out_len == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    if (out == nullptr || *out_len < src.size()) {
        *out_len = src.size();
        return VL_ERR_BUFFER_TOO_SMALL;
    }
    if (!src.empty()) {
        std::memcpy(out, src.data(), src.size());
    }
    *out_len = src.size();
    return VL_OK;
}

} // namespace

extern "C" {

VL_API int vl_init(void) {
    try {
        init_crypto();
        return VL_OK;
    } catch (...) {
        return VL_ERR_INIT;
    }
}

VL_API const char* vl_version(void) {
    return "1.0.0";
}

VL_API void vl_memzero(void* ptr, size_t len) {
    secure_zero(ptr, len);
}

VL_API int vl_keygen(uint8_t priv_out[32], uint8_t pub_out[32]) {
    if (priv_out == nullptr || pub_out == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        auto kp = x25519_generate_keypair();
        std::memcpy(priv_out, kp.priv.bytes.data(), 32);
        std::memcpy(pub_out, kp.pub.data(), 32);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_x25519_pub_from_priv(const uint8_t priv[32], uint8_t pub_out[32]) {
    if (priv == nullptr || pub_out == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        SecureKey32 k;
        std::memcpy(k.bytes.data(), priv, 32);
        Key32 pub = x25519_pub_from_priv(k.bytes);
        std::memcpy(pub_out, pub.data(), 32);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_x25519_shared(const uint8_t priv[32],
                            const uint8_t pub[32],
                            uint8_t shared_out[32]) {
    if (priv == nullptr || pub == nullptr || shared_out == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        SecureKey32 sk;
        Key32 pk{};
        std::memcpy(sk.bytes.data(), priv, 32);
        std::memcpy(pk.data(), pub, 32);
        Key32 shared = x25519_shared(sk.bytes, pk);
        std::memcpy(shared_out, shared.data(), 32);
        secure_zero(shared.data(), shared.size());
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_sha256(const uint8_t* data, size_t data_len, uint8_t out[32]) {
    if (out == nullptr || (data == nullptr && data_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 digest = sha256(std::span<const uint8_t>(data, data_len));
        std::memcpy(out, digest.data(), 32);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_hmac_sha256(const uint8_t* key,
                          size_t key_len,
                          const uint8_t* data,
                          size_t data_len,
                          uint8_t out[32]) {
    if (out == nullptr || (key == nullptr && key_len > 0) || (data == nullptr && data_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 mac = hmac_sha256(
            std::span<const uint8_t>(key, key_len),
            std::span<const uint8_t>(data, data_len));
        std::memcpy(out, mac.data(), 32);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_hkdf_sha256(const uint8_t* salt,
                          size_t salt_len,
                          const uint8_t* ikm,
                          size_t ikm_len,
                          const uint8_t* info,
                          size_t info_len,
                          uint8_t* out,
                          size_t out_len) {
    if ((salt == nullptr && salt_len > 0) ||
        (ikm == nullptr && ikm_len > 0) ||
        (info == nullptr && info_len > 0) ||
        (out == nullptr && out_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Bytes okm = hkdf_sha256(
            std::span<const uint8_t>(salt, salt_len),
            std::span<const uint8_t>(ikm, ikm_len),
            std::span<const uint8_t>(info, info_len),
            out_len);
        if (out_len > 0) {
            std::memcpy(out, okm.data(), out_len);
            secure_zero(okm.data(), okm.size());
        }
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_pbkdf2_hmac_sha256(const uint8_t* password,
                                 size_t password_len,
                                 const uint8_t* salt,
                                 size_t salt_len,
                                 uint32_t iterations,
                                 uint8_t* out,
                                 size_t out_len) {
    if ((password == nullptr && password_len > 0) ||
        (salt == nullptr && salt_len > 0) ||
        (out == nullptr && out_len > 0) ||
        iterations == 0) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Bytes dk = pbkdf2_hmac_sha256(
            std::span<const uint8_t>(password, password_len),
            std::span<const uint8_t>(salt, salt_len),
            iterations,
            out_len);
        if (out_len > 0) {
            std::memcpy(out, dk.data(), out_len);
            secure_zero(dk.data(), dk.size());
        }
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_aead_encrypt(const uint8_t key[32],
                           const uint8_t nonce[12],
                           const uint8_t* aad,
                           size_t aad_len,
                           const uint8_t* pt,
                           size_t pt_len,
                           uint8_t* out,
                           size_t* out_len) {
    if (key == nullptr || nonce == nullptr || out_len == nullptr ||
        (aad == nullptr && aad_len > 0) || (pt == nullptr && pt_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    size_t required = pt_len + VL_TAG_LEN;
    if (out == nullptr || *out_len < required) {
        *out_len = required;
        return VL_ERR_BUFFER_TOO_SMALL;
    }
    try {
        SecureKey32 k;
        Nonce12 n{};
        std::memcpy(k.bytes.data(), key, 32);
        std::memcpy(n.data(), nonce, 12);
        Bytes ct = aead_encrypt(
            k.bytes,
            n,
            std::span<const uint8_t>(aad, aad_len),
            std::span<const uint8_t>(pt, pt_len));
        return write_output_buffer(ct, out, out_len);
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_aead_decrypt(const uint8_t key[32],
                           const uint8_t nonce[12],
                           const uint8_t* aad,
                           size_t aad_len,
                           const uint8_t* ct,
                           size_t ct_len,
                           uint8_t* out,
                           size_t* out_len) {
    if (key == nullptr || nonce == nullptr || ct == nullptr || out_len == nullptr ||
        (aad == nullptr && aad_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    if (ct_len < VL_TAG_LEN) {
        return VL_ERR_CRYPTO;
    }
    size_t required = ct_len - VL_TAG_LEN;
    if (out == nullptr || *out_len < required) {
        *out_len = required;
        return VL_ERR_BUFFER_TOO_SMALL;
    }
    try {
        SecureKey32 k;
        Nonce12 n{};
        std::memcpy(k.bytes.data(), key, 32);
        std::memcpy(n.data(), nonce, 12);
        Bytes pt = aead_decrypt(
            k.bytes,
            n,
            std::span<const uint8_t>(aad, aad_len),
            std::span<const uint8_t>(ct, ct_len));
        int rc = write_output_buffer(pt, out, out_len);
        secure_zero(pt.data(), pt.size());
        return rc;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_mailbox_id(const uint8_t ik_pub[32], uint8_t mailbox_out[32]) {
    if (ik_pub == nullptr || mailbox_out == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 pub{};
        std::memcpy(pub.data(), ik_pub, 32);
        Key32 mb = mailbox_id(pub);
        std::memcpy(mailbox_out, mb.data(), 32);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_safety_number(const uint8_t ik_a[32],
                            const uint8_t ik_b[32],
                            char* out_buf,
                            size_t out_cap) {
    if (ik_a == nullptr || ik_b == nullptr || out_buf == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 a{}, b{};
        std::memcpy(a.data(), ik_a, 32);
        std::memcpy(b.data(), ik_b, 32);
        std::string sn = safety_number(a, b);
        if (out_cap < sn.size() + 1) {
            return VL_ERR_BUFFER_TOO_SMALL;
        }
        std::memcpy(out_buf, sn.c_str(), sn.size() + 1);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_safety_emojis(const uint8_t ik_a[32],
                            const uint8_t ik_b[32],
                            char* out_buf,
                            size_t out_cap) {
    if (ik_a == nullptr || ik_b == nullptr || out_buf == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 a{}, b{};
        std::memcpy(a.data(), ik_a, 32);
        std::memcpy(b.data(), ik_b, 32);
        auto emojis = safety_emojis(a, b);
        std::string joined;
        for (size_t i = 0; i < emojis.size(); ++i) {
            if (i > 0) joined.push_back(' ');
            joined += emojis[i];
        }
        if (out_cap < joined.size() + 1) {
            return VL_ERR_BUFFER_TOO_SMALL;
        }
        std::memcpy(out_buf, joined.c_str(), joined.size() + 1);
        return VL_OK;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_seal_envelope(const uint8_t recipient_ik_pub[32],
                            const uint8_t sender_ik_pub[32],
                            uint8_t flags,
                            const uint8_t* ratchet_msg,
                            size_t ratchet_msg_len,
                            uint8_t* out,
                            size_t* out_len) {
    if (recipient_ik_pub == nullptr || sender_ik_pub == nullptr || out_len == nullptr ||
        (ratchet_msg == nullptr && ratchet_msg_len > 0)) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        Key32 rec_pub{}, snd_pub{};
        std::memcpy(rec_pub.data(), recipient_ik_pub, 32);
        std::memcpy(snd_pub.data(), sender_ik_pub, 32);
        Bytes blob = seal_envelope(
            rec_pub,
            snd_pub,
            flags,
            std::span<const uint8_t>(ratchet_msg, ratchet_msg_len));
        return write_output_buffer(blob, out, out_len);
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_unseal_envelope(const uint8_t recipient_ik_priv[32],
                              const uint8_t* sealed_blob,
                              size_t sealed_blob_len,
                              uint8_t* version_out,
                              uint8_t* flags_out,
                              uint8_t sender_ik_pub_out[32],
                              uint8_t* payload_out,
                              size_t* payload_len) {
    if (recipient_ik_priv == nullptr || sealed_blob == nullptr || payload_len == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    try {
        SecureKey32 rec_priv;
        std::memcpy(rec_priv.bytes.data(), recipient_ik_priv, 32);
        UnsealedEnvelope env = unseal_envelope(
            rec_priv.bytes,
            std::span<const uint8_t>(sealed_blob, sealed_blob_len));

        if (version_out != nullptr) *version_out = env.version;
        if (flags_out != nullptr) *flags_out = env.flags;
        if (sender_ik_pub_out != nullptr) {
            std::memcpy(sender_ik_pub_out, env.sender_ik_pub.data(), 32);
        }
        int rc = write_output_buffer(env.payload, payload_out, payload_len);
        secure_zero(env.payload.data(), env.payload.size());
        return rc;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_vault_encrypt(const char* password,
                            size_t password_len,
                            const uint8_t* plaintext,
                            size_t plaintext_len,
                            uint32_t iterations,
                            uint8_t* out,
                            size_t* out_len) {
    if ((password == nullptr && password_len > 0) ||
        (plaintext == nullptr && plaintext_len > 0) ||
        out_len == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    size_t required = 36 + plaintext_len + VL_TAG_LEN;
    if (out == nullptr || *out_len < required) {
        *out_len = required;
        return VL_ERR_BUFFER_TOO_SMALL;
    }
    try {
        uint32_t iters = (iterations == 0) ? 100000u : iterations;
        Bytes blob = vault_encrypt(
            std::string_view(password ? password : "", password_len),
            std::span<const uint8_t>(plaintext, plaintext_len),
            iters);
        return write_output_buffer(blob, out, out_len);
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

VL_API int vl_vault_decrypt(const char* password,
                            size_t password_len,
                            const uint8_t* vault_blob,
                            size_t vault_blob_len,
                            uint8_t* out,
                            size_t* out_len) {
    if ((password == nullptr && password_len > 0) ||
        vault_blob == nullptr || out_len == nullptr) {
        return VL_ERR_INVALID_ARG;
    }
    if (vault_blob_len < 36 + VL_TAG_LEN) {
        return VL_ERR_CRYPTO;
    }
    size_t required = vault_blob_len - 36 - VL_TAG_LEN;
    if (out == nullptr || *out_len < required) {
        *out_len = required;
        return VL_ERR_BUFFER_TOO_SMALL;
    }
    try {
        Bytes pt = vault_decrypt(
            std::string_view(password ? password : "", password_len),
            std::span<const uint8_t>(vault_blob, vault_blob_len));
        int rc = write_output_buffer(pt, out, out_len);
        secure_zero(pt.data(), pt.size());
        return rc;
    } catch (...) {
        return VL_ERR_CRYPTO;
    }
}

} // extern "C"
