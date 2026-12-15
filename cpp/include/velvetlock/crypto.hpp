#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace velvetlock {

using Bytes = std::vector<uint8_t>;
using Key32 = std::array<uint8_t, 32>;
using Nonce12 = std::array<uint8_t, 12>;
using Salt16 = std::array<uint8_t, 16>;

class CryptoError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

// Initialize libsodium (thread-safe, idempotent).
void init_crypto();

// Constant-time memory zeroization via sodium_memzero.
void secure_zero(void* ptr, size_t len) noexcept;

// Constant-time equality comparison via sodium_memcmp.
bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept;

// Fill buffer with CSPRNG bytes via randombytes_buf.
void random_bytes(std::span<uint8_t> out);
Bytes random_bytes(size_t len);

// RAII container for sensitive byte buffers: wipes memory with sodium_memzero on
// destruction/reallocation and optionally locks pages with sodium_mlock/sodium_munlock.
class SecureBytes {
public:
    SecureBytes() noexcept = default;
    explicit SecureBytes(size_t size, bool lock_memory = false);
    SecureBytes(const uint8_t* ptr, size_t size, bool lock_memory = false);
    explicit SecureBytes(std::span<const uint8_t> data, bool lock_memory = false);
    explicit SecureBytes(const Bytes& data, bool lock_memory = false);

    ~SecureBytes() noexcept;

    SecureBytes(const SecureBytes& other);
    SecureBytes& operator=(const SecureBytes& other);
    SecureBytes(SecureBytes&& other) noexcept;
    SecureBytes& operator=(SecureBytes&& other) noexcept;

    uint8_t* data() noexcept { return data_; }
    const uint8_t* data() const noexcept { return data_; }
    size_t size() const noexcept { return size_; }
    bool empty() const noexcept { return size_ == 0; }
    bool is_locked() const noexcept { return is_locked_; }

    std::span<uint8_t> span() noexcept { return {data_, size_}; }
    std::span<const uint8_t> span() const noexcept { return {data_, size_}; }

    uint8_t& operator[](size_t i) noexcept { return data_[i]; }
    const uint8_t& operator[](size_t i) const noexcept { return data_[i]; }

    uint8_t* begin() noexcept { return data_; }
    uint8_t* end() noexcept { return data_ + size_; }
    const uint8_t* begin() const noexcept { return data_; }
    const uint8_t* end() const noexcept { return data_ + size_; }

    void clear() noexcept;
    void resize(size_t new_size);
    bool try_mlock() noexcept;
    Bytes to_bytes() const;

    bool operator==(const SecureBytes& other) const noexcept;
    bool operator!=(const SecureBytes& other) const noexcept { return !(*this == other); }

private:
    uint8_t* data_ = nullptr;
    size_t size_ = 0;
    bool want_mlock_ = false;
    bool is_locked_ = false;

    void allocate(size_t n, bool lock);
    void release() noexcept;
};

// RAII 32-byte secret key holder wiped with sodium_memzero on destruction.
struct SecureKey32 {
    Key32 bytes{};

    SecureKey32() noexcept = default;
    explicit SecureKey32(const Key32& k) noexcept : bytes(k) {}
    ~SecureKey32() noexcept { secure_zero(bytes.data(), bytes.size()); }

    SecureKey32(const SecureKey32& other) noexcept : bytes(other.bytes) {}
    SecureKey32& operator=(const SecureKey32& other) noexcept {
        if (this != &other) {
            bytes = other.bytes;
        }
        return *this;
    }
    SecureKey32(SecureKey32&& other) noexcept : bytes(other.bytes) {
        secure_zero(other.bytes.data(), other.bytes.size());
    }
    SecureKey32& operator=(SecureKey32&& other) noexcept {
        if (this != &other) {
            secure_zero(bytes.data(), bytes.size());
            bytes = other.bytes;
            secure_zero(other.bytes.data(), other.bytes.size());
        }
        return *this;
    }
};

// Hex & Base64 helpers
std::string to_hex(std::span<const uint8_t> data);
Bytes from_hex(std::string_view hex);
Key32 key32_from_hex(std::string_view hex);
Nonce12 nonce12_from_hex(std::string_view hex);
Salt16 salt16_from_hex(std::string_view hex);

std::string base64_encode(std::span<const uint8_t> data);
Bytes base64_decode(std::string_view b64);

// Big-endian integer helpers
void write_u32_be(uint8_t* dst, uint32_t v) noexcept;
uint32_t read_u32_be(const uint8_t* src) noexcept;
void write_u64_be(uint8_t* dst, uint64_t v) noexcept;
uint64_t read_u64_be(const uint8_t* src) noexcept;

// --- VL1 Cryptographic Primitives ---

Key32 sha256(std::span<const uint8_t> data);
Key32 sha256(std::string_view data);

Key32 hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data);

Bytes hkdf_sha256(std::span<const uint8_t> salt,
                  std::span<const uint8_t> ikm,
                  std::span<const uint8_t> info,
                  size_t out_len);

Bytes hkdf_sha256(std::span<const uint8_t> salt,
                  std::span<const uint8_t> ikm,
                  std::string_view info,
                  size_t out_len);

Bytes pbkdf2_hmac_sha256(std::span<const uint8_t> password,
                         std::span<const uint8_t> salt,
                         uint32_t iterations,
                         size_t dk_len);

Bytes pbkdf2_hmac_sha256(std::string_view password,
                         std::span<const uint8_t> salt,
                         uint32_t iterations,
                         size_t dk_len);

struct KeyPair {
    SecureKey32 priv;
    Key32 pub{};
};

KeyPair x25519_generate_keypair();
Key32 x25519_pub_from_priv(const Key32& priv);
Key32 x25519_shared(const Key32& priv, const Key32& pub); // rejects all-zero shared secret!

Bytes aead_encrypt(const Key32& key,
                   const Nonce12& nonce,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> plaintext);

Bytes aead_decrypt(const Key32& key,
                   const Nonce12& nonce,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> ciphertext_and_tag);

// --- VL1 Padding ---

Bytes pad_bucket(std::span<const uint8_t> payload);
Bytes pad_bucket_zero(std::span<const uint8_t> payload);
Bytes unpad_bucket(std::span<const uint8_t> padded);

// --- VL1 Identity, Mailbox & Safety Numbers ---

Key32 mailbox_id(const Key32& ik_pub);
std::string safety_number(const Key32& ik_a, const Key32& ik_b);
std::array<std::string, 8> safety_emojis(const Key32& ik_a, const Key32& ik_b);

// --- VL1 Ratchet Helpers & Double Ratchet Session ---

std::pair<Key32, Key32> kdf_rk(const Key32& rk, const Key32& dh_out);
std::pair<Key32, Key32> kdf_ck(const Key32& ck);
Nonce12 msg_nonce(const Key32& mk);

Key32 x3dh_init_initiator_rk0(const Key32& ik_a_priv,
                              const Key32& ek_a_priv,
                              const Key32& bob_ik_pub,
                              const Key32& bob_spk_pub,
                              const Key32& psk = Key32{});

Key32 x3dh_init_responder_rk0(const Key32& bob_ik_priv,
                              const Key32& bob_spk_priv,
                              const Key32& alice_ik_pub,
                              const Key32& alice_ek_pub,
                              const Key32& psk = Key32{});

class RatchetSession {
public:
    static constexpr uint32_t MAX_SKIP = 64;
    static constexpr size_t MAX_STORED_SKIPPED_KEYS = 1024;

    RatchetSession() = default;
    ~RatchetSession() noexcept;

    RatchetSession(const RatchetSession&) = default;
    RatchetSession& operator=(const RatchetSession&) = default;
    RatchetSession(RatchetSession&&) noexcept = default;
    RatchetSession& operator=(RatchetSession&&) noexcept = default;

    static RatchetSession init_initiator(const Key32& ik_a_priv,
                                         const Key32& bob_ik_pub,
                                         const Key32& bob_spk_pub,
                                         const Key32& psk = Key32{},
                                         std::optional<Key32> ek_a_priv_override = std::nullopt);

    static RatchetSession init_responder(const Key32& bob_ik_priv,
                                         const Key32& bob_spk_priv,
                                         const Key32& alice_ik_pub,
                                         const Key32& alice_ek_pub,
                                         const Key32& psk = Key32{});

    Bytes encrypt(std::span<const uint8_t> plaintext, bool deterministic_zero_pad = false);
    Bytes encrypt(std::string_view plaintext, bool deterministic_zero_pad = false);

    Bytes decrypt(std::span<const uint8_t> ratchet_msg,
                  std::optional<Key32> next_dhs_priv_override = std::nullopt);

    const Key32& rk0() const noexcept { return rk0_.bytes; }
    const Key32& dhs_pub() const noexcept { return dhs_pub_; }
    uint32_t ns() const noexcept { return ns_; }
    uint32_t nr() const noexcept { return nr_; }
    uint32_t pn() const noexcept { return pn_; }
    size_t skipped_count() const noexcept { return skipped_keys_.size(); }

private:
    struct SkipId {
        Key32 dh_pub{};
        uint32_t n = 0;
        bool operator<(const SkipId& o) const noexcept {
            if (dh_pub != o.dh_pub) return dh_pub < o.dh_pub;
            return n < o.n;
        }
    };

    SecureKey32 rk0_{};
    SecureKey32 rk_{};
    SecureKey32 dhs_priv_{};
    Key32 dhs_pub_{};
    std::optional<Key32> dhr_;
    std::optional<SecureKey32> cks_;
    std::optional<SecureKey32> ckr_;
    uint32_t ns_ = 0;
    uint32_t nr_ = 0;
    uint32_t pn_ = 0;
    std::map<SkipId, SecureKey32> skipped_keys_;
};

// --- VL1 Sealed Sender (VL1S) ---

constexpr uint8_t VL1S_FLAG_X3DH_INIT = 0x01;
constexpr uint8_t VL1S_FLAG_CHAFF = 0x02;

struct UnsealedEnvelope {
    uint8_t version = 0;
    uint8_t flags = 0;
    Key32 sender_ik_pub{};
    Bytes payload;
};

Bytes seal_envelope(const Key32& recipient_ik_pub,
                    const Key32& sender_ik_pub,
                    uint8_t flags,
                    std::span<const uint8_t> ratchet_msg,
                    std::optional<Key32> eph_priv_override = std::nullopt,
                    bool deterministic_zero_pad = false);

UnsealedEnvelope unseal_envelope(const Key32& recipient_ik_priv,
                                 std::span<const uint8_t> sealed_blob);

// --- VL1 Onion Routing (VL1O) ---

struct OnionLayer {
    bool is_final = false;
    Key32 dest_mailbox{};    // populated when is_final == true
    std::string next_hop;    // populated when is_final == false ("host:port")
    Bytes payload;           // VL1S blob if final, else inner VL1O blob
};

Bytes onion_wrap(const Key32& relay_pub,
                 const Key32& dest_mailbox,
                 std::span<const uint8_t> inner_vl1s_blob,
                 std::optional<Key32> eph_priv_override = std::nullopt);

Bytes onion_wrap_forward(const Key32& relay_pub,
                         std::string_view next_hop_addr,
                         std::span<const uint8_t> inner_vl1o_blob,
                         std::optional<Key32> eph_priv_override = std::nullopt);

OnionLayer onion_unwrap(const Key32& relay_priv,
                        std::span<const uint8_t> onion_blob);

// --- VL1 Encrypted Local Vault (VL1V) ---

Bytes vault_encrypt(std::string_view password,
                    std::span<const uint8_t> plaintext,
                    uint32_t iterations = 100000,
                    std::optional<Salt16> salt_override = std::nullopt,
                    std::optional<Nonce12> nonce_override = std::nullopt);

Bytes vault_decrypt(std::string_view password,
                    std::span<const uint8_t> vault_blob);

// --- VL1 E2EE Group Sender Keys ---

struct GroupCiphertext {
    std::string gid;
    uint32_t iter = 0;
    Bytes ciphertext;
};

class GroupSenderKey {
public:
    static constexpr uint32_t MAX_SKIP = 64;

    GroupSenderKey(std::string gid, const Key32& chain_key, uint32_t start_iter = 0);
    ~GroupSenderKey() noexcept;

    GroupSenderKey(const GroupSenderKey&) = default;
    GroupSenderKey& operator=(const GroupSenderKey&) = default;
    GroupSenderKey(GroupSenderKey&&) noexcept = default;
    GroupSenderKey& operator=(GroupSenderKey&&) noexcept = default;

    static GroupSenderKey generate(std::string gid);

    const std::string& gid() const noexcept { return gid_; }
    const Key32& chain_key() const noexcept { return chain_key_.bytes; }
    uint32_t iteration() const noexcept { return iter_; }

    GroupCiphertext encrypt(std::span<const uint8_t> plaintext);
    GroupCiphertext encrypt(std::string_view plaintext);

    Bytes decrypt(uint32_t msg_iter, std::span<const uint8_t> ciphertext);

private:
    std::string gid_;
    SecureKey32 chain_key_{};
    uint32_t iter_ = 0;
    std::map<uint32_t, SecureKey32> skipped_;
};

// --- VL1 ASCII Armor & Zero-Width Steganography ---

std::string armor_encode(std::span<const uint8_t> blob);
Bytes armor_decode(std::string_view armored);

std::string stego_encode(std::string_view cover_text, std::span<const uint8_t> secret_bytes);
Bytes stego_decode(std::string_view stego_text);

} // namespace velvetlock
