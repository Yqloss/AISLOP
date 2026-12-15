#include <velvetlock/crypto.hpp>

#include <sodium.h>

#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <mutex>

namespace velvetlock {

namespace {

std::once_flag g_sodium_once;

constexpr uint8_t kDummyByte = 0;

inline const uint8_t* safe_ptr(std::span<const uint8_t> s) noexcept {
    return s.empty() ? &kDummyByte : s.data();
}

constexpr std::array<const char*, 32> kEmojiTable = {
    "\xF0\x9F\x94\x92",                 // 🔒
    "\xF0\x9F\xA6\x8A",                 // 🦊
    "\xF0\x9F\x8C\x99",                 // 🌙
    "\xF0\x9F\x8C\xB9",                 // 🌹
    "\xE2\x9A\xA1",                     // ⚡
    "\xF0\x9F\x8D\x93",                 // 🍓
    "\xF0\x9F\xA6\x8B",                 // 🦋
    "\xF0\x9F\x92\x8E",                 // 💎
    "\xF0\x9F\x94\xA5",                 // 🔥
    "\xE2\x9D\x84\xEF\xB8\x8F",         // ❄️
    "\xF0\x9F\x90\xB1",                 // 🐱
    "\xF0\x9F\x90\xB0",                 // 🐰
    "\xF0\x9F\x8E\x80",                 // 🎀
    "\xF0\x9F\x8D\x92",                 // 🍒
    "\xF0\x9F\x8C\x8C",                 // 🌌
    "\xF0\x9F\x94\xAE",                 // 🔮
    "\xF0\x9F\x97\x9D\xEF\xB8\x8F",     // 🗝️
    "\xF0\x9F\x9B\xA1\xEF\xB8\x8F",     // 🛡️
    "\xF0\x9F\x8E\xA7",                 // 🎧
    "\xF0\x9F\x8C\xB8",                 // 🌸
    "\xF0\x9F\x95\x8A\xEF\xB8\x8F",     // 🕊️
    "\xF0\x9F\x96\xA4",                 // 🖤
    "\xF0\x9F\x92\xAB",                 // 💫
    "\xF0\x9F\x8D\xB7",                 // 🍷
    "\xF0\x9F\xA7\xB8",                 // 🧸
    "\xF0\x9F\x8E\xAD",                 // 🎭
    "\xF0\x9F\x91\x91",                 // 👑
    "\xF0\x9F\x8C\x8A",                 // 🌊
    "\xF0\x9F\x8D\x80",                 // 🍀
    "\xF0\x9F\xA6\x84",                 // 🦄
    "\xF0\x9F\x92\x8C",                 // 💌
    "\xF0\x9F\x94\x94"                  // 🔔
};

constexpr std::string_view kArmorHeader = "-----BEGIN VELVETLOCK MESSAGE-----";
constexpr std::string_view kArmorFooter = "-----END VELVETLOCK MESSAGE-----";

constexpr std::string_view kStegoFrame = "\xE2\x81\xA0"; // U+2060
constexpr std::array<std::string_view, 4> kStegoSyms = {
    "\xE2\x80\x8B", // 00 = U+200B
    "\xE2\x80\x8C", // 01 = U+200C
    "\xE2\x80\x8D", // 10 = U+200D
    "\xEF\xBB\xBF"  // 11 = U+FEFF
};

size_t compute_bucket_size(size_t payload_len) {
    constexpr std::array<size_t, 5> kBuckets = {256, 1024, 4096, 16384, 65536};
    if (payload_len > static_cast<size_t>(0xFFFFFFFFu) - 4) {
        throw CryptoError("Payload exceeds maximum VL1 padded length");
    }
    size_t needed = 4 + payload_len;
    for (size_t b : kBuckets) {
        if (b >= needed) return b;
    }
    return ((needed + 4095) / 4096) * 4096;
}

Bytes onion_wrap_raw(const Key32& relay_pub,
                     std::span<const uint8_t> inner_payload,
                     std::optional<Key32> eph_priv_override) {
    init_crypto();
    SecureKey32 eph_priv;
    Key32 eph_pub{};
    if (eph_priv_override.has_value()) {
        eph_priv.bytes = *eph_priv_override;
        eph_pub = x25519_pub_from_priv(eph_priv.bytes);
    } else {
        auto kp = x25519_generate_keypair();
        eph_priv = std::move(kp.priv);
        eph_pub = kp.pub;
    }

    SecureKey32 shared(x25519_shared(eph_priv.bytes, relay_pub));

    std::array<uint8_t, 64> salt{};
    std::memcpy(salt.data(), eph_pub.data(), 32);
    std::memcpy(salt.data() + 32, relay_pub.data(), 32);

    SecureBytes okm(hkdf_sha256(salt, shared.bytes, "VL1:ONION_HOP", 44));
    SecureKey32 hop_key;
    Nonce12 hop_nonce{};
    std::memcpy(hop_key.bytes.data(), okm.data(), 32);
    std::memcpy(hop_nonce.data(), okm.data() + 32, 12);

    std::array<uint8_t, 36> aad{};
    std::memcpy(aad.data(), "VL1O", 4);
    std::memcpy(aad.data() + 4, eph_pub.data(), 32);

    Bytes ct = aead_encrypt(hop_key.bytes, hop_nonce, aad, inner_payload);

    Bytes out;
    out.reserve(4 + 32 + ct.size());
    out.insert(out.end(), {'V', 'L', '1', 'O'});
    out.insert(out.end(), eph_pub.begin(), eph_pub.end());
    out.insert(out.end(), ct.begin(), ct.end());
    secure_zero(hop_nonce.data(), hop_nonce.size());
    return out;
}

int hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

size_t utf8_first_cp_len(std::string_view s) noexcept {
    if (s.empty()) return 0;
    uint8_t c0 = static_cast<uint8_t>(s[0]);
    size_t len = 1;
    if ((c0 & 0x80u) == 0x00u) len = 1;
    else if ((c0 & 0xE0u) == 0xC0u) len = 2;
    else if ((c0 & 0xF0u) == 0xE0u) len = 3;
    else if ((c0 & 0xF8u) == 0xF0u) len = 4;
    return std::min(len, s.size());
}

} // namespace

void init_crypto() {
    int init_rc = 0;
    std::call_once(g_sodium_once, [&]() {
        init_rc = sodium_init();
    });
    if (init_rc < 0) {
        throw CryptoError("Failed to initialize libsodium");
    }
}

void secure_zero(void* ptr, size_t len) noexcept {
    if (ptr != nullptr && len > 0) {
        sodium_memzero(ptr, len);
    }
}

bool constant_time_equal(std::span<const uint8_t> a, std::span<const uint8_t> b) noexcept {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return sodium_memcmp(a.data(), b.data(), a.size()) == 0;
}

void random_bytes(std::span<uint8_t> out) {
    init_crypto();
    if (!out.empty()) {
        randombytes_buf(out.data(), out.size());
    }
}

Bytes random_bytes(size_t len) {
    Bytes out(len);
    random_bytes(out);
    return out;
}

// --- SecureBytes ---

void SecureBytes::allocate(size_t n, bool lock) {
    init_crypto();
    want_mlock_ = lock;
    if (n == 0) {
        data_ = nullptr;
        size_ = 0;
        is_locked_ = false;
        return;
    }
    data_ = new uint8_t[n]();
    size_ = n;
    if (lock) {
        is_locked_ = (sodium_mlock(data_, size_) == 0);
    } else {
        is_locked_ = false;
    }
}

void SecureBytes::release() noexcept {
    if (data_ != nullptr) {
        sodium_memzero(data_, size_);
        if (is_locked_) {
            sodium_munlock(data_, size_);
        }
        delete[] data_;
        data_ = nullptr;
    }
    size_ = 0;
    is_locked_ = false;
}

SecureBytes::SecureBytes(size_t size, bool lock_memory) {
    allocate(size, lock_memory);
}

SecureBytes::SecureBytes(const uint8_t* ptr, size_t size, bool lock_memory) {
    allocate(size, lock_memory);
    if (size > 0 && ptr != nullptr) {
        std::memcpy(data_, ptr, size);
    }
}

SecureBytes::SecureBytes(std::span<const uint8_t> data, bool lock_memory)
    : SecureBytes(data.data(), data.size(), lock_memory) {}

SecureBytes::SecureBytes(const Bytes& data, bool lock_memory)
    : SecureBytes(data.data(), data.size(), lock_memory) {}

SecureBytes::~SecureBytes() noexcept {
    release();
}

SecureBytes::SecureBytes(const SecureBytes& other) {
    allocate(other.size_, other.want_mlock_);
    if (size_ > 0) {
        std::memcpy(data_, other.data_, size_);
    }
}

SecureBytes& SecureBytes::operator=(const SecureBytes& other) {
    if (this != &other) {
        release();
        allocate(other.size_, other.want_mlock_);
        if (size_ > 0) {
            std::memcpy(data_, other.data_, size_);
        }
    }
    return *this;
}

SecureBytes::SecureBytes(SecureBytes&& other) noexcept
    : data_(other.data_),
      size_(other.size_),
      want_mlock_(other.want_mlock_),
      is_locked_(other.is_locked_) {
    other.data_ = nullptr;
    other.size_ = 0;
    other.is_locked_ = false;
}

SecureBytes& SecureBytes::operator=(SecureBytes&& other) noexcept {
    if (this != &other) {
        release();
        data_ = other.data_;
        size_ = other.size_;
        want_mlock_ = other.want_mlock_;
        is_locked_ = other.is_locked_;
        other.data_ = nullptr;
        other.size_ = 0;
        other.is_locked_ = false;
    }
    return *this;
}

void SecureBytes::clear() noexcept {
    release();
}

void SecureBytes::resize(size_t new_size) {
    if (new_size == size_) return;
    SecureBytes next(new_size, want_mlock_);
    size_t copy_len = std::min(size_, new_size);
    if (copy_len > 0) {
        std::memcpy(next.data_, data_, copy_len);
    }
    *this = std::move(next);
}

bool SecureBytes::try_mlock() noexcept {
    want_mlock_ = true;
    if (data_ == nullptr || size_ == 0) return false;
    if (is_locked_) return true;
    is_locked_ = (sodium_mlock(data_, size_) == 0);
    return is_locked_;
}

Bytes SecureBytes::to_bytes() const {
    if (size_ == 0) return {};
    return Bytes(data_, data_ + size_);
}

bool SecureBytes::operator==(const SecureBytes& other) const noexcept {
    return constant_time_equal(span(), other.span());
}

// --- Encoding & Endianness ---

std::string to_hex(std::span<const uint8_t> data) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.resize(data.size() * 2);
    for (size_t i = 0; i < data.size(); ++i) {
        out[2 * i] = kHex[data[i] >> 4];
        out[2 * i + 1] = kHex[data[i] & 0x0Fu];
    }
    return out;
}

Bytes from_hex(std::string_view hex) {
    if ((hex.size() & 1u) != 0) {
        throw CryptoError("Hex string must have even length");
    }
    Bytes out(hex.size() / 2);
    for (size_t i = 0; i < out.size(); ++i) {
        int hi = hex_nibble(hex[2 * i]);
        int lo = hex_nibble(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            throw CryptoError("Invalid hexadecimal character");
        }
        out[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    return out;
}

Key32 key32_from_hex(std::string_view hex) {
    Bytes b = from_hex(hex);
    if (b.size() != 32) {
        throw CryptoError("Expected 32-byte (64-hex-char) key");
    }
    Key32 out{};
    std::memcpy(out.data(), b.data(), 32);
    secure_zero(b.data(), b.size());
    return out;
}

Nonce12 nonce12_from_hex(std::string_view hex) {
    Bytes b = from_hex(hex);
    if (b.size() != 12) {
        throw CryptoError("Expected 12-byte (24-hex-char) nonce");
    }
    Nonce12 out{};
    std::memcpy(out.data(), b.data(), 12);
    return out;
}

Salt16 salt16_from_hex(std::string_view hex) {
    Bytes b = from_hex(hex);
    if (b.size() != 16) {
        throw CryptoError("Expected 16-byte (32-hex-char) salt");
    }
    Salt16 out{};
    std::memcpy(out.data(), b.data(), 16);
    return out;
}

std::string base64_encode(std::span<const uint8_t> data) {
    static constexpr char kB64[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kB64[(v >> 18) & 0x3Fu]);
        out.push_back(kB64[(v >> 12) & 0x3Fu]);
        out.push_back(kB64[(v >> 6) & 0x3Fu]);
        out.push_back(kB64[v & 0x3Fu]);
        i += 3;
    }
    size_t rem = data.size() - i;
    if (rem == 1) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        out.push_back(kB64[(v >> 18) & 0x3Fu]);
        out.push_back(kB64[(v >> 12) & 0x3Fu]);
        out.push_back('=');
        out.push_back('=');
    } else if (rem == 2) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8);
        out.push_back(kB64[(v >> 18) & 0x3Fu]);
        out.push_back(kB64[(v >> 12) & 0x3Fu]);
        out.push_back(kB64[(v >> 6) & 0x3Fu]);
        out.push_back('=');
    }
    return out;
}

Bytes base64_decode(std::string_view b64) {
    auto decode_char = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
        if (c >= '0' && c <= '9') return 52 + (c - '0');
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    };

    std::string clean;
    clean.reserve(b64.size());
    for (char c : b64) {
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
        clean.push_back(c);
    }
    if (clean.empty()) return {};
    if ((clean.size() % 4) != 0) {
        throw CryptoError("Invalid Base64 length");
    }

    Bytes out;
    out.reserve((clean.size() / 4) * 3);
    for (size_t i = 0; i < clean.size(); i += 4) {
        bool pad2 = (clean[i + 2] == '=');
        bool pad3 = (clean[i + 3] == '=');
        if ((pad2 && !pad3) || ((pad2 || pad3) && (i + 4 != clean.size()))) {
            throw CryptoError("Invalid Base64 padding");
        }
        int v0 = decode_char(clean[i]);
        int v1 = decode_char(clean[i + 1]);
        int v2 = pad2 ? 0 : decode_char(clean[i + 2]);
        int v3 = pad3 ? 0 : decode_char(clean[i + 3]);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
            throw CryptoError("Invalid Base64 character");
        }
        uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                          (static_cast<uint32_t>(v1) << 12) |
                          (static_cast<uint32_t>(v2) << 6) |
                          static_cast<uint32_t>(v3);
        out.push_back(static_cast<uint8_t>((triple >> 16) & 0xFFu));
        if (!pad2) out.push_back(static_cast<uint8_t>((triple >> 8) & 0xFFu));
        if (!pad3) out.push_back(static_cast<uint8_t>(triple & 0xFFu));
    }
    return out;
}

void write_u32_be(uint8_t* dst, uint32_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[3] = static_cast<uint8_t>(v & 0xFFu);
}

uint32_t read_u32_be(const uint8_t* src) noexcept {
    return (static_cast<uint32_t>(src[0]) << 24) |
           (static_cast<uint32_t>(src[1]) << 16) |
           (static_cast<uint32_t>(src[2]) << 8) |
           static_cast<uint32_t>(src[3]);
}

void write_u64_be(uint8_t* dst, uint64_t v) noexcept {
    dst[0] = static_cast<uint8_t>((v >> 56) & 0xFFu);
    dst[1] = static_cast<uint8_t>((v >> 48) & 0xFFu);
    dst[2] = static_cast<uint8_t>((v >> 40) & 0xFFu);
    dst[3] = static_cast<uint8_t>((v >> 32) & 0xFFu);
    dst[4] = static_cast<uint8_t>((v >> 24) & 0xFFu);
    dst[5] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    dst[6] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    dst[7] = static_cast<uint8_t>(v & 0xFFu);
}

uint64_t read_u64_be(const uint8_t* src) noexcept {
    return (static_cast<uint64_t>(src[0]) << 56) |
           (static_cast<uint64_t>(src[1]) << 48) |
           (static_cast<uint64_t>(src[2]) << 40) |
           (static_cast<uint64_t>(src[3]) << 32) |
           (static_cast<uint64_t>(src[4]) << 24) |
           (static_cast<uint64_t>(src[5]) << 16) |
           (static_cast<uint64_t>(src[6]) << 8) |
           static_cast<uint64_t>(src[7]);
}

// --- Primitives ---

Key32 sha256(std::span<const uint8_t> data) {
    init_crypto();
    Key32 digest{};
    crypto_hash_sha256(digest.data(), safe_ptr(data), data.size());
    return digest;
}

Key32 sha256(std::string_view data) {
    return sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(data.data()), data.size()));
}

Key32 hmac_sha256(std::span<const uint8_t> key, std::span<const uint8_t> data) {
    init_crypto();
    crypto_auth_hmacsha256_state st;
    crypto_auth_hmacsha256_init(&st, safe_ptr(key), key.size());
    if (!data.empty()) {
        crypto_auth_hmacsha256_update(&st, data.data(), data.size());
    }
    Key32 mac{};
    crypto_auth_hmacsha256_final(&st, mac.data());
    sodium_memzero(&st, sizeof(st));
    return mac;
}

Bytes hkdf_sha256(std::span<const uint8_t> salt,
                  std::span<const uint8_t> ikm,
                  std::span<const uint8_t> info,
                  size_t out_len) {
    init_crypto();
    if (out_len > 255u * 32u) {
        throw CryptoError("HKDF-SHA256 output length exceeds 255 * 32 bytes");
    }
    if (out_len == 0) {
        return {};
    }

    constexpr Key32 kZeroSalt{};
    std::span<const uint8_t> effective_salt = salt.empty() ? std::span<const uint8_t>(kZeroSalt) : salt;

    // Extract: PRK = HMAC-SHA256(salt, ikm)
    SecureKey32 prk(hmac_sha256(effective_salt, ikm));

    // Expand: T(i) = HMAC-SHA256(PRK, T(i-1) || info || i)
    Bytes okm;
    okm.reserve(out_len);

    crypto_auth_hmacsha256_state base_st;
    crypto_auth_hmacsha256_init(&base_st, prk.bytes.data(), prk.bytes.size());

    SecureKey32 t_prev;
    bool has_prev = false;
    uint8_t counter = 1;

    while (okm.size() < out_len) {
        crypto_auth_hmacsha256_state st = base_st;
        if (has_prev) {
            crypto_auth_hmacsha256_update(&st, t_prev.bytes.data(), t_prev.bytes.size());
        }
        if (!info.empty()) {
            crypto_auth_hmacsha256_update(&st, info.data(), info.size());
        }
        crypto_auth_hmacsha256_update(&st, &counter, 1);
        crypto_auth_hmacsha256_final(&st, t_prev.bytes.data());
        sodium_memzero(&st, sizeof(st));
        has_prev = true;

        size_t take = std::min<size_t>(32, out_len - okm.size());
        okm.insert(okm.end(), t_prev.bytes.begin(), t_prev.bytes.begin() + static_cast<std::ptrdiff_t>(take));
        ++counter;
    }

    sodium_memzero(&base_st, sizeof(base_st));
    return okm;
}

Bytes hkdf_sha256(std::span<const uint8_t> salt,
                  std::span<const uint8_t> ikm,
                  std::string_view info,
                  size_t out_len) {
    return hkdf_sha256(
        salt,
        ikm,
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(info.data()), info.size()),
        out_len);
}

Bytes pbkdf2_hmac_sha256(std::span<const uint8_t> password,
                         std::span<const uint8_t> salt,
                         uint32_t iterations,
                         size_t dk_len) {
    init_crypto();
    if (iterations == 0) {
        throw CryptoError("PBKDF2 iterations must be >= 1");
    }
    if (dk_len == 0) {
        return {};
    }

    crypto_auth_hmacsha256_state base_st;
    crypto_auth_hmacsha256_init(&base_st, safe_ptr(password), password.size());

    Bytes dk;
    dk.reserve(dk_len);

    uint32_t num_blocks = static_cast<uint32_t>((dk_len + 31) / 32);
    SecureKey32 u;
    SecureKey32 t;
    std::array<uint8_t, 4> block_be{};

    for (uint32_t block = 1; block <= num_blocks; ++block) {
        write_u32_be(block_be.data(), block);

        crypto_auth_hmacsha256_state st = base_st;
        if (!salt.empty()) {
            crypto_auth_hmacsha256_update(&st, salt.data(), salt.size());
        }
        crypto_auth_hmacsha256_update(&st, block_be.data(), block_be.size());
        crypto_auth_hmacsha256_final(&st, u.bytes.data());
        t.bytes = u.bytes;

        for (uint32_t iter = 2; iter <= iterations; ++iter) {
            st = base_st;
            crypto_auth_hmacsha256_update(&st, u.bytes.data(), u.bytes.size());
            crypto_auth_hmacsha256_final(&st, u.bytes.data());
            for (size_t k = 0; k < 32; ++k) {
                t.bytes[k] ^= u.bytes[k];
            }
        }
        sodium_memzero(&st, sizeof(st));

        size_t take = std::min<size_t>(32, dk_len - dk.size());
        dk.insert(dk.end(), t.bytes.begin(), t.bytes.begin() + static_cast<std::ptrdiff_t>(take));
    }

    sodium_memzero(&base_st, sizeof(base_st));
    return dk;
}

Bytes pbkdf2_hmac_sha256(std::string_view password,
                         std::span<const uint8_t> salt,
                         uint32_t iterations,
                         size_t dk_len) {
    return pbkdf2_hmac_sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(password.data()), password.size()),
        salt,
        iterations,
        dk_len);
}

KeyPair x25519_generate_keypair() {
    init_crypto();
    KeyPair kp;
    randombytes_buf(kp.priv.bytes.data(), kp.priv.bytes.size());
    // RFC 7748 scalar clamping for canonical generated keys
    kp.priv.bytes[0] &= 248u;
    kp.priv.bytes[31] &= 127u;
    kp.priv.bytes[31] |= 64u;
    kp.pub = x25519_pub_from_priv(kp.priv.bytes);
    return kp;
}

Key32 x25519_pub_from_priv(const Key32& priv) {
    init_crypto();
    Key32 pub{};
    if (crypto_scalarmult_curve25519_base(pub.data(), priv.data()) != 0) {
        throw CryptoError("X25519 base scalar multiplication failed");
    }
    return pub;
}

Key32 x25519_shared(const Key32& priv, const Key32& pub) {
    init_crypto();
    Key32 shared{};
    int rc = crypto_scalarmult_curve25519(shared.data(), priv.data(), pub.data());
    if (rc != 0 || sodium_is_zero(shared.data(), shared.size()) == 1) {
        sodium_memzero(shared.data(), shared.size());
        throw CryptoError("X25519 shared secret rejected (low-order or all-zero)");
    }
    return shared;
}

Bytes aead_encrypt(const Key32& key,
                   const Nonce12& nonce,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> plaintext) {
    init_crypto();
    Bytes out(plaintext.size() + crypto_aead_chacha20poly1305_ietf_ABYTES);
    unsigned long long clen = 0;
    int rc = crypto_aead_chacha20poly1305_ietf_encrypt(
        out.data(),
        &clen,
        safe_ptr(plaintext),
        plaintext.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size(),
        nullptr,
        nonce.data(),
        key.data());
    if (rc != 0) {
        throw CryptoError("ChaCha20-Poly1305 encryption failed");
    }
    out.resize(static_cast<size_t>(clen));
    return out;
}

Bytes aead_decrypt(const Key32& key,
                   const Nonce12& nonce,
                   std::span<const uint8_t> aad,
                   std::span<const uint8_t> ciphertext_and_tag) {
    init_crypto();
    if (ciphertext_and_tag.size() < crypto_aead_chacha20poly1305_ietf_ABYTES) {
        throw CryptoError("ChaCha20-Poly1305 ciphertext too short");
    }
    size_t pt_cap = ciphertext_and_tag.size() - crypto_aead_chacha20poly1305_ietf_ABYTES;
    Bytes out(pt_cap);
    uint8_t dummy_out = 0;
    unsigned long long mlen = 0;
    int rc = crypto_aead_chacha20poly1305_ietf_decrypt(
        out.empty() ? &dummy_out : out.data(),
        &mlen,
        nullptr,
        ciphertext_and_tag.data(),
        ciphertext_and_tag.size(),
        aad.empty() ? nullptr : aad.data(),
        aad.size(),
        nonce.data(),
        key.data());
    if (rc != 0) {
        secure_zero(out.data(), out.size());
        throw CryptoError("ChaCha20-Poly1305 authentication failed");
    }
    out.resize(static_cast<size_t>(mlen));
    return out;
}

// --- Padding ---

Bytes pad_bucket(std::span<const uint8_t> payload) {
    init_crypto();
    size_t bucket = compute_bucket_size(payload.size());
    Bytes out(bucket);
    write_u32_be(out.data(), static_cast<uint32_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(out.data() + 4, payload.data(), payload.size());
    }
    size_t pad_offset = 4 + payload.size();
    if (bucket > pad_offset) {
        randombytes_buf(out.data() + pad_offset, bucket - pad_offset);
    }
    return out;
}

Bytes pad_bucket_zero(std::span<const uint8_t> payload) {
    size_t bucket = compute_bucket_size(payload.size());
    Bytes out(bucket, 0);
    write_u32_be(out.data(), static_cast<uint32_t>(payload.size()));
    if (!payload.empty()) {
        std::memcpy(out.data() + 4, payload.data(), payload.size());
    }
    return out;
}

Bytes unpad_bucket(std::span<const uint8_t> padded) {
    if (padded.size() < 4) {
        throw CryptoError("Padded buffer too short");
    }
    uint32_t len = read_u32_be(padded.data());
    if (static_cast<size_t>(len) > padded.size() - 4) {
        throw CryptoError("Invalid padded payload length");
    }
    return Bytes(padded.begin() + 4, padded.begin() + 4 + static_cast<std::ptrdiff_t>(len));
}

// --- Identity, Mailbox & Safety Numbers ---

Key32 mailbox_id(const Key32& ik_pub) {
    constexpr std::string_view kPrefix = "VL1:MAILBOX:";
    std::array<uint8_t, 12 + 32> buf{};
    std::memcpy(buf.data(), kPrefix.data(), kPrefix.size());
    std::memcpy(buf.data() + kPrefix.size(), ik_pub.data(), 32);
    return sha256(buf);
}

std::string safety_number(const Key32& ik_a, const Key32& ik_b) {
    const Key32& first = (std::memcmp(ik_a.data(), ik_b.data(), 32) <= 0) ? ik_a : ik_b;
    const Key32& second = (&first == &ik_a) ? ik_b : ik_a;

    std::array<uint8_t, 64> combined{};
    std::memcpy(combined.data(), first.data(), 32);
    std::memcpy(combined.data() + 32, second.data(), 32);

    Bytes buf = hkdf_sha256({}, combined, "VL1:SAFETY_NUM", 48);
    std::string out;
    out.reserve(71);
    char group[8];
    for (size_t g = 0; g < 12; ++g) {
        uint32_t val = read_u32_be(buf.data() + g * 4) % 100000u;
        std::snprintf(group, sizeof(group), "%05u", val);
        if (g > 0) out.push_back(' ');
        out.append(group, 5);
    }
    return out;
}

std::array<std::string, 8> safety_emojis(const Key32& ik_a, const Key32& ik_b) {
    const Key32& first = (std::memcmp(ik_a.data(), ik_b.data(), 32) <= 0) ? ik_a : ik_b;
    const Key32& second = (&first == &ik_a) ? ik_b : ik_a;

    constexpr std::string_view kPrefix = "VL1:SAFETY_EMOJI:";
    std::array<uint8_t, 17 + 64> buf{};
    std::memcpy(buf.data(), kPrefix.data(), kPrefix.size());
    std::memcpy(buf.data() + kPrefix.size(), first.data(), 32);
    std::memcpy(buf.data() + kPrefix.size() + 32, second.data(), 32);

    Key32 digest = sha256(buf);
    std::array<std::string, 8> emojis;
    for (size_t i = 0; i < 8; ++i) {
        emojis[i] = kEmojiTable[digest[i] % 32u];
    }
    return emojis;
}

// --- Ratchet Helpers & Double Ratchet ---

std::pair<Key32, Key32> kdf_rk(const Key32& rk, const Key32& dh_out) {
    SecureBytes okm(hkdf_sha256(rk, dh_out, "VL1:RATCHET_RK", 64));
    Key32 new_rk{};
    Key32 new_ck{};
    std::memcpy(new_rk.data(), okm.data(), 32);
    std::memcpy(new_ck.data(), okm.data() + 32, 32);
    return {new_rk, new_ck};
}

std::pair<Key32, Key32> kdf_ck(const Key32& ck) {
    constexpr std::array<uint8_t, 1> kOne = {0x01};
    constexpr std::array<uint8_t, 1> kTwo = {0x02};
    return {hmac_sha256(ck, kOne), hmac_sha256(ck, kTwo)};
}

Nonce12 msg_nonce(const Key32& mk) {
    SecureBytes okm(hkdf_sha256({}, mk, "VL1:MSG_NONCE", 12));
    Nonce12 nonce{};
    std::memcpy(nonce.data(), okm.data(), 12);
    return nonce;
}

Key32 x3dh_init_initiator_rk0(const Key32& ik_a_priv,
                              const Key32& ek_a_priv,
                              const Key32& bob_ik_pub,
                              const Key32& bob_spk_pub,
                              const Key32& psk) {
    SecureKey32 dh1(x25519_shared(ik_a_priv, bob_spk_pub));
    SecureKey32 dh2(x25519_shared(ek_a_priv, bob_ik_pub));
    SecureKey32 dh3(x25519_shared(ek_a_priv, bob_spk_pub));

    SecureBytes ikm(128);
    std::memcpy(ikm.data(), dh1.bytes.data(), 32);
    std::memcpy(ikm.data() + 32, dh2.bytes.data(), 32);
    std::memcpy(ikm.data() + 64, dh3.bytes.data(), 32);
    std::memcpy(ikm.data() + 96, psk.data(), 32);

    constexpr Key32 kZeroSalt{};
    SecureBytes okm(hkdf_sha256(kZeroSalt, ikm.span(), "VL1:X3DH_INIT", 32));
    Key32 rk0{};
    std::memcpy(rk0.data(), okm.data(), 32);
    return rk0;
}

Key32 x3dh_init_responder_rk0(const Key32& bob_ik_priv,
                              const Key32& bob_spk_priv,
                              const Key32& alice_ik_pub,
                              const Key32& alice_ek_pub,
                              const Key32& psk) {
    SecureKey32 dh1(x25519_shared(bob_spk_priv, alice_ik_pub));
    SecureKey32 dh2(x25519_shared(bob_ik_priv, alice_ek_pub));
    SecureKey32 dh3(x25519_shared(bob_spk_priv, alice_ek_pub));

    SecureBytes ikm(128);
    std::memcpy(ikm.data(), dh1.bytes.data(), 32);
    std::memcpy(ikm.data() + 32, dh2.bytes.data(), 32);
    std::memcpy(ikm.data() + 64, dh3.bytes.data(), 32);
    std::memcpy(ikm.data() + 96, psk.data(), 32);

    constexpr Key32 kZeroSalt{};
    SecureBytes okm(hkdf_sha256(kZeroSalt, ikm.span(), "VL1:X3DH_INIT", 32));
    Key32 rk0{};
    std::memcpy(rk0.data(), okm.data(), 32);
    return rk0;
}

RatchetSession::~RatchetSession() noexcept {
    skipped_keys_.clear();
    cks_.reset();
    ckr_.reset();
}

RatchetSession RatchetSession::init_initiator(const Key32& ik_a_priv,
                                              const Key32& bob_ik_pub,
                                              const Key32& bob_spk_pub,
                                              const Key32& psk,
                                              std::optional<Key32> ek_a_priv_override) {
    init_crypto();
    RatchetSession s;
    if (ek_a_priv_override.has_value()) {
        s.dhs_priv_.bytes = *ek_a_priv_override;
        s.dhs_pub_ = x25519_pub_from_priv(s.dhs_priv_.bytes);
    } else {
        auto kp = x25519_generate_keypair();
        s.dhs_priv_ = std::move(kp.priv);
        s.dhs_pub_ = kp.pub;
    }

    s.rk0_.bytes = x3dh_init_initiator_rk0(ik_a_priv, s.dhs_priv_.bytes, bob_ik_pub, bob_spk_pub, psk);
    s.dhr_ = bob_spk_pub;
    s.ns_ = 0;
    s.nr_ = 0;
    s.pn_ = 0;
    s.ckr_ = std::nullopt;

    SecureKey32 dh_out(x25519_shared(s.dhs_priv_.bytes, *s.dhr_));
    auto [new_rk, new_cks] = kdf_rk(s.rk0_.bytes, dh_out.bytes);
    s.rk_.bytes = new_rk;
    s.cks_.emplace(new_cks);
    secure_zero(new_rk.data(), new_rk.size());
    secure_zero(new_cks.data(), new_cks.size());
    return s;
}

RatchetSession RatchetSession::init_responder(const Key32& bob_ik_priv,
                                              const Key32& bob_spk_priv,
                                              const Key32& alice_ik_pub,
                                              const Key32& alice_ek_pub,
                                              const Key32& psk) {
    init_crypto();
    RatchetSession s;
    s.rk0_.bytes = x3dh_init_responder_rk0(bob_ik_priv, bob_spk_priv, alice_ik_pub, alice_ek_pub, psk);
    s.rk_.bytes = s.rk0_.bytes;
    s.dhs_priv_.bytes = bob_spk_priv;
    s.dhs_pub_ = x25519_pub_from_priv(bob_spk_priv);
    s.dhr_ = std::nullopt;
    s.cks_ = std::nullopt;
    s.ckr_ = std::nullopt;
    s.ns_ = 0;
    s.nr_ = 0;
    s.pn_ = 0;
    return s;
}

Bytes RatchetSession::encrypt(std::span<const uint8_t> plaintext, bool deterministic_zero_pad) {
    if (!cks_.has_value()) {
        throw CryptoError("Ratchet sending chain not initialized");
    }
    auto [mk_raw, next_cks_raw] = kdf_ck(cks_->bytes);
    SecureKey32 mk(mk_raw);
    cks_->bytes = next_cks_raw;
    secure_zero(mk_raw.data(), mk_raw.size());
    secure_zero(next_cks_raw.data(), next_cks_raw.size());

    std::array<uint8_t, 40> header{};
    std::memcpy(header.data(), dhs_pub_.data(), 32);
    write_u32_be(header.data() + 32, pn_);
    write_u32_be(header.data() + 36, ns_);
    ns_ += 1;

    Nonce12 nonce = msg_nonce(mk.bytes);
    Bytes padded = deterministic_zero_pad ? pad_bucket_zero(plaintext) : pad_bucket(plaintext);
    Bytes ct = aead_encrypt(mk.bytes, nonce, header, padded);
    secure_zero(padded.data(), padded.size());
    secure_zero(nonce.data(), nonce.size());

    Bytes out;
    out.reserve(header.size() + ct.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), ct.begin(), ct.end());
    return out;
}

Bytes RatchetSession::encrypt(std::string_view plaintext, bool deterministic_zero_pad) {
    return encrypt(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()),
        deterministic_zero_pad);
}

Bytes RatchetSession::decrypt(std::span<const uint8_t> ratchet_msg,
                              std::optional<Key32> next_dhs_priv_override) {
    if (ratchet_msg.size() < 40 + crypto_aead_chacha20poly1305_ietf_ABYTES) {
        throw CryptoError("Ratchet message too short");
    }

    auto header = ratchet_msg.subspan(0, 40);
    Key32 dh_pub{};
    std::memcpy(dh_pub.data(), header.data(), 32);
    uint32_t pn = read_u32_be(header.data() + 32);
    uint32_t n = read_u32_be(header.data() + 36);
    auto ct = ratchet_msg.subspan(40);

    // 1. Check skipped message keys first
    SkipId sid{dh_pub, n};
    auto it = skipped_keys_.find(sid);
    if (it != skipped_keys_.end()) {
        Nonce12 nonce = msg_nonce(it->second.bytes);
        Bytes padded = aead_decrypt(it->second.bytes, nonce, header, ct);
        secure_zero(nonce.data(), nonce.size());
        Bytes plain = unpad_bucket(padded);
        secure_zero(padded.data(), padded.size());
        skipped_keys_.erase(it);
        return plain;
    }

    // 2. Transactional state transition (committed only after AEAD authentication succeeds)
    RatchetSession next = *this;

    auto skip_message_keys = [&](uint32_t until) {
        if (!next.ckr_.has_value() || !next.dhr_.has_value()) {
            return;
        }
        if (until < next.nr_) {
            throw CryptoError("Message counter regression / replay detected");
        }
        if (until - next.nr_ > MAX_SKIP) {
            throw CryptoError("Exceeded MAX_SKIP skipped message keys");
        }
        while (next.nr_ < until) {
            if (next.skipped_keys_.size() >= MAX_STORED_SKIPPED_KEYS) {
                throw CryptoError("Skipped key store capacity exceeded");
            }
            auto [mk_raw, next_ckr_raw] = kdf_ck(next.ckr_->bytes);
            next.skipped_keys_.emplace(SkipId{*next.dhr_, next.nr_}, SecureKey32(mk_raw));
            next.ckr_->bytes = next_ckr_raw;
            secure_zero(mk_raw.data(), mk_raw.size());
            secure_zero(next_ckr_raw.data(), next_ckr_raw.size());
            next.nr_ += 1;
        }
    };

    if (!next.dhr_.has_value() || *next.dhr_ != dh_pub) {
        if (next.ckr_.has_value()) {
            skip_message_keys(pn);
        }
        next.pn_ = next.ns_;
        next.ns_ = 0;
        next.nr_ = 0;
        next.dhr_ = dh_pub;

        SecureKey32 dh_recv(x25519_shared(next.dhs_priv_.bytes, *next.dhr_));
        auto [rk1, ckr1] = kdf_rk(next.rk_.bytes, dh_recv.bytes);
        next.rk_.bytes = rk1;
        next.ckr_.emplace(ckr1);
        secure_zero(rk1.data(), rk1.size());
        secure_zero(ckr1.data(), ckr1.size());

        if (next_dhs_priv_override.has_value()) {
            next.dhs_priv_.bytes = *next_dhs_priv_override;
            next.dhs_pub_ = x25519_pub_from_priv(next.dhs_priv_.bytes);
        } else {
            auto kp = x25519_generate_keypair();
            next.dhs_priv_ = std::move(kp.priv);
            next.dhs_pub_ = kp.pub;
        }

        SecureKey32 dh_send(x25519_shared(next.dhs_priv_.bytes, *next.dhr_));
        auto [rk2, cks2] = kdf_rk(next.rk_.bytes, dh_send.bytes);
        next.rk_.bytes = rk2;
        next.cks_.emplace(cks2);
        secure_zero(rk2.data(), rk2.size());
        secure_zero(cks2.data(), cks2.size());
    }

    if (!next.ckr_.has_value()) {
        throw CryptoError("Ratchet receiving chain not initialized");
    }
    skip_message_keys(n);

    auto [mk_raw, next_ckr_raw] = kdf_ck(next.ckr_->bytes);
    SecureKey32 mk(mk_raw);
    next.ckr_->bytes = next_ckr_raw;
    secure_zero(mk_raw.data(), mk_raw.size());
    secure_zero(next_ckr_raw.data(), next_ckr_raw.size());
    next.nr_ += 1;

    Nonce12 nonce = msg_nonce(mk.bytes);
    Bytes padded = aead_decrypt(mk.bytes, nonce, header, ct);
    secure_zero(nonce.data(), nonce.size());
    Bytes plain = unpad_bucket(padded);
    secure_zero(padded.data(), padded.size());

    // Authentication and unpadding succeeded: commit state!
    *this = std::move(next);
    return plain;
}

// --- Sealed Sender (VL1S) ---

Bytes seal_envelope(const Key32& recipient_ik_pub,
                    const Key32& sender_ik_pub,
                    uint8_t flags,
                    std::span<const uint8_t> ratchet_msg,
                    std::optional<Key32> eph_priv_override,
                    bool deterministic_zero_pad) {
    init_crypto();
    Bytes inner;
    inner.reserve(2 + 32 + ratchet_msg.size());
    inner.push_back(0x01);
    inner.push_back(flags);
    inner.insert(inner.end(), sender_ik_pub.begin(), sender_ik_pub.end());
    inner.insert(inner.end(), ratchet_msg.begin(), ratchet_msg.end());

    SecureKey32 eph_priv;
    Key32 eph_pub{};
    if (eph_priv_override.has_value()) {
        eph_priv.bytes = *eph_priv_override;
        eph_pub = x25519_pub_from_priv(eph_priv.bytes);
    } else {
        auto kp = x25519_generate_keypair();
        eph_priv = std::move(kp.priv);
        eph_pub = kp.pub;
    }

    SecureKey32 shared(x25519_shared(eph_priv.bytes, recipient_ik_pub));

    std::array<uint8_t, 64> salt{};
    std::memcpy(salt.data(), eph_pub.data(), 32);
    std::memcpy(salt.data() + 32, recipient_ik_pub.data(), 32);

    SecureBytes okm(hkdf_sha256(salt, shared.bytes, "VL1:SEALED_SENDER", 44));
    SecureKey32 seal_key;
    Nonce12 seal_nonce{};
    std::memcpy(seal_key.bytes.data(), okm.data(), 32);
    std::memcpy(seal_nonce.data(), okm.data() + 32, 12);

    Key32 recipient_mb = mailbox_id(recipient_ik_pub);
    std::array<uint8_t, 68> aad{};
    std::memcpy(aad.data(), "VL1S", 4);
    std::memcpy(aad.data() + 4, eph_pub.data(), 32);
    std::memcpy(aad.data() + 36, recipient_mb.data(), 32);

    Bytes padded = deterministic_zero_pad ? pad_bucket_zero(inner) : pad_bucket(inner);
    secure_zero(inner.data(), inner.size());

    Bytes ct = aead_encrypt(seal_key.bytes, seal_nonce, aad, padded);
    secure_zero(padded.data(), padded.size());
    secure_zero(seal_nonce.data(), seal_nonce.size());

    Bytes out;
    out.reserve(4 + 32 + ct.size());
    out.insert(out.end(), {'V', 'L', '1', 'S'});
    out.insert(out.end(), eph_pub.begin(), eph_pub.end());
    out.insert(out.end(), ct.begin(), ct.end());
    return out;
}

UnsealedEnvelope unseal_envelope(const Key32& recipient_ik_priv,
                                 std::span<const uint8_t> sealed_blob) {
    init_crypto();
    if (sealed_blob.size() < 4 + 32 + crypto_aead_chacha20poly1305_ietf_ABYTES) {
        throw CryptoError("VL1S sealed envelope too short");
    }
    if (std::memcmp(sealed_blob.data(), "VL1S", 4) != 0) {
        throw CryptoError("Invalid VL1S magic header");
    }

    Key32 eph_pub{};
    std::memcpy(eph_pub.data(), sealed_blob.data() + 4, 32);
    auto ct = sealed_blob.subspan(36);

    Key32 recipient_ik_pub = x25519_pub_from_priv(recipient_ik_priv);
    SecureKey32 shared(x25519_shared(recipient_ik_priv, eph_pub));

    std::array<uint8_t, 64> salt{};
    std::memcpy(salt.data(), eph_pub.data(), 32);
    std::memcpy(salt.data() + 32, recipient_ik_pub.data(), 32);

    SecureBytes okm(hkdf_sha256(salt, shared.bytes, "VL1:SEALED_SENDER", 44));
    SecureKey32 seal_key;
    Nonce12 seal_nonce{};
    std::memcpy(seal_key.bytes.data(), okm.data(), 32);
    std::memcpy(seal_nonce.data(), okm.data() + 32, 12);

    Key32 recipient_mb = mailbox_id(recipient_ik_pub);
    std::array<uint8_t, 68> aad{};
    std::memcpy(aad.data(), "VL1S", 4);
    std::memcpy(aad.data() + 4, eph_pub.data(), 32);
    std::memcpy(aad.data() + 36, recipient_mb.data(), 32);

    Bytes padded = aead_decrypt(seal_key.bytes, seal_nonce, aad, ct);
    secure_zero(seal_nonce.data(), seal_nonce.size());
    Bytes inner = unpad_bucket(padded);
    secure_zero(padded.data(), padded.size());

    if (inner.size() < 34) {
        throw CryptoError("VL1S inner envelope too short");
    }
    if (inner[0] != 0x01) {
        throw CryptoError("Unsupported VL1S inner version");
    }

    UnsealedEnvelope env;
    env.version = inner[0];
    env.flags = inner[1];
    std::memcpy(env.sender_ik_pub.data(), inner.data() + 2, 32);
    env.payload.assign(inner.begin() + 34, inner.end());
    secure_zero(inner.data(), inner.size());
    return env;
}

// --- Onion Routing (VL1O) ---

Bytes onion_wrap(const Key32& relay_pub,
                 const Key32& dest_mailbox,
                 std::span<const uint8_t> inner_vl1s_blob,
                 std::optional<Key32> eph_priv_override) {
    Bytes inner;
    inner.reserve(1 + 32 + inner_vl1s_blob.size());
    inner.push_back(0x02);
    inner.insert(inner.end(), dest_mailbox.begin(), dest_mailbox.end());
    inner.insert(inner.end(), inner_vl1s_blob.begin(), inner_vl1s_blob.end());
    return onion_wrap_raw(relay_pub, inner, eph_priv_override);
}

Bytes onion_wrap_forward(const Key32& relay_pub,
                         std::string_view next_hop_addr,
                         std::span<const uint8_t> inner_vl1o_blob,
                         std::optional<Key32> eph_priv_override) {
    if (next_hop_addr.empty() || next_hop_addr.size() > 255) {
        throw CryptoError("Onion next-hop address length must be 1..255 bytes");
    }
    Bytes inner;
    inner.reserve(2 + next_hop_addr.size() + inner_vl1o_blob.size());
    inner.push_back(0x01);
    inner.push_back(static_cast<uint8_t>(next_hop_addr.size()));
    inner.insert(inner.end(), next_hop_addr.begin(), next_hop_addr.end());
    inner.insert(inner.end(), inner_vl1o_blob.begin(), inner_vl1o_blob.end());
    return onion_wrap_raw(relay_pub, inner, eph_priv_override);
}

OnionLayer onion_unwrap(const Key32& relay_priv,
                        std::span<const uint8_t> onion_blob) {
    init_crypto();
    if (onion_blob.size() < 4 + 32 + crypto_aead_chacha20poly1305_ietf_ABYTES) {
        throw CryptoError("VL1O onion blob too short");
    }
    if (std::memcmp(onion_blob.data(), "VL1O", 4) != 0) {
        throw CryptoError("Invalid VL1O magic header");
    }

    Key32 eph_pub{};
    std::memcpy(eph_pub.data(), onion_blob.data() + 4, 32);
    auto ct = onion_blob.subspan(36);

    Key32 relay_pub = x25519_pub_from_priv(relay_priv);
    SecureKey32 shared(x25519_shared(relay_priv, eph_pub));

    std::array<uint8_t, 64> salt{};
    std::memcpy(salt.data(), eph_pub.data(), 32);
    std::memcpy(salt.data() + 32, relay_pub.data(), 32);

    SecureBytes okm(hkdf_sha256(salt, shared.bytes, "VL1:ONION_HOP", 44));
    SecureKey32 hop_key;
    Nonce12 hop_nonce{};
    std::memcpy(hop_key.bytes.data(), okm.data(), 32);
    std::memcpy(hop_nonce.data(), okm.data() + 32, 12);

    std::array<uint8_t, 36> aad{};
    std::memcpy(aad.data(), "VL1O", 4);
    std::memcpy(aad.data() + 4, eph_pub.data(), 32);

    Bytes inner = aead_decrypt(hop_key.bytes, hop_nonce, aad, ct);
    secure_zero(hop_nonce.data(), hop_nonce.size());
    if (inner.empty()) {
        throw CryptoError("Empty VL1O inner payload");
    }

    OnionLayer layer;
    if (inner[0] == 0x02) {
        if (inner.size() < 33) {
            throw CryptoError("Truncated VL1O final delivery payload");
        }
        layer.is_final = true;
        std::memcpy(layer.dest_mailbox.data(), inner.data() + 1, 32);
        layer.payload.assign(inner.begin() + 33, inner.end());
    } else if (inner[0] == 0x01) {
        if (inner.size() < 2) {
            throw CryptoError("Truncated VL1O forward payload");
        }
        size_t addr_len = inner[1];
        if (inner.size() < 2 + addr_len) {
            throw CryptoError("Truncated VL1O next-hop address");
        }
        layer.is_final = false;
        layer.next_hop.assign(reinterpret_cast<const char*>(inner.data() + 2), addr_len);
        layer.payload.assign(inner.begin() + 2 + static_cast<std::ptrdiff_t>(addr_len), inner.end());
    } else {
        throw CryptoError("Unknown VL1O hop action byte");
    }
    return layer;
}

// --- Encrypted Local Vault (VL1V) ---

Bytes vault_encrypt(std::string_view password,
                    std::span<const uint8_t> plaintext,
                    uint32_t iterations,
                    std::optional<Salt16> salt_override,
                    std::optional<Nonce12> nonce_override) {
    init_crypto();
    if (iterations == 0) {
        throw CryptoError("Vault iterations must be >= 1");
    }
    Salt16 salt{};
    if (salt_override.has_value()) {
        salt = *salt_override;
    } else {
        random_bytes(salt);
    }

    Nonce12 nonce{};
    if (nonce_override.has_value()) {
        nonce = *nonce_override;
    } else {
        random_bytes(nonce);
    }

    SecureBytes dk(pbkdf2_hmac_sha256(password, salt, iterations, 32));
    SecureKey32 key;
    std::memcpy(key.bytes.data(), dk.data(), 32);

    std::array<uint8_t, 36> header{};
    std::memcpy(header.data(), "VL1V", 4);
    std::memcpy(header.data() + 4, salt.data(), 16);
    write_u32_be(header.data() + 20, iterations);
    std::memcpy(header.data() + 24, nonce.data(), 12);

    Bytes ct = aead_encrypt(key.bytes, nonce, header, plaintext);

    Bytes out;
    out.reserve(header.size() + ct.size());
    out.insert(out.end(), header.begin(), header.end());
    out.insert(out.end(), ct.begin(), ct.end());
    return out;
}

Bytes vault_decrypt(std::string_view password,
                    std::span<const uint8_t> vault_blob) {
    init_crypto();
    if (vault_blob.size() < 36 + crypto_aead_chacha20poly1305_ietf_ABYTES) {
        throw CryptoError("VL1V vault blob too short");
    }
    if (std::memcmp(vault_blob.data(), "VL1V", 4) != 0) {
        throw CryptoError("Invalid VL1V magic header");
    }

    auto header = vault_blob.subspan(0, 36);
    Salt16 salt{};
    std::memcpy(salt.data(), vault_blob.data() + 4, 16);
    uint32_t iterations = read_u32_be(vault_blob.data() + 20);
    constexpr uint32_t kMaxVaultIterations = 10'000'000u;
    if (iterations == 0 || iterations > kMaxVaultIterations) {
        throw CryptoError("Invalid VL1V iteration count");
    }
    Nonce12 nonce{};
    std::memcpy(nonce.data(), vault_blob.data() + 24, 12);
    auto ct = vault_blob.subspan(36);

    SecureBytes dk(pbkdf2_hmac_sha256(password, salt, iterations, 32));
    SecureKey32 key;
    std::memcpy(key.bytes.data(), dk.data(), 32);

    return aead_decrypt(key.bytes, nonce, header, ct);
}

// --- E2EE Group Sender Keys ---

GroupSenderKey::GroupSenderKey(std::string gid, const Key32& chain_key, uint32_t start_iter)
    : gid_(std::move(gid)), chain_key_(chain_key), iter_(start_iter) {}

GroupSenderKey::~GroupSenderKey() noexcept {
    skipped_.clear();
}

GroupSenderKey GroupSenderKey::generate(std::string gid) {
    init_crypto();
    SecureKey32 ck;
    random_bytes(ck.bytes);
    return GroupSenderKey(std::move(gid), ck.bytes, 0);
}

GroupCiphertext GroupSenderKey::encrypt(std::span<const uint8_t> plaintext) {
    uint32_t cur_iter = iter_;
    auto [mk_raw, next_ck_raw] = kdf_ck(chain_key_.bytes);
    SecureKey32 mk(mk_raw);
    chain_key_.bytes = next_ck_raw;
    secure_zero(mk_raw.data(), mk_raw.size());
    secure_zero(next_ck_raw.data(), next_ck_raw.size());
    iter_ += 1;

    Bytes aad;
    aad.reserve(5 + gid_.size() + 4);
    aad.insert(aad.end(), {'V', 'L', '1', 'G', ':'});
    aad.insert(aad.end(), gid_.begin(), gid_.end());
    std::array<uint8_t, 4> iter_be{};
    write_u32_be(iter_be.data(), cur_iter);
    aad.insert(aad.end(), iter_be.begin(), iter_be.end());

    Nonce12 nonce = msg_nonce(mk.bytes);
    Bytes ct = aead_encrypt(mk.bytes, nonce, aad, plaintext);
    secure_zero(nonce.data(), nonce.size());

    return GroupCiphertext{gid_, cur_iter, std::move(ct)};
}

GroupCiphertext GroupSenderKey::encrypt(std::string_view plaintext) {
    return encrypt(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(plaintext.data()), plaintext.size()));
}

Bytes GroupSenderKey::decrypt(uint32_t msg_iter, std::span<const uint8_t> ciphertext) {
    Bytes aad;
    aad.reserve(5 + gid_.size() + 4);
    aad.insert(aad.end(), {'V', 'L', '1', 'G', ':'});
    aad.insert(aad.end(), gid_.begin(), gid_.end());
    std::array<uint8_t, 4> iter_be{};
    write_u32_be(iter_be.data(), msg_iter);
    aad.insert(aad.end(), iter_be.begin(), iter_be.end());

    auto it = skipped_.find(msg_iter);
    if (it != skipped_.end()) {
        Nonce12 nonce = msg_nonce(it->second.bytes);
        Bytes plain = aead_decrypt(it->second.bytes, nonce, aad, ciphertext);
        secure_zero(nonce.data(), nonce.size());
        skipped_.erase(it);
        return plain;
    }

    if (msg_iter < iter_) {
        throw CryptoError("Group message key already consumed or replayed");
    }
    if (msg_iter - iter_ > MAX_SKIP) {
        throw CryptoError("Group message exceeded MAX_SKIP");
    }

    GroupSenderKey next = *this;
    while (next.iter_ < msg_iter) {
        auto [mk_raw, next_ck_raw] = kdf_ck(next.chain_key_.bytes);
        next.skipped_.emplace(next.iter_, SecureKey32(mk_raw));
        next.chain_key_.bytes = next_ck_raw;
        secure_zero(mk_raw.data(), mk_raw.size());
        secure_zero(next_ck_raw.data(), next_ck_raw.size());
        next.iter_ += 1;
    }

    auto [mk_raw, next_ck_raw] = kdf_ck(next.chain_key_.bytes);
    SecureKey32 mk(mk_raw);
    next.chain_key_.bytes = next_ck_raw;
    secure_zero(mk_raw.data(), mk_raw.size());
    secure_zero(next_ck_raw.data(), next_ck_raw.size());
    next.iter_ += 1;

    Nonce12 nonce = msg_nonce(mk.bytes);
    Bytes plain = aead_decrypt(mk.bytes, nonce, aad, ciphertext);
    secure_zero(nonce.data(), nonce.size());

    *this = std::move(next);
    return plain;
}

// --- ASCII Armor & Zero-Width Steganography ---

std::string armor_encode(std::span<const uint8_t> blob) {
    std::string b64 = base64_encode(blob);
    std::string out;
    out.reserve(kArmorHeader.size() + kArmorFooter.size() + b64.size() + b64.size() / 64 + 4);
    out.append(kArmorHeader);
    out.push_back('\n');
    for (size_t i = 0; i < b64.size(); i += 64) {
        out.append(b64, i, std::min<size_t>(64, b64.size() - i));
        out.push_back('\n');
    }
    out.append(kArmorFooter);
    return out;
}

Bytes armor_decode(std::string_view armored) {
    size_t begin_pos = armored.find(kArmorHeader);
    if (begin_pos == std::string_view::npos) {
        throw CryptoError("Missing VelvetLock ASCII armor header");
    }
    size_t body_start = begin_pos + kArmorHeader.size();
    size_t end_pos = armored.find(kArmorFooter, body_start);
    if (end_pos == std::string_view::npos) {
        throw CryptoError("Missing VelvetLock ASCII armor footer");
    }
    return base64_decode(armored.substr(body_start, end_pos - body_start));
}

std::string stego_encode(std::string_view cover_text, std::span<const uint8_t> secret_bytes) {
    std::string hidden;
    hidden.reserve(kStegoFrame.size() * 2 + secret_bytes.size() * 12);
    hidden.append(kStegoFrame);
    for (uint8_t b : secret_bytes) {
        hidden.append(kStegoSyms[(b >> 6) & 0x03u]);
        hidden.append(kStegoSyms[(b >> 4) & 0x03u]);
        hidden.append(kStegoSyms[(b >> 2) & 0x03u]);
        hidden.append(kStegoSyms[b & 0x03u]);
    }
    hidden.append(kStegoFrame);

    size_t split = utf8_first_cp_len(cover_text);
    std::string out;
    out.reserve(cover_text.size() + hidden.size());
    out.append(cover_text.substr(0, split));
    out.append(hidden);
    out.append(cover_text.substr(split));
    return out;
}

Bytes stego_decode(std::string_view stego_text) {
    size_t start = stego_text.find(kStegoFrame);
    if (start == std::string_view::npos) {
        throw CryptoError("Missing zero-width stego start frame");
    }
    size_t payload_start = start + kStegoFrame.size();
    size_t end = stego_text.find(kStegoFrame, payload_start);
    if (end == std::string_view::npos) {
        throw CryptoError("Missing zero-width stego end frame");
    }

    std::string_view body = stego_text.substr(payload_start, end - payload_start);
    if ((body.size() % 12) != 0) {
        throw CryptoError("Corrupted zero-width stego payload length");
    }

    Bytes out;
    out.reserve(body.size() / 12);
    for (size_t i = 0; i < body.size(); i += 12) {
        uint8_t byte_val = 0;
        for (size_t s = 0; s < 4; ++s) {
            std::string_view sym = body.substr(i + s * 3, 3);
            int bits = -1;
            for (int k = 0; k < 4; ++k) {
                if (sym == kStegoSyms[static_cast<size_t>(k)]) {
                    bits = k;
                    break;
                }
            }
            if (bits < 0) {
                throw CryptoError("Invalid symbol inside zero-width stego frame");
            }
            byte_val = static_cast<uint8_t>((byte_val << 2) | static_cast<uint8_t>(bits));
        }
        out.push_back(byte_val);
    }
    return out;
}

} // namespace velvetlock
