#include <velvetlock/client.hpp>
#include <velvetlock/crypto.hpp>
#include <velvetlock/ffi.h>
#include <velvetlock/json_mini.hpp>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

using namespace velvetlock;

namespace {

int g_passed = 0;

void check(bool cond, const std::string& name) {
    if (!cond) {
        throw std::runtime_error("TEST FAILED: " + name);
    }
    ++g_passed;
}

void check_hex(std::span<const uint8_t> got, const std::string& expected, const std::string& name) {
    std::string actual = to_hex(got);
    if (actual != expected) {
        throw std::runtime_error("TEST FAILED [" + name + "]\n  expected: " + expected +
                                 "\n  actual:   " + actual);
    }
    ++g_passed;
}

template <typename Fn>
void check_throws(Fn&& fn, const std::string& name) {
    bool threw = false;
    try {
        fn();
    } catch (const std::exception&) {
        threw = true;
    }
    check(threw, name + " (expected exception)");
}

std::string find_vectors_path(int argc, char** argv) {
    if (argc >= 2) return argv[1];
    if (std::filesystem::exists("/home/yqloss/Projects/AISLOP/spec/vectors.json")) {
        return "/home/yqloss/Projects/AISLOP/spec/vectors.json";
    }
    if (std::filesystem::exists("../spec/vectors.json")) {
        return "../spec/vectors.json";
    }
    return "/home/yqloss/Projects/AISLOP/spec/vectors.json";
}

void test_secure_bytes() {
    SecureBytes sb(32, true);
    random_bytes(sb.span());
    SecureBytes copy = sb;
    check(copy == sb, "SecureBytes constant-time equality");
    copy[0] ^= 0x01;
    check(copy != sb, "SecureBytes inequality after bit flip");
    SecureBytes moved(std::move(copy));
    check(copy.empty() && copy.data() == nullptr, "SecureBytes moved-from is empty");
    check(moved.size() == 32, "SecureBytes moved target size");
    moved.resize(64);
    check(moved.size() == 64, "SecureBytes resize");
    moved.clear();
    check(moved.empty(), "SecureBytes clear");
}

void test_primitives_and_padding(const json::JsonValue& root) {
    const auto& prim = root["primitives"];
    check_hex(sha256(std::string_view("")), prim["sha256_empty"].as_string(), "sha256_empty");
    check_hex(sha256(std::string_view("abc")), prim["sha256_abc"].as_string(), "sha256_abc");

    const auto& hm = prim["hmac_sha256"];
    check_hex(hmac_sha256(from_hex(hm["key"].as_string()), from_hex(hm["data"].as_string())),
              hm["mac"].as_string(),
              "hmac_sha256");

    const auto& hk = prim["hkdf_sha256"];
    check_hex(hkdf_sha256(from_hex(hk["salt"].as_string()),
                          from_hex(hk["ikm"].as_string()),
                          from_hex(hk["info"].as_string()),
                          static_cast<size_t>(hk["len"].as_int())),
              hk["okm"].as_string(),
              "hkdf_sha256");

    // Empty salt HKDF matches 32-zero salt
    Key32 zero_salt{};
    Bytes ikm = from_hex("0b0b0b0b0b0b");
    check(hkdf_sha256({}, ikm, "info", 32) == hkdf_sha256(zero_salt, ikm, "info", 32),
          "hkdf empty salt == 32 zero bytes");

    const auto& x = prim["x25519_rfc7748"];
    Key32 priv_a = key32_from_hex(x["priv_a"].as_string());
    Key32 priv_b = key32_from_hex(x["priv_b"].as_string());
    Key32 pub_a = x25519_pub_from_priv(priv_a);
    Key32 pub_b = x25519_pub_from_priv(priv_b);
    check_hex(pub_a, x["pub_a"].as_string(), "x25519 pub_a");
    check_hex(pub_b, x["pub_b"].as_string(), "x25519 pub_b");
    check_hex(x25519_shared(priv_a, pub_b), x["shared"].as_string(), "x25519 shared a->b");
    check_hex(x25519_shared(priv_b, pub_a), x["shared"].as_string(), "x25519 shared b->a");

    // Reject all-zero / low-order X25519 public points
    Key32 all_zero{};
    check_throws([&]() { (void)x25519_shared(priv_a, all_zero); }, "x25519 reject zero pubkey");
    Key32 low_order = key32_from_hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800");
    check_throws([&]() { (void)x25519_shared(priv_a, low_order); }, "x25519 reject low-order point");

    const auto& ae = prim["chacha20_poly1305_rfc8439"];
    Key32 akey = key32_from_hex(ae["key"].as_string());
    Nonce12 anonce = nonce12_from_hex(ae["nonce"].as_string());
    Bytes aaad = from_hex(ae["aad"].as_string());
    Bytes apt = from_hex(ae["plaintext"].as_string());
    Bytes act = aead_encrypt(akey, anonce, aaad, apt);
    check_hex(act, ae["ciphertext_and_tag"].as_string(), "aead rfc8439 encrypt");
    check(aead_decrypt(akey, anonce, aaad, act) == apt, "aead rfc8439 decrypt");

    // Tamper detection
    Bytes bad_ct = act;
    bad_ct[0] ^= 0x80;
    check_throws([&]() { (void)aead_decrypt(akey, anonce, aaad, bad_ct); }, "aead tampered ct");
    Bytes bad_tag = act;
    bad_tag.back() ^= 0x01;
    check_throws([&]() { (void)aead_decrypt(akey, anonce, aaad, bad_tag); }, "aead tampered tag");
    Bytes bad_aad = aaad;
    bad_aad[0] ^= 0x01;
    check_throws([&]() { (void)aead_decrypt(akey, anonce, bad_aad, act); }, "aead tampered aad");

    const auto& pb = prim["pbkdf2_sha256"];
    check_hex(pbkdf2_hmac_sha256(pb["password"].as_string(),
                                 from_hex(pb["salt"].as_string()),
                                 pb["iterations"].as_u32(),
                                 32),
              pb["dk"].as_string(),
              "pbkdf2_sha256");

    // Padding bucket boundaries
    check(pad_bucket(Bytes(0)).size() == 256, "pad 0 -> 256");
    check(pad_bucket(Bytes(252)).size() == 256, "pad 252 -> 256");
    check(pad_bucket(Bytes(253)).size() == 1024, "pad 253 -> 1024");
    check(pad_bucket(Bytes(1020)).size() == 1024, "pad 1020 -> 1024");
    check(pad_bucket(Bytes(1021)).size() == 4096, "pad 1021 -> 4096");
    check(pad_bucket(Bytes(65532)).size() == 65536, "pad 65532 -> 65536");
    check(pad_bucket(Bytes(65533)).size() == 69632, "pad 65533 -> 69632");

    Bytes sample = from_hex("deadbeefcafebabe");
    check(unpad_bucket(pad_bucket(sample)) == sample, "pad/unpad random roundtrip");
    check(unpad_bucket(pad_bucket_zero(sample)) == sample, "pad/unpad zero roundtrip");
}

void test_identity_and_ratchet(const json::JsonValue& root) {
    const auto& id = root["identity"];
    Key32 alice_ik_priv = key32_from_hex(id["alice_ik_priv"].as_string());
    Key32 alice_ik_pub = x25519_pub_from_priv(alice_ik_priv);
    Key32 bob_ik_priv = key32_from_hex(id["bob_ik_priv"].as_string());
    Key32 bob_ik_pub = x25519_pub_from_priv(bob_ik_priv);
    Key32 bob_spk_priv = key32_from_hex(id["bob_spk_priv"].as_string());
    Key32 bob_spk_pub = x25519_pub_from_priv(bob_spk_priv);

    check_hex(alice_ik_pub, id["alice_ik_pub"].as_string(), "alice_ik_pub");
    check_hex(mailbox_id(alice_ik_pub), id["alice_mailbox"].as_string(), "alice_mailbox");
    check_hex(bob_ik_pub, id["bob_ik_pub"].as_string(), "bob_ik_pub");
    check_hex(bob_spk_pub, id["bob_spk_pub"].as_string(), "bob_spk_pub");
    check_hex(mailbox_id(bob_ik_pub), id["bob_mailbox"].as_string(), "bob_mailbox");

    check(safety_number(alice_ik_pub, bob_ik_pub) == id["safety_number"].as_string(), "safety_number");
    check(safety_number(bob_ik_pub, alice_ik_pub) == id["safety_number"].as_string(), "safety_number symmetric");

    auto emojis_ab = safety_emojis(alice_ik_pub, bob_ik_pub);
    auto emojis_ba = safety_emojis(bob_ik_pub, alice_ik_pub);
    check(emojis_ab == emojis_ba, "safety_emojis symmetric");
    for (size_t i = 0; i < 8; ++i) {
        check(emojis_ab[i] == id["safety_emojis"][i].as_string(), "safety_emojis[" + std::to_string(i) + "]");
    }

    // Golden 4-message Double Ratchet ping-pong
    const auto& rat = root["ratchet"];
    Key32 alice_ek_priv = key32_from_hex(rat["alice_ek_priv"].as_string());
    Key32 alice_ek_pub = x25519_pub_from_priv(alice_ek_priv);
    Key32 alice_dh1_priv = key32_from_hex(rat["alice_dh1_priv"].as_string());
    Key32 bob_dh1_priv = key32_from_hex(rat["bob_dh1_priv"].as_string());
    Key32 pq_psk = key32_from_hex(rat["pq_psk"].as_string());

    auto alice = RatchetSession::init_initiator(alice_ik_priv, bob_ik_pub, bob_spk_pub, pq_psk, alice_ek_priv);
    auto bob = RatchetSession::init_responder(bob_ik_priv, bob_spk_priv, alice_ik_pub, alice_ek_pub, pq_psk);
    check_hex(alice.rk0(), rat["rk0"].as_string(), "ratchet alice rk0");
    check_hex(bob.rk0(), rat["rk0"].as_string(), "ratchet bob rk0");

    const auto& msgs = rat["messages"].as_array();
    Bytes m0 = alice.encrypt(msgs[0]["plaintext"].as_string(), true);
    check_hex(m0, msgs[0]["wire"].as_string(), "ratchet m0 exact wire");
    Bytes d0 = bob.decrypt(m0, bob_dh1_priv);
    check(std::string(d0.begin(), d0.end()) == msgs[0]["plaintext"].as_string(), "ratchet m0 decrypt");

    Bytes m1 = alice.encrypt(msgs[1]["plaintext"].as_string(), true);
    check_hex(m1, msgs[1]["wire"].as_string(), "ratchet m1 exact wire");
    Bytes d1 = bob.decrypt(m1);
    check(std::string(d1.begin(), d1.end()) == msgs[1]["plaintext"].as_string(), "ratchet m1 decrypt");

    Bytes m2 = bob.encrypt(msgs[2]["plaintext"].as_string(), true);
    check_hex(m2, msgs[2]["wire"].as_string(), "ratchet m2 exact wire");
    Bytes d2 = alice.decrypt(m2, alice_dh1_priv);
    check(std::string(d2.begin(), d2.end()) == msgs[2]["plaintext"].as_string(), "ratchet m2 decrypt");

    Bytes m3 = alice.encrypt(msgs[3]["plaintext"].as_string(), true);
    check_hex(m3, msgs[3]["wire"].as_string(), "ratchet m3 exact wire");
    Bytes d3 = bob.decrypt(m3);
    check(std::string(d3.begin(), d3.end()) == msgs[3]["plaintext"].as_string(), "ratchet m3 decrypt");

    // Out-of-order skipped keys (same chain AND across DH ratchet step!)
    auto a_kp = x25519_generate_keypair();
    auto b_ik = x25519_generate_keypair();
    auto b_spk = x25519_generate_keypair();
    auto s_alice = RatchetSession::init_initiator(a_kp.priv.bytes, b_ik.pub, b_spk.pub);
    Bytes ooo0 = s_alice.encrypt("msg-0");
    Bytes ooo1 = s_alice.encrypt("msg-1");
    Bytes ooo2 = s_alice.encrypt("msg-2");
    Bytes ooo3 = s_alice.encrypt("msg-3");

    Key32 s_alice_ek{};
    std::memcpy(s_alice_ek.data(), ooo0.data(), 32);
    auto s_bob = RatchetSession::init_responder(b_ik.priv.bytes, b_spk.priv.bytes, a_kp.pub, s_alice_ek);

    // Deliver ooo2 first (skips 0 and 1)
    Bytes dec2 = s_bob.decrypt(ooo2);
    check(std::string(dec2.begin(), dec2.end()) == "msg-2", "ooo decrypt msg-2 first");
    check(s_bob.skipped_count() == 2, "ooo stored 2 skipped keys");

    // Forged message must not corrupt state
    Bytes forged = ooo3;
    forged.back() ^= 0xFF;
    check_throws([&]() { (void)s_bob.decrypt(forged); }, "forged ratchet msg rejected");

    // Bob replies, Alice ratchets and sends on a new DH chain BEFORE Bob receives ooo0, ooo1, ooo3
    Bytes bob_reply = s_bob.encrypt("bob-reply");
    Bytes dec_br = s_alice.decrypt(bob_reply);
    check(std::string(dec_br.begin(), dec_br.end()) == "bob-reply", "ooo bob reply decrypted");
    Bytes alice_new_chain = s_alice.encrypt("alice-after-dh-ratchet");

    // Bob receives alice_new_chain (must skip ooo3 into skipped_keys using PN=4!)
    Bytes dec_anc = s_bob.decrypt(alice_new_chain);
    check(std::string(dec_anc.begin(), dec_anc.end()) == "alice-after-dh-ratchet", "ooo new DH chain msg");
    check(s_bob.skipped_count() == 3, "ooo stored skipped key from prev chain via PN");

    // Now delayed ooo0, ooo3, ooo1 all arrive out of order and decrypt cleanly!
    Bytes dec0 = s_bob.decrypt(ooo0);
    Bytes dec3 = s_bob.decrypt(ooo3);
    Bytes dec1 = s_bob.decrypt(ooo1);
    check(std::string(dec0.begin(), dec0.end()) == "msg-0", "ooo delayed msg-0");
    check(std::string(dec3.begin(), dec3.end()) == "msg-3", "ooo delayed msg-3 across DH ratchet");
    check(std::string(dec1.begin(), dec1.end()) == "msg-1", "ooo delayed msg-1");
    check(s_bob.skipped_count() == 0, "ooo all skipped keys consumed");

    // Replay of ooo0 must fail
    check_throws([&]() { (void)s_bob.decrypt(ooo0); }, "ooo replay rejected");
}

void test_sealed_onion_vault(const json::JsonValue& root) {
    const auto& id = root["identity"];
    Key32 alice_ik_priv = key32_from_hex(id["alice_ik_priv"].as_string());
    Key32 bob_ik_priv = key32_from_hex(id["bob_ik_priv"].as_string());

    // Sealed Sender golden vector
    const auto& ss = root["sealed_sender"];
    Key32 eph_priv = key32_from_hex(ss["eph_priv"].as_string());
    Key32 rec_pub = key32_from_hex(ss["recipient_ik_pub"].as_string());
    Key32 snd_pub = key32_from_hex(ss["sender_ik_pub"].as_string());
    Bytes inner = from_hex(ss["inner_ratchet_msg"].as_string());
    Bytes sealed = seal_envelope(rec_pub, snd_pub, static_cast<uint8_t>(ss["flags"].as_int()), inner, eph_priv, true);
    check_hex(sealed, ss["sealed_blob"].as_string(), "sealed_sender exact blob");

    UnsealedEnvelope env = unseal_envelope(bob_ik_priv, sealed);
    check(env.version == 1 && env.flags == 1, "sealed_sender unseal header");
    check(env.sender_ik_pub == snd_pub, "sealed_sender sender_ik_pub");
    check(env.payload == inner, "sealed_sender payload");
    check_throws([&]() { (void)unseal_envelope(alice_ik_priv, sealed); }, "sealed wrong recipient key");

    // Chaff envelope
    Bytes chaff = seal_envelope(rec_pub, snd_pub, VL1S_FLAG_CHAFF, random_bytes(64));
    UnsealedEnvelope chaff_env = unseal_envelope(bob_ik_priv, chaff);
    check((chaff_env.flags & VL1S_FLAG_CHAFF) != 0, "sealed chaff flag preserved");

    // Onion Routing golden vector
    const auto& on = root["onion"];
    Key32 relay_priv = key32_from_hex(on["relay_priv"].as_string());
    Key32 relay_pub = key32_from_hex(on["relay_pub"].as_string());
    Key32 onion_eph = key32_from_hex(on["eph_priv"].as_string());
    Key32 dest_mb = key32_from_hex(on["dest_mailbox"].as_string());
    Bytes onion_blob = onion_wrap(relay_pub, dest_mb, sealed, onion_eph);
    check_hex(onion_blob, on["onion_blob"].as_string(), "onion exact blob");

    OnionLayer layer = onion_unwrap(relay_priv, onion_blob);
    check(layer.is_final && layer.dest_mailbox == dest_mb && layer.payload == sealed, "onion golden unwrap");

    // Multi-hop 3-relay onion wrap/unwrap
    auto r1 = x25519_generate_keypair();
    auto r2 = x25519_generate_keypair();
    auto r3 = x25519_generate_keypair();
    Bytes hop3 = onion_wrap(r3.pub, dest_mb, sealed);
    Bytes hop2 = onion_wrap_forward(r2.pub, "relay3.velvetlock.local:7777", hop3);
    Bytes hop1 = onion_wrap_forward(r1.pub, "relay2.velvetlock.local:7777", hop2);

    OnionLayer l1 = onion_unwrap(r1.priv.bytes, hop1);
    check(!l1.is_final && l1.next_hop == "relay2.velvetlock.local:7777", "multi-hop peel layer 1");
    OnionLayer l2 = onion_unwrap(r2.priv.bytes, l1.payload);
    check(!l2.is_final && l2.next_hop == "relay3.velvetlock.local:7777", "multi-hop peel layer 2");
    OnionLayer l3 = onion_unwrap(r3.priv.bytes, l2.payload);
    check(l3.is_final && l3.dest_mailbox == dest_mb && l3.payload == sealed, "multi-hop peel layer 3");

    // Vault golden vector
    const auto& vt = root["vault"];
    std::string vpt = vt["plaintext"].as_string();
    Bytes vblob = vault_encrypt(vt["password"].as_string(),
                                std::span<const uint8_t>(
                                    reinterpret_cast<const uint8_t*>(vpt.data()), vpt.size()),
                                vt["iterations"].as_u32(),
                                salt16_from_hex(vt["salt"].as_string()),
                                nonce12_from_hex(vt["nonce"].as_string()));
    check_hex(vblob, vt["vault_blob"].as_string(), "vault exact blob");

    Bytes vdec = vault_decrypt(vt["password"].as_string(), vblob);
    check(std::string(vdec.begin(), vdec.end()) == vpt, "vault golden decrypt");
    check_throws([&]() { (void)vault_decrypt("wrong-password", vblob); }, "vault wrong password");
    Bytes bad_vault = vblob;
    bad_vault[23] ^= 0x01; // tamper iterations (1000 -> 1001) in AAD header
    check_throws([&]() { (void)vault_decrypt(vt["password"].as_string(), bad_vault); }, "vault header tamper");
    Bytes dos_vault = vblob;
    dos_vault[20] ^= 0x01; // absurd 16.7M iterations rejected immediately (DoS guard)
    check_throws([&]() { (void)vault_decrypt(vt["password"].as_string(), dos_vault); }, "vault iteration DoS guard");
}

void test_group_armor_stego() {
    // Group Sender Keys
    auto creator = GroupSenderKey::generate("grp_velvet_42");
    GroupSenderKey member1(creator.gid(), creator.chain_key(), 0);
    GroupSenderKey member2(creator.gid(), creator.chain_key(), 0);

    auto g0 = creator.encrypt("{\"body\":\"group msg 0\"}");
    auto g1 = creator.encrypt("{\"body\":\"group msg 1\"}");
    auto g2 = creator.encrypt("{\"body\":\"group msg 2\"}");

    // In-order for member1
    Bytes m1_0 = member1.decrypt(g0.iter, g0.ciphertext);
    Bytes m1_1 = member1.decrypt(g1.iter, g1.ciphertext);
    Bytes m1_2 = member1.decrypt(g2.iter, g2.ciphertext);
    check(std::string(m1_0.begin(), m1_0.end()) == "{\"body\":\"group msg 0\"}", "group in-order 0");
    check(std::string(m1_1.begin(), m1_1.end()) == "{\"body\":\"group msg 1\"}", "group in-order 1");
    check(std::string(m1_2.begin(), m1_2.end()) == "{\"body\":\"group msg 2\"}", "group in-order 2");

    // Out-of-order for member2 (g2, g0, g1) + replay check
    Bytes m2_2 = member2.decrypt(g2.iter, g2.ciphertext);
    Bytes m2_0 = member2.decrypt(g0.iter, g0.ciphertext);
    Bytes m2_1 = member2.decrypt(g1.iter, g1.ciphertext);
    check(std::string(m2_2.begin(), m2_2.end()) == "{\"body\":\"group msg 2\"}", "group ooo 2");
    check(std::string(m2_0.begin(), m2_0.end()) == "{\"body\":\"group msg 0\"}", "group ooo 0");
    check(std::string(m2_1.begin(), m2_1.end()) == "{\"body\":\"group msg 1\"}", "group ooo 1");
    check_throws([&]() { (void)member2.decrypt(g0.iter, g0.ciphertext); }, "group replay rejected");

    // Wrong gid AAD rejected
    GroupSenderKey wrong_gid("grp_other", creator.chain_key(), creator.iteration());
    auto g3 = creator.encrypt("secret");
    check_throws([&]() { (void)wrong_gid.decrypt(g3.iter, g3.ciphertext); }, "group wrong gid rejected");

    // ASCII Armor
    Bytes payload = random_bytes(273);
    std::string armored = armor_encode(payload);
    check(armored.find("-----BEGIN VELVETLOCK MESSAGE-----") == 0, "armor header");
    check(armor_decode(armored) == payload, "armor decode roundtrip");

    // Zero-Width Stego (ASCII, CJK UTF-8, Emoji 4-byte UTF-8, empty payload, full 0..255 bytes)
    Bytes all_bytes(256);
    for (size_t i = 0; i < 256; ++i) all_bytes[i] = static_cast<uint8_t>(i);
    std::string stego_ascii = stego_encode("Hello VelvetLock!", all_bytes);
    check(stego_decode(stego_ascii) == all_bytes, "stego ASCII cover all 256 byte values");
    check(stego_ascii[0] == 'H', "stego inserted after first ASCII char");

    std::string stego_cjk = stego_encode("贴贴嘛~今晚聊点秘密", payload);
    check(stego_decode(stego_cjk) == payload, "stego CJK 3-byte UTF-8 cover");

    std::string stego_emoji = stego_encode("\xF0\x9F\x94\x92 Locked cover", payload);
    check(stego_decode(stego_emoji) == payload, "stego Emoji 4-byte UTF-8 cover");

    std::string stego_empty = stego_encode("empty", Bytes{});
    check(stego_decode(stego_empty).empty(), "stego empty secret");
}

void test_c_abi_ffi(const json::JsonValue& root) {
    check(vl_init() == VL_OK, "ffi vl_init");
    check(std::strcmp(vl_version(), "1.0.0") == 0, "ffi vl_version");

    // Keygen + X25519
    uint8_t priv1[32], pub1[32], priv2[32], pub2[32], s12[32], s21[32];
    check(vl_keygen(priv1, pub1) == VL_OK, "ffi vl_keygen 1");
    check(vl_keygen(priv2, pub2) == VL_OK, "ffi vl_keygen 2");
    check(vl_x25519_shared(priv1, pub2, s12) == VL_OK, "ffi vl_x25519_shared 12");
    check(vl_x25519_shared(priv2, pub1, s21) == VL_OK, "ffi vl_x25519_shared 21");
    check(std::memcmp(s12, s21, 32) == 0, "ffi shared secret symmetry");

    // Reject zero point via FFI
    uint8_t zeros[32] = {0};
    check(vl_x25519_shared(priv1, zeros, s12) == VL_ERR_CRYPTO, "ffi reject zero X25519");

    // Golden primitives via FFI
    const auto& prim = root["primitives"];
    uint8_t hash_out[32];
    check(vl_sha256(reinterpret_cast<const uint8_t*>("abc"), 3, hash_out) == VL_OK, "ffi sha256");
    check_hex(hash_out, prim["sha256_abc"].as_string(), "ffi sha256_abc");

    Bytes hm_k = from_hex(prim["hmac_sha256"]["key"].as_string());
    Bytes hm_d = from_hex(prim["hmac_sha256"]["data"].as_string());
    uint8_t mac_out[32];
    check(vl_hmac_sha256(hm_k.data(), hm_k.size(), hm_d.data(), hm_d.size(), mac_out) == VL_OK, "ffi hmac");
    check_hex(mac_out, prim["hmac_sha256"]["mac"].as_string(), "ffi hmac vector");

    Bytes hk_s = from_hex(prim["hkdf_sha256"]["salt"].as_string());
    Bytes hk_i = from_hex(prim["hkdf_sha256"]["ikm"].as_string());
    Bytes hk_info = from_hex(prim["hkdf_sha256"]["info"].as_string());
    Bytes hk_out(static_cast<size_t>(prim["hkdf_sha256"]["len"].as_int()));
    check(vl_hkdf_sha256(hk_s.data(), hk_s.size(), hk_i.data(), hk_i.size(),
                         hk_info.data(), hk_info.size(), hk_out.data(), hk_out.size()) == VL_OK,
          "ffi hkdf");
    check_hex(hk_out, prim["hkdf_sha256"]["okm"].as_string(), "ffi hkdf vector");

    const auto& pb = prim["pbkdf2_sha256"];
    std::string pb_pw = pb["password"].as_string();
    Bytes pb_salt = from_hex(pb["salt"].as_string());
    uint8_t dk_out[32];
    check(vl_pbkdf2_hmac_sha256(reinterpret_cast<const uint8_t*>(pb_pw.data()), pb_pw.size(),
                                pb_salt.data(), pb_salt.size(), pb["iterations"].as_u32(),
                                dk_out, 32) == VL_OK,
          "ffi pbkdf2");
    check_hex(dk_out, pb["dk"].as_string(), "ffi pbkdf2 vector");

    // AEAD via FFI (including buffer size query)
    const auto& ae = prim["chacha20_poly1305_rfc8439"];
    Key32 akey = key32_from_hex(ae["key"].as_string());
    Nonce12 anonce = nonce12_from_hex(ae["nonce"].as_string());
    Bytes aaad = from_hex(ae["aad"].as_string());
    Bytes apt = from_hex(ae["plaintext"].as_string());

    size_t ct_len = 0;
    check(vl_aead_encrypt(akey.data(), anonce.data(), aaad.data(), aaad.size(),
                          apt.data(), apt.size(), nullptr, &ct_len) == VL_ERR_BUFFER_TOO_SMALL,
          "ffi aead size query");
    Bytes ct_buf(ct_len);
    check(vl_aead_encrypt(akey.data(), anonce.data(), aaad.data(), aaad.size(),
                          apt.data(), apt.size(), ct_buf.data(), &ct_len) == VL_OK,
          "ffi aead encrypt");
    check_hex(ct_buf, ae["ciphertext_and_tag"].as_string(), "ffi aead encrypt vector");

    size_t pt_len = apt.size();
    Bytes pt_buf(pt_len);
    check(vl_aead_decrypt(akey.data(), anonce.data(), aaad.data(), aaad.size(),
                          ct_buf.data(), ct_buf.size(), pt_buf.data(), &pt_len) == VL_OK,
          "ffi aead decrypt");
    check(pt_buf == apt, "ffi aead decrypt match");

    // Mailbox + Safety Number + Safety Emojis via FFI
    const auto& id = root["identity"];
    Key32 alice_pub = key32_from_hex(id["alice_ik_pub"].as_string());
    Key32 bob_pub = key32_from_hex(id["bob_ik_pub"].as_string());
    uint8_t mb_out[32];
    check(vl_mailbox_id(alice_pub.data(), mb_out) == VL_OK, "ffi mailbox_id");
    check_hex(mb_out, id["alice_mailbox"].as_string(), "ffi alice_mailbox");

    char sn_buf[VL_SAFETY_NUM_MIN_CAP];
    check(vl_safety_number(alice_pub.data(), bob_pub.data(), sn_buf, sizeof(sn_buf)) == VL_OK, "ffi safety_number");
    check(std::string(sn_buf) == id["safety_number"].as_string(), "ffi safety_number match");

    char em_buf[VL_SAFETY_EMOJI_MIN_CAP];
    check(vl_safety_emojis(alice_pub.data(), bob_pub.data(), em_buf, sizeof(em_buf)) == VL_OK, "ffi safety_emojis");
    check(std::strlen(em_buf) > 0, "ffi safety_emojis non-empty");

    // Sealed Sender via FFI
    const char* msg_text = "ffi-sealed-payload";
    size_t sealed_len = 0;
    check(vl_seal_envelope(pub2, pub1, 0x01,
                           reinterpret_cast<const uint8_t*>(msg_text), std::strlen(msg_text),
                           nullptr, &sealed_len) == VL_ERR_BUFFER_TOO_SMALL,
          "ffi seal size query");
    Bytes sealed_buf(sealed_len);
    check(vl_seal_envelope(pub2, pub1, 0x01,
                           reinterpret_cast<const uint8_t*>(msg_text), std::strlen(msg_text),
                           sealed_buf.data(), &sealed_len) == VL_OK,
          "ffi seal");
    sealed_buf.resize(sealed_len);

    uint8_t ver = 0, flags = 0, sender_out[32];
    Bytes unsealed_buf(256);
    size_t unsealed_len = unsealed_buf.size();
    check(vl_unseal_envelope(priv2, sealed_buf.data(), sealed_buf.size(),
                             &ver, &flags, sender_out, unsealed_buf.data(), &unsealed_len) == VL_OK,
          "ffi unseal");
    check(ver == 1 && flags == 1 && std::memcmp(sender_out, pub1, 32) == 0, "ffi unseal metadata");
    check(std::string(unsealed_buf.begin(), unsealed_buf.begin() + static_cast<std::ptrdiff_t>(unsealed_len)) == msg_text,
          "ffi unseal payload");

    // Vault via FFI
    const char* pw = "ffi-vault-pass";
    const char* vdata = "{\"ok\":true}";
    size_t vlen = 0;
    check(vl_vault_encrypt(pw, std::strlen(pw),
                           reinterpret_cast<const uint8_t*>(vdata), std::strlen(vdata),
                           1000, nullptr, &vlen) == VL_ERR_BUFFER_TOO_SMALL,
          "ffi vault encrypt size query");
    Bytes vbuf(vlen);
    check(vl_vault_encrypt(pw, std::strlen(pw),
                           reinterpret_cast<const uint8_t*>(vdata), std::strlen(vdata),
                           1000, vbuf.data(), &vlen) == VL_OK,
          "ffi vault encrypt");
    Bytes vout(64);
    size_t vout_len = vout.size();
    check(vl_vault_decrypt(pw, std::strlen(pw), vbuf.data(), vlen, vout.data(), &vout_len) == VL_OK,
          "ffi vault decrypt");
    check(std::string(vout.begin(), vout.begin() + static_cast<std::ptrdiff_t>(vout_len)) == vdata,
          "ffi vault roundtrip");

    // vl_memzero
    vl_memzero(priv1, sizeof(priv1));
    uint8_t zero_acc = 0;
    for (uint8_t b : priv1) zero_acc |= b;
    check(zero_acc == 0, "ffi vl_memzero");
}

void test_loopback_client_framing() {
    // Minimal in-process TCP mock relay verifying VL1 wire framing in client.cpp
    int srv = ::socket(AF_INET, SOCK_STREAM, 0);
    check(srv >= 0, "mock relay socket");
    int one = 1;
    ::setsockopt(srv, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0; // ephemeral port
    check(::bind(srv, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) == 0, "mock relay bind");
    socklen_t alen = sizeof(addr);
    check(::getsockname(srv, reinterpret_cast<sockaddr*>(&addr), &alen) == 0, "mock relay getsockname");
    uint16_t port = ntohs(addr.sin_port);
    check(::listen(srv, 4) == 0, "mock relay listen");

    auto relay_kp = x25519_generate_keypair();
    std::atomic<bool> ok{true};

    std::thread server_thread([&]() {
        int cfd = ::accept(srv, nullptr, nullptr);
        if (cfd < 0) { ok = false; ::close(srv); return; }

        auto read_n = [&](uint8_t* dst, size_t n) -> bool {
            size_t got = 0;
            while (got < n) {
                ssize_t r = ::recv(cfd, dst + got, n - got, 0);
                if (r <= 0) return false;
                got += static_cast<size_t>(r);
            }
            return true;
        };
        auto write_frame = [&](uint8_t type, const Bytes& body) {
            Bytes wire(5 + body.size());
            write_u32_be(wire.data(), static_cast<uint32_t>(1 + body.size()));
            wire[4] = type;
            if (!body.empty()) std::memcpy(wire.data() + 5, body.data(), body.size());
            size_t sent = 0;
            while (sent < wire.size()) {
                ssize_t w = ::send(cfd, wire.data() + sent, wire.size() - sent, MSG_NOSIGNAL);
                if (w <= 0) break;
                sent += static_cast<size_t>(w);
            }
        };

        for (;;) {
            uint8_t len_be[4];
            if (!read_n(len_be, 4)) break;
            uint32_t flen = read_u32_be(len_be);
            Bytes frame(flen);
            if (!read_n(frame.data(), flen)) break;
            uint8_t type = frame[0];
            if (type == wire::TYPE_REGISTER) {
                Bytes ack(9, 0);
                write_frame(wire::TYPE_ACK, ack);
            } else if (type == wire::TYPE_PING && frame.size() == 9) {
                Bytes body(frame.begin() + 1, frame.end());
                write_frame(wire::TYPE_PONG, body);
            } else if (type == wire::TYPE_RELAY_INFO_REQ) {
                Bytes body(40, 0);
                std::memcpy(body.data(), relay_kp.pub.data(), 32);
                write_u32_be(body.data() + 32, 3);
                write_u32_be(body.data() + 36, 7);
                write_frame(wire::TYPE_RELAY_INFO_RESP, body);
            } else if (type == wire::TYPE_SEND) {
                Bytes ack(9, 0);
                write_u64_be(ack.data(), 42);
                ack[8] = wire::ACK_OK;
                write_frame(wire::TYPE_ACK, ack);
                // Echo back as DELIVER
                Bytes deliv(16 + (frame.size() - 37));
                write_u64_be(deliv.data(), 42);
                write_u64_be(deliv.data() + 8, 1734278400000ULL);
                std::memcpy(deliv.data() + 16, frame.data() + 37, frame.size() - 37);
                write_frame(wire::TYPE_DELIVER, deliv);
            } else if (type == wire::TYPE_ACK) {
                // Client ACK for DELIVER
            }
        }
        ::close(cfd);
        ::close(srv);
    });

    RelayClient client;
    client.connect("127.0.0.1", port, 3000);
    auto kp = x25519_generate_keypair();
    Key32 mb = mailbox_id(kp.pub);
    client.register_mailbox(mb, 3000);
    check(client.ping(0x1122334455667788ULL, 3000) == 0x1122334455667788ULL, "client ping/pong");
    RelayInfo info = client.relay_info(3000);
    check(info.relay_pub == relay_kp.pub && info.active_mailboxes == 3 && info.queued_blobs == 7,
          "client relay_info");

    Bytes blob = from_hex("564c315300112233");
    AckResponse ack = client.send_blob(mb, 60, blob, 3000);
    check(ack.msg_id == 42 && ack.status == wire::ACK_OK, "client send_blob ack");
    DeliverMessage deliv = client.recv_deliver(3000, true);
    check(deliv.msg_id == 42 && deliv.timestamp_ms == 1734278400000ULL && deliv.blob == blob,
          "client recv_deliver");
    client.close();

    server_thread.join();
    check(ok.load(), "mock relay server thread ok");
}

} // namespace

int main(int argc, char** argv) {
    try {
        init_crypto();
        std::string vec_path = find_vectors_path(argc, argv);
        auto root = json::parse_file(vec_path);

        test_secure_bytes();
        test_primitives_and_padding(root);
        test_identity_and_ratchet(root);
        test_sealed_onion_vault(root);
        test_group_armor_stego();
        test_c_abi_ffi(root);
        test_loopback_client_framing();

        std::cout << "ALL_TESTS_PASSED (" << g_passed << " assertions verified against " << vec_path << ")\n";
        return 0;
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << "\n";
        return 1;
    }
}
