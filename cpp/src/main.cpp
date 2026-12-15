#include <velvetlock/client.hpp>
#include <velvetlock/crypto.hpp>
#include <velvetlock/ffi.h>
#include <velvetlock/json_mini.hpp>

#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <map>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using namespace velvetlock;
using SteadyClock = std::chrono::steady_clock;

constexpr const char* kDefaultVectorsPath = "/home/yqloss/Projects/AISLOP/spec/vectors.json";
constexpr const char* kDefaultStickersPath = "/home/yqloss/Projects/AISLOP/spec/stickers.json";

std::string resolve_spec_path(const std::string& explicit_path,
                              const char* default_abs,
                              const char* fallback_rel) {
    if (!explicit_path.empty()) return explicit_path;
    if (std::filesystem::exists(default_abs)) return default_abs;
    if (std::filesystem::exists(fallback_rel)) return fallback_rel;
    return default_abs;
}

void require_eq(bool cond, const std::string& msg) {
    if (!cond) {
        throw std::runtime_error("SELFTEST FAILED: " + msg);
    }
}

void require_hex_eq(std::span<const uint8_t> actual,
                    const std::string& expected_hex,
                    const std::string& label) {
    std::string act_hex = to_hex(actual);
    if (act_hex != expected_hex) {
        throw std::runtime_error("SELFTEST MISMATCH [" + label + "]\n  expected: " +
                                 expected_hex + "\n  actual:   " + act_hex);
    }
}

int cmd_selftest(const std::vector<std::string>& args) {
    std::string vectors_path;
    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--vectors" && i + 1 < args.size()) {
            vectors_path = args[++i];
        } else {
            throw std::runtime_error("Unknown argument to selftest: " + args[i]);
        }
    }
    vectors_path = resolve_spec_path(vectors_path, kDefaultVectorsPath, "../spec/vectors.json");

    auto root = json::parse_file(vectors_path);

    // 1. Primitives
    const auto& prim = root["primitives"];
    require_hex_eq(sha256(std::string_view("")), prim["sha256_empty"].as_string(), "sha256_empty");
    require_hex_eq(sha256(std::string_view("abc")), prim["sha256_abc"].as_string(), "sha256_abc");

    {
        const auto& hm = prim["hmac_sha256"];
        auto mac = hmac_sha256(from_hex(hm["key"].as_string()), from_hex(hm["data"].as_string()));
        require_hex_eq(mac, hm["mac"].as_string(), "hmac_sha256");
    }

    {
        const auto& hk = prim["hkdf_sha256"];
        auto okm = hkdf_sha256(from_hex(hk["salt"].as_string()),
                               from_hex(hk["ikm"].as_string()),
                               from_hex(hk["info"].as_string()),
                               static_cast<size_t>(hk["len"].as_int()));
        require_hex_eq(okm, hk["okm"].as_string(), "hkdf_sha256");
    }

    {
        const auto& x = prim["x25519_rfc7748"];
        Key32 priv_a = key32_from_hex(x["priv_a"].as_string());
        Key32 priv_b = key32_from_hex(x["priv_b"].as_string());
        Key32 pub_a = x25519_pub_from_priv(priv_a);
        Key32 pub_b = x25519_pub_from_priv(priv_b);
        require_hex_eq(pub_a, x["pub_a"].as_string(), "x25519 pub_a");
        require_hex_eq(pub_b, x["pub_b"].as_string(), "x25519 pub_b");
        Key32 s_ab = x25519_shared(priv_a, pub_b);
        Key32 s_ba = x25519_shared(priv_b, pub_a);
        require_hex_eq(s_ab, x["shared"].as_string(), "x25519 shared ab");
        require_hex_eq(s_ba, x["shared"].as_string(), "x25519 shared ba");
    }

    {
        const auto& ae = prim["chacha20_poly1305_rfc8439"];
        Key32 key = key32_from_hex(ae["key"].as_string());
        Nonce12 nonce = nonce12_from_hex(ae["nonce"].as_string());
        Bytes aad = from_hex(ae["aad"].as_string());
        Bytes pt = from_hex(ae["plaintext"].as_string());
        Bytes ct = aead_encrypt(key, nonce, aad, pt);
        require_hex_eq(ct, ae["ciphertext_and_tag"].as_string(), "aead encrypt");
        Bytes dec = aead_decrypt(key, nonce, aad, ct);
        require_eq(dec == pt, "aead decrypt mismatch");
    }

    {
        const auto& pb = prim["pbkdf2_sha256"];
        Bytes dk = pbkdf2_hmac_sha256(pb["password"].as_string(),
                                      from_hex(pb["salt"].as_string()),
                                      pb["iterations"].as_u32(),
                                      32);
        require_hex_eq(dk, pb["dk"].as_string(), "pbkdf2_sha256");
    }

    // 2. Identity, Mailbox & Safety Numbers
    const auto& id = root["identity"];
    Key32 alice_ik_priv = key32_from_hex(id["alice_ik_priv"].as_string());
    Key32 alice_ik_pub = x25519_pub_from_priv(alice_ik_priv);
    require_hex_eq(alice_ik_pub, id["alice_ik_pub"].as_string(), "alice_ik_pub");
    require_hex_eq(mailbox_id(alice_ik_pub), id["alice_mailbox"].as_string(), "alice_mailbox");

    Key32 bob_ik_priv = key32_from_hex(id["bob_ik_priv"].as_string());
    Key32 bob_ik_pub = x25519_pub_from_priv(bob_ik_priv);
    require_hex_eq(bob_ik_pub, id["bob_ik_pub"].as_string(), "bob_ik_pub");

    Key32 bob_spk_priv = key32_from_hex(id["bob_spk_priv"].as_string());
    Key32 bob_spk_pub = x25519_pub_from_priv(bob_spk_priv);
    require_hex_eq(bob_spk_pub, id["bob_spk_pub"].as_string(), "bob_spk_pub");
    require_hex_eq(mailbox_id(bob_ik_pub), id["bob_mailbox"].as_string(), "bob_mailbox");

    require_eq(safety_number(alice_ik_pub, bob_ik_pub) == id["safety_number"].as_string(),
               "safety_number(alice, bob)");
    require_eq(safety_number(bob_ik_pub, alice_ik_pub) == id["safety_number"].as_string(),
               "safety_number symmetry");

    auto emojis = safety_emojis(alice_ik_pub, bob_ik_pub);
    const auto& exp_emojis = id["safety_emojis"].as_array();
    require_eq(exp_emojis.size() == 8, "expected 8 safety emojis");
    for (size_t i = 0; i < 8; ++i) {
        require_eq(emojis[i] == exp_emojis[i].as_string(),
                   "safety_emojis[" + std::to_string(i) + "]");
    }

    // 3. Double Ratchet 4-message vector
    const auto& rat = root["ratchet"];
    Key32 alice_ek_priv = key32_from_hex(rat["alice_ek_priv"].as_string());
    Key32 alice_ek_pub = x25519_pub_from_priv(alice_ek_priv);
    Key32 alice_dh1_priv = key32_from_hex(rat["alice_dh1_priv"].as_string());
    Key32 bob_dh1_priv = key32_from_hex(rat["bob_dh1_priv"].as_string());
    Key32 pq_psk = key32_from_hex(rat["pq_psk"].as_string());

    require_hex_eq(alice_ek_pub, rat["alice_ek_pub"].as_string(), "alice_ek_pub");
    require_hex_eq(x25519_pub_from_priv(alice_dh1_priv), rat["alice_dh1_pub"].as_string(), "alice_dh1_pub");
    require_hex_eq(x25519_pub_from_priv(bob_dh1_priv), rat["bob_dh1_pub"].as_string(), "bob_dh1_pub");

    auto alice = RatchetSession::init_initiator(alice_ik_priv, bob_ik_pub, bob_spk_pub, pq_psk, alice_ek_priv);
    auto bob = RatchetSession::init_responder(bob_ik_priv, bob_spk_priv, alice_ik_pub, alice_ek_pub, pq_psk);
    require_hex_eq(alice.rk0(), rat["rk0"].as_string(), "alice rk0");
    require_hex_eq(bob.rk0(), rat["rk0"].as_string(), "bob rk0");

    const auto& msgs = rat["messages"].as_array();
    require_eq(msgs.size() == 4, "expected 4 ratchet messages");

    // m0: Alice -> Bob
    {
        std::string pt = msgs[0]["plaintext"].as_string();
        Bytes wire = alice.encrypt(pt, true);
        require_hex_eq(wire, msgs[0]["wire"].as_string(), "ratchet m0 wire");
        Bytes dec = bob.decrypt(wire, bob_dh1_priv);
        require_eq(std::string(dec.begin(), dec.end()) == pt, "ratchet m0 decrypt");
    }
    // m1: Alice -> Bob
    {
        std::string pt = msgs[1]["plaintext"].as_string();
        Bytes wire = alice.encrypt(pt, true);
        require_hex_eq(wire, msgs[1]["wire"].as_string(), "ratchet m1 wire");
        Bytes dec = bob.decrypt(wire);
        require_eq(std::string(dec.begin(), dec.end()) == pt, "ratchet m1 decrypt");
    }
    // m2: Bob -> Alice
    {
        std::string pt = msgs[2]["plaintext"].as_string();
        Bytes wire = bob.encrypt(pt, true);
        require_hex_eq(wire, msgs[2]["wire"].as_string(), "ratchet m2 wire");
        Bytes dec = alice.decrypt(wire, alice_dh1_priv);
        require_eq(std::string(dec.begin(), dec.end()) == pt, "ratchet m2 decrypt");
    }
    // m3: Alice -> Bob
    {
        std::string pt = msgs[3]["plaintext"].as_string();
        Bytes wire = alice.encrypt(pt, true);
        require_hex_eq(wire, msgs[3]["wire"].as_string(), "ratchet m3 wire");
        Bytes dec = bob.decrypt(wire);
        require_eq(std::string(dec.begin(), dec.end()) == pt, "ratchet m3 decrypt");
    }

    // 4. Sealed Sender (VL1S)
    const auto& ss = root["sealed_sender"];
    Key32 seal_eph_priv = key32_from_hex(ss["eph_priv"].as_string());
    require_hex_eq(x25519_pub_from_priv(seal_eph_priv), ss["eph_pub"].as_string(), "sealed eph_pub");
    Bytes inner_m0 = from_hex(ss["inner_ratchet_msg"].as_string());
    Bytes sealed = seal_envelope(key32_from_hex(ss["recipient_ik_pub"].as_string()),
                                 key32_from_hex(ss["sender_ik_pub"].as_string()),
                                 static_cast<uint8_t>(ss["flags"].as_int()),
                                 inner_m0,
                                 seal_eph_priv,
                                 true);
    require_hex_eq(sealed, ss["sealed_blob"].as_string(), "sealed_blob");
    UnsealedEnvelope unsealed = unseal_envelope(bob_ik_priv, sealed);
    require_eq(unsealed.version == 1, "unsealed version");
    require_eq(unsealed.flags == static_cast<uint8_t>(ss["flags"].as_int()), "unsealed flags");
    require_hex_eq(unsealed.sender_ik_pub, ss["sender_ik_pub"].as_string(), "unsealed sender_ik_pub");
    require_eq(unsealed.payload == inner_m0, "unsealed inner_ratchet_msg");

    // 5. Onion Routing (VL1O)
    const auto& on = root["onion"];
    Key32 relay_priv = key32_from_hex(on["relay_priv"].as_string());
    Key32 relay_pub = x25519_pub_from_priv(relay_priv);
    require_hex_eq(relay_pub, on["relay_pub"].as_string(), "onion relay_pub");
    Key32 onion_eph_priv = key32_from_hex(on["eph_priv"].as_string());
    require_hex_eq(x25519_pub_from_priv(onion_eph_priv), on["eph_pub"].as_string(), "onion eph_pub");
    Key32 dest_mb = key32_from_hex(on["dest_mailbox"].as_string());
    Bytes onion_blob = onion_wrap(relay_pub, dest_mb, sealed, onion_eph_priv);
    require_hex_eq(onion_blob, on["onion_blob"].as_string(), "onion_blob");
    OnionLayer unwrapped = onion_unwrap(relay_priv, onion_blob);
    require_eq(unwrapped.is_final, "onion is_final");
    require_eq(unwrapped.dest_mailbox == dest_mb, "onion dest_mailbox");
    require_eq(unwrapped.payload == sealed, "onion inner payload");

    // 6. Vault (VL1V)
    const auto& vt = root["vault"];
    std::string vplain = vt["plaintext"].as_string();
    Bytes vblob = vault_encrypt(vt["password"].as_string(),
                                std::span<const uint8_t>(
                                    reinterpret_cast<const uint8_t*>(vplain.data()), vplain.size()),
                                vt["iterations"].as_u32(),
                                salt16_from_hex(vt["salt"].as_string()),
                                nonce12_from_hex(vt["nonce"].as_string()));
    require_hex_eq(vblob, vt["vault_blob"].as_string(), "vault_blob");
    Bytes vdec = vault_decrypt(vt["password"].as_string(), vblob);
    require_eq(std::string(vdec.begin(), vdec.end()) == vplain, "vault decrypt");

    // 7. Quick sanity checks on GroupSenderKey, Armor, Stego, and C-ABI
    auto g_send = GroupSenderKey::generate("grp_selftest");
    GroupSenderKey g_recv(g_send.gid(), g_send.chain_key(), 0);
    auto gct = g_send.encrypt("hello-group");
    Bytes gdec = g_recv.decrypt(gct.iter, gct.ciphertext);
    require_eq(std::string(gdec.begin(), gdec.end()) == "hello-group", "group sender key");

    std::string armored = armor_encode(sealed);
    require_eq(armor_decode(armored) == sealed, "armor roundtrip");

    std::string stego = stego_encode("贴贴嘛~ Hello!", sealed);
    require_eq(stego_decode(stego) == sealed, "stego roundtrip");

    require_eq(vl_init() == VL_OK, "ffi vl_init");

    std::cout << "CPP_SELFTEST_OK\n";
    return 0;
}

int cmd_keygen() {
    auto ik = x25519_generate_keypair();
    auto spk = x25519_generate_keypair();
    Key32 mb = mailbox_id(ik.pub);

    std::cout << "{\n"
              << "  \"ik_priv\": " << json::escape_string(to_hex(ik.priv.bytes)) << ",\n"
              << "  \"ik_pub\": " << json::escape_string(to_hex(ik.pub)) << ",\n"
              << "  \"spk_priv\": " << json::escape_string(to_hex(spk.priv.bytes)) << ",\n"
              << "  \"spk_pub\": " << json::escape_string(to_hex(spk.pub)) << ",\n"
              << "  \"mailbox\": " << json::escape_string(to_hex(mb)) << "\n"
              << "}\n";
    return 0;
}

int cmd_safety(const std::vector<std::string>& args) {
    if (args.size() != 2) {
        throw std::runtime_error("Usage: velvetlock-cpp safety <ik_a_hex> <ik_b_hex>");
    }
    Key32 a = key32_from_hex(args[0]);
    Key32 b = key32_from_hex(args[1]);
    std::string sn = safety_number(a, b);
    auto emojis = safety_emojis(a, b);
    std::cout << "Safety Number: " << sn << "\n";
    std::cout << "Safety Emojis:";
    for (const auto& e : emojis) {
        std::cout << ' ' << e;
    }
    std::cout << "\n";
    return 0;
}

int parse_timeout_ms(const std::string& val) {
    double secs = std::stod(val);
    if (secs <= 0.0) throw std::runtime_error("--timeout must be > 0");
    return static_cast<int>(secs * 1000.0);
}

int remaining_ms(SteadyClock::time_point deadline) {
    auto now = SteadyClock::now();
    if (now >= deadline) return 0;
    auto diff = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return static_cast<int>(std::max<int64_t>(1, diff));
}

int cmd_send(const std::vector<std::string>& args) {
    std::string host = "127.0.0.1";
    uint16_t port = 7777;
    std::string ik_hex;
    std::string peer_ik_hex;
    std::string peer_spk_hex;
    std::string payload;
    bool has_payload = false;
    std::string psk_hex;
    bool use_onion = false;
    bool wait_reply = false;
    int timeout_ms = 10000;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto next_val = [&](const char* flag) -> std::string {
            if (i + 1 >= args.size()) throw std::runtime_error(std::string("Missing value for ") + flag);
            return args[++i];
        };
        if (a == "--host") host = next_val("--host");
        else if (a == "--port") port = static_cast<uint16_t>(std::stoul(next_val("--port")));
        else if (a == "--ik") ik_hex = next_val("--ik");
        else if (a == "--peer-ik") peer_ik_hex = next_val("--peer-ik");
        else if (a == "--peer-spk") peer_spk_hex = next_val("--peer-spk");
        else if (a == "--payload") { payload = next_val("--payload"); has_payload = true; }
        else if (a == "--psk") psk_hex = next_val("--psk");
        else if (a == "--onion") use_onion = true;
        else if (a == "--wait-reply") wait_reply = true;
        else if (a == "--timeout") timeout_ms = parse_timeout_ms(next_val("--timeout"));
        else throw std::runtime_error("Unknown option for send: " + a);
    }

    if (ik_hex.empty() || peer_ik_hex.empty() || !has_payload) {
        throw std::runtime_error(
            "Usage: velvetlock-cpp send --host <h> --port <p> --ik <hex> --peer-ik <hex> "
            "--peer-spk <hex> --payload <utf8_json> [--psk <hex>] [--onion] [--wait-reply] [--timeout 10]");
    }
    if (peer_spk_hex.empty()) {
        peer_spk_hex = peer_ik_hex;
    }

    SecureKey32 ik_priv(key32_from_hex(ik_hex));
    Key32 ik_pub = x25519_pub_from_priv(ik_priv.bytes);
    Key32 own_mailbox = mailbox_id(ik_pub);
    Key32 peer_ik_pub = key32_from_hex(peer_ik_hex);
    Key32 peer_spk_pub = key32_from_hex(peer_spk_hex);
    Key32 dest_mailbox = mailbox_id(peer_ik_pub);
    SecureKey32 psk;
    if (!psk_hex.empty()) {
        psk.bytes = key32_from_hex(psk_hex);
    }

    auto deadline = SteadyClock::now() + std::chrono::milliseconds(timeout_ms);

    RelayClient client;
    client.connect(host, port, remaining_ms(deadline));

    // Register own mailbox BEFORE sending when expecting a reply (eliminates reply race)
    if (wait_reply) {
        client.register_mailbox(own_mailbox, remaining_ms(deadline));
    }

    auto session = RatchetSession::init_initiator(ik_priv.bytes, peer_ik_pub, peer_spk_pub, psk.bytes);
    Bytes ratchet_msg = session.encrypt(payload, false);
    Bytes sealed = seal_envelope(peer_ik_pub, ik_pub, VL1S_FLAG_X3DH_INIT, ratchet_msg);

    if (use_onion) {
        RelayInfo info = client.relay_info(remaining_ms(deadline));
        Bytes onion_blob = onion_wrap(info.relay_pub, dest_mailbox, sealed);
        AckResponse ack = client.onion_send(onion_blob, remaining_ms(deadline));
        if (ack.status == wire::ACK_ERR) {
            throw std::runtime_error("Relay returned ACK_ERR for ONION_SEND");
        }
    } else {
        AckResponse ack = client.send_blob(dest_mailbox, 3600, sealed, remaining_ms(deadline));
        if (ack.status == wire::ACK_ERR) {
            throw std::runtime_error("Relay returned ACK_ERR for SEND");
        }
    }

    if (wait_reply) {
        while (true) {
            int rem = remaining_ms(deadline);
            if (rem <= 0) {
                throw TimeoutError("Timed out waiting for reply");
            }
            DeliverMessage msg = client.recv_deliver(rem, true);
            UnsealedEnvelope env = unseal_envelope(ik_priv.bytes, msg.blob);
            if ((env.flags & VL1S_FLAG_CHAFF) != 0) {
                continue;
            }
            Bytes plain = session.decrypt(env.payload);
            std::string plain_str(plain.begin(), plain.end());
            std::cout << "REPLY_DECRYPTED:" << to_hex(env.sender_ik_pub) << ":" << plain_str << "\n"
                      << std::flush;
            break;
        }
    }
    return 0;
}

int cmd_recv(const std::vector<std::string>& args) {
    std::string host = "127.0.0.1";
    uint16_t port = 7777;
    std::string ik_hex;
    std::string spk_hex;
    std::string psk_hex;
    int count = 1;
    std::optional<std::string> reply_payload;
    int timeout_ms = 10000;

    for (size_t i = 0; i < args.size(); ++i) {
        const std::string& a = args[i];
        auto next_val = [&](const char* flag) -> std::string {
            if (i + 1 >= args.size()) throw std::runtime_error(std::string("Missing value for ") + flag);
            return args[++i];
        };
        if (a == "--host") host = next_val("--host");
        else if (a == "--port") port = static_cast<uint16_t>(std::stoul(next_val("--port")));
        else if (a == "--ik") ik_hex = next_val("--ik");
        else if (a == "--spk") spk_hex = next_val("--spk");
        else if (a == "--psk") psk_hex = next_val("--psk");
        else if (a == "--count") count = std::stoi(next_val("--count"));
        else if (a == "--reply") reply_payload = next_val("--reply");
        else if (a == "--timeout") timeout_ms = parse_timeout_ms(next_val("--timeout"));
        else throw std::runtime_error("Unknown option for recv: " + a);
    }

    if (ik_hex.empty()) {
        throw std::runtime_error(
            "Usage: velvetlock-cpp recv --host <h> --port <p> --ik <hex> --spk <hex> "
            "[--psk <hex>] [--count 1] [--reply <utf8_json>] [--timeout 10]");
    }
    if (spk_hex.empty()) {
        spk_hex = ik_hex;
    }
    if (count < 1) {
        throw std::runtime_error("--count must be >= 1");
    }

    SecureKey32 ik_priv(key32_from_hex(ik_hex));
    Key32 ik_pub = x25519_pub_from_priv(ik_priv.bytes);
    Key32 own_mailbox = mailbox_id(ik_pub);
    SecureKey32 spk_priv(key32_from_hex(spk_hex));
    SecureKey32 psk;
    if (!psk_hex.empty()) {
        psk.bytes = key32_from_hex(psk_hex);
    }

    auto deadline = SteadyClock::now() + std::chrono::milliseconds(timeout_ms);

    RelayClient client;
    client.connect(host, port, remaining_ms(deadline));
    client.register_mailbox(own_mailbox, remaining_ms(deadline));

    std::map<Key32, RatchetSession> sessions;
    int received = 0;
    Key32 last_sender_ik{};

    while (received < count) {
        int rem = remaining_ms(deadline);
        if (rem <= 0) {
            throw TimeoutError("Timed out waiting for DELIVER");
        }
        DeliverMessage msg = client.recv_deliver(rem, true);
        UnsealedEnvelope env = unseal_envelope(ik_priv.bytes, msg.blob);

        // Silently discard cover traffic chaff
        if ((env.flags & VL1S_FLAG_CHAFF) != 0) {
            continue;
        }

        if ((env.flags & VL1S_FLAG_X3DH_INIT) != 0) {
            if (env.payload.size() < 32) {
                throw CryptoError("X3DH init ratchet message missing header DH key");
            }
            Key32 alice_ek_pub{};
            std::memcpy(alice_ek_pub.data(), env.payload.data(), 32);
            sessions[env.sender_ik_pub] = RatchetSession::init_responder(
                ik_priv.bytes, spk_priv.bytes, env.sender_ik_pub, alice_ek_pub, psk.bytes);
        }

        auto sit = sessions.find(env.sender_ik_pub);
        if (sit == sessions.end()) {
            throw CryptoError("Received non-init message without active Double Ratchet session");
        }

        Bytes plain = sit->second.decrypt(env.payload);
        std::string plain_str(plain.begin(), plain.end());
        std::cout << "DECRYPTED:" << to_hex(env.sender_ik_pub) << ":" << plain_str << "\n"
                  << std::flush;

        last_sender_ik = env.sender_ik_pub;
        ++received;

        if (reply_payload.has_value() && received == count) {
            Bytes reply_ratchet = sit->second.encrypt(*reply_payload, false);
            Bytes reply_sealed = seal_envelope(last_sender_ik, ik_pub, 0x00, reply_ratchet);
            Key32 peer_mb = mailbox_id(last_sender_ik);
            AckResponse ack = client.send_blob(peer_mb, 3600, reply_sealed, remaining_ms(deadline));
            if (ack.status == wire::ACK_ERR) {
                throw std::runtime_error("Relay returned ACK_ERR for reply SEND");
            }
        }
    }
    return 0;
}

struct Rgb {
    int r = 0, g = 0, b = 0;
};

Rgb parse_hex_color(const std::string& hex, Rgb fallback) {
    if (hex.size() != 7 || hex[0] != '#') return fallback;
    try {
        int r = std::stoi(hex.substr(1, 2), nullptr, 16);
        int g = std::stoi(hex.substr(3, 2), nullptr, 16);
        int b = std::stoi(hex.substr(5, 2), nullptr, 16);
        return {r, g, b};
    } catch (...) {
        return fallback;
    }
}

int cmd_sticker(const std::vector<std::string>& args) {
    std::string sticker_id;
    std::string file_path;

    for (size_t i = 0; i < args.size(); ++i) {
        if (args[i] == "--id" && i + 1 < args.size()) {
            sticker_id = args[++i];
        } else if (args[i] == "--file" && i + 1 < args.size()) {
            file_path = args[++i];
        } else {
            throw std::runtime_error("Unknown option for sticker: " + args[i]);
        }
    }
    if (sticker_id.empty()) {
        throw std::runtime_error("Usage: velvetlock-cpp sticker --id <id> [--file <stickers.json>]");
    }

    file_path = resolve_spec_path(file_path, kDefaultStickersPath, "../spec/stickers.json");
    auto root = json::parse_file(file_path);
    const auto& stickers = root["stickers"].as_array();

    if (sticker_id == "list") {
        for (const auto& s : stickers) {
            std::cout << s["id"].as_string() << " [" << s["pack"].as_string() << "] "
                      << s["name"].as_string() << " — " << s["caption"].as_string() << "\n";
        }
        return 0;
    }

    const json::JsonValue* found = nullptr;
    for (const auto& s : stickers) {
        if (s["id"].as_string() == sticker_id) {
            found = &s;
            break;
        }
    }
    if (found == nullptr) {
        throw std::runtime_error("Sticker not found: " + sticker_id);
    }

    Rgb bg = parse_hex_color((*found)["bg"].as_string(), {20, 12, 30});
    Rgb fg = parse_hex_color((*found)["fg"].as_string(), {255, 140, 210});
    Rgb ac = parse_hex_color((*found)["accent"].as_string(), {255, 77, 148});

    std::cout << "\x1b[38;2;" << ac.r << ";" << ac.g << ";" << ac.b << "m"
              << "✦ " << (*found)["name"].as_string() << " (" << (*found)["id"].as_string() << ")"
              << " [" << (*found)["pack"].as_string() << " / " << (*found)["anim"].as_string() << "]"
              << "\x1b[0m\n";

    const auto& frames = (*found)["frames16"].as_array();
    if (!frames.empty()) {
        std::istringstream iss(frames[0].as_string());
        std::string line;
        while (std::getline(iss, line)) {
            std::cout << "  \x1b[48;2;" << bg.r << ";" << bg.g << ";" << bg.b << "m"
                      << "\x1b[38;2;" << fg.r << ";" << fg.g << ";" << fg.b << "m";
            for (char c : line) {
                if (c == '#') {
                    std::cout << "\xE2\x96\x88\xE2\x96\x88"; // ██
                } else {
                    std::cout << "  ";
                }
            }
            std::cout << "\x1b[0m\n";
        }
    }

    std::cout << "\x1b[38;2;" << fg.r << ";" << fg.g << ";" << fg.b << "m"
              << "  “" << (*found)["caption"].as_string() << "”\x1b[0m\n";
    return 0;
}

void print_usage() {
    std::cerr
        << "VelvetLock VL1 Native C++20 Client (libvelvetlock " << vl_version() << ")\n"
        << "Usage:\n"
        << "  velvetlock-cpp selftest [--vectors <path>]\n"
        << "  velvetlock-cpp keygen\n"
        << "  velvetlock-cpp safety <ik_a_hex> <ik_b_hex>\n"
        << "  velvetlock-cpp send --host <h> --port <p> --ik <hex> --peer-ik <hex> "
           "--peer-spk <hex> --payload <utf8_json> [--psk <hex>] [--onion] [--wait-reply] [--timeout 10]\n"
        << "  velvetlock-cpp recv --host <h> --port <p> --ik <hex> --spk <hex> "
           "[--psk <hex>] [--count 1] [--reply <utf8_json>] [--timeout 10]\n"
        << "  velvetlock-cpp sticker --id <id> [--file <stickers.json>]\n";
}

} // namespace

int main(int argc, char** argv) {
    std::signal(SIGPIPE, SIG_IGN);

    try {
        init_crypto();
        if (argc < 2) {
            print_usage();
            return 1;
        }
        std::string cmd = argv[1];
        std::vector<std::string> args;
        for (int i = 2; i < argc; ++i) {
            args.emplace_back(argv[i]);
        }

        if (cmd == "selftest") return cmd_selftest(args);
        if (cmd == "keygen") return cmd_keygen();
        if (cmd == "safety") return cmd_safety(args);
        if (cmd == "send") return cmd_send(args);
        if (cmd == "recv") return cmd_recv(args);
        if (cmd == "sticker") return cmd_sticker(args);

        print_usage();
        return 1;
    } catch (const std::exception& ex) {
        std::cerr << "Error: " << ex.what() << "\n";
        return 1;
    }
}
