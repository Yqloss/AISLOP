use std::collections::HashMap;
use std::env;
use std::fs;
use std::io::{self, Write};
use std::net::TcpStream;
use std::process;
use std::thread;
use std::time::{Duration, Instant};

use velvetlock_crypto::json::{parse_json, JsonValue};
use velvetlock_crypto::wire::{read_tcp_frame, write_tcp_frame, Frame};
use velvetlock_crypto::{
    aead_decrypt, aead_encrypt, armor_decode, armor_encode, hex_decode, hex_decode_array,
    hex_encode, hkdf_sha256, hkdf_sha256_array, hmac_sha256, mailbox_id, onion_unwrap, onion_wrap,
    onion_wrap_deterministic, pad_random, pbkdf2_hmac_sha256, random_array, safety_number,
    seal_envelope, seal_envelope_deterministic, sha256, sha256_chunks, stego_decode, stego_encode,
    unpad, unseal_envelope, vault_decrypt, vault_encrypt_with_params, x25519,
    x25519_public_from_private, x3dh_initiator_rk0, x3dh_responder_rk0, zeroize, GroupSenderKey,
    KeyPair, OnionLayer, RatchetSession, VelvetError, FLAG_CHAFF, FLAG_X3DH_INIT,
};

const DEFAULT_VECTORS_PATH: &str = "/home/yqloss/Projects/AISLOP/spec/vectors.json";
const DEFAULT_STICKERS_PATH: &str = "/home/yqloss/Projects/AISLOP/spec/stickers.json";

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        process::exit(2);
    }

    let res = match args[0].as_str() {
        "selftest" => cmd_selftest(&args[1..]),
        "keygen" => cmd_keygen(),
        "safety" => cmd_safety(&args[1..]),
        "send" => cmd_send(&args[1..]),
        "recv" => cmd_recv(&args[1..]),
        "deaddrop-put" => cmd_deaddrop_put(&args[1..]),
        "deaddrop-get" => cmd_deaddrop_get(&args[1..]),
        "stego-hide" => cmd_stego_hide(&args[1..]),
        "stego-reveal" => cmd_stego_reveal(&args[1..]),
        "sticker-preview" => cmd_sticker_preview(&args[1..]),
        "--help" | "-h" | "help" => {
            print_usage();
            Ok(())
        }
        other => Err(format!("unknown subcommand: {other}")),
    };

    if let Err(e) = res {
        eprintln!("error: {e}");
        process::exit(1);
    }
}

fn print_usage() {
    println!(
        "VelvetLock IM CLI (VL1)\n\
         Commands:\n  \
           selftest [--vectors <path>]\n  \
           keygen\n  \
           safety <ik_a_hex> <ik_b_hex>\n  \
           send --host <h> --port <p> --ik <hex> --peer-ik <hex> [--peer-spk <hex>] --payload <utf8> [--psk <hex>] [--onion] [--wait-reply] [--timeout 10]\n  \
           recv --host <h> --port <p> --ik <hex> [--spk <hex>] [--psk <hex>] [--count 1] [--reply <utf8>] [--timeout 10]\n  \
           deaddrop-put --host <h> --port <p> --code <code> --payload <utf8> [--ttl 3600]\n  \
           deaddrop-get --host <h> --port <p> --code <code>\n  \
           stego-hide --cover <text> --data <utf8>\n  \
           stego-reveal --text <stego>\n  \
           sticker-preview --id <sticker_id> [--stickers <path>] [--animate]"
    );
}

fn req_str<'a>(val: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    val.get(key)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("missing string field `{key}`"))
}

fn req_obj<'a>(val: &'a JsonValue, key: &str) -> Result<&'a JsonValue, String> {
    val.get(key)
        .ok_or_else(|| format!("missing object field `{key}`"))
}

fn check_eq<T: PartialEq + std::fmt::Debug>(name: &str, got: T, expected: T) -> Result<(), String> {
    if got != expected {
        return Err(format!(
            "selftest mismatch in {name}: got {got:?}, expected {expected:?}"
        ));
    }
    Ok(())
}

fn cmd_selftest(args: &[String]) -> Result<(), String> {
    let mut vectors_path = String::from(DEFAULT_VECTORS_PATH);
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--vectors" => {
                i += 1;
                vectors_path = args
                    .get(i)
                    .ok_or("missing value for --vectors")?
                    .clone();
            }
            other => return Err(format!("unknown option for selftest: {other}")),
        }
        i += 1;
    }

    let raw = fs::read_to_string(&vectors_path)
        .map_err(|e| format!("failed to read {vectors_path}: {e}"))?;
    let root = parse_json(&raw).map_err(|e| format!("failed to parse vectors.json: {e}"))?;

    // 1. Primitives
    let prim = req_obj(&root, "primitives")?;
    check_eq("sha256_empty", hex_encode(&sha256(b"")), req_str(prim, "sha256_empty")?.to_string())?;
    check_eq("sha256_abc", hex_encode(&sha256(b"abc")), req_str(prim, "sha256_abc")?.to_string())?;

    let hmac_v = req_obj(prim, "hmac_sha256")?;
    let hmac_key = hex_decode(req_str(hmac_v, "key")?).map_err(|e| e.to_string())?;
    let hmac_data = hex_decode(req_str(hmac_v, "data")?).map_err(|e| e.to_string())?;
    check_eq(
        "hmac_sha256",
        hex_encode(&hmac_sha256(&hmac_key, &hmac_data)),
        req_str(hmac_v, "mac")?.to_string(),
    )?;

    let hkdf_v = req_obj(prim, "hkdf_sha256")?;
    let salt = hex_decode(req_str(hkdf_v, "salt")?).map_err(|e| e.to_string())?;
    let ikm = hex_decode(req_str(hkdf_v, "ikm")?).map_err(|e| e.to_string())?;
    let info = hex_decode(req_str(hkdf_v, "info")?).map_err(|e| e.to_string())?;
    let len = hkdf_v
        .get("len")
        .and_then(|v| v.as_u64())
        .ok_or("missing hkdf len")? as usize;
    let okm = hkdf_sha256(&salt, &ikm, &info, len).map_err(|e| e.to_string())?;
    check_eq("hkdf_sha256", hex_encode(&okm), req_str(hkdf_v, "okm")?.to_string())?;

    let x_v = req_obj(prim, "x25519_rfc7748")?;
    let priv_a: [u8; 32] = hex_decode_array(req_str(x_v, "priv_a")?).map_err(|e| e.to_string())?;
    let pub_a: [u8; 32] = hex_decode_array(req_str(x_v, "pub_a")?).map_err(|e| e.to_string())?;
    let priv_b: [u8; 32] = hex_decode_array(req_str(x_v, "priv_b")?).map_err(|e| e.to_string())?;
    let pub_b: [u8; 32] = hex_decode_array(req_str(x_v, "pub_b")?).map_err(|e| e.to_string())?;
    let shared_hex = req_str(x_v, "shared")?;
    check_eq("x25519_pub_a", x25519_public_from_private(&priv_a), pub_a)?;
    check_eq("x25519_pub_b", x25519_public_from_private(&priv_b), pub_b)?;
    check_eq(
        "x25519_shared_ab",
        hex_encode(&x25519(&priv_a, &pub_b).map_err(|e| e.to_string())?),
        shared_hex.to_string(),
    )?;
    check_eq(
        "x25519_shared_ba",
        hex_encode(&x25519(&priv_b, &pub_a).map_err(|e| e.to_string())?),
        shared_hex.to_string(),
    )?;
    check_eq("x25519_zero_reject", x25519(&priv_a, &[0u8; 32]), Err(VelvetError::WeakKey))?;

    let aead_v = req_obj(prim, "chacha20_poly1305_rfc8439")?;
    let key: [u8; 32] = hex_decode_array(req_str(aead_v, "key")?).map_err(|e| e.to_string())?;
    let nonce: [u8; 12] = hex_decode_array(req_str(aead_v, "nonce")?).map_err(|e| e.to_string())?;
    let aad = hex_decode(req_str(aead_v, "aad")?).map_err(|e| e.to_string())?;
    let pt = hex_decode(req_str(aead_v, "plaintext")?).map_err(|e| e.to_string())?;
    let ct = aead_encrypt(&key, &nonce, &aad, &pt);
    check_eq(
        "aead_encrypt",
        hex_encode(&ct),
        req_str(aead_v, "ciphertext_and_tag")?.to_string(),
    )?;
    check_eq(
        "aead_decrypt",
        aead_decrypt(&key, &nonce, &aad, &ct).map_err(|e| e.to_string())?,
        pt,
    )?;

    let pbk_v = req_obj(prim, "pbkdf2_sha256")?;
    let pbk_pw = req_str(pbk_v, "password")?.as_bytes();
    let pbk_salt = hex_decode(req_str(pbk_v, "salt")?).map_err(|e| e.to_string())?;
    let pbk_iters = pbk_v
        .get("iterations")
        .and_then(|v| v.as_u64())
        .ok_or("missing pbkdf2 iterations")? as u32;
    let dk = pbkdf2_hmac_sha256(pbk_pw, &pbk_salt, pbk_iters, 32).map_err(|e| e.to_string())?;
    check_eq("pbkdf2_sha256", hex_encode(&dk), req_str(pbk_v, "dk")?.to_string())?;

    // 2. Identity & Safety Number
    let id_v = req_obj(&root, "identity")?;
    let alice_ik_priv: [u8; 32] =
        hex_decode_array(req_str(id_v, "alice_ik_priv")?).map_err(|e| e.to_string())?;
    let alice_ik_pub: [u8; 32] =
        hex_decode_array(req_str(id_v, "alice_ik_pub")?).map_err(|e| e.to_string())?;
    let bob_ik_priv: [u8; 32] =
        hex_decode_array(req_str(id_v, "bob_ik_priv")?).map_err(|e| e.to_string())?;
    let bob_ik_pub: [u8; 32] =
        hex_decode_array(req_str(id_v, "bob_ik_pub")?).map_err(|e| e.to_string())?;
    let bob_spk_priv: [u8; 32] =
        hex_decode_array(req_str(id_v, "bob_spk_priv")?).map_err(|e| e.to_string())?;
    let bob_spk_pub: [u8; 32] =
        hex_decode_array(req_str(id_v, "bob_spk_pub")?).map_err(|e| e.to_string())?;

    check_eq("alice_ik_pub", x25519_public_from_private(&alice_ik_priv), alice_ik_pub)?;
    check_eq("bob_ik_pub", x25519_public_from_private(&bob_ik_priv), bob_ik_pub)?;
    check_eq("bob_spk_pub", x25519_public_from_private(&bob_spk_priv), bob_spk_pub)?;
    check_eq(
        "alice_mailbox",
        hex_encode(&mailbox_id(&alice_ik_pub)),
        req_str(id_v, "alice_mailbox")?.to_string(),
    )?;
    check_eq(
        "bob_mailbox",
        hex_encode(&mailbox_id(&bob_ik_pub)),
        req_str(id_v, "bob_mailbox")?.to_string(),
    )?;

    let sas = safety_number(&alice_ik_pub, &bob_ik_pub);
    check_eq("safety_number", sas.numeric.clone(), req_str(id_v, "safety_number")?.to_string())?;
    let expected_emojis: Vec<String> = id_v
        .get("safety_emojis")
        .and_then(|v| v.as_array())
        .ok_or("missing safety_emojis")?
        .iter()
        .map(|e| e.as_str().unwrap_or_default().to_string())
        .collect();
    let got_emojis: Vec<String> = sas.emojis.iter().map(|s| (*s).to_string()).collect();
    check_eq("safety_emojis", got_emojis, expected_emojis)?;

    // 3. Double Ratchet
    let rat_v = req_obj(&root, "ratchet")?;
    let alice_ek_priv: [u8; 32] =
        hex_decode_array(req_str(rat_v, "alice_ek_priv")?).map_err(|e| e.to_string())?;
    let alice_ek_pub: [u8; 32] =
        hex_decode_array(req_str(rat_v, "alice_ek_pub")?).map_err(|e| e.to_string())?;
    let alice_dh1_priv: [u8; 32] =
        hex_decode_array(req_str(rat_v, "alice_dh1_priv")?).map_err(|e| e.to_string())?;
    let bob_dh1_priv: [u8; 32] =
        hex_decode_array(req_str(rat_v, "bob_dh1_priv")?).map_err(|e| e.to_string())?;
    let pq_psk: [u8; 32] =
        hex_decode_array(req_str(rat_v, "pq_psk")?).map_err(|e| e.to_string())?;

    let rk0_a = x3dh_initiator_rk0(
        &alice_ik_priv,
        &alice_ek_priv,
        &bob_ik_pub,
        &bob_spk_pub,
        &pq_psk,
    )
    .map_err(|e| e.to_string())?;
    let rk0_b = x3dh_responder_rk0(
        &bob_ik_priv,
        &bob_spk_priv,
        &alice_ik_pub,
        &alice_ek_pub,
        &pq_psk,
    )
    .map_err(|e| e.to_string())?;
    check_eq("rk0_match", rk0_a, rk0_b)?;
    check_eq("rk0", hex_encode(&rk0_a), req_str(rat_v, "rk0")?.to_string())?;

    let mut alice = RatchetSession::init_initiator_with_ek(
        &alice_ik_priv,
        alice_ek_priv,
        &bob_ik_pub,
        &bob_spk_pub,
        &pq_psk,
    )
    .map_err(|e| e.to_string())?;
    let mut bob = RatchetSession::init_responder(
        &bob_ik_priv,
        &bob_spk_priv,
        &alice_ik_pub,
        &alice_ek_pub,
        &pq_psk,
    )
    .map_err(|e| e.to_string())?;

    let msgs = rat_v
        .get("messages")
        .and_then(|v| v.as_array())
        .ok_or("missing ratchet messages")?;
    check_eq("ratchet_msg_count", msgs.len(), 4)?;

    let m0_pt = req_str(&msgs[0], "plaintext")?.as_bytes();
    let m0 = alice.encrypt_deterministic(m0_pt).map_err(|e| e.to_string())?;
    check_eq("ratchet_m0_wire", hex_encode(&m0), req_str(&msgs[0], "wire")?.to_string())?;
    check_eq(
        "ratchet_m0_dec",
        bob.decrypt_with_next_dh(&m0, Some(bob_dh1_priv))
            .map_err(|e| e.to_string())?,
        m0_pt.to_vec(),
    )?;

    let m1_pt = req_str(&msgs[1], "plaintext")?.as_bytes();
    let m1 = alice.encrypt_deterministic(m1_pt).map_err(|e| e.to_string())?;
    check_eq("ratchet_m1_wire", hex_encode(&m1), req_str(&msgs[1], "wire")?.to_string())?;
    check_eq(
        "ratchet_m1_dec",
        bob.decrypt_with_next_dh(&m1, None)
            .map_err(|e| e.to_string())?,
        m1_pt.to_vec(),
    )?;

    let m2_pt = req_str(&msgs[2], "plaintext")?.as_bytes();
    let m2 = bob.encrypt_deterministic(m2_pt).map_err(|e| e.to_string())?;
    check_eq("ratchet_m2_wire", hex_encode(&m2), req_str(&msgs[2], "wire")?.to_string())?;
    check_eq(
        "ratchet_m2_dec",
        alice
            .decrypt_with_next_dh(&m2, Some(alice_dh1_priv))
            .map_err(|e| e.to_string())?,
        m2_pt.to_vec(),
    )?;

    let m3_pt = req_str(&msgs[3], "plaintext")?.as_bytes();
    let m3 = alice.encrypt_deterministic(m3_pt).map_err(|e| e.to_string())?;
    check_eq("ratchet_m3_wire", hex_encode(&m3), req_str(&msgs[3], "wire")?.to_string())?;
    let bob_dh2 = sha256(b"velvetlock-test-bob-dh2");
    check_eq(
        "ratchet_m3_dec",
        bob.decrypt_with_next_dh(&m3, Some(bob_dh2))
            .map_err(|e| e.to_string())?,
        m3_pt.to_vec(),
    )?;

    // 4. Sealed Sender
    let seal_v = req_obj(&root, "sealed_sender")?;
    let seal_eph_priv: [u8; 32] =
        hex_decode_array(req_str(seal_v, "eph_priv")?).map_err(|e| e.to_string())?;
    let flags = seal_v
        .get("flags")
        .and_then(|v| v.as_u64())
        .ok_or("missing sealed flags")? as u8;
    let sealed_blob =
        seal_envelope_deterministic(&seal_eph_priv, &bob_ik_pub, &alice_ik_pub, flags, &m0)
            .map_err(|e| e.to_string())?;
    check_eq(
        "sealed_blob",
        hex_encode(&sealed_blob),
        req_str(seal_v, "sealed_blob")?.to_string(),
    )?;
    let unsealed =
        unseal_envelope(&bob_ik_priv, &bob_ik_pub, &sealed_blob).map_err(|e| e.to_string())?;
    check_eq("unsealed_sender", unsealed.sender_ik_pub, alice_ik_pub)?;
    check_eq("unsealed_payload", unsealed.payload, m0)?;

    // 5. Onion
    let onion_v = req_obj(&root, "onion")?;
    let relay_priv: [u8; 32] =
        hex_decode_array(req_str(onion_v, "relay_priv")?).map_err(|e| e.to_string())?;
    let relay_pub: [u8; 32] =
        hex_decode_array(req_str(onion_v, "relay_pub")?).map_err(|e| e.to_string())?;
    let onion_eph_priv: [u8; 32] =
        hex_decode_array(req_str(onion_v, "eph_priv")?).map_err(|e| e.to_string())?;
    let dest_mailbox: [u8; 32] =
        hex_decode_array(req_str(onion_v, "dest_mailbox")?).map_err(|e| e.to_string())?;

    let onion_blob = onion_wrap_deterministic(
        &onion_eph_priv,
        &relay_pub,
        &OnionLayer::Deliver {
            dest_mailbox,
            inner_blob: sealed_blob.clone(),
        },
    )
    .map_err(|e| e.to_string())?;
    check_eq(
        "onion_blob",
        hex_encode(&onion_blob),
        req_str(onion_v, "onion_blob")?.to_string(),
    )?;
    let unwrapped =
        onion_unwrap(&relay_priv, &relay_pub, &onion_blob).map_err(|e| e.to_string())?;
    check_eq(
        "onion_unwrap",
        unwrapped,
        OnionLayer::Deliver {
            dest_mailbox,
            inner_blob: sealed_blob,
        },
    )?;

    // 6. Vault
    let vault_v = req_obj(&root, "vault")?;
    let v_pw = req_str(vault_v, "password")?.as_bytes();
    let v_salt: [u8; 16] =
        hex_decode_array(req_str(vault_v, "salt")?).map_err(|e| e.to_string())?;
    let v_iters = vault_v
        .get("iterations")
        .and_then(|v| v.as_u64())
        .ok_or("missing vault iterations")? as u32;
    let v_nonce: [u8; 12] =
        hex_decode_array(req_str(vault_v, "nonce")?).map_err(|e| e.to_string())?;
    let v_pt = req_str(vault_v, "plaintext")?.as_bytes();
    let v_blob = vault_encrypt_with_params(v_pw, &v_salt, v_iters, &v_nonce, v_pt)
        .map_err(|e| e.to_string())?;
    check_eq("vault_blob", hex_encode(&v_blob), req_str(vault_v, "vault_blob")?.to_string())?;
    check_eq(
        "vault_decrypt",
        vault_decrypt(v_pw, &v_blob).map_err(|e| e.to_string())?,
        v_pt.to_vec(),
    )?;

    // 7. Group Sender Key, ASCII Armor, Zero-Width Stego sanity checks
    let mut gs = GroupSenderKey::generate("grp_selftest").map_err(|e| e.to_string())?;
    let mut gr = GroupSenderKey::new("grp_selftest", *gs.chain_key());
    let (iter0, gct0) = gs.encrypt(b"group-hello").map_err(|e| e.to_string())?;
    check_eq(
        "group_decrypt",
        gr.decrypt(iter0, &gct0).map_err(|e| e.to_string())?,
        b"group-hello".to_vec(),
    )?;

    let armored = armor_encode(b"velvet-armor-test");
    check_eq(
        "armor_roundtrip",
        armor_decode(&armored).map_err(|e| e.to_string())?,
        b"velvet-armor-test".to_vec(),
    )?;

    let stego = stego_encode("Hello!", b"secret-stego");
    check_eq(
        "stego_roundtrip",
        stego_decode(&stego).map_err(|e| e.to_string())?,
        b"secret-stego".to_vec(),
    )?;

    println!("RUST_SELFTEST_OK");
    Ok(())
}

fn cmd_keygen() -> Result<(), String> {
    let ik = KeyPair::generate().map_err(|e| e.to_string())?;
    let spk = KeyPair::generate().map_err(|e| e.to_string())?;
    let mbox = mailbox_id(&ik.pub_key);
    println!(
        "{{\"ik_priv\":\"{}\",\"ik_pub\":\"{}\",\"spk_priv\":\"{}\",\"spk_pub\":\"{}\",\"mailbox\":\"{}\"}}",
        hex_encode(&ik.priv_key),
        hex_encode(&ik.pub_key),
        hex_encode(&spk.priv_key),
        hex_encode(&spk.pub_key),
        hex_encode(&mbox),
    );
    Ok(())
}

fn cmd_safety(args: &[String]) -> Result<(), String> {
    if args.len() != 2 {
        return Err("usage: safety <ik_a_hex> <ik_b_hex>".to_string());
    }
    let ik_a: [u8; 32] = hex_decode_array(&args[0]).map_err(|e| format!("invalid ik_a: {e}"))?;
    let ik_b: [u8; 32] = hex_decode_array(&args[1]).map_err(|e| format!("invalid ik_b: {e}"))?;
    let sas = safety_number(&ik_a, &ik_b);
    println!("Safety Number: {}", sas.numeric);
    println!("Safety Emojis: {}", sas.emojis.join(" "));
    Ok(())
}

fn set_remaining_timeout(stream: &TcpStream, deadline: Instant) -> Result<(), String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("operation timed out".to_string());
    }
    let rem = deadline - now;
    stream
        .set_read_timeout(Some(rem))
        .map_err(|e| format!("set_read_timeout failed: {e}"))?;
    stream
        .set_write_timeout(Some(rem))
        .map_err(|e| format!("set_write_timeout failed: {e}"))?;
    Ok(())
}

fn cmd_send(args: &[String]) -> Result<(), String> {
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 7777;
    let mut ik_hex: Option<String> = None;
    let mut peer_ik_hex: Option<String> = None;
    let mut peer_spk_hex: Option<String> = None;
    let mut payload: Option<String> = None;
    let mut psk = [0u8; 32];
    let mut use_onion = false;
    let mut wait_reply = false;
    let mut timeout_secs: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args.get(i).ok_or("missing --host")?.clone();
            }
            "--port" => {
                i += 1;
                let s = args.get(i).ok_or("missing --port")?;
                port = s.parse().map_err(|_| format!("invalid --port: {s}"))?;
            }
            "--ik" => {
                i += 1;
                ik_hex = Some(args.get(i).ok_or("missing --ik")?.clone());
            }
            "--peer-ik" => {
                i += 1;
                peer_ik_hex = Some(args.get(i).ok_or("missing --peer-ik")?.clone());
            }
            "--peer-spk" => {
                i += 1;
                peer_spk_hex = Some(args.get(i).ok_or("missing --peer-spk")?.clone());
            }
            "--payload" => {
                i += 1;
                payload = Some(args.get(i).ok_or("missing --payload")?.clone());
            }
            "--psk" => {
                i += 1;
                let s = args.get(i).ok_or("missing --psk")?;
                psk = hex_decode_array(s).map_err(|e| format!("invalid --psk: {e}"))?;
            }
            "--onion" => {
                use_onion = true;
            }
            "--wait-reply" => {
                wait_reply = true;
            }
            "--timeout" => {
                i += 1;
                let s = args.get(i).ok_or("missing --timeout")?;
                timeout_secs = s.parse().map_err(|_| format!("invalid --timeout: {s}"))?;
            }
            other => return Err(format!("unknown flag for send: {other}")),
        }
        i += 1;
    }

    let ik_priv: [u8; 32] =
        hex_decode_array(ik_hex.as_deref().ok_or("missing --ik")?)
            .map_err(|e| format!("invalid --ik: {e}"))?;
    let my_kp = KeyPair::from_private(ik_priv);
    let peer_ik: [u8; 32] =
        hex_decode_array(peer_ik_hex.as_deref().ok_or("missing --peer-ik")?)
            .map_err(|e| format!("invalid --peer-ik: {e}"))?;
    let peer_spk: [u8; 32] = match peer_spk_hex {
        Some(ref h) => hex_decode_array(h).map_err(|e| format!("invalid --peer-spk: {e}"))?,
        None => peer_ik,
    };
    let payload_str = payload.ok_or("missing --payload")?;

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    set_remaining_timeout(&stream, deadline)?;

    let my_mailbox = mailbox_id(&my_kp.pub_key);
    let peer_mailbox = mailbox_id(&peer_ik);

    // If waiting for a reply, register own mailbox BEFORE sending so no race condition is possible
    if wait_reply {
        write_tcp_frame(
            &mut stream,
            &Frame::Register {
                mailbox_id: my_mailbox,
            },
        )
        .map_err(|e| format!("register failed: {e}"))?;
    }

    let mut session =
        RatchetSession::init_initiator(&my_kp.priv_key, &peer_ik, &peer_spk, &psk)
            .map_err(|e| format!("X3DH init failed: {e}"))?;
    let ratchet_msg = session
        .encrypt(payload_str.as_bytes())
        .map_err(|e| format!("ratchet encrypt failed: {e}"))?;
    let sealed_blob = seal_envelope(&peer_ik, &my_kp.pub_key, FLAG_X3DH_INIT, &ratchet_msg)
        .map_err(|e| format!("seal envelope failed: {e}"))?;

    let mut buffered_delivers: Vec<Vec<u8>> = Vec::new();

    if use_onion {
        write_tcp_frame(&mut stream, &Frame::RelayInfoReq)
            .map_err(|e| format!("relay info req failed: {e}"))?;
        let relay_pub = loop {
            set_remaining_timeout(&stream, deadline)?;
            match read_tcp_frame(&mut stream).map_err(|e| format!("read relay info failed: {e}"))? {
                Frame::RelayInfoResp { relay_pub, .. } => break relay_pub,
                Frame::Deliver { blob, .. } => buffered_delivers.push(blob),
                _ => continue,
            }
        };
        let onion_blob = onion_wrap(
            &relay_pub,
            &OnionLayer::Deliver {
                dest_mailbox: peer_mailbox,
                inner_blob: sealed_blob,
            },
        )
        .map_err(|e| format!("onion wrap failed: {e}"))?;
        write_tcp_frame(&mut stream, &Frame::OnionSend { blob: onion_blob })
            .map_err(|e| format!("onion send failed: {e}"))?;
    } else {
        write_tcp_frame(
            &mut stream,
            &Frame::Send {
                dest_mailbox_id: peer_mailbox,
                ttl_secs: 3600,
                blob: sealed_blob,
            },
        )
        .map_err(|e| format!("send failed: {e}"))?;
    }

    // Wait for ACK
    let (msg_id, status) = loop {
        set_remaining_timeout(&stream, deadline)?;
        match read_tcp_frame(&mut stream).map_err(|e| format!("read ACK failed: {e}"))? {
            Frame::Ack { msg_id, status } => break (msg_id, status),
            Frame::Deliver { blob, .. } => buffered_delivers.push(blob),
            _ => continue,
        }
    };
    if status == velvetlock_crypto::wire::ACK_ERR {
        return Err(format!("relay returned ACK_ERR for msg_id={msg_id}"));
    }

    if !wait_reply {
        println!("SENT_OK:msg_id={msg_id}:status={status}");
        let _ = io::stdout().flush();
        return Ok(());
    }

    // Wait for incoming reply DELIVER and decrypt on the SAME Double Ratchet session
    loop {
        let blob = if !buffered_delivers.is_empty() {
            buffered_delivers.remove(0)
        } else {
            set_remaining_timeout(&stream, deadline)?;
            match read_tcp_frame(&mut stream).map_err(|e| format!("read reply failed: {e}"))? {
                Frame::Deliver { blob, .. } => blob,
                _ => continue,
            }
        };

        let unsealed = match unseal_envelope(&my_kp.priv_key, &my_kp.pub_key, &blob) {
            Ok(u) => u,
            Err(_) => continue,
        };
        if (unsealed.flags & FLAG_CHAFF) != 0 {
            continue;
        }
        let pt = session
            .decrypt(&unsealed.payload)
            .map_err(|e| format!("reply ratchet decrypt failed: {e}"))?;
        let text = String::from_utf8(pt).map_err(|_| "reply payload is not valid UTF-8")?;
        println!("REPLY_DECRYPTED:{}:{}", hex_encode(&unsealed.sender_ik_pub), text);
        let _ = io::stdout().flush();
        return Ok(());
    }
}

fn cmd_recv(args: &[String]) -> Result<(), String> {
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 7777;
    let mut ik_hex: Option<String> = None;
    let mut spk_hex: Option<String> = None;
    let mut psk = [0u8; 32];
    let mut count: usize = 1;
    let mut reply_payload: Option<String> = None;
    let mut timeout_secs: u64 = 10;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args.get(i).ok_or("missing --host")?.clone();
            }
            "--port" => {
                i += 1;
                let s = args.get(i).ok_or("missing --port")?;
                port = s.parse().map_err(|_| format!("invalid --port: {s}"))?;
            }
            "--ik" => {
                i += 1;
                ik_hex = Some(args.get(i).ok_or("missing --ik")?.clone());
            }
            "--spk" => {
                i += 1;
                spk_hex = Some(args.get(i).ok_or("missing --spk")?.clone());
            }
            "--psk" => {
                i += 1;
                let s = args.get(i).ok_or("missing --psk")?;
                psk = hex_decode_array(s).map_err(|e| format!("invalid --psk: {e}"))?;
            }
            "--count" => {
                i += 1;
                let s = args.get(i).ok_or("missing --count")?;
                count = s.parse().map_err(|_| format!("invalid --count: {s}"))?;
            }
            "--reply" => {
                i += 1;
                reply_payload = Some(args.get(i).ok_or("missing --reply")?.clone());
            }
            "--timeout" => {
                i += 1;
                let s = args.get(i).ok_or("missing --timeout")?;
                timeout_secs = s.parse().map_err(|_| format!("invalid --timeout: {s}"))?;
            }
            other => return Err(format!("unknown flag for recv: {other}")),
        }
        i += 1;
    }

    let ik_priv: [u8; 32] =
        hex_decode_array(ik_hex.as_deref().ok_or("missing --ik")?)
            .map_err(|e| format!("invalid --ik: {e}"))?;
    let my_kp = KeyPair::from_private(ik_priv);
    let spk_priv: [u8; 32] = match spk_hex {
        Some(ref h) => hex_decode_array(h).map_err(|e| format!("invalid --spk: {e}"))?,
        None => my_kp.priv_key,
    };
    let spk_kp = KeyPair::from_private(spk_priv);

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = stream.set_nodelay(true);
    set_remaining_timeout(&stream, deadline)?;

    let my_mailbox = mailbox_id(&my_kp.pub_key);
    write_tcp_frame(
        &mut stream,
        &Frame::Register {
            mailbox_id: my_mailbox,
        },
    )
    .map_err(|e| format!("register failed: {e}"))?;

    let mut sessions: HashMap<[u8; 32], RatchetSession> = HashMap::new();
    let mut received: usize = 0;

    while received < count {
        set_remaining_timeout(&stream, deadline)?;
        let frame = read_tcp_frame(&mut stream).map_err(|e| format!("read frame failed: {e}"))?;
        let blob = match frame {
            Frame::Deliver { blob, .. } => blob,
            _ => continue,
        };

        let unsealed = unseal_envelope(&my_kp.priv_key, &my_kp.pub_key, &blob)
            .map_err(|e| format!("unseal failed: {e}"))?;

        if (unsealed.flags & FLAG_CHAFF) != 0 {
            continue;
        }

        let sender_ik = unsealed.sender_ik_pub;
        let pt = if unsealed.is_x3dh_init() && !sessions.contains_key(&sender_ik) {
            if unsealed.payload.len() < 40 {
                return Err("short X3DH ratchet message".to_string());
            }
            let mut alice_ek_pub = [0u8; 32];
            alice_ek_pub.copy_from_slice(&unsealed.payload[0..32]);
            let mut sess = RatchetSession::init_responder(
                &my_kp.priv_key,
                &spk_kp.priv_key,
                &sender_ik,
                &alice_ek_pub,
                &psk,
            )
            .map_err(|e| format!("X3DH responder init failed: {e}"))?;
            let pt = sess
                .decrypt(&unsealed.payload)
                .map_err(|e| format!("ratchet decrypt failed: {e}"))?;
            sessions.insert(sender_ik, sess);
            pt
        } else {
            let sess = sessions
                .get_mut(&sender_ik)
                .ok_or("received non-init message without an existing session")?;
            sess.decrypt(&unsealed.payload)
                .map_err(|e| format!("ratchet decrypt failed: {e}"))?
        };

        let text = String::from_utf8(pt).map_err(|_| "decrypted payload is not valid UTF-8")?;
        println!("DECRYPTED:{}:{}", hex_encode(&sender_ik), text);
        let _ = io::stdout().flush();
        received += 1;

        if let Some(ref reply) = reply_payload {
            let sess = sessions
                .get_mut(&sender_ik)
                .ok_or("missing session for reply")?;
            let reply_ratchet = sess
                .encrypt(reply.as_bytes())
                .map_err(|e| format!("reply ratchet encrypt failed: {e}"))?;
            let reply_sealed = seal_envelope(&sender_ik, &my_kp.pub_key, 0x00, &reply_ratchet)
                .map_err(|e| format!("reply seal failed: {e}"))?;
            let dest_mailbox = mailbox_id(&sender_ik);
            write_tcp_frame(
                &mut stream,
                &Frame::Send {
                    dest_mailbox_id: dest_mailbox,
                    ttl_secs: 3600,
                    blob: reply_sealed,
                },
            )
            .map_err(|e| format!("reply send failed: {e}"))?;

            // Wait for reply ACK
            loop {
                set_remaining_timeout(&stream, deadline)?;
                match read_tcp_frame(&mut stream).map_err(|e| format!("read reply ACK failed: {e}"))? {
                    Frame::Ack { status, .. } => {
                        if status == velvetlock_crypto::wire::ACK_ERR {
                            return Err("relay returned ACK_ERR for reply".to_string());
                        }
                        break;
                    }
                    _ => continue,
                }
            }
        }
    }

    Ok(())
}

fn deaddrop_derive(code: &str) -> ([u8; 32], [u8; 32]) {
    let drop_hash = sha256_chunks(&[b"VL1:DEADDROP:HASH:", code.as_bytes()]);
    let key = hkdf_sha256_array::<32>(&[], code.as_bytes(), b"VL1:DEADDROP:KEY");
    (drop_hash, key)
}

fn cmd_deaddrop_put(args: &[String]) -> Result<(), String> {
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 7777;
    let mut code: Option<String> = None;
    let mut payload: Option<String> = None;
    let mut ttl_secs: u32 = 3600;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args.get(i).ok_or("missing --host")?.clone();
            }
            "--port" => {
                i += 1;
                let s = args.get(i).ok_or("missing --port")?;
                port = s.parse().map_err(|_| format!("invalid --port: {s}"))?;
            }
            "--code" => {
                i += 1;
                code = Some(args.get(i).ok_or("missing --code")?.clone());
            }
            "--payload" => {
                i += 1;
                payload = Some(args.get(i).ok_or("missing --payload")?.clone());
            }
            "--ttl" => {
                i += 1;
                let s = args.get(i).ok_or("missing --ttl")?;
                ttl_secs = s.parse().map_err(|_| format!("invalid --ttl: {s}"))?;
            }
            other => return Err(format!("unknown flag for deaddrop-put: {other}")),
        }
        i += 1;
    }

    let code = code.ok_or("missing --code")?;
    let payload = payload.ok_or("missing --payload")?;
    let (drop_hash, mut key) = deaddrop_derive(&code);
    let nonce = random_array::<12>().map_err(|e| e.to_string())?;
    let padded = pad_random(payload.as_bytes()).map_err(|e| e.to_string())?;
    let ct = aead_encrypt(&key, &nonce, &drop_hash, &padded);
    zeroize(&mut key);

    let mut blob = Vec::with_capacity(12 + ct.len());
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ct);

    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    write_tcp_frame(
        &mut stream,
        &Frame::DeadDropPut {
            drop_hash,
            ttl_secs,
            blob,
        },
    )
    .map_err(|e| format!("deaddrop-put send failed: {e}"))?;

    match read_tcp_frame(&mut stream).map_err(|e| format!("read ACK failed: {e}"))? {
        Frame::Ack { status, .. } if status != velvetlock_crypto::wire::ACK_ERR => {
            println!("DEADDROP_STORED:{}", hex_encode(&drop_hash));
            Ok(())
        }
        _ => Err("deaddrop-put failed".to_string()),
    }
}

fn cmd_deaddrop_get(args: &[String]) -> Result<(), String> {
    let mut host = String::from("127.0.0.1");
    let mut port: u16 = 7777;
    let mut code: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--host" => {
                i += 1;
                host = args.get(i).ok_or("missing --host")?.clone();
            }
            "--port" => {
                i += 1;
                let s = args.get(i).ok_or("missing --port")?;
                port = s.parse().map_err(|_| format!("invalid --port: {s}"))?;
            }
            "--code" => {
                i += 1;
                code = Some(args.get(i).ok_or("missing --code")?.clone());
            }
            other => return Err(format!("unknown flag for deaddrop-get: {other}")),
        }
        i += 1;
    }

    let code = code.ok_or("missing --code")?;
    let (drop_hash, mut key) = deaddrop_derive(&code);

    let mut stream = TcpStream::connect((host.as_str(), port))
        .map_err(|e| format!("connect {host}:{port} failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    write_tcp_frame(&mut stream, &Frame::DeadDropGet { drop_hash })
        .map_err(|e| format!("deaddrop-get send failed: {e}"))?;

    match read_tcp_frame(&mut stream).map_err(|e| format!("read deaddrop response failed: {e}"))? {
        Frame::DeadDropData { blob: Some(blob) } => {
            if blob.len() < 12 + 16 {
                zeroize(&mut key);
                return Err("corrupted dead-drop blob".to_string());
            }
            let mut nonce = [0u8; 12];
            nonce.copy_from_slice(&blob[0..12]);
            let padded = aead_decrypt(&key, &nonce, &drop_hash, &blob[12..])
                .map_err(|e| format!("dead-drop decrypt failed: {e}"));
            zeroize(&mut key);
            let padded = padded?;
            let pt = unpad(&padded).map_err(|e| format!("dead-drop unpad failed: {e}"))?;
            let text = std::str::from_utf8(pt).map_err(|_| "dead-drop payload is not UTF-8")?;
            println!("DEADDROP_DECRYPTED:{text}");
            Ok(())
        }
        Frame::DeadDropData { blob: None } => {
            zeroize(&mut key);
            println!("DEADDROP_NOT_FOUND");
            process::exit(1);
        }
        _ => {
            zeroize(&mut key);
            Err("unexpected frame from relay".to_string())
        }
    }
}

fn cmd_stego_hide(args: &[String]) -> Result<(), String> {
    let mut cover: Option<String> = None;
    let mut data: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--cover" => {
                i += 1;
                cover = Some(args.get(i).ok_or("missing --cover")?.clone());
            }
            "--data" => {
                i += 1;
                data = Some(args.get(i).ok_or("missing --data")?.clone());
            }
            other => return Err(format!("unknown flag for stego-hide: {other}")),
        }
        i += 1;
    }

    let cover = cover.ok_or("missing --cover")?;
    let data = data.ok_or("missing --data")?;
    println!("{}", stego_encode(&cover, data.as_bytes()));
    Ok(())
}

fn cmd_stego_reveal(args: &[String]) -> Result<(), String> {
    let mut text: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--text" => {
                i += 1;
                text = Some(args.get(i).ok_or("missing --text")?.clone());
            }
            other => return Err(format!("unknown flag for stego-reveal: {other}")),
        }
        i += 1;
    }

    let text = text.ok_or("missing --text")?;
    let decoded = stego_decode(&text).map_err(|e| format!("stego decode failed: {e}"))?;
    let s = String::from_utf8(decoded).map_err(|_| "decoded stego payload is not UTF-8")?;
    println!("{s}");
    Ok(())
}

fn parse_rgb(hex: &str) -> (u8, u8, u8) {
    let h = hex.trim_start_matches('#');
    if h.len() == 6 {
        if let Ok(b) = hex_decode(h) {
            return (b[0], b[1], b[2]);
        }
    }
    (255, 133, 192)
}

fn render_ansi_frame(frame: &str, bg: (u8, u8, u8), fg: (u8, u8, u8)) -> io::Result<()> {
    let mut out = io::stdout().lock();
    for line in frame.lines() {
        write!(out, "\x1b[48;2;{};{};{}m", bg.0, bg.1, bg.2)?;
        for ch in line.chars() {
            if ch == '#' {
                write!(out, "\x1b[38;2;{};{};{}m██", fg.0, fg.1, fg.2)?;
            } else {
                write!(out, "  ")?;
            }
        }
        writeln!(out, "\x1b[0m")?;
    }
    out.flush()
}

fn cmd_sticker_preview(args: &[String]) -> Result<(), String> {
    let mut sticker_id: Option<String> = None;
    let mut stickers_path = String::from(DEFAULT_STICKERS_PATH);
    let mut animate = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--id" => {
                i += 1;
                sticker_id = Some(args.get(i).ok_or("missing --id")?.clone());
            }
            "--stickers" => {
                i += 1;
                stickers_path = args.get(i).ok_or("missing --stickers")?.clone();
            }
            "--animate" => {
                animate = true;
            }
            other => return Err(format!("unknown flag for sticker-preview: {other}")),
        }
        i += 1;
    }

    let target_id = sticker_id.ok_or("missing --id")?;
    let raw = fs::read_to_string(&stickers_path)
        .map_err(|e| format!("failed to read {stickers_path}: {e}"))?;
    let root = parse_json(&raw).map_err(|e| format!("failed to parse stickers.json: {e}"))?;
    let stickers = root
        .get("stickers")
        .and_then(|v| v.as_array())
        .ok_or("missing `stickers` array")?;

    let found = stickers
        .iter()
        .find(|s| s.get("id").and_then(|v| v.as_str()) == Some(target_id.as_str()))
        .ok_or_else(|| format!("sticker not found: {target_id}"))?;

    let name = req_str(found, "name")?;
    let pack = req_str(found, "pack")?;
    let caption = req_str(found, "caption")?;
    let anim = req_str(found, "anim")?;
    let bg = parse_rgb(req_str(found, "bg")?);
    let fg = parse_rgb(req_str(found, "fg")?);
    let accent = parse_rgb(req_str(found, "accent")?);
    let frames = found
        .get("frames16")
        .and_then(|v| v.as_array())
        .ok_or("missing `frames16`")?;

    let ignore_broken_pipe = |res: io::Result<()>| -> Result<bool, String> {
        match res {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(false),
            Err(e) => Err(format!("stdout write error: {e}")),
        }
    };

    if !ignore_broken_pipe(writeln!(
        io::stdout(),
        "\x1b[1;38;2;{};{};{}m✦ {} [{}] ({}) — {}\x1b[0m",
        accent.0, accent.1, accent.2, name, pack, anim, caption
    ))? {
        return Ok(());
    }

    if animate && !frames.is_empty() {
        for cycle in 0..4 {
            let f = frames[cycle % frames.len()]
                .as_str()
                .ok_or("invalid frame string")?;
            if !ignore_broken_pipe(writeln!(io::stdout(), "--- Frame {} ---", (cycle % frames.len()) + 1))? {
                return Ok(());
            }
            if !ignore_broken_pipe(render_ansi_frame(f, bg, fg))? {
                return Ok(());
            }
            thread::sleep(Duration::from_millis(250));
        }
    } else {
        for (idx, frame_val) in frames.iter().enumerate() {
            let f = frame_val.as_str().ok_or("invalid frame string")?;
            if !ignore_broken_pipe(writeln!(io::stdout(), "--- Frame {} ---", idx + 1))? {
                return Ok(());
            }
            if !ignore_broken_pipe(render_ansi_frame(f, bg, fg))? {
                return Ok(());
            }
        }
    }

    Ok(())
}
