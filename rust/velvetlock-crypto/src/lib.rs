#![no_std]

extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

pub mod aead;
pub mod encoding;
pub mod error;
pub mod group;
pub mod identity;
pub mod json;
pub mod kdf;
pub mod onion;
pub mod padding;
pub mod ratchet;
pub mod rng;
pub mod sealed;
pub mod sha256;
pub mod vault;
pub mod wire;
pub mod x25519;
pub mod zeroize;

pub use aead::{aead_decrypt, aead_encrypt};
pub use encoding::{
    armor_decode, armor_encode, base64_decode, base64_encode, hex_decode, hex_decode_array,
    hex_encode, stego_decode, stego_encode,
};
pub use error::VelvetError;
pub use group::GroupSenderKey;
pub use identity::{mailbox_id, safety_number, KeyPair, SafetyNumber, EMOJI_TABLE};
pub use kdf::{
    hkdf_expand, hkdf_extract, hkdf_sha256, hkdf_sha256_array, hmac_sha256, hmac_sha256_chunks,
    pbkdf2_hmac_sha256, pbkdf2_hmac_sha256_into,
};
pub use onion::{onion_unwrap, onion_wrap_deterministic, OnionLayer};
#[cfg(feature = "std")]
pub use onion::{onion_wrap, onion_wrap_route};
#[cfg(feature = "std")]
pub use padding::pad_random;
pub use padding::{pad_with_filler, pad_zero, padded_bucket_size, unpad};
pub use ratchet::{
    kdf_ck, kdf_rk, msg_nonce, x3dh_initiator_rk0, x3dh_responder_rk0, RatchetSession, MAX_SKIP,
};
pub use rng::DeterministicRng;
#[cfg(feature = "std")]
pub use rng::{random_array, random_bytes};
#[cfg(feature = "std")]
pub use sealed::seal_envelope;
pub use sealed::{
    seal_envelope_deterministic, unseal_envelope, SealedMessage, FLAG_CHAFF, FLAG_X3DH_INIT,
};
pub use sha256::{sha256, sha256_chunks, Sha256};
#[cfg(feature = "std")]
pub use vault::vault_encrypt;
pub use vault::{vault_decrypt, vault_encrypt_with_params, DEFAULT_VAULT_ITERATIONS};
pub use wire::Frame;
pub use x25519::{x25519, x25519_public_from_private, x25519_raw};
pub use zeroize::{ct_eq, is_all_zero, zeroize, SecretKey};

#[cfg(all(test, feature = "std"))]
mod tests {
    use super::*;
    use crate::json::parse_json;

    const VECTORS_JSON: &str = include_str!("../../../spec/vectors.json");

    fn get_str<'a>(val: &'a json::JsonValue, key: &str) -> &'a str {
        val.get(key)
            .and_then(|v| v.as_str())
            .expect("missing string field in vectors.json")
    }

    #[test]
    fn test_all_authoritative_vectors() {
        let root = parse_json(VECTORS_JSON).expect("parse vectors.json");

        // 1. Primitives
        let prim = root.get("primitives").unwrap();
        assert_eq!(hex_encode(&sha256(b"")), get_str(prim, "sha256_empty"));
        assert_eq!(hex_encode(&sha256(b"abc")), get_str(prim, "sha256_abc"));

        // HMAC-SHA256
        let hmac_v = prim.get("hmac_sha256").unwrap();
        let hmac_key = hex_decode(get_str(hmac_v, "key")).unwrap();
        let hmac_data = hex_decode(get_str(hmac_v, "data")).unwrap();
        assert_eq!(
            hex_encode(&hmac_sha256(&hmac_key, &hmac_data)),
            get_str(hmac_v, "mac")
        );

        // HKDF-SHA256
        let hkdf_v = prim.get("hkdf_sha256").unwrap();
        let salt = hex_decode(get_str(hkdf_v, "salt")).unwrap();
        let ikm = hex_decode(get_str(hkdf_v, "ikm")).unwrap();
        let info = hex_decode(get_str(hkdf_v, "info")).unwrap();
        let len = hkdf_v.get("len").unwrap().as_u64().unwrap() as usize;
        let okm = hkdf_sha256(&salt, &ikm, &info, len).unwrap();
        assert_eq!(hex_encode(&okm), get_str(hkdf_v, "okm"));

        // X25519 RFC 7748
        let x_v = prim.get("x25519_rfc7748").unwrap();
        let priv_a: [u8; 32] = hex_decode_array(get_str(x_v, "priv_a")).unwrap();
        let pub_a: [u8; 32] = hex_decode_array(get_str(x_v, "pub_a")).unwrap();
        let priv_b: [u8; 32] = hex_decode_array(get_str(x_v, "priv_b")).unwrap();
        let pub_b: [u8; 32] = hex_decode_array(get_str(x_v, "pub_b")).unwrap();
        let expected_shared = get_str(x_v, "shared");
        assert_eq!(x25519_public_from_private(&priv_a), pub_a);
        assert_eq!(x25519_public_from_private(&priv_b), pub_b);
        assert_eq!(
            hex_encode(&x25519(&priv_a, &pub_b).unwrap()),
            expected_shared
        );
        assert_eq!(
            hex_encode(&x25519(&priv_b, &pub_a).unwrap()),
            expected_shared
        );
        // Reject all-zero low-order point
        assert_eq!(x25519(&priv_a, &[0u8; 32]), Err(VelvetError::WeakKey));

        // ChaCha20-Poly1305 RFC 8439
        let aead_v = prim.get("chacha20_poly1305_rfc8439").unwrap();
        let key: [u8; 32] = hex_decode_array(get_str(aead_v, "key")).unwrap();
        let nonce: [u8; 12] = hex_decode_array(get_str(aead_v, "nonce")).unwrap();
        let aad = hex_decode(get_str(aead_v, "aad")).unwrap();
        let pt = hex_decode(get_str(aead_v, "plaintext")).unwrap();
        let expected_ct = get_str(aead_v, "ciphertext_and_tag");
        let ct = aead_encrypt(&key, &nonce, &aad, &pt);
        assert_eq!(hex_encode(&ct), expected_ct);
        assert_eq!(aead_decrypt(&key, &nonce, &aad, &ct).unwrap(), pt);

        // Tamper detection
        let mut tampered = ct.clone();
        tampered[0] ^= 0x01;
        assert_eq!(
            aead_decrypt(&key, &nonce, &aad, &tampered),
            Err(VelvetError::AuthFailed)
        );
        let mut tampered_tag = ct.clone();
        let last = tampered_tag.len() - 1;
        tampered_tag[last] ^= 0x80;
        assert_eq!(
            aead_decrypt(&key, &nonce, &aad, &tampered_tag),
            Err(VelvetError::AuthFailed)
        );

        // PBKDF2-HMAC-SHA256
        let pbk_v = prim.get("pbkdf2_sha256").unwrap();
        let pw = get_str(pbk_v, "password").as_bytes();
        let pbk_salt = hex_decode(get_str(pbk_v, "salt")).unwrap();
        let iters = pbk_v.get("iterations").unwrap().as_u64().unwrap() as u32;
        let dk = pbkdf2_hmac_sha256(pw, &pbk_salt, iters, 32).unwrap();
        assert_eq!(hex_encode(&dk), get_str(pbk_v, "dk"));

        // 2. Identity, Mailboxes, Safety Numbers
        let id_v = root.get("identity").unwrap();
        let alice_ik_priv: [u8; 32] = hex_decode_array(get_str(id_v, "alice_ik_priv")).unwrap();
        let alice_ik_pub: [u8; 32] = hex_decode_array(get_str(id_v, "alice_ik_pub")).unwrap();
        let bob_ik_priv: [u8; 32] = hex_decode_array(get_str(id_v, "bob_ik_priv")).unwrap();
        let bob_ik_pub: [u8; 32] = hex_decode_array(get_str(id_v, "bob_ik_pub")).unwrap();
        let bob_spk_priv: [u8; 32] = hex_decode_array(get_str(id_v, "bob_spk_priv")).unwrap();
        let bob_spk_pub: [u8; 32] = hex_decode_array(get_str(id_v, "bob_spk_pub")).unwrap();

        assert_eq!(x25519_public_from_private(&alice_ik_priv), alice_ik_pub);
        assert_eq!(x25519_public_from_private(&bob_ik_priv), bob_ik_pub);
        assert_eq!(x25519_public_from_private(&bob_spk_priv), bob_spk_pub);
        assert_eq!(
            hex_encode(&mailbox_id(&alice_ik_pub)),
            get_str(id_v, "alice_mailbox")
        );
        assert_eq!(
            hex_encode(&mailbox_id(&bob_ik_pub)),
            get_str(id_v, "bob_mailbox")
        );

        let sas_ab = safety_number(&alice_ik_pub, &bob_ik_pub);
        let sas_ba = safety_number(&bob_ik_pub, &alice_ik_pub);
        assert_eq!(sas_ab, sas_ba);
        assert_eq!(sas_ab.numeric, get_str(id_v, "safety_number"));
        let expected_emojis: alloc::vec::Vec<&str> = id_v
            .get("safety_emojis")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap())
            .collect();
        assert_eq!(&sas_ab.emojis[..], &expected_emojis[..]);

        // 3. X3DH + PQ-PSK + Double Ratchet (4-message ping-pong)
        let rat_v = root.get("ratchet").unwrap();
        let alice_ek_priv: [u8; 32] = hex_decode_array(get_str(rat_v, "alice_ek_priv")).unwrap();
        let alice_ek_pub: [u8; 32] = hex_decode_array(get_str(rat_v, "alice_ek_pub")).unwrap();
        let alice_dh1_priv: [u8; 32] = hex_decode_array(get_str(rat_v, "alice_dh1_priv")).unwrap();
        let alice_dh1_pub: [u8; 32] = hex_decode_array(get_str(rat_v, "alice_dh1_pub")).unwrap();
        let bob_dh1_priv: [u8; 32] = hex_decode_array(get_str(rat_v, "bob_dh1_priv")).unwrap();
        let bob_dh1_pub: [u8; 32] = hex_decode_array(get_str(rat_v, "bob_dh1_pub")).unwrap();
        let pq_psk: [u8; 32] = hex_decode_array(get_str(rat_v, "pq_psk")).unwrap();

        assert_eq!(x25519_public_from_private(&alice_ek_priv), alice_ek_pub);
        assert_eq!(x25519_public_from_private(&alice_dh1_priv), alice_dh1_pub);
        assert_eq!(x25519_public_from_private(&bob_dh1_priv), bob_dh1_pub);

        let rk0_a = x3dh_initiator_rk0(
            &alice_ik_priv,
            &alice_ek_priv,
            &bob_ik_pub,
            &bob_spk_pub,
            &pq_psk,
        )
        .unwrap();
        let rk0_b = x3dh_responder_rk0(
            &bob_ik_priv,
            &bob_spk_priv,
            &alice_ik_pub,
            &alice_ek_pub,
            &pq_psk,
        )
        .unwrap();
        assert_eq!(rk0_a, rk0_b);
        assert_eq!(hex_encode(&rk0_a), get_str(rat_v, "rk0"));

        let mut alice = RatchetSession::init_initiator_with_ek(
            &alice_ik_priv,
            alice_ek_priv,
            &bob_ik_pub,
            &bob_spk_pub,
            &pq_psk,
        )
        .unwrap();
        let mut bob = RatchetSession::init_responder(
            &bob_ik_priv,
            &bob_spk_priv,
            &alice_ik_pub,
            &alice_ek_pub,
            &pq_psk,
        )
        .unwrap();

        let msgs = rat_v.get("messages").unwrap().as_array().unwrap();
        assert_eq!(msgs.len(), 4);

        // m0: Alice -> Bob
        let m0_pt = get_str(&msgs[0], "plaintext").as_bytes();
        let m0 = alice.encrypt_deterministic(m0_pt).unwrap();
        assert_eq!(hex_encode(&m0), get_str(&msgs[0], "wire"));
        assert_eq!(bob.decrypt_with_next_dh(&m0, Some(bob_dh1_priv)).unwrap(), m0_pt);

        // m1: Alice -> Bob (same DH chain)
        let m1_pt = get_str(&msgs[1], "plaintext").as_bytes();
        let m1 = alice.encrypt_deterministic(m1_pt).unwrap();
        assert_eq!(hex_encode(&m1), get_str(&msgs[1], "wire"));
        assert_eq!(bob.decrypt_with_next_dh(&m1, None).unwrap(), m1_pt);

        // m2: Bob -> Alice (DH ratchet step)
        let m2_pt = get_str(&msgs[2], "plaintext").as_bytes();
        let m2 = bob.encrypt_deterministic(m2_pt).unwrap();
        assert_eq!(hex_encode(&m2), get_str(&msgs[2], "wire"));
        assert_eq!(
            alice.decrypt_with_next_dh(&m2, Some(alice_dh1_priv)).unwrap(),
            m2_pt
        );

        // m3: Alice -> Bob (second DH ratchet step)
        let m3_pt = get_str(&msgs[3], "plaintext").as_bytes();
        let m3 = alice.encrypt_deterministic(m3_pt).unwrap();
        assert_eq!(hex_encode(&m3), get_str(&msgs[3], "wire"));
        let bob_dh2 = sha256(b"velvetlock-test-bob-dh2");
        assert_eq!(bob.decrypt_with_next_dh(&m3, Some(bob_dh2)).unwrap(), m3_pt);

        // 4. Sealed Sender (VL1S)
        let seal_v = root.get("sealed_sender").unwrap();
        let seal_eph_priv: [u8; 32] = hex_decode_array(get_str(seal_v, "eph_priv")).unwrap();
        let seal_eph_pub: [u8; 32] = hex_decode_array(get_str(seal_v, "eph_pub")).unwrap();
        assert_eq!(x25519_public_from_private(&seal_eph_priv), seal_eph_pub);
        let flags = seal_v.get("flags").unwrap().as_u64().unwrap() as u8;
        let inner_m0 = hex_decode(get_str(seal_v, "inner_ratchet_msg")).unwrap();
        assert_eq!(inner_m0, m0);

        let sealed_blob = seal_envelope_deterministic(
            &seal_eph_priv,
            &bob_ik_pub,
            &alice_ik_pub,
            flags,
            &inner_m0,
        )
        .unwrap();
        assert_eq!(hex_encode(&sealed_blob), get_str(seal_v, "sealed_blob"));

        let unsealed = unseal_envelope(&bob_ik_priv, &bob_ik_pub, &sealed_blob).unwrap();
        assert_eq!(unsealed.version, 0x01);
        assert_eq!(unsealed.flags, flags);
        assert_eq!(unsealed.sender_ik_pub, alice_ik_pub);
        assert_eq!(unsealed.payload, inner_m0);

        // 5. Onion Routing (VL1O)
        let onion_v = root.get("onion").unwrap();
        let relay_priv: [u8; 32] = hex_decode_array(get_str(onion_v, "relay_priv")).unwrap();
        let relay_pub: [u8; 32] = hex_decode_array(get_str(onion_v, "relay_pub")).unwrap();
        let onion_eph_priv: [u8; 32] = hex_decode_array(get_str(onion_v, "eph_priv")).unwrap();
        let onion_eph_pub: [u8; 32] = hex_decode_array(get_str(onion_v, "eph_pub")).unwrap();
        let dest_mailbox: [u8; 32] = hex_decode_array(get_str(onion_v, "dest_mailbox")).unwrap();
        assert_eq!(x25519_public_from_private(&relay_priv), relay_pub);
        assert_eq!(x25519_public_from_private(&onion_eph_priv), onion_eph_pub);

        let onion_blob = onion_wrap_deterministic(
            &onion_eph_priv,
            &relay_pub,
            &OnionLayer::Deliver {
                dest_mailbox,
                inner_blob: sealed_blob.clone(),
            },
        )
        .unwrap();
        assert_eq!(hex_encode(&onion_blob), get_str(onion_v, "onion_blob"));

        let unwrapped = onion_unwrap(&relay_priv, &relay_pub, &onion_blob).unwrap();
        assert_eq!(
            unwrapped,
            OnionLayer::Deliver {
                dest_mailbox,
                inner_blob: sealed_blob,
            }
        );

        // 6. Encrypted Local Vault (VL1V)
        let vault_v = root.get("vault").unwrap();
        let v_pw = get_str(vault_v, "password").as_bytes();
        let v_salt: [u8; 16] = hex_decode_array(get_str(vault_v, "salt")).unwrap();
        let v_iters = vault_v.get("iterations").unwrap().as_u64().unwrap() as u32;
        let v_nonce: [u8; 12] = hex_decode_array(get_str(vault_v, "nonce")).unwrap();
        let v_pt = get_str(vault_v, "plaintext").as_bytes();

        let v_blob = vault_encrypt_with_params(v_pw, &v_salt, v_iters, &v_nonce, v_pt).unwrap();
        assert_eq!(hex_encode(&v_blob), get_str(vault_v, "vault_blob"));
        assert_eq!(vault_decrypt(v_pw, &v_blob).unwrap(), v_pt);
        assert_eq!(
            vault_decrypt(b"wrong-password", &v_blob),
            Err(VelvetError::AuthFailed)
        );
    }

    #[test]
    fn test_double_ratchet_out_of_order_and_max_skip() {
        let alice_ik = KeyPair::generate().unwrap();
        let bob_ik = KeyPair::generate().unwrap();
        let bob_spk = KeyPair::generate().unwrap();
        let psk = [0x42u8; 32];

        let mut alice =
            RatchetSession::init_initiator(&alice_ik.priv_key, &bob_ik.pub_key, &bob_spk.pub_key, &psk)
                .unwrap();

        let c0 = alice.encrypt(b"msg-0").unwrap();
        let c1 = alice.encrypt(b"msg-1").unwrap();
        let c2 = alice.encrypt(b"msg-2").unwrap();
        let c3 = alice.encrypt(b"msg-3").unwrap();

        let mut ek_pub = [0u8; 32];
        ek_pub.copy_from_slice(&c0[0..32]);
        let mut bob = RatchetSession::init_responder(
            &bob_ik.priv_key,
            &bob_spk.priv_key,
            &alice_ik.pub_key,
            &ek_pub,
            &psk,
        )
        .unwrap();

        // Deliver out of order: c2, c0, c3, c1
        assert_eq!(bob.decrypt(&c2).unwrap(), b"msg-2");
        assert_eq!(bob.decrypt(&c0).unwrap(), b"msg-0");
        assert_eq!(bob.decrypt(&c3).unwrap(), b"msg-3");
        assert_eq!(bob.decrypt(&c1).unwrap(), b"msg-1");

        // Replay must fail
        assert_eq!(bob.decrypt(&c1), Err(VelvetError::AuthFailed));

        // Exceed MAX_SKIP must fail cleanly without corrupting state
        for _ in 0..(MAX_SKIP + 1) {
            let _ = alice.encrypt(b"skip").unwrap();
        }
        let too_far = alice.encrypt(b"too-far").unwrap();
        assert_eq!(bob.decrypt(&too_far), Err(VelvetError::SkippedLimitExceeded));
    }

    #[test]
    fn test_multi_hop_onion_route() {
        let r1 = KeyPair::generate().unwrap();
        let r2 = KeyPair::generate().unwrap();
        let dest = [0x99u8; 32];
        let payload = b"VL1S-inner-test-payload";

        let wrapped = onion_wrap_route(
            &[("127.0.0.1:7777", r1.pub_key), ("127.0.0.1:7778", r2.pub_key)],
            &dest,
            payload,
        )
        .unwrap();

        match onion_unwrap(&r1.priv_key, &r1.pub_key, &wrapped).unwrap() {
            OnionLayer::Forward {
                next_addr,
                inner_blob,
            } => {
                assert_eq!(next_addr, "127.0.0.1:7778");
                match onion_unwrap(&r2.priv_key, &r2.pub_key, &inner_blob).unwrap() {
                    OnionLayer::Deliver {
                        dest_mailbox,
                        inner_blob: final_blob,
                    } => {
                        assert_eq!(dest_mailbox, dest);
                        assert_eq!(final_blob, payload);
                    }
                    _ => panic!("expected Deliver"),
                }
            }
            _ => panic!("expected Forward"),
        }
    }

    #[test]
    fn test_group_sender_key_and_out_of_order() {
        let mut sender = GroupSenderKey::generate("grp_velvet_01").unwrap();
        let mut receiver = GroupSenderKey::new("grp_velvet_01", *sender.chain_key());

        let (i0, ct0) = sender.encrypt(b"hello group 0").unwrap();
        let (i1, ct1) = sender.encrypt(b"hello group 1").unwrap();
        let (i2, ct2) = sender.encrypt(b"hello group 2").unwrap();

        assert_eq!(receiver.decrypt(i2, &ct2).unwrap(), b"hello group 2");
        assert_eq!(receiver.decrypt(i0, &ct0).unwrap(), b"hello group 0");
        assert_eq!(receiver.decrypt(i1, &ct1).unwrap(), b"hello group 1");
        assert_eq!(receiver.decrypt(i1, &ct1), Err(VelvetError::AuthFailed));
    }

    #[test]
    fn test_armor_and_stego_and_zeroize() {
        let sample = b"VL1S\x00\x01\x02\xffvelvetlock secret payload";
        let armored = armor_encode(sample);
        assert!(armored.starts_with("-----BEGIN VELVETLOCK MESSAGE-----\n"));
        assert!(armored.ends_with("\n-----END VELVETLOCK MESSAGE-----"));
        assert_eq!(armor_decode(&armored).unwrap(), sample);

        let cover = "今晚月色真美🌙";
        let hidden = b"meet at 23:00";
        let stego = stego_encode(cover, hidden);
        assert_eq!(stego_decode(&stego).unwrap(), hidden);

        let mut secret = [0xAAu8; 64];
        zeroize(&mut secret);
        assert!(is_all_zero(&secret));
    }

    #[test]
    fn test_wire_frame_roundtrips() {
        let frames = alloc::vec![
            Frame::Register { mailbox_id: [1u8; 32] },
            Frame::Send { dest_mailbox_id: [2u8; 32], ttl_secs: 600, blob: b"abc".to_vec() },
            Frame::Deliver { msg_id: 42, timestamp_ms: 1734278400000, blob: b"xyz".to_vec() },
            Frame::Ack { msg_id: 42, status: wire::ACK_QUEUED },
            Frame::Ping { nonce: 0x123456789abcdef0 },
            Frame::Pong { nonce: 0x123456789abcdef0 },
            Frame::DeadDropPut { drop_hash: [3u8; 32], ttl_secs: 120, blob: b"drop".to_vec() },
            Frame::DeadDropGet { drop_hash: [3u8; 32] },
            Frame::DeadDropData { blob: None },
            Frame::DeadDropData { blob: Some(b"found".to_vec()) },
            Frame::RelayInfoReq,
            Frame::RelayInfoResp { relay_pub: [4u8; 32], active_mailboxes: 7, queued_blobs: 3 },
            Frame::PublishBundle { mailbox_id: [5u8; 32], ik_pub: [6u8; 32], spk_pub: [7u8; 32] },
            Frame::FetchBundle { mailbox_id: [5u8; 32] },
            Frame::BundleResp { bundle: None },
            Frame::BundleResp { bundle: Some(([6u8; 32], [7u8; 32])) },
            Frame::OnionSend { blob: b"VL1O...".to_vec() },
        ];
        for f in frames {
            let enc = f.encode();
            let dec = Frame::decode(&enc).unwrap();
            assert_eq!(dec, f);
        }
    }
}
