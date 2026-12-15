#!/usr/bin/env node
// Comprehensive VL1 test suite for web/crypto.js against spec/vectors.json
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as vl from './crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const vectorsPath = path.resolve(__dirname, '../spec/vectors.json');
const V = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

function assertEq(actual, expected, label) {
  if (actual !== expected) {
    throw new Error(`FAIL [${label}]:\n  actual:   ${actual}\n  expected: ${expected}`);
  }
}

function assertThrows(fn, label) {
  let threw = false;
  try {
    fn();
  } catch {
    threw = true;
  }
  if (!threw) throw new Error(`FAIL [${label}]: expected error but succeeded`);
}

let passed = 0;
const ok = (name) => {
  passed += 1;
  console.log(`  [PASS] ${name}`);
};

console.log('Running VL1 Pure-JS Crypto Verification against spec/vectors.json...');

// 1. SHA-256
assertEq(vl.toHex(vl.sha256(new Uint8Array(0))), V.primitives.sha256_empty, 'sha256_empty');
assertEq(vl.toHex(vl.sha256('abc')), V.primitives.sha256_abc, 'sha256_abc');
ok('SHA-256 (empty & "abc")');

// 2. HMAC-SHA256
const hm = vl.hmacSha256(
  vl.fromHex(V.primitives.hmac_sha256.key),
  vl.fromHex(V.primitives.hmac_sha256.data)
);
assertEq(vl.toHex(hm), V.primitives.hmac_sha256.mac, 'hmac_sha256');
ok('HMAC-SHA256');

// 3. HKDF-SHA256
const hk = vl.hkdfSha256(
  vl.fromHex(V.primitives.hkdf_sha256.salt),
  vl.fromHex(V.primitives.hkdf_sha256.ikm),
  vl.fromHex(V.primitives.hkdf_sha256.info),
  V.primitives.hkdf_sha256.len
);
assertEq(vl.toHex(hk), V.primitives.hkdf_sha256.okm, 'hkdf_sha256');
ok('HKDF-SHA256');

// 4. X25519 (RFC 7748) + low-order point rejection
const x = V.primitives.x25519_rfc7748;
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(x.priv_a))), x.pub_a, 'x25519 pub_a');
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(x.priv_b))), x.pub_b, 'x25519 pub_b');
assertEq(vl.toHex(vl.x25519(vl.fromHex(x.priv_a), vl.fromHex(x.pub_b))), x.shared, 'x25519 shared A->B');
assertEq(vl.toHex(vl.x25519(vl.fromHex(x.priv_b), vl.fromHex(x.pub_a))), x.shared, 'x25519 shared B->A');
assertThrows(() => vl.x25519(vl.fromHex(x.priv_a), new Uint8Array(32)), 'x25519 all-zero reject');
ok('X25519 RFC 7748 + low-order point rejection');

// 5. ChaCha20-Poly1305 (RFC 8439)
const cc = V.primitives.chacha20_poly1305_rfc8439;
const ct = vl.aeadEncrypt(
  vl.fromHex(cc.key),
  vl.fromHex(cc.nonce),
  vl.fromHex(cc.aad),
  vl.fromHex(cc.plaintext)
);
assertEq(vl.toHex(ct), cc.ciphertext_and_tag, 'aead encrypt');
const pt = vl.aeadDecrypt(
  vl.fromHex(cc.key),
  vl.fromHex(cc.nonce),
  vl.fromHex(cc.aad),
  ct
);
assertEq(vl.toHex(pt), cc.plaintext, 'aead decrypt');
const tampered = new Uint8Array(ct);
tampered[tampered.length - 1] ^= 0x01;
assertThrows(() => vl.aeadDecrypt(vl.fromHex(cc.key), vl.fromHex(cc.nonce), vl.fromHex(cc.aad), tampered), 'aead tamper');
ok('ChaCha20-Poly1305 RFC 8439 encrypt/decrypt/tamper');

// 6. PBKDF2-HMAC-SHA256
const pb = V.primitives.pbkdf2_sha256;
const dk = vl.pbkdf2Sha256(pb.password, vl.fromHex(pb.salt), pb.iterations, 32);
assertEq(vl.toHex(dk), pb.dk, 'pbkdf2_sha256');
ok('PBKDF2-HMAC-SHA256');

// 7. Identity, Mailboxes, Safety Number & Emoji SAS
const id = V.identity;
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(id.alice_ik_priv))), id.alice_ik_pub, 'alice_ik_pub');
assertEq(vl.toHex(vl.mailboxId(vl.fromHex(id.alice_ik_pub))), id.alice_mailbox, 'alice_mailbox');
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(id.bob_ik_priv))), id.bob_ik_pub, 'bob_ik_pub');
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(id.bob_spk_priv))), id.bob_spk_pub, 'bob_spk_pub');
assertEq(vl.toHex(vl.mailboxId(vl.fromHex(id.bob_ik_pub))), id.bob_mailbox, 'bob_mailbox');

const sasAB = vl.safetyNumber(vl.fromHex(id.alice_ik_pub), vl.fromHex(id.bob_ik_pub));
const sasBA = vl.safetyNumber(vl.fromHex(id.bob_ik_pub), vl.fromHex(id.alice_ik_pub));
assertEq(sasAB.numeric, id.safety_number, 'safety_number AB');
assertEq(sasBA.numeric, id.safety_number, 'safety_number BA symmetric');
assertEq(JSON.stringify(sasAB.emojis), JSON.stringify(id.safety_emojis), 'safety_emojis');
ok('Identity, Blinded Mailbox ID, 60-digit Safety Number & 8-Emoji SAS');

// 8. X3DH + PQ-PSK + Double Ratchet (4-message ping-pong exact wire match!)
const r = V.ratchet;
const rk0 = vl.x3dhInitRootKey({
  ikPriv: vl.fromHex(id.alice_ik_priv),
  ekOrSpkPriv: vl.fromHex(r.alice_ek_priv),
  peerIkPub: vl.fromHex(id.bob_ik_pub),
  peerSpkOrEkPub: vl.fromHex(id.bob_spk_pub),
  psk: vl.fromHex(r.pq_psk),
  isInitiator: true,
});
assertEq(vl.toHex(rk0), r.rk0, 'X3DH RK0');

const alice = vl.RatchetSession.initInitiator({
  myIkPriv: vl.fromHex(id.alice_ik_priv),
  peerIkPub: vl.fromHex(id.bob_ik_pub),
  peerSpkPub: vl.fromHex(id.bob_spk_pub),
  psk: vl.fromHex(r.pq_psk),
  ekPair: { priv: vl.fromHex(r.alice_ek_priv), pub: vl.fromHex(r.alice_ek_pub) },
});
const bob = vl.RatchetSession.initResponder({
  myIkPriv: vl.fromHex(id.bob_ik_priv),
  mySpkPriv: vl.fromHex(id.bob_spk_priv),
  mySpkPub: vl.fromHex(id.bob_spk_pub),
  peerIkPub: vl.fromHex(id.alice_ik_pub),
  peerEkPub: vl.fromHex(r.alice_ek_pub),
  psk: vl.fromHex(r.pq_psk),
});

// m0: A -> B
const w0 = alice.encrypt(vl.utf8Encode(r.messages[0].plaintext), { deterministic: true });
assertEq(vl.toHex(w0), r.messages[0].wire, 'ratchet m0 wire');
const d0 = bob.decrypt(w0, { nextDhPair: { priv: vl.fromHex(r.bob_dh1_priv), pub: vl.fromHex(r.bob_dh1_pub) } });
assertEq(vl.utf8Decode(d0), r.messages[0].plaintext, 'ratchet m0 plain');

// m1: A -> B
const w1 = alice.encrypt(vl.utf8Encode(r.messages[1].plaintext), { deterministic: true });
assertEq(vl.toHex(w1), r.messages[1].wire, 'ratchet m1 wire');
const d1 = bob.decrypt(w1);
assertEq(vl.utf8Decode(d1), r.messages[1].plaintext, 'ratchet m1 plain');

// m2: B -> A
const w2 = bob.encrypt(vl.utf8Encode(r.messages[2].plaintext), { deterministic: true });
assertEq(vl.toHex(w2), r.messages[2].wire, 'ratchet m2 wire');
const d2 = alice.decrypt(w2, { nextDhPair: { priv: vl.fromHex(r.alice_dh1_priv), pub: vl.fromHex(r.alice_dh1_pub) } });
assertEq(vl.utf8Decode(d2), r.messages[2].plaintext, 'ratchet m2 plain');

// m3: A -> B
const w3 = alice.encrypt(vl.utf8Encode(r.messages[3].plaintext), { deterministic: true });
assertEq(vl.toHex(w3), r.messages[3].wire, 'ratchet m3 wire');
const d3 = bob.decrypt(w3);
assertEq(vl.utf8Decode(d3), r.messages[3].plaintext, 'ratchet m3 plain');

// Out-of-order delivery & serialization test
const alice2 = vl.RatchetSession.deserialize(JSON.parse(JSON.stringify(alice.serialize())));
const bob2 = vl.RatchetSession.deserialize(JSON.parse(JSON.stringify(bob.serialize())));
const ooo1 = alice2.encrypt(vl.utf8Encode('ooo-1'));
const ooo2 = alice2.encrypt(vl.utf8Encode('ooo-2'));
const ooo3 = alice2.encrypt(vl.utf8Encode('ooo-3'));
assertEq(vl.utf8Decode(bob2.decrypt(ooo3)), 'ooo-3', 'out-of-order #3');
assertEq(vl.utf8Decode(bob2.decrypt(ooo1)), 'ooo-1', 'out-of-order #1');
assertEq(vl.utf8Decode(bob2.decrypt(ooo2)), 'ooo-2', 'out-of-order #2');
ok('X3DH + PQ-PSK + Double Ratchet (4 golden msgs + out-of-order + serialize)');

// 9. Sealed Sender (VL1S)
const ss = V.sealed_sender;
const sealed = vl.sealEnvelope({
  senderIkPub: vl.fromHex(ss.sender_ik_pub),
  recipientIkPub: vl.fromHex(ss.recipient_ik_pub),
  flags: ss.flags,
  ratchetMsg: vl.fromHex(ss.inner_ratchet_msg),
  ephPair: { priv: vl.fromHex(ss.eph_priv), pub: vl.fromHex(ss.eph_pub) },
  deterministic: true,
});
assertEq(vl.toHex(sealed), ss.sealed_blob, 'sealed_sender blob');
const unsealed = vl.unsealEnvelope({
  recipientIkPriv: vl.fromHex(id.bob_ik_priv),
  recipientIkPub: vl.fromHex(ss.recipient_ik_pub),
  sealedBlob: sealed,
});
assertEq(unsealed.version, 1, 'unsealed version');
assertEq(unsealed.flags, ss.flags, 'unsealed flags');
assertEq(vl.toHex(unsealed.senderIkPub), ss.sender_ik_pub, 'unsealed sender');
assertEq(vl.toHex(unsealed.payload), ss.inner_ratchet_msg, 'unsealed payload');
ok('Sealed Sender (VL1S)');

// 10. Multi-Hop Onion Routing (VL1O)
const on = V.onion;
assertEq(vl.toHex(vl.x25519PublicKey(vl.fromHex(on.relay_priv))), on.relay_pub, 'onion relay_pub');
const onionBlob = vl.onionWrap({
  relayPub: vl.fromHex(on.relay_pub),
  destMailbox: vl.fromHex(on.dest_mailbox),
  innerBlob: vl.fromHex(ss.sealed_blob),
  ephPair: { priv: vl.fromHex(on.eph_priv), pub: vl.fromHex(on.eph_pub) },
});
assertEq(vl.toHex(onionBlob), on.onion_blob, 'onion_blob');
const peeled = vl.onionUnwrap({
  relayPriv: vl.fromHex(on.relay_priv),
  relayPub: vl.fromHex(on.relay_pub),
  onionBlob,
});
assertEq(peeled.mode, 'deliver', 'onion unwrap mode');
assertEq(vl.toHex(peeled.destMailbox), on.dest_mailbox, 'onion unwrap dest_mailbox');
assertEq(vl.toHex(peeled.innerBlob), ss.sealed_blob, 'onion unwrap innerBlob');

// Multi-hop forward wrap/unwrap test
const hop2 = vl.onionWrap({
  relayPub: vl.fromHex(on.relay_pub),
  nextAddr: 'relay2.velvet.local:7777',
  innerBlob: onionBlob,
});
const peeled2 = vl.onionUnwrap({ relayPriv: vl.fromHex(on.relay_priv), onionBlob: hop2 });
assertEq(peeled2.mode, 'forward', 'onion forward mode');
assertEq(peeled2.nextAddr, 'relay2.velvet.local:7777', 'onion forward addr');
assertEq(vl.toHex(peeled2.innerBlob), on.onion_blob, 'onion forward inner');
ok('Multi-Hop Onion Routing (VL1O deliver & forward)');

// 11. Encrypted Local Vault (VL1V)
const vt = V.vault;
const vBlob = vl.vaultEncrypt(vt.plaintext, vt.password, {
  salt: vl.fromHex(vt.salt),
  iterations: vt.iterations,
  nonce: vl.fromHex(vt.nonce),
});
assertEq(vl.toHex(vBlob), vt.vault_blob, 'vault_blob');
const vPlain = vl.utf8Decode(vl.vaultDecrypt(vBlob, vt.password));
assertEq(vPlain, vt.plaintext, 'vault decrypt');
assertThrows(() => vl.vaultDecrypt(vBlob, 'wrong-password'), 'vault wrong password');
ok('Encrypted Local Vault (VL1V)');

// 12. Group Sender Keys, ASCII Armor, Zero-Width Stego, Binary Frame Codec
const gkSender = new vl.GroupSenderKey('grp_velvet_night');
const gkRecv = new vl.GroupSenderKey('grp_velvet_night', gkSender.chainKey, 0);
const g0 = gkSender.encrypt({ body: 'Secret group hi!' });
const g1 = gkSender.encrypt({ body: 'Second group msg!' });
assertEq(JSON.parse(vl.utf8Decode(gkRecv.decrypt(g1))).body, 'Second group msg!', 'group out-of-order #1');
assertEq(JSON.parse(vl.utf8Decode(gkRecv.decrypt(g0))).body, 'Secret group hi!', 'group out-of-order #0');

const armored = vl.armorEncode(sealed);
assertEq(vl.toHex(vl.armorDecode(armored)), ss.sealed_blob, 'ascii armor roundtrip');

const stego = vl.stegoHide('今天记得多喝热水', vl.utf8Encode('VelvetLock-Secret-42'));
assertEq(vl.utf8Decode(vl.stegoReveal(stego)), 'VelvetLock-Secret-42', 'zero-width stego roundtrip');

const fSend = vl.decodeFrame(vl.encodeSend(vl.fromHex(id.bob_mailbox), 600, sealed));
assertEq(fSend.name, 'SEND', 'frame SEND');
assertEq(fSend.ttlSecs, 600, 'frame SEND ttl');
assertEq(vl.toHex(fSend.blob), ss.sealed_blob, 'frame SEND blob');
ok('Group Sender Keys, ASCII Armor, Zero-Width Stego, Binary Frame Codec');

console.log(`\nALL ${passed} PURE-JS VL1 CRYPTO TESTS PASSED!`);
