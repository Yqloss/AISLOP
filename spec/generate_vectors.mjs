#!/usr/bin/env node
// Authoritative VL1 Golden Test Vector Generator using Node.js OpenSSL (node:crypto)
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const hex = (b) => Buffer.from(b).toString('hex');
const fromHex = (h) => Buffer.from(h, 'hex');

function sha256(data) {
  return crypto.createHash('sha256').update(data).digest();
}

function hmacSha256(key, data) {
  return crypto.createHmac('sha256', key).update(data).digest();
}

function hkdfSha256(salt, ikm, info, len) {
  const s = salt && salt.length ? salt : Buffer.alloc(32, 0);
  return Buffer.from(crypto.hkdfSync('sha256', ikm, s, Buffer.from(info), len));
}

function pbkdf2Sha256(password, salt, iterations, len) {
  return crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, iterations, len, 'sha256');
}

// Wrap raw 32-byte X25519 private/public keys into PKCS8/SPKI DER for node:crypto
const X25519_PKCS8_PREFIX = fromHex('302e020100300506032b656e04220420');
const X25519_SPKI_PREFIX = fromHex('302a300506032b656e032100');

function x25519PubFromPriv(priv32) {
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, priv32]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubDer = crypto.createPublicKey(privKey).export({ format: 'der', type: 'spki' });
  return pubDer.subarray(pubDer.length - 32);
}

function x25519Shared(priv32, pub32) {
  const privKey = crypto.createPrivateKey({
    key: Buffer.concat([X25519_PKCS8_PREFIX, priv32]),
    format: 'der',
    type: 'pkcs8',
  });
  const pubKey = crypto.createPublicKey({
    key: Buffer.concat([X25519_SPKI_PREFIX, pub32]),
    format: 'der',
    type: 'spki',
  });
  return crypto.diffieHellman({ privateKey: privKey, publicKey: pubKey });
}

function aeadEncrypt(key32, nonce12, aad, plaintext) {
  const cipher = crypto.createCipheriv('chacha20-poly1305', key32, nonce12, { authTagLength: 16 });
  cipher.setAAD(aad);
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  return Buffer.concat([ct, tag]);
}

function aeadDecrypt(key32, nonce12, aad, ctWithTag) {
  const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key32, nonce12, { authTagLength: 16 });
  decipher.setAAD(aad);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(ct), decipher.final()]);
}

function u32be(n) {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0, 0);
  return b;
}

function padDeterministic(payload) {
  const L = payload.length;
  const buckets = [256, 1024, 4096, 16384, 65536];
  let B = buckets.find((b) => b >= 4 + L);
  if (!B) B = Math.ceil((4 + L) / 4096) * 4096;
  const out = Buffer.alloc(B, 0);
  out.writeUInt32BE(L, 0);
  payload.copy(out, 4);
  return out;
}

function unpad(buf) {
  if (buf.length < 4) throw new Error('short padded buf');
  const L = buf.readUInt32BE(0);
  if (4 + L > buf.length) throw new Error('invalid padded len');
  return buf.subarray(4, 4 + L);
}

function mailboxId(ikPub) {
  return sha256(Buffer.concat([Buffer.from('VL1:MAILBOX:'), ikPub]));
}

const EMOJI_TABLE = [
  '🔒','🦊','🌙','🌹','⚡','🍓','🦋','💎',
  '🔥','❄️','🐱','🐰','🎀','🍒','🌌','🔮',
  '🗝️','🛡️','🎧','🌸','🕊️','🖤','💫','🍷',
  '🧸','🎭','👑','🌊','🍀','🦄','💌','🔔',
];

function safetyNumber(ikA, ikB) {
  const [first, second] = Buffer.compare(ikA, ikB) <= 0 ? [ikA, ikB] : [ikB, ikA];
  const combined = Buffer.concat([first, second]);
  const buf = hkdfSha256(Buffer.alloc(0), combined, 'VL1:SAFETY_NUM', 48);
  const groups = [];
  for (let g = 0; g < 12; g++) {
    const val = buf.readUInt32BE(g * 4) % 100000;
    groups.push(String(val).padStart(5, '0'));
  }
  const ebuf = sha256(Buffer.concat([Buffer.from('VL1:SAFETY_EMOJI:'), combined]));
  const emojis = [];
  for (let i = 0; i < 8; i++) emojis.push(EMOJI_TABLE[ebuf[i] % 32]);
  return { numeric: groups.join(' '), emojis };
}

function kdfRk(rk, dhOut) {
  const okm = hkdfSha256(rk, dhOut, 'VL1:RATCHET_RK', 64);
  return [okm.subarray(0, 32), okm.subarray(32, 64)];
}

function kdfCk(ck) {
  return [hmacSha256(ck, Buffer.from([1])), hmacSha256(ck, Buffer.from([2]))];
}

function msgNonce(mk) {
  return hkdfSha256(Buffer.alloc(0), mk, 'VL1:MSG_NONCE', 12);
}

// Deterministic test scalars (RFC 7748 test vector + VelvetLock deterministic seeds)
const rfcPrivA = fromHex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a');
const rfcPrivB = fromHex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb');
const rfcPubA = x25519PubFromPriv(rfcPrivA);
const rfcPubB = x25519PubFromPriv(rfcPrivB);
const rfcShared = x25519Shared(rfcPrivA, rfcPubB);

// Verify against RFC 7748 §6.1 known values
if (hex(rfcPubA) !== '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a') {
  throw new Error('RFC 7748 pubA mismatch');
}
if (hex(rfcShared) !== '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742') {
  throw new Error('RFC 7748 shared mismatch');
}

// Deterministic keys for Alice, Bob, Relay, Ephemeral
const aliceIkPriv = sha256(Buffer.from('velvetlock-test-alice-ik'));
const aliceIkPub = x25519PubFromPriv(aliceIkPriv);
const aliceEkPriv = sha256(Buffer.from('velvetlock-test-alice-ek0'));
const aliceEkPub = x25519PubFromPriv(aliceEkPriv);
const aliceDh1Priv = sha256(Buffer.from('velvetlock-test-alice-dh1'));
const aliceDh1Pub = x25519PubFromPriv(aliceDh1Priv);

const bobIkPriv = sha256(Buffer.from('velvetlock-test-bob-ik'));
const bobIkPub = x25519PubFromPriv(bobIkPriv);
const bobSpkPriv = sha256(Buffer.from('velvetlock-test-bob-spk'));
const bobSpkPub = x25519PubFromPriv(bobSpkPriv);
const bobDh1Priv = sha256(Buffer.from('velvetlock-test-bob-dh1'));
const bobDh1Pub = x25519PubFromPriv(bobDh1Priv);

const pqPsk = sha256(Buffer.from('velvetlock-test-pq-psk'));

// Double Ratchet 4-message ping-pong (Alice -> Bob x2, Bob -> Alice, Alice -> Bob)
function x3dhInit(ikPriv, ekPriv, peerIkPub, peerSpkPub, psk, isInitiator) {
  let dh1, dh2, dh3;
  if (isInitiator) {
    dh1 = x25519Shared(ikPriv, peerSpkPub);
    dh2 = x25519Shared(ekPriv, peerIkPub);
    dh3 = x25519Shared(ekPriv, peerSpkPub);
  } else {
    // responder: ikPriv = Bob.IK, ekPriv = Bob.SPK, peerIkPub = Alice.IK, peerSpkPub = Alice.EK
    dh1 = x25519Shared(ekPriv, peerIkPub);
    dh2 = x25519Shared(ikPriv, peerSpkPub);
    dh3 = x25519Shared(ekPriv, peerSpkPub);
  }
  const ikm = Buffer.concat([dh1, dh2, dh3, psk]);
  return hkdfSha256(Buffer.alloc(32, 0), ikm, 'VL1:X3DH_INIT', 32);
}

const rk0Alice = x3dhInit(aliceIkPriv, aliceEkPriv, bobIkPub, bobSpkPub, pqPsk, true);
const rk0Bob = x3dhInit(bobIkPriv, bobSpkPriv, aliceIkPub, aliceEkPub, pqPsk, false);
if (!rk0Alice.equals(rk0Bob)) throw new Error('X3DH RK0 mismatch');

// Alice state
let aRK = rk0Alice, aDHsPriv = aliceEkPriv, aDHsPub = aliceEkPub, aDHr = bobSpkPub;
let aCKs, aCKr = null, aNs = 0, aNr = 0, aPN = 0;
[aRK, aCKs] = kdfRk(aRK, x25519Shared(aDHsPriv, aDHr));

// Bob state
let bRK = rk0Bob, bDHsPriv = bobSpkPriv, bDHsPub = bobSpkPub, bDHr = null;
let bCKs = null, bCKr = null, bNs = 0, bNr = 0, bPN = 0;

function ratchetEncrypt(state, plaintextBuf) {
  const [mk, nextCk] = kdfCk(state.CKs);
  state.CKs = nextCk;
  const header = Buffer.concat([state.DHsPub, u32be(state.PN), u32be(state.Ns)]);
  state.Ns += 1;
  const nonce = msgNonce(mk);
  const ct = aeadEncrypt(mk, nonce, header, padDeterministic(plaintextBuf));
  return Buffer.concat([header, ct]);
}

function ratchetDecrypt(state, msg, nextDHsPriv, nextDHsPub) {
  const header = msg.subarray(0, 40);
  const dhPub = header.subarray(0, 32);
  const pn = header.readUInt32BE(32);
  const n = header.readUInt32BE(36);
  const ct = msg.subarray(40);
  if (!state.DHr || !dhPub.equals(state.DHr)) {
    state.PN = state.Ns;
    state.Ns = 0;
    state.Nr = 0;
    state.DHr = dhPub;
    [state.RK, state.CKr] = kdfRk(state.RK, x25519Shared(state.DHsPriv, state.DHr));
    state.DHsPriv = nextDHsPriv;
    state.DHsPub = nextDHsPub;
    [state.RK, state.CKs] = kdfRk(state.RK, x25519Shared(state.DHsPriv, state.DHr));
  }
  const [mk, nextCk] = kdfCk(state.CKr);
  state.CKr = nextCk;
  state.Nr += 1;
  const nonce = msgNonce(mk);
  return unpad(aeadDecrypt(mk, nonce, header, ct));
}

const aliceState = { RK: aRK, DHsPriv: aDHsPriv, DHsPub: aDHsPub, DHr: aDHr, CKs: aCKs, CKr: aCKr, Ns: aNs, Nr: aNr, PN: aPN };
const bobState = { RK: bRK, DHsPriv: bDHsPriv, DHsPub: bDHsPub, DHr: bDHr, CKs: bCKs, CKr: bCKr, Ns: bNs, Nr: bNr, PN: bPN };

const p0 = Buffer.from('{"id":"m0","t":"text","ts":1734278400000,"body":"Hello Bob from VelvetLock!"}', 'utf8');
const m0 = ratchetEncrypt(aliceState, p0);
const d0 = ratchetDecrypt(bobState, m0, bobDh1Priv, bobDh1Pub);
if (!d0.equals(p0)) throw new Error('m0 decrypt mismatch');

const p1 = Buffer.from('{"id":"m1","t":"sticker","ts":1734278401000,"sticker":{"id":"cute_blush_cat","pack":"cute"}}', 'utf8');
const m1 = ratchetEncrypt(aliceState, p1);
const d1 = ratchetDecrypt(bobState, m1, null, null);
if (!d1.equals(p1)) throw new Error('m1 decrypt mismatch');

const p2 = Buffer.from('{"id":"m2","t":"text","ts":1734278402000,"body":"Reply from Bob with DH ratchet!"}', 'utf8');
const m2 = ratchetEncrypt(bobState, p2);
const d2 = ratchetDecrypt(aliceState, m2, aliceDh1Priv, aliceDh1Pub);
if (!d2.equals(p2)) throw new Error('m2 decrypt mismatch');

const p3 = Buffer.from('{"id":"m3","t":"sticker","ts":1734278403000,"sticker":{"id":"flirty_velvet_kiss","pack":"flirty"}}', 'utf8');
const m3 = ratchetEncrypt(aliceState, p3);
const d3 = ratchetDecrypt(bobState, m3, sha256(Buffer.from('velvetlock-test-bob-dh2')), x25519PubFromPriv(sha256(Buffer.from('velvetlock-test-bob-dh2'))));
if (!d3.equals(p3)) throw new Error('m3 decrypt mismatch');

// Sealed Sender Vector (Alice -> Bob wrapping m0 with flags=0x01)
const sealEphPriv = sha256(Buffer.from('velvetlock-test-seal-eph'));
const sealEphPub = x25519PubFromPriv(sealEphPriv);
const bobMailbox = mailboxId(bobIkPub);
const innerEnv = Buffer.concat([Buffer.from([0x01, 0x01]), aliceIkPub, m0]);
const sealShared = x25519Shared(sealEphPriv, bobIkPub);
const sealOkm = hkdfSha256(Buffer.concat([sealEphPub, bobIkPub]), sealShared, 'VL1:SEALED_SENDER', 44);
const sealKey = sealOkm.subarray(0, 32);
const sealNonce = sealOkm.subarray(32, 44);
const sealAad = Buffer.concat([Buffer.from('VL1S'), sealEphPub, bobMailbox]);
const sealedBody = aeadEncrypt(sealKey, sealNonce, sealAad, padDeterministic(innerEnv));
const sealedBlob = Buffer.concat([Buffer.from('VL1S'), sealEphPub, sealedBody]);

// Verify unseal
const unsealCheck = unpad(aeadDecrypt(sealKey, sealNonce, sealAad, sealedBody));
if (!unsealCheck.equals(innerEnv)) throw new Error('sealed check failed');

// Onion Layer Vector
const relayPriv = sha256(Buffer.from('velvetlock-test-relay-key'));
const relayPub = x25519PubFromPriv(relayPriv);
const onionEphPriv = sha256(Buffer.from('velvetlock-test-onion-eph'));
const onionEphPub = x25519PubFromPriv(onionEphPriv);
const onionShared = x25519Shared(onionEphPriv, relayPub);
const onionOkm = hkdfSha256(Buffer.concat([onionEphPub, relayPub]), onionShared, 'VL1:ONION_HOP', 44);
const onionAad = Buffer.concat([Buffer.from('VL1O'), onionEphPub]);
const onionInner = Buffer.concat([Buffer.from([0x02]), bobMailbox, sealedBlob]);
const onionCt = aeadEncrypt(onionOkm.subarray(0, 32), onionOkm.subarray(32, 44), onionAad, onionInner);
const onionBlob = Buffer.concat([Buffer.from('VL1O'), onionEphPub, onionCt]);

// Vault Vector (iterations=1000 for fast unit tests across J2ME/embedded)
const vaultPassword = 'velvet-master-password-2026';
const vaultSalt = fromHex('00112233445566778899aabbccddeeff');
const vaultIters = 1000;
const vaultNonce = fromHex('a1b2c3d4e5f60708090a0b0c');
const vaultPlain = Buffer.from('{"user":"Alice","duress":false,"contacts":[]}', 'utf8');
const vaultKey = pbkdf2Sha256(vaultPassword, vaultSalt, vaultIters, 32);
const vaultHeader = Buffer.concat([Buffer.from('VL1V'), vaultSalt, u32be(vaultIters), vaultNonce]);
const vaultCt = aeadEncrypt(vaultKey, vaultNonce, vaultHeader, vaultPlain);
const vaultBlob = Buffer.concat([vaultHeader, vaultCt]);

// Standalone AEAD test vector (RFC 8439 §2.8.2)
const aeadKey = fromHex('808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f');
const aeadNonce = fromHex('070000004041424344454647');
const aeadAad = fromHex('50515253c0c1c2c3c4c5c6c7');
const aeadPt = Buffer.from("Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.", 'utf8');
const aeadOut = aeadEncrypt(aeadKey, aeadNonce, aeadAad, aeadPt);

const sas = safetyNumber(aliceIkPub, bobIkPub);

const vectors = {
  version: 1,
  primitives: {
    sha256_empty: hex(sha256(Buffer.alloc(0))),
    sha256_abc: hex(sha256(Buffer.from('abc'))),
    hmac_sha256: {
      key: hex(Buffer.from('velvet-key')),
      data: hex(Buffer.from('velvet-data')),
      mac: hex(hmacSha256(Buffer.from('velvet-key'), Buffer.from('velvet-data'))),
    },
    hkdf_sha256: {
      salt: hex(Buffer.from('000102030405060708090a0b0c', 'hex')),
      ikm: hex(Buffer.from('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b', 'hex')),
      info: 'f0f1f2f3f4f5f6f7f8f9',
      len: 42,
      okm: hex(hkdfSha256(fromHex('000102030405060708090a0b0c'), fromHex('0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b'), fromHex('f0f1f2f3f4f5f6f7f8f9'), 42)),
    },
    x25519_rfc7748: {
      priv_a: hex(rfcPrivA),
      pub_a: hex(rfcPubA),
      priv_b: hex(rfcPrivB),
      pub_b: hex(rfcPubB),
      shared: hex(rfcShared),
    },
    chacha20_poly1305_rfc8439: {
      key: hex(aeadKey),
      nonce: hex(aeadNonce),
      aad: hex(aeadAad),
      plaintext: hex(aeadPt),
      ciphertext_and_tag: hex(aeadOut),
    },
    pbkdf2_sha256: {
      password: vaultPassword,
      salt: hex(vaultSalt),
      iterations: vaultIters,
      dk: hex(vaultKey),
    },
  },
  identity: {
    alice_ik_priv: hex(aliceIkPriv),
    alice_ik_pub: hex(aliceIkPub),
    alice_mailbox: hex(mailboxId(aliceIkPub)),
    bob_ik_priv: hex(bobIkPriv),
    bob_ik_pub: hex(bobIkPub),
    bob_spk_priv: hex(bobSpkPriv),
    bob_spk_pub: hex(bobSpkPub),
    bob_mailbox: hex(bobMailbox),
    safety_number: sas.numeric,
    safety_emojis: sas.emojis,
  },
  ratchet: {
    alice_ek_priv: hex(aliceEkPriv),
    alice_ek_pub: hex(aliceEkPub),
    alice_dh1_priv: hex(aliceDh1Priv),
    alice_dh1_pub: hex(aliceDh1Pub),
    bob_dh1_priv: hex(bobDh1Priv),
    bob_dh1_pub: hex(bobDh1Pub),
    pq_psk: hex(pqPsk),
    rk0: hex(rk0Alice),
    messages: [
      { dir: 'a2b', plaintext: p0.toString('utf8'), wire: hex(m0) },
      { dir: 'a2b', plaintext: p1.toString('utf8'), wire: hex(m1) },
      { dir: 'b2a', plaintext: p2.toString('utf8'), wire: hex(m2) },
      { dir: 'a2b', plaintext: p3.toString('utf8'), wire: hex(m3) },
    ],
  },
  sealed_sender: {
    eph_priv: hex(sealEphPriv),
    eph_pub: hex(sealEphPub),
    recipient_ik_pub: hex(bobIkPub),
    recipient_mailbox: hex(bobMailbox),
    sender_ik_pub: hex(aliceIkPub),
    flags: 1,
    inner_ratchet_msg: hex(m0),
    sealed_blob: hex(sealedBlob),
  },
  onion: {
    relay_priv: hex(relayPriv),
    relay_pub: hex(relayPub),
    eph_priv: hex(onionEphPriv),
    eph_pub: hex(onionEphPub),
    dest_mailbox: hex(bobMailbox),
    onion_blob: hex(onionBlob),
  },
  vault: {
    password: vaultPassword,
    salt: hex(vaultSalt),
    iterations: vaultIters,
    nonce: hex(vaultNonce),
    plaintext: vaultPlain.toString('utf8'),
    vault_blob: hex(vaultBlob),
  },
};

const outPath = path.join(__dirname, 'vectors.json');
fs.writeFileSync(outPath, JSON.stringify(vectors, null, 2) + '\n');
console.log('Generated authoritative VL1 vectors ->', outPath);
console.log('Safety Number:', sas.numeric);
console.log('Safety Emojis:', sas.emojis.join(' '));
console.log('Sealed Blob Bytes:', sealedBlob.length, '| Onion Blob Bytes:', onionBlob.length);
