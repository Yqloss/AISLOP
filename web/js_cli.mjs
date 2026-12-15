#!/usr/bin/env node
// VelvetLock Protocol v1 (VL1) — Node.js Interop CLI (Zero external deps)
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as vl from './crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MAX_FRAME_LEN = 1024 * 1024;

function parseArgs(argv) {
  const args = { _: [] };
  const boolFlags = new Set(['onion', 'wait-reply']);
  for (let i = 0; i < argv.length; i++) {
    const tok = argv[i];
    if (tok.startsWith('--')) {
      const eq = tok.indexOf('=');
      if (eq !== -1) {
        args[tok.slice(2, eq)] = tok.slice(eq + 1);
      } else {
        const key = tok.slice(2);
        if (boolFlags.has(key)) {
          args[key] = true;
        } else if (i + 1 < argv.length) {
          args[key] = argv[++i];
        } else {
          args[key] = true;
        }
      }
    } else {
      args._.push(tok);
    }
  }
  return args;
}

class Vl1TcpClient {
  constructor(socket) {
    this.socket = socket;
    this.buf = Buffer.alloc(0);
    this.queue = [];
    this.waiters = [];
    this.closed = false;
    this.err = null;

    socket.on('data', (chunk) => {
      this.buf = Buffer.concat([this.buf, chunk]);
      this._drain();
    });
    socket.on('error', (e) => {
      this.err = e;
      this.closed = true;
      this._flushWaiters();
    });
    socket.on('close', () => {
      this.closed = true;
      this._flushWaiters();
    });
  }

  static connect(host, port, timeoutMs) {
    return new Promise((resolve, reject) => {
      const sock = net.createConnection({ host, port });
      const timer = setTimeout(() => {
        sock.destroy();
        reject(new Error(`TCP connect timeout to ${host}:${port}`));
      }, timeoutMs);
      sock.once('connect', () => {
        clearTimeout(timer);
        sock.setNoDelay(true);
        resolve(new Vl1TcpClient(sock));
      });
      sock.once('error', (e) => {
        clearTimeout(timer);
        reject(e);
      });
    });
  }

  _drain() {
    while (this.buf.length >= 4) {
      const len = this.buf.readUInt32BE(0);
      if (len === 0 || len > MAX_FRAME_LEN) {
        this.err = new Error(`Invalid VL1 TCP frame length: ${len}`);
        this.socket.destroy();
        return;
      }
      if (this.buf.length < 4 + len) break;
      const frameBytes = new Uint8Array(this.buf.subarray(4, 4 + len));
      this.buf = this.buf.subarray(4 + len);
      let decoded;
      try {
        decoded = vl.decodeFrame(frameBytes);
      } catch (e) {
        this.err = e;
        this._flushWaiters();
        return;
      }
      if (this.waiters.length > 0) {
        const w = this.waiters.shift();
        clearTimeout(w.timer);
        w.resolve(decoded);
      } else {
        this.queue.push(decoded);
      }
    }
  }

  _flushWaiters() {
    while (this.waiters.length > 0) {
      const w = this.waiters.shift();
      clearTimeout(w.timer);
      w.reject(this.err || new Error('TCP connection closed'));
    }
  }

  sendFrame(frameBytes) {
    const hdr = Buffer.alloc(4);
    hdr.writeUInt32BE(frameBytes.length, 0);
    const payload = Buffer.concat([hdr, Buffer.from(frameBytes)]);
    return new Promise((resolve, reject) => {
      this.socket.write(payload, (e) => (e ? reject(e) : resolve()));
    });
  }

  nextFrame(deadlineMs) {
    if (this.queue.length > 0) return Promise.resolve(this.queue.shift());
    if (this.closed) return Promise.reject(this.err || new Error('TCP connection closed'));
    const waitMs = Math.max(1, deadlineMs - Date.now());
    return new Promise((resolve, reject) => {
      const w = { resolve, reject, timer: null };
      w.timer = setTimeout(() => {
        const idx = this.waiters.indexOf(w);
        if (idx !== -1) this.waiters.splice(idx, 1);
        reject(new Error('Timed out waiting for VL1 frame'));
      }, waitMs);
      this.waiters.push(w);
    });
  }

  close() {
    this.socket.end();
    this.socket.destroy();
  }
}

function runSelftest() {
  const vectorsPath = path.resolve(__dirname, '../spec/vectors.json');
  const V = JSON.parse(fs.readFileSync(vectorsPath, 'utf8'));

  const check = (actual, expected, name) => {
    if (actual !== expected) throw new Error(`Selftest mismatch (${name}): ${actual} !== ${expected}`);
  };

  check(vl.toHex(vl.sha256(new Uint8Array(0))), V.primitives.sha256_empty, 'sha256_empty');
  check(vl.toHex(vl.sha256('abc')), V.primitives.sha256_abc, 'sha256_abc');
  check(
    vl.toHex(vl.hmacSha256(vl.fromHex(V.primitives.hmac_sha256.key), vl.fromHex(V.primitives.hmac_sha256.data))),
    V.primitives.hmac_sha256.mac,
    'hmac_sha256'
  );
  check(
    vl.toHex(
      vl.hkdfSha256(
        vl.fromHex(V.primitives.hkdf_sha256.salt),
        vl.fromHex(V.primitives.hkdf_sha256.ikm),
        vl.fromHex(V.primitives.hkdf_sha256.info),
        V.primitives.hkdf_sha256.len
      )
    ),
    V.primitives.hkdf_sha256.okm,
    'hkdf_sha256'
  );
  const x = V.primitives.x25519_rfc7748;
  check(vl.toHex(vl.x25519PublicKey(vl.fromHex(x.priv_a))), x.pub_a, 'x25519 pub_a');
  check(vl.toHex(vl.x25519(vl.fromHex(x.priv_a), vl.fromHex(x.pub_b))), x.shared, 'x25519 shared');

  const cc = V.primitives.chacha20_poly1305_rfc8439;
  const ct = vl.aeadEncrypt(vl.fromHex(cc.key), vl.fromHex(cc.nonce), vl.fromHex(cc.aad), vl.fromHex(cc.plaintext));
  check(vl.toHex(ct), cc.ciphertext_and_tag, 'aead');
  check(vl.toHex(vl.aeadDecrypt(vl.fromHex(cc.key), vl.fromHex(cc.nonce), vl.fromHex(cc.aad), ct)), cc.plaintext, 'aead dec');

  const pb = V.primitives.pbkdf2_sha256;
  check(vl.toHex(vl.pbkdf2Sha256(pb.password, vl.fromHex(pb.salt), pb.iterations, 32)), pb.dk, 'pbkdf2');

  const id = V.identity;
  check(vl.toHex(vl.mailboxId(vl.fromHex(id.alice_ik_pub))), id.alice_mailbox, 'alice_mailbox');
  check(vl.toHex(vl.mailboxId(vl.fromHex(id.bob_ik_pub))), id.bob_mailbox, 'bob_mailbox');
  const sas = vl.safetyNumber(vl.fromHex(id.alice_ik_pub), vl.fromHex(id.bob_ik_pub));
  check(sas.numeric, id.safety_number, 'safety_number');
  check(JSON.stringify(sas.emojis), JSON.stringify(id.safety_emojis), 'safety_emojis');

  const r = V.ratchet;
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
  const w0 = alice.encrypt(vl.utf8Encode(r.messages[0].plaintext), { deterministic: true });
  check(vl.toHex(w0), r.messages[0].wire, 'm0');
  check(vl.utf8Decode(bob.decrypt(w0, { nextDhPair: { priv: vl.fromHex(r.bob_dh1_priv), pub: vl.fromHex(r.bob_dh1_pub) } })), r.messages[0].plaintext, 'd0');
  const w1 = alice.encrypt(vl.utf8Encode(r.messages[1].plaintext), { deterministic: true });
  check(vl.toHex(w1), r.messages[1].wire, 'm1');
  check(vl.utf8Decode(bob.decrypt(w1)), r.messages[1].plaintext, 'd1');
  const w2 = bob.encrypt(vl.utf8Encode(r.messages[2].plaintext), { deterministic: true });
  check(vl.toHex(w2), r.messages[2].wire, 'm2');
  check(vl.utf8Decode(alice.decrypt(w2, { nextDhPair: { priv: vl.fromHex(r.alice_dh1_priv), pub: vl.fromHex(r.alice_dh1_pub) } })), r.messages[2].plaintext, 'd2');
  const w3 = alice.encrypt(vl.utf8Encode(r.messages[3].plaintext), { deterministic: true });
  check(vl.toHex(w3), r.messages[3].wire, 'm3');
  check(vl.utf8Decode(bob.decrypt(w3)), r.messages[3].plaintext, 'd3');

  const ss = V.sealed_sender;
  const sealed = vl.sealEnvelope({
    senderIkPub: vl.fromHex(ss.sender_ik_pub),
    recipientIkPub: vl.fromHex(ss.recipient_ik_pub),
    flags: ss.flags,
    ratchetMsg: vl.fromHex(ss.inner_ratchet_msg),
    ephPair: { priv: vl.fromHex(ss.eph_priv), pub: vl.fromHex(ss.eph_pub) },
    deterministic: true,
  });
  check(vl.toHex(sealed), ss.sealed_blob, 'sealed_sender');

  const on = V.onion;
  const onion = vl.onionWrap({
    relayPub: vl.fromHex(on.relay_pub),
    destMailbox: vl.fromHex(on.dest_mailbox),
    innerBlob: sealed,
    ephPair: { priv: vl.fromHex(on.eph_priv), pub: vl.fromHex(on.eph_pub) },
  });
  check(vl.toHex(onion), on.onion_blob, 'onion');

  const vt = V.vault;
  const vb = vl.vaultEncrypt(vt.plaintext, vt.password, {
    salt: vl.fromHex(vt.salt),
    iterations: vt.iterations,
    nonce: vl.fromHex(vt.nonce),
  });
  check(vl.toHex(vb), vt.vault_blob, 'vault');
  check(vl.utf8Decode(vl.vaultDecrypt(vb, vt.password)), vt.plaintext, 'vault dec');

  console.log('JS_SELFTEST_OK');
}

async function runSend(args) {
  const host = args.host || '127.0.0.1';
  const port = Number(args.port || 7777);
  const timeoutMs = Number(args.timeout || 10) * 1000;
  const deadline = Date.now() + timeoutMs;

  if (!args.ik || !args['peer-ik'] || args.payload === undefined) {
    throw new Error('send requires --ik, --peer-ik, and --payload');
  }

  const myIkPriv = vl.fromHex(args.ik);
  const myIkPub = vl.x25519PublicKey(myIkPriv);
  const myMailbox = vl.mailboxId(myIkPub);
  const peerIkPub = vl.fromHex(args['peer-ik']);
  const peerSpkPub = args['peer-spk'] ? vl.fromHex(args['peer-spk']) : peerIkPub;
  const peerMailbox = vl.mailboxId(peerIkPub);
  const psk = args.psk ? vl.fromHex(args.psk) : null;

  const client = await Vl1TcpClient.connect(host, port, timeoutMs);
  const bufferedDelivers = [];

  const waitUntil = async (predicate) => {
    while (true) {
      const frame = await client.nextFrame(deadline);
      if (predicate(frame)) return frame;
      if (frame.type === vl.FRAME.DELIVER) {
        bufferedDelivers.push(frame);
      } else if (frame.type === vl.FRAME.ACK && frame.status === 2) {
        throw new Error('Relay returned ACK status=2 (ERR)');
      }
    }
  };

  try {
    await client.sendFrame(vl.encodeRegister(myMailbox));

    let relayPub = null;
    if (args.onion) {
      await client.sendFrame(vl.encodeRelayInfoReq());
      const info = await waitUntil((f) => f.type === vl.FRAME.RELAY_INFO_RESP);
      relayPub = info.relayPub;
    } else {
      const ping1 = 0x564c3101n;
      await client.sendFrame(vl.encodePing(ping1));
      await waitUntil((f) => f.type === vl.FRAME.PONG && f.nonce === ping1);
    }

    const session = vl.RatchetSession.initInitiator({
      myIkPriv,
      peerIkPub,
      peerSpkPub,
      psk,
    });
    const ratchetMsg = session.encrypt(vl.utf8Encode(args.payload));
    const sealed = vl.sealEnvelope({
      senderIkPub: myIkPub,
      recipientIkPub: peerIkPub,
      flags: vl.FLAG_X3DH_INIT,
      ratchetMsg,
    });

    if (args.onion) {
      const onion = vl.onionWrap({ relayPub, destMailbox: peerMailbox, innerBlob: sealed });
      await client.sendFrame(vl.encodeOnionSend(onion));
    } else {
      await client.sendFrame(vl.encodeSend(peerMailbox, 3600, sealed));
    }

    const ping2 = 0x564c3102n;
    await client.sendFrame(vl.encodePing(ping2));
    await waitUntil((f) => f.type === vl.FRAME.PONG && f.nonce === ping2);

    if (args['wait-reply']) {
      while (true) {
        const frame = bufferedDelivers.length > 0
          ? bufferedDelivers.shift()
          : await client.nextFrame(deadline);
        if (frame.type !== vl.FRAME.DELIVER) continue;
        await client.sendFrame(vl.encodeAck(frame.msgId, 0));
        const unsealed = vl.unsealEnvelope({
          recipientIkPriv: myIkPriv,
          recipientIkPub: myIkPub,
          sealedBlob: frame.blob,
        });
        if (unsealed.flags & vl.FLAG_CHAFF) continue;
        const plain = session.decrypt(unsealed.payload);
        process.stdout.write(`REPLY_DECRYPTED:${vl.toHex(unsealed.senderIkPub)}:${vl.utf8Decode(plain)}\n`);
        break;
      }
    } else {
      process.stdout.write('SENT_OK\n');
    }
  } finally {
    client.close();
  }
}

async function runRecv(args) {
  const host = args.host || '127.0.0.1';
  const port = Number(args.port || 7777);
  const timeoutMs = Number(args.timeout || 10) * 1000;
  const deadline = Date.now() + timeoutMs;
  const targetCount = Number(args.count || 1);

  if (!args.ik) throw new Error('recv requires --ik');

  const myIkPriv = vl.fromHex(args.ik);
  const myIkPub = vl.x25519PublicKey(myIkPriv);
  const mySpkPriv = args.spk ? vl.fromHex(args.spk) : myIkPriv;
  const mySpkPub = vl.x25519PublicKey(mySpkPriv);
  const myMailbox = vl.mailboxId(myIkPub);
  const psk = args.psk ? vl.fromHex(args.psk) : null;

  const client = await Vl1TcpClient.connect(host, port, timeoutMs);
  const sessions = new Map();
  let received = 0;
  let pendingPongNonces = new Set();
  let nextPingNonce = 0x564c3200n;

  try {
    await client.sendFrame(vl.encodeRegister(myMailbox));

    while (received < targetCount || pendingPongNonces.size > 0) {
      const frame = await client.nextFrame(deadline);
      if (frame.type === vl.FRAME.PONG) {
        pendingPongNonces.delete(frame.nonce);
        continue;
      }
      if (frame.type === vl.FRAME.ACK) {
        if (frame.status === 2) throw new Error('Relay returned ACK status=2 (ERR)');
        continue;
      }
      if (frame.type !== vl.FRAME.DELIVER) continue;

      await client.sendFrame(vl.encodeAck(frame.msgId, 0));

      const unsealed = vl.unsealEnvelope({
        recipientIkPriv: myIkPriv,
        recipientIkPub: myIkPub,
        sealedBlob: frame.blob,
      });
      if (unsealed.flags & vl.FLAG_CHAFF) continue;

      const senderHex = vl.toHex(unsealed.senderIkPub);
      let session = sessions.get(senderHex);
      if ((unsealed.flags & vl.FLAG_X3DH_INIT) || !session) {
        const peerEkPub = unsealed.payload.subarray(0, 32);
        session = vl.RatchetSession.initResponder({
          myIkPriv,
          mySpkPriv,
          mySpkPub,
          peerIkPub: unsealed.senderIkPub,
          peerEkPub,
          psk,
        });
        sessions.set(senderHex, session);
      }

      const plain = session.decrypt(unsealed.payload);
      process.stdout.write(`DECRYPTED:${senderHex}:${vl.utf8Decode(plain)}\n`);
      received += 1;

      if (args.reply !== undefined) {
        const replyRatchet = session.encrypt(vl.utf8Encode(args.reply));
        const replySealed = vl.sealEnvelope({
          senderIkPub: myIkPub,
          recipientIkPub: unsealed.senderIkPub,
          flags: 0,
          ratchetMsg: replyRatchet,
        });
        await client.sendFrame(vl.encodeSend(vl.mailboxId(unsealed.senderIkPub), 3600, replySealed));
        const nonce = nextPingNonce++;
        pendingPongNonces.add(nonce);
        await client.sendFrame(vl.encodePing(nonce));
      }
    }
  } finally {
    client.close();
  }
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const cmd = args._[0];
  if (cmd === 'selftest') {
    runSelftest();
  } else if (cmd === 'send') {
    await runSend(args);
  } else if (cmd === 'recv') {
    await runRecv(args);
  } else {
    console.error('Usage: node js_cli.mjs <selftest|send|recv> [options]');
    process.exit(2);
  }
}

main().catch((err) => {
  console.error('js_cli error:', err.message || err);
  process.exit(1);
});
