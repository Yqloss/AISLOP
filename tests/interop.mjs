#!/usr/bin/env node
/**
 * VelvetLock IM (VL1) Master Cross-Language E2EE Interoperability & Verification Suite
 *
 * Proves live, byte-for-byte Double Ratchet + Sealed Sender + PQ-PSK + Onion Routing +
 * Animated Sticker interoperability across ALL 6 language/platform implementations:
 *   1. Rust (velvetlock-crypto, velvetlock-relay, velvetlock-cli, velvetlock-wasm)
 *   2. C++20 (libvelvetlock, C-ABI FFI, velvetlock-cpp)
 *   3. 2006 BlackBerry OS 4.1 J2ME CLDC 1.1 / MIDP 2.0 (velvetlock-bb2006.jar)
 *   4. Smart Fridge Zero-Malloc Embedded C99 (velvetlock-fridge + fridge-ui.html)
 *   5. JavaScript / Modern Web PWA (web/crypto.js, web/stickers.js, web/js_cli.mjs)
 *   6. Pure Python 3 Universal Client (python/velvetlock.py)
 */
import { spawn, spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as vl from '../web/crypto.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

const BINS = {
  relay: path.join(ROOT, 'rust/target/release/velvetlock-relay'),
  rustCli: path.join(ROOT, 'rust/target/release/velvetlock-cli'),
  rustWasm: path.join(ROOT, 'rust/target/wasm32-unknown-unknown/release/velvetlock_wasm.wasm'),
  cppCli: path.join(ROOT, 'cpp/build/velvetlock-cpp'),
  cppTest: path.join(ROOT, 'cpp/build/velvetlock-cpp-test'),
  bbJar: path.join(ROOT, 'blackberry2006/build/velvetlock-bb2006.jar'),
  fridgeBin: path.join(ROOT, 'fridge/c-embedded/velvetlock-fridge'),
  jsCli: path.join(ROOT, 'web/js_cli.mjs'),
  jsTest: path.join(ROOT, 'web/test_crypto.mjs'),
  pyCli: path.join(ROOT, 'python/velvetlock.py'),
};

function assert(cond, msg) {
  if (!cond) throw new Error(`ASSERTION FAILED: ${msg}`);
}

function runSyncChecked(label, cmd, args, expectedSubstring) {
  const res = spawnSync(cmd, args, { encoding: 'utf8', timeout: 30000 });
  if (res.status !== 0) {
    throw new Error(`[${label}] exited ${res.status}\nSTDOUT:\n${res.stdout}\nSTDERR:\n${res.stderr}`);
  }
  if (expectedSubstring && !res.stdout.includes(expectedSubstring)) {
    throw new Error(`[${label}] missing "${expectedSubstring}" in stdout:\n${res.stdout}`);
  }
  console.log(`  [PASS] ${label}`);
  return res.stdout;
}

function getFreePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

function spawnAsync(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', (d) => { stdout += d.toString('utf8'); });
    child.stderr.on('data', (d) => { stderr += d.toString('utf8'); });
    child.on('error', reject);
    child.on('close', (code) => resolve({ code, stdout, stderr }));
  });
}

function randKeyHex() {
  const priv = new Uint8Array(crypto.randomBytes(32));
  const pub = vl.x25519PublicKey(priv);
  return { privHex: vl.toHex(priv), pubHex: vl.toHex(pub), priv, pub };
}

function clientCommand(lang, subcmd, extraArgs) {
  switch (lang) {
    case 'rust': return [BINS.rustCli, [subcmd, ...extraArgs]];
    case 'cpp': return [BINS.cppCli, [subcmd, ...extraArgs]];
    case 'bb2006': return ['java', ['-jar', BINS.bbJar, subcmd, ...extraArgs]];
    case 'fridge': return [BINS.fridgeBin, [subcmd, ...extraArgs]];
    case 'js': return ['node', [BINS.jsCli, subcmd, ...extraArgs]];
    case 'python': return ['python3', [BINS.pyCli, subcmd, ...extraArgs]];
    default: throw new Error(`Unknown lang ${lang}`);
  }
}

async function runCrossLangPair(tcpPort, senderLang, receiverLang, opts) {
  const aliceIk = randKeyHex();
  const bobIk = randKeyHex();
  const bobSpk = randKeyHex();
  const pskHex = opts.psk ? vl.toHex(crypto.randomBytes(32)) : null;

  const payload1 = JSON.stringify({
    id: `m_${senderLang}_to_${receiverLang}`,
    t: 'sticker',
    ts: Date.now(),
    body: `Encrypted hello from ${senderLang} to ${receiverLang}!`,
    sticker: { id: opts.stickerOut, pack: opts.packOut },
    burn: opts.burn || 0,
  });
  const payload2 = JSON.stringify({
    id: `m_${receiverLang}_to_${senderLang}`,
    t: 'sticker',
    ts: Date.now() + 1,
    body: `Double-Ratchet reply from ${receiverLang} back to ${senderLang}!`,
    sticker: { id: opts.stickerReply, pack: opts.packReply },
  });

  const recvArgs = [
    '--host', '127.0.0.1', '--port', String(tcpPort),
    '--ik', bobIk.privHex, '--spk', bobSpk.privHex,
    '--count', '1', '--reply', payload2, '--timeout', '12',
  ];
  if (pskHex) recvArgs.push('--psk', pskHex);

  const sendArgs = [
    '--host', '127.0.0.1', '--port', String(tcpPort),
    '--ik', aliceIk.privHex,
    '--peer-ik', bobIk.pubHex, '--peer-spk', bobSpk.pubHex,
    '--payload', payload1, '--wait-reply', '--timeout', '12',
  ];
  if (pskHex) sendArgs.push('--psk', pskHex);
  if (opts.onion) sendArgs.push('--onion');

  const [rCmd, rArgs] = clientCommand(receiverLang, 'recv', recvArgs);
  const [sCmd, sArgs] = clientCommand(senderLang, 'send', sendArgs);

  // Start receiver first so mailbox registers, then sender
  const recvPromise = spawnAsync(rCmd, rArgs);
  await sleep(250);
  const sendPromise = spawnAsync(sCmd, sArgs);

  const [recvRes, sendRes] = await Promise.all([recvPromise, sendPromise]);
  if (recvRes.code !== 0) {
    throw new Error(`[${senderLang} -> ${receiverLang}] receiver (${receiverLang}) failed (${recvRes.code}):\nSTDOUT: ${recvRes.stdout}\nSTDERR: ${recvRes.stderr}`);
  }
  if (sendRes.code !== 0) {
    throw new Error(`[${senderLang} -> ${receiverLang}] sender (${senderLang}) failed (${sendRes.code}):\nSTDOUT: ${sendRes.stdout}\nSTDERR: ${sendRes.stderr}`);
  }

  const expectedRecvLine = `DECRYPTED:${aliceIk.pubHex}:${payload1}`;
  const expectedReplyLine = `REPLY_DECRYPTED:${bobIk.pubHex}:${payload2}`;
  assert(recvRes.stdout.includes(expectedRecvLine),
    `[${senderLang} -> ${receiverLang}] receiver output mismatch.\nExpected: ${expectedRecvLine}\nActual: ${recvRes.stdout}`);
  assert(sendRes.stdout.includes(expectedReplyLine),
    `[${senderLang} -> ${receiverLang}] sender reply output mismatch.\nExpected: ${expectedReplyLine}\nActual: ${sendRes.stdout}`);

  const badges = [
    'E2EE Double Ratchet',
    'Sealed Sender',
    opts.onion ? 'Onion VL1O' : null,
    opts.psk ? 'PQ-PSK' : null,
  ].filter(Boolean).join(' + ');
  console.log(`  [PASS] ${senderLang.toUpperCase()} <-> ${receiverLang.toUpperCase()} (${badges}) [${opts.stickerOut} <-> ${opts.stickerReply}]`);
}

async function runWsToBlackBerryTest(tcpPort, wsPort) {
  // Live WebSocket client (browser protocol) exchanges E2EE Double Ratchet + sticker with 2006 BlackBerry over TCP!
  const wsIk = randKeyHex();
  const bbIk = randKeyHex();
  const bbSpk = randKeyHex();
  const psk = crypto.randomBytes(32);

  const msgToBb = JSON.stringify({
    id: 'ws_to_bb_1',
    t: 'sticker',
    body: 'Hello 2006 BlackBerry from WebSocket PWA!',
    sticker: { id: 'flirty_crimson_rose', pack: 'flirty' },
  });
  const replyFromBb = JSON.stringify({
    id: 'bb_to_ws_1',
    t: 'sticker',
    body: 'Received on BlackBerry 8700c OS 4.1!',
    sticker: { id: 'velvet_blackberry_2006', pack: 'velvet' },
  });

  const [bbCmd, bbArgs] = clientCommand('bb2006', 'recv', [
    '--host', '127.0.0.1', '--port', String(tcpPort),
    '--ik', bbIk.privHex, '--spk', bbSpk.privHex,
    '--psk', vl.toHex(psk), '--count', '1',
    '--reply', replyFromBb, '--timeout', '12',
  ]);
  const bbPromise = spawnAsync(bbCmd, bbArgs);
  await sleep(300);

  const ws = new WebSocket(`ws://127.0.0.1:${wsPort}/ws`);
  ws.binaryType = 'arraybuffer';

  const replyText = await new Promise((resolve, reject) => {
    const timer = setTimeout(() => { ws.close(); reject(new Error('WS <-> BB2006 timeout')); }, 12000);
    let session = null;

    ws.addEventListener('open', () => {
      // 1. Register WS mailbox
      ws.send(vl.encodeRegister(vl.mailboxId(wsIk.pub)));
      // 2. Establish Alice Double Ratchet & send Sealed Sender blob to BlackBerry mailbox
      session = vl.RatchetSession.initInitiator({
        myIkPriv: wsIk.priv,
        peerIkPub: bbIk.pub,
        peerSpkPub: bbSpk.pub,
        psk: new Uint8Array(psk),
      });
      const rMsg = session.encrypt(new TextEncoder().encode(msgToBb));
      const sealed = vl.sealEnvelope({
        senderIkPub: wsIk.pub,
        recipientIkPub: bbIk.pub,
        flags: 0x01,
        ratchetMsg: rMsg,
      });
      ws.send(vl.encodeSend(vl.mailboxId(bbIk.pub), 3600, sealed));
    });

    ws.addEventListener('message', (ev) => {
      const frame = vl.decodeFrame(new Uint8Array(ev.data));
      if (frame.type === 0x03) {
        const unsealed = vl.unsealEnvelope({ recipientIkPriv: wsIk.priv, sealedBlob: frame.blob });
        if ((unsealed.flags & 0x02) !== 0) return;
        const pt = session.decrypt(unsealed.payload);
        clearTimeout(timer);
        ws.close();
        resolve({ senderHex: vl.toHex(unsealed.senderIkPub), text: new TextDecoder().decode(pt) });
      }
    });

    ws.addEventListener('error', (err) => {
      clearTimeout(timer);
      reject(new Error(`WS error: ${err.message || err}`));
    });
  });

  const bbRes = await bbPromise;
  assert(bbRes.code === 0, `BB2006 recv failed: ${bbRes.stderr}`);
  assert(bbRes.stdout.includes(`DECRYPTED:${wsIk.pubHex}:${msgToBb}`), `BB2006 decrypt mismatch: ${bbRes.stdout}`);
  assert(replyText.senderHex === bbIk.pubHex && replyText.text === replyFromBb, `WS decrypt mismatch: ${JSON.stringify(replyText)}`);
  console.log('  [PASS] WEBSOCKET (/ws Browser) <-> BLACKBERRY 2006 (TCP GCF) Cross-Transport E2EE Double Ratchet!');
}

async function verifyWasmModule() {
  const vectors = JSON.parse(fs.readFileSync(path.join(ROOT, 'spec/vectors.json'), 'utf8'));
  const wasmBytes = fs.readFileSync(BINS.rustWasm);
  const { instance } = await WebAssembly.instantiate(wasmBytes, {});
  const { memory, vl_alloc, vl_free, vl_sha256, vl_x25519_pub } = instance.exports;
  const mem = () => new Uint8Array(memory.buffer);

  // Test SHA-256("abc") in Rust WASM
  const inp = vl_alloc(3);
  const out = vl_alloc(32);
  mem().set(Buffer.from('abc'), inp);
  vl_sha256(inp, 3, out);
  const shaHex = Buffer.from(mem().slice(out, out + 32)).toString('hex');
  vl_free(inp, 3);
  vl_free(out, 32);
  assert(shaHex === vectors.primitives.sha256_abc, `WASM SHA-256 mismatch: ${shaHex}`);

  // Test RFC 7748 X25519 pubA in Rust WASM
  const privPtr = vl_alloc(32);
  const pubPtr = vl_alloc(32);
  mem().set(Buffer.from(vectors.primitives.x25519_rfc7748.priv_a, 'hex'), privPtr);
  vl_x25519_pub(privPtr, pubPtr);
  const pubHex = Buffer.from(mem().slice(pubPtr, pubPtr + 32)).toString('hex');
  vl_free(privPtr, 32);
  vl_free(pubPtr, 32);
  assert(pubHex === vectors.primitives.x25519_rfc7748.pub_a, `WASM X25519 mismatch: ${pubHex}`);

  console.log(`  [PASS] Rust WebAssembly (velvetlock_wasm.wasm, ${wasmBytes.length} bytes) SHA-256 + X25519 verified!`);
}

async function verifyHttpEndpoints(wsPort) {
  const base = `http://127.0.0.1:${wsPort}`;
  const checks = [
    { p: '/health', expect: '"zero_logs":true' },
    { p: '/', expect: 'VelvetLock' },
    { p: '/crypto.js', expect: 'RatchetSession' },
    { p: '/stickers.js', expect: 'flirty_velvet_kiss' },
    { p: '/app.js', expect: 'VelvetLock' },
    { p: '/style.css', expect: '--bg' },
    { p: '/manifest.json', expect: 'VelvetLock' },
    { p: '/sw.js', expect: 'velvetlock' },
    { p: '/fridge', expect: '3.5' },
    { p: '/spec/stickers.json', expect: 'velvet_blackberry_2006' },
  ];
  for (const c of checks) {
    const resp = await fetch(base + c.p);
    assert(resp.status === 200, `HTTP ${c.p} returned ${resp.status}`);
    const body = await resp.text();
    assert(body.includes(c.expect), `HTTP ${c.p} missing expected marker "${c.expect}"`);
  }
  console.log(`  [PASS] All ${checks.length} HTTP static/PWA/Fridge/Health endpoints verified on Rust Relay!`);
}

async function main() {
  console.log('======================================================================');
  console.log('  VelvetLock IM (VL1) — Full 6-Language Cross-Platform Interop Suite  ');
  console.log('======================================================================\n');

  console.log('[Stage 1] Running Individual Crypto & Golden Vector Self-Tests (All 6 Languages + WASM):');
  runSyncChecked('Rust CLI selftest', BINS.rustCli, ['selftest'], 'RUST_SELFTEST_OK');
  runSyncChecked('C++20 unit test suite (146 assertions)', BINS.cppTest, [], 'ALL_TESTS_PASSED');
  runSyncChecked('C++20 CLI selftest', BINS.cppCli, ['selftest'], 'CPP_SELFTEST_OK');
  runSyncChecked('2006 BlackBerry J2ME CLDC 1.1 selftest', 'java', ['-jar', BINS.bbJar, 'selftest'], 'BB2006_SELFTEST_OK');
  runSyncChecked('Smart Fridge Zero-Malloc C99 selftest', BINS.fridgeBin, ['selftest'], 'FRIDGE_C99_SELFTEST_OK');
  runSyncChecked('JavaScript / Web Crypto test suite', 'node', [BINS.jsTest], 'PASSED');
  runSyncChecked('JavaScript CLI selftest', 'node', [BINS.jsCli, 'selftest'], 'JS_SELFTEST_OK');
  runSyncChecked('Python 3 Universal Client selftest', 'python3', [BINS.pyCli, 'selftest'], 'PYTHON_SELFTEST_OK');
  await verifyWasmModule();

  console.log('\n[Stage 2] Launching Live Rust Zero-Knowledge Blind Relay (TCP + WebSocket + HTTP):');
  const tcpPort = await getFreePort();
  const wsPort = await getFreePort();
  const relayProc = spawn(BINS.relay, [
    '--tcp-port', String(tcpPort),
    '--ws-port', String(wsPort),
    '--web-dir', path.join(ROOT, 'web'),
    '--fridge-dir', path.join(ROOT, 'fridge'),
  ], { stdio: ['ignore', 'pipe', 'pipe'] });

  let relayLogs = '';
  relayProc.stdout.on('data', (d) => { relayLogs += d.toString(); });
  relayProc.stderr.on('data', (d) => { relayLogs += d.toString(); });

  try {
    // Wait for /health
    let ready = false;
    for (let i = 0; i < 40; i++) {
      try {
        const r = await fetch(`http://127.0.0.1:${wsPort}/health`);
        if (r.ok) { ready = true; break; }
      } catch {}
      await sleep(100);
    }
    assert(ready, `Rust Relay failed to start:\n${relayLogs}`);
    console.log(`  [PASS] Rust Blind Relay online (TCP :${tcpPort}, WS/HTTP :${wsPort})`);

    await verifyHttpEndpoints(wsPort);

    console.log('\n[Stage 3] Live Cross-Language Bidirectional E2EE Double Ratchet + Animated Sticker Matrix:');
    await runCrossLangPair(tcpPort, 'bb2006', 'fridge', {
      onion: true, psk: true, burn: 30,
      stickerOut: 'flirty_velvet_kiss', packOut: 'flirty',
      stickerReply: 'velvet_fridge_stealth', packReply: 'velvet',
    });
    await runCrossLangPair(tcpPort, 'rust', 'cpp', {
      onion: false, psk: true, burn: 5,
      stickerOut: 'cute_blush_cat', packOut: 'cute',
      stickerReply: 'flirty_heartbeat_collar', packReply: 'flirty',
    });
    await runCrossLangPair(tcpPort, 'cpp', 'bb2006', {
      onion: true, psk: true,
      stickerOut: 'flirty_devil_wink', packOut: 'flirty',
      stickerReply: 'velvet_blackberry_2006', packReply: 'velvet',
    });
    await runCrossLangPair(tcpPort, 'js', 'fridge', {
      onion: true, psk: false,
      stickerOut: 'cute_strawberry_bunny', packOut: 'cute',
      stickerReply: 'velvet_padlock_pulse', packReply: 'velvet',
    });
    await runCrossLangPair(tcpPort, 'python', 'rust', {
      onion: true, psk: true,
      stickerOut: 'flirty_silk_ribbon', packOut: 'flirty',
      stickerReply: 'velvet_onion_layers', packReply: 'velvet',
    });
    await runWsToBlackBerryTest(tcpPort, wsPort);

    console.log('\n[Stage 4] Verifying Burn-On-Pickup Dead-Drop & Zero-Width Steganography:');
    const dropCode = `velvet-drop-${crypto.randomBytes(4).toString('hex')}`;
    runSyncChecked('Dead-Drop PUT', BINS.rustCli, [
      'deaddrop-put', '--host', '127.0.0.1', '--port', String(tcpPort),
      '--code', dropCode, '--payload', 'top-secret-velvet-drop-2026',
    ]);
    runSyncChecked('Dead-Drop GET #1 (deliver + burn)', BINS.rustCli, [
      'deaddrop-get', '--host', '127.0.0.1', '--port', String(tcpPort),
      '--code', dropCode,
    ], 'top-secret-velvet-drop-2026');
    const ddBurned = spawnSync(BINS.rustCli, [
      'deaddrop-get', '--host', '127.0.0.1', '--port', String(tcpPort),
      '--code', dropCode,
    ], { encoding: 'utf8', timeout: 10000 });
    assert(ddBurned.stdout.includes('DEADDROP_NOT_FOUND'), `Expected DEADDROP_NOT_FOUND, got: ${ddBurned.stdout}`);
    console.log('  [PASS] Dead-Drop GET #2 (verified burned -> DEADDROP_NOT_FOUND)');

    const stegoOut = runSyncChecked('Zero-Width Stego HIDE', BINS.rustCli, [
      'stego-hide', '--cover', '今天记得多喝热水哦', '--data', 'VL1-SECRET-PAYLOAD',
    ]).trim();
    runSyncChecked('Zero-Width Stego REVEAL', BINS.rustCli, [
      'stego-reveal', '--text', stegoOut,
    ], 'VL1-SECRET-PAYLOAD');

    console.log('\n======================================================================');
    console.log('  ALL CROSS-LANGUAGE E2EE INTEROP & PLATFORM TESTS PASSED (0 ERRORS)  ');
    console.log('======================================================================');
  } finally {
    relayProc.kill('SIGTERM');
  }
}

main().catch((err) => {
  console.error('\nINTEROP SUITE FAILED:', err.stack || err.message);
  process.exit(1);
});
