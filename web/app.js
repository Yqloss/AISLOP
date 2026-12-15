// VelvetLock Flagship Web PWA — Main Application Controller
// Pure ES Module, Zero External Dependencies, Full VL1 Protocol Implementation

import * as vl from './crypto.js';
import {
  STICKERS,
  STICKER_MAP,
  renderStickerSVG,
  renderCustomStickerSVG,
} from './stickers.js';

// ============================================================================
// Safe HTML Escaping & Helpers
// ============================================================================

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function shortHex(bytesOrHex, n = 12) {
  const h = typeof bytesOrHex === 'string' ? bytesOrHex : vl.toHex(bytesOrHex);
  return h.length > n * 2 ? `${h.slice(0, n)}…${h.slice(-6)}` : h;
}

function fmtTime(ts) {
  const d = new Date(ts);
  return `${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`;
}

function newId(prefix = 'm') {
  return `${prefix}_${vl.toHex(vl.randomBytes(6))}`;
}

function toast(msg, ms = 3200) {
  const stack = document.getElementById('toast-stack');
  if (!stack) return;
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  stack.appendChild(el);
  setTimeout(() => {
    el.style.opacity = '0';
    el.style.transition = 'opacity 0.25s';
    setTimeout(() => el.remove(), 260);
  }, ms);
}

async function copyText(text, label = 'Copied') {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(text);
      toast(`✓ ${label}`);
      return true;
    }
  } catch {
    // fallback below
  }
  const ta = document.createElement('textarea');
  ta.value = text;
  ta.style.position = 'fixed';
  ta.style.opacity = '0';
  document.body.appendChild(ta);
  ta.select();
  try {
    document.execCommand('copy');
    toast(`✓ ${label}`);
    return true;
  } catch {
    toast('Clipboard blocked — copy manually from modal');
    return false;
  } finally {
    ta.remove();
  }
}

function derivePsk(input) {
  const s = (input || '').trim();
  if (!s) return null;
  if (/^[0-9a-fA-F]{64}$/.test(s)) return vl.fromHex(s);
  return vl.sha256(vl.utf8Encode(`VL1:PQ_PSK:${s}`));
}

// ============================================================================
// Pure-JS Velvet Synth Chime WAV Generator (Voice Fallback & Instant Synth)
// ============================================================================

function generateVelvetChimeWav(durationSec = 1.6) {
  const sampleRate = 16000;
  const numSamples = Math.floor(sampleRate * durationSec);
  const pcm = new Int16Array(numSamples);
  const notes = [523.25, 659.25, 783.99, 1046.5]; // C5 E5 G5 C6 pentatonic chime
  const waveform = [];
  const barCount = 24;
  const step = Math.floor(numSamples / barCount);

  for (let i = 0; i < numSamples; i++) {
    const t = i / sampleRate;
    let sample = 0;
    for (let n = 0; n < notes.length; n++) {
      const start = n * 0.22;
      if (t >= start) {
        const dt = t - start;
        const env = Math.exp(-dt * 4.2) * Math.min(1, dt * 60);
        sample += env * (0.28 * Math.sin(2 * Math.PI * notes[n] * dt) + 0.08 * Math.sin(4 * Math.PI * notes[n] * dt));
      }
    }
    pcm[i] = Math.max(-32767, Math.min(32767, Math.floor(sample * 28000)));
  }

  for (let b = 0; b < barCount; b++) {
    let peak = 0;
    for (let j = 0; j < step; j++) {
      const a = Math.abs(pcm[b * step + j] || 0);
      if (a > peak) peak = a;
    }
    waveform.push(Math.max(15, Math.min(100, Math.round((peak / 28000) * 100))));
  }

  // Build standard 44-byte RIFF/WAVE header + PCM16LE
  const byteRate = sampleRate * 2;
  const dataSize = numSamples * 2;
  const buf = new ArrayBuffer(44 + dataSize);
  const view = new DataView(buf);
  const writeStr = (off, s) => { for (let i = 0; i < s.length; i++) view.setUint8(off + i, s.charCodeAt(i)); };
  writeStr(0, 'RIFF');
  view.setUint32(4, 36 + dataSize, true);
  writeStr(8, 'WAVE');
  writeStr(12, 'fmt ');
  view.setUint32(16, 16, true);
  view.setUint16(20, 1, true); // PCM
  view.setUint16(22, 1, true); // mono
  view.setUint32(24, sampleRate, true);
  view.setUint32(28, byteRate, true);
  view.setUint16(32, 2, true);
  view.setUint16(34, 16, true);
  writeStr(36, 'data');
  view.setUint32(40, dataSize, true);
  for (let i = 0; i < numSamples; i++) view.setInt16(44 + i * 2, pcm[i], true);

  return {
    bytes: new Uint8Array(buf),
    mime: 'audio/wav',
    duration_ms: Math.round(durationSec * 1000),
    waveform,
  };
}

// ============================================================================
// Application State
// ============================================================================

const defaultWsUrl = () => {
  if (location.protocol === 'http:' || location.protocol === 'https:') {
    const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
    return `${proto}//${location.host}/ws`;
  }
  return 'ws://127.0.0.1:8080/ws';
};

const state = {
  alias: 'Velvet Agent',
  identity: null, // { ik: {priv, pub}, spk: {priv, pub}, mailbox: Uint8Array }
  relayUrl: defaultWsUrl(),
  ws: null,
  relayConnected: false,
  relayPub: null, // Uint8Array(32) from RELAY_INFO_RESP
  relayStats: { activeMailboxes: 0, queuedBlobs: 0 },
  localOnionKeypair: vl.generateKeyPair(), // fallback relay key when testing demo offline

  onionEnabled: false,
  chaffEnabled: false,
  chaffCount: 0,
  chaffTimer: null,
  inspectorOpen: false,

  activeChatKey: null, // 'peer:<ikHex>' or 'group:<gid>'
  peers: new Map(), // ikHex -> { ikPub, spkPub, mailbox, name, avatar, verified, psk, pskLabel, session, messages, unread, isDemo, demoPeerState }
  groups: new Map(), // gid -> { gid, name, members: [ikHex], mySenderKey: GroupSenderKey, peerSenderKeys: Map<ikHex, GroupSenderKey>, messages, unread }
  customStickers: [
    { custom: true, emoji: '💋', text: '想你了~', bg: '#28081e', fg: '#ff3d81', anim: 'heartbeat', fx: 'hearts' },
    { custom: true, emoji: '🦊', text: '绝密贴贴', bg: '#160a28', fg: '#a855f7', anim: 'bounce', fx: 'sparkles' },
  ],
  localDeadDrops: new Map(), // fallback when offline

  // Composer state
  stickerDrawerOpen: false,
  activeStickerTab: 'cute',
  viewOnceActive: false,
  burnSeconds: 0,
  replyToMsgId: null,
  editingMsgId: null,
  recording: null, // { mediaRecorder, chunks, startTs, stream }

  // Panic / Duress
  unlockPin: '1337',
  duressPin: '9999',
  duressMode: false,

  // Pending relay RPC resolvers
  pendingBundleResolvers: [],
  pendingDeadDropResolvers: [],
};

function createFreshIdentity() {
  const ik = vl.generateKeyPair();
  const spk = vl.generateKeyPair();
  const mailbox = vl.mailboxId(ik.pub);
  state.identity = { ik, spk, mailbox };
}

function makeInviteCode() {
  const payload = {
    name: state.alias,
    ik: vl.toHex(state.identity.ik.pub),
    spk: vl.toHex(state.identity.spk.pub),
    mb: vl.toHex(state.identity.mailbox),
  };
  return 'VL1-INVITE:' + vl.base64Encode(vl.utf8Encode(JSON.stringify(payload)));
}

function parseInviteCode(raw) {
  const s = raw.trim();
  if (s.startsWith('VL1-INVITE:')) {
    const json = JSON.parse(vl.utf8Decode(vl.base64Decode(s.slice('VL1-INVITE:'.length))));
    if (!json.ik) throw new Error('Invalid invite code');
    return {
      name: json.name || `Peer ${json.ik.slice(0, 6)}`,
      ikPub: vl.fromHex(json.ik),
      spkPub: json.spk ? vl.fromHex(json.spk) : vl.fromHex(json.ik),
    };
  }
  return null;
}

// ============================================================================
// WebSocket Blind Relay Transport
// ============================================================================

let reconnectTimer = null;
let pingTimer = null;

function setRelayBadge(status, text) {
  const pill = document.getElementById('relay-pill');
  const lbl = document.getElementById('relay-status-text');
  if (!pill || !lbl) return;
  pill.className = `pill ${status}`;
  lbl.textContent = text;
}

function wsSend(frameBytes) {
  if (state.ws && state.ws.readyState === WebSocket.OPEN) {
    state.ws.send(frameBytes);
    return true;
  }
  return false;
}

function connectRelay() {
  if (state.duressMode) return;
  if (reconnectTimer) { clearTimeout(reconnectTimer); reconnectTimer = null; }
  if (state.ws) {
    try { state.ws.close(); } catch {}
    state.ws = null;
  }

  setRelayBadge('', 'Connecting Relay...');
  try {
    const ws = new WebSocket(state.relayUrl);
    ws.binaryType = 'arraybuffer';
    state.ws = ws;

    ws.onopen = () => {
      state.relayConnected = true;
      setRelayBadge('online', 'ONLINE · BLIND RELAY');
      wsSend(vl.encodeRegister(state.identity.mailbox));
      wsSend(vl.encodePublishBundle(state.identity.mailbox, state.identity.ik.pub, state.identity.spk.pub));
      wsSend(vl.encodeRelayInfoReq());
      if (pingTimer) clearInterval(pingTimer);
      pingTimer = setInterval(() => {
        if (state.relayConnected) wsSend(vl.encodePing(BigInt(Date.now())));
      }, 25000);
    };

    ws.onmessage = (ev) => {
      if (!(ev.data instanceof ArrayBuffer)) return;
      try {
        const frame = vl.decodeFrame(new Uint8Array(ev.data));
        handleRelayFrame(frame);
      } catch (err) {
        console.warn('VL1 frame decode error:', err);
      }
    };

    ws.onerror = () => {
      // handled in onclose
    };

    ws.onclose = () => {
      state.relayConnected = false;
      if (pingTimer) { clearInterval(pingTimer); pingTimer = null; }
      setRelayBadge('local', 'LOCAL SANDBOX (Relay Offline)');
      reconnectTimer = setTimeout(connectRelay, 5000);
    };
  } catch {
    state.relayConnected = false;
    setRelayBadge('local', 'LOCAL SANDBOX');
  }
}

function handleRelayFrame(frame) {
  switch (frame.type) {
    case vl.FRAME.RELAY_INFO_RESP:
      state.relayPub = new Uint8Array(frame.relayPub);
      state.relayStats = {
        activeMailboxes: frame.activeMailboxes,
        queuedBlobs: frame.queuedBlobs,
      };
      setRelayBadge('online', `ONLINE · ${frame.activeMailboxes} MBX`);
      break;
    case vl.FRAME.DELIVER:
      wsSend(vl.encodeAck(frame.msgId, 0));
      handleIncomingSealedBlob(frame.blob, { via: 'relay' });
      break;
    case vl.FRAME.BUNDLE_RESP: {
      const resolver = state.pendingBundleResolvers.shift();
      if (resolver) resolver(frame);
      break;
    }
    case vl.FRAME.DEADDROP_DATA: {
      const resolver = state.pendingDeadDropResolvers.shift();
      if (resolver) resolver(frame);
      break;
    }
    case vl.FRAME.ACK:
      if (frame.status === 2) toast('⚠️ Relay returned error ACK');
      break;
    case vl.FRAME.PONG:
      break;
    default:
      break;
  }
}

function fetchBundleFromRelay(mailboxBytes, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    if (!wsSend(vl.encodeFetchBundle(mailboxBytes))) {
      reject(new Error('Relay not connected'));
      return;
    }
    const timer = setTimeout(() => {
      const idx = state.pendingBundleResolvers.indexOf(cb);
      if (idx !== -1) state.pendingBundleResolvers.splice(idx, 1);
      reject(new Error('Bundle fetch timed out'));
    }, timeoutMs);
    const cb = (resp) => {
      clearTimeout(timer);
      resolve(resp);
    };
    state.pendingBundleResolvers.push(cb);
  });
}

function fetchDeadDropFromRelay(dropHash, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    if (!wsSend(vl.encodeDeadDropGet(dropHash))) {
      reject(new Error('Relay not connected'));
      return;
    }
    const timer = setTimeout(() => {
      const idx = state.pendingDeadDropResolvers.indexOf(cb);
      if (idx !== -1) state.pendingDeadDropResolvers.splice(idx, 1);
      reject(new Error('Dead-drop fetch timed out'));
    }, timeoutMs);
    const cb = (resp) => {
      clearTimeout(timer);
      resolve(resp);
    };
    state.pendingDeadDropResolvers.push(cb);
  });
}

// ============================================================================
// Peer Management & Live In-Browser E2EE Demo Peer ("Velvet Aria 🦊")
// ============================================================================

function getOrCreatePeer({ ikPub, spkPub = null, name = null, avatar = '🌙', isDemo = false }) {
  const ikHex = vl.toHex(ikPub);
  let peer = state.peers.get(ikHex);
  if (!peer) {
    peer = {
      ikHex,
      ikPub: new Uint8Array(ikPub),
      spkPub: new Uint8Array(spkPub || ikPub),
      mailbox: vl.mailboxId(ikPub),
      name: name || `Agent ${ikHex.slice(0, 6)}`,
      avatar,
      verified: false,
      psk: null,
      pskLabel: '',
      session: null,
      messages: [],
      unread: 0,
      isDemo,
      demoPeerState: null,
    };
    state.peers.set(ikHex, peer);
  } else {
    if (name && peer.name.startsWith('Agent ')) peer.name = name;
    if (spkPub) peer.spkPub = new Uint8Array(spkPub);
  }
  return peer;
}

function ensurePeerSession(peer) {
  if (!peer.session) {
    peer.session = vl.RatchetSession.initInitiator({
      myIkPriv: state.identity.ik.priv,
      peerIkPub: peer.ikPub,
      peerSpkPub: peer.spkPub,
      psk: peer.psk,
    });
  }
  return peer.session;
}

function spawnDemoPeer() {
  for (const p of state.peers.values()) {
    if (p.isDemo) {
      selectChat(`peer:${p.ikHex}`);
      toast('Velvet Aria (Live E2EE Demo Peer) is already active!');
      return;
    }
  }
  const ariaIk = vl.generateKeyPair();
  const ariaSpk = vl.generateKeyPair();
  const peer = getOrCreatePeer({
    ikPub: ariaIk.pub,
    spkPub: ariaSpk.pub,
    name: 'Velvet Aria (Live E2EE)',
    avatar: '🦊',
    isDemo: true,
  });
  peer.demoPeerState = {
    ik: ariaIk,
    spk: ariaSpk,
    mailbox: vl.mailboxId(ariaIk.pub),
    session: null,
    groupKeys: new Map(),
    turnCount: 0,
  };

  // Aria sends a real E2EE welcome handshake + animated sticker!
  peer.messages.push({
    id: newId('sys'),
    t: 'system',
    ts: Date.now(),
    body: '🔐 Live In-Browser VL1 Peer spawned — real X3DH + Double Ratchet + VL1S Sealed Sender active!',
  });
  selectChat(`peer:${peer.ikHex}`);
  renderAll();

  setTimeout(() => {
    demoPeerSendToMe(peer, {
      id: newId('m'),
      t: 'text',
      ts: Date.now(),
      body: '嗨～我是 Velvet Aria 🦊！我们之间正在跑真实的 VL1 X3DH + Double Ratchet + Sealed Sender 加密通道。试试发消息、贴纸、阅后即焚、View-Once 秘密或开启洋葱路由吧！',
    });
    setTimeout(() => {
      demoPeerSendToMe(peer, {
        id: newId('m'),
        t: 'sticker',
        ts: Date.now(),
        sticker: { id: 'cute_blush_cat', pack: 'cute' },
      });
    }, 550);
  }, 350);
}

function demoPeerSendToMe(peer, payloadObj) {
  const d = peer.demoPeerState;
  if (!d) return;
  let flags = 0;
  if (!d.session) {
    d.session = vl.RatchetSession.initInitiator({
      myIkPriv: d.ik.priv,
      peerIkPub: state.identity.ik.pub,
      peerSpkPub: state.identity.spk.pub,
      psk: peer.psk,
    });
    flags = vl.FLAG_X3DH_INIT;
  } else if (!d.session.hasReceivedReply) {
    flags = vl.FLAG_X3DH_INIT;
  }
  const ratchetMsg = d.session.encrypt(vl.utf8Encode(JSON.stringify(payloadObj)));
  const sealed = vl.sealEnvelope({
    senderIkPub: d.ik.pub,
    recipientIkPub: state.identity.ik.pub,
    flags,
    ratchetMsg,
  });
  handleIncomingSealedBlob(sealed, { via: 'demo-e2ee' });
}

function deliverToDemoPeer(peer, wireBlob, isOnion) {
  const d = peer.demoPeerState;
  if (!d) return;
  let sealedBlob = wireBlob;
  if (isOnion) {
    const relayPriv = state.localOnionKeypair.priv;
    const peeled = vl.onionUnwrap({ relayPriv, onionBlob: wireBlob });
    if (peeled.mode !== 'deliver') return;
    sealedBlob = peeled.innerBlob;
  }

  const unsealed = vl.unsealEnvelope({
    recipientIkPriv: d.ik.priv,
    recipientIkPub: d.ik.pub,
    sealedBlob,
  });

  // Real cover traffic handling: discard chaff silently!
  if (unsealed.flags & vl.FLAG_CHAFF) return;

  if ((unsealed.flags & vl.FLAG_X3DH_INIT) || !d.session) {
    const peerEkPub = unsealed.payload.subarray(0, 32);
    d.session = vl.RatchetSession.initResponder({
      myIkPriv: d.ik.priv,
      mySpkPriv: d.spk.priv,
      mySpkPub: d.spk.pub,
      peerIkPub: unsealed.senderIkPub,
      peerEkPub,
      psk: peer.psk,
    });
  }

  const plainBytes = d.session.decrypt(unsealed.payload);
  const msg = JSON.parse(vl.utf8Decode(plainBytes));
  d.turnCount += 1;

  if (msg.t === 'group_key' && msg.group) {
    d.groupKeys.set(msg.group.gid, new vl.GroupSenderKey(msg.group.gid, vl.fromHex(msg.group.chain_key_hex), msg.group.iter || 0));
    return;
  }

  if (msg.t === 'group_msg' && msg.group) {
    const gKey = d.groupKeys.get(msg.group.gid);
    if (!gKey) return;
    const inner = JSON.parse(vl.utf8Decode(gKey.decrypt(msg.group)));
    setTimeout(() => {
      const grp = state.groups.get(msg.group.gid);
      if (!grp) return;
      let ariaSenderKey = d.groupKeys.get(`aria_out:${msg.group.gid}`);
      if (!ariaSenderKey) {
        ariaSenderKey = new vl.GroupSenderKey(msg.group.gid);
        d.groupKeys.set(`aria_out:${msg.group.gid}`, ariaSenderKey);
        demoPeerSendToMe(peer, {
          id: newId('gk'),
          t: 'group_key',
          ts: Date.now(),
          group: {
            gid: msg.group.gid,
            name: grp.name,
            chain_key_hex: vl.toHex(ariaSenderKey.chainKey),
            iter: ariaSenderKey.iter,
          },
        });
      }
      const replyInner = {
        id: newId('gm'),
        t: 'text',
        ts: Date.now(),
        body: `群内收到加密消息「${(inner.body || '贴纸').slice(0, 20)}」🔒 (SenderKey 棘轮已推进!)`,
      };
      const enc = ariaSenderKey.encrypt(replyInner);
      demoPeerSendToMe(peer, { id: newId('m'), t: 'group_msg', ts: Date.now(), group: enc });
    }, 800);
    return;
  }

  if (msg.t === 'react' || msg.t === 'edit' || msg.t === 'recall') return;

  // Generate playful, live E2EE reply advancing Double Ratchet
  setTimeout(() => {
    if (!state.peers.has(peer.ikHex)) return;
    const replies = [
      { t: 'text', body: `收到密文！Double Ratchet 已完成新一轮 DH 棘轮交换 ✨ (DH #${d.session.dhStepCount}${state.onionEnabled ? ' · 🧅洋葱隧道' : ''}${peer.psk ? ' · ⚛️PQ-PSK' : ''})` },
      { t: 'sticker', sticker: { id: 'flirty_velvet_kiss', pack: 'flirty' } },
      { t: 'text', body: '悄悄告诉你一个只有我们俩能解开的秘密… 点开左上角 🔬 Inspector 可以实时看密钥步进哦 🔮' },
      { t: 'sticker', sticker: { id: 'velvet_padlock_pulse', pack: 'velvet' } },
      { t: 'sticker', sticker: { id: 'cute_headpat_fox', pack: 'cute' } },
      { t: 'text', body: '刚才那条消息经过了 256B 固定分桶填充，中继服务器连长度和发件人都看不见 👻', view_once: true },
    ];

    if (msg.t === 'sticker' || msg.t === 'custom_sticker') {
      const stickerPool = ['flirty_devil_wink', 'cute_heart_envelope', 'flirty_crimson_rose', 'velvet_onion_layers', 'cute_strawberry_bunny'];
      const pick = stickerPool[d.turnCount % stickerPool.length];
      demoPeerSendToMe(peer, { id: newId('m'), t: 'react', ts: Date.now(), reply_to: msg.id, body: '❤️' });
      demoPeerSendToMe(peer, { id: newId('m'), t: 'sticker', ts: Date.now(), sticker: { id: pick, pack: STICKER_MAP.get(pick)?.pack || 'cute' } });
      return;
    }

    if (msg.t === 'voice') {
      demoPeerSendToMe(peer, { id: newId('m'), t: 'text', ts: Date.now(), body: '🎵 收到你的 ChaCha20-Poly1305 加密语音啦！音色超清晰~' });
      return;
    }

    const chosen = replies[(d.turnCount - 1) % replies.length];
    demoPeerSendToMe(peer, {
      id: newId('m'),
      ts: Date.now(),
      burn: msg.burn || 0,
      ...chosen,
    });
  }, 650);
}

// ============================================================================
// Core VL1 Send & Receive Engine
// ============================================================================

function sendPayloadToPeer(peer, payloadObj, { flagsOverride = null } = {}) {
  const session = ensurePeerSession(peer);
  const flags = flagsOverride !== null
    ? flagsOverride
    : (session.hasReceivedReply ? 0 : vl.FLAG_X3DH_INIT);

  const ratchetMsg = session.encrypt(vl.utf8Encode(JSON.stringify(payloadObj)));
  const sealed = vl.sealEnvelope({
    senderIkPub: state.identity.ik.pub,
    recipientIkPub: peer.ikPub,
    flags,
    ratchetMsg,
  });

  transmitSealedToPeer(peer, sealed);
  return sealed;
}

function transmitSealedToPeer(peer, sealedBlob) {
  if (peer.isDemo) {
    if (state.onionEnabled) {
      const onion = vl.onionWrap({
        relayPub: state.localOnionKeypair.pub,
        destMailbox: peer.mailbox,
        innerBlob: sealedBlob,
      });
      deliverToDemoPeer(peer, onion, true);
    } else {
      deliverToDemoPeer(peer, sealedBlob, false);
    }
    return;
  }

  if (state.onionEnabled && state.relayPub) {
    const onion = vl.onionWrap({
      relayPub: state.relayPub,
      destMailbox: peer.mailbox,
      innerBlob: sealedBlob,
    });
    if (!wsSend(vl.encodeOnionSend(onion))) {
      toast('⚠️ Relay offline — message queued locally only');
    }
  } else {
    if (state.onionEnabled && !state.relayPub) {
      wsSend(vl.encodeRelayInfoReq());
    }
    if (!wsSend(vl.encodeSend(peer.mailbox, 86400, sealedBlob))) {
      toast('⚠️ Relay offline — connect to Blind Relay to deliver to remote peer');
    }
  }
}

function handleIncomingSealedBlob(sealedBlob, { via = 'relay' } = {}) {
  let unsealed;
  try {
    unsealed = vl.unsealEnvelope({
      recipientIkPriv: state.identity.ik.priv,
      recipientIkPub: state.identity.ik.pub,
      sealedBlob,
    });
  } catch (err) {
    console.warn('Failed to unseal VL1S blob:', err);
    return false;
  }

  if (unsealed.flags & vl.FLAG_CHAFF) {
    // Discard cover traffic chaff silently
    return true;
  }

  const peer = getOrCreatePeer({ ikPub: unsealed.senderIkPub });
  if ((unsealed.flags & vl.FLAG_X3DH_INIT) || !peer.session) {
    const peerEkPub = unsealed.payload.subarray(0, 32);
    peer.session = vl.RatchetSession.initResponder({
      myIkPriv: state.identity.ik.priv,
      mySpkPriv: state.identity.spk.priv,
      mySpkPub: state.identity.spk.pub,
      peerIkPub: unsealed.senderIkPub,
      peerEkPub,
      psk: peer.psk,
    });
  }

  let plainBytes;
  try {
    plainBytes = peer.session.decrypt(unsealed.payload);
  } catch (err) {
    console.warn('Double Ratchet decrypt failed:', err);
    toast('⚠️ Decryption failed (check PQ-PSK match)');
    return false;
  }

  let msg;
  try {
    msg = JSON.parse(vl.utf8Decode(plainBytes));
  } catch {
    msg = { id: newId('m'), t: 'text', ts: Date.now(), body: vl.utf8Decode(plainBytes) };
  }

  applyIncomingMessage(peer, msg, via);
  return true;
}

function applyIncomingMessage(peer, msg, via) {
  if (msg.t === 'chaff') return;

  // Handle Group Key distribution
  if (msg.t === 'group_key' && msg.group) {
    const { gid, name, chain_key_hex, iter } = msg.group;
    let grp = state.groups.get(gid);
    if (!grp) {
      grp = {
        gid,
        name: name || `Group ${gid.slice(-4)}`,
        members: [peer.ikHex],
        mySenderKey: new vl.GroupSenderKey(gid),
        peerSenderKeys: new Map(),
        messages: [
          { id: newId('sys'), t: 'system', ts: Date.now(), body: `🔐 Joined E2EE Group "${name || gid}" via Sender Keys` },
        ],
        unread: 0,
      };
      state.groups.set(gid, grp);
    } else if (!grp.members.includes(peer.ikHex)) {
      grp.members.push(peer.ikHex);
    }
    grp.peerSenderKeys.set(peer.ikHex, new vl.GroupSenderKey(gid, vl.fromHex(chain_key_hex), iter || 0));
    renderPeerList();
    return;
  }

  // Handle Group Message
  if (msg.t === 'group_msg' && msg.group) {
    const grp = state.groups.get(msg.group.gid);
    if (!grp) return;
    const sk = grp.peerSenderKeys.get(peer.ikHex);
    if (!sk) return;
    try {
      const inner = JSON.parse(vl.utf8Decode(sk.decrypt(msg.group)));
      const record = {
        ...inner,
        id: inner.id || newId('gm'),
        ts: inner.ts || Date.now(),
        fromMe: false,
        senderName: peer.name,
        groupIter: msg.group.iter,
        reactions: {},
      };
      if (record.burn > 0) record.expiresAt = Date.now() + record.burn * 1000;
      grp.messages.push(record);
      if (state.activeChatKey !== `group:${grp.gid}`) grp.unread += 1;
      renderAll();
    } catch (err) {
      console.warn('Group decrypt failed:', err);
    }
    return;
  }

  // Handle Reactions, Edits, Cryptographic Recall on DM
  if (msg.t === 'react' && msg.reply_to) {
    const target = peer.messages.find((m) => m.id === msg.reply_to);
    if (target) {
      target.reactions = target.reactions || {};
      target.reactions[msg.body] = (target.reactions[msg.body] || 0) + 1;
      renderMessages();
    }
    return;
  }

  if (msg.t === 'edit' && msg.reply_to) {
    const target = peer.messages.find((m) => m.id === msg.reply_to);
    if (target && !target.recalled) {
      target.body = msg.body;
      target.edited = true;
      renderMessages();
    }
    return;
  }

  if (msg.t === 'recall' && msg.reply_to) {
    const target = peer.messages.find((m) => m.id === msg.reply_to);
    if (target) {
      target.body = '';
      target.sticker = null;
      target.voice = null;
      target.recalled = true;
      renderMessages();
    }
    return;
  }

  // Normal incoming message (text, sticker, custom_sticker, voice)
  const record = {
    ...msg,
    id: msg.id || newId('m'),
    ts: msg.ts || Date.now(),
    fromMe: false,
    senderName: peer.name,
    reactions: {},
    bucketSize: peer.session ? peer.session.lastBucketSize : 256,
    via,
  };
  if (record.burn > 0) record.expiresAt = Date.now() + record.burn * 1000;
  peer.messages.push(record);
  if (!state.activeChatKey) {
    state.activeChatKey = `peer:${peer.ikHex}`;
  } else if (state.activeChatKey !== `peer:${peer.ikHex}`) {
    peer.unread += 1;
  }
  renderAll();
}

// ============================================================================
// Sending Actions (DM & Group)
// ============================================================================

function getActiveContext() {
  if (!state.activeChatKey) return null;
  if (state.activeChatKey.startsWith('peer:')) {
    const peer = state.peers.get(state.activeChatKey.slice(5));
    return peer ? { kind: 'peer', peer } : null;
  }
  if (state.activeChatKey.startsWith('group:')) {
    const group = state.groups.get(state.activeChatKey.slice(6));
    return group ? { kind: 'group', group } : null;
  }
  return null;
}

function sendChatPayload(partialPayload) {
  const ctx = getActiveContext();
  if (!ctx) return;

  // Handle edit mode
  if (state.editingMsgId && partialPayload.t === 'text') {
    const targetId = state.editingMsgId;
    clearReplyOrEdit();
    if (ctx.kind === 'peer') {
      const target = ctx.peer.messages.find((m) => m.id === targetId);
      if (target) {
        target.body = partialPayload.body;
        target.edited = true;
      }
      sendPayloadToPeer(ctx.peer, { id: newId('ed'), t: 'edit', ts: Date.now(), reply_to: targetId, body: partialPayload.body });
    } else {
      const target = ctx.group.messages.find((m) => m.id === targetId);
      if (target) { target.body = partialPayload.body; target.edited = true; }
    }
    renderMessages();
    return;
  }

  const payload = {
    id: newId('m'),
    ts: Date.now(),
    burn: state.burnSeconds,
    view_once: state.viewOnceActive,
    reply_to: state.replyToMsgId || null,
    ...partialPayload,
  };
  clearReplyOrEdit();

  // Reset View-Once after sending one secret for safety
  if (state.viewOnceActive) {
    state.viewOnceActive = false;
    document.getElementById('btn-view-once')?.classList.remove('active');
  }

  const localRecord = {
    ...payload,
    fromMe: true,
    senderName: state.alias,
    reactions: {},
    onion: state.onionEnabled,
  };
  if (localRecord.burn > 0) localRecord.expiresAt = Date.now() + localRecord.burn * 1000;

  if (ctx.kind === 'peer') {
    if (state.duressMode) {
      ctx.peer.messages.push(localRecord);
      renderAll();
      return;
    }
    sendPayloadToPeer(ctx.peer, payload);
    localRecord.bucketSize = ctx.peer.session ? ctx.peer.session.lastBucketSize : 256;
    ctx.peer.messages.push(localRecord);
  } else {
    // E2EE Group Sender Key encryption
    const grp = ctx.group;
    const enc = grp.mySenderKey.encrypt(payload);
    localRecord.groupIter = enc.iter;
    grp.messages.push(localRecord);
    const outer = { id: newId('gm'), t: 'group_msg', ts: Date.now(), group: enc };
    for (const memberHex of grp.members) {
      const memberPeer = state.peers.get(memberHex);
      if (memberPeer) sendPayloadToPeer(memberPeer, outer);
    }
  }
  renderAll();
}

function sendReaction(msgId, emoji) {
  const ctx = getActiveContext();
  if (!ctx) return;
  const list = ctx.kind === 'peer' ? ctx.peer.messages : ctx.group.messages;
  const target = list.find((m) => m.id === msgId);
  if (!target) return;
  target.reactions = target.reactions || {};
  target.reactions[emoji] = (target.reactions[emoji] || 0) + 1;
  if (ctx.kind === 'peer' && !state.duressMode) {
    sendPayloadToPeer(ctx.peer, { id: newId('rx'), t: 'react', ts: Date.now(), reply_to: msgId, body: emoji });
  }
  renderMessages();
}

function recallMessage(msgId) {
  const ctx = getActiveContext();
  if (!ctx) return;
  const list = ctx.kind === 'peer' ? ctx.peer.messages : ctx.group.messages;
  const target = list.find((m) => m.id === msgId);
  if (!target) return;
  target.body = '';
  target.sticker = null;
  target.voice = null;
  target.recalled = true;
  if (ctx.kind === 'peer' && !state.duressMode) {
    sendPayloadToPeer(ctx.peer, { id: newId('rc'), t: 'recall', ts: Date.now(), reply_to: msgId });
  }
  renderMessages();
  toast('🗑️ Cryptographic recall tombstone dispatched');
}

// ============================================================================
// Cover Traffic (Chaff) Generator
// ============================================================================

function toggleChaff(enabled) {
  state.chaffEnabled = enabled;
  document.getElementById('chaff-header-badge')?.classList.toggle('hidden', !enabled);
  if (state.chaffTimer) { clearInterval(state.chaffTimer); state.chaffTimer = null; }
  if (!enabled) return;

  const emitChaff = () => {
    if (state.duressMode) return;
    const ctx = getActiveContext();
    const targetPeer = ctx?.kind === 'peer' ? ctx.peer : null;
    const recipPub = targetPeer ? targetPeer.ikPub : state.identity.ik.pub;
    const chaffPayload = vl.randomBytes(96);
    const sealed = vl.sealEnvelope({
      senderIkPub: state.identity.ik.pub,
      recipientIkPub: recipPub,
      flags: vl.FLAG_CHAFF,
      ratchetMsg: chaffPayload,
    });
    if (targetPeer) {
      transmitSealedToPeer(targetPeer, sealed);
    } else if (state.relayConnected) {
      wsSend(vl.encodeSend(state.identity.mailbox, 60, sealed));
    }
    state.chaffCount += 1;
    const c1 = document.getElementById('chaff-counter');
    const c2 = document.getElementById('chaff-count-hdr');
    if (c1) c1.textContent = `${state.chaffCount} pkts`;
    if (c2) c2.textContent = String(state.chaffCount);
  };

  emitChaff();
  state.chaffTimer = setInterval(emitChaff, 4000);
}

// ============================================================================
// Encrypted Voice Notes (Mic Recording + Velvet Synth Fallback)
// ============================================================================

function encryptAndSendVoice({ bytes, mime, duration_ms, waveform }) {
  const key = vl.randomBytes(32);
  const nonce = vl.randomBytes(12);
  const ct = vl.aeadEncrypt(key, nonce, vl.utf8Encode('VL1:VOICE'), bytes);
  sendChatPayload({
    t: 'voice',
    voice: {
      mime,
      duration_ms,
      waveform,
      key_hex: vl.toHex(key),
      nonce_hex: vl.toHex(nonce),
      ct_b64: vl.base64Encode(ct),
    },
  });
  toast('🎙️ Encrypted voice note sent (ChaCha20-Poly1305)');
}

async function toggleVoiceRecording() {
  const btn = document.getElementById('btn-voice-rec');
  if (state.recording) {
    const rec = state.recording;
    state.recording = null;
    if (btn) { btn.classList.remove('active'); btn.textContent = '🎙️ Voice'; }
    try { rec.mediaRecorder.stop(); } catch {}
    return;
  }

  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia || typeof MediaRecorder === 'undefined') {
    toast('Mic unavailable — sending encrypted Velvet Synth chime note 🎹');
    encryptAndSendVoice(generateVelvetChimeWav(1.6));
    return;
  }

  try {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const chunks = [];
    const mr = new MediaRecorder(stream);
    const startTs = Date.now();
    mr.ondataavailable = (e) => { if (e.data && e.data.size > 0) chunks.push(e.data); };
    mr.onstop = async () => {
      stream.getTracks().forEach((t) => t.stop());
      const blob = new Blob(chunks, { type: mr.mimeType || 'audio/webm' });
      const bytes = new Uint8Array(await blob.arrayBuffer());
      const dur = Math.max(500, Date.now() - startTs);
      const wf = Array.from({ length: 24 }, (_, i) => 22 + Math.round(68 * Math.abs(Math.sin(i * 0.65 + bytes.length))));
      encryptAndSendVoice({ bytes, mime: blob.type || 'audio/webm', duration_ms: dur, waveform: wf });
    };
    mr.start();
    state.recording = { mediaRecorder: mr, chunks, startTs, stream };
    if (btn) { btn.classList.add('active'); btn.textContent = '⏹️ Stop Rec'; }
    toast('🎙️ Recording... click Stop Rec to encrypt & send');
  } catch {
    toast('Mic permission declined — sending Velvet Synth chime 🎹');
    encryptAndSendVoice(generateVelvetChimeWav(1.6));
  }
}

let activeAudio = null;
function playEncryptedVoice(voice, playerEl) {
  try {
    if (activeAudio) {
      activeAudio.pause();
      activeAudio = null;
      document.querySelectorAll('.voice-player.playing').forEach((el) => el.classList.remove('playing'));
    }
    const key = vl.fromHex(voice.key_hex);
    const nonce = vl.fromHex(voice.nonce_hex);
    const ct = vl.base64Decode(voice.ct_b64);
    const plainBytes = vl.aeadDecrypt(key, nonce, vl.utf8Encode('VL1:VOICE'), ct);
    const blob = new Blob([plainBytes], { type: voice.mime || 'audio/wav' });
    const url = URL.createObjectURL(blob);
    const audio = new Audio(url);
    activeAudio = audio;
    playerEl.classList.add('playing');
    audio.onended = () => {
      playerEl.classList.remove('playing');
      URL.revokeObjectURL(url);
      activeAudio = null;
    };
    audio.onerror = () => {
      playerEl.classList.remove('playing');
      URL.revokeObjectURL(url);
      toast('Audio playback blocked by browser autoplay policy');
    };
    audio.play().catch(() => {
      playerEl.classList.remove('playing');
    });
  } catch (err) {
    toast(`Voice decrypt failed: ${err.message}`);
  }
}

// ============================================================================
// Burn-After-Reading Countdown Loop
// ============================================================================

function startBurnTicker() {
  setInterval(() => {
    const now = Date.now();
    let needsRerender = false;
    const allLists = [
      ...Array.from(state.peers.values()).map((p) => p.messages),
      ...Array.from(state.groups.values()).map((g) => g.messages),
    ];

    for (const list of allLists) {
      for (const m of list) {
        if (!m.expiresAt || m.burned || m.recalled) continue;
        const remMs = m.expiresAt - now;
        if (remMs <= 0) {
          m.burned = true;
          const bubble = document.querySelector(`[data-msg-id="${m.id}"] .msg-bubble`);
          if (bubble) bubble.classList.add('burning');
          setTimeout(() => {
            m.body = '';
            m.sticker = null;
            m.voice = null;
            renderMessages();
          }, 620);
        } else {
          const badge = document.querySelector(`[data-burn-id="${m.id}"]`);
          if (badge) {
            const secs = Math.ceil(remMs / 1000);
            const totalMs = (m.burn || 5) * 1000;
            const frac = Math.max(0, Math.min(1, remMs / totalMs));
            const circ = 31.4;
            const circle = badge.querySelector('.burn-arc');
            const label = badge.querySelector('.burn-sec');
            if (circle) circle.setAttribute('stroke-dashoffset', String(circ * (1 - frac)));
            if (label) label.textContent = `${secs}s`;
          }
        }
      }
    }
    if (needsRerender) renderMessages();
  }, 250);
}

// ============================================================================
// Rendering UI
// ============================================================================

function renderIdentity() {
  const aliasEl = document.getElementById('my-alias');
  const mbEl = document.getElementById('my-mailbox-display');
  if (aliasEl) aliasEl.textContent = state.alias;
  if (mbEl && state.identity) {
    const mbHex = vl.toHex(state.identity.mailbox);
    mbEl.textContent = `MBX: ${shortHex(mbHex, 10)}`;
    mbEl.title = `Blinded Mailbox ID:\n${mbHex}`;
  }
}

function renderPeerList() {
  const container = document.getElementById('peer-list');
  if (!container) return;
  const items = [];

  for (const peer of state.peers.values()) {
    const key = `peer:${peer.ikHex}`;
    const last = peer.messages[peer.messages.length - 1];
    const preview = last
      ? (last.recalled ? '⊘ Recalled' : last.burned ? '🔥 Burned' : last.t === 'sticker' || last.t === 'custom_sticker' ? '🩷 Animated Sticker' : last.t === 'voice' ? '🎙️ Encrypted Voice' : (last.view_once ? '👁️ View-Once Secret' : (last.body || '')))
      : 'Ready for X3DH handshake';
    items.push(`
      <div class="peer-item ${state.activeChatKey === key ? 'active' : ''}" data-chat-key="${esc(key)}">
        <div class="peer-avatar">
          ${esc(peer.avatar || '🦊')}
          ${peer.verified ? '<span class="verified-dot">✓</span>' : ''}
        </div>
        <div class="peer-meta">
          <div class="peer-name-row">
            <span class="peer-name">${esc(peer.name)}</span>
            ${peer.unread > 0 ? `<span class="unread-badge">${peer.unread}</span>` : ''}
          </div>
          <div class="peer-preview">${esc(preview)}</div>
        </div>
      </div>`);
  }

  for (const grp of state.groups.values()) {
    const key = `group:${grp.gid}`;
    const last = grp.messages[grp.messages.length - 1];
    const preview = last ? (last.body || '🔐 Encrypted group event') : `${grp.members.length + 1} members · Sender Keys`;
    items.push(`
      <div class="peer-item ${state.activeChatKey === key ? 'active' : ''}" data-chat-key="${esc(key)}">
        <div class="peer-avatar">👥</div>
        <div class="peer-meta">
          <div class="peer-name-row">
            <span class="peer-name">${esc(grp.name)}</span>
            ${grp.unread > 0 ? `<span class="unread-badge">${grp.unread}</span>` : ''}
          </div>
          <div class="peer-preview">${esc(preview)}</div>
        </div>
      </div>`);
  }

  if (items.length === 0) {
    container.innerHTML = `<div style="padding:18px 12px;text-align:center;color:var(--text-muted);font-size:12px;">No contacts yet.<br/>Spawn the Demo Peer or import a VL1 Invite!</div>`;
  } else {
    container.innerHTML = items.join('');
  }
}

function renderChatHeaderAndInspector() {
  const ctx = getActiveContext();
  const hdr = document.getElementById('chat-header');
  const comp = document.getElementById('composer-area');
  const insp = document.getElementById('crypto-inspector');
  const empty = document.getElementById('empty-stage');

  if (!ctx) {
    hdr?.classList.add('hidden');
    comp?.classList.add('hidden');
    insp?.classList.add('hidden');
    empty?.classList.remove('hidden');
    return;
  }

  hdr?.classList.remove('hidden');
  comp?.classList.remove('hidden');
  empty?.classList.add('hidden');

  const avatarEl = document.getElementById('chat-peer-avatar');
  const nameEl = document.getElementById('chat-peer-name');
  const subEl = document.getElementById('chat-peer-sub');
  const verBadge = document.getElementById('chat-verified-badge');
  const pqBadge = document.getElementById('chat-pq-badge');
  const sasBtn = document.getElementById('btn-open-sas');

  if (ctx.kind === 'peer') {
    const p = ctx.peer;
    avatarEl.textContent = p.avatar || '🦊';
    nameEl.textContent = p.name;
    verBadge.classList.toggle('hidden', !p.verified);
    pqBadge.classList.toggle('hidden', !p.psk);
    sasBtn.classList.remove('hidden');
    subEl.innerHTML = `<span>MBX ${esc(shortHex(p.mailbox, 8))}</span> · <span class="tag">VL1S Sealed</span>${state.onionEnabled ? '<span class="tag cyan">🧅 Onion</span>' : ''}`;

    if (state.inspectorOpen) {
      insp.classList.remove('hidden');
      const s = p.session;
      document.getElementById('insp-counters').textContent = s
        ? `DH: ${s.dhStepCount} · Ns: ${s.Ns} · Nr: ${s.Nr} · PN: ${s.PN}`
        : 'Pending X3DH Init (send 1st msg)';
      document.getElementById('insp-dhs').textContent = s
        ? `DHs: ${shortHex(s.DHs.pub, 10)}\nDHr: ${s.DHr ? shortHex(s.DHr, 10) : '—'}`
        : '—';
      document.getElementById('insp-meta').textContent = `VL1S Sealed · Bucket: ${s?.lastBucketSize || 256} B · PQ-PSK: ${p.psk ? 'ACTIVE' : 'OFF'}`;
      const pskInp = document.getElementById('insp-psk-input');
      if (pskInp && document.activeElement !== pskInp) pskInp.value = p.pskLabel || '';
    } else {
      insp.classList.add('hidden');
    }
  } else {
    const g = ctx.group;
    avatarEl.textContent = '👥';
    nameEl.textContent = g.name;
    verBadge.classList.add('hidden');
    pqBadge.classList.add('hidden');
    sasBtn.classList.add('hidden');
    subEl.innerHTML = `<span class="tag">Sender Keys E2EE</span> · <span>${g.members.length + 1} members · SK iter #${g.mySenderKey.iter}</span>`;
    if (state.inspectorOpen) {
      insp.classList.remove('hidden');
      document.getElementById('insp-counters').textContent = `Group SenderKey Iter: ${g.mySenderKey.iter}`;
      document.getElementById('insp-dhs').textContent = `GID: ${g.gid}`;
      document.getElementById('insp-meta').textContent = `ChaCha20-Poly1305 · AAD: VL1G:${g.gid}`;
    } else {
      insp.classList.add('hidden');
    }
  }
}

function renderMessageBubbleHtml(m, allMsgs) {
  if (m.t === 'system') {
    return `<div class="msg-row system">${esc(m.body)}</div>`;
  }

  const side = m.fromMe ? 'me' : 'them';
  let quoteHtml = '';
  if (m.reply_to && !m.recalled && !m.burned) {
    const q = allMsgs.find((x) => x.id === m.reply_to);
    if (q) {
      const qPreview = q.recalled ? '⊘ Recalled' : (q.t === 'sticker' || q.t === 'custom_sticker' ? '🩷 Sticker' : q.t === 'voice' ? '🎙️ Voice' : q.body);
      quoteHtml = `<div class="msg-quote">↩️ ${esc(q.senderName || '')}: ${esc(qPreview)}</div>`;
    }
  }

  let isStickerOnly = false;
  let innerHtml = '';

  if (m.recalled) {
    innerHtml = `<div>⊘ Message cryptographically recalled</div>`;
  } else if (m.burned) {
    innerHtml = `<div>🔥 Burned &amp; zeroized from RAM</div>`;
  } else if (m.viewOnceConsumed) {
    innerHtml = `<div>👁️ View-once secret viewed &amp; destroyed</div>`;
  } else {
    let payloadHtml = '';
    if (m.t === 'sticker' && m.sticker) {
      isStickerOnly = !m.view_once && !quoteHtml;
      const meta = STICKER_MAP.get(m.sticker.id);
      payloadHtml = `
        <div class="sticker-wrap">
          ${renderStickerSVG(m.sticker.id, 134)}
          ${meta ? `<span class="sticker-caption">${esc(meta.caption)}</span>` : ''}
        </div>`;
    } else if (m.t === 'custom_sticker' && m.sticker) {
      isStickerOnly = !m.view_once && !quoteHtml;
      payloadHtml = `<div class="sticker-wrap">${renderCustomStickerSVG(m.sticker, 138)}</div>`;
    } else if (m.t === 'voice' && m.voice) {
      const bars = (m.voice.waveform || [35, 65, 90, 50, 75, 40, 80, 60, 45, 70, 55, 30])
        .map((h, i) => `<div class="voice-bar" style="height:${Math.max(14, h)}%;animation-delay:${(i % 5) * 0.1}s"></div>`)
        .join('');
      const sec = ((m.voice.duration_ms || 1500) / 1000).toFixed(1);
      payloadHtml = `
        <div class="voice-player" data-voice-msg="${esc(m.id)}">
          <button class="voice-play-btn" data-play-voice="${esc(m.id)}" title="Decrypt & Play">▶</button>
          <div class="voice-bars">${bars}</div>
          <span class="voice-dur">${sec}s</span>
        </div>`;
    } else {
      payloadHtml = `<div class="msg-text">${esc(m.body)}</div>`;
    }

    if (m.view_once) {
      innerHtml = `
        ${quoteHtml}
        <div class="view-once-box" data-view-once="${esc(m.id)}">
          <div class="view-once-content">${payloadHtml}</div>
          <div class="view-once-veil">
            <span style="font-size:20px;">👁️‍🗨️</span>
            <span>Hold to Peek · Destroys on Release</span>
          </div>
        </div>`;
    } else {
      innerHtml = `${quoteHtml}${payloadHtml}`;
    }
  }

  // Burn countdown badge
  let burnHtml = '';
  if (m.expiresAt && !m.burned && !m.recalled) {
    const rem = Math.max(0, Math.ceil((m.expiresAt - Date.now()) / 1000));
    burnHtml = `
      <span class="burn-badge" data-burn-id="${esc(m.id)}">
        <svg class="burn-ring" viewBox="0 0 14 14">
          <circle cx="7" cy="7" r="5" fill="none" stroke="rgba(255,159,67,0.25)" stroke-width="2"/>
          <circle class="burn-arc" cx="7" cy="7" r="5" fill="none" stroke="#ff9f43" stroke-width="2" stroke-dasharray="31.4" stroke-dashoffset="0"/>
        </svg>
        <span class="burn-sec">${rem}s</span>
      </span>`;
  }

  // Reactions
  const reacts = m.reactions ? Object.entries(m.reactions) : [];
  const reactHtml = reacts.length
    ? `<div class="msg-reactions">${reacts.map(([em, cnt]) => `<button class="react-chip" data-react-msg="${esc(m.id)}" data-react-em="${esc(em)}">${esc(em)} ${cnt}</button>`).join('')}</div>`
    : '';

  // Hover Actions
  const canInteract = !m.recalled && !m.burned && !m.viewOnceConsumed;
  const actionsHtml = canInteract
    ? `<div class="msg-actions">
        ${['❤️', '🔥', '🥺', '💋', '🔒'].map((em) => `<button class="msg-act-btn" data-react-msg="${esc(m.id)}" data-react-em="${em}" title="React">${em}</button>`).join('')}
        <button class="msg-act-btn" data-reply-msg="${esc(m.id)}" title="Quote Reply">↩️</button>
        ${m.fromMe && m.t === 'text' ? `<button class="msg-act-btn" data-edit-msg="${esc(m.id)}" title="Edit">✏️</button>` : ''}
        ${m.fromMe ? `<button class="msg-act-btn" data-recall-msg="${esc(m.id)}" title="Cryptographic Recall">🗑️</button>` : ''}
      </div>`
    : '';

  const metaBits = [
    fmtTime(m.ts),
    m.edited ? '(edited)' : '',
    m.groupIter !== undefined ? `SK #${m.groupIter}` : '',
    m.onion ? '🧅' : '',
    m.bucketSize ? `${m.bucketSize}B` : '',
  ].filter(Boolean).join(' · ');

  const bubbleClass = [
    'msg-bubble',
    isStickerOnly ? 'sticker-bubble' : '',
    m.recalled || m.burned || m.viewOnceConsumed ? 'recalled' : '',
  ].filter(Boolean).join(' ');

  return `
    <div class="msg-row ${side}" data-msg-id="${esc(m.id)}">
      ${!m.fromMe ? `<div class="msg-sender-lbl">${esc(m.senderName || 'Peer')}</div>` : ''}
      <div class="${bubbleClass}">${innerHtml}</div>
      ${reactHtml}
      <div class="msg-meta">${burnHtml}<span>${esc(metaBits)}</span></div>
      ${actionsHtml}
    </div>`;
}

function renderMessages() {
  const feed = document.getElementById('message-feed');
  const ctx = getActiveContext();
  if (!feed || !ctx) return;

  const list = ctx.kind === 'peer' ? ctx.peer.messages : ctx.group.messages;
  const atBottom = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 120;
  feed.innerHTML = list.map((m) => renderMessageBubbleHtml(m, list)).join('');
  if (atBottom || list.length <= 4) {
    feed.scrollTop = feed.scrollHeight;
  }

  // Bind View-Once hold-to-peek events
  feed.querySelectorAll('[data-view-once]').forEach((box) => {
    const id = box.getAttribute('data-view-once');
    let peeked = false;
    const startPeek = (e) => {
      e.preventDefault();
      peeked = true;
      box.classList.add('peeking');
    };
    const endPeek = () => {
      if (!peeked) return;
      peeked = false;
      box.classList.remove('peeking');
      const m = list.find((x) => x.id === id);
      if (m && !m.viewOnceConsumed) {
        const bubble = box.closest('.msg-bubble');
        if (bubble) bubble.classList.add('burning');
        setTimeout(() => {
          m.viewOnceConsumed = true;
          m.body = '';
          m.sticker = null;
          renderMessages();
        }, 550);
      }
    };
    box.addEventListener('pointerdown', startPeek);
    box.addEventListener('pointerup', endPeek);
    box.addEventListener('pointerleave', endPeek);
    box.addEventListener('pointercancel', endPeek);
  });
}

function renderStickerGrid() {
  const grid = document.getElementById('sticker-grid');
  if (!grid) return;

  document.querySelectorAll('.sticker-tab').forEach((t) => {
    t.classList.toggle('active', t.getAttribute('data-pack') === state.activeStickerTab);
  });

  if (state.activeStickerTab === 'custom') {
    grid.innerHTML = state.customStickers
      .map(
        (cs, idx) => `
        <button class="sticker-tile" data-send-custom="${idx}">
          ${renderCustomStickerSVG(cs, 96)}
          <span class="sticker-tile-name">${esc(cs.text || 'Custom')}</span>
        </button>`
      )
      .join('');
    return;
  }

  const list = STICKERS.filter((s) => s.pack === state.activeStickerTab);
  grid.innerHTML = list
    .map(
      (s) => `
      <button class="sticker-tile" data-send-sticker="${esc(s.id)}">
        ${renderStickerSVG(s.id, 96)}
        <span class="sticker-tile-name">${esc(s.name)}</span>
      </button>`
    )
    .join('');
}

function renderAll() {
  renderIdentity();
  renderPeerList();
  renderChatHeaderAndInspector();
  if (getActiveContext()) renderMessages();
}

function selectChat(chatKey) {
  state.activeChatKey = chatKey;
  clearReplyOrEdit();
  if (chatKey.startsWith('peer:')) {
    const p = state.peers.get(chatKey.slice(5));
    if (p) p.unread = 0;
  } else if (chatKey.startsWith('group:')) {
    const g = state.groups.get(chatKey.slice(6));
    if (g) g.unread = 0;
  }
  document.getElementById('sidebar')?.classList.remove('open');
  renderAll();
}

function clearReplyOrEdit() {
  state.replyToMsgId = null;
  state.editingMsgId = null;
  document.getElementById('reply-banner')?.classList.add('hidden');
}

// ============================================================================
// Modal Framework & All Feature Modals
// ============================================================================

function openModal(html, onReady = null) {
  const bd = document.getElementById('modal-backdrop');
  const card = document.getElementById('modal-card');
  card.innerHTML = html;
  bd.classList.remove('hidden');
  card.querySelectorAll('[data-close-modal]').forEach((b) => b.addEventListener('click', closeModal));
  if (onReady) onReady(card);
}

function closeModal() {
  document.getElementById('modal-backdrop')?.classList.add('hidden');
}

// Modal 1: Add Contact / Import VL1 Invite or Fetch Mailbox Bundle
function openAddPeerModal() {
  openModal(`
    <div class="modal-hdr">
      <h3>➕ Add Encrypted Contact</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <div class="field">
      <label>Paste Peer's VL1-INVITE Code OR 64-Hex Blinded Mailbox ID</label>
      <textarea id="imp-invite" rows="3" placeholder="VL1-INVITE:eyJuYW1lIjoiLi4uIn0=  or  64-hex mailbox_id"></textarea>
    </div>
    <div class="field">
      <label>Display Name (Optional)</label>
      <input id="imp-name" type="text" placeholder="e.g., Bob / Midnight Fox" />
    </div>
    <div class="field">
      <label>Optional Post-Quantum Hybrid PSK (Shared Secret Phrase or 64-Hex)</label>
      <input id="imp-psk" type="password" placeholder="Leave blank for standard X3DH" />
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="btn" data-close-modal>Cancel</button>
      <button id="btn-do-import" class="btn btn-primary">Connect &amp; Verify</button>
    </div>
  `, (card) => {
    card.querySelector('#btn-do-import').addEventListener('click', async () => {
      const raw = card.querySelector('#imp-invite').value.trim();
      const customName = card.querySelector('#imp-name').value.trim();
      const pskRaw = card.querySelector('#imp-psk').value.trim();
      if (!raw) return toast('Paste an Invite Code or Mailbox ID');

      try {
        let ikPub, spkPub, name;
        const parsed = parseInviteCode(raw);
        if (parsed) {
          ({ ikPub, spkPub, name } = parsed);
        } else if (/^[0-9a-fA-F]{64}$/.test(raw)) {
          toast('Fetching Prekey Bundle from Blind Relay...');
          const resp = await fetchBundleFromRelay(vl.fromHex(raw));
          if (!resp.found) return toast('❌ Mailbox bundle not found on relay');
          ikPub = resp.ikPub;
          spkPub = resp.spkPub;
          name = customName || `Agent ${raw.slice(0, 6)}`;
        } else {
          return toast('❌ Unrecognized format (use VL1-INVITE:... or 64-hex mailbox)');
        }
        const peer = getOrCreatePeer({ ikPub, spkPub, name: customName || name });
        if (pskRaw) {
          peer.psk = derivePsk(pskRaw);
          peer.pskLabel = pskRaw;
        }
        closeModal();
        selectChat(`peer:${peer.ikHex}`);
        toast(`🔐 Added ${peer.name} — ready for E2EE Double Ratchet`);
      } catch (err) {
        toast(`Import error: ${err.message}`);
      }
    });
  });
}

// Modal 2: 60-Digit Safety Number & 8-Emoji SAS Verification
function openSafetyNumberModal() {
  const ctx = getActiveContext();
  if (!ctx || ctx.kind !== 'peer') return;
  const peer = ctx.peer;
  const sas = vl.safetyNumber(state.identity.ik.pub, peer.ikPub);
  const groups = sas.numeric.split(' ');

  openModal(`
    <div class="modal-hdr">
      <h3>🛡️ Safety Number &amp; Visual SAS</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <p style="color:var(--text-secondary);font-size:12.5px;margin-top:0;">
      Compare these <b>60 digits</b> or <b>8 emojis</b> out-of-band with <b>${esc(peer.name)}</b> to verify zero MITM interference.
    </p>
    <div class="sas-emojis">
      ${sas.emojis.map((e) => `<div class="sas-emoji-cell">${e}</div>`).join('')}
    </div>
    <div class="sas-grid">
      ${groups.map((g) => `<div class="sas-group">${g}</div>`).join('')}
    </div>
    <div class="insp-card" style="margin-bottom:14px;">
      <div class="insp-label">Peer Blinded Mailbox ID</div>
      <div class="insp-val">${vl.toHex(peer.mailbox)}</div>
    </div>
    <div style="display:flex;gap:8px;justify-content:space-between;align-items:center;">
      <button id="btn-copy-sas" class="btn btn-sm">📋 Copy Digits</button>
      <button id="btn-mark-verified" class="btn ${peer.verified ? 'btn-danger' : 'btn-primary'}">
        ${peer.verified ? 'Unverify Contact' : '✓ Mark Identity Verified'}
      </button>
    </div>
  `, (card) => {
    card.querySelector('#btn-copy-sas').addEventListener('click', () => copyText(`${sas.emojis.join(' ')}\n${sas.numeric}`, 'Safety Number copied'));
    card.querySelector('#btn-mark-verified').addEventListener('click', () => {
      peer.verified = !peer.verified;
      closeModal();
      renderAll();
      toast(peer.verified ? `✓ Verified ${peer.name}'s cryptographic identity` : 'Verification cleared');
    });
  });
}

// Modal 3: Custom Animated Sticker Studio
function openStickerStudioModal() {
  const draft = {
    custom: true,
    emoji: '💋',
    text: '心动锁定',
    bg: '#26081a',
    fg: '#ff3d81',
    anim: 'heartbeat',
    fx: 'hearts',
  };

  const palettes = [
    { bg: '#26081a', fg: '#ff3d81', name: 'Velvet Rose' },
    { bg: '#160a28', fg: '#a855f7', name: 'Cyber Orchid' },
    { bg: '#2b1229', fg: '#ff85c0', name: 'Cotton Blush' },
    { bg: '#0b1a2a', fg: '#38bdf8', name: 'Glacier Fridge' },
    { bg: '#1f0a14', fg: '#ff6b35', name: 'Burn Ember' },
    { bg: '#0e1d16', fg: '#4ade80', name: 'BlackBerry Matrix' },
  ];
  const emojis = ['💋', '🦊', '🐱', '🌹', '😈', '🍷', '💞', '🔥', '🔒', '👻', '🍓', '🎀', '🥺', '🧊', '✨', '👑'];

  openModal(`
    <div class="modal-hdr">
      <h3>🎨 Custom Animated Sticker Studio</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <div class="studio-layout">
      <div class="studio-preview-box">
        <div id="studio-preview">${renderCustomStickerSVG(draft, 138)}</div>
        <span style="font-size:11px;color:var(--text-muted);">Live 60fps SVG Preview</span>
      </div>
      <div>
        <div class="field">
          <label>Icon / Emoji</label>
          <div class="emoji-picks">
            ${emojis.map((em) => `<button type="button" class="emoji-pick" data-em="${em}">${em}</button>`).join('')}
          </div>
          <input id="st-emoji" type="text" value="${draft.emoji}" maxlength="6" />
        </div>
        <div class="field">
          <label>Caption (max 18 chars)</label>
          <input id="st-text" type="text" value="${esc(draft.text)}" maxlength="18" />
        </div>
        <div class="field">
          <label>Velvet Palette</label>
          <div class="swatch-row">
            ${palettes.map((p, i) => `<button type="button" class="swatch ${i === 0 ? 'active' : ''}" data-pal="${i}" title="${p.name}" style="background:linear-gradient(135deg,${p.bg},${p.fg});"></button>`).join('')}
          </div>
        </div>
        <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
          <div class="field">
            <label>Animation</label>
            <select id="st-anim">
              <option value="heartbeat">💓 Heartbeat</option>
              <option value="bounce">🐇 Bounce</option>
              <option value="wink">😉 Wink Sway</option>
              <option value="float">☁️ Float</option>
              <option value="spin">🌀 Spin</option>
              <option value="glow">✨ Neon Glow</option>
            </select>
          </div>
          <div class="field">
            <label>Particle FX</label>
            <select id="st-fx">
              <option value="hearts">💗 Rising Hearts</option>
              <option value="sparkles">✨ Starlight Sparkles</option>
              <option value="petals">🌹 Rose Petals</option>
              <option value="matrix">💻 Cipher Matrix</option>
              <option value="flames">🔥 Ember Sparks</option>
            </select>
          </div>
        </div>
      </div>
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px;">
      <button id="btn-save-custom" class="btn">💾 Save to Tray</button>
      <button id="btn-send-custom" class="btn btn-primary">🚀 Send E2EE Sticker</button>
    </div>
  `, (card) => {
    const refresh = () => {
      card.querySelector('#studio-preview').innerHTML = renderCustomStickerSVG(draft, 138);
    };
    card.querySelectorAll('.emoji-pick').forEach((b) => {
      b.addEventListener('click', () => {
        draft.emoji = b.getAttribute('data-em');
        card.querySelector('#st-emoji').value = draft.emoji;
        refresh();
      });
    });
    card.querySelector('#st-emoji').addEventListener('input', (e) => { draft.emoji = e.target.value || '✨'; refresh(); });
    card.querySelector('#st-text').addEventListener('input', (e) => { draft.text = e.target.value; refresh(); });
    card.querySelector('#st-anim').addEventListener('change', (e) => { draft.anim = e.target.value; refresh(); });
    card.querySelector('#st-fx').addEventListener('change', (e) => { draft.fx = e.target.value; refresh(); });
    card.querySelectorAll('.swatch').forEach((b) => {
      b.addEventListener('click', () => {
        card.querySelectorAll('.swatch').forEach((x) => x.classList.remove('active'));
        b.classList.add('active');
        const p = palettes[Number(b.getAttribute('data-pal'))];
        draft.bg = p.bg;
        draft.fg = p.fg;
        refresh();
      });
    });
    card.querySelector('#btn-save-custom').addEventListener('click', () => {
      state.customStickers.unshift({ ...draft });
      state.activeStickerTab = 'custom';
      renderStickerGrid();
      toast('✨ Saved to "我的创作" custom sticker tray!');
    });
    card.querySelector('#btn-send-custom').addEventListener('click', () => {
      state.customStickers.unshift({ ...draft });
      closeModal();
      if (!getActiveContext()) {
        toast('Saved to tray! Open a chat to send.');
        return;
      }
      sendChatPayload({ t: 'custom_sticker', sticker: { ...draft } });
      state.stickerDrawerOpen = false;
      document.getElementById('sticker-drawer')?.classList.add('hidden');
    });
  });
}

// Modal 4: Encrypted Local Vault (VL1V) + Panic/Duress PIN Config
function openVaultModal() {
  openModal(`
    <div class="modal-hdr">
      <h3>🗄️ Encrypted Local Vault (VL1V)</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <p style="color:var(--text-secondary);font-size:12.5px;margin-top:0;">
      Export your entire identity, Double Ratchet states, group keys &amp; chat history as a <code>.vl1v</code> file encrypted with <b>PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305</b>.
    </p>
    <div class="field">
      <label>Vault Master Password</label>
      <input id="vault-pw" type="password" placeholder="Enter strong master password..." />
    </div>
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:8px;">
      <div class="field">
        <label>PBKDF2 Iterations</label>
        <select id="vault-iters">
          <option value="20000">20,000 (Fast)</option>
          <option value="100000" selected>100,000 (VL1 Paranoid Default)</option>
        </select>
      </div>
      <div class="field">
        <label>Calc Unlock / Duress PINs</label>
        <div style="display:flex;gap:6px;">
          <input id="cfg-unlock-pin" type="text" value="${esc(state.unlockPin)}" title="Unlock PIN" placeholder="Unlock" />
          <input id="cfg-duress-pin" type="text" value="${esc(state.duressPin)}" title="Duress Wipe PIN" placeholder="Duress" />
        </div>
      </div>
    </div>
    <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:6px;">
      <button id="btn-export-vault" class="btn btn-primary">⬇️ Export .vl1v Vault</button>
      <label class="btn" style="cursor:pointer;">
        ⬆️ Import .vl1v Vault
        <input id="vault-file-input" type="file" accept=".vl1v,application/octet-stream" style="display:none;" />
      </label>
      <button id="btn-save-pins" class="btn btn-sm">🔑 Update PINs</button>
    </div>
    <div style="margin-top:12px;font-size:11.5px;color:var(--text-muted);">
      💡 Tip: Press <b>Esc twice</b> or click <b>🚨 Panic</b> to enter Calculator Camouflage. Type <code>${esc(state.unlockPin)}=</code> to return, or <code>${esc(state.duressPin)}=</code> to wipe RAM &amp; open decoy chat!
    </div>
  `, (card) => {
    card.querySelector('#btn-save-pins').addEventListener('click', () => {
      const u = card.querySelector('#cfg-unlock-pin').value.trim();
      const d = card.querySelector('#cfg-duress-pin').value.trim();
      if (u) state.unlockPin = u;
      if (d) state.duressPin = d;
      toast(`✓ Updated Calculator Unlock (${state.unlockPin}=) & Duress (${state.duressPin}=) PINs`);
    });

    card.querySelector('#btn-export-vault').addEventListener('click', () => {
      const pw = card.querySelector('#vault-pw').value;
      if (!pw) return toast('Enter a Vault Master Password first');
      const iters = Number(card.querySelector('#vault-iters').value);
      toast('Encrypting VL1V vault with PBKDF2-HMAC-SHA256...');
      setTimeout(() => {
        const snapshot = {
          version: 1,
          alias: state.alias,
          unlockPin: state.unlockPin,
          duressPin: state.duressPin,
          identity: {
            ikPriv: vl.toHex(state.identity.ik.priv),
            ikPub: vl.toHex(state.identity.ik.pub),
            spkPriv: vl.toHex(state.identity.spk.priv),
            spkPub: vl.toHex(state.identity.spk.pub),
          },
          peers: Array.from(state.peers.values())
            .filter((p) => !p.isDemo)
            .map((p) => ({
              ikPub: vl.toHex(p.ikPub),
              spkPub: vl.toHex(p.spkPub),
              name: p.name,
              avatar: p.avatar,
              verified: p.verified,
              pskLabel: p.pskLabel,
              pskHex: p.psk ? vl.toHex(p.psk) : null,
              session: p.session ? p.session.serialize() : null,
              messages: p.messages,
            })),
          groups: Array.from(state.groups.values()).map((g) => ({
            gid: g.gid,
            name: g.name,
            members: g.members,
            mySenderKey: g.mySenderKey.serialize(),
            peerSenderKeys: Object.fromEntries(
              Array.from(g.peerSenderKeys.entries()).map(([k, v]) => [k, v.serialize()])
            ),
            messages: g.messages,
          })),
          customStickers: state.customStickers,
        };
        const blobBytes = vl.vaultEncrypt(JSON.stringify(snapshot), pw, { iterations: iters });
        const blob = new Blob([blobBytes], { type: 'application/octet-stream' });
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `velvetlock-vault-${Date.now()}.vl1v`;
        a.click();
        setTimeout(() => URL.revokeObjectURL(a.href), 2000);
        toast(`✓ Exported encrypted VL1V vault (${blobBytes.length} bytes)`);
      }, 30);
    });

    card.querySelector('#vault-file-input').addEventListener('change', async (e) => {
      const file = e.target.files?.[0];
      const pw = card.querySelector('#vault-pw').value;
      if (!file) return;
      if (!pw) return toast('Enter the Vault Master Password before importing');
      try {
        const bytes = new Uint8Array(await file.arrayBuffer());
        const plain = vl.utf8Decode(vl.vaultDecrypt(bytes, pw));
        const snap = JSON.parse(plain);
        state.alias = snap.alias || 'Velvet Agent';
        if (snap.unlockPin) state.unlockPin = snap.unlockPin;
        if (snap.duressPin) state.duressPin = snap.duressPin;
        const ikPriv = vl.fromHex(snap.identity.ikPriv);
        const ikPub = vl.fromHex(snap.identity.ikPub);
        const spkPriv = vl.fromHex(snap.identity.spkPriv);
        const spkPub = vl.fromHex(snap.identity.spkPub);
        state.identity = {
          ik: { priv: ikPriv, pub: ikPub },
          spk: { priv: spkPriv, pub: spkPub },
          mailbox: vl.mailboxId(ikPub),
        };
        state.peers.clear();
        for (const p of snap.peers || []) {
          const peer = getOrCreatePeer({ ikPub: vl.fromHex(p.ikPub), spkPub: vl.fromHex(p.spkPub), name: p.name, avatar: p.avatar });
          peer.verified = Boolean(p.verified);
          peer.pskLabel = p.pskLabel || '';
          peer.psk = p.pskHex ? vl.fromHex(p.pskHex) : null;
          peer.session = p.session ? vl.RatchetSession.deserialize(p.session) : null;
          peer.messages = p.messages || [];
        }
        state.groups.clear();
        for (const g of snap.groups || []) {
          const pskMap = new Map();
          for (const [k, v] of Object.entries(g.peerSenderKeys || {})) {
            pskMap.set(k, vl.GroupSenderKey.deserialize(v));
          }
          state.groups.set(g.gid, {
            gid: g.gid,
            name: g.name,
            members: g.members || [],
            mySenderKey: vl.GroupSenderKey.deserialize(g.mySenderKey),
            peerSenderKeys: pskMap,
            messages: g.messages || [],
            unread: 0,
          });
        }
        if (Array.isArray(snap.customStickers)) state.customStickers = snap.customStickers;
        state.duressMode = false;
        closeModal();
        connectRelay();
        renderAll();
        toast('🔓 Vault decrypted & restored successfully!');
      } catch (err) {
        toast(`❌ Vault decrypt failed: ${err.message}`);
      }
    });
  });
}

// Modal 5: Create E2EE Group Room (Sender Keys)
function openNewGroupModal() {
  const peerArr = Array.from(state.peers.values());
  openModal(`
    <div class="modal-hdr">
      <h3>👥 Create E2EE Group Room (Sender Keys)</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <div class="field">
      <label>Group Room Name</label>
      <input id="grp-name" type="text" placeholder="e.g., Midnight Velvet Syndicate" />
    </div>
    <div class="field">
      <label>Select Members (Sender Key distributed over pairwise Double Ratchet)</label>
      <div style="display:flex;flex-direction:column;gap:6px;max-height:180px;overflow-y:auto;">
        ${peerArr.length
          ? peerArr.map((p) => `
            <label style="display:flex;align-items:center;gap:8px;padding:7px 10px;border-radius:10px;background:rgba(255,255,255,0.04);cursor:pointer;">
              <input type="checkbox" class="grp-member-cb" value="${esc(p.ikHex)}" checked />
              <span>${esc(p.avatar)} <b>${esc(p.name)}</b></span>
            </label>`).join('')
          : '<div style="color:var(--text-muted);font-size:12px;">Add a contact or spawn the Demo Peer to invite members (or create a solo encrypted notes room).</div>'}
      </div>
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="btn" data-close-modal>Cancel</button>
      <button id="btn-create-grp" class="btn btn-primary">🔐 Create Group</button>
    </div>
  `, (card) => {
    card.querySelector('#btn-create-grp').addEventListener('click', () => {
      const name = card.querySelector('#grp-name').value.trim() || 'Velvet Secret Room';
      const members = Array.from(card.querySelectorAll('.grp-member-cb:checked')).map((el) => el.value);
      const gid = newId('grp');
      const mySenderKey = new vl.GroupSenderKey(gid);
      const grp = {
        gid,
        name,
        members,
        mySenderKey,
        peerSenderKeys: new Map(),
        messages: [
          {
            id: newId('sys'),
            t: 'system',
            ts: Date.now(),
            body: `🔐 Created E2EE Group "${name}" · 256-bit Sender Key distributed to ${members.length} peer(s)`,
          },
        ],
        unread: 0,
      };
      state.groups.set(gid, grp);

      for (const ikHex of members) {
        const peer = state.peers.get(ikHex);
        if (peer) {
          sendPayloadToPeer(peer, {
            id: newId('gk'),
            t: 'group_key',
            ts: Date.now(),
            group: {
              gid,
              name,
              chain_key_hex: vl.toHex(mySenderKey.chainKey),
              iter: mySenderKey.iter,
            },
          });
        }
      }
      closeModal();
      selectChat(`group:${gid}`);
      toast(`👥 E2EE Group "${name}" created!`);
    });
  });
}

// Modal 6: Zero-Width Steganography & ASCII Armor Courier
function openStegoArmorModal() {
  const ctx = getActiveContext();
  const activePeer = ctx?.kind === 'peer' ? ctx.peer : null;

  openModal(`
    <div class="modal-hdr">
      <h3>🕵️ Steganography &amp; ASCII Armor Courier</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <div class="modal-tabs">
      <button class="modal-tab active" data-stab="stego">🫥 Zero-Width Stego</button>
      <button class="modal-tab" data-stab="armor">📜 ASCII Armor (Air-Gap)</button>
    </div>

    <div id="panel-stego">
      <div class="field">
        <label>Innocent Cover Text</label>
        <input id="stego-cover" type="text" value="今天记得多喝热水" />
      </div>
      <div class="field">
        <label>Secret Message ${activePeer ? `(Seals to ${esc(activePeer.name)} if checked)` : '(Raw UTF-8 or VL1S)'}</label>
        <textarea id="stego-secret" rows="2" placeholder="Tonight 23:00 at the velvet lounge..."></textarea>
        ${activePeer ? `<label style="display:flex;align-items:center;gap:6px;margin-top:6px;font-weight:500;"><input id="stego-seal-cb" type="checkbox" checked /> Seal as E2EE VL1S blob for ${esc(activePeer.name)}</label>` : ''}
      </div>
      <div style="display:flex;gap:8px;margin-bottom:12px;">
        <button id="btn-stego-hide" class="btn btn-primary btn-sm">Hide Inside Cover Text</button>
        <button id="btn-stego-reveal" class="btn btn-sm">Reveal From Pasted Text</button>
      </div>
      <div class="field">
        <label>Stego Carrier Output / Paste Carrier to Reveal</label>
        <textarea id="stego-output" rows="3" placeholder="Stego carrier appears here..."></textarea>
      </div>
    </div>

    <div id="panel-armor" class="hidden">
      <div class="field">
        <label>Create Air-Gapped ASCII Armor Block ${activePeer ? `(For ${esc(activePeer.name)})` : '(Select a peer first to seal)'}</label>
        <textarea id="armor-plain" rows="2" placeholder="Offline courier secret message..."></textarea>
      </div>
      <div style="display:flex;gap:8px;margin-bottom:12px;">
        <button id="btn-armor-seal" class="btn btn-primary btn-sm" ${activePeer ? '' : 'disabled'}>🔒 Seal to ASCII Armor</button>
        <button id="btn-armor-import" class="btn btn-sm">🔓 Import &amp; Decrypt Armor</button>
      </div>
      <div class="field">
        <label>Armored VL1S Block</label>
        <textarea id="armor-box" rows="6" style="font-family:var(--font-mono);font-size:11px;" placeholder="-----BEGIN VELVETLOCK MESSAGE-----&#10;...&#10;-----END VELVETLOCK MESSAGE-----"></textarea>
      </div>
    </div>
  `, (card) => {
    card.querySelectorAll('[data-stab]').forEach((b) => {
      b.addEventListener('click', () => {
        const t = b.getAttribute('data-stab');
        card.querySelectorAll('[data-stab]').forEach((x) => x.classList.toggle('active', x === b));
        card.querySelector('#panel-stego').classList.toggle('hidden', t !== 'stego');
        card.querySelector('#panel-armor').classList.toggle('hidden', t !== 'armor');
      });
    });

    card.querySelector('#btn-stego-hide').addEventListener('click', () => {
      const cover = card.querySelector('#stego-cover').value || '今天记得多喝热水';
      const secret = card.querySelector('#stego-secret').value;
      if (!secret) return toast('Enter a secret message');
      let bytes = vl.utf8Encode(secret);
      const sealCb = card.querySelector('#stego-seal-cb');
      if (activePeer && sealCb?.checked) {
        const session = ensurePeerSession(activePeer);
        const flags = session.hasReceivedReply ? 0 : vl.FLAG_X3DH_INIT;
        const rMsg = session.encrypt(vl.utf8Encode(JSON.stringify({ id: newId('m'), t: 'text', ts: Date.now(), body: secret })));
        bytes = vl.sealEnvelope({ senderIkPub: state.identity.ik.pub, recipientIkPub: activePeer.ikPub, flags, ratchetMsg: rMsg });
      }
      const hidden = vl.stegoHide(cover, bytes);
      card.querySelector('#stego-output').value = hidden;
      copyText(hidden, 'Stego cover text copied! Looks completely innocent.');
    });

    card.querySelector('#btn-stego-reveal').addEventListener('click', () => {
      const carrier = card.querySelector('#stego-output').value;
      try {
        const raw = vl.stegoReveal(carrier);
        if (raw.length >= 4 && vl.utf8Decode(raw.subarray(0, 4)) === 'VL1S') {
          if (handleIncomingSealedBlob(raw, { via: 'stego' })) {
            toast('🔓 Revealed & decrypted hidden VL1S message into chat!');
            closeModal();
            return;
          }
          card.querySelector('#stego-secret').value = `[Sealed VL1S blob: ${raw.length} bytes — addressed to another key]`;
        } else {
          card.querySelector('#stego-secret').value = vl.utf8Decode(raw);
          toast('🕵️ Hidden message revealed!');
        }
      } catch (err) {
        toast(`❌ ${err.message}`);
      }
    });

    card.querySelector('#btn-armor-seal')?.addEventListener('click', () => {
      if (!activePeer) return;
      const text = card.querySelector('#armor-plain').value.trim();
      if (!text) return toast('Enter text to seal');
      const session = ensurePeerSession(activePeer);
      const flags = session.hasReceivedReply ? 0 : vl.FLAG_X3DH_INIT;
      const rMsg = session.encrypt(vl.utf8Encode(JSON.stringify({ id: newId('m'), t: 'text', ts: Date.now(), body: text })));
      const sealed = vl.sealEnvelope({ senderIkPub: state.identity.ik.pub, recipientIkPub: activePeer.ikPub, flags, ratchetMsg: rMsg });
      const armored = vl.armorEncode(sealed);
      card.querySelector('#armor-box').value = armored;
      copyText(armored, 'ASCII Armored VL1S copied');
    });

    card.querySelector('#btn-armor-import').addEventListener('click', () => {
      const raw = card.querySelector('#armor-box').value;
      try {
        const blob = vl.armorDecode(raw);
        if (handleIncomingSealedBlob(blob, { via: 'armor' })) {
          toast('🔓 Imported & decrypted air-gapped ASCII Armor message!');
          closeModal();
        } else {
          toast('❌ Could not unseal — verify this block was sealed for your identity');
        }
      } catch (err) {
        toast(`❌ ${err.message}`);
      }
    });
  });
}

// Modal 7: Dead-Drop Anonymous One-Time Mailbox
function openDeadDropModal() {
  openModal(`
    <div class="modal-hdr">
      <h3>📮 Dead-Drop Anonymous Mailbox</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <p style="color:var(--text-secondary);font-size:12.5px;margin-top:0;">
      Drop an encrypted secret under a pickup passphrase. The Blind Relay sees only <code>SHA-256("VL1:DEADDROP:" || phrase)</code> and <b>burns the drop after 1 retrieval</b>.
    </p>
    <div class="field">
      <label>Secret Pickup Passphrase</label>
      <input id="dd-phrase" type="text" placeholder="e.g., midnight-velvet-orchid-42" />
    </div>
    <div class="field">
      <label>TTL Expiry</label>
      <select id="dd-ttl">
        <option value="300">5 minutes</option>
        <option value="3600" selected>1 hour</option>
        <option value="86400">24 hours</option>
      </select>
    </div>
    <div class="field">
      <label>Secret Payload (to Drop or Retrieved Output)</label>
      <textarea id="dd-secret" rows="4" placeholder="Enter secret to stash in dead-drop..."></textarea>
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button id="btn-dd-get" class="btn">🔥 Retrieve &amp; Burn</button>
      <button id="btn-dd-put" class="btn btn-primary">📮 Drop Encrypted Secret</button>
    </div>
  `, (card) => {
    const deriveDrop = (phrase) => {
      const hash = vl.sha256(vl.utf8Encode(`VL1:DEADDROP:${phrase}`));
      const key = vl.hkdfSha256(hash, vl.utf8Encode(phrase), 'VL1:DEADDROP_KEY', 32);
      return { hash, key };
    };

    card.querySelector('#btn-dd-put').addEventListener('click', () => {
      const phrase = card.querySelector('#dd-phrase').value.trim();
      const secret = card.querySelector('#dd-secret').value;
      const ttl = Number(card.querySelector('#dd-ttl').value);
      if (!phrase || !secret) return toast('Enter both pickup phrase and secret');
      const { hash, key } = deriveDrop(phrase);
      const nonce = vl.randomBytes(12);
      const ct = vl.aeadEncrypt(key, nonce, hash, vl.utf8Encode(secret));
      const blob = vl.concatBytes(nonce, ct);

      if (wsSend(vl.encodeDeadDropPut(hash, ttl, blob))) {
        card.querySelector('#dd-secret').value = '';
        toast('📮 Encrypted dead-drop stored on Blind Relay!');
      } else {
        state.localDeadDrops.set(vl.toHex(hash), blob);
        card.querySelector('#dd-secret').value = '';
        toast('📮 Relay offline — stored encrypted dead-drop in local sandbox RAM');
      }
    });

    card.querySelector('#btn-dd-get').addEventListener('click', async () => {
      const phrase = card.querySelector('#dd-phrase').value.trim();
      if (!phrase) return toast('Enter the pickup passphrase');
      const { hash, key } = deriveDrop(phrase);
      let blob = null;
      if (state.relayConnected) {
        try {
          const resp = await fetchDeadDropFromRelay(hash);
          if (resp.found) blob = resp.blob;
        } catch (err) {
          toast(`Relay fetch error: ${err.message}`);
          return;
        }
      } else {
        const hHex = vl.toHex(hash);
        if (state.localDeadDrops.has(hHex)) {
          blob = state.localDeadDrops.get(hHex);
          state.localDeadDrops.delete(hHex);
        }
      }
      if (!blob) {
        toast('💨 Dead-drop empty (already burned or expired)');
        return;
      }
      try {
        const plain = vl.aeadDecrypt(key, blob.subarray(0, 12), hash, blob.subarray(12));
        card.querySelector('#dd-secret').value = vl.utf8Decode(plain);
        toast('🔥 Dead-drop decrypted & permanently burned from relay!');
      } catch {
        toast('❌ Failed to decrypt dead-drop');
      }
    });
  });
}

// Modal 8: Relay Configuration
function openRelayConfigModal() {
  openModal(`
    <div class="modal-hdr">
      <h3>📡 Blind Relay Configuration</h3>
      <button class="btn btn-sm btn-ghost" data-close-modal>✕</button>
    </div>
    <div class="field">
      <label>WebSocket Blind Relay URL</label>
      <input id="relay-url-inp" type="text" value="${esc(state.relayUrl)}" />
    </div>
    <div class="insp-card" style="margin-bottom:12px;">
      <div class="insp-label">Live Relay Telemetry</div>
      <div class="insp-val">
        Status: ${state.relayConnected ? 'CONNECTED' : 'OFFLINE / LOCAL SANDBOX'}<br/>
        Relay Onion Key: ${state.relayPub ? shortHex(state.relayPub, 12) : 'Unavailable'}<br/>
        Active Mailboxes: ${state.relayStats.activeMailboxes} · Queued Blobs: ${state.relayStats.queuedBlobs}
      </div>
    </div>
    <div style="display:flex;gap:8px;justify-content:flex-end;">
      <button class="btn" data-close-modal>Close</button>
      <button id="btn-reconnect-relay" class="btn btn-primary">Reconnect</button>
    </div>
  `, (card) => {
    card.querySelector('#btn-reconnect-relay').addEventListener('click', () => {
      state.relayUrl = card.querySelector('#relay-url-inp').value.trim() || defaultWsUrl();
      connectRelay();
      closeModal();
    });
  });
}

// ============================================================================
// Panic Button, Duress PIN & Working Scientific Calculator Camouflage
// ============================================================================

let calcInput = '';
let calcLastResult = '0';
let lastEscTs = 0;

function activatePanicCalculator() {
  calcInput = '';
  calcLastResult = '0';
  updateCalcDisplay();
  closeModal();
  document.getElementById('calc-camouflage')?.classList.remove('hidden');
}

function exitCalculatorCamouflage() {
  document.getElementById('calc-camouflage')?.classList.add('hidden');
}

function wipeAndActivateDuressDecoy() {
  // Zeroize all real cryptographic keys & ratchet states in RAM!
  if (state.identity) {
    vl.zeroize(state.identity.ik.priv);
    vl.zeroize(state.identity.spk.priv);
  }
  for (const p of state.peers.values()) {
    if (p.session) p.session.zeroize();
    if (p.psk) vl.zeroize(p.psk);
  }
  state.peers.clear();
  state.groups.clear();
  state.localDeadDrops.clear();
  toggleChaff(false);
  if (state.ws) { try { state.ws.close(); } catch {} state.ws = null; }

  state.duressMode = true;
  state.alias = 'Alex';
  createFreshIdentity();

  const mom = getOrCreatePeer({ ikPub: vl.generateKeyPair().pub, name: 'Mom 🌷', avatar: '🌷' });
  mom.messages = [
    { id: 'd1', t: 'text', ts: Date.now() - 3600000, fromMe: false, senderName: 'Mom 🌷', body: 'Don’t forget to pick up milk and eggs on your way home! 🥛🥚' },
    { id: 'd2', t: 'text', ts: Date.now() - 3500000, fromMe: true, senderName: 'Alex', body: 'Got it Mom, grabbing organic milk right now.' },
  ];
  const lunch = getOrCreatePeer({ ikPub: vl.generateKeyPair().pub, name: 'Office Lunch 🥗', avatar: '🥗' });
  lunch.messages = [
    { id: 'd3', t: 'text', ts: Date.now() - 1800000, fromMe: false, senderName: 'Office Lunch 🥗', body: 'Ramen or salad bar today at 12:30?' },
  ];

  setRelayBadge('online', 'CONNECTED');
  selectChat(`peer:${mom.ikHex}`);
  exitCalculatorCamouflage();
}

function updateCalcDisplay() {
  const exprEl = document.getElementById('calc-expr');
  const resEl = document.getElementById('calc-result');
  if (exprEl) exprEl.textContent = calcInput || '\u00a0';
  if (resEl) resEl.textContent = calcInput || calcLastResult;
}

// Safe recursive-descent math expression evaluator (no eval/Function!)
function evalMathExpression(raw) {
  const s = raw.replace(/\s+/g, '');
  let pos = 0;

  function parseExpr() {
    let val = parseTerm();
    while (pos < s.length && (s[pos] === '+' || s[pos] === '-')) {
      const op = s[pos++];
      const rhs = parseTerm();
      val = op === '+' ? val + rhs : val - rhs;
    }
    return val;
  }

  function parseTerm() {
    let val = parseFactor();
    while (pos < s.length) {
      if (s[pos] === '*' || s[pos] === '/') {
        const op = s[pos++];
        const rhs = parseFactor();
        val = op === '*' ? val * rhs : val / rhs;
      } else if (s[pos] === '(' || s[pos] === 'π' || s[pos] === 'e' || /^[a-z]/.test(s[pos])) {
        val *= parseFactor();
      } else {
        break;
      }
    }
    return val;
  }

  function parseFactor() {
    if (s[pos] === '+') { pos++; return parseFactor(); }
    if (s[pos] === '-') { pos++; return -parseFactor(); }
    if (s[pos] === '(') {
      pos++;
      const v = parseExpr();
      if (s[pos] === ')') pos++;
      return v;
    }
    // Scientific functions
    for (const fn of ['sin', 'cos', 'tan', 'sqrt', 'ln']) {
      if (s.startsWith(fn, pos)) {
        pos += fn.length;
        const arg = parseFactor();
        if (fn === 'sin') return Math.sin((arg * Math.PI) / 180);
        if (fn === 'cos') return Math.cos((arg * Math.PI) / 180);
        if (fn === 'tan') return Math.tan((arg * Math.PI) / 180);
        if (fn === 'sqrt') return Math.sqrt(arg);
        if (fn === 'ln') return Math.log(arg);
      }
    }
    if (s.startsWith('π', pos)) { pos++; return Math.PI; }
    if (s[pos] === 'e') { pos++; return Math.E; }

    const start = pos;
    while (pos < s.length && /[0-9.]/.test(s[pos])) pos++;
    if (pos === start) throw new Error('Syntax error');
    let num = parseFloat(s.slice(start, pos));
    if (s[pos] === '%') { pos++; num /= 100; }
    return num;
  }

  const out = parseExpr();
  if (!Number.isFinite(out)) throw new Error('Math Error');
  return Number(out.toPrecision(10));
}

function handleCalcKey(k) {
  if (k === 'C') {
    calcInput = '';
    calcLastResult = '0';
  } else if (k === 'BS') {
    calcInput = calcInput.slice(0, -1);
  } else if (k === '=') {
    const trimmed = calcInput.trim();
    if (trimmed === state.unlockPin) {
      calcInput = '';
      exitCalculatorCamouflage();
      return;
    }
    if (trimmed === state.duressPin) {
      calcInput = '';
      wipeAndActivateDuressDecoy();
      return;
    }
    try {
      const res = evalMathExpression(trimmed || calcLastResult);
      calcLastResult = String(res);
      calcInput = '';
    } catch {
      calcLastResult = 'Error';
      calcInput = '';
    }
  } else if (['sin', 'cos', 'tan', 'sqrt', 'ln'].includes(k)) {
    calcInput += `${k}(`;
  } else if (k === 'sq') {
    const base = calcInput || calcLastResult;
    try {
      const v = evalMathExpression(base);
      calcLastResult = String(Number((v * v).toPrecision(10)));
      calcInput = '';
    } catch {
      calcLastResult = 'Error';
    }
  } else if (k === 'pi') {
    calcInput += 'π';
  } else if (k === 'pct') {
    calcInput += '%';
  } else {
    calcInput += k;
  }
  updateCalcDisplay();
}

// ============================================================================
// Wire Up All Event Listeners & Bootstrap
// ============================================================================

function bindEvents() {
  // Mobile sidebar drawer toggle
  document.getElementById('btn-mobile-menu')?.addEventListener('click', () => {
    document.getElementById('sidebar')?.classList.toggle('open');
  });

  // Identity actions
  document.getElementById('btn-edit-alias')?.addEventListener('click', () => {
    openModal(`
      <div class="modal-hdr"><h3>✏️ Set Display Alias</h3><button class="btn btn-sm btn-ghost" data-close-modal>✕</button></div>
      <div class="field"><label>Your Alias (shared only inside E2EE invites)</label><input id="alias-inp" value="${esc(state.alias)}" maxlength="24"/></div>
      <div style="display:flex;justify-content:flex-end;gap:8px;"><button class="btn" data-close-modal>Cancel</button><button id="btn-save-alias" class="btn btn-primary">Save</button></div>
    `, (card) => {
      card.querySelector('#btn-save-alias').addEventListener('click', () => {
        state.alias = card.querySelector('#alias-inp').value.trim() || 'Velvet Agent';
        renderIdentity();
        closeModal();
      });
    });
  });

  const doCopyInvite = () => copyText(makeInviteCode(), 'VL1 Invite Code copied! Paste in another tab to chat live.');
  document.getElementById('btn-copy-invite')?.addEventListener('click', doCopyInvite);
  document.getElementById('btn-empty-copy')?.addEventListener('click', doCopyInvite);

  document.getElementById('btn-add-peer')?.addEventListener('click', openAddPeerModal);
  document.getElementById('btn-empty-add')?.addEventListener('click', openAddPeerModal);
  document.getElementById('btn-spawn-demo')?.addEventListener('click', spawnDemoPeer);
  document.getElementById('btn-empty-demo')?.addEventListener('click', spawnDemoPeer);
  document.getElementById('btn-new-group')?.addEventListener('click', openNewGroupModal);

  // Privacy toggles
  document.getElementById('toggle-onion')?.addEventListener('change', (e) => {
    state.onionEnabled = e.target.checked;
    document.getElementById('onion-header-badge')?.classList.toggle('hidden', !state.onionEnabled);
    if (state.onionEnabled && state.relayConnected && !state.relayPub) {
      wsSend(vl.encodeRelayInfoReq());
    }
    renderChatHeaderAndInspector();
    toast(state.onionEnabled ? '🧅 Multi-Hop Onion Routing (VL1O) ENABLED' : 'Onion Routing disabled');
  });

  document.getElementById('toggle-chaff')?.addEventListener('change', (e) => {
    toggleChaff(e.target.checked);
    toast(e.target.checked ? '🫧 Cover Traffic (VL1S Chaff) emitting every 4s' : 'Cover Traffic paused');
  });

  // Modals
  document.getElementById('btn-open-vault')?.addEventListener('click', openVaultModal);
  document.getElementById('btn-open-sas')?.addEventListener('click', openSafetyNumberModal);
  document.getElementById('btn-open-stego')?.addEventListener('click', openStegoArmorModal);
  document.getElementById('btn-open-deaddrop')?.addEventListener('click', openDeadDropModal);
  document.getElementById('btn-open-studio')?.addEventListener('click', openStickerStudioModal);
  document.getElementById('btn-open-studio-side')?.addEventListener('click', openStickerStudioModal);
  document.getElementById('btn-relay-settings')?.addEventListener('click', openRelayConfigModal);

  // Close modal on backdrop click
  document.getElementById('modal-backdrop')?.addEventListener('click', (e) => {
    if (e.target.id === 'modal-backdrop') closeModal();
  });

  // Double Ratchet Inspector & PQ-PSK
  document.getElementById('btn-toggle-inspector')?.addEventListener('click', () => {
    state.inspectorOpen = !state.inspectorOpen;
    document.getElementById('btn-toggle-inspector')?.classList.toggle('active', state.inspectorOpen);
    renderChatHeaderAndInspector();
  });

  document.getElementById('btn-apply-psk')?.addEventListener('click', () => {
    const ctx = getActiveContext();
    if (!ctx || ctx.kind !== 'peer') return;
    const raw = document.getElementById('insp-psk-input')?.value || '';
    ctx.peer.psk = derivePsk(raw);
    ctx.peer.pskLabel = raw.trim();
    // Reset ratchet so next turn re-keys with X3DH + PQ-PSK
    ctx.peer.session = null;
    if (ctx.peer.demoPeerState) ctx.peer.demoPeerState.session = null;
    renderChatHeaderAndInspector();
    toast(ctx.peer.psk ? '⚛️ Post-Quantum Hybrid PSK active — next message re-keys X3DH!' : 'PQ-PSK cleared');
  });

  // Peer list selection
  document.getElementById('peer-list')?.addEventListener('click', (e) => {
    const item = e.target.closest('[data-chat-key]');
    if (item) selectChat(item.getAttribute('data-chat-key'));
  });

  // Message feed delegated events (react, reply, edit, recall, play voice)
  document.getElementById('message-feed')?.addEventListener('click', (e) => {
    const reactBtn = e.target.closest('[data-react-msg]');
    if (reactBtn) {
      sendReaction(reactBtn.getAttribute('data-react-msg'), reactBtn.getAttribute('data-react-em'));
      return;
    }
    const replyBtn = e.target.closest('[data-reply-msg]');
    if (replyBtn) {
      const id = replyBtn.getAttribute('data-reply-msg');
      const ctx = getActiveContext();
      const list = ctx?.kind === 'peer' ? ctx.peer.messages : ctx?.group?.messages || [];
      const m = list.find((x) => x.id === id);
      if (m) {
        state.replyToMsgId = id;
        state.editingMsgId = null;
        document.getElementById('reply-banner-text').textContent = `↩️ Replying to ${m.senderName || ''}: ${(m.body || 'Sticker/Voice').slice(0, 40)}`;
        document.getElementById('reply-banner').classList.remove('hidden');
        document.getElementById('msg-input')?.focus();
      }
      return;
    }
    const editBtn = e.target.closest('[data-edit-msg]');
    if (editBtn) {
      const id = editBtn.getAttribute('data-edit-msg');
      const ctx = getActiveContext();
      const list = ctx?.kind === 'peer' ? ctx.peer.messages : ctx?.group?.messages || [];
      const m = list.find((x) => x.id === id);
      if (m) {
        state.editingMsgId = id;
        state.replyToMsgId = null;
        document.getElementById('reply-banner-text').textContent = `✏️ Editing message...`;
        document.getElementById('reply-banner').classList.remove('hidden');
        const inp = document.getElementById('msg-input');
        inp.value = m.body || '';
        inp.focus();
      }
      return;
    }
    const recallBtn = e.target.closest('[data-recall-msg]');
    if (recallBtn) {
      recallMessage(recallBtn.getAttribute('data-recall-msg'));
      return;
    }
    const playBtn = e.target.closest('[data-play-voice]');
    if (playBtn) {
      const id = playBtn.getAttribute('data-play-voice');
      const ctx = getActiveContext();
      const list = ctx?.kind === 'peer' ? ctx.peer.messages : ctx?.group?.messages || [];
      const m = list.find((x) => x.id === id);
      if (m && m.voice) playEncryptedVoice(m.voice, playBtn.closest('.voice-player'));
    }
  });

  // Composer controls
  document.getElementById('btn-cancel-reply')?.addEventListener('click', clearReplyOrEdit);
  document.getElementById('btn-view-once')?.addEventListener('click', (e) => {
    state.viewOnceActive = !state.viewOnceActive;
    e.currentTarget.classList.toggle('active', state.viewOnceActive);
    toast(state.viewOnceActive ? '👁️ View-Once armed — next message blurs & destroys on release' : 'View-Once disarmed');
  });
  document.getElementById('burn-select')?.addEventListener('change', (e) => {
    state.burnSeconds = Number(e.target.value);
  });
  document.getElementById('btn-voice-rec')?.addEventListener('click', toggleVoiceRecording);
  document.getElementById('btn-voice-synth')?.addEventListener('click', () => {
    encryptAndSendVoice(generateVelvetChimeWav(1.6));
  });

  // Sticker Drawer
  document.getElementById('btn-sticker-toggle')?.addEventListener('click', () => {
    state.stickerDrawerOpen = !state.stickerDrawerOpen;
    document.getElementById('sticker-drawer')?.classList.toggle('hidden', !state.stickerDrawerOpen);
    if (state.stickerDrawerOpen) renderStickerGrid();
  });

  document.querySelectorAll('.sticker-tab').forEach((tab) => {
    tab.addEventListener('click', () => {
      state.activeStickerTab = tab.getAttribute('data-pack');
      renderStickerGrid();
    });
  });

  document.getElementById('sticker-grid')?.addEventListener('click', (e) => {
    const stBtn = e.target.closest('[data-send-sticker]');
    if (stBtn) {
      const id = stBtn.getAttribute('data-send-sticker');
      const meta = STICKER_MAP.get(id);
      sendChatPayload({ t: 'sticker', sticker: { id, pack: meta?.pack || 'cute' } });
      state.stickerDrawerOpen = false;
      document.getElementById('sticker-drawer')?.classList.add('hidden');
      return;
    }
    const csBtn = e.target.closest('[data-send-custom]');
    if (csBtn) {
      const idx = Number(csBtn.getAttribute('data-send-custom'));
      const cs = state.customStickers[idx];
      if (cs) {
        sendChatPayload({ t: 'custom_sticker', sticker: { ...cs } });
        state.stickerDrawerOpen = false;
        document.getElementById('sticker-drawer')?.classList.add('hidden');
      }
    }
  });

  // Send button & Enter shortcut
  const sendCurrentText = () => {
    const inp = document.getElementById('msg-input');
    const body = inp.value.trim();
    if (!body) return;
    inp.value = '';
    sendChatPayload({ t: 'text', body });
  };
  document.getElementById('btn-send')?.addEventListener('click', sendCurrentText);
  document.getElementById('msg-input')?.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault();
      sendCurrentText();
    }
  });

  // Panic Button & Double-Esc Boss Key + Calculator Keypad
  document.getElementById('btn-panic')?.addEventListener('click', activatePanicCalculator);
  document.getElementById('calc-grid')?.addEventListener('click', (e) => {
    const btn = e.target.closest('[data-k]');
    if (btn) handleCalcKey(btn.getAttribute('data-k'));
  });

  window.addEventListener('keydown', (e) => {
    const calcVisible = !document.getElementById('calc-camouflage')?.classList.contains('hidden');
    if (calcVisible) {
      if (/^[0-9.+\-*/()]$/.test(e.key)) { e.preventDefault(); handleCalcKey(e.key); }
      else if (e.key === 'Enter' || e.key === '=') { e.preventDefault(); handleCalcKey('='); }
      else if (e.key === 'Backspace') { e.preventDefault(); handleCalcKey('BS'); }
      else if (e.key === 'Escape') { e.preventDefault(); handleCalcKey('C'); }
      return;
    }
    if (e.key === 'Escape') {
      const now = Date.now();
      if (now - lastEscTs < 550) {
        activatePanicCalculator();
        lastEscTs = 0;
      } else {
        lastEscTs = now;
        closeModal();
        if (state.stickerDrawerOpen) {
          state.stickerDrawerOpen = false;
          document.getElementById('sticker-drawer')?.classList.add('hidden');
        }
      }
    }
  });
}

function init() {
  createFreshIdentity();
  bindEvents();
  renderAll();
  startBurnTicker();
  connectRelay();

  if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
    navigator.serviceWorker.register('./sw.js').catch(() => {});
  }
}

init();
