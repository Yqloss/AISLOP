// VelvetLock Protocol v1 (VL1) — Pure-JS Zero-Dependency Cryptographic Engine
// Runs identically in modern browsers (even over insecure HTTP/LAN) and Node.js ES modules.

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder();

// ============================================================================
// Byte, Hex, Base64, BigInt & Constant-Time Utilities
// ============================================================================

export function utf8Encode(str) {
  if (str instanceof Uint8Array) return str;
  return TEXT_ENCODER.encode(String(str));
}

export function utf8Decode(bytes) {
  return TEXT_DECODER.decode(bytes);
}

export function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function fromHex(hex) {
  const clean = hex.trim().replace(/^0x/i, '');
  if (clean.length % 2 !== 0) throw new Error('Invalid hex length');
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const v = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(v)) throw new Error('Invalid hex character');
    out[i] = v;
  }
  return out;
}

export function concatBytes(...arrays) {
  let total = 0;
  for (const a of arrays) total += a.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const a of arrays) {
    out.set(a, off);
    off += a.length;
  }
  return out;
}

export function ctEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}

export const bytesEqual = ctEqual;

export function compareBytes(a, b) {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return a.length - b.length;
}

export function zeroize(bytes) {
  if (bytes && typeof bytes.fill === 'function') bytes.fill(0);
}

export function u32be(n) {
  const b = new Uint8Array(4);
  const v = n >>> 0;
  b[0] = (v >>> 24) & 0xff;
  b[1] = (v >>> 16) & 0xff;
  b[2] = (v >>> 8) & 0xff;
  b[3] = v & 0xff;
  return b;
}

export function readU32be(buf, off = 0) {
  return (
    ((buf[off] << 24) |
      (buf[off + 1] << 16) |
      (buf[off + 2] << 8) |
      buf[off + 3]) >>> 0
  );
}

export function u64be(n) {
  const v = typeof n === 'bigint' ? n : BigInt(n);
  const b = new Uint8Array(8);
  let tmp = v;
  for (let i = 7; i >= 0; i--) {
    b[i] = Number(tmp & 0xffn);
    tmp >>= 8n;
  }
  return b;
}

export function readU64be(buf, off = 0) {
  let v = 0n;
  for (let i = 0; i < 8; i++) {
    v = (v << 8n) | BigInt(buf[off + i]);
  }
  return v;
}

export function randomBytes(len) {
  const out = new Uint8Array(len);
  const g = globalThis.crypto;
  if (!g || typeof g.getRandomValues !== 'function') {
    throw new Error('CSPRNG globalThis.crypto.getRandomValues unavailable');
  }
  // getRandomValues is capped at 65536 bytes per call in browsers
  for (let off = 0; off < len; off += 65536) {
    g.getRandomValues(out.subarray(off, Math.min(off + 65536, len)));
  }
  return out;
}

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i++) B64_LOOKUP[B64_CHARS.charCodeAt(i)] = i;

export function base64Encode(bytes) {
  let out = '';
  const n = bytes.length;
  for (let i = 0; i < n; i += 3) {
    const b0 = bytes[i];
    const b1 = i + 1 < n ? bytes[i + 1] : 0;
    const b2 = i + 2 < n ? bytes[i + 2] : 0;
    const trip = (b0 << 16) | (b1 << 8) | b2;
    out += B64_CHARS[(trip >>> 18) & 63];
    out += B64_CHARS[(trip >>> 12) & 63];
    out += i + 1 < n ? B64_CHARS[(trip >>> 6) & 63] : '=';
    out += i + 2 < n ? B64_CHARS[trip & 63] : '=';
  }
  return out;
}

export function base64Decode(str) {
  const clean = str.replace(/\s+/g, '');
  if (clean.length === 0) return new Uint8Array(0);
  if (clean.length % 4 !== 0) throw new Error('Invalid base64 length');
  let pad = 0;
  if (clean.endsWith('==')) pad = 2;
  else if (clean.endsWith('=')) pad = 1;
  const outLen = (clean.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let j = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const v0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const v1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    const v2 = c2 === 61 ? 0 : (c2 < 128 ? B64_LOOKUP[c2] : -1);
    const v3 = c3 === 61 ? 0 : (c3 < 128 ? B64_LOOKUP[c3] : -1);
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) throw new Error('Invalid base64 character');
    const trip = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
    if (j < outLen) out[j++] = (trip >>> 16) & 0xff;
    if (j < outLen) out[j++] = (trip >>> 8) & 0xff;
    if (j < outLen) out[j++] = trip & 0xff;
  }
  return out;
}

// ============================================================================
// 1. FIPS 180-4 SHA-256 (Pure Synchronous JS)
// ============================================================================

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

const SHA256_IV = new Uint32Array([
  0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
]);

const SHA_W = new Uint32Array(64);

function sha256Compress(state, block, off) {
  for (let i = 0; i < 16; i++) {
    const j = off + i * 4;
    SHA_W[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
  }
  for (let i = 16; i < 64; i++) {
    const w15 = SHA_W[i - 15];
    const w2 = SHA_W[i - 2];
    const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
    const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
    SHA_W[i] = (SHA_W[i - 16] + s0 + SHA_W[i - 7] + s1) >>> 0;
  }

  let a = state[0], b = state[1], c = state[2], d = state[3];
  let e = state[4], f = state[5], g = state[6], h = state[7];

  for (let i = 0; i < 64; i++) {
    const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
    const ch = (e & f) ^ (~e & g);
    const temp1 = (h + S1 + ch + SHA256_K[i] + SHA_W[i]) >>> 0;
    const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
    const maj = (a & b) ^ (a & c) ^ (b & c);
    const temp2 = (S0 + maj) >>> 0;

    h = g;
    g = f;
    f = e;
    e = (d + temp1) >>> 0;
    d = c;
    c = b;
    b = a;
    a = (temp1 + temp2) >>> 0;
  }

  state[0] = (state[0] + a) >>> 0;
  state[1] = (state[1] + b) >>> 0;
  state[2] = (state[2] + c) >>> 0;
  state[3] = (state[3] + d) >>> 0;
  state[4] = (state[4] + e) >>> 0;
  state[5] = (state[5] + f) >>> 0;
  state[6] = (state[6] + g) >>> 0;
  state[7] = (state[7] + h) >>> 0;
}

class Sha256 {
  constructor() {
    this.state = new Uint32Array(SHA256_IV);
    this.buf = new Uint8Array(64);
    this.bufLen = 0;
    this.totalLen = 0;
  }

  clone() {
    const c = new Sha256();
    c.state.set(this.state);
    c.buf.set(this.buf);
    c.bufLen = this.bufLen;
    c.totalLen = this.totalLen;
    return c;
  }

  update(data) {
    const bytes = data instanceof Uint8Array ? data : utf8Encode(data);
    let off = 0;
    let rem = bytes.length;
    this.totalLen += rem;

    if (this.bufLen > 0) {
      const take = Math.min(64 - this.bufLen, rem);
      this.buf.set(bytes.subarray(0, take), this.bufLen);
      this.bufLen += take;
      off += take;
      rem -= take;
      if (this.bufLen === 64) {
        sha256Compress(this.state, this.buf, 0);
        this.bufLen = 0;
      }
    }

    while (rem >= 64) {
      sha256Compress(this.state, bytes, off);
      off += 64;
      rem -= 64;
    }

    if (rem > 0) {
      this.buf.set(bytes.subarray(off, off + rem), 0);
      this.bufLen = rem;
    }
    return this;
  }

  digest() {
    const pad = new Uint8Array(128);
    pad.set(this.buf.subarray(0, this.bufLen), 0);
    pad[this.bufLen] = 0x80;
    const totalBlocksLen = this.bufLen < 56 ? 64 : 128;
    const bitLenHi = Math.floor(this.totalLen / 0x20000000) >>> 0;
    const bitLenLo = (this.totalLen << 3) >>> 0;
    pad[totalBlocksLen - 8] = (bitLenHi >>> 24) & 0xff;
    pad[totalBlocksLen - 7] = (bitLenHi >>> 16) & 0xff;
    pad[totalBlocksLen - 6] = (bitLenHi >>> 8) & 0xff;
    pad[totalBlocksLen - 5] = bitLenHi & 0xff;
    pad[totalBlocksLen - 4] = (bitLenLo >>> 24) & 0xff;
    pad[totalBlocksLen - 3] = (bitLenLo >>> 16) & 0xff;
    pad[totalBlocksLen - 2] = (bitLenLo >>> 8) & 0xff;
    pad[totalBlocksLen - 1] = bitLenLo & 0xff;

    const st = new Uint32Array(this.state);
    sha256Compress(st, pad, 0);
    if (totalBlocksLen === 128) sha256Compress(st, pad, 64);

    const out = new Uint8Array(32);
    for (let i = 0; i < 8; i++) {
      const v = st[i];
      out[i * 4] = (v >>> 24) & 0xff;
      out[i * 4 + 1] = (v >>> 16) & 0xff;
      out[i * 4 + 2] = (v >>> 8) & 0xff;
      out[i * 4 + 3] = v & 0xff;
    }
    return out;
  }
}

export function sha256(data) {
  return new Sha256().update(data).digest();
}

// ============================================================================
// 2. RFC 2104 HMAC-SHA256, RFC 5869 HKDF-SHA256, RFC 2898 PBKDF2-HMAC-SHA256
// ============================================================================

function makeHmacStates(keyBytes) {
  let k = keyBytes instanceof Uint8Array ? keyBytes : utf8Encode(keyBytes);
  if (k.length > 64) k = sha256(k);
  const ipad = new Uint8Array(64);
  const opad = new Uint8Array(64);
  ipad.fill(0x36);
  opad.fill(0x5c);
  for (let i = 0; i < k.length; i++) {
    ipad[i] ^= k[i];
    opad[i] ^= k[i];
  }
  const inner = new Sha256().update(ipad);
  const outer = new Sha256().update(opad);
  return { inner, outer };
}

export function hmacSha256(key, data) {
  const { inner, outer } = makeHmacStates(key);
  const innerDigest = inner.update(data).digest();
  return outer.update(innerDigest).digest();
}

export function hkdfExtract(salt, ikm) {
  const s = salt && salt.length > 0 ? salt : new Uint8Array(32);
  return hmacSha256(s, ikm);
}

export function hkdfExpand(prk, info, len) {
  const infoBytes = info ? (info instanceof Uint8Array ? info : utf8Encode(info)) : new Uint8Array(0);
  const n = Math.ceil(len / 32);
  if (n > 255) throw new Error('HKDF length too large');
  const out = new Uint8Array(len);
  let prev = new Uint8Array(0);
  let off = 0;
  for (let i = 1; i <= n; i++) {
    const input = new Uint8Array(prev.length + infoBytes.length + 1);
    input.set(prev, 0);
    input.set(infoBytes, prev.length);
    input[input.length - 1] = i;
    prev = hmacSha256(prk, input);
    const take = Math.min(32, len - off);
    out.set(prev.subarray(0, take), off);
    off += take;
  }
  return out;
}

export function hkdfSha256(salt, ikm, info, len) {
  const prk = hkdfExtract(salt, ikm);
  return hkdfExpand(prk, info, len);
}

export function pbkdf2Sha256(password, salt, iterations, dkLen = 32) {
  if (iterations < 1) throw new Error('PBKDF2 iterations must be >= 1');
  const saltBytes = salt instanceof Uint8Array ? salt : utf8Encode(salt);
  const { inner, outer } = makeHmacStates(password);
  const hmacFast = (msg) => outer.clone().update(inner.clone().update(msg).digest()).digest();

  const blocks = Math.ceil(dkLen / 32);
  const dk = new Uint8Array(dkLen);
  const saltAndIdx = new Uint8Array(saltBytes.length + 4);
  saltAndIdx.set(saltBytes, 0);

  let off = 0;
  for (let b = 1; b <= blocks; b++) {
    saltAndIdx[saltBytes.length] = (b >>> 24) & 0xff;
    saltAndIdx[saltBytes.length + 1] = (b >>> 16) & 0xff;
    saltAndIdx[saltBytes.length + 2] = (b >>> 8) & 0xff;
    saltAndIdx[saltBytes.length + 3] = b & 0xff;

    let u = hmacFast(saltAndIdx);
    const t = new Uint8Array(u);
    for (let i = 1; i < iterations; i++) {
      u = hmacFast(u);
      for (let j = 0; j < 32; j++) t[j] ^= u[j];
    }
    const take = Math.min(32, dkLen - off);
    dk.set(t.subarray(0, take), off);
    off += take;
  }
  return dk;
}

// ============================================================================
// 3. RFC 7748 X25519 (BigInt Montgomery Ladder mod 2^255 - 19)
// ============================================================================

const P25519 = (1n << 255n) - 19n;
const A24 = 121665n;
const X25519_BASEPOINT = new Uint8Array(32);
X25519_BASEPOINT[0] = 9;

function modP(a) {
  const r = a % P25519;
  return r >= 0n ? r : r + P25519;
}

function modPow(base, exp, mod) {
  let result = 1n;
  let b = base % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

function leBytesToBigInt(bytes) {
  let out = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) {
    out = (out << 8n) | BigInt(bytes[i]);
  }
  return out;
}

function bigIntToLeBytes(val, len) {
  const out = new Uint8Array(len);
  let v = val;
  for (let i = 0; i < len; i++) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}

function clampScalar(priv32) {
  if (priv32.length !== 32) throw new Error('X25519 private key must be 32 bytes');
  const k = new Uint8Array(priv32);
  k[0] &= 248;
  k[31] &= 127;
  k[31] |= 64;
  return leBytesToBigInt(k);
}

function decodeUCoordinate(pub32) {
  if (pub32.length !== 32) throw new Error('X25519 public key must be 32 bytes');
  const u = new Uint8Array(pub32);
  u[31] &= 127;
  return leBytesToBigInt(u) % P25519;
}

export function x25519(priv32, pub32) {
  const k = clampScalar(priv32);
  const x1 = decodeUCoordinate(pub32);

  let x2 = 1n;
  let z2 = 0n;
  let x3 = x1;
  let z3 = 1n;
  let swap = 0n;

  for (let t = 254n; t >= 0n; t--) {
    const kt = (k >> t) & 1n;
    swap ^= kt;
    if (swap) {
      [x2, x3] = [x3, x2];
      [z2, z3] = [z3, z2];
    }
    swap = kt;

    const A = modP(x2 + z2);
    const AA = (A * A) % P25519;
    const B = modP(x2 - z2);
    const BB = (B * B) % P25519;
    const E = modP(AA - BB);
    const C = modP(x3 + z3);
    const D = modP(x3 - z3);
    const DA = (D * A) % P25519;
    const CB = (C * B) % P25519;

    const s1 = modP(DA + CB);
    const s2 = modP(DA - CB);
    x3 = (s1 * s1) % P25519;
    z3 = (x1 * ((s2 * s2) % P25519)) % P25519;
    x2 = (AA * BB) % P25519;
    z2 = (E * modP(AA + ((A24 * E) % P25519))) % P25519;
  }

  if (swap) {
    [x2, x3] = [x3, x2];
    [z2, z3] = [z3, z2];
  }

  const outVal = (x2 * modPow(z2, P25519 - 2n, P25519)) % P25519;
  const out = bigIntToLeBytes(outVal, 32);

  // RFC 7748 / VL1 mandate: reject all-zero shared secret
  let acc = 0;
  for (let i = 0; i < 32; i++) acc |= out[i];
  if (acc === 0) throw new Error('X25519 produced all-zero shared secret');
  return out;
}

export function x25519PublicKey(priv32) {
  return x25519(priv32, X25519_BASEPOINT);
}

export function generateKeyPair() {
  const priv = randomBytes(32);
  const pub = x25519PublicKey(priv);
  return { priv, pub };
}

// ============================================================================
// 4. RFC 8439 ChaCha20-Poly1305 IETF AEAD
// ============================================================================

const CHACHA_CONST = new Uint32Array([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);

function readU32le(buf, off) {
  return (
    (buf[off] |
      (buf[off + 1] << 8) |
      (buf[off + 2] << 16) |
      (buf[off + 3] << 24)) >>> 0
  );
}

function rotl32(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function quarterRound(s, a, b, c, d) {
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 16);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 12);
  s[a] = (s[a] + s[b]) >>> 0; s[d] = rotl32(s[d] ^ s[a], 8);
  s[c] = (s[c] + s[d]) >>> 0; s[b] = rotl32(s[b] ^ s[c], 7);
}

export function chacha20Block(key32, counter, nonce12) {
  const state = new Uint32Array(16);
  state[0] = CHACHA_CONST[0];
  state[1] = CHACHA_CONST[1];
  state[2] = CHACHA_CONST[2];
  state[3] = CHACHA_CONST[3];
  for (let i = 0; i < 8; i++) state[4 + i] = readU32le(key32, i * 4);
  state[12] = counter >>> 0;
  state[13] = readU32le(nonce12, 0);
  state[14] = readU32le(nonce12, 4);
  state[15] = readU32le(nonce12, 8);

  const w = new Uint32Array(state);
  for (let i = 0; i < 10; i++) {
    quarterRound(w, 0, 4, 8, 12);
    quarterRound(w, 1, 5, 9, 13);
    quarterRound(w, 2, 6, 10, 14);
    quarterRound(w, 3, 7, 11, 15);
    quarterRound(w, 0, 5, 10, 15);
    quarterRound(w, 1, 6, 11, 12);
    quarterRound(w, 2, 7, 8, 13);
    quarterRound(w, 3, 4, 9, 14);
  }

  const out = new Uint8Array(64);
  for (let i = 0; i < 16; i++) {
    const v = (w[i] + state[i]) >>> 0;
    out[i * 4] = v & 0xff;
    out[i * 4 + 1] = (v >>> 8) & 0xff;
    out[i * 4 + 2] = (v >>> 16) & 0xff;
    out[i * 4 + 3] = (v >>> 24) & 0xff;
  }
  return out;
}

export function chacha20Xor(key32, counter, nonce12, data) {
  const out = new Uint8Array(data.length);
  let ctr = counter >>> 0;
  for (let off = 0; off < data.length; off += 64) {
    const block = chacha20Block(key32, ctr, nonce12);
    ctr = (ctr + 1) >>> 0;
    const end = Math.min(64, data.length - off);
    for (let i = 0; i < end; i++) {
      out[off + i] = data[off + i] ^ block[i];
    }
  }
  return out;
}

const P1305 = (1n << 130n) - 5n;
const POLY_R_MASK = 0x0ffffffc0ffffffc0ffffffc0fffffffn;
const MASK_128 = (1n << 128n) - 1n;

export function poly1305Mac(otk32, msg) {
  const r = leBytesToBigInt(otk32.subarray(0, 16)) & POLY_R_MASK;
  const s = leBytesToBigInt(otk32.subarray(16, 32));
  let acc = 0n;
  for (let off = 0; off < msg.length; off += 16) {
    const chunk = msg.subarray(off, Math.min(off + 16, msg.length));
    const n = leBytesToBigInt(chunk) + (1n << BigInt(8 * chunk.length));
    acc = ((acc + n) * r) % P1305;
  }
  const tagVal = (acc + s) & MASK_128;
  return bigIntToLeBytes(tagVal, 16);
}

function buildPoly1305Input(aad, ct) {
  const aadPad = (16 - (aad.length % 16)) % 16;
  const ctPad = (16 - (ct.length % 16)) % 16;
  const buf = new Uint8Array(aad.length + aadPad + ct.length + ctPad + 16);
  let off = 0;
  buf.set(aad, off);
  off += aad.length + aadPad;
  buf.set(ct, off);
  off += ct.length + ctPad;
  buf.set(bigIntToLeBytes(BigInt(aad.length), 8), off);
  buf.set(bigIntToLeBytes(BigInt(ct.length), 8), off + 8);
  return buf;
}

export function aeadEncrypt(key32, nonce12, aad, plaintext) {
  if (key32.length !== 32) throw new Error('AEAD key must be 32 bytes');
  if (nonce12.length !== 12) throw new Error('AEAD nonce must be 12 bytes');
  const aadBytes = aad ? (aad instanceof Uint8Array ? aad : utf8Encode(aad)) : new Uint8Array(0);
  const ptBytes = plaintext instanceof Uint8Array ? plaintext : utf8Encode(plaintext);

  const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const ct = chacha20Xor(key32, 1, nonce12, ptBytes);
  const tag = poly1305Mac(otk, buildPoly1305Input(aadBytes, ct));
  return concatBytes(ct, tag);
}

export function aeadDecrypt(key32, nonce12, aad, ctWithTag) {
  if (key32.length !== 32) throw new Error('AEAD key must be 32 bytes');
  if (nonce12.length !== 12) throw new Error('AEAD nonce must be 12 bytes');
  if (ctWithTag.length < 16) throw new Error('AEAD ciphertext too short');
  const aadBytes = aad ? (aad instanceof Uint8Array ? aad : utf8Encode(aad)) : new Uint8Array(0);

  const ct = ctWithTag.subarray(0, ctWithTag.length - 16);
  const tag = ctWithTag.subarray(ctWithTag.length - 16);
  const otk = chacha20Block(key32, 0, nonce12).subarray(0, 32);
  const expectedTag = poly1305Mac(otk, buildPoly1305Input(aadBytes, ct));
  if (!ctEqual(tag, expectedTag)) {
    throw new Error('AEAD authentication failed (Poly1305 tag mismatch)');
  }
  return chacha20Xor(key32, 1, nonce12, ct);
}

// ============================================================================
// 5. Traffic Bucket Padding
// ============================================================================

const BUCKETS = [256, 1024, 4096, 16384, 65536];

function bucketSizeFor(payloadLen) {
  const needed = 4 + payloadLen;
  for (const b of BUCKETS) {
    if (b >= needed) return b;
  }
  return Math.ceil(needed / 4096) * 4096;
}

export function padBucket(payload) {
  const bytes = payload instanceof Uint8Array ? payload : utf8Encode(payload);
  const B = bucketSizeFor(bytes.length);
  const out = new Uint8Array(B);
  out.set(u32be(bytes.length), 0);
  out.set(bytes, 4);
  if (B > 4 + bytes.length) {
    out.set(randomBytes(B - 4 - bytes.length), 4 + bytes.length);
  }
  return out;
}

export function padBucketZero(payload) {
  const bytes = payload instanceof Uint8Array ? payload : utf8Encode(payload);
  const B = bucketSizeFor(bytes.length);
  const out = new Uint8Array(B);
  out.set(u32be(bytes.length), 0);
  out.set(bytes, 4);
  return out;
}

export function unpadBucket(buf) {
  if (buf.length < 4) throw new Error('Padded buffer too short');
  const len = readU32be(buf, 0);
  if (4 + len > buf.length) throw new Error('Invalid padded payload length');
  return buf.subarray(4, 4 + len);
}

// ============================================================================
// 6. Identity, Blinded Mailbox ID, 60-Digit Safety Number & 8-Emoji SAS
// ============================================================================

export const EMOJI_TABLE = [
  '🔒', '🦊', '🌙', '🌹', '⚡', '🍓', '🦋', '💎',
  '🔥', '❄️', '🐱', '🐰', '🎀', '🍒', '🌌', '🔮',
  '🗝️', '🛡️', '🎧', '🌸', '🕊️', '🖤', '💫', '🍷',
  '🧸', '🎭', '👑', '🌊', '🍀', '🦄', '💌', '🔔',
];

const MAILBOX_PREFIX = utf8Encode('VL1:MAILBOX:');
const SAFETY_EMOJI_PREFIX = utf8Encode('VL1:SAFETY_EMOJI:');

export function mailboxId(ikPub32) {
  if (ikPub32.length !== 32) throw new Error('IK_pub must be 32 bytes');
  return sha256(concatBytes(MAILBOX_PREFIX, ikPub32));
}

export function safetyNumber(ikA, ikB) {
  const [first, second] = compareBytes(ikA, ikB) <= 0 ? [ikA, ikB] : [ikB, ikA];
  const combined = concatBytes(first, second);
  const buf = hkdfSha256(new Uint8Array(0), combined, 'VL1:SAFETY_NUM', 48);
  const groups = [];
  for (let g = 0; g < 12; g++) {
    const val = readU32be(buf, g * 4) % 100000;
    groups.push(String(val).padStart(5, '0'));
  }
  const ebuf = sha256(concatBytes(SAFETY_EMOJI_PREFIX, combined));
  const emojis = [];
  for (let i = 0; i < 8; i++) {
    emojis.push(EMOJI_TABLE[ebuf[i] % 32]);
  }
  return { numeric: groups.join(' '), emojis };
}

// ============================================================================
// 7. X3DH + PQ-PSK Hybrid Init & Double Ratchet
// ============================================================================

export const MAX_SKIP = 64;
const ZERO_32 = new Uint8Array(32);

export function kdfRk(rk, dhOut) {
  const okm = hkdfSha256(rk, dhOut, 'VL1:RATCHET_RK', 64);
  return [okm.subarray(0, 32), okm.subarray(32, 64)];
}

export function kdfCk(ck) {
  return [
    hmacSha256(ck, new Uint8Array([0x01])),
    hmacSha256(ck, new Uint8Array([0x02])),
  ];
}

export function msgNonce(mk) {
  return hkdfSha256(new Uint8Array(0), mk, 'VL1:MSG_NONCE', 12);
}

export function x3dhInitRootKey({ ikPriv, ekOrSpkPriv, peerIkPub, peerSpkOrEkPub, psk = null, isInitiator }) {
  const pskBytes = psk && psk.length === 32 ? psk : ZERO_32;
  let dh1, dh2, dh3;
  if (isInitiator) {
    dh1 = x25519(ikPriv, peerSpkOrEkPub);
    dh2 = x25519(ekOrSpkPriv, peerIkPub);
    dh3 = x25519(ekOrSpkPriv, peerSpkOrEkPub);
  } else {
    dh1 = x25519(ekOrSpkPriv, peerIkPub);
    dh2 = x25519(ikPriv, peerSpkOrEkPub);
    dh3 = x25519(ekOrSpkPriv, peerSpkOrEkPub);
  }
  const ikm = concatBytes(dh1, dh2, dh3, pskBytes);
  return hkdfSha256(ZERO_32, ikm, 'VL1:X3DH_INIT', 32);
}

export class RatchetSession {
  constructor(state) {
    this.RK = state.RK;
    this.DHs = state.DHs; // { priv, pub }
    this.DHr = state.DHr; // Uint8Array(32) | null
    this.CKs = state.CKs; // Uint8Array(32) | null
    this.CKr = state.CKr; // Uint8Array(32) | null
    this.Ns = state.Ns || 0;
    this.Nr = state.Nr || 0;
    this.PN = state.PN || 0;
    this.skippedKeys = state.skippedKeys instanceof Map ? state.skippedKeys : new Map();
    this.hasReceivedReply = Boolean(state.hasReceivedReply);
    this.pqPskActive = Boolean(state.pqPskActive);
    this.lastBucketSize = state.lastBucketSize || 0;
    this.dhStepCount = state.dhStepCount || 0;
  }

  static initInitiator({ myIkPriv, peerIkPub, peerSpkPub, psk = null, ekPair = null }) {
    const ek = ekPair || generateKeyPair();
    const pskActive = Boolean(psk && psk.some((b) => b !== 0));
    const rk0 = x3dhInitRootKey({
      ikPriv: myIkPriv,
      ekOrSpkPriv: ek.priv,
      peerIkPub,
      peerSpkOrEkPub: peerSpkPub,
      psk,
      isInitiator: true,
    });
    const [RK, CKs] = kdfRk(rk0, x25519(ek.priv, peerSpkPub));
    return new RatchetSession({
      RK,
      DHs: { priv: new Uint8Array(ek.priv), pub: new Uint8Array(ek.pub) },
      DHr: new Uint8Array(peerSpkPub),
      CKs,
      CKr: null,
      Ns: 0,
      Nr: 0,
      PN: 0,
      hasReceivedReply: false,
      pqPskActive: pskActive,
      dhStepCount: 1,
    });
  }

  static initResponder({ myIkPriv, mySpkPriv, mySpkPub = null, peerIkPub, peerEkPub, psk = null }) {
    const spkPub = mySpkPub || x25519PublicKey(mySpkPriv);
    const pskActive = Boolean(psk && psk.some((b) => b !== 0));
    const rk0 = x3dhInitRootKey({
      ikPriv: myIkPriv,
      ekOrSpkPriv: mySpkPriv,
      peerIkPub,
      peerSpkOrEkPub: peerEkPub,
      psk,
      isInitiator: false,
    });
    return new RatchetSession({
      RK: rk0,
      DHs: { priv: new Uint8Array(mySpkPriv), pub: new Uint8Array(spkPub) },
      DHr: null,
      CKs: null,
      CKr: null,
      Ns: 0,
      Nr: 0,
      PN: 0,
      hasReceivedReply: true,
      pqPskActive: pskActive,
      dhStepCount: 0,
    });
  }

  encrypt(plaintext, { deterministic = false } = {}) {
    if (!this.CKs) throw new Error('Sending chain not initialized yet');
    const [mk, nextCk] = kdfCk(this.CKs);
    this.CKs = nextCk;
    const header = concatBytes(this.DHs.pub, u32be(this.PN), u32be(this.Ns));
    this.Ns += 1;
    const padded = deterministic ? padBucketZero(plaintext) : padBucket(plaintext);
    this.lastBucketSize = padded.length;
    const ct = aeadEncrypt(mk, msgNonce(mk), header, padded);
    return concatBytes(header, ct);
  }

  decrypt(ratchetMsg, { nextDhPair = null } = {}) {
    if (ratchetMsg.length < 40 + 16) throw new Error('Ratchet message too short');
    const header = ratchetMsg.subarray(0, 40);
    const dhPub = header.subarray(0, 32);
    const pn = readU32be(header, 32);
    const n = readU32be(header, 36);
    const ct = ratchetMsg.subarray(40);

    // 1. Check skipped message keys
    const skipKeyId = `${toHex(dhPub)}:${n}`;
    if (this.skippedKeys.has(skipKeyId)) {
      const mk = this.skippedKeys.get(skipKeyId);
      const padded = aeadDecrypt(mk, msgNonce(mk), header, ct);
      const plain = unpadBucket(padded);
      this.skippedKeys.delete(skipKeyId);
      this.lastBucketSize = padded.length;
      return plain;
    }

    // Perform speculative ratchet transition so failed AEAD doesn't corrupt session state
    let RK = this.RK;
    let CKs = this.CKs;
    let CKr = this.CKr;
    let DHs = this.DHs;
    let DHr = this.DHr;
    let Ns = this.Ns;
    let Nr = this.Nr;
    let PN = this.PN;
    let dhStepCount = this.dhStepCount;
    const pendingSkipped = [];

    const skipUntil = (targetN, chainKey, curNr, pubBytes) => {
      if (targetN < curNr) throw new Error('Message number older than receiving chain');
      if (targetN - curNr > MAX_SKIP) throw new Error(`Exceeded MAX_SKIP (${MAX_SKIP})`);
      let ck = chainKey;
      let idx = curNr;
      const pubHex = toHex(pubBytes);
      while (idx < targetN) {
        const [mkSkip, nextCk] = kdfCk(ck);
        pendingSkipped.push([`${pubHex}:${idx}`, mkSkip]);
        ck = nextCk;
        idx += 1;
      }
      return { ck, nr: idx };
    };

    if (!DHr || !ctEqual(dhPub, DHr)) {
      if (CKr && DHr) {
        const res = skipUntil(pn, CKr, Nr, DHr);
        CKr = res.ck;
        Nr = res.nr;
      }
      PN = Ns;
      Ns = 0;
      Nr = 0;
      DHr = new Uint8Array(dhPub);
      [RK, CKr] = kdfRk(RK, x25519(DHs.priv, DHr));
      DHs = nextDhPair
        ? { priv: new Uint8Array(nextDhPair.priv), pub: new Uint8Array(nextDhPair.pub) }
        : generateKeyPair();
      [RK, CKs] = kdfRk(RK, x25519(DHs.priv, DHr));
      dhStepCount += 1;
    }

    const res2 = skipUntil(n, CKr, Nr, DHr);
    CKr = res2.ck;
    Nr = res2.nr;

    const [mk, nextCkr] = kdfCk(CKr);
    CKr = nextCkr;
    Nr += 1;

    const padded = aeadDecrypt(mk, msgNonce(mk), header, ct);
    const plain = unpadBucket(padded);

    // Commit state only after AEAD succeeds
    this.RK = RK;
    this.CKs = CKs;
    this.CKr = CKr;
    this.DHs = DHs;
    this.DHr = DHr;
    this.Ns = Ns;
    this.Nr = Nr;
    this.PN = PN;
    this.dhStepCount = dhStepCount;
    this.hasReceivedReply = true;
    this.lastBucketSize = padded.length;

    for (const [k, v] of pendingSkipped) {
      this.skippedKeys.set(k, v);
      // Cap total cached skipped keys to avoid unbounded memory
      if (this.skippedKeys.size > MAX_SKIP * 4) {
        const oldest = this.skippedKeys.keys().next().value;
        this.skippedKeys.delete(oldest);
      }
    }

    return plain;
  }

  zeroize() {
    zeroize(this.RK);
    if (this.DHs) { zeroize(this.DHs.priv); zeroize(this.DHs.pub); }
    if (this.DHr) zeroize(this.DHr);
    if (this.CKs) zeroize(this.CKs);
    if (this.CKr) zeroize(this.CKr);
    for (const v of this.skippedKeys.values()) zeroize(v);
    this.skippedKeys.clear();
  }

  serialize() {
    const skipped = {};
    for (const [k, v] of this.skippedKeys.entries()) skipped[k] = toHex(v);
    return {
      RK: toHex(this.RK),
      DHsPriv: toHex(this.DHs.priv),
      DHsPub: toHex(this.DHs.pub),
      DHr: this.DHr ? toHex(this.DHr) : null,
      CKs: this.CKs ? toHex(this.CKs) : null,
      CKr: this.CKr ? toHex(this.CKr) : null,
      Ns: this.Ns,
      Nr: this.Nr,
      PN: this.PN,
      skipped,
      hasReceivedReply: this.hasReceivedReply,
      pqPskActive: this.pqPskActive,
      lastBucketSize: this.lastBucketSize,
      dhStepCount: this.dhStepCount,
    };
  }

  static deserialize(obj) {
    const skippedKeys = new Map();
    if (obj.skipped) {
      for (const [k, v] of Object.entries(obj.skipped)) {
        skippedKeys.set(k, fromHex(v));
      }
    }
    return new RatchetSession({
      RK: fromHex(obj.RK),
      DHs: { priv: fromHex(obj.DHsPriv), pub: fromHex(obj.DHsPub) },
      DHr: obj.DHr ? fromHex(obj.DHr) : null,
      CKs: obj.CKs ? fromHex(obj.CKs) : null,
      CKr: obj.CKr ? fromHex(obj.CKr) : null,
      Ns: obj.Ns || 0,
      Nr: obj.Nr || 0,
      PN: obj.PN || 0,
      skippedKeys,
      hasReceivedReply: Boolean(obj.hasReceivedReply),
      pqPskActive: Boolean(obj.pqPskActive),
      lastBucketSize: obj.lastBucketSize || 0,
      dhStepCount: obj.dhStepCount || 0,
    });
  }
}

// ============================================================================
// 8. Sealed Sender Outer Envelope (VL1S)
// ============================================================================

export const FLAG_X3DH_INIT = 0x01;
export const FLAG_CHAFF = 0x02;

const MAGIC_VL1S = utf8Encode('VL1S');
const MAGIC_VL1O = utf8Encode('VL1O');
const MAGIC_VL1V = utf8Encode('VL1V');

export function sealEnvelope({
  senderIkPub,
  recipientIkPub,
  flags = 0,
  ratchetMsg,
  ephPair = null,
  deterministic = false,
}) {
  if (senderIkPub.length !== 32 || recipientIkPub.length !== 32) {
    throw new Error('Sender/Recipient IK_pub must be 32 bytes');
  }
  const inner = concatBytes(new Uint8Array([0x01, flags & 0xff]), senderIkPub, ratchetMsg);
  const eph = ephPair || generateKeyPair();
  const shared = x25519(eph.priv, recipientIkPub);
  const okm = hkdfSha256(concatBytes(eph.pub, recipientIkPub), shared, 'VL1:SEALED_SENDER', 44);
  const sealKey = okm.subarray(0, 32);
  const sealNonce = okm.subarray(32, 44);
  const recipientMailbox = mailboxId(recipientIkPub);
  const aad = concatBytes(MAGIC_VL1S, eph.pub, recipientMailbox);
  const padded = deterministic ? padBucketZero(inner) : padBucket(inner);
  const ct = aeadEncrypt(sealKey, sealNonce, aad, padded);
  return concatBytes(MAGIC_VL1S, eph.pub, ct);
}

export function unsealEnvelope({ recipientIkPriv, recipientIkPub = null, sealedBlob }) {
  if (sealedBlob.length < 4 + 32 + 16) throw new Error('Sealed blob too short');
  if (!ctEqual(sealedBlob.subarray(0, 4), MAGIC_VL1S)) throw new Error('Invalid VL1S magic');
  const pub = recipientIkPub || x25519PublicKey(recipientIkPriv);
  const ephPub = sealedBlob.subarray(4, 36);
  const ct = sealedBlob.subarray(36);
  const shared = x25519(recipientIkPriv, ephPub);
  const okm = hkdfSha256(concatBytes(ephPub, pub), shared, 'VL1:SEALED_SENDER', 44);
  const sealKey = okm.subarray(0, 32);
  const sealNonce = okm.subarray(32, 44);
  const recipientMailbox = mailboxId(pub);
  const aad = concatBytes(MAGIC_VL1S, ephPub, recipientMailbox);
  const inner = unpadBucket(aeadDecrypt(sealKey, sealNonce, aad, ct));
  if (inner.length < 34 || inner[0] !== 0x01) throw new Error('Invalid VL1S inner envelope');
  return {
    version: inner[0],
    flags: inner[1],
    senderIkPub: inner.subarray(2, 34),
    payload: inner.subarray(34),
  };
}

// ============================================================================
// 9. Multi-Hop Onion Routing Envelope (VL1O)
// ============================================================================

function onionWrapRaw({ relayPub, innerPayload, ephPair = null }) {
  if (relayPub.length !== 32) throw new Error('relayPub must be 32 bytes');
  const eph = ephPair || generateKeyPair();
  const shared = x25519(eph.priv, relayPub);
  const okm = hkdfSha256(concatBytes(eph.pub, relayPub), shared, 'VL1:ONION_HOP', 44);
  const hopKey = okm.subarray(0, 32);
  const hopNonce = okm.subarray(32, 44);
  const aad = concatBytes(MAGIC_VL1O, eph.pub);
  const ct = aeadEncrypt(hopKey, hopNonce, aad, innerPayload);
  return concatBytes(MAGIC_VL1O, eph.pub, ct);
}

export function onionWrap({ relayPub, destMailbox = null, nextAddr = null, innerBlob, ephPair = null }) {
  if (nextAddr) {
    const addrBytes = utf8Encode(nextAddr);
    if (addrBytes.length > 255) throw new Error('Onion nextAddr too long');
    const innerPayload = concatBytes(new Uint8Array([0x01, addrBytes.length]), addrBytes, innerBlob);
    return onionWrapRaw({ relayPub, innerPayload, ephPair });
  }
  if (!destMailbox || destMailbox.length !== 32) throw new Error('destMailbox must be 32 bytes');
  const innerPayload = concatBytes(new Uint8Array([0x02]), destMailbox, innerBlob);
  return onionWrapRaw({ relayPub, innerPayload, ephPair });
}

export function onionUnwrap({ relayPriv, relayPub = null, onionBlob }) {
  if (onionBlob.length < 4 + 32 + 16) throw new Error('Onion blob too short');
  if (!ctEqual(onionBlob.subarray(0, 4), MAGIC_VL1O)) throw new Error('Invalid VL1O magic');
  const pub = relayPub || x25519PublicKey(relayPriv);
  const ephPub = onionBlob.subarray(4, 36);
  const ct = onionBlob.subarray(36);
  const shared = x25519(relayPriv, ephPub);
  const okm = hkdfSha256(concatBytes(ephPub, pub), shared, 'VL1:ONION_HOP', 44);
  const aad = concatBytes(MAGIC_VL1O, ephPub);
  const inner = aeadDecrypt(okm.subarray(0, 32), okm.subarray(32, 44), aad, ct);
  if (inner.length < 2) throw new Error('Invalid VL1O inner payload');
  if (inner[0] === 0x02) {
    if (inner.length < 33) throw new Error('Short VL1O deliver payload');
    return {
      mode: 'deliver',
      destMailbox: inner.subarray(1, 33),
      innerBlob: inner.subarray(33),
    };
  }
  if (inner[0] === 0x01) {
    const addrLen = inner[1];
    if (inner.length < 2 + addrLen) throw new Error('Short VL1O forward payload');
    return {
      mode: 'forward',
      nextAddr: utf8Decode(inner.subarray(2, 2 + addrLen)),
      innerBlob: inner.subarray(2 + addrLen),
    };
  }
  throw new Error(`Unknown VL1O inner mode: ${inner[0]}`);
}

// ============================================================================
// 10. Encrypted Local Vault (VL1V)
// ============================================================================

export function vaultEncrypt(plaintext, password, { salt = null, iterations = 100000, nonce = null } = {}) {
  const pt = plaintext instanceof Uint8Array ? plaintext : utf8Encode(plaintext);
  const s = salt || randomBytes(16);
  const n = nonce || randomBytes(12);
  if (s.length !== 16) throw new Error('Vault salt must be 16 bytes');
  if (n.length !== 12) throw new Error('Vault nonce must be 12 bytes');
  const key = pbkdf2Sha256(password, s, iterations, 32);
  const header = concatBytes(MAGIC_VL1V, s, u32be(iterations), n);
  const ct = aeadEncrypt(key, n, header, pt);
  zeroize(key);
  return concatBytes(header, ct);
}

export function vaultDecrypt(vaultBlob, password) {
  if (vaultBlob.length < 36 + 16) throw new Error('Vault blob too short');
  if (!ctEqual(vaultBlob.subarray(0, 4), MAGIC_VL1V)) throw new Error('Invalid VL1V magic');
  const salt = vaultBlob.subarray(4, 20);
  const iterations = readU32be(vaultBlob, 20);
  const nonce = vaultBlob.subarray(24, 36);
  const header = vaultBlob.subarray(0, 36);
  const ct = vaultBlob.subarray(36);
  const key = pbkdf2Sha256(password, salt, iterations, 32);
  try {
    return aeadDecrypt(key, nonce, header, ct);
  } finally {
    zeroize(key);
  }
}

// ============================================================================
// 11. E2EE Group Sender Keys
// ============================================================================

const GROUP_AAD_PREFIX = utf8Encode('VL1G:');

export class GroupSenderKey {
  constructor(gid, chainKey = null, iter = 0, skipped = null) {
    this.gid = String(gid);
    this.chainKey = chainKey ? new Uint8Array(chainKey) : randomBytes(32);
    this.iter = iter;
    this.skipped = skipped instanceof Map ? skipped : new Map();
  }

  encrypt(innerPayload) {
    const pt = typeof innerPayload === 'string'
      ? utf8Encode(innerPayload)
      : (innerPayload instanceof Uint8Array ? innerPayload : utf8Encode(JSON.stringify(innerPayload)));
    const curIter = this.iter;
    const [mk, nextCk] = kdfCk(this.chainKey);
    this.chainKey = nextCk;
    this.iter += 1;
    const aad = concatBytes(GROUP_AAD_PREFIX, utf8Encode(this.gid), u32be(curIter));
    const ct = aeadEncrypt(mk, msgNonce(mk), aad, pt);
    return { gid: this.gid, iter: curIter, ct_hex: toHex(ct) };
  }

  decrypt({ gid, iter, ct_hex }) {
    if (gid !== this.gid) throw new Error('Group ID mismatch');
    const ct = fromHex(ct_hex);
    const aad = concatBytes(GROUP_AAD_PREFIX, utf8Encode(gid), u32be(iter));

    if (this.skipped.has(iter)) {
      const mk = this.skipped.get(iter);
      const pt = aeadDecrypt(mk, msgNonce(mk), aad, ct);
      this.skipped.delete(iter);
      return pt;
    }

    if (iter < this.iter) throw new Error('Replayed or expired group message key');
    if (iter - this.iter > MAX_SKIP) throw new Error('Too many skipped group keys');

    let ck = this.chainKey;
    let idx = this.iter;
    const pending = [];
    while (idx < iter) {
      const [mkSkip, nextCk] = kdfCk(ck);
      pending.push([idx, mkSkip]);
      ck = nextCk;
      idx += 1;
    }
    const [mk, nextCk] = kdfCk(ck);
    const pt = aeadDecrypt(mk, msgNonce(mk), aad, ct);

    this.chainKey = nextCk;
    this.iter = iter + 1;
    for (const [k, v] of pending) this.skipped.set(k, v);
    return pt;
  }

  serialize() {
    const skipped = {};
    for (const [k, v] of this.skipped.entries()) skipped[k] = toHex(v);
    return { gid: this.gid, chainKey: toHex(this.chainKey), iter: this.iter, skipped };
  }

  static deserialize(obj) {
    const skipped = new Map();
    if (obj.skipped) {
      for (const [k, v] of Object.entries(obj.skipped)) skipped.set(Number(k), fromHex(v));
    }
    return new GroupSenderKey(obj.gid, fromHex(obj.chainKey), obj.iter || 0, skipped);
  }
}

// ============================================================================
// 12. ASCII Armor & Zero-Width Steganography
// ============================================================================

const ARMOR_BEGIN = '-----BEGIN VELVETLOCK MESSAGE-----';
const ARMOR_END = '-----END VELVETLOCK MESSAGE-----';

export function armorEncode(bytes) {
  const b64 = base64Encode(bytes);
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) {
    lines.push(b64.slice(i, i + 64));
  }
  return `${ARMOR_BEGIN}\n${lines.join('\n')}\n${ARMOR_END}`;
}

export function armorDecode(text) {
  const s = text.trim();
  const start = s.indexOf(ARMOR_BEGIN);
  const end = s.indexOf(ARMOR_END);
  if (start === -1 || end === -1 || end <= start) {
    throw new Error('Missing VelvetLock ASCII armor markers');
  }
  const body = s.slice(start + ARMOR_BEGIN.length, end).replace(/\s+/g, '');
  return base64Decode(body);
}

const ZW_SYM = ['\u200B', '\u200C', '\u200D', '\uFEFF'];
const ZW_FRAME = '\u2060';
const ZW_REV = new Map([
  ['\u200B', 0],
  ['\u200C', 1],
  ['\u200D', 2],
  ['\uFEFF', 3],
]);

export function stegoHide(coverText, secretBytes) {
  const bytes = secretBytes instanceof Uint8Array ? secretBytes : utf8Encode(secretBytes);
  let hidden = ZW_FRAME;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    hidden += ZW_SYM[(b >>> 6) & 3];
    hidden += ZW_SYM[(b >>> 4) & 3];
    hidden += ZW_SYM[(b >>> 2) & 3];
    hidden += ZW_SYM[b & 3];
  }
  hidden += ZW_FRAME;

  const cps = Array.from(coverText || '✨');
  if (cps.length === 0) return hidden;
  return cps[0] + hidden + cps.slice(1).join('');
}

export function stegoReveal(stegoText) {
  const first = stegoText.indexOf(ZW_FRAME);
  if (first === -1) throw new Error('No hidden VelvetLock stego payload found');
  const second = stegoText.indexOf(ZW_FRAME, first + 1);
  if (second === -1) throw new Error('Incomplete VelvetLock stego payload');
  const inner = stegoText.slice(first + 1, second);
  const crumbs = [];
  for (const ch of inner) {
    const v = ZW_REV.get(ch);
    if (v !== undefined) crumbs.push(v);
  }
  if (crumbs.length % 4 !== 0) throw new Error('Corrupted VelvetLock stego payload');
  const out = new Uint8Array(crumbs.length / 4);
  for (let i = 0; i < out.length; i++) {
    out[i] = (crumbs[i * 4] << 6) | (crumbs[i * 4 + 1] << 4) | (crumbs[i * 4 + 2] << 2) | crumbs[i * 4 + 3];
  }
  return out;
}

// ============================================================================
// 13. VL1 Blind Relay Binary Frame Codec
// ============================================================================

export const FRAME = {
  REGISTER: 0x01,
  SEND: 0x02,
  DELIVER: 0x03,
  ACK: 0x04,
  PING: 0x05,
  PONG: 0x06,
  DEADDROP_PUT: 0x07,
  DEADDROP_GET: 0x08,
  DEADDROP_DATA: 0x09,
  RELAY_INFO_REQ: 0x0a,
  RELAY_INFO_RESP: 0x0b,
  PUBLISH_BUNDLE: 0x0c,
  FETCH_BUNDLE: 0x0d,
  BUNDLE_RESP: 0x0e,
  ONION_SEND: 0x0f,
};

export function encodeRegister(mailboxId32) {
  if (mailboxId32.length !== 32) throw new Error('mailboxId must be 32 bytes');
  return concatBytes(new Uint8Array([FRAME.REGISTER]), mailboxId32);
}

export function encodeSend(destMailbox32, ttlSecs, blob) {
  if (destMailbox32.length !== 32) throw new Error('destMailbox must be 32 bytes');
  return concatBytes(new Uint8Array([FRAME.SEND]), destMailbox32, u32be(ttlSecs), blob);
}

export function encodeAck(msgId, status = 0) {
  return concatBytes(new Uint8Array([FRAME.ACK]), u64be(msgId), new Uint8Array([status & 0xff]));
}

export function encodePing(nonce) {
  return concatBytes(new Uint8Array([FRAME.PING]), u64be(nonce));
}

export function encodeDeadDropPut(dropHash32, ttlSecs, blob) {
  if (dropHash32.length !== 32) throw new Error('dropHash must be 32 bytes');
  return concatBytes(new Uint8Array([FRAME.DEADDROP_PUT]), dropHash32, u32be(ttlSecs), blob);
}

export function encodeDeadDropGet(dropHash32) {
  if (dropHash32.length !== 32) throw new Error('dropHash must be 32 bytes');
  return concatBytes(new Uint8Array([FRAME.DEADDROP_GET]), dropHash32);
}

export function encodeRelayInfoReq() {
  return new Uint8Array([FRAME.RELAY_INFO_REQ]);
}

export function encodePublishBundle(mailboxId32, ikPub32, spkPub32) {
  if (mailboxId32.length !== 32 || ikPub32.length !== 32 || spkPub32.length !== 32) {
    throw new Error('Bundle fields must each be 32 bytes');
  }
  return concatBytes(new Uint8Array([FRAME.PUBLISH_BUNDLE]), mailboxId32, ikPub32, spkPub32);
}

export function encodeFetchBundle(mailboxId32) {
  if (mailboxId32.length !== 32) throw new Error('mailboxId must be 32 bytes');
  return concatBytes(new Uint8Array([FRAME.FETCH_BUNDLE]), mailboxId32);
}

export function encodeOnionSend(vl1oBlob) {
  return concatBytes(new Uint8Array([FRAME.ONION_SEND]), vl1oBlob);
}

export function decodeFrame(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  if (b.length < 1) throw new Error('Empty VL1 frame');
  const type = b[0];
  switch (type) {
    case FRAME.REGISTER:
      return { type, name: 'REGISTER', mailboxId: b.subarray(1, 33) };
    case FRAME.SEND:
      return {
        type,
        name: 'SEND',
        destMailbox: b.subarray(1, 33),
        ttlSecs: readU32be(b, 33),
        blob: b.subarray(37),
      };
    case FRAME.DELIVER:
      if (b.length < 17) throw new Error('Short DELIVER frame');
      return {
        type,
        name: 'DELIVER',
        msgId: readU64be(b, 1),
        timestampMs: Number(readU64be(b, 9)),
        blob: b.subarray(17),
      };
    case FRAME.ACK:
      if (b.length < 10) throw new Error('Short ACK frame');
      return {
        type,
        name: 'ACK',
        msgId: readU64be(b, 1),
        status: b[9],
      };
    case FRAME.PING:
      if (b.length < 9) throw new Error('Short PING frame');
      return { type, name: 'PING', nonce: readU64be(b, 1) };
    case FRAME.PONG:
      if (b.length < 9) throw new Error('Short PONG frame');
      return { type, name: 'PONG', nonce: readU64be(b, 1) };
    case FRAME.DEADDROP_PUT:
      return {
        type,
        name: 'DEADDROP_PUT',
        dropHash: b.subarray(1, 33),
        ttlSecs: readU32be(b, 33),
        blob: b.subarray(37),
      };
    case FRAME.DEADDROP_GET:
      return { type, name: 'DEADDROP_GET', dropHash: b.subarray(1, 33) };
    case FRAME.DEADDROP_DATA: {
      if (b.length < 2) throw new Error('Short DEADDROP_DATA frame');
      const found = b[1] === 1;
      return { type, name: 'DEADDROP_DATA', found, blob: found ? b.subarray(2) : null };
    }
    case FRAME.RELAY_INFO_REQ:
      return { type, name: 'RELAY_INFO_REQ' };
    case FRAME.RELAY_INFO_RESP:
      if (b.length < 41) throw new Error('Short RELAY_INFO_RESP frame');
      return {
        type,
        name: 'RELAY_INFO_RESP',
        relayPub: b.subarray(1, 33),
        activeMailboxes: readU32be(b, 33),
        queuedBlobs: readU32be(b, 37),
      };
    case FRAME.PUBLISH_BUNDLE:
      return {
        type,
        name: 'PUBLISH_BUNDLE',
        mailboxId: b.subarray(1, 33),
        ikPub: b.subarray(33, 65),
        spkPub: b.subarray(65, 97),
      };
    case FRAME.FETCH_BUNDLE:
      return { type, name: 'FETCH_BUNDLE', mailboxId: b.subarray(1, 33) };
    case FRAME.BUNDLE_RESP: {
      if (b.length < 2) throw new Error('Short BUNDLE_RESP frame');
      const found = b[1] === 1;
      return {
        type,
        name: 'BUNDLE_RESP',
        found,
        ikPub: found ? b.subarray(2, 34) : null,
        spkPub: found ? b.subarray(34, 66) : null,
      };
    }
    case FRAME.ONION_SEND:
      return { type, name: 'ONION_SEND', blob: b.subarray(1) };
    default:
      throw new Error(`Unknown VL1 frame type: 0x${type.toString(16)}`);
  }
}
