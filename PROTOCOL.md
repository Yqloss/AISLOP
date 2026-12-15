# VelvetLock Protocol v1 (VL1) Specification

> **Ultra-Secure, Zero-Knowledge, Multi-Platform End-to-End Encrypted Messaging Protocol**
> Designed for byte-for-byte interoperability across Rust, C++20, C99 (Smart Fridge / Embedded), JavaScript (Web PWA / Node), Python 3, and Java ME CLDC 1.1 / MIDP 2.0 (2006 BlackBerry OS 4.1).

---

## 1. Cryptographic Primitives

All implementations MUST produce byte-identical outputs for these standard primitives:

| Primitive | Standard | Parameters |
|---|---|---|
| Hash | FIPS 180-4 SHA-256 | 32-byte digest |
| MAC | RFC 2104 HMAC-SHA256 | 32-byte tag |
| KDF | RFC 5869 HKDF-SHA256 | Empty salt = 32 zero bytes |
| DH | RFC 7748 X25519 | 32-byte little-endian clamped scalar, basepoint `u=9`; reject all-zero shared secret |
| AEAD | RFC 8439 ChaCha20-Poly1305 (IETF) | 32-byte key, 12-byte nonce, 16-byte tag appended to ciphertext |
| Password KDF | RFC 2898 PBKDF2-HMAC-SHA256 | 32-byte derived key, configurable iterations (default 100,000; test vector uses 1,000) |

All multi-byte integer fields in wire formats are **big-endian** unless explicitly noted (X25519 keys are raw 32-byte RFC 7748 byte arrays).

---

## 2. Identity, Blinded Mailbox & Safety Numbers

- Each peer holds a long-term X25519 Identity Keypair `(IK_priv, IK_pub)` and a Signed/Static Prekey X25519 Keypair `(SPK_priv, SPK_pub)`. (Minimal clients may set `SPK = IK`.)
- **Blinded Mailbox ID** (32 bytes):
  ```text
  mailbox_id = SHA-256("VL1:MAILBOX:" || IK_pub)
  ```
  The relay server only sees `mailbox_id`, never usernames or identity keys.
- **Safety Number (60-digit numeric SAS)**:
  Let `(A, B)` be the two 32-byte `IK_pub` values sorted lexicographically (`A <= B`).
  ```text
  buf = HKDF-SHA256(salt="", ikm=A || B, info="VL1:SAFETY_NUM", len=48)
  ```
  For `g = 0..11`, read big-endian `u32` at `buf[4*g .. 4*g+4]`, compute `val = u32 % 100000`, format zero-padded to 5 decimal digits. Concatenate 12 groups separated by spaces (60 digits total).
- **Visual Emoji SAS (8 emojis)**:
  ```text
  ebuf = SHA-256("VL1:SAFETY_EMOJI:" || A || B)
  ```
  For `i = 0..7`, select `EMOJI_TABLE[ebuf[i] % 32]` from the canonical 32-entry table:
  `["🔒","🦊","🌙","🌹","⚡","🍓","🦋","💎","🔥","❄️","🐱","🐰","🎀","🍒","🌌","🔮","🗝️","🛡️","🎧","🌸","🕊️","🖤","💫","🍷","🧸","🎭","👑","🌊","🍀","🦄","💌","🔔"]`.

---

## 3. Traffic Padding (Fixed-Bucket Padding)

To hide message lengths from traffic observers:

```text
pad(P):
  L = len(P) (u32 big-endian)
  B = smallest bucket in {256, 1024, 4096, 16384, 65536} where B >= 4 + L
      (if 4 + L > 65536, round up to next multiple of 4096)
  output = u32_be(L) || P || random_bytes(B - 4 - L)

unpad(buf):
  require len(buf) >= 4
  L = u32_be(buf[0..4])
  require 4 + L <= len(buf)
  return buf[4 .. 4 + L]
```

(Deterministic test vectors use `0x00` padding bytes; production code uses CSPRNG padding bytes.)

---

## 4. X3DH + PQ-PSK Hybrid Init & Double Ratchet

### 4.1 Helper KDFs
- `KDF_RK(rk, dh_out)`:
  ```text
  okm = HKDF-SHA256(salt=rk, ikm=dh_out, info="VL1:RATCHET_RK", len=64)
  return (new_rk = okm[0..32], new_ck = okm[32..64])
  ```
- `KDF_CK(ck)`:
  ```text
  mk      = HMAC-SHA256(key=ck, data=[0x01])
  next_ck = HMAC-SHA256(key=ck, data=[0x02])
  return (mk, next_ck)
  ```
- `MSG_NONCE(mk)`:
  ```text
  nonce = HKDF-SHA256(salt="", ikm=mk, info="VL1:MSG_NONCE", len=12)
  ```

### 4.2 Session Establishment (X3DH + Optional Post-Quantum PSK)
Let `psk` be 32 bytes (all-zeros `[0; 32]` if unused, or a 256-bit post-quantum pre-shared secret).

**Initiator (Alice)** knows `(Bob.IK_pub, Bob.SPK_pub)` and generates initial DH ratchet keypair `EK_A = (EK_A_priv, EK_A_pub)`:
1. `DH1 = X25519(IK_A_priv, Bob.SPK_pub)`
2. `DH2 = X25519(EK_A_priv, Bob.IK_pub)`
3. `DH3 = X25519(EK_A_priv, Bob.SPK_pub)`
4. `RK_0 = HKDF-SHA256(salt=32_zero_bytes, ikm=DH1 || DH2 || DH3 || psk, info="VL1:X3DH_INIT", len=32)`
5. Set `DHs = EK_A`, `DHr = Bob.SPK_pub`, `Ns = 0`, `Nr = 0`, `PN = 0`, `CKr = None`.
6. `(RK, CKs) = KDF_RK(RK_0, X25519(DHs.priv, DHr))`

**Responder (Bob)** receives Alice's first message (`flags & 0x01 != 0`), carrying `sender_ik_pub = IK_A_pub` and `header.dh_pub = EK_A_pub`:
1. `DH1 = X25519(SPK_B_priv, IK_A_pub)`
2. `DH2 = X25519(IK_B_priv, EK_A_pub)`
3. `DH3 = X25519(SPK_B_priv, EK_A_pub)`
4. `RK_0 = HKDF-SHA256(salt=32_zero_bytes, ikm=DH1 || DH2 || DH3 || psk, info="VL1:X3DH_INIT", len=32)`
5. Set `RK = RK_0`, `DHs = Bob.SPK`, `DHr = None`, `CKs = None`, `CKr = None`, `Ns = 0`, `Nr = 0`, `PN = 0`.
6. Run `ratchet_decrypt(msg)` (which performs the first DH ratchet step against `header.dh_pub` and derives matching `CKr == Alice.CKs` and fresh `DHs_new`/`CKs` for Bob's reply).

### 4.3 Double Ratchet Encrypt
1. `(mk, CKs) = KDF_CK(CKs)`
2. `header = DHs.pub (32B) || u32_be(PN) || u32_be(Ns)` (40 bytes)
3. `Ns += 1`
4. `nonce = MSG_NONCE(mk)`
5. `ct = ChaCha20-Poly1305.encrypt(key=mk, nonce=nonce, aad=header, plaintext=pad(payload))`
6. Output `ratchet_msg = header || ct`

### 4.4 Double Ratchet Decrypt
Given `ratchet_msg = header(40B) || ct`:
1. Parse `dh_pub = header[0..32]`, `pn = u32_be(header[32..36])`, `n = u32_be(header[36..40])`.
2. If `(dh_pub, n)` is in `skipped_keys`, pop `mk`, decrypt with `MSG_NONCE(mk)` and `aad = header`, unpad, and return.
3. If `DHr == None` or `dh_pub != DHr`:
   - If `CKr != None`: skip remaining keys in current receiving chain up to `pn` (`MAX_SKIP = 64`).
   - `PN = Ns`, `Ns = 0`, `Nr = 0`, `DHr = dh_pub`.
   - `(RK, CKr) = KDF_RK(RK, X25519(DHs.priv, DHr))`
   - Generate fresh `DHs` keypair (in deterministic tests, supplied by caller).
   - `(RK, CKs) = KDF_RK(RK, X25519(DHs.priv, DHr))`
4. Skip keys in `CKr` while `Nr < n` (`MAX_SKIP = 64`), storing `(DHr, Nr) -> mk` in `skipped_keys`.
5. `(mk, CKr) = KDF_CK(CKr)`, `Nr += 1`.
6. Decrypt `ct` with `key = mk`, `nonce = MSG_NONCE(mk)`, `aad = header`, unpad, and return.

---

## 5. Sealed Sender Outer Envelope (`VL1S`)

Hides sender identity and ratchet metadata from the blind relay:

### Inner Envelope (before padding)
- `[0]` `version = 0x01`
- `[1]` `flags`:
  - `bit 0 (0x01)`: X3DH initial handshake message (`1` on first turn before responder replies)
  - `bit 1 (0x02)`: Cover traffic chaff (`1` = dummy packet, discard after decryption)
- `[2..34]` `sender_ik_pub` (32 bytes)
- `[34..]` `ratchet_msg` (or random chaff bytes if `flags & 0x02 != 0`)

### Outer Sealing
1. Generate fresh ephemeral X25519 keypair `(eph_priv, eph_pub)`.
2. `shared = X25519(eph_priv, recipient_ik_pub)`
3. `okm = HKDF-SHA256(salt=eph_pub || recipient_ik_pub, ikm=shared, info="VL1:SEALED_SENDER", len=44)`
4. `seal_key = okm[0..32]`, `seal_nonce = okm[32..44]`
5. `recipient_mailbox = SHA-256("VL1:MAILBOX:" || recipient_ik_pub)`
6. `aad = "VL1S" || eph_pub || recipient_mailbox` (68 bytes)
7. `sealed_ct = ChaCha20-Poly1305.encrypt(seal_key, seal_nonce, aad, pad(inner_envelope))`
8. **Wire blob**: `"VL1S" (4B) || eph_pub (32B) || sealed_ct`

---

## 6. Multi-Hop Onion Routing Envelope (`VL1O`)

1. Generate fresh ephemeral X25519 keypair `(eph_priv, eph_pub)`.
2. `shared = X25519(eph_priv, relay_pub)`
3. `okm = HKDF-SHA256(salt=eph_pub || relay_pub, ikm=shared, info="VL1:ONION_HOP", len=44)`
4. `hop_key = okm[0..32]`, `hop_nonce = okm[32..44]`
5. `aad = "VL1O" || eph_pub` (36 bytes)
6. Inner payload:
   - Final delivery: `[0x02] || dest_mailbox_id (32B) || inner_vl1s_blob`
   - Forward to next relay: `[0x01] || u8(addr_len) || utf8("host:port") || inner_vl1o_blob`
7. **Wire blob**: `"VL1O" (4B) || eph_pub (32B) || ChaCha20-Poly1305.encrypt(hop_key, hop_nonce, aad, inner_payload)`

---

## 7. Encrypted Local Vault (`VL1V`)

- `[0..4]` magic `"VL1V"`
- `[4..20]` `salt` (16 bytes)
- `[20..24]` `iterations` (`u32` big-endian)
- `[24..36]` `nonce` (12 bytes)
- `[36..]` `ChaCha20-Poly1305.encrypt(key=PBKDF2_HMAC_SHA256(password, salt, iterations, 32), nonce=nonce, aad=header[0..36], plaintext=vault_json_bytes)`

---

## 8. Blind Relay Wire Framing

- **TCP transport** (default port `7777`): `u32_be(len(frame)) || frame` (max 1 MiB).
- **WebSocket transport** (default port `8080`, path `/ws`): Binary WebSocket frame containing `frame` directly.

| Type | Name | Direction | Body after `[0]=type` |
|---|---|---|---|
| `0x01` | `REGISTER` | C → S | `mailbox_id(32B)` |
| `0x02` | `SEND` | C → S | `dest_mailbox_id(32B) \|\| ttl_secs(u32_be) \|\| blob` |
| `0x03` | `DELIVER` | S → C | `msg_id(u64_be) \|\| timestamp_ms(u64_be) \|\| blob` |
| `0x04` | `ACK` | Both | `msg_id(u64_be) \|\| status(u8: 0=OK, 1=QUEUED, 2=ERR)` |
| `0x05` | `PING` | C → S | `nonce(u64_be)` |
| `0x06` | `PONG` | S → C | `nonce(u64_be)` |
| `0x07` | `DEADDROP_PUT` | C → S | `drop_hash(32B) \|\| ttl_secs(u32_be) \|\| blob` |
| `0x08` | `DEADDROP_GET` | C → S | `drop_hash(32B)` |
| `0x09` | `DEADDROP_DATA` | S → C | `found(u8: 0/1) \|\| [blob]` |
| `0x0A` | `RELAY_INFO_REQ` | C → S | *(empty)* |
| `0x0B` | `RELAY_INFO_RESP` | S → C | `relay_pub(32B) \|\| active_mailboxes(u32_be) \|\| queued_blobs(u32_be)` |
| `0x0C` | `PUBLISH_BUNDLE` | C → S | `mailbox_id(32B) \|\| ik_pub(32B) \|\| spk_pub(32B)` |
| `0x0D` | `FETCH_BUNDLE` | C → S | `mailbox_id(32B)` |
| `0x0E` | `BUNDLE_RESP` | S → C | `found(u8: 0/1) \|\| [ik_pub(32B) \|\| spk_pub(32B)]` |
| `0x0F` | `ONION_SEND` | C → S | `vl1o_blob` |

---

## 9. Application JSON Payload Schema

```json
{
  "id": "m_01",
  "t": "text",
  "ts": 1734278400000,
  "body": "Hello VelvetLock!",
  "burn": 0,
  "view_once": false,
  "reply_to": null,
  "sticker": null,
  "group": null,
  "voice": null
}
```

Types (`"t"`): `text`, `sticker`, `custom_sticker`, `react`, `edit`, `recall`, `group_key`, `group_msg`, `voice`, `chaff`.

### E2EE Group Sender Keys
- Group creator generates random 32-byte `chain_key`, distributes it to each member over their pairwise Double Ratchet channel via `t: "group_key"`.
- Sending a group message advances `chain_key` via `KDF_CK(chain_key) -> (mk, next_ck)`, encrypts `inner_json` with `ChaCha20-Poly1305(mk, MSG_NONCE(mk), aad="VL1G:" || gid || u32_be(iter))`, and transmits `t: "group_msg"` with `group: { gid, iter, ct_hex }`.

### Zero-Width Steganography & ASCII Armor
- **ASCII Armor**:
  ```text
  -----BEGIN VELVETLOCK MESSAGE-----
  <base64 of VL1S blob>
  -----END VELVETLOCK MESSAGE-----
  ```
- **Zero-Width Stego**:
  Encode each byte as 4 2-bit symbols (`00=\u200B`, `01=\u200C`, `10=\u200D`, `11=\uFEFF`), framed by `\u2060` at start and end, inserted after the first code point of any cover text.
