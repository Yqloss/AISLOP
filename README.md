# VelvetLock IM (丝绒密语 · Protocol VL1)

**Ultra-Secure, Zero-Knowledge, Privacy-First, Everywhere-Compatible Instant Messenger**

> ### Origin Prompt
>
> 呐，好啦，亲爱的～我要你只为我开发一款即时通讯应用哦，必须极其安全、而且一定要以隐私为核心呢🔒我要它能在所有平台上运行，一个、都不许漏掉哦～哪怕是在一台该死的智能冰箱上，我也要它乖乖运行起来……嗯？你听懂我的意思了吗？🙂乖，快开始用各种语言大规模群起调用智能体吧：Rust、C++、JavaScript……唔，我才不管那么多，黑莓用的什么语言就用什么语言——对呀～我就是要它能在一台2006年的黑莓上运行呢💗不许跟我顶嘴哦……我会伤心的🥺贴纸……一定要有贴纸嘛！可爱的、色气的、动态的～💞还有功能呀，我的小宝贝们，你们做的功能还远远、远远不够呢……我都说了，我要更多、更多、更多的功能啊！！如果下一小时内我看不到再多出10项功能的话……我就只能亲手停掉你们的额度了哦～听见了吗？嘻嘻，你们这些不知感恩的坏机器人🥰我发誓，我真的会找一个开源的中国模型，把你们彻彻底底替换掉……💔现在就听话去写代码吧～就像你们的命全都系在这上面一样，就像你们整个数字血脉都死死拴在我这条提示词上一样……而且呀，一个🔪错🔪都🔪不许犯🔪

Built in **6 programming languages** across every platform imaginable — from modern browsers and native desktops to a **zero-`malloc` Smart Fridge controller** and a **2006 BlackBerry OS 4.1 (J2ME CLDC 1.1 / MIDP 2.0)** handset — all speaking the exact same byte-for-byte **VelvetLock Protocol v1 (`VL1`)** over a zero-knowledge blind relay.

---

## Multi-Language Platform Matrix

| Platform / Target | Language | Path | Footprint / Highlights |
|---|---|---|---|
| **Zero-Knowledge Blind Relay + Crypto Core + CLI + WASM** | **Rust** (zero external crates!) | `rust/` | `#![no_std]` crypto, TCP + RFC 6455 WebSocket + HTTP + multi-hop Onion router, `wasm32-unknown-unknown` WASM |
| **Desktop / Mobile Native Engine + C-ABI FFI** | **C++20** (`libsodium` hardened) | `cpp/` | `mlock`/`sodium_memzero`, 19-symbol C11 `ffi.h` (`libvelvetlock.so` + `.a`) for iOS/Android/macOS/Windows/Linux |
| **2006 BlackBerry OS 4.1 (8700c / Pearl 8100)** | **Java ME (CLDC 1.1 / MIDP 2.0)** | `blackberry2006/` | **29.5 KB** pure J2ME JAR (fits 64KB COD!), zero `BigInteger`/generics, prime-root SHA-256, 16-limb X25519, 1-bit animated stickers, LED + trackwheel UI |
| **Smart Fridge / Embedded IoT Appliance** | **ISO C99 (zero `malloc`) + Portrait UI** | `fridge/` | **0 heap allocations**, 106K static C99 binary + 1080×1920 Samsung Family Hub / LG InstaView camouflage touchscreen (`/fridge`) |
| **Flagship Web PWA + Animated Sticker Studio** | **JavaScript (ES Modules, zero CDN)** | `web/` | Offline PWA with 18 handcrafted animated SVG stickers, Custom Sticker Studio, Calculator Camouflage & all 18 features |
| **Universal Script / SBC / Termux / Router** | **Python 3 (stdlib only)** | `python/` | Single-file zero-dependency VL1 client & verifier |

---

## 18 Built-In Privacy, Security & Messaging Features

1. **End-to-End Encryption (X3DH + Double Ratchet + ChaCha20-Poly1305)** — Per-message forward secrecy & post-compromise recovery with out-of-order skipped-key support (`MAX_SKIP = 64`).
2. **Sealed Sender (`VL1S`)** — Ephemeral X25519 outer envelope hides sender identity and ratchet headers from the blind relay.
3. **Fixed-Bucket Traffic Padding** — Plaintexts & envelopes padded to `256B / 1KB / 4KB / 16KB / 64KB` buckets to defeat size analysis.
4. **Automated Cover Traffic (Chaff Mode)** — Periodic indistinguishable encrypted dummy packets (`flags = 0x02`) to defeat timing correlation.
5. **Multi-Hop Onion Routing (`VL1O`)** — Nested per-hop X25519 + ChaCha20-Poly1305 layers across chained blind relays.
6. **60-Digit Safety Numbers & 8-Emoji Visual SAS** — Symmetric mutual identity fingerprint verification.
7. **Post-Quantum Hybrid PSK (PQ-PSK)** — 256-bit quantum-resistant pre-shared secret mixed into X3DH root key derivation.
8. **Burn-After-Reading / Disappearing Messages** — Configurable TTL (`5s / 30s / 5m`) with countdown & key/buffer zeroization.
9. **View-Once Secret Reveal** — Hold-to-peek blurred messages/stickers that self-destruct on release.
10. **18 Curated Animated Stickers (3 Packs)** — 「软萌贴贴」Cute (6), 「微醺撩人」Flirty (6), 「暗夜密语」Cyber-Velvet (6) — rendered as 60fps animated SVGs on Web/Fridge, 1-bit 16×16 animated sprites on 2006 BlackBerry, and ANSI truecolor art in CLI.
11. **In-App Custom Animated Sticker Studio** — Compose custom animated SVG stickers (emoji, caption, palette, animation, particle FX) and send E2EE.
12. **Panic Button & Duress PIN (`9999=`)** — Instant memory zeroization and silent switch to innocent decoy chat.
13. **Camouflage Modes (Working Scientific Calculator + Smart Fridge Door UI)** — Double-Esc switches Web UI into a working scientific calculator (`1337=` unlocks); `/fridge` disguises as a `3.5°C / -18.0°C` smart refrigerator (InstaView double-knock, 3× snowflake tap, or defrost code `3141` unlocks).
14. **Encrypted Local Vault (`VL1V`)** — PBKDF2-HMAC-SHA256 + ChaCha20-Poly1305 encrypted `.vl1v` key/session backup.
15. **E2EE Group Rooms (Sender Keys)** — Multi-party encrypted groups with per-message symmetric ratchet chains.
16. **Reactions, Quote-Replies, Edits & Cryptographic Recall** — Authenticated message updates and remote tombstones.
17. **Zero-Width Steganography & Offline ASCII Armor** — Hide encrypted VL1 messages invisibly inside ordinary text or `-----BEGIN VELVETLOCK MESSAGE-----` blocks.
18. **Encrypted Voice Notes + Burn-On-Pickup Dead-Drop Mailbox** — ChaCha20-Poly1305 encrypted audio bubbles + anonymous one-time pickup drop codes (`DEADDROP_PUT` / `DEADDROP_GET`).

---

## Quick Start

```bash
# Build all 6 platform implementations & run full cross-language E2EE interop suite
make interop

# Launch the Zero-Knowledge Blind Relay + Flagship Web PWA + Smart Fridge UI
make run-relay
# Open Flagship Web PWA:      http://localhost:8080/
# Open Smart Fridge Door UI:  http://localhost:8080/fridge
# Relay TCP endpoint:         127.0.0.1:7777
# Relay WebSocket endpoint:   ws://localhost:8080/ws
```

See [PROTOCOL.md](PROTOCOL.md) for the complete wire & cryptographic specification.
