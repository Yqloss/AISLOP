#!/usr/bin/env python3
"""
VelvetLock Protocol v1 (VL1) — Universal Pure Python 3 Zero-Dependency Client
Runs on Raspberry Pi, Termux, SteamOS, routers, Linux/macOS/Windows using only Python 3 stdlib.
"""

import argparse
import base64
import hashlib
import hmac
import json
import secrets
import socket
import struct
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

# ============================================================================
# 1. Primitive Helpers (SHA-256, HMAC, HKDF, PBKDF2)
# ============================================================================

ZERO_32 = b"\x00" * 32
MAX_SKIP = 64
MAX_FRAME_LEN = 1024 * 1024

EMOJI_TABLE = [
    "🔒", "🦊", "🌙", "🌹", "⚡", "🍓", "🦋", "💎",
    "🔥", "❄️", "🐱", "🐰", "🎀", "🍒", "🌌", "🔮",
    "🗝️", "🛡️", "🎧", "🌸", "🕊️", "🖤", "💫", "🍷",
    "🧸", "🎭", "👑", "🌊", "🍀", "🦄", "💌", "🔔",
]


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hkdf_sha256(salt: bytes, ikm: bytes, info: bytes, length: int) -> bytes:
    s = salt if salt else ZERO_32
    prk = hmac_sha256(s, ikm)
    n = (length + 31) // 32
    if n > 255:
        raise ValueError("HKDF output length too large")
    out = bytearray()
    prev = b""
    for i in range(1, n + 1):
        prev = hmac_sha256(prk, prev + info + bytes([i]))
        out.extend(prev)
    return bytes(out[:length])


def pbkdf2_sha256(password: str, salt: bytes, iterations: int, dklen: int = 32) -> bytes:
    pw = password.encode("utf-8") if isinstance(password, str) else password
    return hashlib.pbkdf2_hmac("sha256", pw, salt, iterations, dklen)


# ============================================================================
# 2. RFC 7748 X25519 (Pure Python Montgomery Ladder mod 2^255 - 19)
# ============================================================================

P25519 = (1 << 255) - 19
A24 = 121665
X25519_BASEPOINT = bytes([9]) + bytes(31)


def x25519(priv32: bytes, pub32: bytes) -> bytes:
    if len(priv32) != 32 or len(pub32) != 32:
        raise ValueError("X25519 keys must be 32 bytes")
    k_bytes = bytearray(priv32)
    k_bytes[0] &= 248
    k_bytes[31] &= 127
    k_bytes[31] |= 64
    k = int.from_bytes(k_bytes, "little")

    u_bytes = bytearray(pub32)
    u_bytes[31] &= 127
    x1 = int.from_bytes(u_bytes, "little") % P25519

    x2, z2 = 1, 0
    x3, z3 = x1, 1
    swap = 0

    for t in range(254, -1, -1):
        kt = (k >> t) & 1
        swap ^= kt
        if swap:
            x2, x3 = x3, x2
            z2, z3 = z3, z2
        swap = kt

        A = (x2 + z2) % P25519
        AA = (A * A) % P25519
        B = (x2 - z2) % P25519
        BB = (B * B) % P25519
        E = (AA - BB) % P25519
        C = (x3 + z3) % P25519
        D = (x3 - z3) % P25519
        DA = (D * A) % P25519
        CB = (C * B) % P25519

        x3 = pow(DA + CB, 2, P25519)
        z3 = (x1 * pow(DA - CB, 2, P25519)) % P25519
        x2 = (AA * BB) % P25519
        z2 = (E * (AA + A24 * E)) % P25519

    if swap:
        x2, x3 = x3, x2
        z2, z3 = z3, z2

    res = (x2 * pow(z2, P25519 - 2, P25519)) % P25519
    out = res.to_bytes(32, "little")
    if out == ZERO_32:
        raise ValueError("X25519 rejected all-zero shared secret")
    return out


def x25519_public_key(priv32: bytes) -> bytes:
    return x25519(priv32, X25519_BASEPOINT)


def generate_keypair() -> Tuple[bytes, bytes]:
    priv = secrets.token_bytes(32)
    return priv, x25519_public_key(priv)


# ============================================================================
# 3. RFC 8439 ChaCha20-Poly1305 IETF AEAD (Pure Python)
# ============================================================================

P1305 = (1 << 130) - 5
POLY_R_MASK = 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
MASK32 = 0xFFFFFFFF


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & MASK32) | (v >> (32 - c))


def _qround(s: List[int], a: int, b: int, c: int, d: int) -> None:
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & MASK32
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & MASK32
    s[b] = _rotl32(s[b] ^ s[c], 7)


def chacha20_block(key32: bytes, counter: int, nonce12: bytes) -> bytes:
    state = [
        0x61707865, 0x3320646E, 0x79622D32, 0x6B206574,
        *struct.unpack("<8I", key32),
        counter & MASK32,
        *struct.unpack("<3I", nonce12),
    ]
    w = state[:]
    for _ in range(10):
        _qround(w, 0, 4, 8, 12)
        _qround(w, 1, 5, 9, 13)
        _qround(w, 2, 6, 10, 14)
        _qround(w, 3, 7, 11, 15)
        _qround(w, 0, 5, 10, 15)
        _qround(w, 1, 6, 11, 12)
        _qround(w, 2, 7, 8, 13)
        _qround(w, 3, 4, 9, 14)
    return struct.pack("<16I", *(((w[i] + state[i]) & MASK32) for i in range(16)))


def chacha20_xor(key32: bytes, counter: int, nonce12: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    ctr = counter & MASK32
    for off in range(0, len(data), 64):
        blk = chacha20_block(key32, ctr, nonce12)
        ctr = (ctr + 1) & MASK32
        chunk = data[off : off + 64]
        for i, b in enumerate(chunk):
            out[off + i] = b ^ blk[i]
    return bytes(out)


def poly1305_mac(otk32: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(otk32[:16], "little") & POLY_R_MASK
    s = int.from_bytes(otk32[16:32], "little")
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off : off + 16]
        n = int.from_bytes(chunk, "little") + (1 << (8 * len(chunk)))
        acc = ((acc + n) * r) % P1305
    tag_int = (acc + s) & ((1 << 128) - 1)
    return tag_int.to_bytes(16, "little")


def _poly1305_aead_input(aad: bytes, ct: bytes) -> bytes:
    aad_pad = b"\x00" * ((16 - (len(aad) % 16)) % 16)
    ct_pad = b"\x00" * ((16 - (len(ct) % 16)) % 16)
    return aad + aad_pad + ct + ct_pad + struct.pack("<QQ", len(aad), len(ct))


def aead_encrypt(key32: bytes, nonce12: bytes, aad: bytes, plaintext: bytes) -> bytes:
    if len(key32) != 32 or len(nonce12) != 12:
        raise ValueError("Invalid AEAD key/nonce length")
    otk = chacha20_block(key32, 0, nonce12)[:32]
    ct = chacha20_xor(key32, 1, nonce12, plaintext)
    tag = poly1305_mac(otk, _poly1305_aead_input(aad, ct))
    return ct + tag


def aead_decrypt(key32: bytes, nonce12: bytes, aad: bytes, ct_and_tag: bytes) -> bytes:
    if len(key32) != 32 or len(nonce12) != 12 or len(ct_and_tag) < 16:
        raise ValueError("Invalid AEAD input")
    ct, tag = ct_and_tag[:-16], ct_and_tag[-16:]
    otk = chacha20_block(key32, 0, nonce12)[:32]
    expected = poly1305_mac(otk, _poly1305_aead_input(aad, ct))
    if not hmac.compare_digest(tag, expected):
        raise ValueError("ChaCha20-Poly1305 authentication failed")
    return chacha20_xor(key32, 1, nonce12, ct)


# ============================================================================
# 4. Traffic Bucket Padding, Mailbox ID & Safety Numbers
# ============================================================================

BUCKETS = (256, 1024, 4096, 16384, 65536)


def _bucket_size(payload_len: int) -> int:
    needed = 4 + payload_len
    for b in BUCKETS:
        if b >= needed:
            return b
    return ((needed + 4095) // 4096) * 4096


def pad_bucket(payload: bytes) -> bytes:
    bsize = _bucket_size(len(payload))
    pad_len = bsize - 4 - len(payload)
    return struct.pack(">I", len(payload)) + payload + secrets.token_bytes(pad_len)


def pad_bucket_zero(payload: bytes) -> bytes:
    bsize = _bucket_size(len(payload))
    pad_len = bsize - 4 - len(payload)
    return struct.pack(">I", len(payload)) + payload + (b"\x00" * pad_len)


def unpad_bucket(buf: bytes) -> bytes:
    if len(buf) < 4:
        raise ValueError("Padded buffer too short")
    (length,) = struct.unpack(">I", buf[:4])
    if 4 + length > len(buf):
        raise ValueError("Invalid padded payload length")
    return buf[4 : 4 + length]


def mailbox_id(ik_pub: bytes) -> bytes:
    if len(ik_pub) != 32:
        raise ValueError("IK_pub must be 32 bytes")
    return sha256(b"VL1:MAILBOX:" + ik_pub)


def safety_number(ik_a: bytes, ik_b: bytes) -> Tuple[str, List[str]]:
    first, second = (ik_a, ik_b) if ik_a <= ik_b else (ik_b, ik_a)
    combined = first + second
    buf = hkdf_sha256(b"", combined, b"VL1:SAFETY_NUM", 48)
    groups = [
        f"{struct.unpack('>I', buf[g * 4 : g * 4 + 4])[0] % 100000:05d}"
        for g in range(12)
    ]
    ebuf = sha256(b"VL1:SAFETY_EMOJI:" + combined)
    emojis = [EMOJI_TABLE[ebuf[i] % 32] for i in range(8)]
    return " ".join(groups), emojis


# ============================================================================
# 5. X3DH + PQ-PSK Hybrid Init & Double Ratchet
# ============================================================================

def kdf_rk(rk: bytes, dh_out: bytes) -> Tuple[bytes, bytes]:
    okm = hkdf_sha256(rk, dh_out, b"VL1:RATCHET_RK", 64)
    return okm[:32], okm[32:64]


def kdf_ck(ck: bytes) -> Tuple[bytes, bytes]:
    return hmac_sha256(ck, b"\x01"), hmac_sha256(ck, b"\x02")


def msg_nonce(mk: bytes) -> bytes:
    return hkdf_sha256(b"", mk, b"VL1:MSG_NONCE", 12)


def x3dh_init_rk0(
    ik_priv: bytes,
    ek_or_spk_priv: bytes,
    peer_ik_pub: bytes,
    peer_spk_or_ek_pub: bytes,
    psk: Optional[bytes],
    is_initiator: bool,
) -> bytes:
    psk_bytes = psk if (psk and len(psk) == 32) else ZERO_32
    if is_initiator:
        dh1 = x25519(ik_priv, peer_spk_or_ek_pub)
        dh2 = x25519(ek_or_spk_priv, peer_ik_pub)
        dh3 = x25519(ek_or_spk_priv, peer_spk_or_ek_pub)
    else:
        dh1 = x25519(ek_or_spk_priv, peer_ik_pub)
        dh2 = x25519(ik_priv, peer_spk_or_ek_pub)
        dh3 = x25519(ek_or_spk_priv, peer_spk_or_ek_pub)
    return hkdf_sha256(ZERO_32, dh1 + dh2 + dh3 + psk_bytes, b"VL1:X3DH_INIT", 32)


class RatchetSession:
    def __init__(
        self,
        rk: bytes,
        dhs_priv: bytes,
        dhs_pub: bytes,
        dhr: Optional[bytes] = None,
        cks: Optional[bytes] = None,
        ckr: Optional[bytes] = None,
        ns: int = 0,
        nr: int = 0,
        pn: int = 0,
        skipped: Optional[Dict[Tuple[bytes, int], bytes]] = None,
    ) -> None:
        self.rk = rk
        self.dhs_priv = dhs_priv
        self.dhs_pub = dhs_pub
        self.dhr = dhr
        self.cks = cks
        self.ckr = ckr
        self.ns = ns
        self.nr = nr
        self.pn = pn
        self.skipped: Dict[Tuple[bytes, int], bytes] = skipped if skipped is not None else {}

    @classmethod
    def init_initiator(
        cls,
        my_ik_priv: bytes,
        peer_ik_pub: bytes,
        peer_spk_pub: bytes,
        psk: Optional[bytes] = None,
        ek_pair: Optional[Tuple[bytes, bytes]] = None,
    ) -> "RatchetSession":
        ek_priv, ek_pub = ek_pair if ek_pair else generate_keypair()
        rk0 = x3dh_init_rk0(my_ik_priv, ek_priv, peer_ik_pub, peer_spk_pub, psk, True)
        rk, cks = kdf_rk(rk0, x25519(ek_priv, peer_spk_pub))
        return cls(rk=rk, dhs_priv=ek_priv, dhs_pub=ek_pub, dhr=peer_spk_pub, cks=cks)

    @classmethod
    def init_responder(
        cls,
        my_ik_priv: bytes,
        my_spk_priv: bytes,
        peer_ik_pub: bytes,
        peer_ek_pub: bytes,
        my_spk_pub: Optional[bytes] = None,
        psk: Optional[bytes] = None,
    ) -> "RatchetSession":
        spk_pub = my_spk_pub if my_spk_pub else x25519_public_key(my_spk_priv)
        rk0 = x3dh_init_rk0(my_ik_priv, my_spk_priv, peer_ik_pub, peer_ek_pub, psk, False)
        return cls(rk=rk0, dhs_priv=my_spk_priv, dhs_pub=spk_pub)

    def encrypt(self, plaintext: bytes, deterministic: bool = False) -> bytes:
        if self.cks is None:
            raise ValueError("Sending chain not initialized")
        mk, self.cks = kdf_ck(self.cks)
        header = self.dhs_pub + struct.pack(">II", self.pn, self.ns)
        self.ns += 1
        padded = pad_bucket_zero(plaintext) if deterministic else pad_bucket(plaintext)
        ct = aead_encrypt(mk, msg_nonce(mk), header, padded)
        return header + ct

    def decrypt(
        self,
        ratchet_msg: bytes,
        next_dh_pair: Optional[Tuple[bytes, bytes]] = None,
    ) -> bytes:
        if len(ratchet_msg) < 56:
            raise ValueError("Ratchet message too short")
        header = ratchet_msg[:40]
        dh_pub = header[:32]
        pn, n = struct.unpack(">II", header[32:40])
        ct = ratchet_msg[40:]

        key_id = (dh_pub, n)
        if key_id in self.skipped:
            mk = self.skipped[key_id]
            plain = unpad_bucket(aead_decrypt(mk, msg_nonce(mk), header, ct))
            del self.skipped[key_id]
            return plain

        # Speculative state update so failed decryption never corrupts session state
        rk, cks, ckr = self.rk, self.cks, self.ckr
        dhs_priv, dhs_pub, dhr = self.dhs_priv, self.dhs_pub, self.dhr
        ns, nr, cur_pn = self.ns, self.nr, self.pn
        pending_skipped: List[Tuple[Tuple[bytes, int], bytes]] = []

        def skip_until(target_n: int, chain_key: bytes, cur_idx: int, pub: bytes) -> Tuple[bytes, int]:
            if target_n < cur_idx:
                raise ValueError("Message counter older than receiving chain")
            if target_n - cur_idx > MAX_SKIP:
                raise ValueError(f"Exceeded MAX_SKIP ({MAX_SKIP})")
            ck = chain_key
            idx = cur_idx
            while idx < target_n:
                mk_skip, ck = kdf_ck(ck)
                pending_skipped.append(((pub, idx), mk_skip))
                idx += 1
            return ck, idx

        if dhr is None or not hmac.compare_digest(dh_pub, dhr):
            if ckr is not None and dhr is not None:
                ckr, nr = skip_until(pn, ckr, nr, dhr)
            cur_pn = ns
            ns = 0
            nr = 0
            dhr = dh_pub
            rk, ckr = kdf_rk(rk, x25519(dhs_priv, dhr))
            dhs_priv, dhs_pub = next_dh_pair if next_dh_pair else generate_keypair()
            rk, cks = kdf_rk(rk, x25519(dhs_priv, dhr))

        assert ckr is not None and dhr is not None
        ckr, nr = skip_until(n, ckr, nr, dhr)
        mk, ckr = kdf_ck(ckr)
        nr += 1

        plain = unpad_bucket(aead_decrypt(mk, msg_nonce(mk), header, ct))

        self.rk, self.cks, self.ckr = rk, cks, ckr
        self.dhs_priv, self.dhs_pub, self.dhr = dhs_priv, dhs_pub, dhr
        self.ns, self.nr, self.pn = ns, nr, cur_pn
        for sk_k, sk_v in pending_skipped:
            self.skipped[sk_k] = sk_v
        return plain


# ============================================================================
# 6. Sealed Sender (VL1S), Onion Routing (VL1O), Local Vault (VL1V)
# ============================================================================

FLAG_X3DH_INIT = 0x01
FLAG_CHAFF = 0x02


def seal_envelope(
    sender_ik_pub: bytes,
    recipient_ik_pub: bytes,
    flags: int,
    ratchet_msg: bytes,
    eph_pair: Optional[Tuple[bytes, bytes]] = None,
    deterministic: bool = False,
) -> bytes:
    inner = bytes([0x01, flags & 0xFF]) + sender_ik_pub + ratchet_msg
    eph_priv, eph_pub = eph_pair if eph_pair else generate_keypair()
    shared = x25519(eph_priv, recipient_ik_pub)
    okm = hkdf_sha256(eph_pub + recipient_ik_pub, shared, b"VL1:SEALED_SENDER", 44)
    seal_key, seal_nonce = okm[:32], okm[32:44]
    aad = b"VL1S" + eph_pub + mailbox_id(recipient_ik_pub)
    padded = pad_bucket_zero(inner) if deterministic else pad_bucket(inner)
    ct = aead_encrypt(seal_key, seal_nonce, aad, padded)
    return b"VL1S" + eph_pub + ct


def unseal_envelope(
    recipient_ik_priv: bytes,
    sealed_blob: bytes,
    recipient_ik_pub: Optional[bytes] = None,
) -> Tuple[int, int, bytes, bytes]:
    if len(sealed_blob) < 52 or sealed_blob[:4] != b"VL1S":
        raise ValueError("Invalid VL1S sealed blob")
    pub = recipient_ik_pub if recipient_ik_pub else x25519_public_key(recipient_ik_priv)
    eph_pub = sealed_blob[4:36]
    ct = sealed_blob[36:]
    shared = x25519(recipient_ik_priv, eph_pub)
    okm = hkdf_sha256(eph_pub + pub, shared, b"VL1:SEALED_SENDER", 44)
    aad = b"VL1S" + eph_pub + mailbox_id(pub)
    inner = unpad_bucket(aead_decrypt(okm[:32], okm[32:44], aad, ct))
    if len(inner) < 34 or inner[0] != 0x01:
        raise ValueError("Invalid VL1S inner envelope")
    return inner[0], inner[1], inner[2:34], inner[34:]


def onion_wrap(
    relay_pub: bytes,
    inner_blob: bytes,
    dest_mailbox: Optional[bytes] = None,
    next_addr: Optional[str] = None,
    eph_pair: Optional[Tuple[bytes, bytes]] = None,
) -> bytes:
    if next_addr is not None:
        addr_b = next_addr.encode("utf-8")
        if len(addr_b) > 255:
            raise ValueError("Onion next_addr too long")
        inner_payload = bytes([0x01, len(addr_b)]) + addr_b + inner_blob
    else:
        if not dest_mailbox or len(dest_mailbox) != 32:
            raise ValueError("dest_mailbox must be 32 bytes")
        inner_payload = b"\x02" + dest_mailbox + inner_blob

    eph_priv, eph_pub = eph_pair if eph_pair else generate_keypair()
    shared = x25519(eph_priv, relay_pub)
    okm = hkdf_sha256(eph_pub + relay_pub, shared, b"VL1:ONION_HOP", 44)
    aad = b"VL1O" + eph_pub
    ct = aead_encrypt(okm[:32], okm[32:44], aad, inner_payload)
    return b"VL1O" + eph_pub + ct


def onion_unwrap(
    relay_priv: bytes,
    onion_blob: bytes,
    relay_pub: Optional[bytes] = None,
) -> Dict[str, object]:
    if len(onion_blob) < 52 or onion_blob[:4] != b"VL1O":
        raise ValueError("Invalid VL1O onion blob")
    pub = relay_pub if relay_pub else x25519_public_key(relay_priv)
    eph_pub = onion_blob[4:36]
    ct = onion_blob[36:]
    shared = x25519(relay_priv, eph_pub)
    okm = hkdf_sha256(eph_pub + pub, shared, b"VL1:ONION_HOP", 44)
    aad = b"VL1O" + eph_pub
    inner = aead_decrypt(okm[:32], okm[32:44], aad, ct)
    if inner[0] == 0x02:
        return {"mode": "deliver", "dest_mailbox": inner[1:33], "inner_blob": inner[33:]}
    if inner[0] == 0x01:
        alen = inner[1]
        return {
            "mode": "forward",
            "next_addr": inner[2 : 2 + alen].decode("utf-8"),
            "inner_blob": inner[2 + alen :],
        }
    raise ValueError(f"Unknown VL1O inner mode: {inner[0]}")


def vault_encrypt(
    plaintext: bytes,
    password: str,
    salt: Optional[bytes] = None,
    iterations: int = 100000,
    nonce: Optional[bytes] = None,
) -> bytes:
    s = salt if salt is not None else secrets.token_bytes(16)
    n = nonce if nonce is not None else secrets.token_bytes(12)
    key = pbkdf2_sha256(password, s, iterations, 32)
    header = b"VL1V" + s + struct.pack(">I", iterations) + n
    ct = aead_encrypt(key, n, header, plaintext)
    return header + ct


def vault_decrypt(vault_blob: bytes, password: str) -> bytes:
    if len(vault_blob) < 52 or vault_blob[:4] != b"VL1V":
        raise ValueError("Invalid VL1V vault blob")
    salt = vault_blob[4:20]
    (iterations,) = struct.unpack(">I", vault_blob[20:24])
    nonce = vault_blob[24:36]
    header = vault_blob[:36]
    ct = vault_blob[36:]
    key = pbkdf2_sha256(password, salt, iterations, 32)
    return aead_decrypt(key, nonce, header, ct)


# ============================================================================
# 7. Group Sender Keys, ASCII Armor & Zero-Width Steganography
# ============================================================================

class GroupSenderKey:
    def __init__(self, gid: str, chain_key: Optional[bytes] = None, iteration: int = 0) -> None:
        self.gid = gid
        self.chain_key = chain_key if chain_key else secrets.token_bytes(32)
        self.iter = iteration
        self.skipped: Dict[int, bytes] = {}

    def encrypt(self, inner_bytes: bytes) -> Dict[str, object]:
        cur = self.iter
        mk, self.chain_key = kdf_ck(self.chain_key)
        self.iter += 1
        aad = b"VL1G:" + self.gid.encode("utf-8") + struct.pack(">I", cur)
        ct = aead_encrypt(mk, msg_nonce(mk), aad, inner_bytes)
        return {"gid": self.gid, "iter": cur, "ct_hex": ct.hex()}

    def decrypt(self, gid: str, iteration: int, ct_hex: str) -> bytes:
        if gid != self.gid:
            raise ValueError("Group ID mismatch")
        ct = bytes.fromhex(ct_hex)
        aad = b"VL1G:" + gid.encode("utf-8") + struct.pack(">I", iteration)
        if iteration in self.skipped:
            mk = self.skipped[iteration]
            pt = aead_decrypt(mk, msg_nonce(mk), aad, ct)
            del self.skipped[iteration]
            return pt
        if iteration < self.iter or iteration - self.iter > MAX_SKIP:
            raise ValueError("Invalid group message iteration")
        ck, idx = self.chain_key, self.iter
        pending: Dict[int, bytes] = {}
        while idx < iteration:
            mk_s, ck = kdf_ck(ck)
            pending[idx] = mk_s
            idx += 1
        mk, next_ck = kdf_ck(ck)
        pt = aead_decrypt(mk, msg_nonce(mk), aad, ct)
        self.chain_key = next_ck
        self.iter = iteration + 1
        self.skipped.update(pending)
        return pt


ARMOR_BEGIN = "-----BEGIN VELVETLOCK MESSAGE-----"
ARMOR_END = "-----END VELVETLOCK MESSAGE-----"


def armor_encode(data: bytes) -> str:
    b64 = base64.b64encode(data).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"{ARMOR_BEGIN}\n" + "\n".join(lines) + f"\n{ARMOR_END}"


def armor_decode(text: str) -> bytes:
    start = text.find(ARMOR_BEGIN)
    end = text.find(ARMOR_END)
    if start == -1 or end == -1 or end <= start:
        raise ValueError("Missing VelvetLock ASCII armor markers")
    body = "".join(text[start + len(ARMOR_BEGIN) : end].split())
    return base64.b64decode(body)


ZW_SYM = ("\u200B", "\u200C", "\u200D", "\uFEFF")
ZW_FRAME = "\u2060"
ZW_REV = {ch: idx for idx, ch in enumerate(ZW_SYM)}


def stego_hide(cover_text: str, secret_bytes: bytes) -> str:
    bits = [ZW_FRAME]
    for b in secret_bytes:
        bits.append(ZW_SYM[(b >> 6) & 3])
        bits.append(ZW_SYM[(b >> 4) & 3])
        bits.append(ZW_SYM[(b >> 2) & 3])
        bits.append(ZW_SYM[b & 3])
    bits.append(ZW_FRAME)
    hidden = "".join(bits)
    if not cover_text:
        return hidden
    return cover_text[0] + hidden + cover_text[1:]


def stego_reveal(stego_text: str) -> bytes:
    first = stego_text.find(ZW_FRAME)
    if first == -1:
        raise ValueError("No VelvetLock stego payload found")
    second = stego_text.find(ZW_FRAME, first + 1)
    if second == -1:
        raise ValueError("Incomplete VelvetLock stego payload")
    crumbs = [ZW_REV[ch] for ch in stego_text[first + 1 : second] if ch in ZW_REV]
    if len(crumbs) % 4 != 0:
        raise ValueError("Corrupted VelvetLock stego payload")
    out = bytearray(len(crumbs) // 4)
    for i in range(len(out)):
        out[i] = (
            (crumbs[i * 4] << 6)
            | (crumbs[i * 4 + 1] << 4)
            | (crumbs[i * 4 + 2] << 2)
            | crumbs[i * 4 + 3]
        )
    return bytes(out)


# ============================================================================
# 8. VL1 Binary Frame Codec & TCP Transport Client
# ============================================================================

FRAME_REGISTER = 0x01
FRAME_SEND = 0x02
FRAME_DELIVER = 0x03
FRAME_ACK = 0x04
FRAME_PING = 0x05
FRAME_PONG = 0x06
FRAME_DEADDROP_PUT = 0x07
FRAME_DEADDROP_GET = 0x08
FRAME_DEADDROP_DATA = 0x09
FRAME_RELAY_INFO_REQ = 0x0A
FRAME_RELAY_INFO_RESP = 0x0B
FRAME_PUBLISH_BUNDLE = 0x0C
FRAME_FETCH_BUNDLE = 0x0D
FRAME_BUNDLE_RESP = 0x0E
FRAME_ONION_SEND = 0x0F


def encode_register(mbox: bytes) -> bytes:
    return bytes([FRAME_REGISTER]) + mbox


def encode_send(dest_mbox: bytes, ttl_secs: int, blob: bytes) -> bytes:
    return bytes([FRAME_SEND]) + dest_mbox + struct.pack(">I", ttl_secs) + blob


def encode_ack(msg_id: int, status: int = 0) -> bytes:
    return bytes([FRAME_ACK]) + struct.pack(">QB", msg_id, status)


def encode_ping(nonce: int) -> bytes:
    return bytes([FRAME_PING]) + struct.pack(">Q", nonce)


def encode_relay_info_req() -> bytes:
    return bytes([FRAME_RELAY_INFO_REQ])


def encode_onion_send(vl1o_blob: bytes) -> bytes:
    return bytes([FRAME_ONION_SEND]) + vl1o_blob


def decode_frame(data: bytes) -> Dict[str, object]:
    if not data:
        raise ValueError("Empty VL1 frame")
    ftype = data[0]
    if ftype == FRAME_DELIVER:
        msg_id, ts_ms = struct.unpack(">QQ", data[1:17])
        return {"type": ftype, "msg_id": msg_id, "timestamp_ms": ts_ms, "blob": data[17:]}
    if ftype == FRAME_ACK:
        msg_id, status = struct.unpack(">QB", data[1:10])
        return {"type": ftype, "msg_id": msg_id, "status": status}
    if ftype == FRAME_PONG:
        (nonce,) = struct.unpack(">Q", data[1:9])
        return {"type": ftype, "nonce": nonce}
    if ftype == FRAME_RELAY_INFO_RESP:
        active, queued = struct.unpack(">II", data[33:41])
        return {
            "type": ftype,
            "relay_pub": data[1:33],
            "active_mailboxes": active,
            "queued_blobs": queued,
        }
    if ftype == FRAME_DEADDROP_DATA:
        found = data[1] == 1
        return {"type": ftype, "found": found, "blob": data[2:] if found else None}
    if ftype == FRAME_BUNDLE_RESP:
        found = data[1] == 1
        return {
            "type": ftype,
            "found": found,
            "ik_pub": data[2:34] if found else None,
            "spk_pub": data[34:66] if found else None,
        }
    return {"type": ftype, "raw": data[1:]}


class Vl1TcpClient:
    def __init__(self, sock: socket.socket) -> None:
        self.sock = sock
        self.buf = bytearray()

    @classmethod
    def connect(cls, host: str, port: int, timeout: float) -> "Vl1TcpClient":
        sock = socket.create_connection((host, port), timeout=timeout)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return cls(sock)

    def send_frame(self, frame: bytes) -> None:
        self.sock.sendall(struct.pack(">I", len(frame)) + frame)

    def _read_exact(self, n: int, deadline: float) -> bytes:
        while len(self.buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("Timed out waiting for VL1 frame")
            self.sock.settimeout(rem)
            chunk = self.sock.recv(max(4096, n - len(self.buf)))
            if not chunk:
                raise ConnectionError("Relay closed TCP connection")
            self.buf.extend(chunk)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def next_frame(self, deadline: float) -> Dict[str, object]:
        (length,) = struct.unpack(">I", self._read_exact(4, deadline))
        if length == 0 or length > MAX_FRAME_LEN:
            raise ValueError(f"Invalid VL1 TCP frame length: {length}")
        raw = self._read_exact(length, deadline)
        return decode_frame(raw)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


# ============================================================================
# 9. CLI Commands: selftest, send, recv
# ============================================================================

def cmd_selftest() -> None:
    vectors_path = Path(__file__).resolve().parent.parent / "spec" / "vectors.json"
    with vectors_path.open("r", encoding="utf-8") as fh:
        V = json.load(fh)

    def eq(actual: object, expected: object, label: str) -> None:
        if actual != expected:
            raise AssertionError(f"Selftest mismatch ({label}):\n  actual:   {actual}\n  expected: {expected}")

    p = V["primitives"]
    eq(sha256(b"").hex(), p["sha256_empty"], "sha256_empty")
    eq(sha256(b"abc").hex(), p["sha256_abc"], "sha256_abc")
    eq(
        hmac_sha256(bytes.fromhex(p["hmac_sha256"]["key"]), bytes.fromhex(p["hmac_sha256"]["data"])).hex(),
        p["hmac_sha256"]["mac"],
        "hmac_sha256",
    )
    hk = p["hkdf_sha256"]
    eq(
        hkdf_sha256(bytes.fromhex(hk["salt"]), bytes.fromhex(hk["ikm"]), bytes.fromhex(hk["info"]), hk["len"]).hex(),
        hk["okm"],
        "hkdf_sha256",
    )
    x = p["x25519_rfc7748"]
    eq(x25519_public_key(bytes.fromhex(x["priv_a"])).hex(), x["pub_a"], "x25519 pub_a")
    eq(x25519_public_key(bytes.fromhex(x["priv_b"])).hex(), x["pub_b"], "x25519 pub_b")
    eq(x25519(bytes.fromhex(x["priv_a"]), bytes.fromhex(x["pub_b"])).hex(), x["shared"], "x25519 shared")
    try:
        x25519(bytes.fromhex(x["priv_a"]), ZERO_32)
        raise AssertionError("X25519 should reject all-zero shared secret")
    except ValueError:
        pass

    cc = p["chacha20_poly1305_rfc8439"]
    ct = aead_encrypt(
        bytes.fromhex(cc["key"]),
        bytes.fromhex(cc["nonce"]),
        bytes.fromhex(cc["aad"]),
        bytes.fromhex(cc["plaintext"]),
    )
    eq(ct.hex(), cc["ciphertext_and_tag"], "aead_encrypt")
    eq(
        aead_decrypt(bytes.fromhex(cc["key"]), bytes.fromhex(cc["nonce"]), bytes.fromhex(cc["aad"]), ct).hex(),
        cc["plaintext"],
        "aead_decrypt",
    )

    pb = p["pbkdf2_sha256"]
    eq(pbkdf2_sha256(pb["password"], bytes.fromhex(pb["salt"]), pb["iterations"], 32).hex(), pb["dk"], "pbkdf2")

    ident = V["identity"]
    eq(x25519_public_key(bytes.fromhex(ident["alice_ik_priv"])).hex(), ident["alice_ik_pub"], "alice_ik_pub")
    eq(mailbox_id(bytes.fromhex(ident["alice_ik_pub"])).hex(), ident["alice_mailbox"], "alice_mailbox")
    eq(x25519_public_key(bytes.fromhex(ident["bob_ik_priv"])).hex(), ident["bob_ik_pub"], "bob_ik_pub")
    eq(x25519_public_key(bytes.fromhex(ident["bob_spk_priv"])).hex(), ident["bob_spk_pub"], "bob_spk_pub")
    eq(mailbox_id(bytes.fromhex(ident["bob_ik_pub"])).hex(), ident["bob_mailbox"], "bob_mailbox")
    sas_num, sas_emo = safety_number(bytes.fromhex(ident["alice_ik_pub"]), bytes.fromhex(ident["bob_ik_pub"]))
    eq(sas_num, ident["safety_number"], "safety_number")
    eq(sas_emo, ident["safety_emojis"], "safety_emojis")

    r = V["ratchet"]
    rk0 = x3dh_init_rk0(
        bytes.fromhex(ident["alice_ik_priv"]),
        bytes.fromhex(r["alice_ek_priv"]),
        bytes.fromhex(ident["bob_ik_pub"]),
        bytes.fromhex(ident["bob_spk_pub"]),
        bytes.fromhex(r["pq_psk"]),
        True,
    )
    eq(rk0.hex(), r["rk0"], "rk0")

    alice = RatchetSession.init_initiator(
        my_ik_priv=bytes.fromhex(ident["alice_ik_priv"]),
        peer_ik_pub=bytes.fromhex(ident["bob_ik_pub"]),
        peer_spk_pub=bytes.fromhex(ident["bob_spk_pub"]),
        psk=bytes.fromhex(r["pq_psk"]),
        ek_pair=(bytes.fromhex(r["alice_ek_priv"]), bytes.fromhex(r["alice_ek_pub"])),
    )
    bob = RatchetSession.init_responder(
        my_ik_priv=bytes.fromhex(ident["bob_ik_priv"]),
        my_spk_priv=bytes.fromhex(ident["bob_spk_priv"]),
        my_spk_pub=bytes.fromhex(ident["bob_spk_pub"]),
        peer_ik_pub=bytes.fromhex(ident["alice_ik_pub"]),
        peer_ek_pub=bytes.fromhex(r["alice_ek_pub"]),
        psk=bytes.fromhex(r["pq_psk"]),
    )

    m0 = r["messages"][0]
    w0 = alice.encrypt(m0["plaintext"].encode("utf-8"), deterministic=True)
    eq(w0.hex(), m0["wire"], "m0 wire")
    eq(
        bob.decrypt(w0, next_dh_pair=(bytes.fromhex(r["bob_dh1_priv"]), bytes.fromhex(r["bob_dh1_pub"]))).decode("utf-8"),
        m0["plaintext"],
        "m0 plain",
    )

    m1 = r["messages"][1]
    w1 = alice.encrypt(m1["plaintext"].encode("utf-8"), deterministic=True)
    eq(w1.hex(), m1["wire"], "m1 wire")
    eq(bob.decrypt(w1).decode("utf-8"), m1["plaintext"], "m1 plain")

    m2 = r["messages"][2]
    w2 = bob.encrypt(m2["plaintext"].encode("utf-8"), deterministic=True)
    eq(w2.hex(), m2["wire"], "m2 wire")
    eq(
        alice.decrypt(w2, next_dh_pair=(bytes.fromhex(r["alice_dh1_priv"]), bytes.fromhex(r["alice_dh1_pub"]))).decode("utf-8"),
        m2["plaintext"],
        "m2 plain",
    )

    m3 = r["messages"][3]
    w3 = alice.encrypt(m3["plaintext"].encode("utf-8"), deterministic=True)
    eq(w3.hex(), m3["wire"], "m3 wire")
    eq(bob.decrypt(w3).decode("utf-8"), m3["plaintext"], "m3 plain")

    # Out-of-order test
    o1 = alice.encrypt(b"py-ooo-1")
    o2 = alice.encrypt(b"py-ooo-2")
    eq(bob.decrypt(o2), b"py-ooo-2", "ooo-2")
    eq(bob.decrypt(o1), b"py-ooo-1", "ooo-1")

    ss = V["sealed_sender"]
    sealed = seal_envelope(
        sender_ik_pub=bytes.fromhex(ss["sender_ik_pub"]),
        recipient_ik_pub=bytes.fromhex(ss["recipient_ik_pub"]),
        flags=ss["flags"],
        ratchet_msg=bytes.fromhex(ss["inner_ratchet_msg"]),
        eph_pair=(bytes.fromhex(ss["eph_priv"]), bytes.fromhex(ss["eph_pub"])),
        deterministic=True,
    )
    eq(sealed.hex(), ss["sealed_blob"], "sealed_blob")
    ver, flags, sender_pub, payload = unseal_envelope(
        bytes.fromhex(ident["bob_ik_priv"]), sealed, bytes.fromhex(ss["recipient_ik_pub"])
    )
    eq((ver, flags, sender_pub.hex(), payload.hex()), (1, ss["flags"], ss["sender_ik_pub"], ss["inner_ratchet_msg"]), "unseal")

    on = V["onion"]
    onion_blob = onion_wrap(
        relay_pub=bytes.fromhex(on["relay_pub"]),
        inner_blob=sealed,
        dest_mailbox=bytes.fromhex(on["dest_mailbox"]),
        eph_pair=(bytes.fromhex(on["eph_priv"]), bytes.fromhex(on["eph_pub"])),
    )
    eq(onion_blob.hex(), on["onion_blob"], "onion_blob")
    peeled = onion_unwrap(bytes.fromhex(on["relay_priv"]), onion_blob, bytes.fromhex(on["relay_pub"]))
    eq(peeled["mode"], "deliver", "onion mode")
    eq(peeled["dest_mailbox"].hex(), on["dest_mailbox"], "onion dest")
    eq(peeled["inner_blob"].hex(), ss["sealed_blob"], "onion inner")

    vt = V["vault"]
    vb = vault_encrypt(
        vt["plaintext"].encode("utf-8"),
        vt["password"],
        salt=bytes.fromhex(vt["salt"]),
        iterations=vt["iterations"],
        nonce=bytes.fromhex(vt["nonce"]),
    )
    eq(vb.hex(), vt["vault_blob"], "vault_blob")
    eq(vault_decrypt(vb, vt["password"]).decode("utf-8"), vt["plaintext"], "vault_decrypt")

    # Stego + Armor + Group Sender Key sanity
    st = stego_hide("今天记得多喝热水", b"VelvetLock-PY")
    eq(stego_reveal(st), b"VelvetLock-PY", "stego")
    eq(armor_decode(armor_encode(sealed)), sealed, "armor")
    g1 = GroupSenderKey("grp_py")
    g2 = GroupSenderKey("grp_py", g1.chain_key, 0)
    gm = g1.encrypt(b"group-secret")
    eq(g2.decrypt(gm["gid"], gm["iter"], gm["ct_hex"]), b"group-secret", "group_key")

    print("PYTHON_SELFTEST_OK")


def cmd_send(args: argparse.Namespace) -> None:
    deadline = time.monotonic() + args.timeout
    my_ik_priv = bytes.fromhex(args.ik)
    my_ik_pub = x25519_public_key(my_ik_priv)
    my_mbox = mailbox_id(my_ik_pub)
    peer_ik_pub = bytes.fromhex(args.peer_ik)
    peer_spk_pub = bytes.fromhex(args.peer_spk) if args.peer_spk else peer_ik_pub
    peer_mbox = mailbox_id(peer_ik_pub)
    psk = bytes.fromhex(args.psk) if args.psk else None

    client = Vl1TcpClient.connect(args.host, args.port, args.timeout)
    buffered_delivers: List[Dict[str, object]] = []

    def wait_until(pred):
        while True:
            frame = client.next_frame(deadline)
            if pred(frame):
                return frame
            if frame["type"] == FRAME_DELIVER:
                buffered_delivers.append(frame)
            elif frame["type"] == FRAME_ACK and frame["status"] == 2:
                raise RuntimeError("Relay returned ACK status=2 (ERR)")

    try:
        client.send_frame(encode_register(my_mbox))
        relay_pub = None
        if args.onion:
            client.send_frame(encode_relay_info_req())
            info = wait_until(lambda f: f["type"] == FRAME_RELAY_INFO_RESP)
            relay_pub = info["relay_pub"]
        else:
            ping1 = 0x564C3101
            client.send_frame(encode_ping(ping1))
            wait_until(lambda f: f["type"] == FRAME_PONG and f["nonce"] == ping1)

        session = RatchetSession.init_initiator(my_ik_priv, peer_ik_pub, peer_spk_pub, psk=psk)
        ratchet_msg = session.encrypt(args.payload.encode("utf-8"))
        sealed = seal_envelope(my_ik_pub, peer_ik_pub, FLAG_X3DH_INIT, ratchet_msg)

        if args.onion:
            assert relay_pub is not None
            onion = onion_wrap(relay_pub=relay_pub, inner_blob=sealed, dest_mailbox=peer_mbox)
            client.send_frame(encode_onion_send(onion))
        else:
            client.send_frame(encode_send(peer_mbox, 3600, sealed))

        ping2 = 0x564C3102
        client.send_frame(encode_ping(ping2))
        wait_until(lambda f: f["type"] == FRAME_PONG and f["nonce"] == ping2)

        if args.wait_reply:
            while True:
                frame = buffered_delivers.pop(0) if buffered_delivers else client.next_frame(deadline)
                if frame["type"] != FRAME_DELIVER:
                    continue
                client.send_frame(encode_ack(frame["msg_id"], 0))
                _, flags, sender_ik_pub, payload = unseal_envelope(my_ik_priv, frame["blob"], my_ik_pub)
                if flags & FLAG_CHAFF:
                    continue
                plain = session.decrypt(payload)
                sys.stdout.write(f"REPLY_DECRYPTED:{sender_ik_pub.hex()}:{plain.decode('utf-8')}\n")
                sys.stdout.flush()
                break
        else:
            sys.stdout.write("SENT_OK\n")
            sys.stdout.flush()
    finally:
        client.close()


def cmd_recv(args: argparse.Namespace) -> None:
    deadline = time.monotonic() + args.timeout
    my_ik_priv = bytes.fromhex(args.ik)
    my_ik_pub = x25519_public_key(my_ik_priv)
    my_spk_priv = bytes.fromhex(args.spk) if args.spk else my_ik_priv
    my_spk_pub = x25519_public_key(my_spk_priv)
    my_mbox = mailbox_id(my_ik_pub)
    psk = bytes.fromhex(args.psk) if args.psk else None

    client = Vl1TcpClient.connect(args.host, args.port, args.timeout)
    sessions: Dict[bytes, RatchetSession] = {}
    received = 0
    pending_pongs = set()
    next_nonce = 0x564C3200

    try:
        client.send_frame(encode_register(my_mbox))
        while received < args.count or pending_pongs:
            frame = client.next_frame(deadline)
            if frame["type"] == FRAME_PONG:
                pending_pongs.discard(frame["nonce"])
                continue
            if frame["type"] == FRAME_ACK:
                if frame["status"] == 2:
                    raise RuntimeError("Relay returned ACK status=2 (ERR)")
                continue
            if frame["type"] != FRAME_DELIVER:
                continue

            client.send_frame(encode_ack(frame["msg_id"], 0))
            _, flags, sender_ik_pub, payload = unseal_envelope(my_ik_priv, frame["blob"], my_ik_pub)
            if flags & FLAG_CHAFF:
                continue

            session = sessions.get(sender_ik_pub)
            if (flags & FLAG_X3DH_INIT) or session is None:
                peer_ek_pub = payload[:32]
                session = RatchetSession.init_responder(
                    my_ik_priv=my_ik_priv,
                    my_spk_priv=my_spk_priv,
                    peer_ik_pub=sender_ik_pub,
                    peer_ek_pub=peer_ek_pub,
                    my_spk_pub=my_spk_pub,
                    psk=psk,
                )
                sessions[sender_ik_pub] = session

            plain = session.decrypt(payload)
            sys.stdout.write(f"DECRYPTED:{sender_ik_pub.hex()}:{plain.decode('utf-8')}\n")
            sys.stdout.flush()
            received += 1

            if args.reply is not None:
                reply_ratchet = session.encrypt(args.reply.encode("utf-8"))
                reply_sealed = seal_envelope(my_ik_pub, sender_ik_pub, 0, reply_ratchet)
                client.send_frame(encode_send(mailbox_id(sender_ik_pub), 3600, reply_sealed))
                nonce = next_nonce
                next_nonce += 1
                pending_pongs.add(nonce)
                client.send_frame(encode_ping(nonce))
    finally:
        client.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="VelvetLock VL1 Pure Python 3 Client")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("selftest", help="Validate all VL1 test vectors")

    p_send = sub.add_parser("send", help="Send an E2EE VL1 message via blind relay")
    p_send.add_argument("--host", default="127.0.0.1")
    p_send.add_argument("--port", type=int, default=7777)
    p_send.add_argument("--ik", required=True)
    p_send.add_argument("--peer-ik", required=True)
    p_send.add_argument("--peer-spk", default=None)
    p_send.add_argument("--payload", required=True)
    p_send.add_argument("--psk", default=None)
    p_send.add_argument("--onion", action="store_true")
    p_send.add_argument("--wait-reply", action="store_true")
    p_send.add_argument("--timeout", type=float, default=10.0)

    p_recv = sub.add_parser("recv", help="Receive E2EE VL1 message(s) via blind relay")
    p_recv.add_argument("--host", default="127.0.0.1")
    p_recv.add_argument("--port", type=int, default=7777)
    p_recv.add_argument("--ik", required=True)
    p_recv.add_argument("--spk", default=None)
    p_recv.add_argument("--psk", default=None)
    p_recv.add_argument("--count", type=int, default=1)
    p_recv.add_argument("--reply", default=None)
    p_recv.add_argument("--timeout", type=float, default=10.0)

    args = parser.parse_args()
    if args.cmd == "selftest":
        cmd_selftest()
    elif args.cmd == "send":
        cmd_send(args)
    elif args.cmd == "recv":
        cmd_recv(args)


if __name__ == "__main__":
    main()
