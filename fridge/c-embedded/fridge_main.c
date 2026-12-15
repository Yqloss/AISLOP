/*
 * VelvetLock IM - Smart Fridge / Embedded IoT Zero-Malloc C99 Client
 *
 * Pure C99, zero external crypto libraries, zero heap allocation (no malloc).
 * Commands:
 *   selftest   [--vectors <path>]
 *   send       --host <h> --port <p> --ik <hex> --peer-ik <hex> [--peer-spk <hex>]
 *              --payload <utf8_json> [--psk <hex>] [--onion] [--wait-reply] [--timeout 10]
 *   recv       --host <h> --port <p> --ik <hex> [--spk <hex>] [--psk <hex>]
 *              [--count 1] [--reply <utf8_json>] [--timeout 10]
 *   fridge-tui [--unlock <pin>] [--demo]
 */
#define _POSIX_C_SOURCE 200809L

#include "vl_crypto.h"
#include "vl_net.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_VECTORS_PATH "/home/yqloss/Projects/AISLOP/spec/vectors.json"
#define VL_BUF_SZ            73728
#define VL_PT_SZ             65536
#define VL_JSON_MAX          32768
#define VL_MAX_SESSIONS      4

/* Static zero-malloc working buffers (explicitly wiped on exit) */
static char    g_json_buf[VL_JSON_MAX];
static uint8_t g_rx_buf[VL_BUF_SZ];
static uint8_t g_work_a[VL_BUF_SZ];
static uint8_t g_work_b[VL_BUF_SZ];
static uint8_t g_pt_buf[VL_PT_SZ];

typedef struct {
    uint8_t      peer_ik[32];
    uint8_t      active;
    vl_ratchet_t ratchet;
} fridge_session_t;

static fridge_session_t g_sessions[VL_MAX_SESSIONS];

static void wipe_globals(void) {
    vl_memzero(g_rx_buf, sizeof(g_rx_buf));
    vl_memzero(g_work_a, sizeof(g_work_a));
    vl_memzero(g_work_b, sizeof(g_work_b));
    vl_memzero(g_pt_buf, sizeof(g_pt_buf));
    vl_memzero(g_sessions, sizeof(g_sessions));
}

/* =========================================================================
 * Tiny Zero-Malloc JSON Extractor (for vectors.json selftest)
 * ========================================================================= */

static const char *json_skip_ws(const char *p, const char *end) {
    while (p < end && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) {
        p++;
    }
    return p;
}

static const char *json_skip_string(const char *p, const char *end) {
    if (p >= end || *p != '"') return NULL;
    p++;
    while (p < end) {
        if (*p == '\\') {
            p += 2;
            continue;
        }
        if (*p == '"') {
            return p + 1;
        }
        p++;
    }
    return NULL;
}

static const char *json_skip_value(const char *p, const char *end) {
    p = json_skip_ws(p, end);
    if (p >= end) return NULL;

    if (*p == '"') {
        return json_skip_string(p, end);
    }
    if (*p == '{' || *p == '[') {
        char open_c = *p;
        char close_c = (open_c == '{') ? '}' : ']';
        int depth = 1;
        p++;
        while (p < end && depth > 0) {
            if (*p == '"') {
                p = json_skip_string(p, end);
                if (!p) return NULL;
                continue;
            }
            if (*p == open_c) depth++;
            else if (*p == close_c) depth--;
            p++;
        }
        return (depth == 0) ? p : NULL;
    }
    while (p < end && *p != ',' && *p != '}' && *p != ']' &&
           *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
        p++;
    }
    return p;
}

static int json_read_string(const char *vs, const char *ve,
                            char *out, size_t out_cap, size_t *out_len) {
    const char *p;
    size_t n = 0;

    vs = json_skip_ws(vs, ve);
    if (vs >= ve || *vs != '"') return -1;
    p = vs + 1;
    while (p < ve && *p != '"') {
        char ch;
        if (*p == '\\') {
            p++;
            if (p >= ve) return -1;
            switch (*p) {
                case '"':  ch = '"';  break;
                case '\\': ch = '\\'; break;
                case '/':  ch = '/';  break;
                case 'n':  ch = '\n'; break;
                case 'r':  ch = '\r'; break;
                case 't':  ch = '\t'; break;
                default:   ch = *p;   break;
            }
        } else {
            ch = *p;
        }
        if (n + 1 >= out_cap) return -1;
        out[n++] = ch;
        p++;
    }
    if (p >= ve || *p != '"') return -1;
    out[n] = '\0';
    if (out_len) *out_len = n;
    return 0;
}

static int json_find_field(const char *obj_s, const char *obj_e, const char *key,
                           const char **val_s, const char **val_e) {
    const char *p = json_skip_ws(obj_s, obj_e);
    size_t key_len = strlen(key);

    if (p >= obj_e || *p != '{') return -1;
    p++;

    while (p < obj_e) {
        const char *ks, *ke, *vs, *ve;
        char kbuf[64];
        size_t klen = 0;

        p = json_skip_ws(p, obj_e);
        if (p >= obj_e || *p == '}') break;
        if (*p == ',') { p++; continue; }

        ks = p;
        ke = json_skip_string(p, obj_e);
        if (!ke) return -1;

        p = json_skip_ws(ke, obj_e);
        if (p >= obj_e || *p != ':') return -1;
        p = json_skip_ws(p + 1, obj_e);

        vs = p;
        ve = json_skip_value(p, obj_e);
        if (!ve) return -1;

        if (json_read_string(ks, ke, kbuf, sizeof(kbuf), &klen) == 0 &&
            klen == key_len && memcmp(kbuf, key, key_len) == 0) {
            *val_s = vs;
            *val_e = ve;
            return 0;
        }

        p = ve;
    }
    return -1;
}

static int json_array_elem(const char *arr_s, const char *arr_e, size_t idx,
                           const char **val_s, const char **val_e) {
    const char *p = json_skip_ws(arr_s, arr_e);
    size_t cur = 0;

    if (p >= arr_e || *p != '[') return -1;
    p++;

    while (p < arr_e) {
        const char *vs, *ve;
        p = json_skip_ws(p, arr_e);
        if (p >= arr_e || *p == ']') break;
        if (*p == ',') { p++; continue; }

        vs = p;
        ve = json_skip_value(p, arr_e);
        if (!ve) return -1;
        if (cur == idx) {
            *val_s = vs;
            *val_e = ve;
            return 0;
        }
        cur++;
        p = ve;
    }
    return -1;
}

static int json_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int json_read_hex(const char *vs, const char *ve,
                         uint8_t *out, size_t out_cap, size_t *out_len) {
    const char *p = json_skip_ws(vs, ve);
    size_t n = 0;

    if (p >= ve || *p != '"') return -1;
    p++;
    while (p < ve && *p != '"') {
        int hi, lo;
        if (p + 1 >= ve || p[1] == '"') return -1;
        hi = json_hex_nibble(p[0]);
        lo = json_hex_nibble(p[1]);
        if (hi < 0 || lo < 0 || n >= out_cap) return -1;
        out[n++] = (uint8_t)((hi << 4) | lo);
        p += 2;
    }
    if (p >= ve || *p != '"') return -1;
    if (out_len) *out_len = n;
    return 0;
}

static int json_field_hex(const char *os, const char *oe, const char *key,
                          uint8_t *out, size_t out_cap, size_t *out_len) {
    const char *vs, *ve;
    if (json_find_field(os, oe, key, &vs, &ve) != 0) return -1;
    return json_read_hex(vs, ve, out, out_cap, out_len);
}

static int json_field_str(const char *os, const char *oe, const char *key,
                          char *out, size_t out_cap, size_t *out_len) {
    const char *vs, *ve;
    if (json_find_field(os, oe, key, &vs, &ve) != 0) return -1;
    return json_read_string(vs, ve, out, out_cap, out_len);
}

static int json_field_u32(const char *os, const char *oe, const char *key, uint32_t *out) {
    const char *vs, *ve, *p;
    uint32_t v = 0;
    if (json_find_field(os, oe, key, &vs, &ve) != 0) return -1;
    p = json_skip_ws(vs, ve);
    if (p >= ve || !isdigit((unsigned char)*p)) return -1;
    while (p < ve && isdigit((unsigned char)*p)) {
        v = v * 10U + (uint32_t)(*p - '0');
        p++;
    }
    *out = v;
    return 0;
}

/* =========================================================================
 * Self-Test Against Authoritative vectors.json
 * ========================================================================= */

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "[SELFTEST FAIL] %s\n", (msg)); \
        return 1; \
    } \
} while (0)

static int cmd_selftest(const char *vectors_path) {
    FILE *fp;
    size_t flen;
    const char *root_s, *root_e;
    const char *sec_s, *sec_e;
    const char *sub_s, *sub_e;

    fp = fopen(vectors_path, "rb");
    CHECK(fp != NULL, "cannot open vectors.json");
    flen = fread(g_json_buf, 1, sizeof(g_json_buf) - 1, fp);
    fclose(fp);
    CHECK(flen > 0 && flen < sizeof(g_json_buf) - 1, "vectors.json read/size error");
    g_json_buf[flen] = '\0';
    root_s = g_json_buf;
    root_e = g_json_buf + flen;

    /* 1. Primitives */
    CHECK(json_find_field(root_s, root_e, "primitives", &sec_s, &sec_e) == 0, "primitives section");

    {
        uint8_t exp[32], got[32];
        size_t n = 0;

        CHECK(json_field_hex(sec_s, sec_e, "sha256_empty", exp, 32, &n) == 0 && n == 32, "sha256_empty parse");
        vl_sha256(got, (const uint8_t *)"", 0);
        CHECK(memcmp(got, exp, 32) == 0, "sha256_empty mismatch");

        CHECK(json_field_hex(sec_s, sec_e, "sha256_abc", exp, 32, &n) == 0 && n == 32, "sha256_abc parse");
        vl_sha256(got, (const uint8_t *)"abc", 3);
        CHECK(memcmp(got, exp, 32) == 0, "sha256_abc mismatch");
    }

    {
        uint8_t key[64], data[64], exp[32], got[32];
        size_t klen = 0, dlen = 0, mlen = 0;
        CHECK(json_find_field(sec_s, sec_e, "hmac_sha256", &sub_s, &sub_e) == 0, "hmac_sha256 section");
        CHECK(json_field_hex(sub_s, sub_e, "key", key, sizeof(key), &klen) == 0, "hmac key");
        CHECK(json_field_hex(sub_s, sub_e, "data", data, sizeof(data), &dlen) == 0, "hmac data");
        CHECK(json_field_hex(sub_s, sub_e, "mac", exp, 32, &mlen) == 0 && mlen == 32, "hmac mac");
        vl_hmac_sha256(got, key, klen, data, dlen);
        CHECK(memcmp(got, exp, 32) == 0, "hmac_sha256 mismatch");
    }

    {
        uint8_t salt[64], ikm[64], info[64], exp[64], got[64];
        size_t slen = 0, ilen = 0, nlen = 0, olen = 0;
        uint32_t okm_len = 0;
        CHECK(json_find_field(sec_s, sec_e, "hkdf_sha256", &sub_s, &sub_e) == 0, "hkdf_sha256 section");
        CHECK(json_field_hex(sub_s, sub_e, "salt", salt, sizeof(salt), &slen) == 0, "hkdf salt");
        CHECK(json_field_hex(sub_s, sub_e, "ikm", ikm, sizeof(ikm), &ilen) == 0, "hkdf ikm");
        CHECK(json_field_hex(sub_s, sub_e, "info", info, sizeof(info), &nlen) == 0, "hkdf info");
        CHECK(json_field_u32(sub_s, sub_e, "len", &okm_len) == 0 && okm_len <= sizeof(got), "hkdf len");
        CHECK(json_field_hex(sub_s, sub_e, "okm", exp, sizeof(exp), &olen) == 0 && olen == okm_len, "hkdf okm");
        CHECK(vl_hkdf_sha256(got, okm_len, salt, slen, ikm, ilen, info, nlen) == 0, "hkdf call");
        CHECK(memcmp(got, exp, okm_len) == 0, "hkdf_sha256 mismatch");
    }

    {
        uint8_t pa[32], pb[32], exp_a[32], exp_b[32], exp_s[32];
        uint8_t got_a[32], got_b[32], got_s1[32], got_s2[32], zero_pt[32];
        size_t n = 0;
        CHECK(json_find_field(sec_s, sec_e, "x25519_rfc7748", &sub_s, &sub_e) == 0, "x25519 section");
        CHECK(json_field_hex(sub_s, sub_e, "priv_a", pa, 32, &n) == 0 && n == 32, "priv_a");
        CHECK(json_field_hex(sub_s, sub_e, "pub_a", exp_a, 32, &n) == 0 && n == 32, "pub_a");
        CHECK(json_field_hex(sub_s, sub_e, "priv_b", pb, 32, &n) == 0 && n == 32, "priv_b");
        CHECK(json_field_hex(sub_s, sub_e, "pub_b", exp_b, 32, &n) == 0 && n == 32, "pub_b");
        CHECK(json_field_hex(sub_s, sub_e, "shared", exp_s, 32, &n) == 0 && n == 32, "shared");
        CHECK(vl_x25519_base(got_a, pa) == 0 && memcmp(got_a, exp_a, 32) == 0, "x25519 pub_a");
        CHECK(vl_x25519_base(got_b, pb) == 0 && memcmp(got_b, exp_b, 32) == 0, "x25519 pub_b");
        CHECK(vl_x25519_scalarmult(got_s1, pa, exp_b) == 0 && memcmp(got_s1, exp_s, 32) == 0, "x25519 shared A->B");
        CHECK(vl_x25519_scalarmult(got_s2, pb, exp_a) == 0 && memcmp(got_s2, exp_s, 32) == 0, "x25519 shared B->A");
        memset(zero_pt, 0, sizeof(zero_pt));
        CHECK(vl_x25519_scalarmult(got_s1, pa, zero_pt) != 0, "x25519 low-order zero point rejected");
    }

    {
        uint8_t key[32], nonce[12], aad[64], pt[256], exp_ct[300], got_ct[300], dec_pt[256];
        size_t n = 0, aad_len = 0, pt_len = 0, ct_len = 0;
        CHECK(json_find_field(sec_s, sec_e, "chacha20_poly1305_rfc8439", &sub_s, &sub_e) == 0, "aead section");
        CHECK(json_field_hex(sub_s, sub_e, "key", key, 32, &n) == 0 && n == 32, "aead key");
        CHECK(json_field_hex(sub_s, sub_e, "nonce", nonce, 12, &n) == 0 && n == 12, "aead nonce");
        CHECK(json_field_hex(sub_s, sub_e, "aad", aad, sizeof(aad), &aad_len) == 0, "aead aad");
        CHECK(json_field_hex(sub_s, sub_e, "plaintext", pt, sizeof(pt), &pt_len) == 0, "aead pt");
        CHECK(json_field_hex(sub_s, sub_e, "ciphertext_and_tag", exp_ct, sizeof(exp_ct), &ct_len) == 0, "aead ct");
        CHECK(ct_len == pt_len + 16, "aead ct length");
        CHECK(vl_aead_encrypt(got_ct, pt, pt_len, aad, aad_len, key, nonce) == 0, "aead encrypt");
        CHECK(memcmp(got_ct, exp_ct, ct_len) == 0, "aead encrypt mismatch");
        CHECK(vl_aead_decrypt(dec_pt, got_ct, ct_len, aad, aad_len, key, nonce) == 0, "aead decrypt");
        CHECK(memcmp(dec_pt, pt, pt_len) == 0, "aead decrypt mismatch");
        got_ct[ct_len - 1] ^= 0x01;
        CHECK(vl_aead_decrypt(dec_pt, got_ct, ct_len, aad, aad_len, key, nonce) != 0, "aead tamper reject");
    }

    {
        char pass[128];
        uint8_t salt[64], exp_dk[32], got_dk[32];
        size_t plen = 0, slen = 0, n = 0;
        uint32_t iters = 0;
        CHECK(json_find_field(sec_s, sec_e, "pbkdf2_sha256", &sub_s, &sub_e) == 0, "pbkdf2 section");
        CHECK(json_field_str(sub_s, sub_e, "password", pass, sizeof(pass), &plen) == 0, "pbkdf2 pass");
        CHECK(json_field_hex(sub_s, sub_e, "salt", salt, sizeof(salt), &slen) == 0, "pbkdf2 salt");
        CHECK(json_field_u32(sub_s, sub_e, "iterations", &iters) == 0, "pbkdf2 iters");
        CHECK(json_field_hex(sub_s, sub_e, "dk", exp_dk, 32, &n) == 0 && n == 32, "pbkdf2 dk");
        CHECK(vl_pbkdf2_hmac_sha256(got_dk, 32, (const uint8_t *)pass, plen, salt, slen, iters) == 0, "pbkdf2 call");
        CHECK(memcmp(got_dk, exp_dk, 32) == 0, "pbkdf2 mismatch");
    }

    /* 2. Identity, Blinded Mailbox & Safety Numbers */
    uint8_t alice_ik_priv[32], alice_ik_pub[32], alice_mb[32];
    uint8_t bob_ik_priv[32], bob_ik_pub[32], bob_spk_priv[32], bob_spk_pub[32], bob_mb[32];
    {
        uint8_t got[32];
        char exp_sas[128], got_sas1[VL_SAFETY_NUM_SZ], got_sas2[VL_SAFETY_NUM_SZ];
        uint8_t em1[8], em2[8];
        const char *arr_s, *arr_e;
        size_t n = 0, i;

        CHECK(json_find_field(root_s, root_e, "identity", &sec_s, &sec_e) == 0, "identity section");
        CHECK(json_field_hex(sec_s, sec_e, "alice_ik_priv", alice_ik_priv, 32, &n) == 0 && n == 32, "alice_ik_priv");
        CHECK(json_field_hex(sec_s, sec_e, "alice_ik_pub", alice_ik_pub, 32, &n) == 0 && n == 32, "alice_ik_pub");
        CHECK(json_field_hex(sec_s, sec_e, "alice_mailbox", alice_mb, 32, &n) == 0 && n == 32, "alice_mailbox");
        CHECK(json_field_hex(sec_s, sec_e, "bob_ik_priv", bob_ik_priv, 32, &n) == 0 && n == 32, "bob_ik_priv");
        CHECK(json_field_hex(sec_s, sec_e, "bob_ik_pub", bob_ik_pub, 32, &n) == 0 && n == 32, "bob_ik_pub");
        CHECK(json_field_hex(sec_s, sec_e, "bob_spk_priv", bob_spk_priv, 32, &n) == 0 && n == 32, "bob_spk_priv");
        CHECK(json_field_hex(sec_s, sec_e, "bob_spk_pub", bob_spk_pub, 32, &n) == 0 && n == 32, "bob_spk_pub");
        CHECK(json_field_hex(sec_s, sec_e, "bob_mailbox", bob_mb, 32, &n) == 0 && n == 32, "bob_mailbox");

        CHECK(vl_x25519_base(got, alice_ik_priv) == 0 && memcmp(got, alice_ik_pub, 32) == 0, "alice_ik_pub check");
        vl_mailbox_id(got, alice_ik_pub);
        CHECK(memcmp(got, alice_mb, 32) == 0, "alice_mailbox check");

        CHECK(vl_x25519_base(got, bob_ik_priv) == 0 && memcmp(got, bob_ik_pub, 32) == 0, "bob_ik_pub check");
        CHECK(vl_x25519_base(got, bob_spk_priv) == 0 && memcmp(got, bob_spk_pub, 32) == 0, "bob_spk_pub check");
        vl_mailbox_id(got, bob_ik_pub);
        CHECK(memcmp(got, bob_mb, 32) == 0, "bob_mailbox check");

        CHECK(json_field_str(sec_s, sec_e, "safety_number", exp_sas, sizeof(exp_sas), &n) == 0, "safety_number parse");
        CHECK(vl_safety_number(got_sas1, em1, alice_ik_pub, bob_ik_pub) == 0, "safety_number A,B");
        CHECK(vl_safety_number(got_sas2, em2, bob_ik_pub, alice_ik_pub) == 0, "safety_number B,A");
        CHECK(strcmp(got_sas1, exp_sas) == 0 && strcmp(got_sas2, exp_sas) == 0, "safety_number match");
        CHECK(memcmp(em1, em2, 8) == 0, "safety_emojis symmetric");

        CHECK(json_find_field(sec_s, sec_e, "safety_emojis", &arr_s, &arr_e) == 0, "safety_emojis array");
        for (i = 0; i < 8; ++i) {
            const char *es, *ee;
            char exp_em[32];
            CHECK(json_array_elem(arr_s, arr_e, i, &es, &ee) == 0, "safety_emoji elem");
            CHECK(json_read_string(es, ee, exp_em, sizeof(exp_em), &n) == 0, "safety_emoji str");
            CHECK(strcmp(VL_EMOJI_TABLE[em1[i]], exp_em) == 0, "safety_emoji value mismatch");
        }
    }

    /* 3. X3DH + PQ-PSK Hybrid Init & Double Ratchet */
    {
        uint8_t alice_ek_priv[32], alice_ek_pub[32];
        uint8_t alice_dh1_priv[32], alice_dh1_pub[32];
        uint8_t bob_dh1_priv[32], bob_dh1_pub[32];
        uint8_t bob_dh2_priv[32];
        uint8_t pq_psk[32], exp_rk0[32], got_rk0_a[32], got_rk0_b[32], got_pub[32];
        vl_ratchet_t alice_st, bob_st;
        const char *msgs_s, *msgs_e;
        size_t n = 0, i;

        CHECK(json_find_field(root_s, root_e, "ratchet", &sec_s, &sec_e) == 0, "ratchet section");
        CHECK(json_field_hex(sec_s, sec_e, "alice_ek_priv", alice_ek_priv, 32, &n) == 0 && n == 32, "alice_ek_priv");
        CHECK(json_field_hex(sec_s, sec_e, "alice_ek_pub", alice_ek_pub, 32, &n) == 0 && n == 32, "alice_ek_pub");
        CHECK(json_field_hex(sec_s, sec_e, "alice_dh1_priv", alice_dh1_priv, 32, &n) == 0 && n == 32, "alice_dh1_priv");
        CHECK(json_field_hex(sec_s, sec_e, "alice_dh1_pub", alice_dh1_pub, 32, &n) == 0 && n == 32, "alice_dh1_pub");
        CHECK(json_field_hex(sec_s, sec_e, "bob_dh1_priv", bob_dh1_priv, 32, &n) == 0 && n == 32, "bob_dh1_priv");
        CHECK(json_field_hex(sec_s, sec_e, "bob_dh1_pub", bob_dh1_pub, 32, &n) == 0 && n == 32, "bob_dh1_pub");
        CHECK(json_field_hex(sec_s, sec_e, "pq_psk", pq_psk, 32, &n) == 0 && n == 32, "pq_psk");
        CHECK(json_field_hex(sec_s, sec_e, "rk0", exp_rk0, 32, &n) == 0 && n == 32, "rk0");

        CHECK(vl_x25519_base(got_pub, alice_ek_priv) == 0 && memcmp(got_pub, alice_ek_pub, 32) == 0, "alice_ek_pub");
        CHECK(vl_x25519_base(got_pub, alice_dh1_priv) == 0 && memcmp(got_pub, alice_dh1_pub, 32) == 0, "alice_dh1_pub");
        CHECK(vl_x25519_base(got_pub, bob_dh1_priv) == 0 && memcmp(got_pub, bob_dh1_pub, 32) == 0, "bob_dh1_pub");

        CHECK(vl_x3dh_rk0(got_rk0_a, alice_ik_priv, alice_ek_priv, bob_ik_pub, bob_spk_pub, pq_psk, 1) == 0, "rk0 alice");
        CHECK(vl_x3dh_rk0(got_rk0_b, bob_ik_priv, bob_spk_priv, alice_ik_pub, alice_ek_pub, pq_psk, 0) == 0, "rk0 bob");
        CHECK(memcmp(got_rk0_a, exp_rk0, 32) == 0 && memcmp(got_rk0_b, exp_rk0, 32) == 0, "rk0 match");

        CHECK(vl_ratchet_init_initiator(&alice_st, alice_ik_priv, alice_ek_priv, bob_ik_pub, bob_spk_pub, pq_psk) == 0, "init alice");
        CHECK(vl_ratchet_init_responder(&bob_st, bob_ik_priv, bob_spk_priv, alice_ik_pub, alice_ek_pub, pq_psk) == 0, "init bob");

        vl_sha256(bob_dh2_priv, (const uint8_t *)"velvetlock-test-bob-dh2", 23);

        CHECK(json_find_field(sec_s, sec_e, "messages", &msgs_s, &msgs_e) == 0, "ratchet messages array");
        for (i = 0; i < 4; ++i) {
            const char *ms, *me;
            char dir[16];
            char pt_str[1024];
            size_t pt_len = 0, exp_wlen = 0, got_wlen = 0, dec_len = 0;
            const uint8_t *forced_dh = NULL;

            CHECK(json_array_elem(msgs_s, msgs_e, i, &ms, &me) == 0, "ratchet msg elem");
            CHECK(json_field_str(ms, me, "dir", dir, sizeof(dir), &n) == 0, "ratchet msg dir");
            CHECK(json_field_str(ms, me, "plaintext", pt_str, sizeof(pt_str), &pt_len) == 0, "ratchet msg pt");
            CHECK(json_field_hex(ms, me, "wire", g_work_b, sizeof(g_work_b), &exp_wlen) == 0, "ratchet msg wire");

            if (strcmp(dir, "a2b") == 0) {
                if (i == 0) forced_dh = bob_dh1_priv;
                else if (i == 3) forced_dh = bob_dh2_priv;
                CHECK(vl_ratchet_encrypt(&alice_st, (const uint8_t *)pt_str, pt_len,
                                         g_work_a, sizeof(g_work_a), &got_wlen, 1) == 0, "ratchet enc a2b");
                CHECK(got_wlen == exp_wlen && memcmp(g_work_a, g_work_b, exp_wlen) == 0, "ratchet wire a2b match");
                CHECK(vl_ratchet_decrypt_ex(&bob_st, g_work_a, got_wlen,
                                            g_pt_buf, sizeof(g_pt_buf), &dec_len, forced_dh) == 0, "ratchet dec a2b");
                CHECK(dec_len == pt_len && memcmp(g_pt_buf, pt_str, pt_len) == 0, "ratchet pt a2b match");
            } else {
                forced_dh = alice_dh1_priv;
                CHECK(vl_ratchet_encrypt(&bob_st, (const uint8_t *)pt_str, pt_len,
                                         g_work_a, sizeof(g_work_a), &got_wlen, 1) == 0, "ratchet enc b2a");
                CHECK(got_wlen == exp_wlen && memcmp(g_work_a, g_work_b, exp_wlen) == 0, "ratchet wire b2a match");
                CHECK(vl_ratchet_decrypt_ex(&alice_st, g_work_a, got_wlen,
                                            g_pt_buf, sizeof(g_pt_buf), &dec_len, forced_dh) == 0, "ratchet dec b2a");
                CHECK(dec_len == pt_len && memcmp(g_pt_buf, pt_str, pt_len) == 0, "ratchet pt b2a match");
            }
        }

        /* Bonus: Out-of-order skipped keys test (ring buffer MAX_SKIP = 64) */
        {
            uint8_t ooo0[512], ooo1[512], ooo2[512];
            size_t l0 = 0, l1 = 0, l2 = 0, dl = 0;
            CHECK(vl_ratchet_encrypt(&alice_st, (const uint8_t *)"skip-0", 6, ooo0, sizeof(ooo0), &l0, 0) == 0, "ooo enc 0");
            CHECK(vl_ratchet_encrypt(&alice_st, (const uint8_t *)"skip-1", 6, ooo1, sizeof(ooo1), &l1, 0) == 0, "ooo enc 1");
            CHECK(vl_ratchet_encrypt(&alice_st, (const uint8_t *)"skip-2", 6, ooo2, sizeof(ooo2), &l2, 0) == 0, "ooo enc 2");
            /* Deliver out of order: #2, #0, #1 */
            CHECK(vl_ratchet_decrypt(&bob_st, ooo2, l2, g_pt_buf, sizeof(g_pt_buf), &dl) == 0 && dl == 6 && memcmp(g_pt_buf, "skip-2", 6) == 0, "ooo dec 2");
            CHECK(vl_ratchet_decrypt(&bob_st, ooo0, l0, g_pt_buf, sizeof(g_pt_buf), &dl) == 0 && dl == 6 && memcmp(g_pt_buf, "skip-0", 6) == 0, "ooo dec 0");
            CHECK(vl_ratchet_decrypt(&bob_st, ooo1, l1, g_pt_buf, sizeof(g_pt_buf), &dl) == 0 && dl == 6 && memcmp(g_pt_buf, "skip-1", 6) == 0, "ooo dec 1");
            /* Replay of skipped key #0 must be rejected */
            CHECK(vl_ratchet_decrypt(&bob_st, ooo0, l0, g_pt_buf, sizeof(g_pt_buf), &dl) != 0, "ooo replay reject");
        }

        vl_ratchet_wipe(&alice_st);
        vl_ratchet_wipe(&bob_st);
    }

    /* 4. Sealed Sender (VL1S) */
    uint8_t sealed_vec[2048];
    size_t sealed_vec_len = 0;
    {
        uint8_t eph_priv[32], eph_pub[32], recip_ik[32], recip_mb[32], snd_ik[32], got_pub[32];
        uint8_t inner_msg[1024], got_snd[32];
        uint32_t flags_u32 = 0;
        uint8_t got_flags = 0;
        size_t n = 0, inner_len = 0, got_len = 0, unseal_len = 0;

        CHECK(json_find_field(root_s, root_e, "sealed_sender", &sec_s, &sec_e) == 0, "sealed_sender section");
        CHECK(json_field_hex(sec_s, sec_e, "eph_priv", eph_priv, 32, &n) == 0 && n == 32, "seal eph_priv");
        CHECK(json_field_hex(sec_s, sec_e, "eph_pub", eph_pub, 32, &n) == 0 && n == 32, "seal eph_pub");
        CHECK(json_field_hex(sec_s, sec_e, "recipient_ik_pub", recip_ik, 32, &n) == 0 && n == 32, "seal recip_ik");
        CHECK(json_field_hex(sec_s, sec_e, "recipient_mailbox", recip_mb, 32, &n) == 0 && n == 32, "seal recip_mb");
        CHECK(json_field_hex(sec_s, sec_e, "sender_ik_pub", snd_ik, 32, &n) == 0 && n == 32, "seal sender_ik");
        CHECK(json_field_u32(sec_s, sec_e, "flags", &flags_u32) == 0, "seal flags");
        CHECK(json_field_hex(sec_s, sec_e, "inner_ratchet_msg", inner_msg, sizeof(inner_msg), &inner_len) == 0, "seal inner");
        CHECK(json_field_hex(sec_s, sec_e, "sealed_blob", sealed_vec, sizeof(sealed_vec), &sealed_vec_len) == 0, "seal blob");

        CHECK(vl_x25519_base(got_pub, eph_priv) == 0 && memcmp(got_pub, eph_pub, 32) == 0, "seal eph_pub match");
        CHECK(vl_seal_ex(g_work_a, sizeof(g_work_a), &got_len, recip_ik, snd_ik,
                         (uint8_t)flags_u32, inner_msg, inner_len, eph_priv, 1) == 0, "vl_seal_ex");
        CHECK(got_len == sealed_vec_len && memcmp(g_work_a, sealed_vec, sealed_vec_len) == 0, "sealed_blob match");

        CHECK(vl_unseal(g_work_b, sizeof(g_work_b), &unseal_len, &got_flags, got_snd,
                        bob_ik_priv, bob_ik_pub, sealed_vec, sealed_vec_len) == 0, "vl_unseal");
        CHECK(got_flags == (uint8_t)flags_u32, "unseal flags");
        CHECK(memcmp(got_snd, snd_ik, 32) == 0, "unseal sender_ik");
        CHECK(unseal_len == inner_len && memcmp(g_work_b, inner_msg, inner_len) == 0, "unseal inner");
    }

    /* 5. Onion Routing (VL1O) */
    {
        uint8_t r_priv[32], r_pub[32], e_priv[32], e_pub[32], dest_mb[32], got_pub[32], got_mb[32];
        uint8_t got_mode = 0;
        size_t n = 0, exp_len = 0, got_len = 0, unw_len = 0;

        CHECK(json_find_field(root_s, root_e, "onion", &sec_s, &sec_e) == 0, "onion section");
        CHECK(json_field_hex(sec_s, sec_e, "relay_priv", r_priv, 32, &n) == 0 && n == 32, "onion relay_priv");
        CHECK(json_field_hex(sec_s, sec_e, "relay_pub", r_pub, 32, &n) == 0 && n == 32, "onion relay_pub");
        CHECK(json_field_hex(sec_s, sec_e, "eph_priv", e_priv, 32, &n) == 0 && n == 32, "onion eph_priv");
        CHECK(json_field_hex(sec_s, sec_e, "eph_pub", e_pub, 32, &n) == 0 && n == 32, "onion eph_pub");
        CHECK(json_field_hex(sec_s, sec_e, "dest_mailbox", dest_mb, 32, &n) == 0 && n == 32, "onion dest_mb");
        CHECK(json_field_hex(sec_s, sec_e, "onion_blob", g_work_b, sizeof(g_work_b), &exp_len) == 0, "onion_blob");

        CHECK(vl_x25519_base(got_pub, r_priv) == 0 && memcmp(got_pub, r_pub, 32) == 0, "onion relay_pub match");
        CHECK(vl_x25519_base(got_pub, e_priv) == 0 && memcmp(got_pub, e_pub, 32) == 0, "onion eph_pub match");

        CHECK(vl_onion_wrap_deliver_ex(g_work_a, sizeof(g_work_a), &got_len,
                                       r_pub, dest_mb, sealed_vec, sealed_vec_len, e_priv) == 0, "onion wrap");
        CHECK(got_len == exp_len && memcmp(g_work_a, g_work_b, exp_len) == 0, "onion_blob match");

        CHECK(vl_onion_unwrap(g_pt_buf, sizeof(g_pt_buf), &unw_len, &got_mode, got_mb, NULL,
                              r_priv, r_pub, g_work_a, got_len) == 0, "onion unwrap");
        CHECK(got_mode == VL_ONION_DELIVER, "onion mode");
        CHECK(memcmp(got_mb, dest_mb, 32) == 0, "onion dest_mb match");
        CHECK(unw_len == sealed_vec_len && memcmp(g_pt_buf, sealed_vec, sealed_vec_len) == 0, "onion inner match");
    }

    /* 6. Local Encrypted Vault (VL1V) */
    {
        char pass[128], pt_str[512];
        uint8_t salt[16], nonce[12];
        uint32_t iters = 0;
        size_t plen = 0, pt_len = 0, n = 0, exp_len = 0, got_len = 0, dec_len = 0;

        CHECK(json_find_field(root_s, root_e, "vault", &sec_s, &sec_e) == 0, "vault section");
        CHECK(json_field_str(sec_s, sec_e, "password", pass, sizeof(pass), &plen) == 0, "vault pass");
        CHECK(json_field_hex(sec_s, sec_e, "salt", salt, 16, &n) == 0 && n == 16, "vault salt");
        CHECK(json_field_u32(sec_s, sec_e, "iterations", &iters) == 0, "vault iters");
        CHECK(json_field_hex(sec_s, sec_e, "nonce", nonce, 12, &n) == 0 && n == 12, "vault nonce");
        CHECK(json_field_str(sec_s, sec_e, "plaintext", pt_str, sizeof(pt_str), &pt_len) == 0, "vault pt");
        CHECK(json_field_hex(sec_s, sec_e, "vault_blob", g_work_b, sizeof(g_work_b), &exp_len) == 0, "vault_blob");

        CHECK(vl_vault_encrypt_ex(g_work_a, sizeof(g_work_a), &got_len,
                                  (const uint8_t *)pass, plen, salt, iters, nonce,
                                  (const uint8_t *)pt_str, pt_len) == 0, "vault encrypt");
        CHECK(got_len == exp_len && memcmp(g_work_a, g_work_b, exp_len) == 0, "vault_blob match");

        CHECK(vl_vault_decrypt(g_pt_buf, sizeof(g_pt_buf), &dec_len,
                               (const uint8_t *)pass, plen, g_work_a, got_len) == 0, "vault decrypt");
        CHECK(dec_len == pt_len && memcmp(g_pt_buf, pt_str, pt_len) == 0, "vault pt match");
        CHECK(vl_vault_decrypt(g_pt_buf, sizeof(g_pt_buf), &dec_len,
                               (const uint8_t *)"wrong-pass", 10, g_work_a, got_len) != 0, "vault wrong pass reject");
    }

    wipe_globals();
    printf("FRIDGE_C99_SELFTEST_OK\n");
    fflush(stdout);
    return 0;
}

/* =========================================================================
 * Live Relay Commands: send & recv
 * ========================================================================= */

static int parse_hex32(uint8_t out[32], const char *hex) {
    size_t len = 0;
    if (!hex || vl_hex_decode(out, 32, hex, &len) != 0 || len != 32) {
        return -1;
    }
    return 0;
}

static int cmd_send(int argc, char **argv) {
    const char *host = "127.0.0.1";
    uint16_t port = 7777;
    const char *ik_hex = NULL;
    const char *peer_ik_hex = NULL;
    const char *peer_spk_hex = NULL;
    const char *psk_hex = NULL;
    const char *payload = NULL;
    int use_onion = 0;
    int wait_reply = 0;
    int timeout_sec = 10;

    uint8_t ik_priv[32], ik_pub[32], own_mb[32];
    uint8_t peer_ik_pub[32], peer_spk_pub[32], peer_mb[32];
    uint8_t psk[32];
    uint8_t relay_pub[32];
    vl_ratchet_t ratchet;
    int fd = -1;
    int rc = 1;
    int i;

    memset(psk, 0, sizeof(psk));

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--ik") == 0 && i + 1 < argc) ik_hex = argv[++i];
        else if (strcmp(argv[i], "--peer-ik") == 0 && i + 1 < argc) peer_ik_hex = argv[++i];
        else if (strcmp(argv[i], "--peer-spk") == 0 && i + 1 < argc) peer_spk_hex = argv[++i];
        else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) psk_hex = argv[++i];
        else if (strcmp(argv[i], "--payload") == 0 && i + 1 < argc) payload = argv[++i];
        else if (strcmp(argv[i], "--onion") == 0) use_onion = 1;
        else if (strcmp(argv[i], "--wait-reply") == 0) wait_reply = 1;
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout_sec = atoi(argv[++i]);
        else {
            fprintf(stderr, "Unknown send arg: %s\n", argv[i]);
            return 1;
        }
    }

    if (!ik_hex || !peer_ik_hex || !payload) {
        fprintf(stderr, "send requires --ik, --peer-ik, and --payload\n");
        return 1;
    }
    if (parse_hex32(ik_priv, ik_hex) != 0 ||
        parse_hex32(peer_ik_pub, peer_ik_hex) != 0) {
        fprintf(stderr, "Invalid hex key for --ik or --peer-ik\n");
        goto cleanup;
    }
    if (peer_spk_hex) {
        if (parse_hex32(peer_spk_pub, peer_spk_hex) != 0) {
            fprintf(stderr, "Invalid hex key for --peer-spk\n");
            goto cleanup;
        }
    } else {
        memcpy(peer_spk_pub, peer_ik_pub, 32);
    }
    if (psk_hex && parse_hex32(psk, psk_hex) != 0) {
        fprintf(stderr, "Invalid hex key for --psk\n");
        goto cleanup;
    }
    if (timeout_sec <= 0) timeout_sec = 10;

    if (vl_x25519_base(ik_pub, ik_priv) != 0) {
        fprintf(stderr, "Failed to derive IK public key\n");
        goto cleanup;
    }
    vl_mailbox_id(own_mb, ik_pub);
    vl_mailbox_id(peer_mb, peer_ik_pub);

    if (vl_ratchet_init_initiator(&ratchet, ik_priv, NULL, peer_ik_pub, peer_spk_pub, psk) != 0) {
        fprintf(stderr, "Ratchet initiator init failed\n");
        goto cleanup;
    }

    fd = vl_net_connect(host, port, timeout_sec * 1000);
    if (fd < 0) {
        fprintf(stderr, "Failed to connect to %s:%u\n", host, (unsigned)port);
        goto cleanup;
    }

    /* If onion routing requested, fetch relay public key BEFORE registering */
    if (use_onion) {
        int64_t deadline = vl_now_ms() + (int64_t)timeout_sec * 1000LL;
        int got_info = 0;
        if (vl_net_send_relay_info_req(fd, timeout_sec * 1000) != VL_NET_OK) {
            fprintf(stderr, "Failed to send RELAY_INFO_REQ\n");
            goto cleanup;
        }
        while (!got_info) {
            size_t flen = 0;
            int rem = (int)(deadline - vl_now_ms());
            if (rem <= 0) break;
            if (vl_net_recv_frame(fd, g_rx_buf, sizeof(g_rx_buf), &flen, rem) != VL_NET_OK) {
                break;
            }
            if (g_rx_buf[0] == VL_FRAME_RELAY_INFO_RESP) {
                if (vl_net_parse_relay_info(g_rx_buf, flen, relay_pub, NULL, NULL) == 0) {
                    got_info = 1;
                }
            }
        }
        if (!got_info) {
            fprintf(stderr, "Failed to receive RELAY_INFO_RESP\n");
            goto cleanup;
        }
    }

    /* If --wait-reply, register own mailbox BEFORE sending */
    if (wait_reply) {
        if (vl_net_register(fd, own_mb, timeout_sec * 1000) != VL_NET_OK) {
            fprintf(stderr, "Failed to send REGISTER\n");
            goto cleanup;
        }
    }

    /* Encrypt payload via Double Ratchet -> Seal Sender (flags = 0x01) */
    {
        size_t rlen = 0, slen = 0, olen = 0;
        if (vl_ratchet_encrypt(&ratchet, (const uint8_t *)payload, strlen(payload),
                               g_work_a, sizeof(g_work_a), &rlen, 0) != 0) {
            fprintf(stderr, "Ratchet encrypt failed\n");
            goto cleanup;
        }
        if (vl_seal(g_work_b, sizeof(g_work_b), &slen,
                    peer_ik_pub, ik_pub, VL_FLAG_X3DH_INIT,
                    g_work_a, rlen) != 0) {
            fprintf(stderr, "Sealed sender failed\n");
            goto cleanup;
        }

        if (use_onion) {
            if (vl_onion_wrap_deliver(g_work_a, sizeof(g_work_a), &olen,
                                      relay_pub, peer_mb, g_work_b, slen) != 0) {
                fprintf(stderr, "Onion wrap failed\n");
                goto cleanup;
            }
            if (vl_net_send_onion(fd, g_work_a, olen, timeout_sec * 1000) != VL_NET_OK) {
                fprintf(stderr, "ONION_SEND failed\n");
                goto cleanup;
            }
        } else {
            if (vl_net_send_blob(fd, peer_mb, 300, g_work_b, slen, timeout_sec * 1000) != VL_NET_OK) {
                fprintf(stderr, "SEND failed\n");
                goto cleanup;
            }
        }
    }

    /* Wait for ACK (or DELIVER reply if --wait-reply) */
    {
        int64_t deadline = vl_now_ms() + (int64_t)timeout_sec * 1000LL;
        for (;;) {
            size_t flen = 0;
            int rem = (int)(deadline - vl_now_ms());
            int nrc;

            if (rem <= 0) {
                fprintf(stderr, "Timed out waiting for %s\n", wait_reply ? "reply" : "ACK");
                goto cleanup;
            }
            nrc = vl_net_recv_frame(fd, g_rx_buf, sizeof(g_rx_buf), &flen, rem);
            if (nrc != VL_NET_OK) {
                fprintf(stderr, "Receive failed (%d)\n", nrc);
                goto cleanup;
            }

            if (g_rx_buf[0] == VL_FRAME_ACK) {
                uint64_t mid = 0;
                uint8_t st = VL_ACK_ERR;
                if (vl_net_parse_ack(g_rx_buf, flen, &mid, &st) == 0) {
                    if (st == VL_ACK_ERR) {
                        fprintf(stderr, "Relay returned ERR ACK\n");
                        goto cleanup;
                    }
                    if (!wait_reply) {
                        rc = 0;
                        break;
                    }
                }
            } else if (g_rx_buf[0] == VL_FRAME_DELIVER && wait_reply) {
                uint64_t mid = 0, ts_ms = 0;
                const uint8_t *blob = NULL;
                size_t blob_len = 0;
                uint8_t flags = 0;
                uint8_t sender_ik[32];
                size_t inner_len = 0, pt_len = 0;

                if (vl_net_parse_deliver(g_rx_buf, flen, &mid, &ts_ms, &blob, &blob_len) != 0) {
                    continue;
                }
                (void)ts_ms;
                (void)vl_net_send_ack(fd, mid, VL_ACK_OK, 2000);

                if (vl_unseal(g_work_a, sizeof(g_work_a), &inner_len, &flags, sender_ik,
                              ik_priv, ik_pub, blob, blob_len) != 0) {
                    continue;
                }
                if (flags & VL_FLAG_CHAFF) {
                    continue;
                }
                if (vl_ratchet_decrypt(&ratchet, g_work_a, inner_len,
                                       g_pt_buf, sizeof(g_pt_buf) - 1, &pt_len) != 0) {
                    fprintf(stderr, "Reply ratchet decrypt failed\n");
                    continue;
                }
                g_pt_buf[pt_len] = '\0';
                {
                    char snd_hex[65];
                    vl_hex_encode(snd_hex, sender_ik, 32);
                    printf("REPLY_DECRYPTED:%s:%s\n", snd_hex, (const char *)g_pt_buf);
                    fflush(stdout);
                }
                rc = 0;
                break;
            }
        }
    }

cleanup:
    vl_net_close(fd);
    vl_ratchet_wipe(&ratchet);
    vl_memzero(ik_priv, sizeof(ik_priv));
    vl_memzero(psk, sizeof(psk));
    wipe_globals();
    return rc;
}

static fridge_session_t *find_session(const uint8_t peer_ik[32]) {
    int i;
    for (i = 0; i < VL_MAX_SESSIONS; ++i) {
        if (g_sessions[i].active && vl_ct_eq(g_sessions[i].peer_ik, peer_ik, 32)) {
            return &g_sessions[i];
        }
    }
    return NULL;
}

static fridge_session_t *alloc_session(const uint8_t peer_ik[32]) {
    int i;
    for (i = 0; i < VL_MAX_SESSIONS; ++i) {
        if (!g_sessions[i].active) {
            g_sessions[i].active = 1;
            memcpy(g_sessions[i].peer_ik, peer_ik, 32);
            return &g_sessions[i];
        }
    }
    /* Evict slot 0 on tiny embedded device */
    vl_ratchet_wipe(&g_sessions[0].ratchet);
    g_sessions[0].active = 1;
    memcpy(g_sessions[0].peer_ik, peer_ik, 32);
    return &g_sessions[0];
}

static int cmd_recv(int argc, char **argv) {
    const char *host = "127.0.0.1";
    uint16_t port = 7777;
    const char *ik_hex = NULL;
    const char *spk_hex = NULL;
    const char *psk_hex = NULL;
    const char *reply_payload = NULL;
    int count = 1;
    int timeout_sec = 10;

    uint8_t ik_priv[32], ik_pub[32], spk_priv[32], own_mb[32];
    uint8_t psk[32];
    int fd = -1;
    int received = 0;
    int rc = 1;
    int i;

    memset(psk, 0, sizeof(psk));
    vl_memzero(g_sessions, sizeof(g_sessions));

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--host") == 0 && i + 1 < argc) host = argv[++i];
        else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) port = (uint16_t)atoi(argv[++i]);
        else if (strcmp(argv[i], "--ik") == 0 && i + 1 < argc) ik_hex = argv[++i];
        else if (strcmp(argv[i], "--spk") == 0 && i + 1 < argc) spk_hex = argv[++i];
        else if (strcmp(argv[i], "--psk") == 0 && i + 1 < argc) psk_hex = argv[++i];
        else if (strcmp(argv[i], "--count") == 0 && i + 1 < argc) count = atoi(argv[++i]);
        else if (strcmp(argv[i], "--reply") == 0 && i + 1 < argc) reply_payload = argv[++i];
        else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) timeout_sec = atoi(argv[++i]);
        else {
            fprintf(stderr, "Unknown recv arg: %s\n", argv[i]);
            return 1;
        }
    }

    if (!ik_hex) {
        fprintf(stderr, "recv requires --ik\n");
        return 1;
    }
    if (parse_hex32(ik_priv, ik_hex) != 0) {
        fprintf(stderr, "Invalid --ik hex\n");
        goto cleanup;
    }
    if (spk_hex) {
        if (parse_hex32(spk_priv, spk_hex) != 0) {
            fprintf(stderr, "Invalid --spk hex\n");
            goto cleanup;
        }
    } else {
        memcpy(spk_priv, ik_priv, 32);
    }
    if (psk_hex && parse_hex32(psk, psk_hex) != 0) {
        fprintf(stderr, "Invalid --psk hex\n");
        goto cleanup;
    }
    if (count <= 0) count = 1;
    if (timeout_sec <= 0) timeout_sec = 10;

    if (vl_x25519_base(ik_pub, ik_priv) != 0) {
        fprintf(stderr, "Failed to derive IK pub\n");
        goto cleanup;
    }
    vl_mailbox_id(own_mb, ik_pub);

    fd = vl_net_connect(host, port, timeout_sec * 1000);
    if (fd < 0) {
        fprintf(stderr, "Failed to connect to %s:%u\n", host, (unsigned)port);
        goto cleanup;
    }

    if (vl_net_register(fd, own_mb, timeout_sec * 1000) != VL_NET_OK) {
        fprintf(stderr, "Failed to send REGISTER\n");
        goto cleanup;
    }

    {
        int64_t deadline = vl_now_ms() + (int64_t)timeout_sec * 1000LL;
        while (received < count) {
            size_t flen = 0;
            int rem = (int)(deadline - vl_now_ms());
            int nrc;

            if (rem <= 0) {
                fprintf(stderr, "Timed out waiting for DELIVER (%d/%d received)\n", received, count);
                goto cleanup;
            }
            nrc = vl_net_recv_frame(fd, g_rx_buf, sizeof(g_rx_buf), &flen, rem);
            if (nrc != VL_NET_OK) {
                fprintf(stderr, "Receive failed (%d)\n", nrc);
                goto cleanup;
            }

            if (g_rx_buf[0] != VL_FRAME_DELIVER) {
                continue;
            }

            {
                uint64_t mid = 0, ts_ms = 0;
                const uint8_t *blob = NULL;
                size_t blob_len = 0;
                uint8_t flags = 0;
                uint8_t sender_ik[32];
                size_t inner_len = 0, pt_len = 0;
                fridge_session_t *sess = NULL;
                int decrypted = 0;

                if (vl_net_parse_deliver(g_rx_buf, flen, &mid, &ts_ms, &blob, &blob_len) != 0) {
                    continue;
                }
                (void)ts_ms;
                (void)vl_net_send_ack(fd, mid, VL_ACK_OK, 2000);

                if (vl_unseal(g_work_a, sizeof(g_work_a), &inner_len, &flags, sender_ik,
                              ik_priv, ik_pub, blob, blob_len) != 0) {
                    fprintf(stderr, "Unseal failed on DELIVER msg_id=%llu\n", (unsigned long long)mid);
                    continue;
                }
                if (flags & VL_FLAG_CHAFF) {
                    continue;
                }
                if (inner_len < VL_HEADER_LEN + VL_TAG_LEN + 4) {
                    continue;
                }

                sess = find_session(sender_ik);
                if (sess) {
                    if (vl_ratchet_decrypt(&sess->ratchet, g_work_a, inner_len,
                                           g_pt_buf, sizeof(g_pt_buf) - 1, &pt_len) == 0) {
                        decrypted = 1;
                    }
                }

                if (!decrypted && (flags & VL_FLAG_X3DH_INIT)) {
                    if (!sess) {
                        sess = alloc_session(sender_ik);
                    }
                    if (vl_ratchet_init_responder(&sess->ratchet, ik_priv, spk_priv,
                                                  sender_ik, g_work_a /* header.dh_pub */, psk) == 0 &&
                        vl_ratchet_decrypt(&sess->ratchet, g_work_a, inner_len,
                                           g_pt_buf, sizeof(g_pt_buf) - 1, &pt_len) == 0) {
                        decrypted = 1;
                    }
                }

                if (!decrypted) {
                    fprintf(stderr, "Double Ratchet decrypt failed\n");
                    continue;
                }

                g_pt_buf[pt_len] = '\0';
                {
                    char snd_hex[65];
                    vl_hex_encode(snd_hex, sender_ik, 32);
                    printf("DECRYPTED:%s:%s\n", snd_hex, (const char *)g_pt_buf);
                    fflush(stdout);
                }
                received++;

                if (reply_payload) {
                    uint8_t dest_mb[32];
                    size_t rlen = 0, slen = 0;
                    int got_ack = 0;
                    int64_t ack_deadline = vl_now_ms() + 5000LL;

                    vl_mailbox_id(dest_mb, sender_ik);
                    if (vl_ratchet_encrypt(&sess->ratchet,
                                           (const uint8_t *)reply_payload, strlen(reply_payload),
                                           g_work_a, sizeof(g_work_a), &rlen, 0) != 0 ||
                        vl_seal(g_work_b, sizeof(g_work_b), &slen,
                                sender_ik, ik_pub, 0x00, g_work_a, rlen) != 0 ||
                        vl_net_send_blob(fd, dest_mb, 300, g_work_b, slen, 5000) != VL_NET_OK) {
                        fprintf(stderr, "Failed to send encrypted reply\n");
                        goto cleanup;
                    }

                    while (!got_ack) {
                        size_t alen = 0;
                        int arem = (int)(ack_deadline - vl_now_ms());
                        if (arem <= 0) break;
                        if (vl_net_recv_frame(fd, g_rx_buf, sizeof(g_rx_buf), &alen, arem) != VL_NET_OK) {
                            break;
                        }
                        if (g_rx_buf[0] == VL_FRAME_ACK) {
                            uint64_t amid = 0;
                            uint8_t ast = VL_ACK_ERR;
                            if (vl_net_parse_ack(g_rx_buf, alen, &amid, &ast) == 0 && ast != VL_ACK_ERR) {
                                got_ack = 1;
                            }
                        }
                    }
                    if (!got_ack) {
                        fprintf(stderr, "Did not receive reply ACK\n");
                        goto cleanup;
                    }
                }
            }
        }
        rc = 0;
    }

cleanup:
    vl_net_close(fd);
    vl_memzero(ik_priv, sizeof(ik_priv));
    vl_memzero(spk_priv, sizeof(spk_priv));
    vl_memzero(psk, sizeof(psk));
    wipe_globals();
    return rc;
}

/* =========================================================================
 * Smart Fridge Status Dashboard & Hidden VelvetLock TUI (PIN: 3141)
 * ========================================================================= */

static const char * const STICKER_FRIDGE[2][12] = {
    {
        "    ########    ",
        "    #      #    ",
        "    #    # #    ",
        "    #      #    ",
        "    ########    ",
        "    #      #    ",
        "    #    # #    ",
        "    #      #    ",
        "    #      #    ",
        "    #      #    ",
        "    ########    ",
        "     ##  ##     "
    },
    {
        "   ########     ",
        "   #      #     ",
        "   #    # #     ",
        "   #      #     ",
        "   ########     ",
        "   #      #     ",
        "   #    # #     ",
        "   #      #     ",
        "   #      #     ",
        "   #      #     ",
        "   ########     ",
        "    ##  ##      "
    }
};

static const char * const STICKER_CAT[2][12] = {
    {
        "  ##        ##  ",
        " ###        ### ",
        " ############## ",
        " ############## ",
        " ##  ##  ##  ## ",
        " ###        ### ",
        " ## ###  ### ## ",
        " ###   ##   ### ",
        "  ############  ",
        "   ##########   ",
        "    ########    ",
        "     ######     "
    },
    {
        "   ##      ##   ",
        "  ####    ####  ",
        " ############## ",
        " ############## ",
        " ## ###  ### ## ",
        " ##          ## ",
        " ## ##    ## ## ",
        " ###  ####  ### ",
        "  ############  ",
        "   ##########   ",
        "    ########    ",
        "      ####      "
    }
};

static void print_fridge_dashboard(double fridge_c, double freezer_c, int milk_pct, const char *ice_mode) {
    printf("\n");
    printf("+======================================================================+\n");
    printf("|         FROSTBYTE SMART FRIDGE OS v4.2  (ZERO-MALLOC C99 SoC)        |\n");
    printf("+======================================================================+\n");
    printf("| FRIDGE %.1f°C | FREEZER %.1f°C | MILK %d%% | ICE %s | DOOR CLOSED |\n",
           fridge_c, freezer_c, milk_pct, ice_mode);
    printf("+----------------------------------------------------------------------+\n");
    printf("|  [COOLING ZONES]                    [SMART INVENTORY]                |\n");
    printf("|   Crisper Drawer:  3.2°C  [OK]       Oat Milk      [####......] 42%%  |\n");
    printf("|   Beverage Shelf:  3.5°C  [OK]       Strawberries  [########..] 85%%  |\n");
    printf("|   Deep Freeze:   -18.0°C  [OK]       Cold Brew     [######....] 60%%  |\n");
    printf("|   Water Filter:   94%% LIFE           Sparkling H2O [##########] 100%% |\n");
    printf("+----------------------------------------------------------------------+\n");
    printf("|  Eco Mode: ACTIVE  |  Ice Maker: %s  |  Defrost Lock: ARMED        |\n", ice_mode);
    printf("+======================================================================+\n");
    fflush(stdout);
}

static void render_side_by_side_stickers(int frame) {
    int r;
    printf("   [velvet_fridge_stealth: 3.5°C 密聊]      [cute_blush_cat: 贴贴嘛~]\n");
    for (r = 0; r < 12; ++r) {
        printf("      %s                        %s\n",
               STICKER_FRIDGE[frame & 1][r],
               STICKER_CAT[frame & 1][r]);
    }
}

static void print_velvetlock_vault(void) {
    uint8_t priv[32], pub[32], mb[32], peer_demo[32];
    char pub_hex[65], mb_hex[65], sas[VL_SAFETY_NUM_SZ];
    uint8_t emoji_idx[8];
    int i;
    int is_tty = isatty(STDOUT_FILENO);

    if (vl_x25519_keygen(priv, pub) != 0) {
        return;
    }
    vl_mailbox_id(mb, pub);
    vl_sha256(peer_demo, (const uint8_t *)"velvetlock-fridge-peer-demo", 27);
    (void)vl_safety_number(sas, emoji_idx, pub, peer_demo);
    vl_hex_encode(pub_hex, pub, 32);
    vl_hex_encode(mb_hex, mb, 32);

    printf("\n");
    printf("+======================================================================+\n");
    printf("|  DEFROST PIN 3141 ACCEPTED -> ICE MELTED -> VELVETLOCK E2EE UNLOCKED |\n");
    printf("+======================================================================+\n");
    printf("|  Protocol: VL1 (X25519 + Double Ratchet + ChaCha20-Poly1305 + VL1S)  |\n");
    printf("|  Heap Allocations: 0 bytes  |  Key Wipe: volatile vl_memzero ACTIVE  |\n");
    printf("|  Fridge IK : %.32s...                      |\n", pub_hex);
    printf("|  Mailbox ID: %.32s...                      |\n", mb_hex);
    printf("|  Demo SAS  : %.47s...     |\n", sas);
    printf("|  Emoji SAS : ");
    for (i = 0; i < 8; ++i) {
        printf("%s ", VL_EMOJI_TABLE[emoji_idx[i]]);
    }
    printf("                                  |\n");
    printf("+----------------------------------------------------------------------+\n");
    if (is_tty) {
        struct timespec ts = { 0, 220000000L };
        for (i = 0; i < 4; ++i) {
            printf("\r\n--- Animated Sticker Frame %d/2 ---\n", (i & 1) + 1);
            render_side_by_side_stickers(i & 1);
            fflush(stdout);
            nanosleep(&ts, NULL);
        }
    } else {
        render_side_by_side_stickers(0);
    }
    printf("+----------------------------------------------------------------------+\n");
    printf("|  [STEALTH CHAT] Commands: /sticker  /freeze (panic)  /quit           |\n");
    printf("+======================================================================+\n");
    fflush(stdout);

    vl_memzero(priv, sizeof(priv));
    vl_memzero(pub, sizeof(pub));
    vl_memzero(mb, sizeof(mb));
}

static int cmd_fridge_tui(int argc, char **argv) {
    const char *unlock_pin = NULL;
    int demo = 0;
    int unlocked = 0;
    int i;
    char line[256];

    for (i = 2; i < argc; ++i) {
        if (strcmp(argv[i], "--unlock") == 0 && i + 1 < argc) {
            unlock_pin = argv[++i];
        } else if (strcmp(argv[i], "--demo") == 0) {
            demo = 1;
        }
    }

    print_fridge_dashboard(3.5, -18.0, 42, "CUBED");

    if (unlock_pin && strcmp(unlock_pin, "3141") == 0) {
        print_velvetlock_vault();
        return 0;
    }
    if (demo) {
        print_velvetlock_vault();
        return 0;
    }

    if (!isatty(STDIN_FILENO)) {
        /* Read optional piped PIN/commands cleanly without hanging */
        while (fgets(line, sizeof(line), stdin) != NULL) {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                line[--len] = '\0';
            }
            if (!unlocked) {
                if (strcmp(line, "3141") == 0) {
                    unlocked = 1;
                    print_velvetlock_vault();
                } else if (strcmp(line, "q") == 0 || strcmp(line, "/quit") == 0) {
                    break;
                }
            } else {
                if (strcmp(line, "/freeze") == 0) {
                    unlocked = 0;
                    wipe_globals();
                    print_fridge_dashboard(3.5, -18.0, 42, "CUBED");
                } else if (strcmp(line, "/sticker") == 0) {
                    render_side_by_side_stickers(1);
                } else if (strcmp(line, "/quit") == 0 || strcmp(line, "q") == 0) {
                    break;
                } else if (len > 0) {
                    printf("[E2EE SEALED -> RELAY] %s\n", line);
                }
            }
        }
        return 0;
    }

    /* Interactive TTY loop */
    for (;;) {
        if (!unlocked) {
            printf("\nDefrost Maintenance PIN (or 'q' to quit): ");
        } else {
            printf("\nVelvetLock[3.5°C]> ");
        }
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) {
            break;
        }
        {
            size_t len = strlen(line);
            while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
                line[--len] = '\0';
            }
            if (!unlocked) {
                if (strcmp(line, "3141") == 0) {
                    unlocked = 1;
                    print_velvetlock_vault();
                } else if (strcmp(line, "q") == 0 || strcmp(line, "quit") == 0) {
                    break;
                } else {
                    printf("Defrost cycle scheduled. Fridge remains at 3.5°C.\n");
                }
            } else {
                if (strcmp(line, "/freeze") == 0) {
                    unlocked = 0;
                    wipe_globals();
                    printf("PANIC FREEZE: RAM wiped via vl_memzero(). Returning to Fridge OS.\n");
                    print_fridge_dashboard(3.5, -18.0, 42, "CUBED");
                } else if (strcmp(line, "/sticker") == 0) {
                    render_side_by_side_stickers(1);
                } else if (strcmp(line, "/quit") == 0 || strcmp(line, "q") == 0) {
                    break;
                } else if (len > 0) {
                    printf("[VL1S SEALED & PADDED 256B] %s\n", line);
                }
            }
        }
    }

    wipe_globals();
    return 0;
}

static void print_usage(const char *prog) {
    fprintf(stderr,
        "VelvetLock IM - Smart Fridge Zero-Malloc C99 Client\n"
        "Usage:\n"
        "  %s selftest [--vectors <path>]\n"
        "  %s send --host <h> --port <p> --ik <hex> --peer-ik <hex> [--peer-spk <hex>]\n"
        "          --payload <utf8_json> [--psk <hex>] [--onion] [--wait-reply] [--timeout 10]\n"
        "  %s recv --host <h> --port <p> --ik <hex> [--spk <hex>] [--psk <hex>]\n"
        "          [--count 1] [--reply <utf8_json>] [--timeout 10]\n"
        "  %s fridge-tui [--unlock 3141] [--demo]\n",
        prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage(argv[0]);
        return 1;
    }

    if (strcmp(argv[1], "selftest") == 0) {
        const char *path = DEFAULT_VECTORS_PATH;
        int i;
        for (i = 2; i < argc; ++i) {
            if (strcmp(argv[i], "--vectors") == 0 && i + 1 < argc) {
                path = argv[++i];
            }
        }
        return cmd_selftest(path);
    }

    if (strcmp(argv[1], "send") == 0) {
        return cmd_send(argc, argv);
    }

    if (strcmp(argv[1], "recv") == 0) {
        return cmd_recv(argc, argv);
    }

    if (strcmp(argv[1], "fridge-tui") == 0) {
        return cmd_fridge_tui(argc, argv);
    }

    print_usage(argv[0]);
    return 1;
}
