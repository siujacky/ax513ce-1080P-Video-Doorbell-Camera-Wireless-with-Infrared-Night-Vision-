/*
 * cctv_crypto - hashes, HMAC / PBKDF2, Base64 / hex, constant-time compare and RNG (cctv-sd).
 *
 *   MD5 (HTTP Digest), SHA-1 (WS-Security, HMAC, WPA2), SHA-256, HMAC-SHA1 (RFC 2104),
 *   PBKDF2-HMAC-SHA1 (RFC 8018, WPA2 PSK), Base64 (RFC 4648), hex, ct_equal, random_bytes.
 *
 * Reference-style portable C: byte-wise loads (no alignment or endianness assumptions),
 * fixed-size state, no allocation, no global state apart from a log-once flag.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cctv_crypto.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

/* ================================================================== helpers */
static uint32_t rol32(uint32_t x, unsigned n) { return (x << n) | (x >> (32 - n)); }
static uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

static uint32_t get_le32(const uint8_t *p) {
    return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void put_le32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
    p[2] = (uint8_t)(v >> 16);
    p[3] = (uint8_t)(v >> 24);
}

/* ======================================== Merkle-Damgard buffering (shared) */
/* MD5, SHA-1 and SHA-256 all hash 64-byte blocks and finish with 0x80, zero fill and the
 * message length in bits as a 64-bit integer: little-endian for MD5, big-endian for SHA. */
typedef void (*block_fn)(uint32_t *h, const uint8_t *p);

static void md_update(uint32_t *h, uint64_t *len, uint8_t *buf, block_fn block,
                      const void *data, size_t n) {
    const uint8_t *p = data;
    size_t used = (size_t)(*len & 63);
    if (!n) return;
    *len += n;
    if (used) {
        size_t take = 64 - used < n ? 64 - used : n;
        memcpy(buf + used, p, take);
        p += take;
        n -= take;
        if (used + take < 64) return;
        block(h, buf);
    }
    for (; n >= 64; p += 64, n -= 64) block(h, p);
    if (n) memcpy(buf, p, n);
}

static void md_final(uint32_t *h, uint64_t len, uint8_t *buf, block_fn block, int big_endian) {
    size_t used = (size_t)(len & 63);
    uint64_t bits = len << 3;
    buf[used++] = 0x80;
    if (used > 56) {                                    /* no room for the length: extra block */
        memset(buf + used, 0, 64 - used);
        block(h, buf);
        used = 0;
    }
    memset(buf + used, 0, 56 - used);
    for (int i = 0; i < 8; i++)
        buf[56 + i] = (uint8_t)(big_endian ? bits >> (56 - 8 * i) : bits >> (8 * i));
    block(h, buf);
}

/* ==================================================================== SHA-1 */
static void sha1_block(uint32_t *h, const uint8_t *p) {
    uint32_t w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
    for (int i = 0; i < 16; i++) w[i] = get_be32(p + 4 * i);
    for (int i = 16; i < 80; i++) w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | (~b & d);          k = 0x5a827999; }
        else if (i < 40) { f = b ^ c ^ d;                   k = 0x6ed9eba1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8f1bbcdc; }
        else             { f = b ^ c ^ d;                   k = 0xca62c1d6; }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rol32(b, 30);
        b = a;
        a = t;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
}

void sha1_init(sha1_ctx *c) {
    static const uint32_t iv[5] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0 };
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
}

void sha1_update(sha1_ctx *c, const void *data, size_t len) {
    md_update(c->h, &c->len, c->buf, sha1_block, data, len);
}

void sha1_final(sha1_ctx *c, uint8_t out[20]) {
    md_final(c->h, c->len, c->buf, sha1_block, 1);
    for (int i = 0; i < 5; i++) put_be32(out + 4 * i, c->h[i]);
}

void sha1(const void *data, size_t len, uint8_t out[20]) {
    sha1_ctx c;
    sha1_init(&c);
    sha1_update(&c, data, len);
    sha1_final(&c, out);
}

/* ================================================================== SHA-256 */
static const uint32_t sha256_k[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static void sha256_block(uint32_t *h, const uint8_t *p) {
    uint32_t w[64], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], k = h[7];
    for (int i = 0; i < 16; i++) w[i] = get_be32(p + 4 * i);
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i - 15], 7) ^ ror32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ror32(w[i - 2], 17) ^ ror32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = k + (ror32(e, 6) ^ ror32(e, 11) ^ ror32(e, 25)) + ((e & f) ^ (~e & g)) +
                      sha256_k[i] + w[i];
        uint32_t t2 = (ror32(a, 2) ^ ror32(a, 13) ^ ror32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        k = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += k;
}

void sha256_init(sha256_ctx *c) {
    static const uint32_t iv[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                    0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 };
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
}

void sha256_update(sha256_ctx *c, const void *data, size_t len) {
    md_update(c->h, &c->len, c->buf, sha256_block, data, len);
}

void sha256_final(sha256_ctx *c, uint8_t out[32]) {
    md_final(c->h, c->len, c->buf, sha256_block, 1);
    for (int i = 0; i < 8; i++) put_be32(out + 4 * i, c->h[i]);
}

void sha256(const void *data, size_t len, uint8_t out[32]) {
    sha256_ctx c;
    sha256_init(&c);
    sha256_update(&c, data, len);
    sha256_final(&c, out);
}

/* ====================================================================== MD5 */
static const uint32_t md5_k[64] = {          /* floor(abs(sin(i + 1)) * 2^32) */
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};

static void md5_block(uint32_t *h, const uint8_t *p) {
    static const uint8_t rot[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
    uint32_t m[16], a = h[0], b = h[1], c = h[2], d = h[3];
    for (int i = 0; i < 16; i++) m[i] = get_le32(p + 4 * i);
    for (int i = 0; i < 64; i++) {
        uint32_t f;
        int g;
        switch (i >> 4) {                       /* four rounds of 16 steps */
        case 0:  f = (b & c) | (~b & d); g = i;                break;
        case 1:  f = (d & b) | (~d & c); g = (5 * i + 1) & 15; break;
        case 2:  f = b ^ c ^ d;          g = (3 * i + 5) & 15; break;
        default: f = c ^ (b | ~d);       g = (7 * i) & 15;     break;
        }
        f += a + md5_k[i] + m[g];
        a = d;
        d = c;
        c = b;
        b += rol32(f, rot[(i >> 4) * 4 + (i & 3)]);
    }
    h[0] += a; h[1] += b; h[2] += c; h[3] += d;
}

void md5_init(md5_ctx *c) {
    static const uint32_t iv[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 };
    memcpy(c->h, iv, sizeof iv);
    c->len = 0;
}

void md5_update(md5_ctx *c, const void *data, size_t len) {
    md_update(c->h, &c->len, c->buf, md5_block, data, len);
}

void md5_final(md5_ctx *c, uint8_t out[16]) {
    md_final(c->h, c->len, c->buf, md5_block, 0);
    for (int i = 0; i < 4; i++) put_le32(out + 4 * i, c->h[i]);
}

void md5(const void *data, size_t len, uint8_t out[16]) {
    md5_ctx c;
    md5_init(&c);
    md5_update(&c, data, len);
    md5_final(&c, out);
}

/* ========================================================== HMAC and PBKDF2 */
/* hash states after absorbing key^ipad and key^opad; PBKDF2 restarts every HMAC from these
 * instead of re-hashing the key (2 instead of 4 SHA-1 blocks per iteration) */
static void hmac_sha1_keys(sha1_ctx *in, sha1_ctx *out, const void *key, size_t klen) {
    uint8_t k[64] = { 0 }, pad[64];
    if (klen > 64) sha1(key, klen, k);                  /* long keys are hashed first */
    else if (klen) memcpy(k, key, klen);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x36;
    sha1_init(in);
    sha1_update(in, pad, 64);
    for (int i = 0; i < 64; i++) pad[i] = k[i] ^ 0x5c;
    sha1_init(out);
    sha1_update(out, pad, 64);
    explicit_bzero(k, sizeof k);
    explicit_bzero(pad, sizeof pad);
}

static void hmac_sha1_end(sha1_ctx *in, sha1_ctx *out, uint8_t mac[20]) {
    sha1_final(in, mac);                                /* H(key^opad || H(key^ipad || msg)) */
    sha1_update(out, mac, 20);
    sha1_final(out, mac);
}

void hmac_sha1(const void *key, size_t klen, const void *msg, size_t mlen, uint8_t out[20]) {
    struct { sha1_ctx in, out; } s;
    hmac_sha1_keys(&s.in, &s.out, key, klen);
    sha1_update(&s.in, msg, mlen);
    hmac_sha1_end(&s.in, &s.out, out);
    explicit_bzero(&s, sizeof s);
}

void pbkdf2_hmac_sha1(const void *pass, size_t plen, const uint8_t *salt, size_t slen,
                      unsigned iterations, uint8_t *out, size_t outlen) {
    struct { sha1_ctx ki, ko, in, out; uint8_t u[20], t[20]; } s;
    hmac_sha1_keys(&s.ki, &s.ko, pass, plen);
    for (uint32_t blk = 1; outlen; blk++) {
        uint8_t be[4];
        put_be32(be, blk);
        s.in = s.ki;                                    /* U1 = HMAC(P, S || INT_BE32(blk)) */
        s.out = s.ko;
        sha1_update(&s.in, salt, slen);
        sha1_update(&s.in, be, 4);
        hmac_sha1_end(&s.in, &s.out, s.u);
        memcpy(s.t, s.u, sizeof s.t);
        for (unsigned i = 1; i < iterations; i++) {     /* Uj = HMAC(P, Uj-1), T = U1^U2^..^Uc */
            s.in = s.ki;
            s.out = s.ko;
            sha1_update(&s.in, s.u, sizeof s.u);
            hmac_sha1_end(&s.in, &s.out, s.u);
            for (int j = 0; j < 20; j++) s.t[j] ^= s.u[j];
        }
        size_t take = outlen < sizeof s.t ? outlen : sizeof s.t;
        memcpy(out, s.t, take);
        out += take;
        outlen -= take;
    }
    explicit_bzero(&s, sizeof s);
}

int wpa_psk_hex(const char *passphrase, const uint8_t *ssid, size_t ssid_len, char out_hex[65]) {
    uint8_t psk[32];
    size_t n = 0;
    if (out_hex) out_hex[0] = 0;
    if (!passphrase || !ssid || !out_hex || ssid_len < 1 || ssid_len > 32) return -1;
    for (; n < 64 && passphrase[n]; n++) {              /* IEEE 802.11i: 8..63 chars 0x20..0x7e */
        unsigned char ch = (unsigned char)passphrase[n];
        if (ch < 0x20 || ch > 0x7e) return -1;
    }
    if (n < 8 || n > 63) return -1;
    pbkdf2_hmac_sha1(passphrase, n, ssid, ssid_len, 4096, psk, sizeof psk);
    hex_encode(psk, sizeof psk, out_hex);
    explicit_bzero(psk, sizeof psk);
    return 0;
}

/* ============================================================ Base64 / hex */
static const char b64_alphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t base64_encode(const void *in, size_t len, char *out, size_t outsz) {
    const uint8_t *p = in;
    size_t groups = len / 3 + (len % 3 != 0);
    char *o = out;
    if (!out || !outsz) return 0;
    out[0] = 0;
    if (groups > (SIZE_MAX - 1) / 4 || groups * 4 + 1 > outsz) return 0;
    for (; len >= 3; p += 3, len -= 3) {
        uint32_t v = ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        *o++ = b64_alphabet[v >> 18];
        *o++ = b64_alphabet[(v >> 12) & 63];
        *o++ = b64_alphabet[(v >> 6) & 63];
        *o++ = b64_alphabet[v & 63];
    }
    if (len) {                                          /* 1 or 2 bytes left: pad to 4 chars */
        uint32_t v = ((uint32_t)p[0] << 16) | (len > 1 ? (uint32_t)p[1] << 8 : 0);
        *o++ = b64_alphabet[v >> 18];
        *o++ = b64_alphabet[(v >> 12) & 63];
        *o++ = len > 1 ? b64_alphabet[(v >> 6) & 63] : '=';
        *o++ = '=';
    }
    *o = 0;
    return (size_t)(o - out);
}

static int b64_value(char ch) {
    unsigned char c = (unsigned char)ch;
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static int is_space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

int base64_decode(const char *in, uint8_t *out, size_t outsz) {
    size_t n = 0, pad = 0;
    if (!in) return -1;
    while (is_space(*in)) in++;
    while (b64_value(in[n]) >= 0) n++;
    while (pad < 2 && in[n + pad] == '=') pad++;
    for (const char *rest = in + n + pad; *rest; rest++)  /* only whitespace may follow */
        if (!is_space(*rest)) return -1;
    if ((n + pad) % 4) return -1;                       /* also rejects "=", "Zg=", "Zm9v=" */
    size_t olen = n / 4 * 3 + (n % 4 ? n % 4 - 1 : 0);  /* n % 4 is 0, 2 or 3 here */
    if (olen > outsz || olen > INT_MAX) return -1;
    uint32_t acc = 0;
    size_t o = 0;
    for (size_t i = 0, bits = 0; i < n; i++) {
        acc = (acc << 6) | (uint32_t)b64_value(in[i]);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[o++] = (uint8_t)(acc >> bits);
        }
    }
    return (int)o;                                      /* == olen; unused low bits ignored */
}

void hex_encode(const uint8_t *in, size_t n, char *out) {
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = 0;
}

/* ===================================================== compare and random */
int ct_equal(const void *a, const void *b, size_t n) {
    const volatile uint8_t *x = a, *y = b;
    uint32_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= x[i] ^ y[i];
    return (int)(1 & ((diff - 1) >> 8));                /* diff 0 -> 1, 1..255 -> 0, no branch */
}

int random_bytes(void *out, size_t n) {
    static int warned;                                  /* bit 0: fallback used, bit 1: failed */
    uint8_t *p = out;
    while (n) {                    /* blocks only until the kernel CRNG is seeded (early boot) */
        ssize_t r = getrandom(p, n, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        p += r;
        n -= (size_t)r;
    }
    if (!n) return 0;
    if (!(warned & 1)) {
        warned |= 1;
        cctv_log("random: getrandom failed (errno %d), using /dev/urandom", errno);
    }
    int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (!(warned & 2)) {
            warned |= 2;
            cctv_log("random: cannot open /dev/urandom (errno %d)", errno);
        }
        return -1;
    }
    while (n) {
        ssize_t r = read(fd, p, n);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        p += r;
        n -= (size_t)r;
    }
    close(fd);
    return n ? -1 : 0;
}
