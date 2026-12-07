/*
 * cctv_crypto - hashes, HMAC / PBKDF2, Base64 / hex, constant-time compare and a kernel RNG
 * for the cctv-sd firmware. No allocation; every function is reentrant.
 */
#ifndef CCTV_CRYPTO_H
#define CCTV_CRYPTO_H

#include <stddef.h>
#include <stdint.h>

void cctv_log(const char *fmt, ...);            /* provided by the application (onvifd) */

/* Incremental hashing: *_init, any number of *_update calls, then *_final (context spent). */
typedef struct { uint32_t h[5]; uint64_t len; uint8_t buf[64]; } sha1_ctx;
typedef struct { uint32_t h[8]; uint64_t len; uint8_t buf[64]; } sha256_ctx;
typedef struct { uint32_t h[4]; uint64_t len; uint8_t buf[64]; } md5_ctx;

void sha1_init(sha1_ctx *c);
void sha1_update(sha1_ctx *c, const void *data, size_t len);
void sha1_final(sha1_ctx *c, uint8_t out[20]);
void sha1(const void *data, size_t len, uint8_t out[20]);

void sha256_init(sha256_ctx *c);
void sha256_update(sha256_ctx *c, const void *data, size_t len);
void sha256_final(sha256_ctx *c, uint8_t out[32]);
void sha256(const void *data, size_t len, uint8_t out[32]);

void md5_init(md5_ctx *c);
void md5_update(md5_ctx *c, const void *data, size_t len);
void md5_final(md5_ctx *c, uint8_t out[16]);
void md5(const void *data, size_t len, uint8_t out[16]);

/* RFC 2104 HMAC-SHA1, any key length */
void hmac_sha1(const void *key, size_t klen, const void *msg, size_t mlen, uint8_t out[20]);

/* RFC 8018 PBKDF2 with HMAC-SHA1 (iterations 0 counts as 1) */
void pbkdf2_hmac_sha1(const void *pass, size_t plen, const uint8_t *salt, size_t slen,
                      unsigned iterations, uint8_t *out, size_t outlen);

/* WPA2-Personal PSK = PBKDF2(passphrase, ssid, 4096, 32) as 64 lowercase hex digits (the form
 * wpa_supplicant's psk= accepts unquoted). passphrase: 8..63 printable ASCII; ssid: 1..32
 * bytes. Returns 0, or -1 on invalid input (out_hex is then ""). Costs ~16k SHA-1 blocks. */
int wpa_psk_hex(const char *passphrase, const uint8_t *ssid, size_t ssid_len, char out_hex[65]);

/* RFC 4648 Base64, standard alphabet with '=' padding.
 * encode: NUL-terminates; returns strlen, or 0 if outsz < 4*ceil(len/3)+1 (out is then "").
 * decode: strict (padding required, alphabet only), leading/trailing whitespace ignored;
 *         returns the decoded length, or -1 if invalid or longer than outsz. */
size_t base64_encode(const void *in, size_t len, char *out, size_t outsz);
int base64_decode(const char *in, uint8_t *out, size_t outsz);

void hex_encode(const uint8_t *in, size_t n, char *out);    /* lowercase; out holds 2n+1 */
int ct_equal(const void *a, const void *b, size_t n);       /* 1 if equal; time depends on n only */
int random_bytes(void *out, size_t n);                      /* getrandom, else /dev/urandom; 0 ok */

#endif
