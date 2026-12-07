/*
 * cctv_auth - HTTP Basic, HTTP Digest (MD5) and ONVIF WS-Security UsernameToken checks
 * for the cctv-sd firmware (uses cctv_crypto).
 *
 * The check functions return  1 = authenticated,  0 = credentials present but wrong or
 * malformed,  -1 = no credentials of that kind present (try the next scheme or challenge).
 * All input is treated as hostile: bounded, linear-time parsing, no allocation, no state.
 * NULL user / pass / realm / method are treated as "".
 */
#ifndef CCTV_AUTH_H
#define CCTV_AUTH_H

#include <stddef.h>

void cctv_log(const char *fmt, ...);            /* provided by the application (onvifd) */

/* authorization: the Authorization header value, e.g. "Basic YWRtaW46eA==" (NULL = absent) */
int auth_basic_check(const char *authorization, const char *user, const char *pass);

/* ONVIF WS-Security UsernameToken anywhere in a NUL-terminated SOAP message (first 256 KiB).
 * Elements are matched by local name, any namespace prefix; values are read as XML text
 * (references resolved, CDATA sections kept, comments dropped). Password Type #PasswordDigest:
 * Base64(SHA1(nonce + created + password)), the Nonce Base64 (whitespace inside allowed) or,
 * with EncodingType ...#HexBinary, hex; #PasswordText or no Type: plain text (Nonce unused).
 * With max_skew_s > 0 a parseable Created more than max_skew_s seconds from now_epoch is
 * rejected. */
int auth_wsse_check(const char *soap, const char *user, const char *pass, long now_epoch,
                    int max_skew_s);

/* WWW-Authenticate value: Digest realm="..", qop="auth", nonce="..", algorithm=MD5
 * (out is "" when n is too small) */
void auth_digest_challenge(char *out, size_t n, const char *realm, const char *nonce);

/* RFC 7616 / 2617 Digest with MD5: qop=auth, or the RFC 2069 form without qop. The caller
 * owns nonce lifetime / nc replay policy and may compare the uri parameter to its request. */
int auth_digest_check(const char *authorization, const char *method, const char *user,
                      const char *pass, const char *realm, const char *expected_nonce);

void auth_make_nonce(char out[33]);             /* 32 lowercase hex digits from random_bytes */

#endif
