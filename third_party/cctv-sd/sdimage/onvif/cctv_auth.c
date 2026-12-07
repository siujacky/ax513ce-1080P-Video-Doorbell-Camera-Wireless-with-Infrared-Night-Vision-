/*
 * cctv_auth - credential checks for the cctv-sd web / ONVIF server (uses cctv_crypto).
 *
 *   auth_basic_check     RFC 7617 Basic
 *   auth_digest_*        RFC 7616 / 2617 Digest, MD5, qop=auth (and RFC 2069 without qop)
 *   auth_wsse_check      OASIS WSS UsernameToken Profile 1.0, as used by ONVIF clients
 *
 * Everything parsed here comes off the network. Parsing is in place, bounded by the NUL or
 * an explicit end pointer and linear in the input (every scan moves forward), with no
 * recursion and no allocation. Secrets are compared through SHA-256 + ct_equal, so timing
 * does not tell how much of a guess was right.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "cctv_auth.h"
#include "cctv_crypto.h"

#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <time.h>
#include <unistd.h>

#define SOAP_SCAN_MAX (256 * 1024)  /* the token sits in the SOAP header: never scan further */
#define FIELD_MAX     256           /* decoded user name / password / realm / nonce buffers */
#define URI_MAX       1024

/* ================================================================== helpers */
static const char *nz(const char *s) { return s ? s : ""; }
static int is_ws(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }

static const char *skip_ws(const char *p) {
    while (is_ws(*p)) p++;
    return p;
}

/* equality whose timing does not depend on where the inputs differ */
static int secret_eq(const void *a, size_t alen, const char *b) {
    uint8_t ha[32], hb[32];
    b = nz(b);
    sha256(a, alen, ha);
    sha256(b, strlen(b), hb);
    return ct_equal(ha, hb, sizeof ha);
}

/* header value "<scheme> <credentials>" (scheme case-insensitive) -> credentials, else NULL */
static const char *scheme_args(const char *hdr, const char *scheme) {
    size_t n = strlen(scheme);
    if (!hdr) return NULL;
    hdr = skip_ws(hdr);
    if (strncasecmp(hdr, scheme, n) || (hdr[n] && !is_ws(hdr[n]))) return NULL;
    return skip_ws(hdr + n);
}

/* ==================================================================== Basic */
int auth_basic_check(const char *authorization, const char *user, const char *pass) {
    uint8_t cred[2 * FIELD_MAX];
    const char *p = scheme_args(authorization, "Basic");
    if (!p) return -1;
    int n = base64_decode(p, cred, sizeof cred);
    const uint8_t *colon = n > 0 ? memchr(cred, ':', (size_t)n) : NULL; /* user-id has no ':' */
    int ok = 0;
    if (colon) {
        size_t ulen = (size_t)(colon - cred);
        ok = secret_eq(cred, ulen, user) & secret_eq(colon + 1, (size_t)n - ulen - 1, pass);
    }
    explicit_bzero(cred, sizeof cred);
    return ok;
}

/* =================================================================== Digest */
struct param { const char *name; char *buf; size_t size; };

/* auth-param list (RFC 7235): name BWS "=" BWS (token | quoted-string), comma separated,
 * empty list elements allowed. Known names are unescaped into their buffers, others are
 * skipped. Returns the bit mask of known names seen, or -1 if malformed, repeated or too long. */
static int parse_params(const char *p, const struct param *f, int nf) {
    int seen = 0;
    for (;;) {
        while (is_ws(*p) || *p == ',') p++;
        if (!*p) return seen;
        const char *name = p;
        while (*p && *p != '=' && *p != ',' && *p != '"' && !is_ws(*p)) p++;
        size_t nl = (size_t)(p - name);
        p = skip_ws(p);
        if (!nl || *p != '=') return -1;
        p = skip_ws(p + 1);
        int k = -1;
        for (int i = 0; i < nf; i++)
            if (strlen(f[i].name) == nl && !strncasecmp(f[i].name, name, nl)) k = i;
        if (k >= 0) {
            if (seen & (1 << k)) return -1;             /* a repeated parameter is ambiguous */
            seen |= 1 << k;
        }
        char *out = k >= 0 ? f[k].buf : NULL;
        size_t o = 0, cap = k >= 0 ? f[k].size : 0;
        int quoted = *p == '"';
        for (p += quoted; *p; p++) {
            if (quoted ? *p == '"' : (*p == ',' || is_ws(*p))) break;
            if (quoted && *p == '\\' && p[1]) p++;      /* quoted-pair: take the next char */
            if (out) {
                if (o + 1 >= cap) return -1;
                out[o++] = *p;
            }
        }
        if (quoted) {
            if (*p != '"') return -1;                   /* unterminated quoted-string */
            p++;
        }
        if (out) out[o] = 0;
        p = skip_ws(p);
        if (*p && *p != ',') return -1;
    }
}

/* lowercase hex MD5 of the strings joined with ':' */
static void md5_join(char out[33], const char *const *parts, int n) {
    md5_ctx c;
    uint8_t d[16];
    md5_init(&c);
    for (int i = 0; i < n; i++) {
        if (i) md5_update(&c, ":", 1);
        md5_update(&c, parts[i], strlen(parts[i]));
    }
    md5_final(&c, d);
    hex_encode(d, sizeof d, out);
}

int auth_digest_check(const char *authorization, const char *method, const char *user,
                      const char *pass, const char *realm, const char *expected_nonce) {
    enum { USERNAME, REALM, NONCE, URI, RESPONSE, QOP, NC, CNONCE, ALGORITHM, NPARAMS };
    char username[FIELD_MAX], hrealm[FIELD_MAX], nonce[FIELD_MAX], uri[URI_MAX];
    char response[40], qop[16], nc[16], cnonce[FIELD_MAX], algorithm[16];
    const struct param f[NPARAMS] = {
        { "username", username, sizeof username }, { "realm", hrealm, sizeof hrealm },
        { "nonce", nonce, sizeof nonce },           { "uri", uri, sizeof uri },
        { "response", response, sizeof response },  { "qop", qop, sizeof qop },
        { "nc", nc, sizeof nc },                    { "cnonce", cnonce, sizeof cnonce },
        { "algorithm", algorithm, sizeof algorithm },
    };
    const int need = (1 << USERNAME) | (1 << REALM) | (1 << NONCE) | (1 << URI) | (1 << RESPONSE);
    char ha1[33], ha2[33], want[33];

    const char *p = scheme_args(authorization, "Digest");
    if (!p) return -1;
    int seen = parse_params(p, f, NPARAMS);
    if (seen < 0 || (seen & need) != need || !uri[0] || strlen(response) != 32) return 0;
    if ((seen & (1 << ALGORITHM)) && strcasecmp(algorithm, "MD5")) return 0; /* MD5-sess, SHA-256 */
    int has_qop = (seen & (1 << QOP)) != 0;
    if (has_qop && (strcasecmp(qop, "auth") || !(seen & (1 << NC)) || !(seen & (1 << CNONCE)) ||
                    !nc[0] || !cnonce[0]))
        return 0;                                       /* auth-int is never offered */
    if (strcmp(hrealm, nz(realm)) || !expected_nonce || !expected_nonce[0] ||
        strcmp(nonce, expected_nonce))
        return 0;

    /* response = MD5(HA1:nonce:nc:cnonce:qop:HA2), or MD5(HA1:nonce:HA2) without qop */
    md5_join(ha1, (const char *const[]){ nz(user), nz(realm), nz(pass) }, 3);
    md5_join(ha2, (const char *const[]){ nz(method), uri }, 2);
    if (has_qop) md5_join(want, (const char *const[]){ ha1, nonce, nc, cnonce, qop, ha2 }, 6);
    else md5_join(want, (const char *const[]){ ha1, nonce, ha2 }, 3);
    for (int i = 0; i < 32; i++)                        /* accept upper-case hex too */
        if (response[i] >= 'A' && response[i] <= 'F') response[i] = (char)(response[i] + 32);
    int ok = ct_equal(want, response, 32) & secret_eq(username, strlen(username), user);
    explicit_bzero(ha1, sizeof ha1);
    return ok;
}

/* append s at out[*len] (capacity n). In a quoted-string '"' and '\' are escaped and control
 * characters dropped, so a realm cannot inject header lines. 0 if it does not fit. */
static int append(char *out, size_t n, size_t *len, const char *s, int quoted) {
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        size_t esc = quoted && (c == '"' || c == '\\');
        if (quoted && (c < 0x20 || c == 0x7f)) continue;
        if (*len + esc + 1 >= n) return 0;
        if (esc) out[(*len)++] = '\\';
        out[(*len)++] = (char)c;
    }
    out[*len] = 0;
    return 1;
}

void auth_digest_challenge(char *out, size_t n, const char *realm, const char *nonce) {
    size_t len = 0;
    if (!out || !n) return;
    if (!append(out, n, &len, "Digest realm=\"", 0) || !append(out, n, &len, nz(realm), 1) ||
        !append(out, n, &len, "\", qop=\"auth\", nonce=\"", 0) ||
        !append(out, n, &len, nz(nonce), 1) || !append(out, n, &len, "\", algorithm=MD5", 0))
        out[0] = 0;
}

void auth_make_nonce(char out[33]) {
    uint8_t r[16];
    if (random_bytes(r, sizeof r)) {
        /* no kernel RNG at all (Linux >= 3.17 always has getrandom): hash whatever varies.
         * The clocks are an entropy source here, not timing logic. */
        static unsigned counter;
        struct { struct timespec rt, mono; pid_t pid; unsigned n; const void *where; } seed;
        uint8_t d[32];
        memset(&seed, 0, sizeof seed);
        clock_gettime(CLOCK_REALTIME, &seed.rt);
        clock_gettime(CLOCK_MONOTONIC, &seed.mono);
        seed.pid = getpid();
        seed.n = ++counter;
        seed.where = &seed;
        sha256(&seed, sizeof seed, d);
        memcpy(r, d, sizeof r);
    }
    hex_encode(r, sizeof r, out);
}

/* ======================================================= XML tag scanning */
/* A minimal non-validating scanner: enough to find WS-Security elements by local name,
 * whatever namespace prefix (wsse:, a:, none ...) the client picked. */
struct xtag {
    const char *lt;                 /* '<' */
    const char *local;              /* local name, after any "prefix:" */
    size_t llen;
    const char *attrs;              /* just after the name */
    const char *gt;                 /* the closing '>' */
    int end_tag, empty;             /* </name>, <name/> */
};

static int name_char(char ch) {
    unsigned char c = (unsigned char)ch;
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
           c == '_' || c == '-' || c == '.' || c >= 0x80;
}

static int starts_with(const char *p, const char *end, const char *lit) {
    size_t n = strlen(lit);
    return (size_t)(end - p) >= n && !memcmp(p, lit, n);
}

/* first lit (a short terminator: "-->", "]]>", "?>") in [p,end). A plain loop, at most
 * strlen(lit) compares per byte whatever the input or libc; not memmem, whose ASan wrapper
 * checks the whole rest of the haystack on every call (quadratic over many short comments) */
static const char *find_str(const char *p, const char *end, const char *lit) {
    size_t n = strlen(lit);
    for (; p < end && (size_t)(end - p) >= n; p++) {
        size_t i = 0;
        while (i < n && p[i] == lit[i]) i++;
        if (i == n) return p;
    }
    return NULL;
}

/* next start or end tag in [p,end); comments, CDATA, PIs and <!DOCTYPE> are skipped */
static int next_tag(const char *p, const char *end, struct xtag *t) {
    while (p < end && (p = memchr(p, '<', (size_t)(end - p))) != NULL) {
        t->lt = p++;
        if (p < end && (*p == '!' || *p == '?')) {
            const char *close;
            if (starts_with(p, end, "!--")) close = find_str(p + 3, end, "-->");
            else if (starts_with(p, end, "![CDATA[")) close = find_str(p + 8, end, "]]>");
            else if (*p == '?') close = find_str(p + 1, end, "?>");
            else close = memchr(p, '>', (size_t)(end - p));
            if (!close) return 0;
            p = close + 1;
            continue;
        }
        t->end_tag = p < end && *p == '/';
        p += t->end_tag;
        const char *name = p;
        for (t->local = p; p < end && (name_char(*p) || *p == ':'); p++)
            if (*p == ':') t->local = p + 1;
        if (p == name) continue;                        /* a stray '<' */
        t->llen = (size_t)(p - t->local);
        t->attrs = p;
        for (char q = 0; p < end && *p != '<'; p++) {   /* to the first unquoted '>' */
            if (q) { if (*p == q) q = 0; }
            else if (*p == '"' || *p == '\'') q = *p;
            else if (*p == '>') break;
        }
        if (p == end) return 0;
        if (*p == '<') continue;            /* '<' is never legal inside a tag: rescan from it */
        t->gt = p;
        t->empty = !t->end_tag && p[-1] == '/';
        return 1;
    }
    return 0;
}

/* first start (end_tag 0) or end (end_tag 1) tag with local name `name` in [p,end) */
static int find_tag(const char *p, const char *end, const char *name, int end_tag,
                    struct xtag *t) {
    size_t n = strlen(name);
    for (; next_tag(p, end, t); p = t->gt + 1)
        if (t->end_tag == end_tag && t->llen == n && !memcmp(t->local, name, n)) return 1;
    return 0;
}

/* value of the attribute with local name `name` in start tag t (raw, not unescaped) */
static int tag_attr(const struct xtag *t, const char *name, const char **v, size_t *vn) {
    size_t n = strlen(name);
    const char *p = t->attrs, *end = t->gt;
    for (;;) {
        while (p < end && is_ws(*p)) p++;
        const char *a = p, *local = p;
        for (; p < end && (name_char(*p) || *p == ':'); p++)
            if (*p == ':') local = p + 1;
        if (p == a) return 0;                           /* end of tag, '/' or junk */
        size_t ln = (size_t)(p - local);
        while (p < end && is_ws(*p)) p++;
        if (p == end || *p++ != '=') return 0;
        while (p < end && is_ws(*p)) p++;
        if (p == end || (*p != '"' && *p != '\'')) return 0;
        const char *q = memchr(p + 1, *p, (size_t)(end - p - 1));
        if (!q) return 0;
        if (ln == n && !memcmp(local, name, n)) {
            *v = p + 1;
            *vn = (size_t)(q - p - 1);
            return 1;
        }
        p = q + 1;
    }
}

static int hex_digit(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* code point of a reference body ("amp", "#38", "#x26"); 0 if unknown or invalid */
static uint32_t xml_ref(const char *e, size_t n) {
    static const char *const names[5] = { "lt", "gt", "amp", "quot", "apos" };
    static const char chars[5] = { '<', '>', '&', '"', '\'' };
    if (n >= 2 && e[0] == '#') {
        int hex = e[1] == 'x';
        uint32_t cp = 0;
        if ((size_t)hex + 1 == n) return 0;
        for (size_t i = (size_t)hex + 1; i < n; i++) {
            int d = hex_digit(e[i]);
            if (d < 0 || (!hex && d > 9)) return 0;
            cp = cp * (hex ? 16 : 10) + (uint32_t)d;
            if (cp > 0x10ffff) return 0;
        }
        return cp >= 0xd800 && cp <= 0xdfff ? 0 : cp;   /* surrogates are not characters */
    }
    for (int i = 0; i < 5; i++)
        if (strlen(names[i]) == n && !memcmp(names[i], e, n)) return (uint32_t)chars[i];
    return 0;
}

/* XML character data -> UTF-8 with the predefined entities and character references
 * resolved. Returns the length, or -1 for a broken reference or if out is too small. */
static int xml_unescape(const char *s, size_t n, char *out, size_t outsz) {
    static const uint8_t lead[5] = { 0, 0x00, 0xc0, 0xe0, 0xf0 };
    size_t o = 0;
    for (size_t i = 0; i < n;) {
        if (s[i] != '&') {
            if (o >= outsz) return -1;
            out[o++] = s[i++];
            continue;
        }
        size_t k = i + 1;                               /* longest legal: "&#x0010FFFF;" */
        while (k < n && k - i <= 12 && s[k] != ';') k++;
        uint32_t cp = k < n && s[k] == ';' ? xml_ref(s + i + 1, k - i - 1) : 0;
        if (!cp) return -1;
        size_t len = cp < 0x80 ? 1 : cp < 0x800 ? 2 : cp < 0x10000 ? 3 : 4;
        if (o + len > outsz) return -1;
        for (size_t j = len - 1; j > 0; j--, cp >>= 6) out[o + j] = (char)(0x80 | (cp & 0x3f));
        out[o] = (char)(lead[len] | cp);
        o += len;
        i = k + 1;
    }
    return (int)o;
}

/* Text content of the element whose start tag is t, up to its first child element or its end
 * tag, as an XML parser reports it: character data with references resolved, CDATA sections
 * taken as they are, comments and processing instructions dropped. Nothing is trimmed:
 * Username and Password are xsd:string, where whitespace is significant. Returns the length
 * (out is not NUL-terminated), or -1 if malformed, unterminated or longer than outsz. */
static int elem_content(const struct xtag *t, const char *end, char *out, size_t outsz) {
    const char *p = t->gt + 1;
    size_t o = 0;
    if (t->empty) return 0;
    for (;;) {
        const char *lt = memchr(p, '<', (size_t)(end - p)), *close;
        int n = lt ? xml_unescape(p, (size_t)(lt - p), out + o, outsz - o) : -1;
        if (n < 0) return -1;
        o += (size_t)n;
        if (starts_with(lt, end, "<![CDATA[")) {        /* same delimiters as next_tag */
            p = lt + 9;
            if (!(close = find_str(p, end, "]]>")) || (size_t)(close - p) > outsz - o) return -1;
            memcpy(out + o, p, (size_t)(close - p));
            o += (size_t)(close - p);
            p = close + 3;
        } else if (starts_with(lt, end, "<!--")) {
            if (!(close = find_str(lt + 4, end, "-->"))) return -1;
            p = close + 3;
        } else if (starts_with(lt, end, "<?")) {
            if (!(close = find_str(lt + 2, end, "?>"))) return -1;
            p = close + 2;
        } else {
            return (int)o;                              /* a child element or the end tag */
        }
    }
}

/* Binary content of element t -> bytes: Base64 (the default EncodingType), or hex digits
 * when `hex` is set (EncodingType HexBinary) and the text is hex. xsd:base64Binary allows
 * whitespace between the characters and MIME / PEM encoders break long values into lines,
 * so XML whitespace is dropped first. Returns the length, or -1 if malformed or too long. */
static int elem_binary(const struct xtag *t, const char *end, int hex, uint8_t *out,
                       size_t outsz) {
    char s[2 * FIELD_MAX];
    int n = elem_content(t, end, s, sizeof s - 1);
    size_t k = 0, digits = 0;
    if (n < 0) return -1;
    for (int i = 0; i < n; i++)
        if (!is_ws(s[i])) {
            digits += hex_digit(s[i]) >= 0;
            s[k++] = s[i];
        }
    s[k] = 0;
    if (!hex || k % 2 || digits != k) return base64_decode(s, out, outsz);
    if (k / 2 > outsz) return -1;
    for (size_t i = 0; i < k; i += 2)
        out[i / 2] = (uint8_t)(hex_digit(s[i]) << 4 | hex_digit(s[i + 1]));
    return (int)(k / 2);
}

static int num(const char *s, int n) {
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') return -1;
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

/* xsd:dateTime "YYYY-MM-DDThh:mm:ss[.frac][Z|+hh:mm|-hh:mm]" -> seconds since the epoch
 * (no zone = UTC). 0 ok, -1 if not in that form. */
static int parse_datetime(const char *s, size_t n, long long *out) {
    static const uint8_t mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (n < 19 || s[4] != '-' || s[7] != '-' || (s[10] != 'T' && s[10] != 't') ||
        s[13] != ':' || s[16] != ':')
        return -1;
    int y = num(s, 4), mo = num(s + 5, 2), d = num(s + 8, 2);
    int h = num(s + 11, 2), mi = num(s + 14, 2), sec = num(s + 17, 2);
    int leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    if (y < 0 || mo < 1 || mo > 12 || d < 1 || d > mdays[mo - 1] || (mo == 2 && d == 29 && !leap) ||
        h < 0 || h > 23 || mi < 0 || mi > 59 || sec < 0 || sec > 60)
        return -1;
    size_t i = 19;
    if (i < n && s[i] == '.') {                         /* fractional seconds: ignored */
        size_t f = ++i;
        while (i < n && s[i] >= '0' && s[i] <= '9') i++;
        if (i == f) return -1;
    }
    long long off = 0;
    if (i < n && (s[i] == 'Z' || s[i] == 'z')) {
        i++;
    } else if (i < n && (s[i] == '+' || s[i] == '-')) {
        int oh = n - i == 6 && s[i + 3] == ':' ? num(s + i + 1, 2) : -1;
        int om = oh >= 0 ? num(s + i + 4, 2) : -1;
        if (oh < 0 || oh > 14 || om < 0 || om > 59) return -1;
        off = (s[i] == '-' ? -60LL : 60LL) * (oh * 60 + om);
        i += 6;
    }
    if (i != n) return -1;
    /* days since 1970-01-01, proleptic Gregorian, years counted from March (H. Hinnant) */
    long long yy = y - (mo <= 2);
    long long era = (yy >= 0 ? yy : yy - 399) / 400, yoe = yy - era * 400;
    long long doy = (153 * (mo > 2 ? mo - 3 : mo + 9) + 2) / 5 + d - 1;
    long long days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
    *out = days * 86400 + h * 3600 + mi * 60 + sec - off;
    return 0;
}

/* |created - now| > lim, the difference taken modulo 2^32: exact while the clocks are within
 * 68 years of each other, and it keeps working past 2038 for a caller whose 32-bit long
 * holds (long)time(NULL) truncated. No signed overflow either way. */
static int too_far(long long created, long now, int lim) {
    uint32_t d = (uint32_t)created - (uint32_t)now;
    if (d > 0x80000000u) d = 0u - d;
    return d > (uint32_t)lim;
}

/* a URI / QName attribute value (Password Type, Nonce EncodingType) naming `kind`:
 * "...#PasswordDigest", "wsse:PasswordDigest" or bare "PasswordDigest" */
static int type_is(const char *v, size_t n, const char *kind) {
    size_t k = strlen(kind);
    return n >= k && !memcmp(v + n - k, kind, k) &&
           (n == k || v[n - k - 1] == '#' || v[n - k - 1] == ':');
}

/* ============================================================ WS-Security */
int auth_wsse_check(const char *soap, const char *user, const char *pass, long now_epoch,
                    int max_skew_s) {
    struct xtag tok, fin, el, pw;
    const char *type, *created = "";
    size_t tn, cn = 0;
    char name[FIELD_MAX], text[FIELD_MAX], when[FIELD_MAX];
    int ulen, digest = 0, ok;

    if (!soap) return -1;
    const char *end = soap + strnlen(soap, SOAP_SCAN_MAX);
    if (!find_tag(soap, end, "UsernameToken", 0, &tok)) return -1;
    if (tok.empty || !find_tag(tok.gt + 1, end, "UsernameToken", 1, &fin)) return 0;
    const char *in = tok.gt + 1, *close = fin.lt;      /* children are looked up in [in,close) */

    if (!find_tag(in, close, "Username", 0, &el) ||
        (ulen = elem_content(&el, close, name, sizeof name)) < 0)
        return 0;
    if (!find_tag(in, close, "Password", 0, &pw)) return 0;
    if (tag_attr(&pw, "Type", &type, &tn)) {
        digest = type_is(type, tn, "PasswordDigest");
        if (!digest && !type_is(type, tn, "PasswordText")) return 0;
    }
    if (find_tag(in, close, "Created", 0, &el)) {      /* xsd:dateTime: whitespace collapses */
        long long t;
        int k = elem_content(&el, close, when, sizeof when);
        if (k < 0) return 0;
        for (created = when, cn = (size_t)k; cn && is_ws(*created); cn--) created++;
        while (cn && is_ws(created[cn - 1])) cn--;
        if (max_skew_s > 0 && !parse_datetime(created, cn, &t) && too_far(t, now_epoch, max_skew_s))
            return 0;                                   /* stale, replayed or clock way off */
    }
    if (digest) {                                       /* Base64(SHA1(nonce + created + pass)) */
        uint8_t nonce[128], want[20], got[20];
        int nlen = 0;
        sha1_ctx c;
        if (find_tag(in, close, "Nonce", 0, &el)) {
            const char *enc;
            size_t en;
            int hex = tag_attr(&el, "EncodingType", &enc, &en) && type_is(enc, en, "HexBinary");
            if ((nlen = elem_binary(&el, close, hex, nonce, sizeof nonce)) < 0) return 0;
        }
        if (elem_binary(&pw, close, 0, got, sizeof got) != 20) return 0;
        sha1_init(&c);
        sha1_update(&c, nonce, (size_t)nlen);
        sha1_update(&c, created, cn);
        sha1_update(&c, nz(pass), strlen(nz(pass)));
        sha1_final(&c, want);
        ok = ct_equal(want, got, sizeof want);
    } else {                                            /* plain text; the Nonce is not used */
        int plen = elem_content(&pw, close, text, sizeof text);
        ok = plen >= 0 && secret_eq(text, (size_t)plen, pass);
        explicit_bzero(text, sizeof text);
    }
    return ok & secret_eq(name, (size_t)ulen, user);
}
