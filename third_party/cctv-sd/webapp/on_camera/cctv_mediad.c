/* SPDX-License-Identifier: MIT */
/*
 * cctv-mediad: lightweight on-camera companion media & 2-way-talk WebSocket daemon.
 *
 * Designed for cctv-sd (ARMv7 Cortex-A7, Linux 5.10.130 without eventfd/timerfd, 67 MiB RAM,
 * 2 MiB squashfs rootfs). Runs separately from onvifd so slow browsers or Wi-Fi drops can
 * never stall onvifd or the 60 s hardware watchdog.
 *
 * Functions (100% non-vendor, works with BOTH v0.8 swann_2505ac AND sdimage/vf vf-rtspd/rsd):
 *   - WS /ws/video?stream=sd|hd  : Live H.264 fMP4 (ISO BMFF) for browser MSE (<video>)
 *   - WS /ws/audio               : Live camera mic G.711 PCMU (8 kHz mono) + dBFS level
 *   - WS /ws/talk                : Single-owner 2-way talk -> ONVIF RTSP audioback (PCMU)
 *   - GET /health                : {"ok":true}; diagnostics only for callers on the camera itself
 *
 * Who may connect. This daemon is the only way a web page can reach the room's microphone and
 * speaker (browsers cannot speak RTSP), so a WebSocket is accepted only if ALL of these hold:
 *   1 Host is one of the camera's own names (DNS rebinding) and Origin is the page of that same
 *     host (a page of another site), or camera.conf's web_origin (an HTTPS proxy of the owner)
 *   2 a valid token of onvifd (GET /api/media/token, which asks for the camera login if there is
 *     one): HMAC-SHA1, for one purpose (video / audio / talk), at most 60 s old on the monotonic
 *     clock, usable once; it travels in Sec-WebSocket-Protocol, not in the URL
 *   3 camera.conf can be read (unreadable or missing: refused, as vf-rtspd does)
 *   4 for /ws/talk: the owner has set a camera password
 * A changed password ends every session; camera.conf mediad=0 ends the daemon (S99mediad then
 * keeps it stopped).
 *
 * Links with sdimage/onvif/cctv_crypto.c (reusing audited sha1/md5/hmac_sha1/base64/ct_equal).
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <linux/capability.h>
#include <math.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#include "cctv_crypto.h"

/* ------------------------------------------------------------------ config & limits */
#define MAX_CLIENTS         12            /* connections, not yet upgraded ones included */
#define MAX_WS              10            /* upgraded ones: two slots stay free for new connections and /health */
#define MAX_WS_PER_IP       6
#define MAX_VIEWERS_PER_FEED 6
#define CLIENT_RX_MAX       8192
#define AU_MAX              ((1u << 20) + (64u << 10))   /* largest access unit: VF_RING_MAIN_MAXF + room */
#define AU_POOL_MAX         (4u << 20)    /* all access units alive (assembled, held, queued) */
#define CLIENT_Q_MAX        (AU_MAX + (256u << 10))      /* unsent bytes of one viewer */
#define CLIENT_Q_MSGS       600
#define CLIENT_LAG_MS       2000LL        /* a viewer further behind than this skips to the next IDR */
#define AUDIO_Q_MAX         (16u << 10)   /* 2 s of PCMU */
#define CLIENT_SNDBUF       (128 * 1024)  /* bounds the kernel memory of a stalled viewer */
#define RTSP_RX_MAX         (128 * 1024)
#define RTSP_TX_MAX         4096
#define HTTP_DEADLINE_MS    5000LL        /* a connection that has not sent its request by then is closed */
#define WS_PING_MS          10000LL
#define WS_SILENT_MS        30000LL       /* nothing received, not even a pong */
#define WS_STALLED_MS       20000LL       /* takes no data */
#define CLOSE_MS            2000LL
#define TALK_JITTER_MAX     1600          /* 200 ms at 8 kHz PCMU */
#define TALK_FRAME_BYTES    160           /* 20 ms at 8 kHz PCMU */
#define TALK_IDLE_MS        10000LL
#define TALK_MAX_MS         300000LL      /* a forgotten "locked" talk must not stay open in the room */
#define FEED_IDLE_MS        3000LL
#define FEED_MAX_FAILS      6             /* then the viewers are told and closed */
#define RTSP_KEEPALIVE_MS   20000LL
#define RTSP_HANDSHAKE_MS   8000LL
#define RTSP_MEDIA_MS       5000LL        /* playing, but no media: the picture is frozen */
#define RTSP_RETRY_MS       2000LL        /* doubled per failure ... */
#define RTSP_RETRY_MAX_MS   60000LL       /* ... up to this */
#define AUTH_RECHECK_MS     1000LL
#define TOKEN_TTL_S         60LL          /* onvifd issues them for 60 s */
#define TOKEN_USED_N        256
#define WS_PROTO            "cctv1"
#define WS_GUID             "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static char g_bind_addr[64]   = "0.0.0.0";
static int  g_listen_port     = 8081;
static char g_rtsp_host[64]   = "127.0.0.1";
static int  g_rtsp_port       = 554;
static char g_conf_path[256]  = "/mnt/persist/cctv/camera.conf";
static char g_secret_path[256]= "/run/cctv-media.secret";
static char g_pid_path[256]   = "";
static int  g_drop_uid        = -1;       /* -u: become this uid (keeping read access to files) after bind */

void cctv_log(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fprintf(stderr, "cctv-mediad: ");
    vfprintf(stderr, fmt, ap);
    fprintf(stderr, "\n");
    va_end(ap);
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static void be16_put(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32_put(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)v;
}
static void be64_put(uint8_t *p, uint64_t v) {
    be32_put(p, (uint32_t)(v >> 32));
    be32_put(p + 4, (uint32_t)v);
}
static uint16_t be16_get(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t be32_get(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
}

/* ------------------------------------------------------------------ auth state */
static char     g_user[36] = "admin";
static char     g_pass[72] = "";
static char     g_web_origin[128] = "";  /* camera.conf web_origin=: the owner's HTTPS proxy (hand edit only) */
static int      g_conf_ok = 0;           /* camera.conf is readable now; 0 = nobody new gets in */
static uint8_t  g_secret[32];
static int      g_secret_ok = 0;
static struct stat g_conf_st;
static int64_t  g_auth_checked = 0;

static void close_all_clients(void);
static void reset_all_rtsp(void);

/* A whole file into buf: its length, or -errno (also when it does not fit). */
static ssize_t read_all(const char *path, uint8_t *buf, size_t cap, struct stat *st) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return -errno;
    size_t n = 0;
    ssize_t r = st && fstat(fd, st) != 0 ? -errno : 0;
    while (r >= 0) {
        if (n == cap) { r = -EFBIG; break; }
        r = read(fd, buf + n, cap - n);
        if (r == 0) break;
        if (r < 0) { r = errno == EINTR ? 0 : -errno; continue; }
        n += (size_t)r;
    }
    close(fd);
    return r < 0 ? r : (ssize_t)n;
}

/* Only "http(s)://host[:port]": anything else in web_origin= is ignored. */
static int valid_origin(const char *o) {
    const char *h = !strncmp(o, "https://", 8) ? o + 8 : !strncmp(o, "http://", 7) ? o + 7 : "";
    return h[0] && strlen(o) < sizeof g_web_origin &&
           strspn(h, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-:") == strlen(h);
}

/* Read camera.conf if it changed. The new state is adopted only after a complete, successful read;
 * on any error (also ENOENT) the login stays what it was and nobody new is let in (g_conf_ok 0):
 * a flash read error must never open the microphone. 1 = the login changed. */
static int conf_reload(int force) {
    static uint8_t buf[64 * 1024];
    struct stat st;
    if (!force && g_conf_ok && stat(g_conf_path, &st) == 0 && st.st_mtim.tv_sec == g_conf_st.st_mtim.tv_sec &&
        st.st_mtim.tv_nsec == g_conf_st.st_mtim.tv_nsec && st.st_ino == g_conf_st.st_ino && st.st_size == g_conf_st.st_size)
        return 0;
    ssize_t n = read_all(g_conf_path, buf, sizeof buf - 1, &st);
    if (n < 0) {
        if (g_conf_ok || force)
            cctv_log("camera.conf not readable (%s): new connections are refused until it is", strerror((int)-n));
        g_conf_ok = 0;
        return 0;
    }
    buf[n] = 0;
    char nu[36] = "admin", np[72] = "", no[128] = "";
    int off = 0;
    char *save = NULL;
    for (char *l = strtok_r((char *)buf, "\n", &save); l; l = strtok_r(NULL, "\n", &save)) {
        l[strcspn(l, "\r")] = 0;
        if (!strncmp(l, "admin_user=", 11) && l[11]) snprintf(nu, sizeof nu, "%.35s", l + 11);
        else if (!strncmp(l, "admin_pass=", 11)) snprintf(np, sizeof np, "%.71s", l + 11);
        else if (!strncmp(l, "web_origin=", 11)) snprintf(no, sizeof no, "%.127s", valid_origin(l + 11) ? l + 11 : "");
        else if (!strncmp(l, "mediad=", 7)) off = !strcmp(l + 7, "0");
    }
    int changed = strcmp(nu, g_user) || strcmp(np, g_pass);
    snprintf(g_user, sizeof g_user, "%s", nu);
    snprintf(g_pass, sizeof g_pass, "%s", np);
    snprintf(g_web_origin, sizeof g_web_origin, "%s", no);
    memset(buf, 0, (size_t)n);
    if (!g_conf_ok && !force) cctv_log("camera.conf readable");
    g_conf_st = st;
    g_conf_ok = 1;
    if (off) { cctv_log("camera.conf says mediad=0: live media is off"); g_stop = 1; }
    return changed;
}

static int off_flag_set(void) {
    char p[280];
    const char *sl = strrchr(g_secret_path, '/');
    if (sl) snprintf(p, sizeof p, "%.*s/cctv-mediad.off", (int)(sl - g_secret_path), g_secret_path);
    else snprintf(p, sizeof p, "/run/cctv-mediad.off");
    return access(p, F_OK) == 0;
}

static void reload_auth_if_changed(int force) {
    int64_t now = now_ms();
    if (!force && now - g_auth_checked < AUTH_RECHECK_MS) return;
    g_auth_checked = now;

    if (off_flag_set()) { cctv_log("cctv-mediad.off present: live media is off"); g_stop = 1; return; }
    int changed = conf_reload(force);
    uint8_t ns[33];
    ssize_t r = read_all(g_secret_path, ns, sizeof ns, NULL);
    if (r == 32) {
        if (!g_secret_ok || memcmp(ns, g_secret, 32) != 0) {
            /* onvifd makes a new one when the password is set or removed (and after a reboot). Without a
             * password there is no login to protect: running sessions stay. */
            if (g_secret_ok && g_pass[0]) changed = 1;
            memcpy(g_secret, ns, 32);
            g_secret_ok = 1;
        }
    } else if (r == -ENOENT && g_secret_ok) {      /* any other error: keep the one we have */
        g_secret_ok = 0;
        memset(g_secret, 0, sizeof g_secret);
        cctv_log("the media secret is gone (onvifd): new connections are refused");
        if (g_pass[0]) changed = 1;
    }

    if (changed && !force) {
        cctv_log("login or media secret changed: closing active sessions");
        close_all_clients();
        reset_all_rtsp();
    }
}

/* Is this host (no port) one of the camera's own names? A DNS-rebinding page reaches us under its own
 * public name. An IPv4 address, "localhost" or any other name without a dot (not in public DNS),
 * <our host name>.local (mDNS) and the owner's web_origin cannot be such a name. Same rule as onvifd. */
static int own_host(const char *h) {
    struct in_addr a;
    char self[80] = "";
    size_t n = strlen(h);
    if (!n || strspn(h, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-_") != n) return 0;
    if (inet_pton(AF_INET, h, &a) == 1 || !strchr(h, '.')) return 1;
    if (gethostname(self, 64) == 0 && self[0]) {
        self[63] = 0;
        strcat(self, ".local");
        if (!strcasecmp(h, self)) return 1;
    }
    const char *wo = strstr(g_web_origin, "://");
    return wo && !strncasecmp(wo + 3, h, n) && (!wo[3 + n] || wo[3 + n] == ':');
}

/* May a page of this Origin use us under this Host (both as sent)? */
static int origin_allowed(const char *host_hdr, const char *origin) {
    char host[100] = "";
    size_t n = strcspn(host_hdr, ":");
    if (n >= sizeof host) return 0;
    memcpy(host, host_hdr, n);
    if (!own_host(host)) return 0;
    if (g_web_origin[0] && !strcasecmp(origin, g_web_origin)) return 1;
    size_t slen = !strncasecmp(origin, "http://", 7) ? 7 : !strncasecmp(origin, "https://", 8) ? 8 : 0;
    if (!slen || strncasecmp(origin + slen, host, n)) return 0;
    const char *port = origin + slen + n;             /* the port is free: a relay on the viewer's computer or on-camera :443 */
    return !*port || (*port == ':' && port[1] && strspn(port + 1, "0123456789") == strlen(port + 1));
}

/* ---- tokens: "<purpose>.<expiry, monotonic s>.<16 hex nonce>.<40 hex HMAC-SHA1(secret, the part before)>" */
static struct { uint8_t nonce[8]; int64_t exp; } g_used[TOKEN_USED_N];

static int hex_val(int c) {
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Is the token in Sec-WebSocket-Protocol ("cctv1, <token>") good for this purpose ('v', 'a', 't')? Then
 * the slot of g_used the caller fills in (nonce, *exp_out) once everything else is fine, else -1. */
static int token_check(const char *proto, char purpose, uint8_t nonce[8], int64_t *exp_out) {
    char tok[128] = "";
    int named = 0;
    for (const char *p = proto; *p;) {
        p += strspn(p, " ,\t");
        size_t n = strcspn(p, " ,\t");
        if (n == sizeof WS_PROTO - 1 && !memcmp(p, WS_PROTO, n)) named = 1;
        else if (n && n < sizeof tok) { memcpy(tok, p, n); tok[n] = 0; }
        p += n;
    }
    if (!named || !g_secret_ok || tok[0] != purpose || tok[1] != '.' || tok[2] < '0' || tok[2] > '9') return -1;
    char *e = NULL;
    long long exp = strtoll(tok + 2, &e, 10);
    if (*e != '.' || strlen(e) != 1 + 16 + 1 + 40 || e[17] != '.') return -1;
    for (int i = 0; i < 8; i++) {
        int hi = hex_val(e[1 + 2 * i]), lo = hex_val(e[2 + 2 * i]);
        if (hi < 0 || lo < 0) return -1;
        nonce[i] = (uint8_t)(hi << 4 | lo);
    }
    uint8_t mac[20];
    char hex[41];
    hmac_sha1(g_secret, sizeof g_secret, tok, (size_t)(e + 17 - tok), mac);
    hex_encode(mac, sizeof mac, hex);
    if (!ct_equal(hex, e + 18, 40)) return -1;
    int64_t now = now_ms() / 1000;
    if (exp < now || exp > now + TOKEN_TTL_S) return -1;
    int slot = -1;
    for (int i = 0; i < TOKEN_USED_N; i++) {
        if (g_used[i].exp < now) slot = i;
        else if (!memcmp(g_used[i].nonce, nonce, 8)) return -1;      /* used before */
    }
    *exp_out = exp;
    return slot;
}

/* ------------------------------------------------------------------ H.264 SPS parser */
struct sps_info {
    uint8_t profile_idc, constraint_flags, level_idc;
    uint16_t width, height;
    char codec[16];
};

struct bitr { const uint8_t *d; size_t bit, nbits; int err; };
static uint32_t br_bits(struct bitr *b, int n) {
    uint32_t v = 0;
    if (n <= 0) return 0;
    if (b->bit + (size_t)n > b->nbits) { b->err = 1; return 0; }
    for (int i = 0; i < n; i++) {
        v = (v << 1) | ((b->d[b->bit >> 3] >> (7 - (b->bit & 7))) & 1u);
        b->bit++;
    }
    return v;
}
static uint32_t br_ue(struct bitr *b) {
    int z = 0;
    while (!b->err && br_bits(b, 1) == 0) { if (++z > 31) { b->err = 1; return 0; } }
    if (!z) return 0;
    return ((1u << z) - 1u) + br_bits(b, z);
}
static int32_t br_se(struct bitr *b) {
    uint32_t v = br_ue(b);
    return (v & 1u) ? (int32_t)((v + 1u) >> 1) : -(int32_t)(v >> 1);
}

static int is_high_profile(uint8_t p) {
    return p == 100 || p == 110 || p == 122 || p == 244 || p == 44 || p == 83 || p == 86 ||
           p == 118 || p == 128 || p == 138 || p == 139 || p == 134 || p == 135;
}

static int parse_sps(const uint8_t *sps, size_t n, struct sps_info *out) {
    if (n < 4 || (sps[0] & 0x1f) != 7 || n > 256) return -1;
    uint8_t rbsp[256];
    size_t rn = 0;
    for (size_t i = 1; i < n && rn < sizeof rbsp; i++) {
        if (i + 1 < n && sps[i - 1] == 0 && sps[i] == 0 && sps[i + 1] == 3 && rn >= 1 && rbsp[rn - 1] == 0) {
            rbsp[rn++] = 0;
            i++; /* skip emulation prevention 0x03 */
        } else {
            rbsp[rn++] = sps[i];
        }
    }
    struct bitr b = { rbsp, 0, rn * 8, 0 };
    out->profile_idc = (uint8_t)br_bits(&b, 8);
    out->constraint_flags = (uint8_t)br_bits(&b, 8);
    out->level_idc = (uint8_t)br_bits(&b, 8);
    (void)br_ue(&b); /* sps_id */

    uint32_t chroma = 1, sep = 0;
    if (is_high_profile(out->profile_idc)) {
        chroma = br_ue(&b);
        if (chroma == 3) sep = br_bits(&b, 1);
        (void)br_ue(&b); (void)br_ue(&b); (void)br_bits(&b, 1);
        if (br_bits(&b, 1)) {
            int cnt = (chroma != 3) ? 8 : 12;
            for (int i = 0; i < cnt && !b.err; i++) {
                if (br_bits(&b, 1)) {
                    int sz = (i < 6) ? 16 : 64, last = 8, next = 8;
                    for (int j = 0; j < sz && !b.err; j++) {
                        if (next != 0) {
                            int32_t d = br_se(&b);           /* delta_scale: -128..127 (7.4.2.1.1.1) */
                            if (d < -128 || d > 127) { b.err = 1; break; }
                            next = (last + d + 256) & 255;
                        }
                        last = next ? next : last;
                    }
                }
            }
        }
    }
    (void)br_ue(&b); /* log2_max_frame_num */
    uint32_t poc = br_ue(&b);
    if (poc == 0) (void)br_ue(&b);
    else if (poc == 1) {
        (void)br_bits(&b, 1); (void)br_se(&b); (void)br_se(&b);
        uint32_t nr = br_ue(&b);
        for (uint32_t i = 0; i < nr && i < 256 && !b.err; i++) (void)br_se(&b);
    }
    (void)br_ue(&b); /* max_num_ref_frames */
    (void)br_bits(&b, 1);
    uint32_t w_mbs = br_ue(&b) + 1;
    uint32_t h_map = br_ue(&b) + 1;
    uint32_t fm_only = br_bits(&b, 1);
    if (!fm_only) (void)br_bits(&b, 1);
    (void)br_bits(&b, 1);
    uint32_t cl = 0, cr = 0, ct = 0, cb = 0;
    if (br_bits(&b, 1)) {
        cl = br_ue(&b); cr = br_ue(&b); ct = br_ue(&b); cb = br_ue(&b);
    }
    if (b.err) return -1;
    uint32_t cat = sep ? 0 : chroma;
    uint32_t ux = (cat == 0) ? 1 : ((chroma == 1 || chroma == 2) ? 2 : 1);
    uint32_t uy = (cat == 0) ? (2 - fm_only) : ((chroma == 1 ? 2 : 1) * (2 - fm_only));
    uint32_t w = w_mbs * 16 - (cl + cr) * ux;
    uint32_t h = (2 - fm_only) * h_map * 16 - (ct + cb) * uy;
    if (w < 64 || w > 4096 || h < 64 || h > 4096) return -1;
    out->width = (uint16_t)w;
    out->height = (uint16_t)h;
    snprintf(out->codec, sizeof out->codec, "avc1.%02x%02x%02x",
             out->profile_idc, out->constraint_flags, out->level_idc);
    return 0;
}

/* ------------------------------------------------------------------ ISO BMFF fMP4 builder */
struct bbuf { uint8_t *d; size_t n, cap; };
static int bb_reserve(struct bbuf *b, size_t add) {
    if (b->n + add <= b->cap) return 0;
    size_t nc = b->cap ? b->cap * 2 : 1024;
    while (nc < b->n + add) nc *= 2;
    uint8_t *p = realloc(b->d, nc);
    if (!p) return -1;
    b->d = p; b->cap = nc;
    return 0;
}
static void bb_put(struct bbuf *b, const void *src, size_t len) {
    if (bb_reserve(b, len) == 0) { memcpy(b->d + b->n, src, len); b->n += len; }
}
static void bb_u8(struct bbuf *b, uint8_t v)   { bb_put(b, &v, 1); }
static void bb_u16(struct bbuf *b, uint16_t v) { uint8_t t[2]; be16_put(t, v); bb_put(b, t, 2); }
static void bb_u32(struct bbuf *b, uint32_t v) { uint8_t t[4]; be32_put(t, v); bb_put(b, t, 4); }
static void bb_zeros(struct bbuf *b, size_t n) {
    if (bb_reserve(b, n) == 0) { memset(b->d + b->n, 0, n); b->n += n; }
}
static size_t box_begin(struct bbuf *b, const char tag[4]) {
    size_t pos = b->n;
    bb_u32(b, 0);
    bb_put(b, tag, 4);
    return pos;
}
static size_t fullbox_begin(struct bbuf *b, const char tag[4], uint8_t ver, uint32_t flags) {
    size_t pos = box_begin(b, tag);
    bb_u32(b, ((uint32_t)ver << 24) | (flags & 0xffffffu));
    return pos;
}
static void box_end(struct bbuf *b, size_t pos) {
    if (pos + 4 <= b->n) be32_put(b->d + pos, (uint32_t)(b->n - pos));   /* (out of memory: an empty buffer) */
}

static size_t build_fmp4_init(const uint8_t *sps, size_t sps_n, const uint8_t *pps, size_t pps_n,
                              const struct sps_info *si, uint8_t **out_buf) {
    static const uint32_t matrix[9] = { 0x00010000u, 0, 0, 0, 0x00010000u, 0, 0, 0, 0x40000000u };
    struct bbuf b = { 0 };
    size_t ftyp = box_begin(&b, "ftyp");
    bb_put(&b, "isom", 4); bb_u32(&b, 512); bb_put(&b, "isomiso5iso6avc1mp41", 20);
    box_end(&b, ftyp);

    size_t moov = box_begin(&b, "moov");
    size_t mvhd = fullbox_begin(&b, "mvhd", 0, 0);
    bb_u32(&b, 0); bb_u32(&b, 0); bb_u32(&b, 90000); bb_u32(&b, 0);
    bb_u32(&b, 0x00010000u); bb_u16(&b, 0x0100u); bb_zeros(&b, 10);
    for (int i = 0; i < 9; i++) bb_u32(&b, matrix[i]);
    bb_zeros(&b, 24); bb_u32(&b, 2);
    box_end(&b, mvhd);

    size_t trak = box_begin(&b, "trak");
    size_t tkhd = fullbox_begin(&b, "tkhd", 0, 3);
    bb_u32(&b, 0); bb_u32(&b, 0); bb_u32(&b, 1); bb_u32(&b, 0); bb_u32(&b, 0);
    bb_zeros(&b, 8); bb_u16(&b, 0); bb_u16(&b, 0); bb_u16(&b, 0); bb_u16(&b, 0);
    for (int i = 0; i < 9; i++) bb_u32(&b, matrix[i]);
    bb_u32(&b, (uint32_t)si->width << 16); bb_u32(&b, (uint32_t)si->height << 16);
    box_end(&b, tkhd);

    size_t mdia = box_begin(&b, "mdia");
    size_t mdhd = fullbox_begin(&b, "mdhd", 0, 0);
    bb_u32(&b, 0); bb_u32(&b, 0); bb_u32(&b, 90000); bb_u32(&b, 0); bb_u16(&b, 0x55c4u); bb_u16(&b, 0);
    box_end(&b, mdhd);

    size_t hdlr = fullbox_begin(&b, "hdlr", 0, 0);
    bb_u32(&b, 0); bb_put(&b, "vide", 4); bb_zeros(&b, 12); bb_put(&b, "VideoHandler\0", 13);
    box_end(&b, hdlr);

    size_t minf = box_begin(&b, "minf");
    size_t vmhd = fullbox_begin(&b, "vmhd", 0, 1);
    bb_zeros(&b, 8);
    box_end(&b, vmhd);

    size_t dinf = box_begin(&b, "dinf");
    size_t dref = fullbox_begin(&b, "dref", 0, 0);
    bb_u32(&b, 1);
    size_t urlb = fullbox_begin(&b, "url ", 0, 1);
    box_end(&b, urlb);
    box_end(&b, dref);
    box_end(&b, dinf);

    size_t stbl = box_begin(&b, "stbl");
    size_t stsd = fullbox_begin(&b, "stsd", 0, 0);
    bb_u32(&b, 1);
    size_t avc1 = box_begin(&b, "avc1");
    bb_zeros(&b, 6); bb_u16(&b, 1); bb_zeros(&b, 16);
    bb_u16(&b, si->width); bb_u16(&b, si->height);
    bb_u32(&b, 0x00480000u); bb_u32(&b, 0x00480000u); bb_u32(&b, 0); bb_u16(&b, 1);
    bb_zeros(&b, 32); bb_u16(&b, 0x0018u); bb_u16(&b, 0xffffu);

    size_t avcc = box_begin(&b, "avcC");
    bb_u8(&b, 1); bb_u8(&b, sps[1]); bb_u8(&b, sps[2]); bb_u8(&b, sps[3]);
    bb_u8(&b, 0xffu); bb_u8(&b, 0xe1u);
    bb_u16(&b, (uint16_t)sps_n); bb_put(&b, sps, sps_n);
    bb_u8(&b, 1);
    bb_u16(&b, (uint16_t)pps_n); bb_put(&b, pps, pps_n);
    if (is_high_profile(sps[1])) {
        static const uint8_t ext[4] = { 0xfdu, 0xf8u, 0xf8u, 0x00u };
        bb_put(&b, ext, 4);
    }
    box_end(&b, avcc);
    box_end(&b, avc1);
    box_end(&b, stsd);

    size_t stts = fullbox_begin(&b, "stts", 0, 0); bb_u32(&b, 0); box_end(&b, stts);
    size_t stsc = fullbox_begin(&b, "stsc", 0, 0); bb_u32(&b, 0); box_end(&b, stsc);
    size_t stsz = fullbox_begin(&b, "stsz", 0, 0); bb_u32(&b, 0); bb_u32(&b, 0); box_end(&b, stsz);
    size_t stco = fullbox_begin(&b, "stco", 0, 0); bb_u32(&b, 0); box_end(&b, stco);
    box_end(&b, stbl);
    box_end(&b, minf);
    box_end(&b, mdia);
    box_end(&b, trak);

    size_t mvex = box_begin(&b, "mvex");
    size_t trex = fullbox_begin(&b, "trex", 0, 0);
    bb_u32(&b, 1); bb_u32(&b, 1); bb_u32(&b, 4500); bb_u32(&b, 0); bb_u32(&b, 0x01010000u);
    box_end(&b, trex);
    box_end(&b, mvex);
    box_end(&b, moov);

    *out_buf = b.d;
    return b.n;
}

/* moof (one sample) + mdat header; the sample itself follows (it is shared between the viewers) */
#define FMP4_SEG_HDR 108
static void build_fmp4_seg_hdr(uint8_t *o, uint32_t seq_num, uint64_t base_dts, uint32_t dur, uint32_t sample_len,
                               int is_key) {
    static const uint8_t tmpl[FMP4_SEG_HDR] = {
        0, 0, 0, 100, 'm', 'o', 'o', 'f',
        0, 0, 0, 16, 'm', 'f', 'h', 'd', 0, 0, 0, 0, /* seq */ 0, 0, 0, 0,
        0, 0, 0, 76, 't', 'r', 'a', 'f',
        0, 0, 0, 16, 't', 'f', 'h', 'd', 0, 2, 0, 0, 0, 0, 0, 1,               /* default-base-is-moof, track 1 */
        0, 0, 0, 20, 't', 'f', 'd', 't', 1, 0, 0, 0, /* dts */ 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 32, 't', 'r', 'u', 'n', 0, 0, 7, 1, 0, 0, 0, 1, /* data offset */ 0, 0, 0, 108,
        /* dur */ 0, 0, 0, 0, /* size */ 0, 0, 0, 0, /* flags */ 0, 0, 0, 0,
        /* mdat size */ 0, 0, 0, 0, 'm', 'd', 'a', 't' };
    memcpy(o, tmpl, sizeof tmpl);
    be32_put(o + 20, seq_num);
    be64_put(o + 60, base_dts);
    be32_put(o + 88, dur);
    be32_put(o + 92, sample_len);
    be32_put(o + 96, is_key ? 0x02000000u : 0x01010000u);
    be32_put(o + 100, sample_len + 8u);
}

/* ------------------------------------------------------------------ G.711 RMS dBFS */
static int16_t ulaw_dec_one(uint8_t u) {
    u = (uint8_t)~u;
    int t = ((u & 0x0f) << 3) + 0x84;
    t <<= (u & 0x70) >> 4;
    return (int16_t)((u & 0x80) ? (0x84 - t) : (t - 0x84));
}

static double ulaw_rms_dbfs(const uint8_t *u, size_t n) {
    if (!n) return -96.0;
    double acc = 0.0;
    for (size_t i = 0; i < n; i++) {
        double s = (double)ulaw_dec_one(u[i]);
        acc += s * s;
    }
    double rms = sqrt(acc / (double)n);
    if (rms < 1.0) return -96.0;
    return 20.0 * log10(rms / 32768.0);
}

/* ------------------------------------------------------------------ RTSP Digest helper */
struct digest_ch { char realm[96], nonce[128], qop[32], opaque[96]; int valid; };

static void parse_digest_param(const char *hdr, const char *key, char *out, size_t on) {
    out[0] = 0;
    size_t kl = strlen(key);
    for (const char *p = hdr; p && *p; p++) {
        if ((p == hdr || p[-1] == ' ' || p[-1] == ',') && !strncasecmp(p, key, kl) && p[kl] == '=') {
            p += kl + 1;
            int q = (*p == '"');
            if (q) p++;
            size_t i = 0;
            while (p[i] && (q ? p[i] != '"' : (p[i] != ',' && p[i] != ' ' && p[i] != '\r')) && i < on - 1) {
                out[i] = p[i]; i++;
            }
            out[i] = 0;
            return;
        }
    }
}

static void parse_www_auth(const char *val, struct digest_ch *ch) {
    memset(ch, 0, sizeof *ch);
    if (!val || strncasecmp(val, "Digest ", 7)) return;
    parse_digest_param(val + 7, "realm", ch->realm, sizeof ch->realm);
    parse_digest_param(val + 7, "nonce", ch->nonce, sizeof ch->nonce);
    parse_digest_param(val + 7, "qop", ch->qop, sizeof ch->qop);
    parse_digest_param(val + 7, "opaque", ch->opaque, sizeof ch->opaque);
    ch->valid = ch->nonce[0] != 0;
}

static void build_rtsp_digest(const struct digest_ch *ch, const char *method, const char *uri,
                              uint32_t nc, char *out, size_t on) {
    char a1[256], a2[300], ha1[33], ha2[33], resp[33], cnonce[17], in[512];
    uint8_t dig[16], rnd[8];
    snprintf(a1, sizeof a1, "%s:%s:%s", g_user, ch->realm, g_pass);
    md5(a1, strlen(a1), dig); hex_encode(dig, 16, ha1);
    snprintf(a2, sizeof a2, "%s:%s", method, uri);
    md5(a2, strlen(a2), dig); hex_encode(dig, 16, ha2);
    if (strstr(ch->qop, "auth")) {
        random_bytes(rnd, sizeof rnd); hex_encode(rnd, sizeof rnd, cnonce);
        snprintf(in, sizeof in, "%s:%s:%08x:%s:auth:%s", ha1, ch->nonce, nc, cnonce, ha2);
        md5(in, strlen(in), dig); hex_encode(dig, 16, resp);
        snprintf(out, on, "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                          "uri=\"%s\", response=\"%s\", qop=auth, nc=%08x, cnonce=\"%s\"%s%s%s\r\n",
                 g_user, ch->realm, ch->nonce, uri, resp, nc, cnonce,
                 ch->opaque[0] ? ", opaque=\"" : "", ch->opaque, ch->opaque[0] ? "\"" : "");
    } else {
        snprintf(in, sizeof in, "%s:%s:%s", ha1, ch->nonce, ha2);
        md5(in, strlen(in), dig); hex_encode(dig, 16, resp);
        snprintf(out, on, "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", "
                          "uri=\"%s\", response=\"%s\"\r\n", g_user, ch->realm, ch->nonce, uri, resp);
    }
}

/* ------------------------------------------------------------------ shared access units */
/* One H.264 access unit as an AVCC sample (4-byte lengths): assembled once per feed, then only referenced by
 * the queues of its viewers. */
struct au { int refs, key; uint32_t ts; size_t n, cap; uint8_t d[]; };
static size_t g_au_bytes;                /* capacity of all access units alive */

static struct au *au_room(struct au *a, size_t add) {   /* a (or a new one) with room for add more bytes, or NULL */
    size_t have = a ? a->cap : 0, need = (a ? a->n : 0) + add, cap = have ? have : 16384;
    if (need > AU_MAX) return NULL;
    if (a && need <= have) return a;
    while (cap < need) cap *= 2;
    if (cap > AU_MAX) cap = AU_MAX;
    struct au *b = realloc(a, sizeof *b + cap);
    if (!b) return NULL;
    if (!a) { memset(b, 0, sizeof *b); b->refs = 1; }
    g_au_bytes += cap - have;
    b->cap = cap;
    return b;
}

static struct au *au_fit(struct au *a) {                 /* complete: give the unused room back */
    struct au *b = realloc(a, sizeof *b + a->n);
    if (!b) return a;
    g_au_bytes -= b->cap - b->n;
    b->cap = b->n;
    return b;
}

static void au_unref(struct au *a) {
    if (a && --a->refs == 0) { g_au_bytes -= a->cap; free(a); }
}

/* ------------------------------------------------------------------ WebSocket clients */
enum cli_kind { CK_HTTP = 0, CK_WS_VIDEO, CK_WS_AUDIO, CK_WS_TALK };

/* one message waiting to be sent: its own bytes, then (video) the shared sample */
struct msg { struct msg *next; struct au *au; int64_t t; size_t hn, off; int keep; uint8_t h[]; };

struct client {
    int      fd;
    enum cli_kind kind;
    int      feed_idx;             /* FEED_* */
    struct in_addr peer;
    uint8_t  rx[CLIENT_RX_MAX];
    size_t   rx_n;
    struct msg *q_head, *q_tail;
    size_t   q_bytes;              /* unsent */
    int      q_n;
    int      dead;                 /* clients_service frees it */
    int64_t  born_ms, rx_ms, ping_ms, closing_ms;
    int64_t  tx_ms;                /* it last took data, or had nothing to take (clients_service) */
    int      started;              /* video: has info + init of cfg_gen */
    int      need_key;             /* video: frames were dropped, go on at the next IDR */
    uint32_t cfg_gen, fmp4_seq;
    uint64_t fmp4_dts;
    int      audio_cnt;
};

static struct client g_clients[MAX_CLIENTS];

static void client_free(struct client *c);

static size_t msg_left(const struct msg *m) { return m->hn + (m->au ? m->au->n : 0) - m->off; }

static void msg_free(struct client *c, struct msg *m) {
    c->q_bytes -= msg_left(m);
    c->q_n--;
    au_unref(m->au);
    free(m);
}

/* queue one message; keep = control / info messages that client_flush must not drop */
static int client_queue(struct client *c, const void *a, size_t an, const void *b, size_t bn, struct au *au, int keep) {
    if (c->dead || c->closing_ms) return -1;
    struct msg *m = c->q_n < CLIENT_Q_MSGS ? malloc(sizeof *m + an + bn) : NULL;
    if (!m) { if (keep) c->dead = 1; return -1; }
    memcpy(m->h, a, an);
    if (bn) memcpy(m->h + an, b, bn);
    m->next = NULL;
    m->au = au;
    if (au) au->refs++;
    m->t = now_ms();
    m->hn = an + bn;
    m->off = 0;
    m->keep = keep;
    if (c->q_tail) c->q_tail->next = m;
    else c->q_head = m;
    c->q_tail = m;
    c->q_bytes += msg_left(m);
    c->q_n++;
    return 0;
}

/* drop the queued media (never half a message, never info / init / control messages) */
static void client_flush(struct client *c) {
    struct msg **pp = &c->q_head, *m, *last = NULL;
    while ((m = *pp) != NULL) {
        if (m->keep || m->off) { last = m; pp = &m->next; continue; }
        *pp = m->next;
        msg_free(c, m);
    }
    c->q_tail = last;
}

static int client_send(struct client *c) {         /* as much as the socket takes; -1 = connection broken */
    for (int budget = 32; c->q_head && budget > 0; budget--) {
        struct msg *m = c->q_head;
        struct iovec iov[2];
        struct msghdr mh;
        int k = 0;
        if (m->off < m->hn) iov[k++] = (struct iovec){ m->h + m->off, m->hn - m->off };
        if (m->au) {
            size_t ao = m->off > m->hn ? m->off - m->hn : 0;
            iov[k++] = (struct iovec){ m->au->d + ao, m->au->n - ao };
        }
        memset(&mh, 0, sizeof mh);
        mh.msg_iov = iov;
        mh.msg_iovlen = (size_t)k;
        ssize_t w = sendmsg(c->fd, &mh, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? 0 : -1;
        if (w > 0) c->tx_ms = now_ms();
        m->off += (size_t)w;
        c->q_bytes -= (size_t)w;
        if (msg_left(m)) return 0;
        c->q_head = m->next;
        if (!c->q_head) c->q_tail = NULL;
        msg_free(c, m);
    }
    return 0;
}

static size_t ws_hdr(uint8_t *h, uint8_t opcode, size_t len) {
    h[0] = (uint8_t)(0x80u | (opcode & 0x0fu));
    if (len < 126) { h[1] = (uint8_t)len; return 2; }
    if (len < 65536) { h[1] = 126; be16_put(h + 2, (uint16_t)len); return 4; }
    h[1] = 127;
    be64_put(h + 2, (uint64_t)len);
    return 10;
}

static int ws_queue_frame(struct client *c, uint8_t opcode, const void *payload, size_t len, int keep) {
    uint8_t hdr[10];
    return client_queue(c, hdr, ws_hdr(hdr, opcode, len), payload, len, NULL, keep);
}

static int ws_queue_text(struct client *c, const char *s) {
    return ws_queue_frame(c, 0x01, s, strlen(s), 1);
}

static void ws_close(struct client *c, unsigned code) {
    uint8_t pl[2];
    be16_put(pl, (uint16_t)code);
    ws_queue_frame(c, 0x08, pl, 2, 1);
    if (!c->closing_ms) c->closing_ms = now_ms();
}

/* tell the page why, then close */
static void ws_error_close(struct client *c, const char *code, const char *text, unsigned ws_code) {
    char m[224];
    snprintf(m, sizeof m, "{\"type\":\"error\",\"code\":\"%s\",\"error\":\"%s\"}", code, text);
    ws_queue_text(c, m);
    ws_close(c, ws_code);
}

/* ------------------------------------------------------------------ RTSP feeds (SD, HD video; audio alone) */
enum rtsp_state {
    RS_IDLE = 0, RS_CONNECTING, RS_DESCRIBE, RS_SETUP_V, RS_SETUP_A, RS_PLAY_WAIT, RS_PLAYING
};

struct rtsp_feed {
    const char *name;
    const char *path;
    int      want_v, want_a;       /* tracks to SETUP */
    int      fd;
    enum rtsp_state state;
    int64_t  state_ms;             /* handshake started / last media packet (the deadline clock) */
    uint8_t *rx;
    size_t   rx_n;
    char     tx[2048];
    size_t   tx_n;
    int      cseq;
    uint32_t nc;
    char     session[96];
    char     v_ctrl[160], a_ctrl[160];
    struct digest_ch ch;
    int      auth_tried;
    int64_t  idle_since, retry_at, next_ka;
    int      fails, live;
    char     why[64];              /* the failure that was logged last */

    /* H.264 state */
    uint8_t  sps[256], pps[256];
    size_t   sps_n, pps_n;
    struct sps_info si;
    int      si_ok;
    uint32_t cfg_gen;              /* changes with every new SPS / PPS: the viewers get a new init */
    struct au *cur;                /* access unit being assembled */
    int      cur_has_ts, cur_bad;
    uint32_t cur_ts;
    size_t   nal_at;               /* FU-A: offset of this NAL's length field in cur */
    int      fu_active, has_seq;
    uint16_t seq;
    struct au *held;               /* complete: waits for the next one's timestamp (= its duration) */

    uint64_t video_frames, audio_pkts, dropped;
    int64_t  frame_ms;             /* last complete frame */
    double   audio_dbfs;
};

enum { FEED_SD, FEED_HD, FEED_AUDIO, NFEEDS };
static struct rtsp_feed g_feeds[NFEEDS] = {
    { .name = "sd",    .path = "/live/profile.0", .want_v = 1, .fd = -1, .audio_dbfs = -96.0 },
    { .name = "hd",    .path = "/live/HD",        .want_v = 1, .fd = -1, .audio_dbfs = -96.0 },
    { .name = "audio", .path = "/live/profile.0", .want_a = 1, .fd = -1, .audio_dbfs = -96.0 }
};

/* ------------------------------------------------------------------ Dedicated Talk-back RTSP */
enum tb_state { TB_IDLE = 0, TB_CONNECTING, TB_DESCRIBE, TB_SETUP, TB_PLAY_WAIT, TB_READY };

struct talkback {
    int      fd;
    enum tb_state state;
    struct client *owner;
    int64_t  started_ms;
    uint8_t  rx[8192];
    size_t   rx_n;
    char     tx[RTSP_TX_MAX];
    size_t   tx_n;
    int      cseq;
    uint32_t nc;
    char     session[96];
    char     b_ctrl[160];
    struct digest_ch ch;
    int      auth_tried, req_fallback;
    uint8_t  jitter[TALK_JITTER_MAX];
    size_t   jitter_n;
    uint16_t rtp_seq;
    uint32_t rtp_ts, rtp_ssrc;
    int64_t  next_tick_ms, next_ka_ms, last_rx_ms;
    uint64_t pkts_sent;
    double   mic_dbfs;
};

static struct talkback g_tb = { .fd = -1, .mic_dbfs = -96.0 };

static int is_viewer(const struct client *c, int idx) {
    return c->fd >= 0 && (c->kind == CK_WS_VIDEO || c->kind == CK_WS_AUDIO) && c->feed_idx == idx &&
           !c->dead && !c->closing_ms;
}

static int feed_viewer_count(int idx) {
    int n = 0;
    for (int i = 0; i < MAX_CLIENTS; i++) n += is_viewer(&g_clients[i], idx);
    return n;
}

static void feed_need_key(int idx) {               /* frames are missing: every viewer goes on at the next IDR */
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (is_viewer(&g_clients[i], idx)) g_clients[i].need_key = 1;
}

static void feed_tell(int idx, const char *json) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (is_viewer(&g_clients[i], idx)) ws_queue_text(&g_clients[i], json);
}

static void feed_tell_down(int idx, struct client *only) {
    char m[96];
    int64_t s = (g_feeds[idx].retry_at - now_ms() + 999) / 1000;
    snprintf(m, sizeof m, "{\"type\":\"status\",\"live\":false,\"retry_s\":%d}", s > 0 ? (int)s : 0);
    if (only) ws_queue_text(only, m);
    else feed_tell(idx, m);
}

static void feed_close(struct rtsp_feed *f) {
    if (f->fd >= 0) {
        if (f->state == RS_PLAYING && f->session[0]) {
            char req[512];
            int n = snprintf(req, sizeof req,
                             "TEARDOWN rtsp://%s:%d%s RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                             g_rtsp_host, g_rtsp_port, f->path, ++f->cseq, f->session);
            if (n > 0 && (size_t)n < sizeof req) (void)send(f->fd, req, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
        }
        close(f->fd);
        f->fd = -1;
        feed_need_key((int)(f - g_feeds));         /* the next session starts anywhere in a GOP */
    }
    f->state = RS_IDLE;
    free(f->rx);
    f->rx = NULL;
    f->rx_n = f->tx_n = 0;
    f->session[0] = f->v_ctrl[0] = f->a_ctrl[0] = 0;
    au_unref(f->cur);
    au_unref(f->held);
    f->cur = f->held = NULL;
    f->cur_has_ts = f->cur_bad = f->fu_active = f->has_seq = f->live = 0;
}

/* The session failed: back off (2 s doubling to 60 s; each try costs the vendor app a StreamOn / StreamOff pair),
 * one log line per change, tell the viewers. A refused connect costs nothing (the server is not running, e.g. the
 * vendor app restarts for a minute): every 2 s. */
static void feed_fail(struct rtsp_feed *f, const char *why) {
    int idx = (int)(f - g_feeds), refused = f->state == RS_IDLE || f->state == RS_CONNECTING;
    int64_t delay = RTSP_RETRY_MS;
    feed_close(f);
    if (f->fails < 100 && !(refused && f->fails)) f->fails++;
    for (int i = 1; i < f->fails && delay < RTSP_RETRY_MAX_MS && !refused; i++) delay *= 2;
    f->retry_at = now_ms() + (delay < RTSP_RETRY_MAX_MS ? delay : RTSP_RETRY_MAX_MS);
    if (strcmp(f->why, why)) {
        snprintf(f->why, sizeof f->why, "%s", why);
        cctv_log("rtsp %s: %s", f->name, f->why);
    }
    if (f->fails < FEED_MAX_FAILS) { feed_tell_down(idx, NULL); return; }
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (is_viewer(&g_clients[i], idx))
            ws_error_close(&g_clients[i], "no_video", "The camera's video server does not answer", 1013);
}

static void feed_media(struct rtsp_feed *f, int64_t now) {     /* a media packet of a wanted track came */
    f->state_ms = now;
    if (f->live || f->state != RS_PLAYING) return;
    f->live = 1;
    f->fails = 0;
    f->why[0] = 0;
    if (f->want_a) cctv_log("rtsp %s playing", f->name);
    else cctv_log("rtsp %s playing (%ux%u %s)", f->name, f->si_ok ? f->si.width : 0, f->si_ok ? f->si.height : 0,
                  f->si_ok ? f->si.codec : "?");
    feed_tell((int)(f - g_feeds), "{\"type\":\"status\",\"live\":true}");
}

static void tb_close(int send_teardown) {
    if (g_tb.fd >= 0) {
        if (send_teardown && g_tb.session[0] && !g_tb.tx_n) {   /* (not into half a frame: the close does it then) */
            char req[512];
            int n = snprintf(req, sizeof req,
                             "TEARDOWN rtsp://%s:%d/live/profile.0 RTSP/1.0\r\nCSeq: %d\r\nSession: %s\r\n\r\n",
                             g_rtsp_host, g_rtsp_port, ++g_tb.cseq, g_tb.session);
            if (n > 0 && (size_t)n < sizeof req) (void)send(g_tb.fd, req, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
        }
        close(g_tb.fd);
        g_tb.fd = -1;
    }
    g_tb.state = TB_IDLE;
    g_tb.owner = NULL;
    g_tb.rx_n = g_tb.tx_n = g_tb.jitter_n = 0;
    g_tb.session[0] = g_tb.b_ctrl[0] = 0;
    g_tb.mic_dbfs = -96.0;
}

static void reset_all_rtsp(void) {
    for (int i = 0; i < NFEEDS; i++) feed_close(&g_feeds[i]);
    tb_close(1);
}

static int open_rtsp_tcp(void) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    set_nonblock(fd);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_rtsp_port);
    if (inet_pton(AF_INET, g_rtsp_host, &sa.sin_addr) != 1) { close(fd); return -1; }
    int r = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (r < 0 && errno != EINPROGRESS) { close(fd); return -1; }
    return fd;
}

static void resolve_url(const char *base_path, const char *ctrl, char *out, size_t on) {
    if (!ctrl || !ctrl[0] || !strcmp(ctrl, "*"))
        snprintf(out, on, "rtsp://%s:%d%s", g_rtsp_host, g_rtsp_port, base_path);
    else if (!strncasecmp(ctrl, "rtsp://", 7))
        snprintf(out, on, "%s", ctrl);
    else
        snprintf(out, on, "rtsp://%s:%d%s/%s", g_rtsp_host, g_rtsp_port, base_path,
                 ctrl[0] == '/' ? ctrl + 1 : ctrl);
}

static void feed_queue_req(struct rtsp_feed *f, const char *method, const char *uri, const char *extra) {
    char auth[900] = "", sess[128] = "";
    if (f->ch.valid && g_pass[0]) build_rtsp_digest(&f->ch, method, uri, ++f->nc, auth, sizeof auth);
    if (f->session[0]) snprintf(sess, sizeof sess, "Session: %s\r\n", f->session);
    int n = snprintf(f->tx, sizeof f->tx, "%s %s RTSP/1.0\r\nCSeq: %d\r\n%s%s%s\r\n",
                     method, uri, ++f->cseq, sess, auth, extra ? extra : "");
    f->tx_n = (n > 0 && (size_t)n < sizeof f->tx) ? (size_t)n : 0;
}

static void feed_request(struct rtsp_feed *f) {    /* (re)send the request of the current state */
    char uri[256];
    const char *tr = f->state == RS_SETUP_A && f->want_v ? "Transport: RTP/AVP/TCP;unicast;interleaved=2-3\r\n"
                                                         : "Transport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n";
    resolve_url(f->path, f->state == RS_SETUP_V ? f->v_ctrl : f->state == RS_SETUP_A ? f->a_ctrl : "*", uri, sizeof uri);
    if (f->state == RS_DESCRIBE) feed_queue_req(f, "DESCRIBE", uri, "Accept: application/sdp\r\n");
    else if (f->state == RS_PLAY_WAIT) feed_queue_req(f, "PLAY", uri, "Range: npt=0.000-\r\n");
    else feed_queue_req(f, "SETUP", uri, tr);
}

static void feed_start(struct rtsp_feed *f) {
    if (f->state != RS_IDLE) return;
    f->rx = malloc(RTSP_RX_MAX);
    f->fd = f->rx ? open_rtsp_tcp() : -1;
    f->rx_n = f->tx_n = 0;
    f->auth_tried = 0;
    memset(&f->ch, 0, sizeof f->ch);
    f->nc = 0;
    f->state_ms = now_ms();
    if (f->fd < 0) { feed_fail(f, "cannot connect"); return; }
    f->state = RS_CONNECTING;
}

#define SDP_VIDEO 1
#define SDP_AUDIO 2
#define SDP_BACK  4
/* the media sections found (SDP_*); control URLs and, for video, the parameter sets */
static int parse_sdp_tracks(const char *sdp, char *v_ctrl, size_t vn, char *a_ctrl, size_t an,
                            char *b_ctrl, size_t bn, uint8_t *sps, size_t *sps_n,
                            uint8_t *pps, size_t *pps_n) {
    char copy[4096];
    snprintf(copy, sizeof copy, "%s", sdp);
    int cur = 0; /* 1=video, 2=audio */
    int sendonly = 0, found = 0;
    char ctrl[160] = "";

    char *save = NULL;
    for (char *ln = strtok_r(copy, "\r\n", &save); ; ln = strtok_r(NULL, "\r\n", &save)) {
        if (!ln || !strncmp(ln, "m=", 2)) {
            if (cur == 1) { found |= SDP_VIDEO; if (ctrl[0] && v_ctrl && !v_ctrl[0]) snprintf(v_ctrl, vn, "%s", ctrl); }
            if (cur == 2 && sendonly) { found |= SDP_BACK; if (ctrl[0] && b_ctrl) snprintf(b_ctrl, bn, "%s", ctrl); }
            if (cur == 2 && !sendonly) { found |= SDP_AUDIO; if (ctrl[0] && a_ctrl && !a_ctrl[0]) snprintf(a_ctrl, an, "%s", ctrl); }
            if (!ln) break;
            cur = !strncmp(ln, "m=video", 7) ? 1 : !strncmp(ln, "m=audio", 7) ? 2 : 0;
            sendonly = 0; ctrl[0] = 0;
            continue;
        }
        if (!strncmp(ln, "a=control:", 10)) snprintf(ctrl, sizeof ctrl, "%s", ln + 10);
        else if (!strncmp(ln, "a=sendonly", 10)) sendonly = 1;
        else if (cur == 1 && sps && pps && strstr(ln, "sprop-parameter-sets=")) {
            const char *sp = strstr(ln, "sprop-parameter-sets=") + 21;
            char s1[256] = "", s2[256] = "";
            size_t i = 0;
            while (sp[i] && sp[i] != ',' && sp[i] != ';' && i < sizeof s1 - 1) { s1[i] = sp[i]; i++; }
            s1[i] = 0;
            if (sp[i] == ',') {
                sp += i + 1; i = 0;
                while (sp[i] && sp[i] != ';' && sp[i] != ' ' && i < sizeof s2 - 1) { s2[i] = sp[i]; i++; }
                s2[i] = 0;
            }
            int d1 = s1[0] ? base64_decode(s1, sps, 256) : -1;
            int d2 = s2[0] ? base64_decode(s2, pps, 256) : -1;
            if (d1 > 0) *sps_n = (size_t)d1;
            if (d2 > 0) *pps_n = (size_t)d2;
        }
    }
    return found;
}

/* ------------------------------------------------------------------ access units -> MSE fMP4 */
/* memory bound: over the pool limit the viewer with the most queued data skips to the next IDR; if nobody
 * has anything left to drop, the one that has been stuck in one frame the longest is closed */
static void pool_trim(void) {
    while (g_au_bytes > AU_POOL_MAX) {
        struct client *big = NULL, *old = NULL;
        size_t most = 0;
        for (int i = 0; i < MAX_CLIENTS; i++) {
            struct client *c = &g_clients[i];
            if (c->fd < 0 || c->kind != CK_WS_VIDEO || !c->q_head) continue;
            size_t n = 0;
            for (struct msg *m = c->q_head; m; m = m->next) if (m->au && !m->off) n += m->au->n;
            if (n > most) { most = n; big = c; }
            if (c->q_head->au && (!old || c->q_head->t < old->q_head->t)) old = c;
        }
        if (big) { client_flush(big); big->need_key = 1; }
        else if (old) {
            struct msg *m = old->q_head;
            old->q_head = m->next;
            if (!old->q_head) old->q_tail = NULL;
            msg_free(old, m);
            old->dead = 1;
        } else break;
    }
}

/* one complete access unit to every viewer of the feed */
static void feed_send_au(struct rtsp_feed *f, int idx, struct au *a, uint32_t dur) {
    int64_t now = now_ms();
    for (int i = 0; i < MAX_CLIENTS; i++) {
        struct client *c = &g_clients[i];
        if (!is_viewer(c, idx)) continue;

        if (!c->started || c->cfg_gen != f->cfg_gen) {
            if (!a->key || !f->sps_n || !f->pps_n || !f->si_ok) continue;
            char info[160];
            snprintf(info, sizeof info,
                     "{\"type\":\"info\",\"stream\":\"%s\",\"codec\":\"%s\",\"width\":%u,\"height\":%u}",
                     f->name, f->si.codec, f->si.width, f->si.height);
            uint8_t *init = NULL;
            size_t init_n = build_fmp4_init(f->sps, f->sps_n, f->pps, f->pps_n, &f->si, &init);
            client_flush(c);                       /* nothing coded with the old parameters after the new init */
            c->started = init && init_n && ws_queue_text(c, info) == 0 &&
                         ws_queue_frame(c, 0x02, init, init_n, 1) == 0;
            free(init);
            if (!c->started) continue;
            c->cfg_gen = f->cfg_gen;
            c->fmp4_seq = 0;
            c->fmp4_dts = 0;
        }

        /* a viewer that cannot keep up skips to the next IDR: P-frames without their IDR are useless, and an
         * IDR only fits once the stale frames in front of it are gone */
        int slow = c->q_bytes + a->n > CLIENT_Q_MAX || (c->q_head && now - c->q_head->t > CLIENT_LAG_MS);
        if (a->key) {
            if (slow) client_flush(c);
            c->need_key = 0;
        } else if (c->need_key || slow) {
            c->need_key = 1;
            continue;
        }
        uint8_t h[10 + FMP4_SEG_HDR];
        size_t hn = ws_hdr(h, 0x02, FMP4_SEG_HDR + a->n);
        build_fmp4_seg_hdr(h + hn, ++c->fmp4_seq, c->fmp4_dts, dur, (uint32_t)a->n, a->key);
        if (client_queue(c, h, hn + FMP4_SEG_HDR, NULL, 0, a, 0) == 0) c->fmp4_dts += dur;
        else c->need_key = 1;
    }
    pool_trim();
}

/* the complete access unit that waited for its successor's timestamp: its duration is known now (ISO BMFF
 * wants a sample's own duration, next - this, and MSE treats a wrong one as a gap) */
static void feed_send_held(struct rtsp_feed *f, int idx, uint32_t next_ts) {
    struct au *h = f->held;
    f->held = NULL;
    if (!h) return;
    uint32_t dur = next_ts - h->ts;
    feed_send_au(f, idx, h, dur == 0 || dur > 450000u ? 4500u : dur);
    au_unref(h);
}

static void feed_finish_au(struct rtsp_feed *f, int idx) {     /* the one being assembled is complete */
    struct au *a = f->cur;
    if (f->fu_active) f->cur_bad = 1;              /* a fragmented NAL without its end */
    f->fu_active = 0;
    if (f->cur_bad) {
        feed_send_held(f, idx, f->cur_ts);
        f->cur_bad = 0;
        f->dropped++;
        feed_need_key(idx);
        if (a) { a->n = 0; a->key = 0; }
        return;
    }
    if (!a || !a->n) return;
    feed_send_held(f, idx, f->cur_ts);
    f->cur = NULL;
    a->ts = f->cur_ts;
    f->held = au_fit(a);
    f->video_frames++;
    f->frame_ms = now_ms();
}

static void feed_put(struct rtsp_feed *f, const void *p, size_t n) {    /* append to the access unit */
    struct au *a = f->cur_bad ? NULL : au_room(f->cur, n);
    if (!a) { f->cur_bad = 1; return; }
    f->cur = a;
    memcpy(a->d + a->n, p, n);
    a->n += n;
}

static void feed_param_set(struct rtsp_feed *f, uint8_t *dst, size_t *dn, const uint8_t *nal, size_t n) {
    if (n > 256 || (n == *dn && !memcmp(dst, nal, n))) return;
    memcpy(dst, nal, n);
    *dn = n;
    if (dst == f->sps) f->si_ok = parse_sps(f->sps, f->sps_n, &f->si) == 0;
    f->cfg_gen++;                                  /* the viewers get a new info + init, starting at an IDR */
}

static void feed_add_nal(struct rtsp_feed *f, const uint8_t *nal, size_t n) {
    uint8_t len[4], nt = n ? nal[0] & 0x1fu : 0;
    if (!n || nt == 9) return;                     /* AUD */
    if (nt == 7) { feed_param_set(f, f->sps, &f->sps_n, nal, n); return; }
    if (nt == 8) { feed_param_set(f, f->pps, &f->pps_n, nal, n); return; }
    be32_put(len, (uint32_t)n);
    feed_put(f, len, 4);
    feed_put(f, nal, n);
    if (nt == 5 && f->cur) f->cur->key = 1;
}

static void feed_handle_video_rtp(struct rtsp_feed *f, int idx, const uint8_t *pkt, size_t len) {
    if (len < 12 || (pkt[0] >> 6) != 2) return;
    size_t off = 12 + (size_t)(pkt[0] & 0x0f) * 4;
    if (pkt[0] & 0x10) {
        if (off + 4 > len) return;
        off += 4 + (size_t)be16_get(pkt + off + 2) * 4;
    }
    size_t end = len;
    if ((pkt[0] & 0x20) && end > off) {
        size_t pad = pkt[end - 1];
        if (pad < end - off) end -= pad;
    }
    feed_media(f, now_ms());
    if (off >= end) return;
    int marker = (pkt[1] & 0x80) != 0;
    uint16_t seq = be16_get(pkt + 2);
    uint32_t ts = be32_get(pkt + 4);
    const uint8_t *pl = pkt + off;
    size_t pln = end - off;

    /* a new timestamp starts a new access unit; every packet belongs to the one of its own timestamp */
    if (f->cur_has_ts && ts != f->cur_ts) feed_finish_au(f, idx);
    f->cur_ts = ts;
    f->cur_has_ts = 1;

    uint8_t nt = pl[0] & 0x1fu;
    if (f->has_seq && seq != (uint16_t)(f->seq + 1)) {     /* lost RTP packet upstream */
        if (f->fu_active || (f->cur && f->cur->n > 0)) {
            f->fu_active = 0;
            f->cur_bad = 1;                                /* feed_finish_au flushes held, counts drop, sets need_key */
        } else {                                           /* whole packet(s) lost between AUs: flush intact held first */
            feed_send_held(f, idx, ts);
            f->dropped++;
            feed_need_key(idx);
        }
    } else if (f->fu_active && nt != 28) {                 /* unfinished FU-A before another NAL */
        f->fu_active = 0;
        f->cur_bad = 1;
    }
    f->seq = seq;
    f->has_seq = 1;
    if (nt >= 1 && nt <= 23) {
        feed_add_nal(f, pl, pln);
    } else if (nt == 24) { /* STAP-A */
        size_t pos = 1;
        while (pos + 2 <= pln) {
            uint16_t sz = be16_get(pl + pos); pos += 2;
            if (pos + sz > pln) break;
            feed_add_nal(f, pl + pos, sz);
            pos += sz;
        }
    } else if (nt == 28 && pln >= 2) { /* FU-A: straight into the access unit */
        uint8_t fh = pl[1], nal0 = (uint8_t)((pl[0] & 0xe0u) | (fh & 0x1fu));
        if (fh & 0x80) {
            static const uint8_t zero[4];
            if (f->fu_active) f->cur_bad = 1;
            f->nal_at = f->cur ? f->cur->n : 0;
            feed_put(f, zero, 4);
            feed_put(f, &nal0, 1);
            f->fu_active = 1;
        } else if (!f->fu_active) {
            f->cur_bad = 1;                        /* its start is missing */
        }
        feed_put(f, pl + 2, pln - 2);
        if ((fh & 0x40) && f->fu_active) {
            f->fu_active = 0;
            if (!f->cur_bad && f->cur) {
                be32_put(f->cur->d + f->nal_at, (uint32_t)(f->cur->n - f->nal_at - 4));
                if ((nal0 & 0x1fu) == 5) f->cur->key = 1;
            }
        }
    }
    if (marker) { feed_finish_au(f, idx); f->cur_has_ts = 0; }
}

static void feed_handle_audio_rtp(struct rtsp_feed *f, int idx, const uint8_t *pkt, size_t len) {
    if (len <= 12 || (pkt[0] >> 6) != 2) return;
    size_t off = 12 + (size_t)(pkt[0] & 0x0f) * 4;
    if ((pkt[0] & 0x10) && off + 4 <= len) off += 4 + (size_t)be16_get(pkt + off + 2) * 4;
    if (off >= len) return;
    const uint8_t *pcmu = pkt + off;
    size_t pn = len - off;
    if ((pkt[0] & 0x20) && pkt[len - 1] && pkt[len - 1] <= pn) pn -= pkt[len - 1];   /* RTP padding is not audio */
    feed_media(f, now_ms());
    if (!pn) return;
    f->audio_pkts++;
    if ((f->audio_pkts % 5) == 1) f->audio_dbfs = ulaw_rms_dbfs(pcmu, pn);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        struct client *c = &g_clients[i];
        if (!is_viewer(c, idx) || c->q_bytes + pn > AUDIO_Q_MAX) continue;
        ws_queue_frame(c, 0x02, pcmu, pn, 0);
        if ((++c->audio_cnt % 15) == 0) {
            char lvl[64];
            snprintf(lvl, sizeof lvl, "{\"type\":\"level\",\"dbfs\":%.1f}", f->audio_dbfs);
            ws_queue_text(c, lvl);
        }
    }
}

/* Parse an RTSP reply at rx: the bytes it takes, 0 = not complete yet, -1 = not an RTSP reply. */
static ssize_t parse_rtsp_reply(const uint8_t *rx, size_t n, int *status, char *sess, size_t sn,
                                char *www, size_t wn, char *body, size_t bn) {
    if (n >= 5 && memcmp(rx, "RTSP/", 5)) return -1;
    const uint8_t *e = memmem(rx, n, "\r\n\r\n", 4);
    if (!e) return n > 8192 ? -1 : 0;
    size_t hlen = (size_t)(e - rx);
    char head[2048];
    size_t cp = hlen < sizeof head - 1 ? hlen : sizeof head - 1;
    memcpy(head, rx, cp); head[cp] = 0;

    long cl = 0;
    *status = 500;
    if (www) www[0] = 0;
    char *save = NULL;
    char *line = strtok_r(head, "\r\n", &save);
    char *sp = line ? strchr(line, ' ') : NULL;
    if (sp) *status = atoi(sp + 1);
    while ((line = strtok_r(NULL, "\r\n", &save)) != NULL) {
        if (!strncasecmp(line, "Content-Length:", 15)) cl = strtol(line + 15, NULL, 10);
        else if (!strncasecmp(line, "Session:", 8) && sess) {
            const char *v = line + 8; while (*v == ' ') v++;
            size_t i = 0;
            while (v[i] && v[i] != ';' && v[i] != ' ' && i < sn - 1) { sess[i] = v[i]; i++; }
            sess[i] = 0;
        } else if (!strncasecmp(line, "WWW-Authenticate:", 17) && www && !www[0]) {
            const char *v = line + 17; while (*v == ' ') v++;
            if (!strncasecmp(v, "Digest ", 7)) snprintf(www, wn, "%s", v);
        }
    }
    if (cl < 0 || cl > 32768) return -1;
    if (n < hlen + 4 + (size_t)cl) return 0;
    if (body && bn > 0) {
        size_t bc = (size_t)cl < bn - 1 ? (size_t)cl : bn - 1;
        memcpy(body, rx + hlen + 4, bc);
        body[bc] = 0;
    }
    return (ssize_t)(hlen + 4 + (size_t)cl);
}

/* the reply to the current request; 0 = go on, -1 = the feed was closed */
static int feed_reply(struct rtsp_feed *f, int idx, int st, const char *www, const char *body) {
    if (f->state == RS_PLAYING) {                  /* keepalive: only a lost session matters */
        if (st == 401 || st == 454) { feed_fail(f, "the RTSP server ended the session"); return -1; }
        return 0;
    }
    if (st == 401 && !f->auth_tried && g_pass[0] && www[0]) {
        parse_www_auth(www, &f->ch);
        if (f->ch.valid) { f->auth_tried = 1; feed_request(f); return 0; }
    }
    if (st != 200) {
        char why[64];
        snprintf(why, sizeof why, "the RTSP server answers %d (step %d)", st, (int)f->state);
        feed_fail(f, why);
        return -1;
    }
    f->auth_tried = 0;
    switch (f->state) {
    case RS_DESCRIBE: {
        uint8_t sps[256], pps[256];
        size_t sn = 0, pn = 0;
        f->v_ctrl[0] = f->a_ctrl[0] = 0;
        int got = parse_sdp_tracks(body, f->v_ctrl, sizeof f->v_ctrl, f->a_ctrl, sizeof f->a_ctrl, NULL, 0,
                                   sps, &sn, pps, &pn);
        if (f->want_a && !(got & SDP_AUDIO)) {     /* e.g. vf-rtspd without its audio track */
            for (int i = 0; i < MAX_CLIENTS; i++)
                if (is_viewer(&g_clients[i], idx))
                    ws_error_close(&g_clients[i], "no_audio", "The camera's stream has no sound", 1000);
            feed_close(f);
            return -1;
        }
        if (f->want_v && !(got & SDP_VIDEO)) { feed_fail(f, "the stream has no video"); return -1; }
        if (f->want_v && sn) feed_param_set(f, f->sps, &f->sps_n, sps, sn);
        if (f->want_v && pn) feed_param_set(f, f->pps, &f->pps_n, pps, pn);
        f->state = f->want_v ? RS_SETUP_V : RS_SETUP_A;
        break;
    }
    case RS_SETUP_V: f->state = f->want_a ? RS_SETUP_A : RS_PLAY_WAIT; break;
    case RS_SETUP_A: f->state = RS_PLAY_WAIT; break;
    case RS_PLAY_WAIT:
        f->state = RS_PLAYING;
        f->state_ms = now_ms();
        f->next_ka = f->state_ms + RTSP_KEEPALIVE_MS;
        return 0;
    default: return 0;
    }
    feed_request(f);
    return 0;
}

static void feed_step_rx(struct rtsp_feed *f, int idx) {
    ssize_t r = recv(f->fd, f->rx + f->rx_n, RTSP_RX_MAX - f->rx_n, 0);
    if (r <= 0) {
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        feed_fail(f, "the RTSP server closed the connection");
        return;
    }
    f->rx_n += (size_t)r;

    size_t off = 0;                                /* parsed so far; what is left moves to the front once, below */
    while (off < f->rx_n) {
        const uint8_t *p = f->rx + off;
        size_t left = f->rx_n - off;
        if (p[0] == 0x24) {
            if (left < 4) break;
            size_t ln = be16_get(p + 2);
            if (left < 4 + ln) break;
            if (f->state >= RS_PLAY_WAIT) {
                int ach = f->want_v ? 2 : 0;
                if (f->want_a && p[1] == ach) feed_handle_audio_rtp(f, idx, p + 4, ln);
                else if (f->want_v && !f->want_a && p[1] == 0) feed_handle_video_rtp(f, idx, p + 4, ln);
            }
            off += 4 + ln;
            continue;
        }
        if (f->state == RS_PLAYING && memcmp(p, "RTSP/", left < 5 ? left : 5)) {   /* lost sync: next frame */
            const uint8_t *d = memchr(p + 1, 0x24, left - 1);
            off = d ? (size_t)(d - f->rx) : f->rx_n;
            continue;
        }
        int st = 0;
        char www[256] = "", body[4096] = "";
        ssize_t used = parse_rtsp_reply(p, left, &st, f->session, sizeof f->session, www, sizeof www, body, sizeof body);
        if (used < 0) { feed_fail(f, "the RTSP server sends something else"); return; }
        if (used == 0) break;
        off += (size_t)used;
        if (feed_reply(f, idx, st, www, body) != 0) return;
    }
    f->rx_n -= off;
    if (off && f->rx_n) memmove(f->rx, f->rx + off, f->rx_n);
    if (f->rx_n == RTSP_RX_MAX) feed_fail(f, "the RTSP server sends something else");
}

/* ------------------------------------------------------------------ Talk-back RTSP state machine */
static void tb_queue_req(const char *method, const char *uri, const char *extra) {
    char auth[900] = "", sess[128] = "";
    if (g_tb.ch.valid && g_pass[0]) build_rtsp_digest(&g_tb.ch, method, uri, ++g_tb.nc, auth, sizeof auth);
    if (g_tb.session[0]) snprintf(sess, sizeof sess, "Session: %s\r\n", g_tb.session);
    size_t room = sizeof g_tb.tx - g_tb.tx_n;
    int n = snprintf(g_tb.tx + g_tb.tx_n, room, "%s %s RTSP/1.0\r\nCSeq: %d\r\n%s%s%s\r\n",
                     method, uri, ++g_tb.cseq, sess, auth, extra ? extra : "");
    if (n > 0 && (size_t)n < room) g_tb.tx_n += (size_t)n;
}

/* talk is over: the RTSP session ends (TEARDOWN releases the speaker), the page is told and closed */
static void tb_end(const char *code, const char *text, int teardown) {
    struct client *o = g_tb.owner;
    tb_close(teardown);
    if (o && o->fd >= 0) ws_error_close(o, code, text, 1000);
}

static int tb_start(struct client *owner) {
    if (g_tb.owner && g_tb.owner != owner) return -1;
    tb_close(0);
    g_tb.fd = open_rtsp_tcp();
    if (g_tb.fd < 0) return -2;
    g_tb.owner = owner;
    g_tb.state = TB_CONNECTING;
    g_tb.auth_tried = g_tb.req_fallback = 0;
    memset(&g_tb.ch, 0, sizeof g_tb.ch);
    g_tb.nc = 0;
    g_tb.pkts_sent = 0;
    g_tb.started_ms = g_tb.last_rx_ms = now_ms();
    uint8_t rnd[10] = { 0 };
    random_bytes(rnd, sizeof rnd);
    g_tb.rtp_seq = be16_get(rnd);
    g_tb.rtp_ts = be32_get(rnd + 2);
    g_tb.rtp_ssrc = be32_get(rnd + 6);
    return 0;
}

static void tb_step_rx(void) {
    ssize_t r = recv(g_tb.fd, g_tb.rx + g_tb.rx_n, sizeof g_tb.rx - g_tb.rx_n, 0);
    if (r <= 0) {
        if (r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
        tb_end("talk", "The camera closed the talk channel", 0);
        return;
    }
    g_tb.rx_n += (size_t)r;

    while (g_tb.rx_n > 0) {
        size_t used;
        if (g_tb.rx[0] == 0x24) {
            used = g_tb.rx_n < 4 ? 4 : 4u + be16_get(g_tb.rx + 2);
            if (g_tb.rx_n < used) {
                if (used > sizeof g_tb.rx) tb_end("talk", "The camera sends unexpected data", 0);
                break;
            }
            g_tb.rx_n -= used;
            memmove(g_tb.rx, g_tb.rx + used, g_tb.rx_n);
            continue;
        }
        int st = 0;
        char www[256] = "", body[4096] = "", uri[256];
        ssize_t got = parse_rtsp_reply(g_tb.rx, g_tb.rx_n, &st, g_tb.session, sizeof g_tb.session,
                                       www, sizeof www, body, sizeof body);
        if (got < 0 || (got == 0 && g_tb.rx_n == sizeof g_tb.rx)) { tb_end("talk", "The camera sends unexpected data", 0); return; }
        if (got == 0) break;
        g_tb.rx_n -= (size_t)got;
        memmove(g_tb.rx, g_tb.rx + got, g_tb.rx_n);
        if (g_tb.state == TB_READY) {              /* keepalive reply: only a lost session matters */
            if (st != 454 && st != 401) continue;
            tb_end("talk", "The camera ended the talk session", 0);
            return;
        }

        if (st == 401 && !g_tb.auth_tried && g_pass[0] && www[0]) {
            parse_www_auth(www, &g_tb.ch);
            if (g_tb.ch.valid) {
                g_tb.auth_tried = 1;
                const char *rq = g_tb.req_fallback ? "" : "Require: www.onvif.org/ver20/backchannel\r\n";
                char ex[192];
                if (g_tb.state == TB_DESCRIBE) {
                    resolve_url("/live/profile.0", "*", uri, sizeof uri);
                    snprintf(ex, sizeof ex, "%sAccept: application/sdp\r\n", rq);
                    tb_queue_req("DESCRIBE", uri, ex);
                } else if (g_tb.state == TB_SETUP) {
                    resolve_url("/live/profile.0", g_tb.b_ctrl, uri, sizeof uri);
                    snprintf(ex, sizeof ex, "%sTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n", rq);
                    tb_queue_req("SETUP", uri, ex);
                } else if (g_tb.state == TB_PLAY_WAIT) {
                    resolve_url("/live/profile.0", "*", uri, sizeof uri);
                    snprintf(ex, sizeof ex, "%sRange: npt=0.000-\r\n", rq);
                    tb_queue_req("PLAY", uri, ex);
                }
                continue;
            }
        }
        if (g_tb.state == TB_DESCRIBE && st == 551 && !g_tb.req_fallback) {
            g_tb.req_fallback = 1;
            resolve_url("/live/profile.0", "*", uri, sizeof uri);
            tb_queue_req("DESCRIBE", uri, "Accept: application/sdp\r\n");
            continue;
        }
        if (st != 200) {
            char msg[96];
            snprintf(msg, sizeof msg, "The camera refused the talk channel (RTSP status %d)", st);
            tb_end("talk", msg, 0);
            return;
        }
        g_tb.auth_tried = 0;
        const char *rq = g_tb.req_fallback ? "" : "Require: www.onvif.org/ver20/backchannel\r\n";
        char ex[192];
        if (g_tb.state == TB_DESCRIBE) {
            g_tb.b_ctrl[0] = 0;
            parse_sdp_tracks(body, NULL, 0, NULL, 0, g_tb.b_ctrl, sizeof g_tb.b_ctrl, NULL, NULL, NULL, NULL);
            if (!g_tb.b_ctrl[0]) { tb_end("talk", "The camera's stream has no talk channel", 0); return; }
            resolve_url("/live/profile.0", g_tb.b_ctrl, uri, sizeof uri);
            snprintf(ex, sizeof ex, "%sTransport: RTP/AVP/TCP;unicast;interleaved=0-1\r\n", rq);
            tb_queue_req("SETUP", uri, ex);
            g_tb.state = TB_SETUP;
        } else if (g_tb.state == TB_SETUP) {
            resolve_url("/live/profile.0", "*", uri, sizeof uri);
            snprintf(ex, sizeof ex, "%sRange: npt=0.000-\r\n", rq);
            tb_queue_req("PLAY", uri, ex);
            g_tb.state = TB_PLAY_WAIT;
        } else if (g_tb.state == TB_PLAY_WAIT) {
            g_tb.state = TB_READY;
            g_tb.next_tick_ms = g_tb.last_rx_ms = now_ms();
            g_tb.next_ka_ms = g_tb.next_tick_ms + RTSP_KEEPALIVE_MS;
            if (g_tb.owner)
                ws_queue_text(g_tb.owner, "{\"type\":\"ready\",\"codec\":\"pcmu\",\"sample_rate\":8000,\"frame_bytes\":160}");
            cctv_log("2-way talk ready (RTSP audioback)");
        }
    }
}

static int tb_flush(void) {                        /* -1 = talk ended */
    if (!g_tb.tx_n) return 0;
    ssize_t w = send(g_tb.fd, g_tb.tx, g_tb.tx_n, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w > 0) {
        g_tb.tx_n -= (size_t)w;
        memmove(g_tb.tx, g_tb.tx + w, g_tb.tx_n);
    } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
        tb_end("talk", "The camera closed the talk channel", 0);
        return -1;
    }
    return 0;
}

static void tb_pump(int64_t now) {
    if (g_tb.state == TB_IDLE || g_tb.fd < 0) return;
    if (g_tb.state != TB_READY) {
        if (now - g_tb.started_ms > RTSP_HANDSHAKE_MS) tb_end("talk", "The camera does not answer (talk channel)", 0);
        return;
    }
    if (now - g_tb.last_rx_ms > TALK_IDLE_MS) {
        cctv_log("2-way talk: no audio for %d s, ended", (int)(TALK_IDLE_MS / 1000));
        tb_end("idle", "Talk ended: no sound for 10 seconds", 1);
        return;
    }
    if (now - g_tb.started_ms > TALK_MAX_MS) {
        cctv_log("2-way talk: %d min limit, ended", (int)(TALK_MAX_MS / 60000));
        tb_end("limit", "Talk ended after 5 minutes", 1);
        return;
    }
    if (now >= g_tb.next_tick_ms) {
        g_tb.next_tick_ms += 20;
        if (g_tb.next_tick_ms < now - 100) g_tb.next_tick_ms = now + 20;
        if (g_tb.jitter_n >= TALK_FRAME_BYTES ||
            (g_tb.jitter_n > 0 && now - g_tb.last_rx_ms > 60)) {
            uint8_t frame[4 + 12 + TALK_FRAME_BYTES];
            frame[0] = 0x24; frame[1] = 0x00;
            be16_put(frame + 2, 12 + TALK_FRAME_BYTES);
            frame[4] = 0x80; frame[5] = 0x00; /* PT=0 PCMU */
            be16_put(frame + 6, ++g_tb.rtp_seq);
            be32_put(frame + 8, g_tb.rtp_ts);
            be32_put(frame + 12, g_tb.rtp_ssrc);
            size_t cp = g_tb.jitter_n >= TALK_FRAME_BYTES ? TALK_FRAME_BYTES : g_tb.jitter_n;
            memcpy(frame + 16, g_tb.jitter, cp);
            if (cp < TALK_FRAME_BYTES) memset(frame + 16 + cp, 0xff, TALK_FRAME_BYTES - cp);
            memmove(g_tb.jitter, g_tb.jitter + cp, g_tb.jitter_n - cp);
            g_tb.jitter_n -= cp;
            g_tb.rtp_ts += TALK_FRAME_BYTES;
            if (sizeof g_tb.tx - g_tb.tx_n >= sizeof frame) {       /* whole frames only, in order */
                memcpy(g_tb.tx + g_tb.tx_n, frame, sizeof frame);
                g_tb.tx_n += sizeof frame;
                g_tb.pkts_sent++;
            }
            if (tb_flush() != 0) return;
            if (g_tb.owner && (g_tb.pkts_sent % 15) == 0) {
                char st[96];
                snprintf(st, sizeof st, "{\"type\":\"stats\",\"packets\":%llu,\"mic_dbfs\":%.1f}",
                         (unsigned long long)g_tb.pkts_sent, g_tb.mic_dbfs);
                ws_queue_text(g_tb.owner, st);
            }
        }
    }
    if (now >= g_tb.next_ka_ms && g_tb.tx_n == 0) {
        char uri[256];
        resolve_url("/live/profile.0", "*", uri, sizeof uri);
        tb_queue_req("GET_PARAMETER", uri, NULL);
        g_tb.next_ka_ms = now + RTSP_KEEPALIVE_MS;
    }
}

/* ------------------------------------------------------------------ Client HTTP/WS handling */
static void client_free(struct client *c) {
    if (c->fd >= 0) close(c->fd);
    if (g_tb.owner == c) tb_close(1);
    while (c->q_head) {
        struct msg *m = c->q_head;
        c->q_head = m->next;
        msg_free(c, m);
    }
    memset(c, 0, sizeof *c);
    c->fd = -1;
}

static void close_all_clients(void) {
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].fd >= 0) client_free(&g_clients[i]);
}

/* No CORS header: no other site's page may read an answer. */
static void http_reply_close(struct client *c, int code, const char *body) {
    char out[1280];
    const char *st = code == 200 ? "OK" : code == 400 ? "Bad Request" : code == 401 ? "Unauthorized" :
                     code == 403 ? "Forbidden" : code == 404 ? "Not Found" : code == 405 ? "Method Not Allowed" :
                     code == 503 ? "Service Unavailable" : "Error";
    int n = snprintf(out, sizeof out,
                     "HTTP/1.1 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n"
                     "Cache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n%s",
                     code, st, (int)strlen(body), body);
    if (n > 0 && (size_t)n < sizeof out) (void)send(c->fd, out, (size_t)n, MSG_NOSIGNAL | MSG_DONTWAIT);
    shutdown(c->fd, SHUT_WR);                      /* unread input would turn the close into a reset */
    for (int i = 0; i < 16 && recv(c->fd, out, sizeof out, MSG_DONTWAIT) > 0; i++) {}
    client_free(c);
}

static void http_refuse(struct client *c, int code, const char *why) {
    char body[256];
    snprintf(body, sizeof body, "{\"ok\":false,\"error\":\"%s\"}", why);
    http_reply_close(c, code, body);
}

static int find_hdr(const char *req, const char *name, char *out, size_t on) {
    out[0] = 0;
    size_t nl = strlen(name);
    for (const char *p = strstr(req, "\r\n"); p; p = strstr(p + 2, "\r\n")) {
        const char *h = p + 2;
        if (!*h || (*h == '\r' && h[1] == '\n')) break;
        if (!strncasecmp(h, name, nl) && h[nl] == ':') {
            h += nl + 1;
            while (*h == ' ' || *h == '\t') h++;
            size_t len = strcspn(h, "\r\n");
            while (len && (h[len - 1] == ' ' || h[len - 1] == '\t')) len--;
            if (len >= on) return 0;               /* too long is not a value we accept */
            memcpy(out, h, len); out[len] = 0;
            return 1;
        }
    }
    return 0;
}

static int feed_json(char *o, size_t n, const struct rtsp_feed *f, int idx, int64_t now) {
    return snprintf(o, n, "\"%s\":{\"connected\":%s,\"live\":%s,\"viewers\":%d,\"width\":%u,\"height\":%u,\"frames\":%llu,"
                    "\"dropped\":%llu,\"last_frame_ms\":%lld,\"audio_packets\":%llu,\"fails\":%d}",
                    f->name, f->state == RS_PLAYING ? "true" : "false", f->live ? "true" : "false", feed_viewer_count(idx),
                    f->si_ok ? f->si.width : 0, f->si_ok ? f->si.height : 0, (unsigned long long)f->video_frames,
                    (unsigned long long)f->dropped, f->frame_ms ? (long long)(now - f->frame_ms) : -1LL,
                    (unsigned long long)f->audio_pkts, f->fails);
}

static void client_handle_http(struct client *c) {
    static char req[CLIENT_RX_MAX + 1];
    uint8_t *end = memmem(c->rx, c->rx_n, "\r\n\r\n", 4);
    if (!end) {
        if (c->rx_n >= CLIENT_RX_MAX) http_refuse(c, 400, "request too long");
        return;
    }
    size_t hlen = (size_t)(end - c->rx);
    memcpy(req, c->rx, hlen); req[hlen] = 0;
    size_t consumed = hlen + 4;
    c->rx_n -= consumed;
    memmove(c->rx, c->rx + consumed, c->rx_n);

    char method[12] = "", target[256] = "";
    if (strlen(req) != hlen || sscanf(req, "%11s %255s", method, target) != 2) { http_refuse(c, 400, "bad request"); return; }
    if (strcmp(method, "GET")) { http_refuse(c, 405, "GET only"); return; }
    char *q = strchr(target, '?');
    if (q) *q++ = 0;

    if (!strcmp(target, "/health")) {
        /* who watches or talks, and whether there is a password, is nobody's business on the network */
        char body[1024] = "{\"ok\":true}";
        int64_t now = now_ms();
        if ((ntohl(c->peer.s_addr) >> 24) == 127) {
            size_t n = (size_t)snprintf(body, sizeof body, "{\"ok\":true,\"auth\":%s,\"settings_ok\":%s,",
                                        g_pass[0] ? "true" : "false", g_conf_ok && g_secret_ok ? "true" : "false");
            for (int i = 0; i < NFEEDS; i++) {
                n += (size_t)feed_json(body + n, sizeof body - n, &g_feeds[i], i, now);
                body[n++] = ',';
            }
            snprintf(body + n, sizeof body - n, "\"talk\":{\"active\":%s,\"packets_sent\":%llu},\"au_bytes\":%llu}",
                     g_tb.state == TB_READY ? "true" : "false", (unsigned long long)g_tb.pkts_sent,
                     (unsigned long long)g_au_bytes);
        }
        http_reply_close(c, 200, body);
        return;
    }

    enum cli_kind want = CK_HTTP;
    if (!strcmp(target, "/ws/video")) want = CK_WS_VIDEO;
    else if (!strcmp(target, "/ws/audio")) want = CK_WS_AUDIO;
    else if (!strcmp(target, "/ws/talk")) want = CK_WS_TALK;
    else { http_refuse(c, 404, "not found"); return; }

    char host[128], origin[160], proto[256], wskey[128], upg[32], ver[8];
    if (!find_hdr(req, "Host", host, sizeof host) || !find_hdr(req, "Origin", origin, sizeof origin) ||
        !origin_allowed(host, origin)) {
        http_refuse(c, 403, "only the camera's own page may use this");
        return;
    }
    if (!g_conf_ok || !g_secret_ok) { http_refuse(c, 503, "the camera's settings cannot be read"); return; }
    if (want == CK_WS_TALK && !g_pass[0]) {
        http_refuse(c, 403, "set a camera password before using two-way talk");
        return;
    }
    uint8_t nonce[8];
    int64_t exp = 0;
    find_hdr(req, "Sec-WebSocket-Protocol", proto, sizeof proto);
    int slot = token_check(proto, want == CK_WS_VIDEO ? 'v' : want == CK_WS_AUDIO ? 'a' : 't', nonce, &exp);
    if (slot < 0) { http_refuse(c, 401, "no valid token"); return; }
    if (!find_hdr(req, "Upgrade", upg, sizeof upg) || strcasecmp(upg, "websocket") ||
        !find_hdr(req, "Sec-WebSocket-Version", ver, sizeof ver) || strcmp(ver, "13") ||
        !find_hdr(req, "Sec-WebSocket-Key", wskey, sizeof wskey) || !wskey[0]) {
        http_refuse(c, 400, "not a WebSocket request");
        return;
    }
    int feed_idx = want == CK_WS_AUDIO ? FEED_AUDIO : q && strstr(q, "stream=hd") ? FEED_HD : FEED_SD;
    int nws = 0, nip = 0;
    for (int i = 0; i < MAX_CLIENTS; i++)
        if (g_clients[i].fd >= 0 && g_clients[i].kind != CK_HTTP) {
            nws++;
            nip += g_clients[i].peer.s_addr == c->peer.s_addr;
        }
    if (nws >= MAX_WS || nip >= MAX_WS_PER_IP || (want != CK_WS_TALK && feed_viewer_count(feed_idx) >= MAX_VIEWERS_PER_FEED)) {
        http_refuse(c, 503, "too many viewers");
        return;
    }
    memcpy(g_used[slot].nonce, nonce, 8);          /* single use */
    g_used[slot].exp = exp;

    char cat[192], accept[64], resp[256];
    uint8_t digest[20];
    snprintf(cat, sizeof cat, "%s" WS_GUID, wskey);
    sha1(cat, strlen(cat), digest);
    base64_encode(digest, sizeof digest, accept, sizeof accept);
    int rn = snprintf(resp, sizeof resp,
                      "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                      "Sec-WebSocket-Accept: %s\r\nSec-WebSocket-Protocol: " WS_PROTO "\r\n\r\n", accept);
    c->kind = want;
    c->feed_idx = want == CK_WS_TALK ? -1 : feed_idx;
    c->rx_ms = c->ping_ms = now_ms();
    client_queue(c, resp, (size_t)rn, NULL, 0, NULL, 1);

    if (want != CK_WS_TALK) {
        struct rtsp_feed *f = &g_feeds[feed_idx];
        f->idle_since = 0;
        if (want == CK_WS_AUDIO)
            ws_queue_text(c, "{\"type\":\"info\",\"codec\":\"pcmu\",\"sample_rate\":8000,\"channels\":1}");
        if (f->state == RS_IDLE && now_ms() < f->retry_at) feed_tell_down(feed_idx, c);   /* (feeds_service connects) */
        return;
    }
    int r = tb_start(c);
    if (r == -1) ws_error_close(c, "busy", "Someone else is talking", 4009);
    else if (r < 0) ws_error_close(c, "talk", "Cannot connect to the camera's talk channel", 1013);
}

static void client_handle_ws(struct client *c) {
    size_t at = 0;
    while (c->rx_n - at >= 2) {
        uint8_t *p = c->rx + at;
        size_t have = c->rx_n - at, off = 2;
        uint8_t op = p[0] & 0x0fu;
        uint64_t plen = p[1] & 0x7fu;
        if (!(p[1] & 0x80u)) { client_free(c); return; }       /* clients must mask (RFC 6455 5.1) */
        if (plen == 126) {
            if (have < 4) break;
            plen = be16_get(p + 2); off = 4;
        } else if (plen == 127) {
            if (have < 10) break;
            plen = ((uint64_t)be32_get(p + 2) << 32) | be32_get(p + 6); off = 10;
        }
        if (plen > 4096) { client_free(c); return; }
        if (have < off + 4 + (size_t)plen) break;
        const uint8_t *m = p + off;
        uint8_t *pl = p + off + 4;
        for (size_t i = 0; i < (size_t)plen; i++) pl[i] ^= m[i & 3];
        c->rx_ms = now_ms();

        if (op == 0x08) { /* close */
            client_free(c); return;
        } else if (op == 0x09 && plen <= 125) { /* ping -> pong */
            ws_queue_frame(c, 0x0a, pl, (size_t)plen, 1);
        } else if (op == 0x02 && c->kind == CK_WS_TALK && g_tb.owner == c && g_tb.state == TB_READY && plen) {
            g_tb.last_rx_ms = c->rx_ms;
            g_tb.mic_dbfs = ulaw_rms_dbfs(pl, (size_t)plen);
            size_t add = (size_t)plen;
            if (add > TALK_JITTER_MAX) { pl += add - TALK_JITTER_MAX; add = TALK_JITTER_MAX; }
            if (g_tb.jitter_n + add > TALK_JITTER_MAX) {
                size_t drop = (g_tb.jitter_n + add) - TALK_JITTER_MAX;
                memmove(g_tb.jitter, g_tb.jitter + drop, g_tb.jitter_n - drop);
                g_tb.jitter_n -= drop;
            }
            memcpy(g_tb.jitter + g_tb.jitter_n, pl, add);
            g_tb.jitter_n += add;
        } else if (op == 0x01 && c->kind == CK_WS_TALK && memmem(pl, (size_t)plen, "\"stop\"", 6)) {
            client_free(c); return;
        }
        at += off + 4 + (size_t)plen;
    }
    c->rx_n -= at;
    if (at && c->rx_n) memmove(c->rx, c->rx + at, c->rx_n);
    if (c->rx_n == CLIENT_RX_MAX) client_free(c);
}

/* ------------------------------------------------------------------ main loop */
static void feeds_service(int64_t now) {
    for (int i = 0; i < NFEEDS; i++) {
        struct rtsp_feed *f = &g_feeds[i];
        if (f->state == RS_PLAYING && now - f->state_ms > RTSP_MEDIA_MS) {
            /* a server that only plays sound together with the video: ask for both from now on */
            if (i == FEED_AUDIO && !f->live) f->want_v = 1;
            feed_fail(f, "connected, but no media comes");
        } else if (f->state != RS_IDLE && f->state != RS_PLAYING && now - f->state_ms > RTSP_HANDSHAKE_MS) {
            feed_fail(f, "the RTSP server does not answer");
        }
        if (feed_viewer_count(i) > 0) {
            f->idle_since = 0;
            if (f->state == RS_IDLE && now >= f->retry_at) feed_start(f);
            if (f->state == RS_PLAYING && now >= f->next_ka && f->tx_n == 0) {
                char uri[256];
                resolve_url(f->path, "*", uri, sizeof uri);
                feed_queue_req(f, "GET_PARAMETER", uri, NULL);
                f->next_ka = now + RTSP_KEEPALIVE_MS;
            }
        } else if (f->state != RS_IDLE) {
            if (!f->idle_since) f->idle_since = now;
            else if (now - f->idle_since >= FEED_IDLE_MS) feed_close(f);
        }
    }
}

/* Nobody keeps a slot without using it: requests have a deadline, WebSockets must answer a ping and take data. */
static void clients_service(int64_t now) {
    for (int i = 0; i < MAX_CLIENTS; i++) {
        struct client *c = &g_clients[i];
        if (c->fd < 0) continue;
        int gone = c->dead;
        if (!c->q_head) c->tx_ms = now;
        if (c->closing_ms) gone |= !c->q_head || now - c->closing_ms > CLOSE_MS;
        else if (c->kind == CK_HTTP) gone |= now - c->born_ms > HTTP_DEADLINE_MS;
        else gone |= now - c->rx_ms > WS_SILENT_MS || now - c->tx_ms > WS_STALLED_MS;
        if (gone) { client_free(c); continue; }
        if (c->kind != CK_HTTP && !c->closing_ms && now - c->rx_ms > WS_PING_MS && now - c->ping_ms > WS_PING_MS) {
            ws_queue_frame(c, 0x09, "cctv", 4, 1);
            c->ping_ms = now;
        }
    }
}

static void client_accept(int lfd, int64_t now) {
    struct sockaddr_in sa;
    socklen_t sl = sizeof sa;
    int cfd = accept(lfd, (struct sockaddr *)&sa, &sl);
    if (cfd < 0) return;
    int slot = -1, oldest = -1;
    for (int k = 0; k < MAX_CLIENTS; k++) {
        struct client *c = &g_clients[k];
        if (c->fd < 0) slot = k;
        else if (c->kind == CK_HTTP && (oldest < 0 || c->born_ms < g_clients[oldest].born_ms)) oldest = k;
    }
    if (slot < 0 && oldest >= 0) {                 /* full: the connection that has waited longest with its request */
        client_free(&g_clients[oldest]);
        slot = oldest;
    }
    if (slot < 0) { close(cfd); return; }
    int one = 1, idle = 15, intvl = 5, cnt = 3, snd = CLIENT_SNDBUF;
    set_nonblock(cfd);
    fcntl(cfd, F_SETFD, FD_CLOEXEC);
    setsockopt(cfd, SOL_SOCKET, SO_SNDBUF, &snd, sizeof snd);
    setsockopt(cfd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one);
    setsockopt(cfd, IPPROTO_TCP, TCP_KEEPIDLE, &idle, sizeof idle);
    setsockopt(cfd, IPPROTO_TCP, TCP_KEEPINTVL, &intvl, sizeof intvl);
    setsockopt(cfd, IPPROTO_TCP, TCP_KEEPCNT, &cnt, sizeof cnt);
    struct client *c = &g_clients[slot];
    c->fd = cfd;
    c->kind = CK_HTTP;
    c->peer = sa.sin_addr;
    c->born_ms = c->rx_ms = c->tx_ms = now;
}

static void feed_io(struct rtsp_feed *f, int idx, short re) {
    if ((re & POLLOUT) && f->state == RS_CONNECTING) {
        int err = 0; socklen_t el = sizeof err;
        getsockopt(f->fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err) { feed_fail(f, "cannot connect"); return; }
        f->state = RS_DESCRIBE;
        feed_request(f);
    }
    if ((re & POLLOUT) && f->tx_n > 0) {
        ssize_t w = send(f->fd, f->tx, f->tx_n, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (w > 0) { f->tx_n -= (size_t)w; memmove(f->tx, f->tx + w, f->tx_n); }
    }
    if (re & POLLIN) feed_step_rx(f, idx);
    else if (re & (POLLERR | POLLHUP)) feed_fail(f, f->state == RS_CONNECTING ? "cannot connect" : "the RTSP server closed the connection");
}

static void tb_io(short re) {
    if ((re & POLLOUT) && g_tb.state == TB_CONNECTING) {
        int err = 0; socklen_t el = sizeof err;
        getsockopt(g_tb.fd, SOL_SOCKET, SO_ERROR, &err, &el);
        if (err) { tb_end("talk", "Cannot connect to the camera's talk channel", 0); return; }
        char uri[256];
        resolve_url("/live/profile.0", "*", uri, sizeof uri);
        tb_queue_req("DESCRIBE", uri, "Require: www.onvif.org/ver20/backchannel\r\nAccept: application/sdp\r\n");
        g_tb.state = TB_DESCRIBE;
    }
    if ((re & POLLOUT) && tb_flush() != 0) return;
    if (re & POLLIN) tb_step_rx();
    else if (re & (POLLERR | POLLHUP)) tb_end("talk", "The camera closed the talk channel", 0);
}

static void client_io(struct client *c, short re) {
    if (c->dead || (re & (POLLERR | POLLHUP))) { client_free(c); return; }
    if ((re & POLLOUT) && client_send(c) != 0) { client_free(c); return; }
    if (!(re & POLLIN)) return;
    ssize_t r = recv(c->fd, c->rx + c->rx_n, sizeof c->rx - c->rx_n, 0);
    if (r <= 0) {
        if (!(r < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) client_free(c);
        return;
    }
    if (c->dead || c->closing_ms) { c->rx_n = 0; return; }
    c->rx_n += (size_t)r;
    if (c->kind == CK_HTTP) client_handle_http(c);
    if (c->fd >= 0 && c->kind != CK_HTTP && c->rx_n) client_handle_ws(c);
}

/* Become an unprivileged user. Kept: read access to files (camera.conf and the secret are root's, 0600, and are
 * read again every second). A bug in this network-facing parser is then not root: it cannot write a file, open a
 * device node, signal another daemon or start a program. */
static int drop_root(int uid) {
    struct __user_cap_header_struct h;
    struct __user_cap_data_struct d[2];
    struct rlimit none = { 0, 0 };
    memset(&h, 0, sizeof h);
    memset(d, 0, sizeof d);
    h.version = _LINUX_CAPABILITY_VERSION_3;
    d[0].permitted = d[0].effective = 1u << CAP_DAC_READ_SEARCH;
    signal(SIGXFSZ, SIG_IGN);
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0 || setgroups(0, NULL) != 0 ||
        setresgid((gid_t)uid, (gid_t)uid, (gid_t)uid) != 0 || setresuid((uid_t)uid, (uid_t)uid, (uid_t)uid) != 0 ||
        syscall(SYS_capset, &h, d) != 0 || prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 ||
        setrlimit(RLIMIT_NPROC, &none) != 0 || setrlimit(RLIMIT_FSIZE, &none) != 0)
        return -1;
    return setuid(0) == 0 || getuid() != (uid_t)uid || geteuid() != (uid_t)uid ? -1 : 0;
}

int main(int argc, char **argv) {
    int opt;
    while ((opt = getopt(argc, argv, "p:b:r:c:s:P:u:")) != -1) {
        switch (opt) {
        case 'p': g_listen_port = atoi(optarg); break;
        case 'b': snprintf(g_bind_addr, sizeof g_bind_addr, "%s", optarg); break;
        case 'r': {
            char *col = strchr(optarg, ':');
            if (col) {
                *col = 0;
                snprintf(g_rtsp_host, sizeof g_rtsp_host, "%s", optarg);
                g_rtsp_port = atoi(col + 1);
            } else {
                snprintf(g_rtsp_host, sizeof g_rtsp_host, "%s", optarg);
            }
            break;
        }
        case 'c': snprintf(g_conf_path, sizeof g_conf_path, "%s", optarg); break;
        case 's': snprintf(g_secret_path, sizeof g_secret_path, "%s", optarg); break;
        case 'P': snprintf(g_pid_path, sizeof g_pid_path, "%s", optarg); break;
        case 'u': g_drop_uid = atoi(optarg); break;
        default:
            fprintf(stderr, "usage: cctv-mediad [-p port] [-b bind] [-r rtsp_host:port] [-c camera.conf] [-s secret] [-u uid]\n");
            return 2;
        }
    }
    signal(SIGPIPE, SIG_IGN);
    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);

    for (int i = 0; i < MAX_CLIENTS; i++) g_clients[i].fd = -1;
    reload_auth_if_changed(1);
    if (g_stop) return 0;                          /* mediad=0 */

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    set_nonblock(lfd);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)g_listen_port);
    if (inet_pton(AF_INET, g_bind_addr, &sa.sin_addr) != 1) { close(lfd); return 1; }
    if (bind(lfd, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(lfd, 8) != 0) {
        perror("bind/listen"); close(lfd); return 1;
    }
    if (g_pid_path[0]) {
        FILE *pf = fopen(g_pid_path, "w");
        if (pf) { fprintf(pf, "%d\n", (int)getpid()); fclose(pf); }
    }
    if (g_drop_uid >= 0 && (g_drop_uid == 0 || drop_root(g_drop_uid) != 0)) {
        cctv_log("cannot become uid %d (%s): not running as root", g_drop_uid, strerror(errno));
        close(lfd);
        return 1;
    }
    cctv_log("listening on %s:%d (upstream rtsp://%s:%d, uid %d, camera password %s)", g_bind_addr, g_listen_port,
             g_rtsp_host, g_rtsp_port, (int)getuid(), g_pass[0] ? "set" : "not set (talk disabled)");

    while (!g_stop) {
        int64_t now = now_ms();
        reload_auth_if_changed(0);
        tb_pump(now);
        feeds_service(now);
        clients_service(now);

        struct pollfd pfds[1 + NFEEDS + 1 + MAX_CLIENTS];
        int pmap[1 + NFEEDS + 1 + MAX_CLIENTS]; /* -1=listen, -2=talk, -10-i=feed i, >=0=client */
        int nf = 0;

        pfds[nf] = (struct pollfd){ .fd = lfd, .events = POLLIN }; pmap[nf++] = -1;
        for (int i = 0; i < NFEEDS; i++) {
            if (g_feeds[i].fd >= 0) {
                short ev = POLLIN;
                if (g_feeds[i].state == RS_CONNECTING || g_feeds[i].tx_n > 0) ev |= POLLOUT;
                pfds[nf] = (struct pollfd){ .fd = g_feeds[i].fd, .events = ev };
                pmap[nf++] = -10 - i;
            }
        }
        if (g_tb.fd >= 0) {
            short ev = POLLIN;
            if (g_tb.state == TB_CONNECTING || g_tb.tx_n > 0) ev |= POLLOUT;
            pfds[nf] = (struct pollfd){ .fd = g_tb.fd, .events = ev };
            pmap[nf++] = -2;
        }
        for (int i = 0; i < MAX_CLIENTS; i++) {
            if (g_clients[i].fd >= 0) {
                short ev = POLLIN;
                if (g_clients[i].q_head) ev |= POLLOUT;
                pfds[nf] = (struct pollfd){ .fd = g_clients[i].fd, .events = ev };
                pmap[nf++] = i;
            }
        }

        int wait_ms = (g_tb.state == TB_READY) ? 10 : 100;
        if (poll(pfds, (nfds_t)nf, wait_ms) <= 0) continue;

        /* the descriptor check: an earlier entry's handler may have closed (or replaced) this one */
        for (int i = 1; i < nf; i++) {
            short re = pfds[i].revents;
            int id = pmap[i];
            if (!re) continue;
            if (id <= -10) { if (g_feeds[-10 - id].fd == pfds[i].fd) feed_io(&g_feeds[-10 - id], -10 - id, re); }
            else if (id == -2) { if (g_tb.fd == pfds[i].fd) tb_io(re); }
            else if (g_clients[id].fd == pfds[i].fd) client_io(&g_clients[id], re);
        }
        if (pfds[0].revents & POLLIN) client_accept(lfd, now);
    }

    close_all_clients();
    reset_all_rtsp();
    close(lfd);
    if (g_pid_path[0]) unlink(g_pid_path);
    return 0;
}
