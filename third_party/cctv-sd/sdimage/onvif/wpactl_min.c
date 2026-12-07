/*
 * wpactl_min - small client for wpa_supplicant's control socket. API in wpactl_min.h.
 *
 * Protocol notes (hostap 2.11: wpa_ctrl.c, ctrl_iface_unix.c, ctrl_iface.c, utils/common.c):
 *  - one command per datagram, one reply datagram, strictly in order, no request id.
 *    Replies are at most 4096 bytes (reply_size); SCAN_RESULTS ends at the last line that fits.
 *  - the reply goes to the sender's address, so the client socket must be bound to a file.
 *  - unsolicited messages are "<level>TEXT" ("IFNAME=<if> <level>TEXT" on the global socket)
 *    and only go to clients that sent ATTACH.
 *  - a restarted wpa_supplicant has a new socket at the same path: a socket still connected
 *    to the old one gets ECONNREFUSED from send(), and ENOTCONN after that.
 *  - SSIDs in SCAN_RESULTS and STATUS are printf_encode()d: \\ \" \e \n \r \t, and \xHH for
 *    every other byte outside 32..126.
 * Request deadlines use CLOCK_MONOTONIC + poll(): the camera's vendor kernel is built without
 * timerfd (timerfd_create() fails with ENOSYS there). The millisecond clock is unsigned: the
 * camera's long is 32 bits, and seconds * 1000 in a signed long overflows (undefined) after
 * 24.8 days of uptime; unsigned it wraps cleanly, and deadlines compare by difference.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "wpactl_min.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define BURST    256            /* datagrams read per wakeup at most */
#define PATH_LEN sizeof(((struct sockaddr_un *)0)->sun_path)

/* per open handle: the request deadline, and what a reconnect or a rebind needs */
static struct conn {
    int used, fd;
    unsigned long deadline_ms;  /* mono_ms() at the deadline of the current request */
    char srv[PATH_LEN];         /* ctrl_dir/ifname */
    char dir[PATH_LEN];         /* local_dir */
    char me[PATH_LEN];          /* our socket file */
} conns[WPACTL_MAX_OPEN];
static unsigned name_counter;

static struct conn *conn_find(int fd) {
    for (int i = 0; i < WPACTL_MAX_OPEN; i++)
        if (conns[i].used && conns[i].fd == fd) return &conns[i];
    return NULL;
}

/* ===================================================================== socket */
/* bind() found a file at our name: a socket left by a dead process that had our pid? */
static int bind_stale(int fd, const struct sockaddr_un *a) {
    struct stat st;
    if (errno != EADDRINUSE) return -1;
    if (lstat(a->sun_path, &st) < 0 || !S_ISSOCK(st.st_mode)) {
        errno = EADDRINUSE;                             /* not a socket: leave it alone */
        return -1;
    }
    if (unlink(a->sun_path) < 0) return -1;
    return bind(fd, (const struct sockaddr *)a, sizeof *a);
}

/* new socket bound to dir/wpactl-<pid>-<n> and connected to srv; its path goes to me */
static int sock_new(const char *srv, const char *dir, char *me) {
    struct sockaddr_un a = { .sun_family = AF_UNIX }, s = { .sun_family = AF_UNIX };
    int w = snprintf(a.sun_path, sizeof a.sun_path, "%s/wpactl-%d-%u", dir, (int)getpid(), ++name_counter);
    if (w < 0 || (size_t)w >= sizeof a.sun_path) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(s.sun_path, srv, sizeof s.sun_path);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0 && bind_stale(fd, &a) < 0) {
        int e = errno;
        close(fd);
        errno = e;
        return -1;
    }
    if (connect(fd, (struct sockaddr *)&s, sizeof s) < 0) {
        int e = errno;
        unlink(a.sun_path);
        close(fd);
        errno = e;
        return -1;
    }
    memcpy(me, a.sun_path, sizeof a.sun_path);
    return fd;
}

int wpactl_open(const char *ctrl_dir, const char *ifname, const char *local_dir) {
    struct conn *c = NULL;
    if (!ctrl_dir || !ifname || !*ifname || !local_dir) {
        errno = EINVAL;
        return -1;
    }
    for (int i = 0; i < WPACTL_MAX_OPEN && !c; i++)
        if (!conns[i].used) c = &conns[i];
    if (!c) {
        errno = EMFILE;
        return -1;
    }
    size_t dl = strlen(local_dir);
    int w = snprintf(c->srv, sizeof c->srv, "%s/%s", ctrl_dir, ifname);
    if (w < 0 || (size_t)w >= sizeof c->srv || dl >= sizeof c->dir) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(c->dir, local_dir, dl + 1);
    int fd = sock_new(c->srv, c->dir, c->me);
    if (fd < 0) return -1;
    struct conn *old = conn_find(fd);                   /* an fd closed without wpactl_close() */
    if (old) {
        unlink(old->me);
        old->used = 0;
    }
    c->deadline_ms = 0;
    c->fd = fd;
    c->used = 1;
    return fd;
}

void wpactl_close(int fd) {
    struct conn *c = conn_find(fd);
    if (!c) return;
    unlink(c->me);
    close(fd);
    c->used = 0;
}

/* wpa_supplicant was restarted: its socket is a new one at the same path */
static int reconnect(const struct conn *c) {
    struct sockaddr_un s = { .sun_family = AF_UNIX };
    memcpy(s.sun_path, c->srv, sizeof s.sun_path);
    if (connect(c->fd, (struct sockaddr *)&s, sizeof s) < 0) return -1;
    cctv_log("wpactl: reconnected to %s", c->srv);
    return 0;
}

/* A reply that comes after we gave up would be read as the reply to the next request (there
 * are no request ids). So move the fd to a fresh socket file: the late reply then goes to a
 * closed socket. dup3() keeps the fd number, which the caller may have in its poll() set. */
static void rebind(struct conn *c) {
    char me[PATH_LEN];
    int s = sock_new(c->srv, c->dir, me);
    if (s < 0) return;
    if (dup3(s, c->fd, O_CLOEXEC) < 0) {
        unlink(me);
        close(s);
        return;
    }
    close(s);
    unlink(c->me);
    memcpy(c->me, me, sizeof me);
}

/* CLOCK_MONOTONIC in ms, modulo ULONG_MAX + 1 (see the top of the file) */
static unsigned long mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (unsigned long)ts.tv_sec * 1000UL + (unsigned long)(ts.tv_nsec / 1000000L);
}

/* ms until the deadline, <= 0 once it passed. A deadline is at most INT_MAX ms ahead, so a
 * difference above LONG_MAX means the clock is past it (also across a wrap of mono_ms()). */
static long ms_left(const struct conn *c) {
    unsigned long d = c->deadline_ms - mono_ms();
    return d <= (unsigned long)LONG_MAX ? (long)d : -1;
}

/* The request deadline is set once per request: event messages skipped on the way neither
 * stretch nor shorten the wait. */
static int arm(struct conn *c, int ms) {
    c->deadline_ms = mono_ms() + (unsigned long)ms;
    return 0;
}

/* poll() until fd may be ready or the deadline passed; returns 0 once it passed (even if fd
 * is ready too, so an endless stream of events cannot keep the caller waiting) */
static int wait_fd(const struct conn *c, short events) {
    long left = ms_left(c);
    if (left <= 0) return 0;
    struct pollfd p = { .fd = c->fd, .events = events };
    if (poll(&p, 1, (int)(left > 60000 ? 60000 : left)) < 0 && errno != EINTR) return 0;   /* cannot wait */
    return ms_left(c) > 0;
}

/* "<3>CTRL-EVENT-SCAN-RESULTS ", or "IFNAME=wlan0 <3>..." from a global control socket */
static int is_event(const char *m, size_t n) {
    return (n >= 2 && m[0] == '<' && m[1] >= '0' && m[1] <= '9') || (n >= 7 && !memcmp(m, "IFNAME=", 7));
}

/* Reads queued datagrams up to the reply, skipping events. Returns the reply length, -2 if
 * none is queued yet, -1 on error (EMSGSIZE: it did not fit and is dropped). */
static int take_reply(int fd, char *reply, size_t n) {
    for (int i = 0; i < BURST; i++) {
        struct iovec iov = { .iov_base = reply, .iov_len = n - 1 };
        struct msghdr m = { .msg_iov = &iov, .msg_iovlen = 1 };
        ssize_t r = recvmsg(fd, &m, MSG_DONTWAIT);
        if (r < 0) return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR ? -2 : -1;
        reply[r] = 0;
        if (is_event(reply, (size_t)r)) continue;
        if (m.msg_flags & MSG_TRUNC) {
            reply[0] = 0;
            errno = EMSGSIZE;
            return -1;
        }
        return (int)r;
    }
    reply[0] = 0;
    return -2;
}

/* drop what was queued before our request: events, a late reply that beat the rebind */
static void drain(int fd) {
    char junk[64];
    for (int i = 0; i < BURST && recv(fd, junk, sizeof junk, MSG_DONTWAIT) >= 0; i++) {
    }
}

static int name_len(const char *cmd) {                  /* the command word, for logs */
    size_t n = strcspn(cmd, " ");
    return n > 32 ? 32 : (int)n;
}

static int timed_out(struct conn *c, const char *cmd, int timeout_ms) {
    /* the command word only: the arguments may hold a passphrase */
    cctv_log("wpactl: %.*s: no reply in %d ms", name_len(cmd), cmd, timeout_ms);
    rebind(c);
    errno = ETIMEDOUT;
    return -1;
}

int wpactl_request(int fd, const char *cmd, char *reply, size_t n, int timeout_ms) {
    struct conn *c = conn_find(fd);
    size_t len = cmd ? strnlen(cmd, WPACTL_REPLY_MAX + 1) : 0;
    int expired = timeout_ms <= 0, tries = 0, r;
    if (!c) {
        errno = EBADF;
        return -1;
    }
    if (!reply || !n || !len || len > WPACTL_REPLY_MAX) {
        errno = EINVAL;
        return -1;
    }
    reply[0] = 0;
    if (!expired && arm(c, timeout_ms) < 0) return -1;
    drain(fd);
    while (send(fd, cmd, len, MSG_NOSIGNAL) < 0) {
        if ((errno == ECONNREFUSED || errno == ENOTCONN) && !tries++) {
            if (reconnect(c) < 0) return -1;            /* not running (yet): ENOENT, ECONNREFUSED */
            continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) return -1;
        if (expired) return timed_out(c, cmd, timeout_ms);      /* its queue stays full */
        expired = !wait_fd(c, POLLOUT);
    }
    /* after the deadline, one more look at what is queued, then give up */
    while ((r = take_reply(fd, reply, n)) == -2) {
        if (expired) return timed_out(c, cmd, timeout_ms);
        expired = !wait_fd(c, POLLIN);
    }
    if (r < 0 && errno == EMSGSIZE)
        cctv_log("wpactl: %.*s: reply larger than %zu bytes, dropped", name_len(cmd), cmd, n - 1);
    return r;
}

/* ===================================================================== parsing */
static int hexval(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* strict decimal in [s, e): optional '-', 1..9 digits, within lo..hi */
static int parse_int(const char *s, const char *e, long lo, long hi, int *out) {
    long v = 0;
    int neg = s < e && *s == '-';
    s += neg;
    if (s >= e || e - s > 9) return 0;
    for (; s < e; s++) {
        if (*s < '0' || *s > '9') return 0;
        v = v * 10 + (*s - '0');
    }
    v = neg ? -v : v;
    if (v < lo || v > hi) return 0;
    *out = (int)v;
    return 1;
}

/* "aa:bb:cc:dd:ee:ff" in [s, e) -> lowercase in out[18]; 0 if malformed */
static int mac_copy(const char *s, const char *e, char *out) {
    if (e - s != 17) return 0;
    for (int i = 0; i < 17; i++) {
        int c = (unsigned char)s[i];
        if (i % 3 == 2 ? c != ':' : hexval(c) < 0) return 0;
        out[i] = (char)(c >= 'A' && c <= 'F' ? c + 32 : c);
    }
    out[17] = 0;
    return 1;
}

/* undo printf_encode() of [s, e) into out[33]; returns the byte count, -1 if malformed or > 32 */
static int ssid_decode(const char *s, const char *e, char *out) {
    int n = 0;
    while (s < e) {
        int c = (unsigned char)*s++;
        if (c == '\\') {
            if (s >= e) return -1;
            switch (*s++) {
            case '\\': c = '\\'; break;
            case '"':  c = '"'; break;
            case 'e':  c = 0x1b; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            case 'x':
                if (e - s < 2 || hexval((unsigned char)s[0]) < 0 || hexval((unsigned char)s[1]) < 0) return -1;
                c = hexval((unsigned char)s[0]) * 16 + hexval((unsigned char)s[1]);
                s += 2;
                break;
            default:
                return -1;
            }
        } else if (c < 0x20 || c == 0x7f) {
            return -1;                                  /* printf_encode() never emits these raw */
        }
        if (n == 32) return -1;
        out[n++] = (char)c;
    }
    out[n] = 0;
    return n;
}

enum { F_PSK = 1, F_SAE = 2, F_EAP = 4, F_OWE = 8, F_RSN = 16, F_WEP = 32 };

static int is(const char *w, size_t n, const char *lit) {
    return strlen(lit) == n && !memcmp(w, lit, n);
}

/* key management words of "PSK+SAE-CCMP" or "FT/EAP+EAP-SHA256-GCMP-256" (split at - + /) */
static int akm_flags(const char *s, const char *e) {
    int f = 0;
    while (s < e) {
        const char *w = s;
        while (s < e && *s != '-' && *s != '+' && *s != '/') s++;
        size_t n = (size_t)(s - w);
        if (is(w, n, "PSK")) f |= F_PSK;
        else if (is(w, n, "SAE")) f |= F_SAE;
        else if (is(w, n, "OWE")) f |= F_OWE;
        else if (is(w, n, "EAP") || is(w, n, "FILS") || is(w, n, "OSEN")) f |= F_EAP;  /* FILS, OSEN: EAP based */
        if (s < e) s++;
    }
    return f;
}

/* flags column, e.g. "[WPA2-PSK+SAE-CCMP][WPS][ESS]" -> security, sae_only; 0 if malformed */
static int classify(const char *s, const char *e, struct wifi_ap *ap) {
    static const char *const protos[] = { "WPA-", "WPA2-", "WPA3-", "RSN-", "OSEN-" };
    int f = 0;
    while (s < e) {
        if (*s != '[') return 0;
        const char *t = ++s;
        while (s < e && *s != ']' && *s != '[') s++;
        if (s >= e || *s != ']') return 0;
        size_t n = (size_t)(s++ - t);                   /* token [t, t + n) */
        if (is(t, n, "WEP")) f |= F_WEP;
        for (size_t i = 0; i < sizeof protos / sizeof *protos; i++) {
            size_t pl = strlen(protos[i]);
            if (n >= pl && !memcmp(t, protos[i], pl)) {
                f |= F_RSN | akm_flags(t + pl, t + n);
                break;
            }
        }
    }
    if (f & (F_PSK | F_SAE)) ap->security = 1;
    else if (f & F_EAP) ap->security = 2;
    else if (f & F_RSN) ap->security = (f & F_OWE) ? 0 : 1;    /* OWE needs no password; DPP, "?" */
    else ap->security = (f & F_WEP) ? 1 : 0;
    ap->sae_only = (f & F_SAE) && !(f & F_PSK);
    return 1;
}

/* one "bssid\tfreq\tsignal\tflags\tssid" line; 0 if malformed, hidden or with a NUL byte */
static int scan_line(const char *s, const char *e, struct wifi_ap *ap) {
    const char *f[5];                                   /* field starts */
    int k = 1;
    f[0] = s;
    for (const char *p = s; p < e; p++)
        if (*p == '\t') {
            if (k == 5) return 0;                       /* raw tab in the SSID: not printf_encode() */
            f[k++] = p + 1;
        }
    if (k != 5) return 0;
    memset(ap, 0, sizeof *ap);
    int len = ssid_decode(f[4], e, ap->ssid);
    if (len <= 0 || memchr(ap->ssid, 0, (size_t)len)) return 0;
    ap->ssid_len = (unsigned char)len;
    return mac_copy(f[0], f[1] - 1, ap->bssid) &&
           parse_int(f[1], f[2] - 1, 1, 999999, &ap->freq) &&
           parse_int(f[2], f[3] - 1, -999, 999, &ap->signal_dbm) &&
           classify(f[3], f[4] - 1, ap);
}

/* adds ap to aps[0..n), kept unique by SSID and sorted strongest first; returns the new n */
static int add_ap(struct wifi_ap *aps, int n, int max, const struct wifi_ap *ap) {
    int i, sae_only = ap->sae_only;
    for (i = 0; i < n; i++)
        if (aps[i].ssid_len == ap->ssid_len && !memcmp(aps[i].ssid, ap->ssid, ap->ssid_len)) break;
    if (i < n) {                                        /* same network, another BSS */
        sae_only = sae_only && aps[i].sae_only;         /* WPA3-only if every BSS is */
        if (ap->signal_dbm <= aps[i].signal_dbm) {
            aps[i].sae_only = sae_only;
            return n;
        }
        memmove(&aps[i], &aps[i + 1], (size_t)(n - i - 1) * sizeof *aps);
        n--;                                            /* re-inserted below at its new place */
    } else if (n == max) {
        if (ap->signal_dbm <= aps[n - 1].signal_dbm) return n;
        n--;                                            /* full: the weakest makes room */
    }
    for (i = n; i > 0 && aps[i - 1].signal_dbm < ap->signal_dbm; i--) aps[i] = aps[i - 1];
    aps[i] = *ap;
    aps[i].sae_only = sae_only;
    return n + 1;
}

int wpactl_parse_scan_results(const char *text, struct wifi_ap *aps, int max) {
    int count = 0;
    if (!text || !aps || max <= 0) return 0;
    for (const char *s = text; *s; ) {
        const char *e = s + strcspn(s, "\n");
        struct wifi_ap ap;
        if (scan_line(s, e, &ap)) count = add_ap(aps, count, max, &ap);
        s = *e ? e + 1 : e;
    }
    return count;
}

/* value of "key=value" line [s, e), or NULL */
static const char *value(const char *s, const char *e, const char *key) {
    size_t k = strlen(key);
    return (size_t)(e - s) >= k && !memcmp(s, key, k) ? s + k : NULL;
}

/* copies len bytes as a C string if they fit, else stores "" */
static void put_str(char *out, size_t n, const char *v, size_t len) {
    if (!out || !n) return;
    if (len >= n) len = 0;
    memcpy(out, v, len);
    out[len] = 0;
}

static int state_ok(const char *s, const char *e) {    /* "COMPLETED", "4WAY_HANDSHAKE", ... */
    if (s >= e || e - s > 23) return 0;
    for (; s < e; s++)
        if (!((*s >= 'A' && *s <= 'Z') || (*s >= '0' && *s <= '9') || *s == '_')) return 0;
    return 1;
}

int wpactl_parse_status(const char *text, char *wpa_state, size_t n1, char *ssid, size_t n2,
                        char *bssid, size_t n3, int *freq) {
    int have_state = 0, have_ssid = 0, have_bssid = 0, have_freq = 0;
    put_str(wpa_state, n1, "", 0);
    put_str(ssid, n2, "", 0);
    put_str(bssid, n3, "", 0);
    if (freq) *freq = 0;
    for (const char *s = text ? text : ""; *s; ) {
        const char *e = s + strcspn(s, "\n"), *v;
        char tmp[33];
        int len, mhz;
        if (!have_state && (v = value(s, e, "wpa_state="))) {
            if ((have_state = state_ok(v, e))) put_str(wpa_state, n1, v, (size_t)(e - v));
        } else if (!have_ssid && (v = value(s, e, "ssid="))) {
            have_ssid = 1;
            if ((len = ssid_decode(v, e, tmp)) > 0 && !memchr(tmp, 0, (size_t)len)) put_str(ssid, n2, tmp, (size_t)len);
        } else if (!have_bssid && (v = value(s, e, "bssid="))) {
            have_bssid = 1;
            if (mac_copy(v, e, tmp)) put_str(bssid, n3, tmp, 17);
        } else if (!have_freq && (v = value(s, e, "freq="))) {
            have_freq = 1;
            if (freq && parse_int(v, e, 1, 999999, &mhz)) *freq = mhz;
        }
        s = *e ? e + 1 : e;
    }
    return have_state ? 0 : -1;
}

int wpactl_parse_signal(const char *text, int *rssi_dbm, int *linkspeed_mbps) {
    int rssi = 0, speed = 0, have_rssi = 0, have_speed = 0;
    for (const char *s = text ? text : ""; *s; ) {
        const char *e = s + strcspn(s, "\n"), *v;
        if (!have_rssi && (v = value(s, e, "RSSI="))) have_rssi = parse_int(v, e, -1000, 1000, &rssi);
        else if (!have_speed && (v = value(s, e, "LINKSPEED="))) have_speed = parse_int(v, e, 0, 1000000, &speed);
        s = *e ? e + 1 : e;
    }
    if (rssi_dbm) *rssi_dbm = have_rssi ? rssi : 0;
    if (linkspeed_mbps) *linkspeed_mbps = have_rssi ? speed : 0;
    return have_rssi ? 0 : -1;
}

int wpactl_status(int fd, char *wpa_state, size_t n1, char *ssid, size_t n2,
                  char *bssid, size_t n3, int *freq) {
    char r[WPACTL_REPLY_MAX + 1];
    int ok = wpactl_request(fd, "STATUS", r, sizeof r, WPACTL_TIMEOUT_MS) >= 0, e = errno;
    if (!ok) r[0] = 0;                                  /* still clears the outputs */
    if (wpactl_parse_status(r, wpa_state, n1, ssid, n2, bssid, n3, freq) == 0) return 0;
    errno = ok ? EPROTO : e;
    return -1;
}

int wpactl_signal(int fd, int *rssi_dbm, int *linkspeed_mbps) {
    char r[WPACTL_REPLY_MAX + 1];
    int ok = wpactl_request(fd, "SIGNAL_POLL", r, sizeof r, WPACTL_TIMEOUT_MS) >= 0, e = errno;
    if (!ok) r[0] = 0;
    if (wpactl_parse_signal(r, rssi_dbm, linkspeed_mbps) == 0) return 0;
    errno = ok ? EPROTO : e;
    return -1;
}

/* ===================================================================== JSON */
/* length of the valid UTF-8 sequence at s (1..4), 0 if invalid: overlong, surrogate,
 * above U+10FFFF or cut short */
static size_t utf8_len(const unsigned char *s, size_t n) {
    unsigned c = s[0];
    size_t k = c < 0x80 ? 1 : c >= 0xc2 && c <= 0xdf ? 2 : c >= 0xe0 && c <= 0xef ? 3 : c >= 0xf0 && c <= 0xf4 ? 4 : 0;
    if (!k || k > n) return 0;
    for (size_t i = 1; i < k; i++)
        if ((s[i] & 0xc0) != 0x80) return 0;
    if ((c == 0xe0 && s[1] < 0xa0) || (c == 0xf0 && s[1] < 0x90)) return 0;    /* overlong */
    if (c == 0xed && s[1] > 0x9f) return 0;                                     /* U+D800..DFFF */
    if (c == 0xf4 && s[1] > 0x8f) return 0;                                     /* > U+10FFFF */
    return k;
}

int wpactl_json_escape_ssid(const struct wifi_ap *ap, char *out, size_t n) {
    if (!out || !n) return -1;
    out[0] = 0;
    if (!ap) return -1;
    const unsigned char *s = (const unsigned char *)ap->ssid;
    size_t len = ap->ssid_len < 32 ? ap->ssid_len : 32, o = 0;
    out[o++] = '"';
    for (size_t i = 0; i < len; ) {
        unsigned c = s[i];
        size_t k = utf8_len(s + i, len - i), m = k;
        const char *p = (const char *)s + i;
        char tmp[8];
        if (!k || (k == 1 && (c < 0x20 || c == 0x7f || c == '<' || c == '>' || c == '&'))) {
            k = 1;                                      /* the byte as \u00XX */
            m = (size_t)snprintf(tmp, sizeof tmp, "\\u%04x", c);
            p = tmp;
        } else if (c == '"' || c == '\\') {
            tmp[0] = '\\';
            tmp[1] = (char)c;
            m = 2;
            p = tmp;
        } else if (k == 3 && c == 0xe2 && s[i + 1] == 0x80 && (s[i + 2] == 0xa8 || s[i + 2] == 0xa9)) {
            m = (size_t)snprintf(tmp, sizeof tmp, "\\u%04x", 0x2000u + s[i + 2] - 0x80);  /* U+2028/9 end a JS line */
            p = tmp;
        }
        if (o + m + 2 > n) {                            /* + closing quote + NUL */
            out[0] = 0;
            return -1;
        }
        memcpy(out + o, p, m);
        o += m;
        i += k;
    }
    if (o + 2 > n) {
        out[0] = 0;
        return -1;
    }
    out[o++] = '"';
    out[o] = 0;
    return (int)o;
}
