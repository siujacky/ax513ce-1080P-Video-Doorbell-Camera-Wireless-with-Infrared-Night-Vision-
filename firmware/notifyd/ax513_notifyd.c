/* SPDX-License-Identifier: MIT */
/*
 * ax513-notifyd: Doorbell event router, RF433 indoor chime transmitter, ONVIF event bridge,
 * and verified HTTPS/HTTP push-notification daemon with live JPEG snapshot attachment.
 *
 * Replaces stock EKEN/Aiwit cloud push with 100% private, owner-controlled alerting:
 *   - Listens on /run/ax513/events.sock (from ax513-wifid XR806 RING/PIR/BAT events or Web UI)
 *   - Triggers 433 MHz indoor chime (/dev/rf433 ioctl 1) + local speaker dingdong (capture.sock)
 *   - Emits standard ONVIF PullPoint events into /var/log/main/current (for NVRs)
 *   - POSTs JSON (+ base64 JPEG snapshot) or raw ntfy push over verified TLS 1.2 (mbedTLS 3.6.3)
 *     or LAN HTTP to Home Assistant, Frigate, Blue Iris, ntfy, Gotify, or private cloud servers
 *   - Supports Bearer token auth, HMAC-SHA256 webhook signing (X-Doorbell-Signature), and custom CA
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ax513_hw.h"
#include "ax513_ipc.h"
#include "cctv_crypto.h"
#include "notifyd_ca_bundle.h"

#include "mbedtls/base64.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/entropy.h"
#include "mbedtls/error.h"
#include "mbedtls/md.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static void on_sig(int s) {
    if (s == SIGHUP) g_reload = 1;
    else g_stop = 1;
}

static void nlog(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-notifyd: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

void cctv_log(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-notifyd: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static int urandom_entropy(void *data, unsigned char *out, size_t len, size_t *olen) {
    (void)data;
    if (random_bytes(out, len) != 0) return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
    *olen = len;
    return 0;
}

struct notify_cfg {
    char device_name[64];
    char webhook_url[256];
    char webhook_token[128];
    char webhook_secret[128];
    char webhook_format[16]; /* "json" or "ntfy" */
    char ca_file[256];
    int  attach_jpeg;
    int  webhook_ring;
    int  webhook_pir;
    int  webhook_ai;
    int  webhook_ble;
    int  rf433_enable;
    uint32_t rf433_sn;
    int  speaker_chime;
    int  ring_cooldown_s;
    int  pir_cooldown_s;
    int  ai_cooldown_s;
    int  ble_cooldown_s;
    int  insecure_tls;       /* 0 by default; 1 only if explicitly set for local self-signed */
};

struct notify_opts {
    const char *conf_path;
    const char *events_sock;
    const char *capture_sock;
    const char *snap_path;
    const char *wifi_status;
    const char *capture_status;
    const char *ai_status;
    const char *ble_scan;
    const char *qr_status;
    const char *event_history;
    const char *onvif_log;
    const char *status_json;
    const char *rf433_dev;
    int         mock_hw;
    int         allow_loopback; /* 1 = test-only localhost webhook target; 0 in production (SSRF guard) */
    int         oneshot_ms;
    const char *trigger_ev;  /* if set, fire once and exit */
};

#define EVENT_HIST_MAX 50

struct event_rec {
    uint32_t id;
    int64_t  ts;
    char     event[24];
    char     detail[256];
    int      http_status;
};

struct notify_stats {
    char     last_event[32];
    int64_t  last_ts;
    int      last_http_status;
    uint32_t sent_ok;
    uint32_t sent_fail;
    uint32_t chimes_sent;
    uint32_t onvif_sent;
    int64_t  last_ring_ms;
    int64_t  last_pir_ms;
    int64_t  last_ai_ms;
    int64_t  last_ble_ms;
    int64_t  last_qr_ms;
    uint32_t hist_next_id;
    int      hist_count;
    int      hist_head; /* next write slot in ring */
    struct event_rec hist[EVENT_HIST_MAX];
};

static void load_cfg(const char *path, struct notify_cfg *c) {
    memset(c, 0, sizeof(*c));
    snprintf(c->device_name, sizeof(c->device_name), "AX513-Doorbell");
    snprintf(c->webhook_format, sizeof(c->webhook_format), "json");
    c->attach_jpeg = 1;
    c->webhook_ring = 1;
    c->webhook_pir = 1;
    c->webhook_ai = 1;
    c->webhook_ble = 1;
    c->rf433_enable = 1;
    c->rf433_sn = 0x00A55A01u;
    c->speaker_chime = 1;
    c->ring_cooldown_s = 3;
    c->pir_cooldown_s = 15;
    c->ai_cooldown_s = 10;
    c->ble_cooldown_s = 30;

    char v[256];
    if (ax513_conf_get(path, "device_name", v, sizeof(v)) && v[0])
        snprintf(c->device_name, sizeof(c->device_name), "%.63s", v);
    if (ax513_conf_get(path, "webhook_url", v, sizeof(v)))
        snprintf(c->webhook_url, sizeof(c->webhook_url), "%.255s", v);
    if (ax513_conf_get(path, "webhook_token", v, sizeof(v)))
        snprintf(c->webhook_token, sizeof(c->webhook_token), "%.127s", v);
    if (ax513_conf_get(path, "webhook_secret", v, sizeof(v)))
        snprintf(c->webhook_secret, sizeof(c->webhook_secret), "%.127s", v);
    if (ax513_conf_get(path, "webhook_format", v, sizeof(v)) && v[0])
        snprintf(c->webhook_format, sizeof(c->webhook_format), "%.15s", v);
    if (ax513_conf_get(path, "ca_file", v, sizeof(v)))
        snprintf(c->ca_file, sizeof(c->ca_file), "%.255s", v);
    if (ax513_conf_get(path, "attach_jpeg", v, sizeof(v)) ||
        ax513_conf_get(path, "webhook_attach_jpeg", v, sizeof(v)))
        c->attach_jpeg = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "webhook_ring", v, sizeof(v))) c->webhook_ring = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "webhook_pir", v, sizeof(v)))  c->webhook_pir = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "webhook_ai", v, sizeof(v)))   c->webhook_ai = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "webhook_ble", v, sizeof(v)))  c->webhook_ble = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "rf433_enabled", v, sizeof(v)) ||
        ax513_conf_get(path, "rf433_enable", v, sizeof(v)))
        c->rf433_enable = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "rf433_sn", v, sizeof(v)))
        c->rf433_sn = (uint32_t)strtoul(v, NULL, 0);
    if (ax513_conf_get(path, "speaker_chime", v, sizeof(v)))
        c->speaker_chime = atoi(v) ? 1 : 0;
    if (ax513_conf_get(path, "ring_cooldown_s", v, sizeof(v)))
        c->ring_cooldown_s = atoi(v);
    if (ax513_conf_get(path, "pir_cooldown_s", v, sizeof(v)))
        c->pir_cooldown_s = atoi(v);
    if (ax513_conf_get(path, "ai_cooldown_s", v, sizeof(v)))
        c->ai_cooldown_s = atoi(v);
    if (ax513_conf_get(path, "ble_cooldown_s", v, sizeof(v))) {
        c->ble_cooldown_s = atoi(v);
        if (c->ble_cooldown_s < 1) c->ble_cooldown_s = 1;
        if (c->ble_cooldown_s > 3600) c->ble_cooldown_s = 3600;
    }
    if (ax513_conf_get(path, "insecure_tls", v, sizeof(v)))
        c->insecure_tls = atoi(v) ? 1 : 0;
}

static void write_notify_status(const struct notify_opts *opt, const struct notify_cfg *cfg,
                                const struct notify_stats *st) {
    char dev_esc[128];
    ax513_json_escape(cfg->device_name, dev_esc, sizeof(dev_esc));
    char buf[768];
    int n = snprintf(buf, sizeof(buf),
        "{\"device\":\"%s\",\"webhook_configured\":%d,\"webhook_format\":\"%s\","
        "\"last_event\":\"%s\",\"last_ts\":%lld,\"last_http_status\":%d,"
        "\"sent_ok\":%u,\"sent_fail\":%u,\"chimes_sent\":%u,\"onvif_sent\":%u,"
        "\"rf433_enable\":%d,\"rf433_sn\":\"0x%08x\"}\n",
        dev_esc, cfg->webhook_url[0] ? 1 : 0, cfg->webhook_format,
        st->last_event, (long long)st->last_ts, st->last_http_status,
        st->sent_ok, st->sent_fail, st->chimes_sent, st->onvif_sent,
        cfg->rf433_enable, cfg->rf433_sn);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)ax513_write_file_atomic(opt->status_json, buf, (size_t)n, 0644);
    }
}

static void send_capture_ctl(const char *sock_path, const char *cmd) {
    if (!sock_path || !*sock_path) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
    (void)sendto(fd, cmd, strlen(cmd), MSG_DONTWAIT, (struct sockaddr *)&sa, sizeof(sa));
    close(fd);
}

static void trigger_rf433(const struct notify_opts *opt, const struct notify_cfg *cfg,
                          struct notify_stats *st) {
    if (!cfg->rf433_enable) return;
    st->chimes_sent++;
    if (opt->mock_hw) {
        nlog("MOCK RF433 chime transmitted (sn=0x%08x)", cfg->rf433_sn);
        return;
    }
    int fd = open(opt->rf433_dev, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        if (errno == ENOENT) {
            nlog("433 MHz: %s absent (on EKEN-DB-M500, XR806 triggers 433 MHz chime autonomously on button press)",
                 opt->rf433_dev);
        } else {
            nlog("open %s failed: %s", opt->rf433_dev, strerror(errno));
        }
        return;
    }
    uint32_t sn = cfg->rf433_sn;
    /* Verified from ciapp HalRf_send @ 0x1ecdc: ioctl cmd=1 passes sn BY VALUE */
    if (ioctl(fd, AX513_RF433_IOCTL_RING, (void *)(uintptr_t)sn) != 0)
        nlog("rf433 ioctl failed: %s", strerror(errno));
    else
        nlog("RF433 chime transmitted (sn=0x%08x)", sn);
    close(fd);
}

static void emit_onvif_event(const struct notify_opts *opt, const char *ev, struct notify_stats *st) {
    if (!opt->onvif_log || !*opt->onvif_log) return;
    const char *tag = NULL;
    if (!strcmp(ev, "doorbell_ring"))      tag = "EVENT - DoorbellRing\nEVENT - HumanDetection\n";
    else if (!strcmp(ev, "pir_motion"))    tag = "EVENT - MotionDetection\n";
    else if (!strcmp(ev, "person_detected")) tag = "EVENT - HumanDetection\n";
    if (!tag) return;

    int fd = open(opt->onvif_log, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
    if (fd >= 0) {
        ssize_t wr = write(fd, tag, strlen(tag));
        (void)wr;
        close(fd);
        st->onvif_sent++;
    }
}

/* Parse http[s]://host[:port][/path] */
struct parsed_url {
    int  is_https;
    char host[128];
    int  port;
    char path[192];
};

static int has_ctl_or_crlf(const char *s, int allow_space) {
    if (!s) return 0;
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c < (allow_space ? 0x20u : 0x21u) || c >= 0x7fu) return 1;
    }
    return 0;
}

static int is_blocked_ipv4(uint32_t ip_hbo, int allow_loopback) {
    uint8_t a = (uint8_t)(ip_hbo >> 24);
    uint8_t b = (uint8_t)((ip_hbo >> 16) & 0xffu);
    if (a == 127u) return allow_loopback ? 0 : 1;     /* 127.0.0.0/8 loopback */
    if (a == 0u) return 1;                             /* 0.0.0.0/8 unspecified */
    if (a == 169u && b == 254u) return 1;              /* 169.254.0.0/16 link-local / cloud metadata */
    if (a >= 224u) return 1;                           /* 224.0.0.0/4 multicast + reserved + broadcast */
    return 0;
}

static int parse_url(const char *url, struct parsed_url *u) {
    memset(u, 0, sizeof(*u));
    if (!url || has_ctl_or_crlf(url, 0)) return -1;
    const char *p = url;
    if (!strncasecmp(p, "https://", 8)) { u->is_https = 1; u->port = 443; p += 8; }
    else if (!strncasecmp(p, "http://", 7)) { u->is_https = 0; u->port = 80; p += 7; }
    else return -1;

    const char *slash = strchr(p, '/');
    size_t hlen = slash ? (size_t)(slash - p) : strlen(p);
    if (hlen == 0 || hlen >= sizeof(u->host)) return -1;
    if (memchr(p, '@', hlen) != NULL) return -1;       /* refuse userinfo@host smuggling */
    memcpy(u->host, p, hlen);
    u->host[hlen] = '\0';

    char *colon = strrchr(u->host, ':');
    if (colon) {
        *colon = '\0';
        int pt = atoi(colon + 1);
        if (pt <= 0 || pt > 65535) return -1;
        u->port = pt;
    }
    if (!u->host[0]) return -1;
    for (const char *q = u->host; *q; q++) {
        unsigned char c = (unsigned char)*q;
        if (!(isalnum(c) || c == '.' || c == '-')) return -1;
    }
    if (slash) snprintf(u->path, sizeof(u->path), "%.191s", slash);
    else snprintf(u->path, sizeof(u->path), "/");
    return 0;
}

static int tcp_connect_timeout(const char *host, int port, int timeout_ms, int allow_loopback) {
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;
    char pstr[16];
    snprintf(pstr, sizeof(pstr), "%d", port);
    if (getaddrinfo(host, pstr, &hints, &res) != 0 || !res) return -1;

    /* Post-DNS SSRF check: inspect resolved IPv4 before connecting (blocks loopback, metadata, DNS rebinding) */
    struct addrinfo *pick = NULL;
    for (struct addrinfo *rp = res; rp; rp = rp->ai_next) {
        if (rp->ai_family != AF_INET || rp->ai_addrlen < sizeof(struct sockaddr_in)) continue;
        const struct sockaddr_in *sin = (const struct sockaddr_in *)rp->ai_addr;
        uint32_t ip_hbo = ntohl(sin->sin_addr.s_addr);
        if (is_blocked_ipv4(ip_hbo, allow_loopback)) {
            char ipbuf[INET_ADDRSTRLEN] = "";
            (void)inet_ntop(AF_INET, &sin->sin_addr, ipbuf, sizeof(ipbuf));
            nlog("SSRF guard: refused webhook connect to %s (%s)", host, ipbuf);
            continue;
        }
        pick = rp;
        break;
    }
    if (!pick) { freeaddrinfo(res); return -1; }

    int fd = socket(pick->ai_family, pick->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, pick->ai_protocol);
    if (fd < 0) { freeaddrinfo(res); return -1; }

    int rc = connect(fd, pick->ai_addr, pick->ai_addrlen);
    freeaddrinfo(res);
    if (rc != 0 && errno != EINPROGRESS) { close(fd); return -1; }
    if (rc != 0) {
        struct pollfd pfd = { .fd = fd, .events = POLLOUT };
        if (poll(&pfd, 1, timeout_ms) <= 0) { close(fd); return -1; }
        int err = 0; socklen_t el = sizeof(err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) != 0 || err != 0) { close(fd); return -1; }
    }
    /* Switch back to blocking with socket timeouts for clean mbedTLS I/O */
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    struct timeval tv = { .tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    return fd;
}

static int tls_bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t r = send(fd, buf, len, MSG_NOSIGNAL);
    if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? MBEDTLS_ERR_SSL_WANT_WRITE : -1;
    return (int)r;
}

static int tls_bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t r = recv(fd, buf, len, 0);
    if (r < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? MBEDTLS_ERR_SSL_WANT_READ : -1;
    return (int)r;
}

static void hmac_sha256_hex(const char *secret, const uint8_t *msg, size_t len, char out[65]) {
    unsigned char mac[32] = {0};
    const mbedtls_md_info_t *mi = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (mi) {
        mbedtls_md_hmac(mi, (const unsigned char *)secret, strlen(secret), msg, len, mac);
    }
    static const char *hd = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        out[i*2] = hd[mac[i] >> 4];
        out[i*2+1] = hd[mac[i] & 0xF];
    }
    out[64] = '\0';
}

/* Returns HTTP status code (e.g. 200) or negative on transport/TLS error */
static int post_webhook_once(const struct notify_opts *opt, const struct notify_cfg *cfg,
                             const struct parsed_url *u,
                             const char *content_type, const uint8_t *body, size_t body_len,
                             const char *event_name) {
    if (has_ctl_or_crlf(u->host, 0) || has_ctl_or_crlf(u->path, 0) ||
        has_ctl_or_crlf(cfg->webhook_token, 0) || has_ctl_or_crlf(event_name, 0)) {
        nlog("refused webhook with control/CRLF characters");
        return -2;
    }
    char safe_dev[64];
    size_t dj = 0;
    for (size_t i = 0; cfg->device_name[i] && dj + 1 < sizeof(safe_dev); i++) {
        unsigned char c = (unsigned char)cfg->device_name[i];
        safe_dev[dj++] = (c >= 0x20u && c < 0x7fu) ? (char)c : '_';
    }
    safe_dev[dj] = '\0';

    int fd = tcp_connect_timeout(u->host, u->port, 6000, opt->allow_loopback);
    if (fd < 0) return -1;

    char sig_hdr[128] = {0};
    if (cfg->webhook_secret[0]) {
        char hex[65];
        hmac_sha256_hex(cfg->webhook_secret, body, body_len, hex);
        snprintf(sig_hdr, sizeof(sig_hdr), "X-Doorbell-Signature: sha256=%s\r\n", hex);
    }
    char auth_hdr[180] = {0};
    if (cfg->webhook_token[0]) {
        snprintf(auth_hdr, sizeof(auth_hdr), "Authorization: Bearer %s\r\n", cfg->webhook_token);
    }
    char extra_hdr[256] = {0};
    if (!strcmp(cfg->webhook_format, "ntfy")) {
        snprintf(extra_hdr, sizeof(extra_hdr),
                 "Title: %s (%s)\r\nPriority: %s\r\nFilename: doorbell.jpg\r\n",
                 safe_dev, event_name,
                 !strcmp(event_name, "doorbell_ring") ? "high" : "default");
    }

    char hdr[1024];
    int hlen = snprintf(hdr, sizeof(hdr),
        "POST %s HTTP/1.1\r\n"
        "Host: %s:%d\r\n"
        "User-Agent: ax513-fuss-doorbell/1.0\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "X-Doorbell-Event: %s\r\n"
        "%s%s%s"
        "Connection: close\r\n\r\n",
        u->path, u->host, u->port, content_type, body_len, event_name,
        auth_hdr, sig_hdr, extra_hdr);
    if (hlen <= 0 || (size_t)hlen >= sizeof(hdr)) { close(fd); return -2; }

    char resp[512] = {0};
    int http_code = -3;

    if (!u->is_https) {
        size_t off = 0;
        while (off < (size_t)hlen) {
            ssize_t w = send(fd, hdr + off, (size_t)hlen - off, MSG_NOSIGNAL);
            if (w <= 0) { close(fd); return -4; }
            off += (size_t)w;
        }
        off = 0;
        while (off < body_len) {
            ssize_t w = send(fd, body + off, body_len - off, MSG_NOSIGNAL);
            if (w <= 0) { close(fd); return -5; }
            off += (size_t)w;
        }
        ssize_t r = recv(fd, resp, sizeof(resp) - 1, 0);
        if (r > 0) {
            resp[r] = '\0';
            (void)sscanf(resp, "HTTP/%*d.%*d %d", &http_code);
        }
        close(fd);
        return http_code;
    }

    /* Verified TLS 1.2 client via mbedTLS 3.6.3 */
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_x509_crt cacert;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_context entropy;

    mbedtls_ssl_init(&ssl);
    mbedtls_ssl_config_init(&conf);
    mbedtls_x509_crt_init(&cacert);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_entropy_init(&entropy);

    int rc = mbedtls_entropy_add_source(&entropy, urandom_entropy, NULL, 32, MBEDTLS_ENTROPY_SOURCE_STRONG);
    if (rc == 0) rc = mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                                            (const unsigned char *)"ax513-notifyd", 13);
    if (rc == 0) {
        if (cfg->ca_file[0]) {
            int cfd = open(cfg->ca_file, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
            struct stat cst;
            if (cfd >= 0 && fstat(cfd, &cst) == 0 && S_ISREG(cst.st_mode) &&
                cst.st_size > 0 && cst.st_size < 131072) {
                unsigned char *pem = malloc((size_t)cst.st_size + 1);
                if (pem) {
                    size_t got = 0;
                    while (got < (size_t)cst.st_size) {
                        ssize_t r = read(cfd, pem + got, (size_t)cst.st_size - got);
                        if (r <= 0) break;
                        got += (size_t)r;
                    }
                    if (got == (size_t)cst.st_size) {
                        pem[got] = '\0';
                        rc = mbedtls_x509_crt_parse(&cacert, pem, got + 1);
                    } else {
                        rc = -1;
                    }
                    free(pem);
                } else {
                    rc = -1;
                }
                close(cfd);
            } else {
                if (cfd >= 0) close(cfd);
                rc = -1;
            }
        } else {
            rc = mbedtls_x509_crt_parse(&cacert, (const unsigned char *)AX513_NOTIFYD_CA_PEM,
                                        sizeof(AX513_NOTIFYD_CA_PEM));
        }
    }
    if (rc == 0) rc = mbedtls_ssl_config_defaults(&conf, MBEDTLS_SSL_IS_CLIENT,
                                                  MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (rc == 0) {
        mbedtls_ssl_conf_authmode(&conf, cfg->insecure_tls ? MBEDTLS_SSL_VERIFY_NONE : MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&conf, &cacert, NULL);
        mbedtls_ssl_conf_rng(&conf, mbedtls_ctr_drbg_random, &drbg);
        rc = mbedtls_ssl_setup(&ssl, &conf);
    }
    if (rc == 0) rc = mbedtls_ssl_set_hostname(&ssl, u->host);
    if (rc == 0) {
        mbedtls_ssl_set_bio(&ssl, &fd, tls_bio_send, tls_bio_recv, NULL);
        while ((rc = mbedtls_ssl_handshake(&ssl)) == MBEDTLS_ERR_SSL_WANT_READ ||
               rc == MBEDTLS_ERR_SSL_WANT_WRITE) {}
    }
    if (rc == 0) {
        size_t off = 0;
        while (off < (size_t)hlen) {
            int w = mbedtls_ssl_write(&ssl, (const unsigned char *)hdr + off, (size_t)hlen - off);
            if (w <= 0) { rc = w; break; }
            off += (size_t)w;
        }
        off = 0;
        while (rc == 0 && off < body_len) {
            int w = mbedtls_ssl_write(&ssl, body + off, body_len - off);
            if (w <= 0) { rc = w; break; }
            off += (size_t)w;
        }
        if (rc == 0) {
            int r = mbedtls_ssl_read(&ssl, (unsigned char *)resp, sizeof(resp) - 1);
            if (r > 0) {
                resp[r] = '\0';
                (void)sscanf(resp, "HTTP/%*d.%*d %d", &http_code);
            }
        }
        (void)mbedtls_ssl_close_notify(&ssl);
    } else {
        nlog("TLS handshake failed to %s:%d (-0x%x)", u->host, u->port, (unsigned)(-rc));
    }

    mbedtls_ssl_free(&ssl);
    mbedtls_ssl_config_free(&conf);
    mbedtls_x509_crt_free(&cacert);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    close(fd);
    return http_code;
}

static uint8_t *read_file_limited(const char *path, size_t max_bytes, size_t *out_len) {
    *out_len = 0;
    if (!path || !*path) return NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
        if (r <= 0) { free(buf); close(fd); return NULL; }
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return buf;
}

/* Read a small JSON object file; returns heap string guaranteed to be valid {...} (fallback "{}") */
static char *read_json_obj_or_empty(const char *path, size_t max_bytes) {
    size_t len = 0;
    uint8_t *raw = read_file_limited(path, max_bytes, &len);
    if (raw && len >= 2) {
        size_t s = 0, e = len;
        while (s < e && (raw[s] == ' ' || raw[s] == '\t' || raw[s] == '\r' || raw[s] == '\n')) s++;
        while (e > s && (raw[e - 1] == ' ' || raw[e - 1] == '\t' || raw[e - 1] == '\r' || raw[e - 1] == '\n')) e--;
        if (e - s >= 2 && raw[s] == '{' && raw[e - 1] == '}') {
            char *out = malloc((e - s) + 1u);
            if (out) {
                memcpy(out, raw + s, e - s);
                out[e - s] = '\0';
                free(raw);
                return out;
            }
        }
    }
    free(raw);
    return strdup("{}");
}

static void extract_json_string_field(const char *js, const char *key, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!js || !key) return;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":\"", key);
    const char *p = strstr(js, pat);
    if (!p) return;
    p += strlen(pat);
    size_t j = 0;
    while (*p && *p != '"' && j + 1 < out_sz) {
        if (*p == '\\' && p[1]) {
            p++;
            if (*p == 'n') out[j++] = ' ';
            else if (*p == 'r') { /* skip */ }
            else if (*p == 't') out[j++] = ' ';
            else out[j++] = *p;
            p++;
        } else {
            out[j++] = *p++;
        }
    }
    out[j] = '\0';
}

static void extract_json_num_field(const char *js, const char *key, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!js || !key) return;
    char pat[64];
    snprintf(pat, sizeof(pat), "\"%s\":", key);
    const char *p = strstr(js, pat);
    if (!p) return;
    p += strlen(pat);
    while (*p == ' ' || *p == '\t') p++;
    size_t j = 0;
    while (*p && j + 1 < out_sz &&
           ((*p >= '0' && *p <= '9') || *p == '.' || *p == '-')) {
        out[j++] = *p++;
    }
    out[j] = '\0';
}

static void write_event_history(const struct notify_opts *opt, const struct notify_stats *st) {
    if (!opt->event_history || !*opt->event_history) return;
    size_t cap = 48 * 1024;
    char *buf = malloc(cap);
    if (!buf) return;
    size_t pos = 0;
    int n = snprintf(buf, cap, "{\"count\":%d,\"events\":[", st->hist_count);
    if (n > 0 && (size_t)n < cap) pos = (size_t)n;
    /* Emit newest-first for instant UI display */
    for (int i = 0; i < st->hist_count; i++) {
        int idx = (st->hist_head - 1 - i + EVENT_HIST_MAX * 2) % EVENT_HIST_MAX;
        const struct event_rec *r = &st->hist[idx];
        char ev_esc[64], det_esc[520];
        ax513_json_escape(r->event, ev_esc, sizeof(ev_esc));
        ax513_json_escape(r->detail, det_esc, sizeof(det_esc));
        int m = snprintf(buf + pos, cap - pos,
                         "%s{\"id\":%u,\"ts\":%lld,\"event\":\"%s\",\"detail\":\"%s\",\"http_status\":%d}",
                         i ? "," : "", r->id, (long long)r->ts, ev_esc, det_esc, r->http_status);
        if (m <= 0 || pos + (size_t)m + 8 >= cap) break;
        pos += (size_t)m;
    }
    if (pos + 4 < cap) {
        buf[pos++] = ']';
        buf[pos++] = '}';
        buf[pos++] = '\n';
        buf[pos] = '\0';
        (void)ax513_write_file_atomic(opt->event_history, buf, pos, 0644);
    }
    free(buf);
}

static int record_event_history(const struct notify_opts *opt, struct notify_stats *st,
                                const char *ev, const char *detail, int64_t ts) {
    int slot = st->hist_head;
    struct event_rec *r = &st->hist[slot];
    memset(r, 0, sizeof(*r));
    r->id = ++st->hist_next_id;
    r->ts = ts;
    snprintf(r->event, sizeof(r->event), "%.23s", ev ? ev : "");
    snprintf(r->detail, sizeof(r->detail), "%.255s", detail ? detail : "");
    r->http_status = 0;
    st->hist_head = (st->hist_head + 1) % EVENT_HIST_MAX;
    if (st->hist_count < EVENT_HIST_MAX) st->hist_count++;
    write_event_history(opt, st);
    return slot;
}

static void handle_event(const struct notify_opts *opt, const struct notify_cfg *cfg,
                         struct notify_stats *st, const char *raw_ev) {
    if (!strcmp(raw_ev, "events_clear")) {
        st->hist_count = 0;
        st->hist_head = 0;
        write_event_history(opt, st);
        nlog("event history cleared");
        return;
    }

    int bypass_cd = 0;
    const char *ev = raw_ev;
    if (!strcmp(raw_ev, "test_pir")) { ev = "pir_motion"; bypass_cd = 1; }
    else if (!strcmp(raw_ev, "test_ble")) { ev = "ble_scan"; bypass_cd = 1; }
    else if (!strcmp(raw_ev, "test_qr"))  { ev = "qr_code"; bypass_cd = 1; }
    if (strcmp(ev, "doorbell_ring") && strcmp(ev, "pir_motion") && strcmp(ev, "person_detected") &&
        strcmp(ev, "ble_scan") && strcmp(ev, "qr_code") && strcmp(ev, "test_push") &&
        strcmp(ev, "battery_low") && strcmp(ev, "usb_detect")) {
        nlog("ignored unknown event on events.sock");
        return;
    }

    int64_t now_ms = ax513_mono_ms();
    int allow_webhook = 1;
    int want_jpeg = cfg->attach_jpeg;
    char detail[256] = "";

    if (!strcmp(ev, "doorbell_ring")) {
        if (!bypass_cd && st->last_ring_ms > 0 && now_ms - st->last_ring_ms < (int64_t)cfg->ring_cooldown_s * 1000LL) {
            nlog("ring suppressed by cooldown (%ds)", cfg->ring_cooldown_s);
            return;
        }
        st->last_ring_ms = now_ms;
        trigger_rf433(opt, cfg, st);
        if (cfg->speaker_chime) send_capture_ctl(opt->capture_sock, "chime");
        send_capture_ctl(opt->capture_sock, "snap");
        allow_webhook = cfg->webhook_ring;
        snprintf(detail, sizeof(detail), "Doorbell button pressed");
    } else if (!strcmp(ev, "pir_motion")) {
        if (!bypass_cd && st->last_pir_ms > 0 && now_ms - st->last_pir_ms < (int64_t)cfg->pir_cooldown_s * 1000LL) {
            return;
        }
        st->last_pir_ms = now_ms;
        send_capture_ctl(opt->capture_sock, "snap");
        allow_webhook = bypass_cd ? 1 : cfg->webhook_pir;
        snprintf(detail, sizeof(detail), bypass_cd ? "Test PIR motion trigger" : "XR806 PIR motion detected");
    } else if (!strcmp(ev, "person_detected")) {
        if (!bypass_cd && st->last_ai_ms > 0 && now_ms - st->last_ai_ms < (int64_t)cfg->ai_cooldown_s * 1000LL) {
            return;
        }
        st->last_ai_ms = now_ms;
        send_capture_ctl(opt->capture_sock, "snap");
        allow_webhook = cfg->webhook_ai;
        char *ai_tmp = read_json_obj_or_empty(opt->ai_status, 4096);
        char sc[24] = "", ac[16] = "";
        extract_json_num_field(ai_tmp, "last_score", sc, sizeof(sc));
        extract_json_num_field(ai_tmp, "active_count", ac, sizeof(ac));
        free(ai_tmp);
        if (sc[0]) snprintf(detail, sizeof(detail), "Person detected (score=%s boxes=%s)", sc, ac[0] ? ac : "1");
        else       snprintf(detail, sizeof(detail), "AI person detected");
    } else if (!strcmp(ev, "ble_scan")) {
        if (!bypass_cd && st->last_ble_ms > 0 && now_ms - st->last_ble_ms < (int64_t)cfg->ble_cooldown_s * 1000LL) {
            return;
        }
        st->last_ble_ms = now_ms;
        want_jpeg = 0; /* Keep BLE/BT scan webhook payloads lightweight & fast */
        allow_webhook = bypass_cd ? 1 : cfg->webhook_ble;
        char *ble_tmp = read_json_obj_or_empty(opt->ble_scan, 4096);
        char cnt[16] = "";
        extract_json_num_field(ble_tmp, "count", cnt, sizeof(cnt));
        free(ble_tmp);
        snprintf(detail, sizeof(detail), "BLE/BT scan (%s device%s)", cnt[0] ? cnt : "0",
                 (!strcmp(cnt, "1")) ? "" : "s");
    } else if (!strcmp(ev, "qr_code")) {
        if (!bypass_cd && st->last_qr_ms > 0 && now_ms - st->last_qr_ms < 400LL) {
            return;
        }
        st->last_qr_ms = now_ms;
        char *qr_tmp = read_json_obj_or_empty(opt->qr_status, 2048);
        extract_json_string_field(qr_tmp, "last_text", detail, sizeof(detail));
        free(qr_tmp);
        if (!detail[0]) snprintf(detail, sizeof(detail), bypass_cd ? "TEST-QR-12345" : "(QR code decoded)");
        nlog("QR code event: %s", detail);
    } else if (!strcmp(ev, "test_push")) {
        snprintf(detail, sizeof(detail), "Manual test push notification");
    } else {
        snprintf(detail, sizeof(detail), "%s", ev);
    }

    emit_onvif_event(opt, ev, st);

    snprintf(st->last_event, sizeof(st->last_event), "%.31s", ev);
    st->last_ts = (int64_t)time(NULL);
    int hist_slot = record_event_history(opt, st, ev, detail, st->last_ts);

    if (!cfg->webhook_url[0] || !allow_webhook) {
        write_notify_status(opt, cfg, st);
        return;
    }

    struct parsed_url u;
    if (parse_url(cfg->webhook_url, &u) != 0) {
        nlog("invalid webhook_url: %s", cfg->webhook_url);
        st->sent_fail++;
        write_notify_status(opt, cfg, st);
        return;
    }

    size_t jpg_len = 0;
    uint8_t *jpg = want_jpeg ? read_file_limited(opt->snap_path, 196608, &jpg_len) : NULL;

    uint8_t *body = NULL;
    size_t body_len = 0;
    const char *ctype = "application/json";

    if (!strcmp(cfg->webhook_format, "ntfy") && jpg && jpg_len > 0) {
        ctype = "image/jpeg";
        body = jpg;
        body_len = jpg_len;
        jpg = NULL;
    } else {
        /* Rich JSON event payload: telemetry + night_vision + ai (with boxes[]) + ble + qr + snapshot */
        char *wifi_js = read_json_obj_or_empty(opt->wifi_status, 4096);
        char *cap_js  = read_json_obj_or_empty(opt->capture_status, 4096);
        char *ai_js   = read_json_obj_or_empty(opt->ai_status, 8192);
        char *ble_js  = read_json_obj_or_empty(opt->ble_scan, 16384);
        char *qr_js   = read_json_obj_or_empty(opt->qr_status, 2048);

        size_t b64_cap = jpg_len ? ((jpg_len + 2) / 3) * 4 + 4 : 4;
        char *b64 = calloc(1, b64_cap);
        if (b64 && jpg && jpg_len > 0) {
            size_t b64_olen = 0;
            (void)mbedtls_base64_encode((unsigned char *)b64, b64_cap, &b64_olen, jpg, jpg_len);
        }
        size_t extra_sz = (wifi_js ? strlen(wifi_js) : 2) + (cap_js ? strlen(cap_js) : 2) +
                          (ai_js ? strlen(ai_js) : 2) + (ble_js ? strlen(ble_js) : 2) +
                          (qr_js ? strlen(qr_js) : 2);
        size_t jcap = b64_cap + extra_sz + 1536;
        body = malloc(jcap);
        if (body) {
            char dev_esc[128], det_esc[520];
            ax513_json_escape(cfg->device_name, dev_esc, sizeof(dev_esc));
            ax513_json_escape(detail, det_esc, sizeof(det_esc));
            int n = snprintf((char *)body, jcap,
                "{\"event\":\"%s\",\"device\":\"%s\",\"timestamp\":%lld,\"detail\":\"%s\","
                "\"telemetry\":%s,\"night_vision\":%s,\"ai\":%s,\"ble\":%s,\"qr\":%s,"
                "\"snapshot_bytes\":%zu,\"snapshot_b64\":\"%s\"}",
                ev, dev_esc, (long long)st->last_ts, det_esc,
                wifi_js ? wifi_js : "{}", cap_js ? cap_js : "{}",
                ai_js ? ai_js : "{}", ble_js ? ble_js : "{}", qr_js ? qr_js : "{}",
                jpg_len, b64 ? b64 : "");
            if (n > 0 && (size_t)n < jcap) body_len = (size_t)n;
        }
        free(b64);
        free(wifi_js);
        free(cap_js);
        free(ai_js);
        free(ble_js);
        free(qr_js);
    }
    free(jpg);

    if (!body || body_len == 0) {
        free(body);
        st->sent_fail++;
        write_notify_status(opt, cfg, st);
        return;
    }

    int code = -1;
    for (int attempt = 0; attempt < 3 && !g_stop; attempt++) {
        code = post_webhook_once(opt, cfg, &u, ctype, body, body_len, ev);
        if (code >= 200 && code < 300) break;
        nlog("webhook attempt %d/%d -> status %d", attempt + 1, 3, code);
        if (attempt < 2) usleep(300000);
    }
    free(body);

    st->last_http_status = code;
    if (hist_slot >= 0 && hist_slot < EVENT_HIST_MAX) {
        st->hist[hist_slot].http_status = (code > 0) ? code : -1;
        write_event_history(opt, st);
    }
    if (code >= 200 && code < 300) {
        st->sent_ok++;
        nlog("push delivered (%s -> HTTP %d)", ev, code);
    } else {
        st->sent_fail++;
        nlog("push failed (%s -> HTTP %d)", ev, code);
    }
    write_notify_status(opt, cfg, st);
}

int main(int argc, char **argv) {
    struct notify_opts opt = {
        .conf_path      = AX513_DOORBELL_CONF,
        .events_sock    = AX513_EVENTS_SOCK,
        .capture_sock   = AX513_CAPTURE_SOCK,
        .snap_path      = AX513_SNAP_PATH,
        .wifi_status    = AX513_WIFI_STATUS_JSON,
        .capture_status = AX513_CAPTURE_STATUS_JSON,
        .ai_status      = AX513_AI_STATUS_JSON,
        .ble_scan       = AX513_BLE_SCAN_JSON,
        .qr_status      = AX513_RUN_DIR "/qr_status.json",
        .event_history  = AX513_RUN_DIR "/event_history.json",
        .onvif_log      = AX513_ONVIF_EVENTS_LOG,
        .status_json    = AX513_RUN_DIR "/notify_status.json",
        .rf433_dev      = AX513_DEV_RF433,
        .mock_hw        = 0,
        .allow_loopback = 0,
        .oneshot_ms     = 0,
        .trigger_ev     = NULL
    };

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--conf") && i + 1 < argc)               opt.conf_path = argv[++i];
        else if (!strcmp(argv[i], "--events-sock") && i + 1 < argc)   opt.events_sock = argv[++i];
        else if (!strcmp(argv[i], "--capture-sock") && i + 1 < argc)  opt.capture_sock = argv[++i];
        else if (!strcmp(argv[i], "--snap") && i + 1 < argc)          opt.snap_path = argv[++i];
        else if (!strcmp(argv[i], "--wifi-status") && i + 1 < argc)   opt.wifi_status = argv[++i];
        else if (!strcmp(argv[i], "--capture-status") && i + 1 < argc) opt.capture_status = argv[++i];
        else if (!strcmp(argv[i], "--ai-status") && i + 1 < argc)     opt.ai_status = argv[++i];
        else if (!strcmp(argv[i], "--ble-scan") && i + 1 < argc)      opt.ble_scan = argv[++i];
        else if (!strcmp(argv[i], "--qr-status") && i + 1 < argc)     opt.qr_status = argv[++i];
        else if (!strcmp(argv[i], "--event-history") && i + 1 < argc) opt.event_history = argv[++i];
        else if (!strcmp(argv[i], "--onvif-log") && i + 1 < argc)     opt.onvif_log = argv[++i];
        else if (!strcmp(argv[i], "--status") && i + 1 < argc)        opt.status_json = argv[++i];
        else if (!strcmp(argv[i], "--trigger") && i + 1 < argc)       opt.trigger_ev = argv[++i];
        else if (!strcmp(argv[i], "--mock-hw"))                       opt.mock_hw = 1;
        else if (!strcmp(argv[i], "--allow-loopback"))                opt.allow_loopback = 1;
        else if (!strcmp(argv[i], "--oneshot-ms") && i + 1 < argc)    opt.oneshot_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-notifyd 1.1");
            return 0;
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, on_sig);
    signal(SIGPIPE, SIG_IGN);

    (void)ax513_mkdir_p(AX513_RUN_DIR, 0755);

    struct notify_cfg cfg;
    struct notify_stats st;
    memset(&st, 0, sizeof(st));
    load_cfg(opt.conf_path, &cfg);

    if (opt.trigger_ev) {
        handle_event(&opt, &cfg, &st, opt.trigger_ev);
        return (st.sent_fail > 0) ? 1 : 0;
    }

    unlink(opt.events_sock);
    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sfd < 0) { nlog("socket failed: %s", strerror(errno)); return 1; }
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", opt.events_sock);
    if (bind(sfd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        nlog("bind %s failed: %s", opt.events_sock, strerror(errno));
        close(sfd);
        return 1;
    }
    chmod(opt.events_sock, 0600);
    write_event_history(&opt, &st);
    write_notify_status(&opt, &cfg, &st);
    nlog("listening on %s (webhook=%s)", opt.events_sock,
         cfg.webhook_url[0] ? cfg.webhook_url : "none");

    int64_t start_ms = ax513_mono_ms();
    char evbuf[128];

    while (!g_stop) {
        if (opt.oneshot_ms > 0 && ax513_mono_ms() - start_ms >= opt.oneshot_ms) break;
        if (g_reload) {
            g_reload = 0;
            load_cfg(opt.conf_path, &cfg);
            write_notify_status(&opt, &cfg, &st);
        }
        struct pollfd pfd = { .fd = sfd, .events = POLLIN };
        if (poll(&pfd, 1, 200) > 0 && (pfd.revents & POLLIN)) {
            ssize_t n = recv(sfd, evbuf, sizeof(evbuf) - 1, 0);
            if (n > 0) {
                evbuf[n] = '\0';
                while (n > 0 && (evbuf[n-1] == '\n' || evbuf[n-1] == '\r')) evbuf[--n] = '\0';
                handle_event(&opt, &cfg, &st, evbuf);
            }
        }
    }

    close(sfd);
    unlink(opt.events_sock);
    return 0;
}
