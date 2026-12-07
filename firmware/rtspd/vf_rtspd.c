/* SPDX-License-Identifier: MIT */
/*
 * vf-rtspd - Clean vendor-free RTSP server with H.264 video (track0), live G.711 PCMU mic audio
 * (track1 from mic.pcmu), and ONVIF 2-way audio backchannel (track2 -> talk.sock).
 *
 * Based on cctv-1-fuss-cam vf_rtspd.c (MIT), extended for AX513CE Doorbell full audio + talkback:
 *   - /live/HD (main.h264) and /live/SD or /live/profile.0 (view.h264)
 *   - track0: H.264/90000 (RFC 6184)
 *   - track1: PCMU/8000 (RFC 3550 PT=0 from VF_RING_MIC, both aggregated & standalone for mediad)
 *   - track2: ONVIF backchannel PCMU/8000 (Require: www.onvif.org/ver20/backchannel -> talk.sock)
 * Single thread, poll(); no eventfd / timerfd / IPv6 (Linux 3.10.108 compatible).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "vf_common.h"
#include "vf_ring.h"
#include "vf_audio.h"
#include "vf_events.h"
#include "cctv_auth.h"
#include "cctv_crypto.h"
#include "rtp_h264.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <getopt.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>

#define VERSION      "0.2.0-ax513"
#define REALM        "cctv-sd"
#define MAX_CONN     10
#define MAX_PER_IP   6            /* allow local mediad (SD+HD+audio+talk) + external viewers */
#define IN_MAX       8192
#define Q_CTRL       (64u << 10)
#define Q_HEADROOM   (16u << 10)
#define LAG_MIN      (384u << 10)
#define LAG_MAX      (1u << 20)
#define UDP_BUCKET   (32u << 10)
#define UDP_RATE_MIN 500u
#define SESS_TIMEOUT 60000u
#define PREAUTH_MS   10000u
#define NOSESS_MS    10000u
#define PLAY_WAIT_MS 4000u
#define UDP_BASE     6970
#define ONVIF_BC_TAG "www.onvif.org/ver20/backchannel"

enum { CRED_OPEN = 0, CRED_DIGEST = 1, CRED_REFUSE = 2 };

struct bq { uint8_t *b; uint32_t cap, head, len; };

enum { ST_VIEW = 0, ST_MAIN = 1 };
enum { S_INIT = 0, S_READY, S_PENDING, S_PLAYING };
enum { TRK_VIDEO = 0, TRK_AUDIO = 1, TRK_BACK = 2 };

struct sess {
    int used, stream, state;
    char id[17];

    /* Video track (track0) */
    int has_v, tcp;
    int ch_rtp, ch_rtcp;
    int udp_rtp, udp_rtcp;
    uint16_t sport;
    struct sockaddr_in dst_rtp, dst_rtcp;
    struct vf_ring_r r;
    int ring_open, wait_key;
    struct rtp_state rtp;
    uint64_t alive_ms, sr_ms, play_ms, last_mono_us;
    uint32_t last_ts, frames, drops, lag_drops;
    uint64_t bytes;
    uint32_t lag;
    struct bq uq;
    uint32_t rate;
    double tokens;
    uint64_t tok_us;
    int pend_cseq;
    char pend_url[200];

    /* Live mic audio track (track1: PCMU/8000 from VF_RING_MIC) */
    int has_a, a_tcp;
    int a_ch_rtp, a_ch_rtcp;
    int a_udp_rtp, a_udp_rtcp;
    uint16_t a_sport;
    struct sockaddr_in a_dst_rtp, a_dst_rtcp;
    struct vf_ring_r ar;
    int a_ring_open;
    uint32_t a_ssrc, a_ts_offset, a_last_ts, a_packets, a_octets, a_frames;
    uint16_t a_seq;
    uint64_t a_sr_ms, a_last_mono_us;

    /* ONVIF backchannel track (track2: client -> talk.sock) */
    int has_b, b_tcp;
    int b_ch_rtp, b_ch_rtcp;
    int talk_fd;
    uint32_t talker_id;
    uint16_t talk_seq;
    int talk_sent;
};

struct conn {
    int used, fd;
    struct sockaddr_in peer;
    char in[IN_MAX + 1];
    size_t in_len;
    struct bq q;
    int authed, closing;
    char nonce[33];
    uint64_t created_ms, rx_ms, tx_ms;
    int desc_stream, described;
    struct sess s;
};

static struct {
    int port, max_play, require_auth, udp_ok, verbose;
    const char *camconf;
    char authfile[128];
    int lfd;
    struct conn c[MAX_CONN];
    struct { char user[64], pass[128]; int mode; char why[160]; struct stat st_cam, st_auth; int loaded; } cred;
    struct { uint32_t ip; int fails; uint64_t win, until; } fails[16];
    uint64_t start_ms;
    uint32_t sessions_total, auth_fail_total, refused_total, evicted_total, lag_drops_total;
    volatile sig_atomic_t stop;
} S;

static uint8_t aubuf[VF_RING_MAIN_MAXF];
static uint8_t pktbuf[VF_RING_MAIN_MAXF + (VF_RING_MAIN_MAXF / 1300u + 64u) * 20u];
static struct rtp_pkt pkts[1024];

void cctv_log(const char *fmt, ...)
{
    char b[256];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    fprintf(stderr, "vf-rtspd: %s\n", b);
}

static void logf_(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void logf_(const char *fmt, ...)
{
    char b[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(b, sizeof b, fmt, ap);
    va_end(ap);
    fprintf(stderr, "vf-rtspd: %s\n", b);
}

static uint64_t now_ms(void) { return vf_mono_ms(); }

static uint32_t rnd32(void)
{
    uint32_t v = 0;
    if (random_bytes(&v, sizeof v) != 0)
        v = (uint32_t)vf_mono_us() * 2654435761u;
    return v;
}

/* ------------------------------------------------------------------ credentials */
static int same_stat(const struct stat *a, const struct stat *b)
{
    return a->st_ino == b->st_ino && a->st_size == b->st_size && a->st_mode == b->st_mode &&
           a->st_mtim.tv_sec == b->st_mtim.tv_sec && a->st_mtim.tv_nsec == b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec == b->st_ctim.tv_sec && a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}

static int conf_values(const char *path, char *u, size_t un, char *p, size_t pn, int *fu, int *fp)
{
    FILE *f = fopen(path, "re");
    if (!f)
        return -errno;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        size_t l = strlen(line);
        while (l && (line[l - 1] == '\n' || line[l - 1] == '\r'))
            line[--l] = 0;
        if (!strncmp(line, "admin_user=", 11)) {
            snprintf(u, un, "%.*s", (int)(un - 1), line + 11);
            *fu = 1;
        } else if (!strncmp(line, "admin_pass=", 11)) {
            snprintf(p, pn, "%.*s", (int)(pn - 1), line + 11);
            *fp = 1;
        }
    }
    int e = ferror(f) ? (errno ? errno : EIO) : 0;
    explicit_bzero(line, sizeof line);
    fclose(f);
    return -e;
}

static int creds_load(void)
{
    struct stat sa, sc;
    int ha = stat(S.authfile, &sa) == 0, hc = stat(S.camconf, &sc) == 0;
    int ec = hc ? 0 : errno;
    if (!ha) memset(&sa, 0, sizeof sa);
    if (!hc) memset(&sc, 0, sizeof sc);
    if (S.cred.loaded && same_stat(&sa, &S.cred.st_auth) && same_stat(&sc, &S.cred.st_cam))
        return 0;
    S.cred.loaded = 1;
    S.cred.st_auth = sa;
    S.cred.st_cam = sc;
    char u[64] = "admin", p[128] = "", why[160] = "";
    int fu = 0, fp = 0, mode;
    if (ha) {
        FILE *f = fopen(S.authfile, "re");
        char line[200] = "";
        int rd = f && fgets(line, sizeof line, f) != NULL;
        if (f)
            fclose(f);
        line[strcspn(line, "\r\n")] = 0;
        char *colon = strchr(line, ':');
        if (rd && colon && colon > line && colon[1]) {
            *colon = 0;
            snprintf(u, sizeof u, "%.63s", line);
            snprintf(p, sizeof p, "%.127s", colon + 1);
            mode = CRED_DIGEST;
        } else {
            mode = CRED_REFUSE;
            snprintf(why, sizeof why, "%.80s is %s", S.authfile, !f ? "unreadable" : "not user:password");
        }
        explicit_bzero(line, sizeof line);
    } else if (!hc) {
        mode = CRED_REFUSE;
        snprintf(why, sizeof why, "%.80s: %.40s", S.camconf, strerror(ec));
    } else {
        int r = conf_values(S.camconf, u, sizeof u, p, sizeof p, &fu, &fp);
        if (!u[0])
            snprintf(u, sizeof u, "admin");
        if (r != 0) {
            mode = CRED_REFUSE;
            snprintf(why, sizeof why, "%.80s cannot be read: %.40s", S.camconf, strerror(-r));
        } else if (fp && p[0]) {
            mode = CRED_DIGEST;
        } else if (S.require_auth) {
            mode = CRED_REFUSE;
            snprintf(why, sizeof why, "no camera password set (-A)");
        } else {
            mode = CRED_OPEN;
        }
    }
    if (mode != CRED_DIGEST)
        p[0] = 0;
    int changed = mode != S.cred.mode || strcmp(u, S.cred.user) || strcmp(p, S.cred.pass) || strcmp(why, S.cred.why);
    snprintf(S.cred.user, sizeof S.cred.user, "%s", u);
    snprintf(S.cred.pass, sizeof S.cred.pass, "%s", p);
    snprintf(S.cred.why, sizeof S.cred.why, "%s", why);
    explicit_bzero(p, sizeof p);
    S.cred.mode = mode;
    if (changed) {
        if (mode == CRED_DIGEST)
            logf_("login: Digest required (from %s)", ha ? S.authfile : S.camconf);
        else if (mode == CRED_OPEN)
            logf_("login: no camera password set: open (from %s)", S.camconf);
        else
            logf_("login: streams refused (fail closed): %s", why);
    }
    return changed;
}

static int ip_blocked(uint32_t ip, uint64_t now)
{
    for (int i = 0; i < 16; i++)
        if (S.fails[i].ip == ip && S.fails[i].until > now)
            return 1;
    return 0;
}

static void ip_failed(uint32_t ip, uint64_t now)
{
    int k = -1, oldest = 0;
    for (int i = 0; i < 16; i++) {
        if (S.fails[i].ip == ip) { k = i; break; }
        if (S.fails[i].win < S.fails[oldest].win) oldest = i;
    }
    if (k < 0) {
        k = oldest;
        S.fails[k].ip = ip;
        S.fails[k].fails = 0;
        S.fails[k].win = now;
    }
    if (now - S.fails[k].win > 60000) {
        S.fails[k].win = now;
        S.fails[k].fails = 0;
    }
    if (++S.fails[k].fails >= 10)
        S.fails[k].until = now + 60000;
    S.auth_fail_total++;
}

/* ------------------------------------------------------------------ output queues */
static uint32_t bq_free(const struct bq *q) { return q->cap - q->len; }

static int bq_put(struct bq *q, const void *d, uint32_t n)
{
    if (!n)
        return 0;
    if (n > bq_free(q))
        return -1;
    uint32_t tail = (q->head + q->len) % q->cap, first = q->cap - tail < n ? q->cap - tail : n;
    memcpy(q->b + tail, d, first);
    memcpy(q->b, (const uint8_t *)d + first, n - first);
    q->len += n;
    return 0;
}

static void bq_get(const struct bq *q, uint32_t off, void *d, uint32_t n)
{
    uint32_t at = (q->head + off) % q->cap, first = q->cap - at < n ? q->cap - at : n;
    memcpy(d, q->b + at, first);
    memcpy((uint8_t *)d + first, q->b, n - first);
}

static void bq_drop(struct bq *q, uint32_t n)
{
    q->head = (q->head + n) % q->cap;
    q->len -= n;
}

static int bq_resize(struct bq *q, uint32_t cap)
{
    if (cap < q->len)
        return -1;
    uint8_t *nb = malloc(cap);
    if (!nb)
        return -1;
    if (q->len)
        bq_get(q, 0, nb, q->len);
    free(q->b);
    q->b = nb;
    q->cap = cap;
    q->head = 0;
    return 0;
}

static void bq_free_all(struct bq *q)
{
    free(q->b);
    memset(q, 0, sizeof *q);
}

static uint32_t q_free(const struct conn *c) { return bq_free(&c->q); }
static int q_put(struct conn *c, const void *d, uint32_t n) { return bq_put(&c->q, d, n); }

static void q_flush(struct conn *c)
{
    while (c->q.len) {
        uint32_t chunk = c->q.cap - c->q.head < c->q.len ? c->q.cap - c->q.head : c->q.len;
        ssize_t w = send(c->fd, c->q.b + c->q.head, chunk, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w <= 0) {
            if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))
                return;
            c->closing = 1;
            return;
        }
        bq_drop(&c->q, (uint32_t)w);
        c->tx_ms = now_ms();
    }
}

static void udp_flush(struct sess *s)
{
    if (!s->uq.len || s->udp_rtp < 0)
        return;
    uint64_t now = vf_mono_us();
    s->tokens += (double)(now - s->tok_us) * s->rate / 1000.0;
    if (s->tokens > UDP_BUCKET)
        s->tokens = UDP_BUCKET;
    s->tok_us = now;
    static uint8_t dg[2048];
    while (s->uq.len >= 2) {
        uint8_t h[2];
        bq_get(&s->uq, 0, h, 2);
        uint32_t n = (uint32_t)h[0] << 8 | h[1];
        if (n > sizeof dg || n + 2 > s->uq.len) {
            s->uq.head = s->uq.len = 0;
            return;
        }
        if (s->tokens < n)
            return;
        bq_get(&s->uq, 2, dg, n);
        if (sendto(s->udp_rtp, dg, n, MSG_DONTWAIT, (struct sockaddr *)&s->dst_rtp, sizeof s->dst_rtp) < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == ENOBUFS || errno == EINTR)
                return;
        }
        s->tokens -= n;
        bq_drop(&s->uq, n + 2);
    }
}

/* ------------------------------------------------------------------ sessions */
static void sess_reset_fds(struct sess *s)
{
    s->udp_rtp = s->udp_rtcp = -1;
    s->a_udp_rtp = s->a_udp_rtcp = -1;
    s->talk_fd = -1;
}

static void sess_end(struct sess *s)
{
    if (!s->used)
        return;
    if (s->ring_open)
        vf_ring_close_r(&s->r);
    if (s->a_ring_open)
        vf_ring_close_r(&s->ar);
    if (s->talk_fd >= 0) {
        if (s->talk_sent) {
            struct vf_talk_hdr th = {
                .magic = VF_TALK_MAGIC, .version = VF_TALK_VERSION,
                .codec = VF_KIND_PCMU, .flags = VF_TALK_F_END,
                .source = VF_TALK_SRC_RTSP, .talker = s->talker_id,
                .seq = ++s->talk_seq, .len = 0
            };
            (void)vf_talk_send(s->talk_fd, &th, NULL);
        }
        close(s->talk_fd);
    }
    if (s->udp_rtp >= 0) close(s->udp_rtp);
    if (s->udp_rtcp >= 0) close(s->udp_rtcp);
    if (s->a_udp_rtp >= 0) close(s->a_udp_rtp);
    if (s->a_udp_rtcp >= 0) close(s->a_udp_rtcp);
    if (S.verbose)
        logf_("session %s ended: vframes=%u aframes=%u bytes=%llu drops=%u",
              s->id, s->frames, s->a_frames, (unsigned long long)s->bytes, s->drops);
    bq_free_all(&s->uq);
    memset(s, 0, sizeof *s);
    sess_reset_fds(s);
}

static void conn_close(struct conn *c)
{
    if (!c->used)
        return;
    sess_end(&c->s);
    close(c->fd);
    bq_free_all(&c->q);
    memset(c, 0, sizeof *c);
    sess_reset_fds(&c->s);
}

static int playing_count(void)
{
    int n = 0;
    for (int i = 0; i < MAX_CONN; i++)
        if (S.c[i].used && S.c[i].s.used)
            n++;
    return n;
}

static int ring_open_for(struct sess *s)
{
    char p[128];
    if (vf_ring_path(p, sizeof p, s->stream == ST_MAIN ? VF_RING_MAIN : VF_RING_VIEW) != 0)
        return -1;
    if (vf_ring_open(&s->r, p) != 0)
        return -1;
    s->ring_open = 1;
    vf_ring_seek(&s->r, VF_SEEK_NEXT);
    s->wait_key = 1;
    return 0;
}

static int audio_ring_open_for(struct sess *s)
{
    char p[128];
    if (vf_ring_path(p, sizeof p, VF_RING_MIC) != 0)
        return -1;
    if (vf_ring_open(&s->ar, p) != 0)
        return -1;
    s->a_ring_open = 1;
    vf_ring_seek(&s->ar, VF_SEEK_NEXT);
    return 0;
}

static int mic_ring_available(void)
{
    char p[128];
    if (vf_ring_path(p, sizeof p, VF_RING_MIC) != 0)
        return 0;
    return access(p, R_OK) == 0;
}

static int stream_queues(struct conn *c, struct sess *s)
{
    struct vf_ring_desc d;
    memset(&d, 0, sizeof d);
    uint32_t kbps = s->stream == ST_MAIN ? 3072u : 1536u;
    if (vf_ring_get_desc(&s->r, &d) == 0 && d.bitrate_kbps)
        kbps = d.bitrate_kbps;
    uint32_t lag = kbps * 250u;
    if (lag < LAG_MIN) lag = LAG_MIN;
    if (lag > LAG_MAX) lag = LAG_MAX;
    if (!s->tcp)
        lag *= 2u;
    int npk;
    uint32_t maxf = s->stream == ST_MAIN ? VF_RING_MAIN_MAXF : VF_RING_VIEW_MAXF;
    uint32_t cap = lag + rtp_h264_bound(maxf, &npk) + (uint32_t)npk * 4u + Q_HEADROOM;
    s->lag = lag;
    if (s->tcp)
        return c->q.cap >= cap ? 0 : bq_resize(&c->q, cap);
    s->rate = kbps * 125u * 4u / 1000u;
    if (s->rate < UDP_RATE_MIN) s->rate = UDP_RATE_MIN;
    s->tokens = UDP_BUCKET;
    s->tok_us = vf_mono_us();
    return s->uq.cap >= cap ? 0 : bq_resize(&s->uq, cap);
}

static void send_rtcp_sr_ex(struct conn *c, int is_tcp, int ch_rtcp, int udp_rtcp,
                            const struct sockaddr_in *dst_rtcp, uint32_t ssrc,
                            uint32_t ts, uint32_t packets, uint32_t octets)
{
    uint8_t b[64];
    struct timespec rt;
    clock_gettime(CLOCK_REALTIME, &rt);
    uint32_t ntp_s = (uint32_t)rt.tv_sec + 2208988800u;
    uint32_t ntp_f = (uint32_t)(((uint64_t)rt.tv_nsec << 32) / 1000000000u);
#define P32(o, v) do { b[o] = (uint8_t)((v) >> 24); b[o + 1] = (uint8_t)((v) >> 16); b[o + 2] = (uint8_t)((v) >> 8); b[o + 3] = (uint8_t)(v); } while (0)
    b[0] = 0x80; b[1] = 200; b[2] = 0; b[3] = 6;
    P32(4, ssrc); P32(8, ntp_s); P32(12, ntp_f); P32(16, ts);
    P32(20, packets); P32(24, octets);
    b[28] = 0x81; b[29] = 202; b[30] = 0; b[31] = 4;
    P32(32, ssrc);
    b[36] = 1; b[37] = 7; memcpy(b + 38, "cctv-sd", 7); b[45] = 0; b[46] = 0; b[47] = 0;
#undef P32
    if (is_tcp) {
        uint8_t h[4] = { '$', (uint8_t)ch_rtcp, 0, 48 };
        if (q_free(c) >= 52 + Q_HEADROOM / 4) {
            q_put(c, h, 4);
            q_put(c, b, 48);
        }
    } else if (udp_rtcp >= 0 && dst_rtcp) {
        sendto(udp_rtcp, b, 48, MSG_DONTWAIT, (const struct sockaddr *)dst_rtcp, sizeof *dst_rtcp);
    }
}

static void send_rtcp_sr(struct conn *c, struct sess *s, uint64_t now)
{
    uint32_t ts = s->last_ts + (uint32_t)((vf_mono_us() - s->last_mono_us) * 9u / 100u);
    send_rtcp_sr_ex(c, s->tcp, s->ch_rtcp, s->udp_rtcp, &s->dst_rtcp,
                    s->rtp.ssrc, ts, s->rtp.packets, (uint32_t)s->rtp.octets);
    s->sr_ms = now;
}

static void send_audio_rtcp_sr(struct conn *c, struct sess *s, uint64_t now)
{
    uint32_t ts = s->a_last_ts + (uint32_t)((vf_mono_us() - s->a_last_mono_us) * 8u / 1000u);
    send_rtcp_sr_ex(c, s->a_tcp, s->a_ch_rtcp, s->a_udp_rtcp, &s->a_dst_rtcp,
                    s->a_ssrc, ts, s->a_packets, s->a_octets);
    s->a_sr_ms = now;
}

/* ------------------------------------------------------------------ responses */
static void reply(struct conn *c, int code, const char *reason, int cseq, const char *extra, const char *body)
{
    char b[4096];
    char date[64];
    time_t t = time(NULL);
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(date, sizeof date, "%a, %d %b %Y %H:%M:%S GMT", &tm);
    int n = snprintf(b, sizeof b, "RTSP/1.0 %d %s\r\nCSeq: %d\r\nDate: %s\r\nServer: vf-rtspd/" VERSION "\r\n%s",
                     code, reason, cseq, date, extra ? extra : "");
    if (body)
        n += snprintf(b + n, sizeof b - (size_t)n, "Content-Length: %zu\r\n\r\n%s", strlen(body), body);
    else
        n += snprintf(b + n, sizeof b - (size_t)n, "\r\n");
    if (n >= (int)sizeof b || q_put(c, b, (uint32_t)n) != 0)
        c->closing = 1;
}

static const char *hdr_get(const char *req, const char *name, char *out, size_t n)
{
    size_t nl = strlen(name);
    const char *p = strstr(req, "\r\n");
    while (p && p[2] && !(p[2] == '\r' && p[3] == '\n')) {
        p += 2;
        if (!strncasecmp(p, name, nl) && p[nl] == ':') {
            const char *v = p + nl + 1;
            while (*v == ' ' || *v == '\t') v++;
            const char *e = strstr(v, "\r\n");
            size_t l = e ? (size_t)(e - v) : strlen(v);
            if (l >= n) l = n - 1;
            memcpy(out, v, l);
            out[l] = 0;
            return out;
        }
        p = strstr(p, "\r\n");
    }
    return NULL;
}

static int stream_of(const char *url) { return strstr(url, "HD") || strstr(url, "hd") ? ST_MAIN : ST_VIEW; }

static int track_of(const char *url)
{
    if (strstr(url, "track2")) return TRK_BACK;
    if (strstr(url, "track1")) return TRK_AUDIO;
    return TRK_VIDEO;
}

static int check_auth(struct conn *c, const char *req, const char *method, int cseq, uint64_t now)
{
    if (c->authed)
        return 1;
    if (S.cred.mode == CRED_REFUSE) {
        reply(c, 503, "Service Unavailable", cseq, NULL, NULL);
        return 0;
    }
    if (S.cred.mode == CRED_OPEN)
        return 1;
    uint32_t ip = c->peer.sin_addr.s_addr;
    if (ip_blocked(ip, now)) {
        reply(c, 403, "Forbidden", cseq, NULL, NULL);
        return 0;
    }
    char authz[1024];
    if (hdr_get(req, "Authorization", authz, sizeof authz)) {
        int r = auth_digest_check(authz, method, S.cred.user, S.cred.pass, REALM, c->nonce);
        if (r == 1) {
            c->authed = 1;
            return 1;
        }
        ip_failed(ip, now);
    }
    char ch[256];
    snprintf(ch, sizeof ch, "WWW-Authenticate: Digest realm=\"" REALM "\", nonce=\"%s\"\r\n", c->nonce);
    reply(c, 401, "Unauthorized", cseq, ch, NULL);
    return 0;
}

static int udp_pair_alloc(int *rtp_fd, int *rtcp_fd, uint16_t *sport)
{
    for (int p = UDP_BASE; p < UDP_BASE + 2 * 64; p += 2) {
        int a = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        int b = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
        struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_ANY) };
        sa.sin_port = htons((uint16_t)p);
        int ok = a >= 0 && b >= 0 && bind(a, (struct sockaddr *)&sa, sizeof sa) == 0;
        sa.sin_port = htons((uint16_t)(p + 1));
        ok = ok && bind(b, (struct sockaddr *)&sa, sizeof sa) == 0;
        if (ok) {
            int sz = 512 * 1024;
            setsockopt(a, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
            *rtp_fd = a;
            *rtcp_fd = b;
            *sport = (uint16_t)p;
            return 0;
        }
        if (a >= 0) close(a);
        if (b >= 0) close(b);
    }
    return -1;
}

static void handle_request(struct conn *c, char *req, uint64_t now)
{
    char method[16] = "", url[256] = "", ver[16] = "", v[512];
    if (sscanf(req, "%15s %255s %15s", method, url, ver) != 3 || strncmp(ver, "RTSP/1.", 7)) {
        reply(c, 400, "Bad Request", 0, NULL, NULL);
        c->closing = 1;
        return;
    }
    int cseq = hdr_get(req, "CSeq", v, sizeof v) ? atoi(v) : 0;
    c->rx_ms = now;
    struct sess *s = &c->s;
    if (s->used && hdr_get(req, "Session", v, sizeof v) && !strncmp(v, s->id, 16))
        s->alive_ms = now;
    if (S.verbose)
        logf_("%s:%u %s %s", inet_ntoa(c->peer.sin_addr), ntohs(c->peer.sin_port), method, url);

    int want_bc = 0;
    if (hdr_get(req, "Require", v, sizeof v)) {
        if (strstr(v, ONVIF_BC_TAG)) {
            want_bc = 1;
        } else {
            char ex[300];
            snprintf(ex, sizeof ex, "Unsupported: %.200s\r\n", v);
            reply(c, 551, "Option not supported", cseq, ex, NULL);
            return;
        }
    }
    if (!strcmp(method, "OPTIONS")) {
        reply(c, 200, "OK", cseq, "Public: OPTIONS, DESCRIBE, SETUP, PLAY, PAUSE, TEARDOWN, GET_PARAMETER, SET_PARAMETER\r\n", NULL);
        return;
    }
    if (!strcmp(method, "GET_PARAMETER") || !strcmp(method, "SET_PARAMETER")) {
        reply(c, 200, "OK", cseq, NULL, NULL);
        return;
    }
    if (!strcmp(method, "TEARDOWN")) {
        sess_end(s);
        reply(c, 200, "OK", cseq, NULL, NULL);
        return;
    }
    if (!check_auth(c, req, method, cseq, now))
        return;

    if (!strcmp(method, "DESCRIBE")) {
        int st = stream_of(url);
        char p[128];
        struct vf_ring_r r;
        struct vf_ring_desc d;
        memset(&d, 0, sizeof d);
        vf_ring_path(p, sizeof p, st == ST_MAIN ? VF_RING_MAIN : VF_RING_VIEW);
        if (vf_ring_open(&r, p) != 0) {
            reply(c, 503, "Service Unavailable", cseq, NULL, NULL);
            return;
        }
        if (vf_ring_get_desc(&r, &d) != 0)
            memset(&d, 0, sizeof d);
        vf_ring_close_r(&r);
        char sdp[2560], ip[32], ex[400];
        struct sockaddr_in la;
        socklen_t ll = sizeof la;
        getsockname(c->fd, (struct sockaddr *)&la, &ll);
        snprintf(ip, sizeof ip, "%s", inet_ntoa(la.sin_addr));
        int sn = rtp_h264_sdp(sdp, sizeof sdp, rnd32(), ip, d.sps_len ? d.sps : NULL, d.sps_len,
                              d.pps_len ? d.pps : NULL, d.pps_len, d.width, d.height,
                              d.fps_den ? d.fps_num / d.fps_den : 15);
        if (sn < 0) {
            reply(c, 500, "Internal Server Error", cseq, NULL, NULL);
            return;
        }
        if (mic_ring_available()) {
            int an = snprintf(sdp + sn, sizeof sdp - (size_t)sn,
                              "m=audio 0 RTP/AVP 0\r\n"
                              "a=rtpmap:0 PCMU/8000\r\n"
                              "a=ptime:20\r\n"
                              "a=control:track1\r\n");
            if (an > 0 && sn + an < (int)sizeof sdp) sn += an;
        }
        if (want_bc) {
            int bn = snprintf(sdp + sn, sizeof sdp - (size_t)sn,
                              "m=audio 0 RTP/AVP 0\r\n"
                              "a=rtpmap:0 PCMU/8000\r\n"
                              "a=sendonly\r\n"
                              "a=control:track2\r\n");
            if (bn > 0 && sn + bn < (int)sizeof sdp) sn += bn;
        }
        size_t ul = strlen(url);
        snprintf(ex, sizeof ex, "Content-Base: %s%s\r\nContent-Type: application/sdp\r\n", url,
                 ul && url[ul - 1] == '/' ? "" : "/");
        c->described = 1;
        c->desc_stream = st;
        reply(c, 200, "OK", cseq, ex, sdp);
        return;
    }

    if (!strcmp(method, "SETUP")) {
        char tr[256];
        if (!hdr_get(req, "Transport", tr, sizeof tr)) {
            reply(c, 400, "Bad Request", cseq, NULL, NULL);
            return;
        }
        int trk = track_of(url);
        int creating = !s->used;
        if (creating) {
            if (playing_count() >= S.max_play) {
                reply(c, 453, "Not Enough Bandwidth", cseq, NULL, NULL);
                return;
            }
            memset(s, 0, sizeof *s);
            sess_reset_fds(s);
            int st = stream_of(url);
            if (st == ST_VIEW && c->described && !strstr(url, "/live/"))
                st = c->desc_stream;
            s->stream = st;
            uint32_t r1 = rnd32(), r2 = rnd32();
            snprintf(s->id, sizeof s->id, "%08x%08x", r1, r2);
            s->used = 1;
            s->state = S_READY;
            s->alive_ms = now;
            S.sessions_total++;
        } else {
            if ((trk == TRK_VIDEO && s->has_v) || (trk == TRK_AUDIO && s->has_a) || (trk == TRK_BACK && s->has_b)) {
                reply(c, 459, "Aggregate Operation Not Allowed", cseq, NULL, NULL);
                return;
            }
        }

        char ex[400];
        const char *il = strstr(tr, "interleaved=");
        int is_tcp = (strstr(tr, "RTP/AVP/TCP") != NULL || il != NULL);

        if (trk == TRK_BACK) {
            if (!is_tcp) {
                reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                if (creating) sess_end(s);
                return;
            }
            int a = 4, b = 5;
            if (il) sscanf(il + 12, "%d-%d", &a, &b);
            if (a < 0 || a > 254 || b < 0 || b > 255) {
                reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                if (creating) sess_end(s);
                return;
            }
            s->has_b = 1;
            s->b_tcp = 1;
            s->b_ch_rtp = a;
            s->b_ch_rtcp = b;
            s->talker_id = rnd32();
            s->talk_seq = 0;
            snprintf(ex, sizeof ex, "Transport: RTP/AVP/TCP;unicast;interleaved=%d-%d\r\n", a, b);
        } else if (trk == TRK_AUDIO) {
            if (is_tcp) {
                int a = s->has_v ? 2 : 0, b = s->has_v ? 3 : 1;
                if (il) sscanf(il + 12, "%d-%d", &a, &b);
                if (a < 0 || a > 254 || b < 0 || b > 255) {
                    reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                s->a_tcp = 1;
                s->a_ch_rtp = a;
                s->a_ch_rtcp = b;
                snprintf(ex, sizeof ex, "Transport: RTP/AVP/TCP;unicast;interleaved=%d-%d\r\n", a, b);
            } else {
                const char *cp = strstr(tr, "client_port=");
                int a = 0, b = 0;
                if (!S.udp_ok || !cp || sscanf(cp + 12, "%d-%d", &a, &b) < 1 || a <= 0 || a > 65534) {
                    reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                if (b <= 0) b = a + 1;
                if (udp_pair_alloc(&s->a_udp_rtp, &s->a_udp_rtcp, &s->a_sport) != 0) {
                    reply(c, 453, "Not Enough Bandwidth", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                s->a_tcp = 0;
                s->a_dst_rtp = c->peer;
                s->a_dst_rtp.sin_port = htons((uint16_t)a);
                s->a_dst_rtcp = c->peer;
                s->a_dst_rtcp.sin_port = htons((uint16_t)b);
                snprintf(ex, sizeof ex, "Transport: RTP/AVP;unicast;client_port=%d-%d;server_port=%u-%u\r\n",
                         a, b, s->a_sport, s->a_sport + 1);
            }
            s->has_a = 1;
            s->a_ssrc = rnd32();
            s->a_seq = (uint16_t)rnd32();
            s->a_ts_offset = rnd32();
        } else {
            if (is_tcp) {
                int a = 0, b = 1;
                if (il) sscanf(il + 12, "%d-%d", &a, &b);
                if (a < 0 || a > 254 || b < 0 || b > 255) {
                    reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                s->tcp = 1;
                s->ch_rtp = a;
                s->ch_rtcp = b;
                snprintf(ex, sizeof ex, "Transport: RTP/AVP/TCP;unicast;interleaved=%d-%d\r\n", a, b);
            } else {
                const char *cp = strstr(tr, "client_port=");
                int a = 0, b = 0;
                if (!S.udp_ok || !cp || sscanf(cp + 12, "%d-%d", &a, &b) < 1 || a <= 0 || a > 65534) {
                    reply(c, 461, "Unsupported Transport", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                if (b <= 0) b = a + 1;
                if (udp_pair_alloc(&s->udp_rtp, &s->udp_rtcp, &s->sport) != 0) {
                    reply(c, 453, "Not Enough Bandwidth", cseq, NULL, NULL);
                    if (creating) sess_end(s);
                    return;
                }
                s->tcp = 0;
                s->dst_rtp = c->peer;
                s->dst_rtp.sin_port = htons((uint16_t)a);
                s->dst_rtcp = c->peer;
                s->dst_rtcp.sin_port = htons((uint16_t)b);
                snprintf(ex, sizeof ex, "Transport: RTP/AVP;unicast;client_port=%d-%d;server_port=%u-%u\r\n",
                         a, b, s->sport, s->sport + 1);
            }
            s->has_v = 1;
            s->rtp.ssrc = rnd32();
            s->rtp.seq = (uint16_t)rnd32();
            s->rtp.ts_offset = rnd32();
        }

        s->alive_ms = now;
        size_t l = strlen(ex);
        snprintf(ex + l, sizeof ex - l, "Session: %s;timeout=60\r\n", s->id);
        reply(c, 200, "OK", cseq, ex, NULL);
        return;
    }

    if (!strcmp(method, "PLAY")) {
        if (!s->used || !hdr_get(req, "Session", v, sizeof v) || strncmp(v, s->id, 16)) {
            reply(c, 454, "Session Not Found", cseq, NULL, NULL);
            return;
        }
        if (s->state == S_PLAYING) {
            char ex[64];
            snprintf(ex, sizeof ex, "Session: %s\r\n", s->id);
            reply(c, 200, "OK", cseq, ex, NULL);
            return;
        }
        if (s->has_a && !s->a_ring_open) {
            if (audio_ring_open_for(s) != 0 && !s->has_v) {
                reply(c, 503, "Service Unavailable", cseq, NULL, NULL);
                return;
            }
        }
        if (s->has_b && s->talk_fd < 0) {
            s->talk_fd = vf_talk_open();
        }
        if (!s->has_v) {
            /* Audio-only (mediad /ws/audio) or talkback-only (mediad /ws/talk): start immediately */
            if (s->has_a && s->a_ring_open) vf_ring_seek(&s->ar, VF_SEEK_NEXT);
            char ex[256];
            snprintf(ex, sizeof ex, "Session: %s\r\nRange: npt=now-\r\n", s->id);
            reply(c, 200, "OK", cseq, ex, NULL);
            s->state = S_PLAYING;
            s->a_sr_ms = now - 4000;
            return;
        }
        if (!s->ring_open && ring_open_for(s) != 0) {
            reply(c, 503, "Service Unavailable", cseq, NULL, NULL);
            return;
        }
        if (stream_queues(c, s) != 0) {
            logf_("%s: no memory for the stream queue", inet_ntoa(c->peer.sin_addr));
            reply(c, 453, "Not Enough Bandwidth", cseq, NULL, NULL);
            return;
        }
        vf_ring_seek(&s->r, VF_SEEK_NEXT);
        if (s->has_a && s->a_ring_open) vf_ring_seek(&s->ar, VF_SEEK_NEXT);
        s->wait_key = 1;
        s->state = S_PENDING;
        s->play_ms = now;
        s->pend_cseq = cseq;
        snprintf(s->pend_url, sizeof s->pend_url, "%.199s", url);
        return;
    }

    if (!strcmp(method, "PAUSE")) {
        if (s->used)
            s->state = S_READY;
        reply(c, 200, "OK", cseq, NULL, NULL);
        return;
    }
    reply(c, 501, "Not Implemented", cseq, NULL, NULL);
}

static void play_reply(struct conn *c, struct sess *s, int exact, uint32_t rtptime)
{
    char ex[768], base[220];
    snprintf(base, sizeof base, "%s", s->pend_url);
    size_t l = strlen(base);
    if (l && base[l - 1] == '/')
        base[--l] = 0;
    if (exact) {
        if (s->has_a)
            snprintf(ex, sizeof ex,
                     "Session: %s\r\nRange: npt=now-\r\n"
                     "RTP-Info: url=%s/track0;seq=%u;rtptime=%u,url=%s/track1;seq=%u;rtptime=%u\r\n",
                     s->id, base, s->rtp.seq, rtptime, base, s->a_seq, s->a_ts_offset);
        else
            snprintf(ex, sizeof ex, "Session: %s\r\nRange: npt=now-\r\nRTP-Info: url=%s/track0;seq=%u;rtptime=%u\r\n",
                     s->id, base, s->rtp.seq, rtptime);
    } else {
        snprintf(ex, sizeof ex, "Session: %s\r\nRange: npt=now-\r\n", s->id);
    }
    reply(c, 200, "OK", s->pend_cseq, ex, NULL);
    s->state = S_PLAYING;
    s->sr_ms = now_ms() - 4000;
    s->a_sr_ms = now_ms() - 4000;
}

static int pump_audio(struct conn *c, struct sess *s, uint64_t now)
{
    if (!s->has_a || s->state != S_PLAYING)
        return 0;
    if (!s->a_ring_open) {
        if (audio_ring_open_for(s) != 0)
            return 0;
    }
    int sent = 0;
    uint8_t abuf[VF_RING_MIC_MAXF];
    for (int n = 0; n < 8; n++) {
        struct vf_frame f;
        int k = vf_ring_read(&s->ar, &f, abuf, sizeof abuf);
        if (k == 0)
            break;
        if (k == VF_RING_E_GONE) {
            vf_ring_close_r(&s->ar);
            s->a_ring_open = 0;
            break;
        }
        if (k <= 0 || k > 1200)
            continue;
        uint32_t ts = (uint32_t)f.pts + s->a_ts_offset;
        uint16_t seq = s->a_seq++;
        uint8_t rtp[12 + 1200];
        rtp[0] = 0x80;
        rtp[1] = 0x00; /* PT = 0 (G.711 PCMU / 8000 Hz) */
        rtp[2] = (uint8_t)(seq >> 8);
        rtp[3] = (uint8_t)seq;
        rtp[4] = (uint8_t)(ts >> 24);
        rtp[5] = (uint8_t)(ts >> 16);
        rtp[6] = (uint8_t)(ts >> 8);
        rtp[7] = (uint8_t)ts;
        rtp[8] = (uint8_t)(s->a_ssrc >> 24);
        rtp[9] = (uint8_t)(s->a_ssrc >> 16);
        rtp[10] = (uint8_t)(s->a_ssrc >> 8);
        rtp[11] = (uint8_t)s->a_ssrc;
        memcpy(rtp + 12, abuf, (size_t)k);
        uint32_t rlen = 12u + (uint32_t)k;
        if (s->a_tcp) {
            q_flush(c);
            if (q_free(c) >= 4u + rlen + Q_HEADROOM / 4u) {
                uint8_t h[4] = { '$', (uint8_t)s->a_ch_rtp, (uint8_t)(rlen >> 8), (uint8_t)rlen };
                q_put(c, h, 4);
                q_put(c, rtp, rlen);
            }
        } else if (s->a_udp_rtp >= 0) {
            (void)sendto(s->a_udp_rtp, rtp, rlen, MSG_DONTWAIT,
                         (struct sockaddr *)&s->a_dst_rtp, sizeof s->a_dst_rtp);
        }
        s->a_packets++;
        s->a_octets += (uint32_t)k;
        s->a_frames++;
        s->a_last_ts = ts;
        s->a_last_mono_us = f.mono_us;
        sent = 1;
    }
    if (s->a_packets > 0 && now - s->a_sr_ms >= 5000)
        send_audio_rtcp_sr(c, s, now);
    return sent;
}

static int pump(struct conn *c, struct sess *s, uint64_t now)
{
    int sent = 0;
    if (s->has_v) {
        if (!s->ring_open) {
            if (ring_open_for(s) != 0)
                return pump_audio(c, s, now);
        }
        for (int n = 0; n < 8; n++) {
            struct vf_frame f;
            int k = vf_ring_read(&s->r, &f, aubuf, sizeof aubuf);
            if (k == 0)
                break;
            if (k == VF_RING_E_GONE) {
                vf_ring_close_r(&s->r);
                s->ring_open = 0;
                s->wait_key = 1;
                break;
            }
            if (k == VF_RING_E_OVERRUN) {
                s->drops += f.lost;
                s->wait_key = 1;
                continue;
            }
            if (k < 0)
                continue;
            if (s->wait_key && !(f.flags & VF_FF_KEY)) {
                s->drops++;
                continue;
            }
            uint32_t ts = (uint32_t)f.pts + s->rtp.ts_offset;
            int npk;
            uint32_t bound = rtp_h264_bound((uint32_t)k, &npk);
            struct bq *q = s->tcp ? &c->q : &s->uq;
            if (s->tcp)
                q_flush(c);
            else
                udp_flush(s);
            if (s->state == S_PLAYING && q->len > s->lag) {
                s->drops++;
                s->lag_drops++;
                S.lag_drops_total++;
                s->wait_key = 1;
                continue;
            }
            if ((uint32_t)npk * 4u + bound + Q_HEADROOM > bq_free(q)) {
                s->drops++;
                s->wait_key = 1;
                continue;
            }
            if (s->state == S_PENDING)
                play_reply(c, s, 1, ts);
            if (s->state != S_PLAYING)
                break;
            int np = rtp_h264_au(&s->rtp, aubuf, (uint32_t)k, ts, pktbuf, sizeof pktbuf,
                                 pkts, (int)(sizeof pkts / sizeof pkts[0]));
            if (np <= 0) {
                s->drops++;
                continue;
            }
            s->wait_key = 0;
            for (int i = 0; i < np; i++) {
                if (s->tcp) {
                    uint8_t h[4] = { '$', (uint8_t)s->ch_rtp, (uint8_t)(pkts[i].len >> 8), (uint8_t)pkts[i].len };
                    q_put(c, h, 4);
                    q_put(c, pktbuf + pkts[i].off, pkts[i].len);
                } else {
                    uint8_t h[2] = { (uint8_t)(pkts[i].len >> 8), (uint8_t)pkts[i].len };
                    bq_put(&s->uq, h, 2);
                    bq_put(&s->uq, pktbuf + pkts[i].off, pkts[i].len);
                }
            }
            if (!s->tcp)
                udp_flush(s);
            s->frames++;
            s->bytes += (uint64_t)k;
            s->last_ts = ts;
            s->last_mono_us = f.mono_us;
            sent = 1;
        }
        if (s->state == S_PENDING && now - s->play_ms > PLAY_WAIT_MS)
            play_reply(c, s, 0, 0);
        if (s->state == S_PLAYING && now - s->sr_ms >= 5000)
            send_rtcp_sr(c, s, now);
    }
    if (pump_audio(c, s, now))
        sent = 1;
    return sent;
}

/* ------------------------------------------------------------------ input */
static void handle_backchannel_rtp(struct sess *s, const uint8_t *pkt, size_t len)
{
    if (len < 12 || (pkt[0] >> 6) != 2 || s->talk_fd < 0)
        return;
    size_t off = 12u + (size_t)(pkt[0] & 0x0fu) * 4u;
    if (pkt[0] & 0x10u) {
        if (off + 4u > len) return;
        size_t ext_words = ((size_t)pkt[off + 2] << 8) | pkt[off + 3];
        off += 4u + ext_words * 4u;
    }
    size_t end = len;
    if ((pkt[0] & 0x20u) && end > off) {
        size_t pad = pkt[end - 1];
        if (pad < end - off) end -= pad;
    }
    if (off >= end) return;
    size_t plen = end - off;
    if (plen > VF_TALK_MAX_PAYLOAD) plen = VF_TALK_MAX_PAYLOAD;
    uint8_t pt = pkt[1] & 0x7fu;
    uint8_t codec = (pt == 8u) ? VF_KIND_PCMA : VF_KIND_PCMU;
    struct vf_talk_hdr th = {
        .magic   = VF_TALK_MAGIC,
        .version = VF_TALK_VERSION,
        .codec   = codec,
        .flags   = s->talk_sent ? 0u : VF_TALK_F_START,
        .source  = VF_TALK_SRC_RTSP,
        .talker  = s->talker_id,
        .seq     = ++s->talk_seq,
        .len     = (uint16_t)plen
    };
    if (vf_talk_send(s->talk_fd, &th, pkt + off) == 0)
        s->talk_sent = 1;
}

static void conn_input(struct conn *c, uint64_t now)
{
    ssize_t r = recv(c->fd, c->in + c->in_len, IN_MAX - c->in_len, MSG_DONTWAIT);
    if (r <= 0) {
        if (r == 0 || (errno != EAGAIN && errno != EINTR))
            c->closing = 1;
        return;
    }
    c->in_len += (size_t)r;
    c->in[c->in_len] = 0;
    for (;;) {
        if (!c->in_len)
            break;
        if (c->in[0] == '$') {
            if (c->in_len < 4)
                break;
            size_t plen = ((size_t)(uint8_t)c->in[2] << 8) | (uint8_t)c->in[3];
            size_t l = 4u + plen;
            if (l > IN_MAX) {
                c->closing = 1;
                break;
            }
            if (c->in_len < l)
                break;
            uint8_t ch = (uint8_t)c->in[1];
            if (c->s.used) {
                if ((c->s.has_v && ch == c->s.ch_rtcp) ||
                    (c->s.has_a && ch == c->s.a_ch_rtcp) ||
                    (c->s.has_b && (ch == c->s.b_ch_rtcp || ch == c->s.b_ch_rtp)))
                    c->s.alive_ms = now;
                if (c->s.has_b && c->s.state == S_PLAYING && ch == c->s.b_ch_rtp)
                    handle_backchannel_rtp(&c->s, (const uint8_t *)c->in + 4, plen);
            }
            memmove(c->in, c->in + l, c->in_len - l);
            c->in_len -= l;
            continue;
        }
        char *e = strstr(c->in, "\r\n\r\n");
        if (!e) {
            if (c->in_len >= IN_MAX)
                c->closing = 1;
            break;
        }
        size_t hl = (size_t)(e - c->in) + 4, body = 0;
        char v[32];
        e[2] = 0;
        if (hdr_get(c->in, "Content-Length", v, sizeof v))
            body = (size_t)atol(v);
        if (body > 4096) {
            c->closing = 1;
            break;
        }
        if (c->in_len < hl + body) {
            e[2] = '\r';
            break;
        }
        handle_request(c, c->in, now);
        memmove(c->in, c->in + hl + body, c->in_len - hl - body);
        c->in_len -= hl + body;
        c->in[c->in_len] = 0;
    }
}

/* ------------------------------------------------------------------ status */
static void write_status(const char *state)
{
    char b[VF_STATUS_MAX];
    int n = vf_status_begin(b, sizeof b, VF_D_RTSPD, VERSION, vf_gen_env(), state, "", S.start_ms);
    if (n < 0)
        return;
    int m = snprintf(b + n, sizeof b - (size_t)n,
                     ",\"port\":%d,\"auth\":\"%s\",\"audio\":true,\"backchannel\":true,"
                     "\"sessions_total\":%u,\"auth_failures\":%u,\"refused_per_ip\":%u,"
                     "\"evicted\":%u,\"lag_drops\":%u,\"clients\":[",
                     S.port, S.cred.mode == CRED_DIGEST ? "digest" : S.cred.mode == CRED_OPEN ? "open" : "refused",
                     S.sessions_total, S.auth_fail_total, S.refused_total, S.evicted_total, S.lag_drops_total);
    n += m;
    int first = 1;
    for (int i = 0; i < MAX_CONN && n < (int)sizeof b - 300; i++) {
        struct conn *c = &S.c[i];
        if (!c->used)
            continue;
        struct sess *s = &c->s;
        m = snprintf(b + n, sizeof b - (size_t)n,
                     "%s{\"peer\":\"%s:%u\",\"authed\":%d,\"stream\":\"%s\",\"audio\":%d,\"back\":%d,"
                     "\"state\":%d,\"frames\":%u,\"aframes\":%u,\"bytes\":%llu,\"drops\":%u,\"queue\":%u}",
                     first ? "" : ",", inet_ntoa(c->peer.sin_addr), ntohs(c->peer.sin_port), c->authed,
                     s->used ? (s->has_v ? (s->stream == ST_MAIN ? "main" : "view") : (s->has_a ? "audio" : "talk")) : "-",
                     s->has_a, s->has_b, s->used ? s->state : -1, s->frames, s->a_frames,
                     (unsigned long long)s->bytes, s->drops, s->used && !s->tcp ? s->uq.len : c->q.len);
        n += m;
        first = 0;
    }
    if (n >= (int)sizeof b - 4)
        return;
    n += snprintf(b + n, sizeof b - (size_t)n, "]}");
    vf_status_write(VF_D_RTSPD, b, (size_t)n);
}

static void on_signal(int sig) { (void)sig; S.stop = 1; }

int main(int argc, char **argv)
{
    memset(&S, 0, sizeof S);
    S.port = 554;
    S.max_play = 8;
    S.udp_ok = 1;
    S.camconf = "/mnt/persist/cctv/camera.conf";
    vf_path(S.authfile, sizeof S.authfile, NULL, VF_RTSP_AUTH_NAME);
    int c;
    while ((c = getopt(argc, argv, "p:m:c:a:AUvV")) != -1) {
        switch (c) {
        case 'p': S.port = atoi(optarg); break;
        case 'm': S.max_play = atoi(optarg); break;
        case 'c': S.camconf = optarg; break;
        case 'a': snprintf(S.authfile, sizeof S.authfile, "%s", optarg); break;
        case 'A': S.require_auth = 1; break;
        case 'U': S.udp_ok = 0; break;
        case 'v': S.verbose = 1; break;
        case 'V': printf("vf-rtspd %s\n", VERSION); return 0;
        default:
            fprintf(stderr, "usage: vf-rtspd [-p port] [-m max sessions] [-c camera.conf] [-a auth file] [-A] [-U] [-v]\n");
            return VF_EXIT_USAGE;
        }
    }
    if (S.port <= 0 || S.port > 65535 || S.max_play < 1 || S.max_play > MAX_CONN - 1)
        return VF_EXIT_USAGE;
    for (int i = 0; i < MAX_CONN; i++)
        sess_reset_fds(&S.c[i].s);
    int lk = vf_lock_instance(VF_D_RTSPD);
    if (lk < 0) {
        logf_("another vf-rtspd runs");
        return VF_EXIT_CONFLICT;
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);
    signal(SIGPIPE, SIG_IGN);
    S.start_ms = now_ms();
    S.lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    int one = 1;
    setsockopt(S.lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in la = { .sin_family = AF_INET, .sin_port = htons((uint16_t)S.port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (S.lfd < 0 || bind(S.lfd, (struct sockaddr *)&la, sizeof la) != 0 || listen(S.lfd, 8) != 0) {
        logf_("listen on :%d: %s", S.port, strerror(errno));
        return VF_EXIT_ERROR;
    }
    creds_load();
    logf_("listening on :%d (view: /live/profile.0, main: /live/HD, audio: track1 PCMU, backchannel: track2)", S.port);
    uint64_t t_house = 0, t_status = 0;
    while (!S.stop) {
        struct pollfd pf[1 + 3 * MAX_CONN];
        int who[1 + 3 * MAX_CONN], n = 0, active = 0;
        pf[n].fd = S.lfd;
        pf[n].events = POLLIN;
        who[n++] = -1;
        for (int i = 0; i < MAX_CONN; i++) {
            struct conn *cn = &S.c[i];
            if (!cn->used)
                continue;
            pf[n].fd = cn->fd;
            pf[n].events = (short)(POLLIN | (cn->q.len ? POLLOUT : 0));
            who[n++] = i;
            if (cn->s.used && cn->s.udp_rtcp >= 0) {
                pf[n].fd = cn->s.udp_rtcp;
                pf[n].events = POLLIN;
                who[n++] = 1000 + i;
            }
            if (cn->s.used && cn->s.a_udp_rtcp >= 0) {
                pf[n].fd = cn->s.a_udp_rtcp;
                pf[n].events = POLLIN;
                who[n++] = 2000 + i;
            }
            if (cn->s.used && (cn->s.state == S_PLAYING || cn->s.state == S_PENDING))
                active = 1;
        }
        int r = poll(pf, (nfds_t)n, active ? 10 : 500);
        uint64_t now = now_ms();
        if (r < 0 && errno != EINTR)
            break;
        for (int k = 0; r > 0 && k < n; k++) {
            if (!pf[k].revents)
                continue;
            if (who[k] == -1) {
                struct sockaddr_in pa;
                socklen_t pl = sizeof pa;
                int fd = accept4(S.lfd, (struct sockaddr *)&pa, &pl, SOCK_CLOEXEC | SOCK_NONBLOCK);
                if (fd < 0)
                    continue;
                int slot = -1, idle = -1, same = 0;
                for (int i = 0; i < MAX_CONN; i++) {
                    struct conn *o = &S.c[i];
                    if (!o->used) {
                        if (slot < 0) slot = i;
                        continue;
                    }
                    if (o->peer.sin_addr.s_addr == pa.sin_addr.s_addr)
                        same++;
                    if (!o->s.used && (idle < 0 || o->created_ms < S.c[idle].created_ms))
                        idle = i;
                }
                if (same >= MAX_PER_IP) {
                    if (++S.refused_total <= 5 || S.refused_total % 100 == 0)
                        logf_("%s: %d connections already: refused", inet_ntoa(pa.sin_addr), same);
                    close(fd);
                    continue;
                }
                if (slot < 0 && idle >= 0) {
                    conn_close(&S.c[idle]);
                    slot = idle;
                }
                if (slot < 0) {
                    close(fd);
                    continue;
                }
                struct conn *cn = &S.c[slot];
                memset(cn, 0, sizeof *cn);
                sess_reset_fds(&cn->s);
                if (bq_resize(&cn->q, Q_CTRL) != 0) {
                    close(fd);
                    continue;
                }
                cn->used = 1;
                cn->fd = fd;
                cn->peer = pa;
                cn->created_ms = cn->rx_ms = cn->tx_ms = now;
                auth_make_nonce(cn->nonce);
                setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
                int sz = 256 * 1024;
                setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sz, sizeof sz);
                continue;
            }
            if (who[k] >= 2000) {
                struct conn *cn = &S.c[who[k] - 2000];
                if (!cn->used || !cn->s.used || cn->s.a_udp_rtcp != pf[k].fd)
                    continue;
                uint8_t tmp[1500];
                while (recv(pf[k].fd, tmp, sizeof tmp, MSG_DONTWAIT) > 0)
                    cn->s.alive_ms = now;
                continue;
            }
            if (who[k] >= 1000) {
                struct conn *cn = &S.c[who[k] - 1000];
                if (!cn->used || !cn->s.used || cn->s.udp_rtcp != pf[k].fd)
                    continue;
                uint8_t tmp[1500];
                while (recv(pf[k].fd, tmp, sizeof tmp, MSG_DONTWAIT) > 0)
                    cn->s.alive_ms = now;
                continue;
            }
            struct conn *cn = &S.c[who[k]];
            if (!cn->used || cn->fd != pf[k].fd)
                continue;
            if (pf[k].revents & (POLLERR | POLLHUP | POLLNVAL))
                cn->closing = 1;
            if (pf[k].revents & POLLIN)
                conn_input(cn, now);
            if (pf[k].revents & POLLOUT)
                q_flush(cn);
        }
        for (int i = 0; i < MAX_CONN; i++) {
            struct conn *cn = &S.c[i];
            if (!cn->used)
                continue;
            if (cn->s.used && (cn->s.state == S_PLAYING || cn->s.state == S_PENDING))
                pump(cn, &cn->s, now);
            if (cn->s.used && cn->s.has_v && !cn->s.tcp)
                udp_flush(&cn->s);
            if (cn->q.len)
                q_flush(cn);
            if (cn->closing)
                conn_close(cn);
        }
        if (now - t_house >= 1000) {
            t_house = now;
            if (creds_load())
                for (int i = 0; i < MAX_CONN; i++)
                    if (S.c[i].used)
                        conn_close(&S.c[i]);
            for (int i = 0; i < MAX_CONN; i++) {
                struct conn *cn = &S.c[i];
                if (!cn->used)
                    continue;
                int need_auth = S.cred.mode != CRED_OPEN && !cn->authed;
                int live = cn->s.used && (cn->s.state == S_PLAYING || cn->s.state == S_PENDING);
                int udp_only = cn->s.used && ((!cn->s.has_v || !cn->s.tcp) && (!cn->s.has_a || !cn->s.a_tcp) && !cn->s.has_b);
                if ((need_auth && now - cn->created_ms > PREAUTH_MS) ||
                    (!cn->s.used && now - cn->rx_ms > NOSESS_MS) ||
                    (cn->s.used && !live && now - cn->s.alive_ms > SESS_TIMEOUT) ||
                    (cn->s.used && udp_only && now - cn->s.alive_ms > SESS_TIMEOUT) ||
                    (cn->q.len && now - cn->tx_ms > SESS_TIMEOUT)) {
                    conn_close(cn);
                }
            }
        }
        if (now - t_status >= VF_STATUS_PERIOD_MS) {
            t_status = now;
            write_status(VF_ST_RUNNING);
        }
    }
    for (int i = 0; i < MAX_CONN; i++)
        conn_close(&S.c[i]);
    close(S.lfd);
    write_status(VF_ST_STOPPING);
    logf_("stopped");
    return 0;
}
