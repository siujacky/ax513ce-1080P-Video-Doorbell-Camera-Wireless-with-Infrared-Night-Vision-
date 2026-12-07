/* SPDX-License-Identifier: MIT */
/*
 * vf_events.h - how the media daemons tell onvifd what happens (events) and how they are
 * (status). Spec: vf_events.md.
 *
 *  EVENTS (edge triggered, push): one unix datagram per event to <rundir>/ev/onvifd.sock, which
 *  onvifd binds. A datagram is ONE line of space-separated key=value tokens:
 *      v=1 src=npu gen=3 seq=1042 mono=5123456 ev=object cls=person state=1 track=4 score=870 box=3120,2200,1400,5100
 *  The first six keys are always present, in this order. Values match [A-Za-z0-9._,:+-]{1,64}:
 *  no quoting, no escapes, a bounded parser that cannot be confused. Senders never block: if
 *  onvifd is not there or its queue is full the event is dropped and counted. Every producer
 *  ALSO keeps its current states (active objects, day/night, ...) in its status file, so an
 *  onvifd that restarts or missed a datagram recovers the level from there.
 *
 *  STATUS (level, pull): <rundir>/status/<daemon>.json, one JSON object, rewritten atomically
 *  (temporary file + rename) at least every VF_STATUS_PERIOD_MS and on every state change.
 *  onvifd reads it for health checks and /api/debug; vf-super reads "mono_ms" for hang checks.
 */
#ifndef VF_EVENTS_H
#define VF_EVENTS_H

#include "vf_common.h"
#include <stdarg.h>
#include <sys/socket.h>
#include <sys/un.h>

#define VF_EV_SOCK       "onvifd.sock"   /* <rundir>/ev/onvifd.sock */
#define VF_EV_VERSION    1
#define VF_EV_MAX        512u            /* bytes per datagram, without NUL */
#define VF_EV_MAX_TOKENS 24
#define VF_EV_VAL_MAX    64u
#define VF_EV_KEY_MAX    16u
#define VF_STATUS_MAX    8192u           /* bytes per status file */

/* ev= values (vf_events.md lists the fields of each) */
#define VF_EV_OBJECT   "object"    /* npu: cls= state=1 start / 2 update / 0 end, track= score= box= */
#define VF_EV_MOTION   "motion"    /* npu: state= level= cells= */
#define VF_EV_DAYNIGHT "daynight"  /* capture: state=day|night reason=auto|manual|start */
#define VF_EV_SOUND    "sound"     /* audio: state= cls=loud level= */
#define VF_EV_HEALTH   "health"    /* any: state=starting|running|degraded|failed|stopping reason= */
#define VF_EV_TAMPER   "tamper"    /* capture/npu (later): state= reason=covered|moved */

/* object states */
#define VF_OBJ_END    0
#define VF_OBJ_START  1
#define VF_OBJ_UPDATE 2

/* daemon states (status "state", ev=health state=) */
#define VF_ST_STARTING "starting"
#define VF_ST_RUNNING  "running"
#define VF_ST_DEGRADED "degraded"   /* running with a reduced function (e.g. npu motion-only) */
#define VF_ST_FAILED   "failed"     /* not working; reason= says why; the daemon may exit */
#define VF_ST_STOPPING "stopping"

/* ------------------------------------------------------------------ token rules */
static inline int vf_ev_key_ok(const char *k, size_t n)
{
    if (!n || n > VF_EV_KEY_MAX)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (!((k[i] >= 'a' && k[i] <= 'z') || (k[i] >= '0' && k[i] <= '9') || k[i] == '_'))
            return 0;
    return 1;
}

static inline int vf_ev_value_ok(const char *v, size_t n)
{
    if (!n || n > VF_EV_VAL_MAX)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = v[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '.' || c == '_' || c == ',' || c == ':' || c == '+' || c == '-'))
            return 0;
    }
    return 1;
}

/* ------------------------------------------------------------------ parsing (onvifd, tests) */
struct vf_ev_tok {
    const char *key;
    const char *val;
    uint8_t klen, vlen;
};

/* Split one event line (len bytes, no NUL needed; a trailing '\n' is allowed) into tokens.
 * Returns the token count, or -1 if anything is malformed: then drop the whole datagram.
 * Checks: v=1 first, then src gen seq mono ev in this order; no duplicate keys. */
static inline int vf_ev_parse(const char *line, size_t len, struct vf_ev_tok *t, int max)
{
    static const char *const fixed[] = { "v", "src", "gen", "seq", "mono", "ev" };
    if (len && line[len - 1] == '\n')
        len--;
    if (!len || len > VF_EV_MAX)
        return -1;
    int n = 0;
    size_t i = 0;
    while (i < len) {
        size_t s = i;
        while (i < len && line[i] != ' ')
            i++;
        size_t e = i;                    /* token [s, e) */
        if (i < len)
            i++;                         /* skip exactly one space */
        if (e == s || (i == len && line[len - 1] == ' '))
            return -1;                   /* empty token or trailing space */
        const char *eq = memchr(line + s, '=', e - s);
        if (!eq || n >= max)
            return -1;
        size_t kl = (size_t)(eq - (line + s)), vl = e - s - kl - 1;
        if (!vf_ev_key_ok(line + s, kl) || !vf_ev_value_ok(eq + 1, vl))
            return -1;
        for (int j = 0; j < n; j++)
            if (t[j].klen == kl && !memcmp(t[j].key, line + s, kl))
                return -1;
        if (n < 6 && (strlen(fixed[n]) != kl || memcmp(fixed[n], line + s, kl)))
            return -1;
        t[n].key = line + s;
        t[n].klen = (uint8_t)kl;
        t[n].val = eq + 1;
        t[n].vlen = (uint8_t)vl;
        n++;
    }
    if (n < 6 || t[0].vlen != 1 || t[0].val[0] != '1')
        return -1;
    return n;
}

/* Value of key k (NULL if absent); *vlen gets its length. */
static inline const char *vf_ev_get(const struct vf_ev_tok *t, int n, const char *k, size_t *vlen)
{
    size_t kl = strlen(k);
    for (int i = 0; i < n; i++)
        if (t[i].klen == kl && !memcmp(t[i].key, k, kl)) {
            if (vlen)
                *vlen = t[i].vlen;
            return t[i].val;
        }
    return NULL;
}

/* Value of key k as a decimal integer (-2^31 .. 2^31-1); 0 = ok, -1 = absent or not a number. */
static inline int vf_ev_get_int(const struct vf_ev_tok *t, int n, const char *k, long *out)
{
    size_t vl;
    const char *v = vf_ev_get(t, n, k, &vl);
    if (!v)
        return -1;
    long long x = 0;                 /* 64-bit: long is 32 bits on the camera */
    size_t i = 0;
    int neg = 0;
    if (v[0] == '-' || v[0] == '+') {
        neg = v[0] == '-';
        i = 1;
    }
    if (i == vl)
        return -1;
    for (; i < vl; i++) {
        if (v[i] < '0' || v[i] > '9' || x > 214748364LL)
            return -1;
        x = x * 10 + (v[i] - '0');
    }
    if (x > 2147483647LL + neg)
        return -1;
    *out = (long)(neg ? -x : x);
    return 0;
}

/* box=x,y,w,h in 1/10000 of the whole sensor frame: 0 = ok (all four 0..10000, x+w, y+h <= 10000) */
static inline int vf_ev_get_box(const struct vf_ev_tok *t, int n, int32_t b[4])
{
    size_t vl;
    const char *v = vf_ev_get(t, n, "box", &vl);
    if (!v)
        return -1;
    int k = 0;
    long cur = -1;
    for (size_t i = 0; i <= vl; i++) {
        if (i == vl || v[i] == ',') {
            if (cur < 0 || k >= 4)
                return -1;
            b[k++] = (int32_t)cur;
            cur = -1;
        } else if (v[i] >= '0' && v[i] <= '9') {
            cur = (cur < 0 ? 0 : cur) * 10 + (v[i] - '0');
            if (cur > 10000)
                return -1;
        } else {
            return -1;
        }
    }
    if (k != 4 || b[0] + b[2] > 10000 || b[1] + b[3] > 10000)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ sending (producers) */
struct vf_ev_writer {
    int      fd;
    uint32_t gen, seq, sent, dropped;
    char     src[16];
};

static inline int vf_ev_writer_open(struct vf_ev_writer *w, const char *src, uint32_t gen)
{
    memset(w, 0, sizeof *w);
    if (!vf_ev_value_ok(src, strlen(src)) || strlen(src) >= sizeof w->src)
        return -EINVAL;
    memcpy(w->src, src, strlen(src) + 1);
    w->gen = gen;
    w->fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    return w->fd < 0 ? -errno : 0;
}

static inline void vf_ev_writer_close(struct vf_ev_writer *w)
{
    if (w->fd >= 0)
        close(w->fd);
    w->fd = -1;
}

/* Send "v=1 src=.. gen=.. seq=.. mono=.. ev=<ev> <fields>" (fields: printf format producing
 * " key=value" tokens without a leading space, may be NULL). Returns 0, or -errno / -EINVAL
 * (malformed line: a bug in the producer; nothing is sent). seq advances on every attempt, so
 * onvifd can count lost events from gaps. */
static inline int vf_ev_emit(struct vf_ev_writer *w, const char *ev, const char *fields, ...)
{
    char line[VF_EV_MAX + 1];
    int n = snprintf(line, sizeof line, "v=1 src=%s gen=%u seq=%u mono=%llu ev=%s", w->src,
                     (unsigned)w->gen, (unsigned)++w->seq, (unsigned long long)vf_mono_ms(), ev);
    if (n < 0 || (size_t)n >= sizeof line)
        return -EINVAL;
    if (fields && *fields) {
        line[n++] = ' ';
        va_list ap;
        va_start(ap, fields);
        int m = vsnprintf(line + n, sizeof line - (size_t)n, fields, ap);
        va_end(ap);
        if (m < 0 || (size_t)(n + m) >= sizeof line)
            return -EINVAL;
        n += m;
    }
    struct vf_ev_tok t[VF_EV_MAX_TOKENS];
    if (vf_ev_parse(line, (size_t)n, t, VF_EV_MAX_TOKENS) < 0)
        return -EINVAL;
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_EV, VF_EV_SOCK) != 0)
        return -ENAMETOOLONG;
    if (sendto(w->fd, line, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL, (const struct sockaddr *)&a,
               sizeof a) < 0) {
        w->dropped++;
        return -errno;
    }
    w->sent++;
    return 0;
}

/* Receiver (onvifd): bind <rundir>/ev/onvifd.sock (stale socket file removed first). */
static inline int vf_ev_sink_open(void)
{
    if (vf_mkdirs(VF_SUB_EV, 0755) != 0)
        return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_EV, VF_EV_SOCK) != 0)
        return -1;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    unlink(a.sun_path);
    if (bind(fd, (const struct sockaddr *)&a, sizeof a) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* ------------------------------------------------------------------ status files */

/* Atomically replace <rundir>/status/<daemon>.json with json[0..len). 0 or -errno. */
static inline int vf_status_write(const char *daemon, const char *json, size_t len)
{
    char p[128], tmp[144];
    if (len > VF_STATUS_MAX || vf_mkdirs(VF_SUB_STATUS, 0755) != 0)
        return -EINVAL;
    char f[48];
    if (snprintf(f, sizeof f, "%s.json", daemon) >= (int)sizeof f ||
        vf_path(p, sizeof p, VF_SUB_STATUS, f) != 0 ||
        snprintf(tmp, sizeof tmp, "%s.tmp%ld", p, (long)getpid()) >= (int)sizeof tmp)
        return -ENAMETOOLONG;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0)
        return -errno;
    ssize_t w = write(fd, json, len);
    int e = errno;
    close(fd);
    if (w != (ssize_t)len || rename(tmp, p) != 0) {
        e = w != (ssize_t)len ? (w < 0 ? e : EIO) : errno;
        unlink(tmp);
        return -e;
    }
    return 0;
}

/* Start a status object with the members every daemon must write (vf_events.md, "Common
 * members"); the caller appends its own members and the closing brace. Returns the length or
 * -1 on overflow. `reason` must be a JSON-safe token (VF_EV value charset) or "". */
static inline int vf_status_begin(char *b, size_t n, const char *daemon, const char *version,
                                  uint32_t gen, const char *state, const char *reason,
                                  uint64_t start_mono_ms)
{
    if (!vf_ev_value_ok(state, strlen(state)) || (*reason && !vf_ev_value_ok(reason, strlen(reason))))
        return -1;
    int r = snprintf(b, n,
                     "{\"v\":1,\"daemon\":\"%s\",\"version\":\"%s\",\"pid\":%ld,\"gen\":%u,"
                     "\"state\":\"%s\",\"reason\":\"%s\",\"start_mono_ms\":%llu,\"mono_ms\":%llu,"
                     "\"utc\":%lld",
                     daemon, version, (long)getpid(), (unsigned)gen, state, reason,
                     (unsigned long long)start_mono_ms, (unsigned long long)vf_mono_ms(),
                     (long long)time(NULL));
    return (r < 0 || (size_t)r >= n) ? -1 : r;
}

/* Read a status file (bounded) into buf (NUL terminated). Returns the length or -errno.
 * Cheap check that it is one JSON object of printable ASCII: '{' .. '}' . */
static inline int vf_status_read(const char *daemon, char *buf, size_t n)
{
    char p[128], f[48];
    if (n < 2 || snprintf(f, sizeof f, "%s.json", daemon) >= (int)sizeof f ||
        vf_path(p, sizeof p, VF_SUB_STATUS, f) != 0)
        return -EINVAL;
    int fd = open(p, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -errno;
    ssize_t r = read(fd, buf, n - 1);
    int e = errno;
    close(fd);
    if (r < 0)
        return -e;
    buf[r] = 0;
    if (r < 2 || buf[0] != '{' || buf[r - 1] != '}')
        return -EINVAL;
    for (ssize_t i = 0; i < r; i++)
        if ((unsigned char)buf[i] < 0x20 || (unsigned char)buf[i] > 0x7e)
            return -EINVAL;
    return (int)r;
}

/* Integer member "key":<number> at the top level or anywhere (first match; keys are unique by
 * the schema). 0 = ok. Enough for health checks without a JSON library. */
static inline int vf_status_get_int(const char *json, const char *key, long long *out)
{
    char pat[48];
    if (snprintf(pat, sizeof pat, "\"%s\":", key) >= (int)sizeof pat)
        return -1;
    const char *p = strstr(json, pat);
    if (!p)
        return -1;
    p += strlen(pat);
    char *end;
    long long v = strtoll(p, &end, 10);
    if (end == p)
        return -1;
    *out = v;
    return 0;
}

#endif /* VF_EVENTS_H */
