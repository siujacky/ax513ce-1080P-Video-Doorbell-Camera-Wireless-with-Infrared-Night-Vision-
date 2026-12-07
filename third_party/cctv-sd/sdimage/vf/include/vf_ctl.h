/* SPDX-License-Identifier: MIT */
/*
 * vf_ctl.h - control channel (settings, actions) and the settings registry. Spec: vf_ctl.md.
 *
 * Each daemon listens on <rundir>/ctl/<daemon>.sock (SOCK_STREAM, directory mode 0700, peer
 * uid 0 only). Line protocol, ASCII, '\n' terminated, at most VF_CTL_LINE_MAX bytes:
 *     server, on accept:   VF1 <daemon> gen=<n> proto=1
 *     request:             <tag> <VERB> [args]          tag = 1..8 of [A-Za-z0-9]
 *     reply:               <tag> OK [text]  |  <tag> ERR <CODE> <text>
 *     LIST:                <tag> + <key>=<value>  (one per key)  ...  <tag> OK <count>
 * VERBs: PING, GET <key>, SET <key> <value...>, LIST [prefix], STATUS, DO <action> [args].
 *
 * The registry VF_KEYS below is the ONE place where a setting is defined: its owner daemon,
 * type, range, default and whether it applies live. onvifd validates web input with it,
 * writes accepted values to vf.conf (persist) and sends SET to the owner (apply now); each
 * daemon reads vf.conf at start with vf_conf_load() and validates every SET with vf_key_check().
 */
#ifndef VF_CTL_H
#define VF_CTL_H

#include "vf_common.h"
#include <sys/socket.h>
#include <sys/un.h>

#define VF_CTL_PROTO     1
#define VF_CTL_GREETING  "VF1"
#define VF_CTL_LINE_MAX  1024u
#define VF_CTL_TAG_MAX   8u
#define VF_CTL_MAX_CONN  4         /* per daemon; the 5th connection is closed at once */
#define VF_CTL_IDLE_MS   30000u    /* idle connections are closed */
#define VF_CTL_REPLY_MS  100u      /* a daemon answers every request within this (long work: "OK pending") */

/* error codes in "ERR <CODE> <text>" */
#define VF_CTL_EPROTO  "EPROTO"    /* malformed line / unknown verb / wrong protocol version */
#define VF_CTL_ENOKEY  "ENOKEY"    /* unknown key, or a key this daemon does not own */
#define VF_CTL_ERANGE  "ERANGE"    /* value outside the key's type / range / choices */
#define VF_CTL_EBUSY   "EBUSY"     /* cannot do it now (e.g. pipeline restarting): retry later */
#define VF_CTL_EIO     "EIO"       /* the hardware refused */
#define VF_CTL_ENOTSUP "ENOTSUP"   /* known, not implemented yet (e.g. osd.* before the OSD exists) */
#define VF_CTL_EPERM   "EPERM"

/* ------------------------------------------------------------------ settings registry */
#define VF_KT_INT  1   /* decimal integer in [min, max] */
#define VF_KT_BOOL 2   /* 0 or 1 */
#define VF_KT_ENUM 3   /* one of the '|' separated choices */
#define VF_KT_STR  4   /* 0..max characters of [A-Za-z0-9 ._:#()-] (the camera label charset) */

#define VF_KF_LIVE    0x01u  /* applied at once by SET */
#define VF_KF_RESTART 0x02u  /* SET answers "OK restart": the owner restarts its pipeline */
#define VF_KF_EXPERT  0x04u  /* hidden on the web page (debug / A-B tests) */
#define VF_KF_LATER   0x08u  /* reserved: SET answers ENOTSUP until implemented */

/* X(name, owner, type, min, max, default, flags, choices, help)
 * Owner decisions (2026-11-29): main = sensor native 2304x1728 <= ~3 Mbit/s, view 960x720
 * <= ~1.5 Mbit/s, QP floor 26, GOP ~2 s at 20 fps, AI 640x360 a few times a second, JPEG. */
#define VF_KEYS(X) \
 X("venc.main.bitrate",  VF_D_CAPTURE, VF_KT_INT,  256, 8192, "3072", VF_KF_LIVE, NULL, "main stream bit-rate cap, kbit/s") \
 X("venc.main.qp_min",   VF_D_CAPTURE, VF_KT_INT,  10, 51, "26", VF_KF_LIVE, NULL, "main: lowest P-frame QP (quality ceiling)") \
 X("venc.main.qp_max",   VF_D_CAPTURE, VF_KT_INT,  10, 51, "40", VF_KF_LIVE, NULL, "main: highest P-frame QP") \
 X("venc.main.iqp_min",  VF_D_CAPTURE, VF_KT_INT,  10, 51, "26", VF_KF_LIVE, NULL, "main: lowest I-frame QP") \
 X("venc.main.iqp_max",  VF_D_CAPTURE, VF_KT_INT,  10, 51, "40", VF_KF_LIVE, NULL, "main: highest I-frame QP") \
 X("venc.main.gop",      VF_D_CAPTURE, VF_KT_INT,  5, 200, "40", VF_KF_LIVE, NULL, "main: frames per GOP (40 = 2 s)") \
 X("venc.main.size",     VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "native", VF_KF_RESTART | VF_KF_EXPERT, "native|vendor", "native 2304x1728, vendor 2560x1920 (A/B against the recording)") \
 X("venc.view.bitrate",  VF_D_CAPTURE, VF_KT_INT,  128, 4096, "1536", VF_KF_LIVE, NULL, "view (960x720) bit-rate cap, kbit/s") \
 X("venc.view.qp_min",   VF_D_CAPTURE, VF_KT_INT,  10, 51, "26", VF_KF_LIVE, NULL, "view: lowest P-frame QP") \
 X("venc.view.qp_max",   VF_D_CAPTURE, VF_KT_INT,  10, 51, "40", VF_KF_LIVE, NULL, "view: highest P-frame QP") \
 X("venc.view.iqp_min",  VF_D_CAPTURE, VF_KT_INT,  10, 51, "26", VF_KF_LIVE, NULL, "view: lowest I-frame QP") \
 X("venc.view.iqp_max",  VF_D_CAPTURE, VF_KT_INT,  10, 51, "40", VF_KF_LIVE, NULL, "view: highest I-frame QP") \
 X("venc.view.gop",      VF_D_CAPTURE, VF_KT_INT,  5, 200, "40", VF_KF_LIVE, NULL, "view: frames per GOP") \
 X("venc.fps",           VF_D_CAPTURE, VF_KT_INT,  5, 20, "20", VF_KF_RESTART | VF_KF_EXPERT, NULL, "frame rate of all streams") \
 X("jpeg.fps",           VF_D_CAPTURE, VF_KT_INT,  0, 5, "0", VF_KF_LIVE, NULL, "snapshot JPEGs per second (0 = off; off by default: the MJPEG channel has never run on the camera and runs fixqp with the vendor's qfactor 0, whose quality is unknown - capture/DEVIATIONS.md D15, RUN3_DELTA R18)") \
 X("jpeg.quality",       VF_D_CAPTURE, VF_KT_INT,  10, 99, "80", VF_KF_LIVE | VF_KF_LATER, NULL, "snapshot JPEG quality (not applied yet: where the MJPEG rate control keeps its qfactor is not known, RUN3_DELTA R18)") \
 X("ai.fps",             VF_D_CAPTURE, VF_KT_INT,  0, 10, "4", VF_KF_LIVE, NULL, "AI frames per second for vf-npu (0 = off)") \
 X("isp.daynight",       VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "auto", VF_KF_LIVE, "auto|day|night", "day/night: automatic or forced") \
 X("isp.awb",            VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "auto", VF_KF_LIVE, "auto|daylight|cloudy|incandescent|fluorescent|hold", "white balance mode") \
 X("isp.mains_hz",       VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "60", VF_KF_LIVE, "50|60", "mains frequency: anti-flicker + PQBin choice") \
 X("isp.brightness",     VF_D_CAPTURE, VF_KT_INT,  -100, 100, "0", VF_KF_LIVE, NULL, "exposure target offset") \
 X("isp.mirror",         VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "0", VF_KF_RESTART, NULL, "mirror the picture") \
 X("isp.flip",           VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "0", VF_KF_RESTART, NULL, "flip the picture upside down") \
 X("isp.dn_dwell_s",     VF_D_CAPTURE, VF_KT_INT,  10, 3600, "60", VF_KF_LIVE | VF_KF_EXPERT, NULL, "minimum seconds between automatic day/night switches") \
 X("isp.be",             VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "vendor", VF_KF_RESTART | VF_KF_EXPERT, "none|zero|regs|vendor", "BE register image each slot starts from: vendor (default) = the vendor's own recorded image of the applied day/night state (run3-lit, /usr/share/vf, sha256-checked, else regs), regs = the live register values (no /dev/mem: the images), zero = zeroed windows, none = bring-up BE slot only (required by xm_vi.ko), no per-frame updates: fixed exposure (diagnostic)") \
 X("isp.gamma",          VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE | VF_KF_EXPERT, NULL, "PQBin gamma curve into the BE LUT (BE+0x2124/0x2128; run3: the vendor writes exactly this)") \
 X("isp.awb_apply",      VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "0", VF_KF_LIVE | VF_KF_EXPERT, NULL, "write the AWB's WB gains into BE 0x374/0x378 (Q12, 4096 = 1.0; run3); 0 = keep the base's (vendor: the lit-room 4277 K gains)") \
 X("isp.max_gain_x",     VF_D_CAPTURE, VF_KT_INT,  1, 79, "63", VF_KF_LIVE | VF_KF_EXPERT, NULL, "cap of the total gain, sensor analog (up to 15.75x) x ISP digital (PQBin: 63x; the vendor's status text shows a 78.7x route - open)") \
 X("isp.ae",             VF_D_CAPTURE, VF_KT_ENUM, 0, 0, "auto", VF_KF_LIVE | VF_KF_EXPERT, "auto|hold", "auto exposure, or hold the current exposure") \
 X("isp.sensor_readback", VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "0", VF_KF_LIVE | VF_KF_EXPERT, NULL, "test: read the exposure registers back from the sensor once a second (does AE reach it?)") \
 X("osd.label",          VF_D_CAPTURE, VF_KT_STR,  0, 32, "", VF_KF_LIVE | VF_KF_LATER, NULL, "label in the picture") \
 X("osd.time",           VF_D_CAPTURE, VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE | VF_KF_LATER, NULL, "date/time in the picture") \
 X("rtsp.port",          VF_D_RTSPD,   VF_KT_INT,  1, 65535, "554", VF_KF_RESTART | VF_KF_EXPERT, NULL, "RTSP TCP port") \
 X("rtsp.auth",          VF_D_RTSPD,   VF_KT_ENUM, 0, 0, "auto", VF_KF_LIVE, "auto|off", "auto: Digest login when a camera password is set") \
 X("rtsp.max_clients",   VF_D_RTSPD,   VF_KT_INT,  1, 8, "6", VF_KF_LIVE, NULL, "RTSP viewers at once") \
 X("rtsp.udp",           VF_D_RTSPD,   VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE, NULL, "allow RTP over UDP (else TCP only)") \
 X("audio.mic",          VF_D_AUDIO,   VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE, NULL, "microphone on (0 = silence in the stream)") \
 X("audio.mic_gain_db",  VF_D_AUDIO,   VF_KT_INT,  -20, 30, "0", VF_KF_LIVE, NULL, "microphone gain, dB") \
 X("audio.spk_volume",   VF_D_AUDIO,   VF_KT_INT,  0, 100, "70", VF_KF_LIVE, NULL, "speaker volume for talk-back") \
 X("audio.talk",         VF_D_AUDIO,   VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE, NULL, "accept talk-back audio") \
 X("audio.loud_dbfs",    VF_D_AUDIO,   VF_KT_INT,  -60, 0, "0", VF_KF_LIVE, NULL, "loud-sound event above this level (0 = off)") \
 X("npu.enable",         VF_D_NPU,     VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE, NULL, "object detection on the NPU") \
 X("npu.model",          VF_D_NPU,     VF_KT_ENUM, 0, 0, "person_pet", VF_KF_RESTART, "person_pet|pet|head", "stock model file to run") \
 X("npu.person_score",   VF_D_NPU,     VF_KT_INT,  100, 950, "500", VF_KF_LIVE, NULL, "person threshold, 1/1000") \
 X("npu.pet_score",      VF_D_NPU,     VF_KT_INT,  100, 950, "550", VF_KF_LIVE, NULL, "pet threshold, 1/1000") \
 X("npu.hold_s",         VF_D_NPU,     VF_KT_INT,  1, 60, "5", VF_KF_LIVE, NULL, "seconds an object stays 'present' after it was last seen") \
 X("npu.motion",         VF_D_NPU,     VF_KT_BOOL, 0, 1, "1", VF_KF_LIVE, NULL, "motion detection (CPU)") \
 X("npu.motion_sens",    VF_D_NPU,     VF_KT_INT,  1, 100, "50", VF_KF_LIVE, NULL, "motion sensitivity")

struct vf_key {
    const char *name, *owner;
    int type;
    long min, max;
    const char *def;
    unsigned flags;
    const char *choices, *help;
};

#define VF__KEY_ROW(n, o, t, mi, ma, d, f, c, h) { n, o, t, mi, ma, d, f, c, h },
static const struct vf_key vf_keys[] = { VF_KEYS(VF__KEY_ROW) };
#define VF_NKEYS ((int)(sizeof vf_keys / sizeof vf_keys[0]))

static inline const struct vf_key *vf_key_find(const char *name)
{
    for (int i = 0; i < VF_NKEYS; i++)
        if (!strcmp(vf_keys[i].name, name))
            return &vf_keys[i];
    return NULL;
}

/* 1 if `v` is one of the '|' separated choices */
static inline int vf__choice_ok(const char *choices, const char *v)
{
    size_t vl = strlen(v);
    for (const char *c = choices; c && *c;) {
        const char *e = strchr(c, '|');
        size_t cl = e ? (size_t)(e - c) : strlen(c);
        if (cl == vl && !memcmp(c, v, vl))
            return 1;
        c = e ? e + 1 : NULL;
    }
    return 0;
}

/* Validate value v for key k. 0 = ok (*ival = the number for INT/BOOL), -1 = invalid. */
static inline int vf_key_check(const struct vf_key *k, const char *v, long *ival)
{
    if (!k || !v)
        return -1;
    size_t n = strlen(v);
    switch (k->type) {
    case VF_KT_INT:
    case VF_KT_BOOL: {
        if (!n || n > 11)
            return -1;
        char *end;
        errno = 0;
        long x = strtol(v, &end, 10);
        if (*end || errno || x < k->min || x > k->max || v[0] == '+' || v[0] == ' ')
            return -1;
        if (ival)
            *ival = x;
        return 0;
    }
    case VF_KT_ENUM:
        return vf__choice_ok(k->choices, v) ? 0 : -1;
    case VF_KT_STR:
        if (n > (size_t)k->max)
            return -1;
        for (size_t i = 0; i < n; i++) {
            char c = v[i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  c == ' ' || c == '.' || c == '_' || c == ':' || c == '#' || c == '(' ||
                  c == ')' || c == '-'))
                return -1;
        }
        return 0;
    }
    return -1;
}

/* ------------------------------------------------------------------ request parsing */
struct vf_ctl_req {
    char tag[VF_CTL_TAG_MAX + 1];
    char verb[8];         /* PING GET SET LIST STATUS DO */
    const char *arg;      /* first argument (key, prefix or action), "" if none */
    const char *rest;     /* everything after the first argument (SET value, DO args), "" if none */
};

/* Parse one request line in place (line is modified: NULs are written). The line may end in
 * "\n" or "\r\n". 0 = ok; -1 = malformed (answer "<tag or -> ERR EPROTO ..."). */
static inline int vf_ctl_parse(char *line, struct vf_ctl_req *q)
{
    memset(q, 0, sizeof *q);
    q->arg = q->rest = "";
    size_t n = strlen(line);
    if (n > VF_CTL_LINE_MAX)
        return -1;
    while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
        line[--n] = 0;
    for (size_t i = 0; i < n; i++)
        if ((unsigned char)line[i] < 0x20 || (unsigned char)line[i] > 0x7e)
            return -1;
    char *p = line, *sp = strchr(p, ' ');
    size_t tl = sp ? (size_t)(sp - p) : strlen(p);
    if (!tl || tl > VF_CTL_TAG_MAX)
        return -1;
    for (size_t i = 0; i < tl; i++)
        if (!((p[i] >= 'a' && p[i] <= 'z') || (p[i] >= 'A' && p[i] <= 'Z') || (p[i] >= '0' && p[i] <= '9')))
            return -1;
    memcpy(q->tag, p, tl);
    if (!sp)
        return -1;
    p = sp + 1;
    sp = strchr(p, ' ');
    size_t vl = sp ? (size_t)(sp - p) : strlen(p);
    if (!vl || vl >= sizeof q->verb)
        return -1;
    memcpy(q->verb, p, vl);
    if (strcmp(q->verb, "PING") && strcmp(q->verb, "GET") && strcmp(q->verb, "SET") &&
        strcmp(q->verb, "LIST") && strcmp(q->verb, "STATUS") && strcmp(q->verb, "DO"))
        return -1;
    if (sp) {
        p = sp + 1;
        sp = strchr(p, ' ');
        if (sp) {
            *sp = 0;
            q->rest = sp + 1;
        }
        q->arg = p;
        if (!*q->arg)
            return -1;
    }
    int needs_arg = !strcmp(q->verb, "GET") || !strcmp(q->verb, "SET") || !strcmp(q->verb, "DO");
    if (needs_arg && !*q->arg)
        return -1;
    if (!strcmp(q->verb, "SET") && !sp)       /* SET key (no value): the empty string is "SET key " */
        return -1;
    if ((!strcmp(q->verb, "PING") || !strcmp(q->verb, "STATUS")) && *q->arg)
        return -1;
    return 0;
}

/* ------------------------------------------------------------------ vf.conf */

/* Read vf.conf (VF_CONF from the environment for tests, else VF_CONF_PATH): "key=value" lines,
 * '#' comments, blank lines. For every key owned by `owner` (NULL = all keys) whose value is
 * valid, cb(key, value, ctx) is called; invalid or unknown lines are reported through bad()
 * (may be NULL) and skipped, so a bad line never stops a daemon. Missing file = defaults only.
 * Returns the number of accepted settings, or -errno if the file exists but cannot be read. */
static inline int vf_conf_load(const char *owner,
                               void (*cb)(const struct vf_key *k, const char *value, void *ctx),
                               void (*bad)(int lineno, const char *why, void *ctx), void *ctx)
{
    const char *path = getenv(VF_ENV_CONF);
    if (!path || path[0] != '/')
        path = VF_CONF_PATH;
    FILE *f = fopen(path, "re");
    if (!f)
        return errno == ENOENT ? 0 : -errno;
    char line[VF_CTL_LINE_MAX + 2];
    int ok = 0, ln = 0;
    while (fgets(line, sizeof line, f)) {
        ln++;
        size_t n = strlen(line);
        if (n && line[n - 1] != '\n' && !feof(f)) {    /* overlong line: skip the rest of it */
            int c;
            while ((c = fgetc(f)) != EOF && c != '\n')
                ;
            if (bad)
                bad(ln, "line too long", ctx);
            continue;
        }
        while (n && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = 0;
        if (!n || line[0] == '#')
            continue;
        char *eq = strchr(line, '=');
        if (!eq) {
            if (bad)
                bad(ln, "no '='", ctx);
            continue;
        }
        *eq = 0;
        const struct vf_key *k = vf_key_find(line);
        if (!k) {
            if (bad)
                bad(ln, "unknown key", ctx);
            continue;
        }
        if (owner && strcmp(k->owner, owner))
            continue;
        if (vf_key_check(k, eq + 1, NULL) != 0) {
            if (bad)
                bad(ln, "invalid value", ctx);
            continue;
        }
        cb(k, eq + 1, ctx);
        ok++;
    }
    fclose(f);
    return ok;
}

/* ------------------------------------------------------------------ sockets */

/* Server: bind + listen on <rundir>/ctl/<daemon>.sock (directory 0700, stale file removed). */
static inline int vf_ctl_listen(const char *daemon)
{
    if (vf_mkdirs(VF_SUB_CTL, 0700) != 0)
        return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    char f[48];
    if (snprintf(f, sizeof f, "%s.sock", daemon) >= (int)sizeof f ||
        vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_CTL, f) != 0)
        return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0)
        return -1;
    unlink(a.sun_path);
    if (bind(fd, (const struct sockaddr *)&a, sizeof a) != 0 || listen(fd, VF_CTL_MAX_CONN) != 0) {
        close(fd);
        return -1;
    }
    return fd;
}

/* Server: 1 if the connected peer runs as root (SO_PEERCRED), else 0 (close it). */
static inline int vf_ctl_peer_ok(int fd)
{
    struct ucred c;
    socklen_t l = sizeof c;
    return getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &c, &l) == 0 && c.uid == 0;
}

/* Client: connect to <daemon>'s control socket (blocking, CLOEXEC). fd or -errno. */
static inline int vf_ctl_connect(const char *daemon)
{
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    char f[48];
    if (snprintf(f, sizeof f, "%s.sock", daemon) >= (int)sizeof f ||
        vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_CTL, f) != 0)
        return -ENAMETOOLONG;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -errno;
    if (connect(fd, (const struct sockaddr *)&a, sizeof a) != 0) {
        int e = errno;
        close(fd);
        return -e;
    }
    return fd;
}

#endif /* VF_CTL_H */
