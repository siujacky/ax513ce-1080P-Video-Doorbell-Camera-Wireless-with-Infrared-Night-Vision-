/* SPDX-License-Identifier: MIT */
/*
 * vf_common.h - names, paths, exit codes and the daemon contract shared by every process of the
 * vendor-free media stack (vf-capture, vf-rtspd, vf-audio, vf-npu, vf-super) and by onvifd.
 *
 * Spec: vf_common.md.  Architecture: ../ARCHITECTURE.md.
 *
 * Build rule for every vf header: define _GNU_SOURCE (or _DEFAULT_SOURCE) before the first system
 * header (the tests use -D_GNU_SOURCE). C11, Linux only. No allocation, no global state.
 */
#ifndef VF_COMMON_H
#define VF_COMMON_H

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

/* Version of the shared interfaces in this directory. Each interface also carries its own
 * version on the wire (ring abi_major/minor, "VF1" control greeting, "v=1" events, status "v"). */
#define VF_IFACE_VERSION "1.0"

/* ------------------------------------------------------------------ runtime directories
 * /run is a tmpfs (inittab sysinit). Everything below VF_RUNDIR is volatile and per boot.
 * Tests (and only tests) move the whole tree with the environment variable VF_RUNDIR. */
#define VF_RUNDIR_DEFAULT "/run/vf"
#define VF_ENV_RUNDIR     "VF_RUNDIR"
#define VF_SUB_RING       "ring"     /* shared-memory rings            vf_ring.h            */
#define VF_SUB_CTL        "ctl"      /* control sockets                vf_ctl.h             */
#define VF_SUB_STATUS     "status"   /* status JSON files              vf_events.h          */
#define VF_SUB_EV         "ev"       /* event sink socket (onvifd)     vf_events.h          */
#define VF_SUB_AUDIO      "audio"    /* talk-back socket (vf-audio)    vf_audio.h           */
#define VF_SUB_STATE      "state"    /* warm-restart state, e.g. isp.json                   */
#define VF_SUB_LOCK       "lock"     /* single-instance locks                               */

/* Persistent settings of the media stack: written ONLY by onvifd (atomically), read by the
 * daemons at start and on SIGHUP / "DO reload". Format: vf_ctl.md ("vf.conf"). */
#define VF_CONF_PATH      "/mnt/persist/cctv/vf.conf"
#define VF_ENV_CONF       "VF_CONF"          /* tests: other vf.conf path */

/* RTSP credentials for vf-rtspd, written by onvifd (mode 0600): see vf_ctl.md ("rtsp.auth"). */
#define VF_RTSP_AUTH_NAME "rtsp.auth"        /* VF_RUNDIR/rtsp.auth */

/* ------------------------------------------------------------------ daemon names
 * One name per daemon: status file <name>.json, control socket <name>.sock, lock <name>.lock,
 * log directory /var/log/vf-<name>/, event field src=<name>. */
#define VF_D_CAPTURE "capture"
#define VF_D_RTSPD   "rtspd"
#define VF_D_AUDIO   "audio"
#define VF_D_NPU     "npu"
#define VF_D_SUPER   "super"
#define VF_D_ONVIFD  "onvifd"    /* not a vf daemon; used as an event/ctl client name */

/* ------------------------------------------------------------------ exit codes (vf-super policy)
 * Values follow <sysexits.h> where one fits. vf_common.md has the restart table. */
#define VF_EXIT_OK        0   /* clean exit after SIGTERM: restarted only if vf-super is not stopping */
#define VF_EXIT_ERROR     1   /* generic failure: restart with exponential backoff (1 s .. 60 s) */
#define VF_EXIT_USAGE     64  /* bad command line: do not restart (packaging bug), state "failed" */
#define VF_EXIT_HW        69  /* EX_UNAVAILABLE: device missing / not answering: backoff >= 30 s */
#define VF_EXIT_CANTCREAT 73  /* cannot create rings / sockets under VF_RUNDIR: backoff */
#define VF_EXIT_RESTART   75  /* EX_TEMPFAIL: asked to restart (reconfiguration): restart at once */
#define VF_EXIT_CONFIG    78  /* EX_CONFIG: bad data file / model / vf.conf: backoff 300 s, "failed" */
#define VF_EXIT_CONFLICT  79  /* the vendor app (or a 2nd instance) owns the hardware: retry 10 s */

/* ------------------------------------------------------------------ environment from vf-super */
#define VF_ENV_GEN        "VF_GEN"          /* decimal generation of this instance (1, 2, ...) */
#define VF_ENV_SUPERVISED "VF_SUPERVISED"   /* "1" when started by vf-super */

/* ------------------------------------------------------------------ timing contract */
#define VF_STATUS_PERIOD_MS   2000u   /* status file rewritten at least this often */
#define VF_HANG_TIMEOUT_MS    15000u  /* default: status older than this = hung (vf-super kills) */
#define VF_STOP_GRACE_MS      5000u   /* SIGTERM -> SIGKILL after this */

/* Name of the vendor camera app: no vf daemon that owns media hardware may run next to it. */
#define VF_VENDOR_APP_COMM "swann_2505ac"

/* ------------------------------------------------------------------ helpers */

/* CLOCK_MONOTONIC in microseconds / milliseconds. All cross-process times in the stack use this
 * clock (never CLOCK_REALTIME, which NTP and the web page can move). */
static inline uint64_t vf_mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000u + (uint64_t)ts.tv_nsec / 1000u;
}

static inline uint64_t vf_mono_ms(void) { return vf_mono_us() / 1000u; }

/* 32-bit millisecond clock for shared-memory heartbeats: compare with (uint32_t)(a - b). */
static inline uint32_t vf_mono_ms32(void) { return (uint32_t)vf_mono_ms(); }

/* The runtime directory (VF_RUNDIR from the environment if it is an absolute path). */
static inline const char *vf_rundir(void)
{
    const char *d = getenv(VF_ENV_RUNDIR);
    return (d && d[0] == '/' && strlen(d) < 64) ? d : VF_RUNDIR_DEFAULT;
}

/* out = <rundir>/<sub>/<name> (sub or name may be NULL). Returns 0, or -ENAMETOOLONG. */
static inline int vf_path(char *out, size_t n, const char *sub, const char *name)
{
    int r = snprintf(out, n, "%s%s%s%s%s", vf_rundir(), sub ? "/" : "", sub ? sub : "",
                     name ? "/" : "", name ? name : "");
    return (r < 0 || (size_t)r >= n) ? -ENAMETOOLONG : 0;
}

/* mkdir -p <rundir>/<sub> (mode 0755; the ctl directory is made 0700 by its users). */
static inline int vf_mkdirs(const char *sub, mode_t mode)
{
    char p[128];
    if (vf_path(p, sizeof p, sub, NULL) != 0)
        return -ENAMETOOLONG;
    for (char *s = p + 1; *s; s++) {
        if (*s != '/')
            continue;
        *s = 0;
        if (mkdir(p, 0755) != 0 && errno != EEXIST)
            return -errno;
        *s = '/';
    }
    if (mkdir(p, mode) != 0 && errno != EEXIST)
        return -errno;
    return 0;
}

/* Generation of this daemon instance: VF_GEN from vf-super, else 0 (= "derive it yourself",
 * e.g. old ring generation + 1, see vf_ring_create()). */
static inline uint32_t vf_gen_env(void)
{
    const char *g = getenv(VF_ENV_GEN);
    if (!g || !*g)
        return 0;
    char *end;
    errno = 0;
    unsigned long long v = strtoull(g, &end, 10);
    return (*end || errno || g[0] == '-' || v > 0xffffffffULL) ? 0 : (uint32_t)v;
}

/* Single-instance lock: flock(LOCK_EX|LOCK_NB) on <rundir>/lock/<name>.lock. Returns the fd
 * (keep it open for the life of the process; the kernel drops the lock when the process dies),
 * -EWOULDBLOCK when another instance holds it, or another -errno. */
static inline int vf_lock_instance(const char *name)
{
    char p[128];
    int r = vf_mkdirs(VF_SUB_LOCK, 0755);
    if (r)
        return r;
    char f[64];
    if (snprintf(f, sizeof f, "%s.lock", name) >= (int)sizeof f)
        return -ENAMETOOLONG;
    if (vf_path(p, sizeof p, VF_SUB_LOCK, f) != 0)
        return -ENAMETOOLONG;
    int fd = open(p, O_RDWR | O_CREAT | O_CLOEXEC, 0644);
    if (fd < 0)
        return -errno;
    if (flock(fd, LOCK_EX | LOCK_NB) != 0) {
        int e = errno;
        close(fd);
        return e == EWOULDBLOCK ? -EWOULDBLOCK : -e;
    }
    return fd;
}

/* 1 if a process whose /proc/<pid>/comm is `comm` exists (e.g. VF_VENDOR_APP_COMM), else 0.
 * Small and allocation-free; called once at start by every daemon that owns media hardware. */
static inline int vf_process_running(const char *comm)
{
    DIR *d = opendir("/proc");
    if (!d)
        return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d)) != NULL) {
        if (e->d_name[0] < '1' || e->d_name[0] > '9')
            continue;
        char p[64], c[32];
        snprintf(p, sizeof p, "/proc/%.20s/comm", e->d_name);
        int fd = open(p, O_RDONLY | O_CLOEXEC);
        if (fd < 0)
            continue;
        ssize_t n = read(fd, c, sizeof c - 1);
        close(fd);
        if (n <= 0)
            continue;
        c[n] = 0;
        c[strcspn(c, "\n")] = 0;
        found = strcmp(c, comm) == 0;
    }
    closedir(d);
    return found;
}

#endif /* VF_COMMON_H */
