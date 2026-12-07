/* SPDX-License-Identifier: MIT */
/*
 * ax513_voice.h - Drift-free 16 kHz / 8 kHz G.711 mu-law voice prompt streamer via talk.sock.
 *
 * Streams AX16 (16 kHz wideband, 320 B / 20 ms) or raw headerless 8 kHz (160 B / 20 ms) .ulaw
 * voice files over ax513-capture's non-blocking /run/vf/audio/talk.sock. Uses absolute monotonic
 * deadline pacing + 80 ms initial prefill so Linux 3.10 100 Hz timer granularity never starves
 * hardware ADEC DMA, serializes overlapping prompts with /run/ax513/voice.lock, and drains 160 ms
 * of mu-law silence before VF_TALK_F_END.
 */
#ifndef AX513_VOICE_H
#define AX513_VOICE_H

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "ax513_ipc.h"

#define AX513_VOICE_DIR_DEFAULT "/usr/share/ax513/voice"
#define AX513_VOICE_LOCK_PATH   "/run/ax513/voice.lock"
#define AX513_VFTK_MAGIC        0x4b544656u /* "VFTK" */
#define AX513_VFTK_VERSION      1u
#define AX513_VFTK_CODEC_PCMU   3u          /* VF_KIND_PCMU */
#define AX513_VFTK_F_START      0x01u
#define AX513_VFTK_F_END        0x02u
#define AX513_VFTK_F_16K        0x04u       /* 16 kHz wideband (320 samples / 20 ms) */
#define AX513_VFTK_SRC_ONVIFD   2u
#define AX513_VFTK_FRAME_8K     160u        /* 20 ms @ 8 kHz */
#define AX513_VFTK_FRAME_16K    320u        /* 20 ms @ 16 kHz */

typedef struct {
    uint32_t magic;
    uint8_t  version;
    uint8_t  codec;
    uint8_t  flags;
    uint8_t  source;
    uint32_t talker;
    uint16_t seq;
    uint16_t len;
} ax513_vftk_hdr_t;

_Static_assert(sizeof(ax513_vftk_hdr_t) == 16, "ax513_vftk_hdr_t must be 16 bytes");

static inline int64_t ax513_voice_mono_us(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + ts.tv_nsec / 1000LL;
}

static inline void ax513_voice_sleep_until(int64_t target_us, int no_pace) {
    if (no_pace) return;
    int64_t now = ax513_voice_mono_us();
    if (target_us > now) {
        int64_t diff = target_us - now;
        if (diff > 500000LL) diff = 500000LL;
        usleep((useconds_t)diff);
    }
}

static inline int ax513_vftk_send(int sfd, const struct sockaddr_un *sa,
                                  const ax513_vftk_hdr_t *h, const void *payload) {
    uint8_t buf[sizeof(*h) + AX513_VFTK_FRAME_16K];
    if (h->len > AX513_VFTK_FRAME_16K) return -1;
    memcpy(buf, h, sizeof(*h));
    if (h->len > 0 && payload) memcpy(buf + sizeof(*h), payload, h->len);
    ssize_t n = sendto(sfd, buf, sizeof(*h) + h->len, MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)sa, sizeof(*sa));
    return (n < 0) ? -errno : 0;
}

/* Stream 1 or more 16 kHz ("AX16") or raw 8 kHz mono G.711 mu-law (.ulaw) files in ONE continuous
 * click-free VFTK session (single voice.lock acquire, single F_START/F_END -> zero speaker PA pop).
 * gap_ms[i] (optional) inserts silence after clip i before clip i+1.
 * Returns 0 if at least one frame was streamed, -1 otherwise. */
static inline int ax513_voice_play_seq(const char *const *paths, const uint16_t *gap_ms,
                                       size_t count, int wait_sock_ms) {
    if (!paths || count == 0u) return -1;

    /* Verify at least the first clip exists before waiting on talk.sock */
    int any_readable = 0;
    for (size_t i = 0; i < count; i++) {
        if (paths[i] && paths[i][0] && access(paths[i], R_OK) == 0) {
            any_readable = 1;
            break;
        }
    }
    if (!any_readable) return -1;

    const char *rundir = getenv("VF_RUNDIR");
    if (!rundir || !*rundir) rundir = "/run/vf";
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s/audio/talk.sock", rundir) >= (int)sizeof(sa.sun_path)) {
        return -1;
    }

    /* Wait for ax513-capture to bind talk.sock (prevents boot race!) */
    int64_t deadline = ax513_mono_ms() + (wait_sock_ms > 0 ? wait_sock_ms : 0);
    while (access(sa.sun_path, F_OK) != 0) {
        if (ax513_mono_ms() >= deadline) return -1;
        usleep(100000);
    }

    /* Serialize overlapping voice prompts across daemons & record active player PID */
    const char *lock_path = getenv("AX513_VOICE_LOCK");
    if (!lock_path || !*lock_path) lock_path = AX513_VOICE_LOCK_PATH;
    int lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd >= 0) {
        (void)flock(lock_fd, LOCK_EX);
        if (lseek(lock_fd, 0, SEEK_SET) == 0 && ftruncate(lock_fd, 0) == 0) {
            char pbuf[24];
            int pn = snprintf(pbuf, sizeof(pbuf), "%ld\n", (long)getpid());
            if (pn > 0) {
                ssize_t wr = write(lock_fd, pbuf, (size_t)pn);
                (void)wr;
            }
        }
    }

    int sfd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sfd < 0) {
        if (lock_fd >= 0) close(lock_fd);
        return -1;
    }

    const char *np = getenv("AX513_VOICE_NO_PACE");
    const int no_pace = (np && np[0] == '1') ? 1 : 0;

    uint32_t tid = (uint32_t)getpid();
    uint16_t seq = 1;
    uint8_t chunk[AX513_VFTK_FRAME_16K];
    int sent_any = 0;
    size_t last_frame_bytes = AX513_VFTK_FRAME_16K;
    uint8_t last_rate_flag = AX513_VFTK_F_16K;

    /* Absolute monotonic clock pacing with 80 ms (4-frame) prefill prevents 100 Hz kernel tick drift */
    int64_t start_us = ax513_voice_mono_us();
    int64_t frame_idx = 0;

    for (size_t idx = 0; idx < count; idx++) {
        if (!paths[idx] || !paths[idx][0]) continue;
        int fd = open(paths[idx], O_RDONLY | O_CLOEXEC);
        if (fd < 0) continue;

        /* Detect optional 4-byte "AX16" 16 kHz wideband header; rewind if headerless 8 kHz .ulaw */
        uint8_t magic[4] = {0};
        int is_16k = 0;
        ssize_t mr = read(fd, magic, 4);
        if (mr == 4 && memcmp(magic, "AX16", 4) == 0) {
            is_16k = 1;
        } else {
            (void)lseek(fd, 0, SEEK_SET);
        }
        const size_t frame_bytes = is_16k ? AX513_VFTK_FRAME_16K : AX513_VFTK_FRAME_8K;
        const uint8_t rate_flag  = is_16k ? AX513_VFTK_F_16K : 0u;
        last_frame_bytes = frame_bytes;
        last_rate_flag   = rate_flag;

        int fatal = 0;
        for (;;) {
            size_t got = 0;
            while (got < frame_bytes) {
                ssize_t r = read(fd, chunk + got, frame_bytes - got);
                if (r <= 0) break;
                got += (size_t)r;
            }
            if (got == 0) break;
            if (got < frame_bytes) memset(chunk + got, 0xFF, frame_bytes - got);
            ax513_vftk_hdr_t h = {
                .magic   = AX513_VFTK_MAGIC,
                .version = AX513_VFTK_VERSION,
                .codec   = AX513_VFTK_CODEC_PCMU,
                .flags   = (uint8_t)(rate_flag | ((seq == 1u) ? AX513_VFTK_F_START : 0u)),
                .source  = AX513_VFTK_SRC_ONVIFD,
                .talker  = tid,
                .seq     = seq,
                .len     = (uint16_t)frame_bytes
            };
            seq++;
            int rc = ax513_vftk_send(sfd, &sa, &h, chunk);
            if (rc == -ENOENT || rc == -ECONNREFUSED) {
                if (ax513_mono_ms() < deadline) {
                    usleep(100000);
                    start_us = ax513_voice_mono_us();
                    frame_idx = 0;
                    rc = ax513_vftk_send(sfd, &sa, &h, chunk);
                }
                if (rc < 0) { fatal = 1; break; }
            }
            sent_any = 1;
            frame_idx++;
            if (frame_idx >= 4) {
                ax513_voice_sleep_until(start_us + (frame_idx - 3) * 20000LL, no_pace);
            }
        }
        close(fd);
        if (fatal) break;

        /* Optional inter-clip silence gap (keeps PA unmuted cleanly with zero click) */
        if (sent_any && gap_ms && gap_ms[idx] > 0u && idx + 1u < count) {
            uint32_t sil_frames = ((uint32_t)gap_ms[idx] + 19u) / 20u;
            if (sil_frames > 150u) sil_frames = 150u; /* max 3 s gap */
            memset(chunk, 0xFF, frame_bytes);
            for (uint32_t s = 0; s < sil_frames; s++) {
                ax513_vftk_hdr_t sh = {
                    .magic   = AX513_VFTK_MAGIC,
                    .version = AX513_VFTK_VERSION,
                    .codec   = AX513_VFTK_CODEC_PCMU,
                    .flags   = rate_flag,
                    .source  = AX513_VFTK_SRC_ONVIFD,
                    .talker  = tid,
                    .seq     = seq++,
                    .len     = (uint16_t)frame_bytes
                };
                (void)ax513_vftk_send(sfd, &sa, &sh, chunk);
                frame_idx++;
                if (frame_idx >= 4) {
                    ax513_voice_sleep_until(start_us + (frame_idx - 3) * 20000LL, no_pace);
                }
            }
        }
    }

    if (sent_any) {
        /* Pad 160 ms of mu-law silence (0xFF) so hardware ADEC finishes draining before PA mute */
        memset(chunk, 0xFF, last_frame_bytes);
        for (int i = 0; i < 8; i++) {
            ax513_vftk_hdr_t sh = {
                .magic   = AX513_VFTK_MAGIC,
                .version = AX513_VFTK_VERSION,
                .codec   = AX513_VFTK_CODEC_PCMU,
                .flags   = last_rate_flag,
                .source  = AX513_VFTK_SRC_ONVIFD,
                .talker  = tid,
                .seq     = seq++,
                .len     = (uint16_t)last_frame_bytes
            };
            (void)ax513_vftk_send(sfd, &sa, &sh, chunk);
            frame_idx++;
            ax513_voice_sleep_until(start_us + (frame_idx - 3) * 20000LL, no_pace);
        }
        ax513_vftk_hdr_t eh = {
            .magic   = AX513_VFTK_MAGIC,
            .version = AX513_VFTK_VERSION,
            .codec   = AX513_VFTK_CODEC_PCMU,
            .flags   = (uint8_t)(last_rate_flag | AX513_VFTK_F_END),
            .source  = AX513_VFTK_SRC_ONVIFD,
            .talker  = tid,
            .seq     = seq,
            .len     = 0u
        };
        (void)ax513_vftk_send(sfd, &sa, &eh, NULL);
    }

    close(sfd);
    if (lock_fd >= 0) {
        int tr = ftruncate(lock_fd, 0);
        (void)tr;
        close(lock_fd);
    }
    return sent_any ? 0 : -1;
}

/* Stop any currently playing voice child cleanly (e.g. preempt old IP speech when entering Setup Mode).
 * Verifies flock(LOCK_EX|LOCK_NB) returns EWOULDBLOCK before signaling so a stale/recycled PID is never signaled. */
static inline void ax513_voice_stop(void) {
    const char *lock_path = getenv("AX513_VOICE_LOCK");
    if (!lock_path || !*lock_path) lock_path = AX513_VOICE_LOCK_PATH;
    int fd = open(lock_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) {
        /* Lock was free: no active voice player */
        close(fd);
        return;
    }
    if (errno == EWOULDBLOCK || errno == EAGAIN) {
        char buf[32];
        ssize_t n = read(fd, buf, sizeof(buf) - 1u);
        if (n > 0) {
            buf[n] = '\0';
            long pid = strtol(buf, NULL, 10);
            if (pid > 1 && (pid_t)pid != getpid()) {
                (void)kill((pid_t)pid, SIGTERM);
            }
        }
    }
    close(fd);
}

/* Stream a single 16 kHz ("AX16") or raw 8 kHz mono G.711 mu-law (.ulaw) file to talk.sock. */
static inline int ax513_voice_play_file(const char *path, int wait_sock_ms) {
    if (!path || !*path) return -1;
    return ax513_voice_play_seq(&path, NULL, 1u, wait_sock_ms);
}

/* Strict dotted-quad non-zero IPv4 validator (0..255 per octet, max 15 chars). */
static inline int ax513_voice_valid_ipv4(const char *ip) {
    if (!ip || !*ip) return 0;
    size_t len = strlen(ip);
    if (len < 7u || len > 15u) return 0;
    unsigned octs[4] = {0, 0, 0, 0};
    int oi = 0, digits = 0;
    for (size_t i = 0; i < len; i++) {
        char c = ip[i];
        if (c >= '0' && c <= '9') {
            if (digits >= 3) return 0;
            octs[oi] = octs[oi] * 10u + (unsigned)(c - '0');
            if (octs[oi] > 255u) return 0;
            digits++;
        } else if (c == '.') {
            if (digits == 0 || oi >= 3) return 0;
            oi++;
            digits = 0;
        } else {
            return 0;
        }
    }
    if (oi != 3 || digits == 0) return 0;
    if ((octs[0] | octs[1] | octs[2] | octs[3]) == 0u) return 0;
    return 1;
}

/* Speak a validated IPv4 address (once or twice) in ONE continuous click-free VFTK audio stream. */
static inline int ax513_voice_speak_ip(const char *voice_dir, const char *ip,
                                       int with_connected_prefix, int repeat, int wait_sock_ms) {
    if (!voice_dir || !*voice_dir || !ax513_voice_valid_ipv4(ip)) return -1;

    /* Up to: 1 prefix + 15 chars + 1 repeat prefix + 15 chars = 32 clips */
    char path_buf[36][256];
    const char *ptrs[36];
    uint16_t gaps[36];
    size_t n = 0;

    int passes = repeat ? 2 : 1;
    for (int pass = 0; pass < passes; pass++) {
        const char *pfx = (pass == 0)
            ? (with_connected_prefix ? "ip_prefix.ulaw" : "ip_addr.ulaw")
            : "ip_repeat.ulaw";
        if (n < 36u && snprintf(path_buf[n], sizeof(path_buf[n]), "%s/%s", voice_dir, pfx) < (int)sizeof(path_buf[n])) {
            ptrs[n] = path_buf[n];
            gaps[n] = 140u;
            n++;
        }
        for (size_t i = 0; ip[i] != '\0' && n < 36u; i++) {
            const char *clip = NULL;
            if (ip[i] == '.') {
                clip = "dot.ulaw";
            } else if (ip[i] >= '0' && ip[i] <= '9') {
                static const char *const kDig[10] = {
                    "d0.ulaw", "d1.ulaw", "d2.ulaw", "d3.ulaw", "d4.ulaw",
                    "d5.ulaw", "d6.ulaw", "d7.ulaw", "d8.ulaw", "d9.ulaw"
                };
                clip = kDig[ip[i] - '0'];
            }
            if (!clip) continue;
            if (snprintf(path_buf[n], sizeof(path_buf[n]), "%s/%s", voice_dir, clip) < (int)sizeof(path_buf[n])) {
                ptrs[n] = path_buf[n];
                /* Crisp cadence: 60 ms between digits in same octet, 120 ms around "dot" */
                uint16_t g = 60u;
                if (ip[i] == '.' || ip[i + 1] == '.') g = 120u;
                if (ip[i + 1] == '\0') g = (pass + 1 < passes) ? 650u : 0u;
                gaps[n] = g;
                n++;
            }
        }
    }
    if (n == 0u) return -1;
    return ax513_voice_play_seq(ptrs, gaps, n, wait_sock_ms);
}

/* Non-blocking double-fork spoken IP announcement (zero zombies, never stalls caller). */
static inline void ax513_voice_speak_ip_async(const char *voice_dir, const char *ip,
                                              int with_connected_prefix, int repeat, int wait_sock_ms) {
    if (!voice_dir || !*voice_dir || !ax513_voice_valid_ipv4(ip)) return;
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        pid_t gc = fork();
        if (gc == 0) {
            (void)ax513_voice_speak_ip(voice_dir, ip, with_connected_prefix, repeat, wait_sock_ms);
            _exit(0);
        }
        _exit(0);
    }
    (void)waitpid(pid, NULL, 0);
}

/* Non-blocking double-fork playback of 1 or 2 voice prompts in one continuous click-free stream. */
static inline void ax513_voice_play_async2(const char *voice_dir, const char *name1,
                                           const char *name2, int wait_sock_ms) {
    if (!voice_dir || !*voice_dir || !name1 || !*name1) return;
    char p1[256], p2[256];
    if (snprintf(p1, sizeof(p1), "%s/%s", voice_dir, name1) >= (int)sizeof(p1)) return;
    if (access(p1, R_OK) != 0) return;
    p2[0] = '\0';
    if (name2 && *name2) {
        (void)snprintf(p2, sizeof(p2), "%s/%s", voice_dir, name2);
    }

    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        pid_t gc = fork();
        if (gc == 0) {
            if (p2[0] && access(p2, R_OK) == 0) {
                const char *seq[2] = { p1, p2 };
                const uint16_t gaps[2] = { 120u, 0u };
                (void)ax513_voice_play_seq(seq, gaps, 2u, wait_sock_ms);
            } else {
                (void)ax513_voice_play_file(p1, wait_sock_ms);
            }
            _exit(0);
        }
        _exit(0);
    }
    (void)waitpid(pid, NULL, 0);
}

/* Non-blocking double-fork invocation of /usr/sbin/ax513-persist-save --wait (zero shell, zero zombies). */
static inline void ax513_persist_save_async(void) {
    const char *bin = "/usr/sbin/ax513-persist-save";
    if (access(bin, X_OK) != 0) return;
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        pid_t gc = fork();
        if (gc == 0) {
            execl(bin, "ax513-persist-save", "--wait", (char *)NULL);
            _exit(127);
        }
        _exit(0);
    }
    (void)waitpid(pid, NULL, 0);
}

/* Synchronous commit to read-only JFFS2 flash (used by factory reset so SPI NOR is guaranteed wiped). */
static inline int ax513_persist_save_sync(void) {
    const char *bin = "/usr/sbin/ax513-persist-save";
    if (access(bin, X_OK) != 0) return -1;
    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        execl(bin, "ax513-persist-save", "--wait", (char *)NULL);
        _exit(127);
    }
    int st = 0;
    while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
    return (WIFEXITED(st) && WEXITSTATUS(st) == 0) ? 0 : -1;
}

#endif /* AX513_VOICE_H */
