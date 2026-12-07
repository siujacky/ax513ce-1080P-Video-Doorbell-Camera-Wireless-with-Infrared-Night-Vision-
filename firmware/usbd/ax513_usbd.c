/* SPDX-License-Identifier: MIT */
/*
 * ax513-usbd: Clean USB 2.0 High-Speed Bulk shell & A/B firmware flasher over /dev/usb_s_gadget.
 *
 * Uses the stock AX513CE Faraday FOTG210 USB gadget driver (ax520_fotg210-udc.ko + usb_stream.ko,
 * VID=0x18D1, PID=0x0001) to provide permanent no-case-opening USB recovery, live shell, file
 * pull/push, and SHA-256-verified A/B SquashFS rootfs flashing (mtd2 / mtd4 ONLY).
 *
 * Safety invariants:
 *   - NEVER allows flashing mtd0 (boot), mtd1 (kernel), mtd6 (system), or mtd7..9 (factory data).
 *   - Verifies CRC32 on every incoming USB frame and SHA-256 on the full rootfs image before AND
 *     after writing to SPI NOR flash (read-back verification).
 *   - Validates SquashFS magic ("hsqs") and size <= 3,648 KiB before erasing any flash sector.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

#ifdef __linux__
#include <mtd/mtd-user.h>
#include <sys/reboot.h>
#endif

#include "ax513_hw.h"
#include "ax513_ipc.h"

/* Minimal standalone SHA-256 (FIPS 180-4) so ax513-usbd has zero external deps */
struct sha256_ctx {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
};

static const uint32_t K256[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static inline uint32_t ror32(uint32_t x, unsigned n) { return (x >> n) | (x << (32 - n)); }

static void sha256_block(struct sha256_ctx *c, const uint8_t b[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t)b[i*4]<<24)|((uint32_t)b[i*4+1]<<16)|((uint32_t)b[i*4+2]<<8)|b[i*4+3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ror32(w[i-15],7)^ror32(w[i-15],18)^(w[i-15]>>3);
        uint32_t s1 = ror32(w[i-2],17)^ror32(w[i-2],19)^(w[i-2]>>10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=c->state[0],b0=c->state[1],c0=c->state[2],d=c->state[3];
    uint32_t e=c->state[4],f=c->state[5],g=c->state[6],h=c->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = ror32(e,6)^ror32(e,11)^ror32(e,25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = ror32(a,2)^ror32(a,13)^ror32(a,22);
        uint32_t maj = (a & b0) ^ (a & c0) ^ (b0 & c0);
        uint32_t t2 = S0 + maj;
        h=g; g=f; f=e; e=d+t1; d=c0; c0=b0; b0=a; a=t1+t2;
    }
    c->state[0]+=a; c->state[1]+=b0; c->state[2]+=c0; c->state[3]+=d;
    c->state[4]+=e; c->state[5]+=f;  c->state[6]+=g;  c->state[7]+=h;
}

static void sha256_init(struct sha256_ctx *c) {
    static const uint32_t iv[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    memcpy(c->state, iv, sizeof(iv));
    c->bitlen = 0;
    c->buflen = 0;
}

static void sha256_update(struct sha256_ctx *c, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        c->buf[c->buflen++] = data[i];
        if (c->buflen == 64) {
            sha256_block(c, c->buf);
            c->bitlen += 512;
            c->buflen = 0;
        }
    }
}

static void sha256_final(struct sha256_ctx *c, uint8_t out[32]) {
    uint64_t total_bits = c->bitlen + (uint64_t)c->buflen * 8u;
    c->buf[c->buflen++] = 0x80u;
    if (c->buflen > 56) {
        while (c->buflen < 64) c->buf[c->buflen++] = 0;
        sha256_block(c, c->buf);
        c->buflen = 0;
    }
    while (c->buflen < 56) c->buf[c->buflen++] = 0;
    for (int i = 7; i >= 0; i--) c->buf[c->buflen++] = (uint8_t)(total_bits >> (i * 8));
    sha256_block(c, c->buf);
    for (int i = 0; i < 8; i++) {
        out[i*4+0] = (uint8_t)(c->state[i] >> 24);
        out[i*4+1] = (uint8_t)(c->state[i] >> 16);
        out[i*4+2] = (uint8_t)(c->state[i] >> 8);
        out[i*4+3] = (uint8_t)(c->state[i]);
    }
}

static void sha256_hex(const uint8_t h[32], char hex[65]) {
    static const char *hd = "0123456789abcdef";
    for (int i = 0; i < 32; i++) {
        hex[i*2] = hd[h[i] >> 4];
        hex[i*2+1] = hd[h[i] & 0xF];
    }
    hex[64] = '\0';
}

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

static void ulog(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-usbd: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

struct usbd_opts {
    const char *dev_path;
    const char *mtd_dir;            /* default "/dev" (or mock dir in tests) */
    const char *stage_path;         /* default "/tmp/ax513_usb_flash.sqsh" */
    int         mock_mtd;           /* 1 = regular files instead of MTD ioctls (tests) */
    int         allow_exec;         /* 1 = enable EXEC command */
    int         oneshot;            /* 1 = exit on EOF (tests) */
    int         allow_mtd4_overlap; /* 1 = bypass guard for vendor DTB mtd4@0xA30000 overlap bug */
};

struct flash_sess {
    int      active;
    int      slot;           /* 2 (mtd2) or 4 (mtd4) ONLY */
    uint32_t expected_size;
    uint32_t received;
    char     expected_sha[65];
    int      fd;
    struct sha256_ctx sha;
};

struct push_sess {
    int      active;
    int      fd;
    char     path[256];
    char     tmp_path[280];
    uint32_t expected_size;
    uint32_t received;
};

static int read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len && !g_stop) {
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, 500);
        if (pr == 0) continue;
        if (pr < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (pfd.revents & (POLLERR | POLLNVAL)) return -1;
        ssize_t r = read(fd, p + off, len - off);
        if (r < 0) {
            if (errno == EINTR || errno == EAGAIN) continue;
            return -1;
        }
        if (r == 0) return 0; /* EOF */
        off += (size_t)r;
    }
    return (off == len) ? 1 : -1;
}

static int write_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len && !g_stop) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN) { usleep(1000); continue; }
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return (off == len) ? 0 : -1;
}

/* usb_stream.ko uses buflen=8192 and stalls on %512==0 without ZLP; keep USB writes <= 4000 B */
static int write_usb_exact(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len && !g_stop) {
        size_t chunk = len - off;
        if (chunk > 4000u) chunk = 4000u;
        ssize_t w = write(fd, p + off, chunk);
        if (w < 0) {
            if (errno == EINTR || errno == EAGAIN) { usleep(1000); continue; }
            return -1;
        }
        if (w == 0) return -1;
        off += (size_t)w;
    }
    return (off == len) ? 0 : -1;
}

static int send_frame(int fd, uint8_t cmd, uint16_t seq, const void *payload, uint32_t len) {
    ax513_usb_hdr_t h;
    h.magic = AX513_USB_MAGIC;
    h.cmd   = cmd;
    h.flags = 0;
    h.seq   = seq;
    h.len   = len;
    h.crc32 = (payload && len > 0) ? ax513_crc32(payload, len) : 0u;
    if (write_usb_exact(fd, &h, sizeof(h)) != 0) return -1;
    if (payload && len > 0) {
        if (write_usb_exact(fd, payload, len) != 0) return -1;
    }
    return 0;
}

static void run_persist_save(void) {
    if (access("/usr/sbin/ax513-persist-save", X_OK) != 0) return;
    pid_t sp = fork();
    if (sp == 0) {
        execl("/usr/sbin/ax513-persist-save", "ax513-persist-save", (char *)NULL);
        _exit(0);
    } else if (sp > 0) {
        int st = 0;
        (void)waitpid(sp, &st, 0);
    }
}

static int send_err(int fd, uint16_t seq, const char *msg) {
    return send_frame(fd, AXU_RESP_ERR, seq, msg, (uint32_t)strlen(msg));
}

static int send_ok(int fd, uint16_t seq, const char *msg) {
    return send_frame(fd, AXU_RESP_OK, seq, msg, msg ? (uint32_t)strlen(msg) : 0u);
}

static int active_rootfs_slot(void) {
    char cmdline[1024] = {0};
    int fd = open("/proc/cmdline", O_RDONLY | O_CLOEXEC);
    if (fd >= 0) {
        ssize_t n = read(fd, cmdline, sizeof(cmdline) - 1);
        if (n > 0) cmdline[n] = '\0';
        close(fd);
    }
    if (strstr(cmdline, "mtdblock4")) return 4;
    return 2;
}

static int flash_stage_to_mtd(const struct usbd_opts *opt, int slot, uint32_t img_len,
                              const char expected_sha[65], char *err, size_t errsz) {
    if (slot != 2 && slot != 4) {
        snprintf(err, errsz, "refused: only rootfs slots mtd2 or mtd4 may be flashed");
        return -1;
    }
    if (slot == 4 && !opt->mock_mtd && !opt->allow_mtd4_overlap) {
        snprintf(err, errsz,
                 "refused: stock DTB maps mtd4 at 0xA30000 (overlaps kernel2/mtd3); flash --slot 2 instead");
        return -1;
    }
    if (img_len < 4096 || img_len > AX513_ROOTFS_MAX_BYTES) {
        snprintf(err, errsz, "invalid rootfs size %u (max %u)", img_len, AX513_ROOTFS_MAX_BYTES);
        return -1;
    }

    int sfd = open(opt->stage_path, O_RDONLY | O_CLOEXEC);
    if (sfd < 0) {
        snprintf(err, errsz, "open stage failed: %s", strerror(errno));
        return -1;
    }

    /* Check SquashFS LE magic "hsqs" before touching flash */
    uint8_t magic[4] = {0};
    if (read(sfd, magic, 4) != 4 || memcmp(magic, "hsqs", 4) != 0) {
        close(sfd);
        snprintf(err, errsz, "refused: image does not start with SquashFS magic 'hsqs'");
        return -1;
    }
    lseek(sfd, 0, SEEK_SET);

    char mtd_path[128];
    snprintf(mtd_path, sizeof(mtd_path), "%s/mtd%d", opt->mtd_dir, slot);
    int mfd = open(mtd_path, O_RDWR | O_CLOEXEC);
    if (mfd < 0) {
        close(sfd);
        snprintf(err, errsz, "open %s failed: %s", mtd_path, strerror(errno));
        return -1;
    }

    uint32_t erasesize = AX513_ERASE_BLOCK_SIZE;
#ifdef __linux__
    if (!opt->mock_mtd) {
        struct mtd_info_user info;
        if (ioctl(mfd, MEMGETINFO, &info) != 0) {
            snprintf(err, errsz, "MEMGETINFO %s failed: %s", mtd_path, strerror(errno));
            close(mfd); close(sfd);
            return -1;
        }
        if (info.size < img_len || info.erasesize == 0) {
            snprintf(err, errsz, "MTD %s too small (%u < %u)", mtd_path, info.size, img_len);
            close(mfd); close(sfd);
            return -1;
        }
        erasesize = info.erasesize;
    }
#endif

    uint32_t erase_len = (img_len + erasesize - 1u) & ~(erasesize - 1u);
    if (erase_len > AX513_ROOTFS_MAX_BYTES) erase_len = AX513_ROOTFS_MAX_BYTES;

    /* Erase sector by sector */
#ifdef __linux__
    if (!opt->mock_mtd) {
        for (uint32_t off = 0; off < erase_len; off += erasesize) {
            struct erase_info_user ei = { .start = off, .length = erasesize };
            if (ioctl(mfd, MEMERASE, &ei) != 0) {
                snprintf(err, errsz, "MEMERASE @0x%x failed: %s", off, strerror(errno));
                close(mfd); close(sfd);
                return -1;
            }
        }
    }
#endif

    /* Write staged image */
    uint8_t buf[16384];
    uint32_t written = 0;
    lseek(mfd, 0, SEEK_SET);
    while (written < img_len) {
        size_t chunk = (img_len - written > sizeof(buf)) ? sizeof(buf) : (img_len - written);
        ssize_t r = read(sfd, buf, chunk);
        if (r <= 0) {
            snprintf(err, errsz, "short stage read at %u", written);
            close(mfd); close(sfd);
            return -1;
        }
        if (write_exact(mfd, buf, (size_t)r) != 0) {
            snprintf(err, errsz, "flash write failed at %u: %s", written, strerror(errno));
            close(mfd); close(sfd);
            return -1;
        }
        written += (uint32_t)r;
    }
    fsync(mfd);
    close(sfd);

    /* Mandatory full read-back SHA-256 verification */
    lseek(mfd, 0, SEEK_SET);
    struct sha256_ctx rctx;
    sha256_init(&rctx);
    uint32_t verified = 0;
    while (verified < img_len) {
        size_t chunk = (img_len - verified > sizeof(buf)) ? sizeof(buf) : (img_len - verified);
        ssize_t r = read(mfd, buf, chunk);
        if (r <= 0) {
            snprintf(err, errsz, "read-back failed at %u", verified);
            close(mfd);
            return -1;
        }
        sha256_update(&rctx, buf, (size_t)r);
        verified += (uint32_t)r;
    }
    close(mfd);

    uint8_t digest[32];
    char actual_sha[65];
    sha256_final(&rctx, digest);
    sha256_hex(digest, actual_sha);
    if (strcmp(actual_sha, expected_sha) != 0) {
        snprintf(err, errsz, "READ-BACK SHA-256 MISMATCH (got %s expected %s)", actual_sha, expected_sha);
        return -1;
    }
    return 0;
}

static void handle_exec(int fd, uint16_t seq, const char *cmd, uint32_t len, const struct usbd_opts *opt) {
    if (!opt->allow_exec) {
        send_err(fd, seq, "exec disabled");
        return;
    }
    char cbuf[1024];
    if (len == 0 || len >= sizeof(cbuf)) {
        send_err(fd, seq, "invalid command length");
        return;
    }
    memcpy(cbuf, cmd, len);
    cbuf[len] = '\0';

    int pfd[2];
    if (pipe(pfd) != 0) { send_err(fd, seq, "pipe failed"); return; }

    pid_t pid = fork();
    if (pid < 0) {
        close(pfd[0]); close(pfd[1]);
        send_err(fd, seq, "fork failed");
        return;
    }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], STDOUT_FILENO);
        dup2(pfd[1], STDERR_FILENO);
        close(pfd[1]);
        execl("/bin/sh", "sh", "-c", cbuf, (char *)NULL);
        _exit(127);
    }
    close(pfd[1]);

    uint8_t out[32768];
    size_t outlen = 0;
    int64_t deadline = ax513_mono_ms() + 15000;
    while (outlen < sizeof(out)) {
        int64_t rem = deadline - ax513_mono_ms();
        if (rem <= 0) { kill(pid, SIGKILL); break; }
        struct pollfd sp = { .fd = pfd[0], .events = POLLIN, .revents = 0 };
        int pr = poll(&sp, 1, (int)(rem > 500 ? 500 : rem));
        if (pr <= 0) continue;
        ssize_t r = read(pfd[0], out + outlen, sizeof(out) - outlen);
        if (r <= 0) break;
        outlen += (size_t)r;
    }
    close(pfd[0]);
    int status = 0;
    (void)waitpid(pid, &status, 0);
    send_frame(fd, AXU_RESP_OK, seq, out, (uint32_t)outlen);
}

static void handle_pull(int fd, uint16_t seq, const char *path_in, uint32_t len) {
    char path[256];
    if (len == 0 || len >= sizeof(path)) { send_err(fd, seq, "invalid path"); return; }
    memcpy(path, path_in, len);
    path[len] = '\0';

    int f = open(path, O_RDONLY | O_CLOEXEC);
    if (f < 0) { send_err(fd, seq, strerror(errno)); return; }

    uint8_t chunk[4000];
    for (;;) {
        ssize_t r = read(f, chunk, sizeof(chunk));
        if (r < 0) { close(f); send_err(fd, seq, strerror(errno)); return; }
        if (r == 0) break;
        if (send_frame(fd, AXU_RESP_DATA, seq, chunk, (uint32_t)r) != 0) { close(f); return; }
    }
    close(f);
    send_ok(fd, seq, "eof");
}

static void reset_flash(struct flash_sess *fs) {
    if (fs->fd >= 0) { close(fs->fd); fs->fd = -1; }
    fs->active = 0;
}

static void reset_push(struct push_sess *ps) {
    if (ps->fd >= 0) { close(ps->fd); ps->fd = -1; }
    if (ps->tmp_path[0]) unlink(ps->tmp_path);
    ps->active = 0;
    ps->tmp_path[0] = '\0';
}

int main(int argc, char **argv) {
    struct usbd_opts opt = {
        .dev_path   = AX513_DEV_USB_GADGET,
        .mtd_dir    = "/dev",
        .stage_path = "/tmp/ax513_usb_flash.sqsh",
        .mock_mtd           = 0,
        .allow_exec         = 1,
        .oneshot            = 0,
        .allow_mtd4_overlap = 0
    };

    const char *flash_file = NULL;
    const char *flash_sha  = NULL;
    int flash_slot = -1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--dev") && i + 1 < argc)        opt.dev_path = argv[++i];
        else if (!strcmp(argv[i], "--mtd-dir") && i + 1 < argc) opt.mtd_dir = argv[++i];
        else if (!strcmp(argv[i], "--stage") && i + 1 < argc) opt.stage_path = argv[++i];
        else if (!strcmp(argv[i], "--flash-file") && i + 1 < argc) flash_file = argv[++i];
        else if (!strcmp(argv[i], "--slot") && i + 1 < argc)  flash_slot = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--sha256") && i + 1 < argc) flash_sha = argv[++i];
        else if (!strcmp(argv[i], "--mock-mtd"))              opt.mock_mtd = 1;
        else if (!strcmp(argv[i], "--no-exec"))               opt.allow_exec = 0;
        else if (!strcmp(argv[i], "--oneshot"))               opt.oneshot = 1;
        else if (!strcmp(argv[i], "--allow-mtd4-overlap"))    opt.allow_mtd4_overlap = 1;
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-usbd 1.1");
            return 0;
        }
    }

    if (flash_file) {
        if ((flash_slot != 2 && flash_slot != 4) || !flash_sha || strlen(flash_sha) != 64) {
            fprintf(stderr, "ax513-usbd: --flash-file requires --slot <2|4> and 64-hex --sha256\n");
            return 2;
        }
        struct stat st;
        if (stat(flash_file, &st) != 0 || st.st_size < 4096 || (uint64_t)st.st_size > AX513_ROOTFS_MAX_BYTES) {
            fprintf(stderr, "ax513-usbd: invalid image size for %s\n", flash_file);
            return 2;
        }
        /* Pre-verify source file SHA-256 BEFORE touching MTD flash! */
        int sf = open(flash_file, O_RDONLY | O_CLOEXEC);
        if (sf < 0) { perror("open flash_file"); return 2; }
        struct sha256_ctx ctx;
        sha256_init(&ctx);
        uint8_t sbuf[16384];
        for (;;) {
            ssize_t r = read(sf, sbuf, sizeof(sbuf));
            if (r < 0) { close(sf); return 2; }
            if (r == 0) break;
            sha256_update(&ctx, sbuf, (size_t)r);
        }
        close(sf);
        uint8_t dig[32];
        char got_sha[65];
        sha256_final(&ctx, dig);
        sha256_hex(dig, got_sha);
        if (strcmp(got_sha, flash_sha) != 0) {
            fprintf(stderr, "ax513-usbd: source SHA-256 mismatch (%s != %s)\n", got_sha, flash_sha);
            return 3;
        }
        opt.stage_path = flash_file;
        char err[256] = {0};
        if (flash_stage_to_mtd(&opt, flash_slot, (uint32_t)st.st_size, flash_sha, err, sizeof(err)) != 0) {
            fprintf(stderr, "ax513-usbd: flash failed: %s\n", err);
            return 1;
        }
        printf("flashed mtd%d (%lld bytes, sha256 verified)\n", flash_slot, (long long)st.st_size);
        return 0;
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);

    uint8_t *payload = malloc(AX513_USB_MAX_PAYLOAD + 1);
    if (!payload) return 1;

    struct flash_sess fs;
    memset(&fs, 0, sizeof(fs));
    fs.fd = -1;
    struct push_sess ps;
    memset(&ps, 0, sizeof(ps));
    ps.fd = -1;
    int flashed_active_slot = 0;

    while (!g_stop) {
        int fd = open(opt.dev_path, O_RDWR | O_CLOEXEC);
        if (fd < 0) {
            if (opt.oneshot) { free(payload); return 1; }
            usleep(500000);
            continue;
        }
        ulog("listening on %s", opt.dev_path);

        while (!g_stop) {
            ax513_usb_hdr_t h;
            int rr = read_exact(fd, &h, sizeof(h));
            if (rr <= 0) break;

            if (h.magic != AX513_USB_MAGIC || h.len > AX513_USB_MAX_PAYLOAD) {
                send_err(fd, h.seq, "bad frame header");
                break;
            }
            if (h.len > 0) {
                rr = read_exact(fd, payload, h.len);
                if (rr <= 0) break;
                uint32_t crc = ax513_crc32(payload, h.len);
                if (crc != h.crc32) {
                    send_err(fd, h.seq, "crc32 mismatch");
                    continue;
                }
            }
            payload[h.len] = '\0';

            switch (h.cmd) {
            case AXU_CMD_PING:
                send_ok(fd, h.seq, "PONG ax513-open v1.2");
                break;

            case AXU_CMD_INFO: {
                char info[384];
                int active = active_rootfs_slot();
                snprintf(info, sizeof(info),
                         "{\"firmware\":\"ax513-open v1.2\",\"soc\":\"AX513CE\",\"active_slot\":%d,"
                         "\"inactive_slot\":%d,\"rootfs_max\":%u,\"usb_vid\":\"0x18d1\",\"usb_pid\":\"0x0001\"}",
                         active, (active == 2 ? 4 : 2), AX513_ROOTFS_MAX_BYTES);
                send_ok(fd, h.seq, info);
                break;
            }

            case AXU_CMD_EXEC:
                handle_exec(fd, h.seq, (const char *)payload, h.len, &opt);
                break;

            case AXU_CMD_PULL:
                handle_pull(fd, h.seq, (const char *)payload, h.len);
                break;

            case AXU_CMD_PUSH_START: {
                reset_push(&ps);
                /* Format: "<size> <dest_path>" */
                unsigned sz = 0;
                char dest[256] = {0};
                if (sscanf((const char *)payload, "%u %255s", &sz, dest) != 2 || dest[0] != '/') {
                    send_err(fd, h.seq, "push_start expects '<size> <abs_path>'");
                    break;
                }
                snprintf(ps.path, sizeof(ps.path), "%s", dest);
                snprintf(ps.tmp_path, sizeof(ps.tmp_path), "%s.usb.tmp", dest);
                ps.fd = open(ps.tmp_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (ps.fd < 0) {
                    send_err(fd, h.seq, strerror(errno));
                    break;
                }
                ps.expected_size = sz;
                ps.received = 0;
                ps.active = 1;
                send_ok(fd, h.seq, "push_ready");
                break;
            }

            case AXU_CMD_PUSH_DATA:
                if (!ps.active || ps.fd < 0) { send_err(fd, h.seq, "no active push"); break; }
                if (ps.received + h.len > ps.expected_size || write_exact(ps.fd, payload, h.len) != 0) {
                    reset_push(&ps);
                    send_err(fd, h.seq, "push write error");
                    break;
                }
                ps.received += h.len;
                send_ok(fd, h.seq, "ack");
                break;

            case AXU_CMD_PUSH_FINISH:
                if (!ps.active || ps.fd < 0 || ps.received != ps.expected_size) {
                    reset_push(&ps);
                    send_err(fd, h.seq, "push size mismatch");
                    break;
                }
                fsync(ps.fd);
                close(ps.fd);
                ps.fd = -1;
                if (rename(ps.tmp_path, ps.path) != 0) {
                    unlink(ps.tmp_path);
                    ps.active = 0;
                    send_err(fd, h.seq, strerror(errno));
                    break;
                }
                ps.tmp_path[0] = '\0';
                ps.active = 0;
                send_ok(fd, h.seq, "push_ok");
                break;

            case AXU_CMD_FLASH_START: {
                reset_flash(&fs);
                /* Format: "<slot:2|4> <size_bytes> <64hex_sha256>" */
                int slot = 0;
                unsigned sz = 0;
                char sha[65] = {0};
                if (sscanf((const char *)payload, "%d %u %64s", &slot, &sz, sha) != 3 || strlen(sha) != 64) {
                    send_err(fd, h.seq, "flash_start expects '<slot:2|4> <size> <sha256>'");
                    break;
                }
                if (slot != 2 && slot != 4) {
                    send_err(fd, h.seq, "refused: slot must be 2 (mtd2) or 4 (mtd4)");
                    break;
                }
                if (slot == 4 && !opt.mock_mtd && !opt.allow_mtd4_overlap) {
                    send_err(fd, h.seq,
                             "refused: stock DTB maps mtd4 at 0xA30000 (overlaps kernel2/mtd3); use --slot 2");
                    break;
                }
                if (sz < 4096 || sz > AX513_ROOTFS_MAX_BYTES) {
                    send_err(fd, h.seq, "refused: invalid rootfs size");
                    break;
                }
                fs.fd = open(opt.stage_path, O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fs.fd < 0) {
                    send_err(fd, h.seq, strerror(errno));
                    break;
                }
                fs.active = 1;
                fs.slot = slot;
                fs.expected_size = sz;
                fs.received = 0;
                memcpy(fs.expected_sha, sha, 65);
                sha256_init(&fs.sha);
                send_ok(fd, h.seq, "flash_ready");
                break;
            }

            case AXU_CMD_FLASH_DATA:
                if (!fs.active || fs.fd < 0) { send_err(fd, h.seq, "no active flash"); break; }
                if (fs.received + h.len > fs.expected_size || write_exact(fs.fd, payload, h.len) != 0) {
                    reset_flash(&fs);
                    send_err(fd, h.seq, "stage write failed");
                    break;
                }
                sha256_update(&fs.sha, payload, h.len);
                fs.received += h.len;
                send_ok(fd, h.seq, "ack");
                break;

            case AXU_CMD_FLASH_COMMIT: {
                if (!fs.active || fs.fd < 0) { send_err(fd, h.seq, "no active flash"); break; }
                if (fs.received != fs.expected_size) {
                    reset_flash(&fs);
                    send_err(fd, h.seq, "incomplete flash image");
                    break;
                }
                fsync(fs.fd);
                close(fs.fd);
                fs.fd = -1;

                uint8_t digest[32];
                char got_sha[65];
                sha256_final(&fs.sha, digest);
                sha256_hex(digest, got_sha);
                if (strcmp(got_sha, fs.expected_sha) != 0) {
                    fs.active = 0;
                    unlink(opt.stage_path);
                    send_err(fd, h.seq, "staged sha256 mismatch");
                    break;
                }

                /* Flush RAM /mnt/persist BEFORE erasing active rootfs slot (while SquashFS is still intact) */
                if (!opt.mock_mtd && !opt.oneshot && fs.slot == active_rootfs_slot()) {
                    run_persist_save();
                    sync();
                }

                char err[256] = {0};
                int rc = flash_stage_to_mtd(&opt, fs.slot, fs.expected_size, fs.expected_sha, err, sizeof(err));
                fs.active = 0;
                unlink(opt.stage_path);
                if (rc != 0) {
                    send_err(fd, h.seq, err);
                } else {
                    if (!opt.mock_mtd && fs.slot == active_rootfs_slot()) flashed_active_slot = 1;
                    char msg[128];
                    snprintf(msg, sizeof(msg), "flashed mtd%d (%u bytes, sha256 verified)", fs.slot, fs.expected_size);
                    send_ok(fd, h.seq, msg);
                }
                break;
            }

            case AXU_CMD_REBOOT:
                if (!opt.oneshot && !flashed_active_slot) {
                    run_persist_save();
                    sync();
                }
                send_ok(fd, h.seq, "rebooting");
                if (!opt.oneshot) {
                    usleep(150000);
                    sync();
#ifdef __linux__
                    (void)reboot(RB_AUTOBOOT);
#endif
                    execl("/sbin/reboot", "reboot", (char *)NULL);
                }
                break;

            default:
                send_err(fd, h.seq, "unknown command");
                break;
            }
        }

        reset_flash(&fs);
        reset_push(&ps);
        close(fd);
        if (opt.oneshot) break;
        usleep(200000);
    }

    free(payload);
    return 0;
}
