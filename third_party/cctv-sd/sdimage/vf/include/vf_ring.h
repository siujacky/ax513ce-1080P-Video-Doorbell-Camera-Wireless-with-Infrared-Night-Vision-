/* SPDX-License-Identifier: MIT */
/*
 * vf_ring.h - shared-memory frame ring: ONE writer process, any number of reader processes.
 *
 * Carries H.264 access units and JPEG pictures (vf-capture -> vf-rtspd, onvifd snapshots),
 * G.711 / PCM audio frames (vf-audio -> vf-rtspd) and raw NV12 frames (vf-capture -> vf-npu).
 * Spec: vf_ring.md. Profiles: this file (video), vf_audio.h, vf_frames.h.
 *
 * Properties
 *  - The writer never waits for readers and never takes a lock. A slow, stopped or dead reader
 *    cannot slow down or block the writer.
 *  - Readers detect being overtaken ("overrun") per frame, before they use a byte: a per-slot
 *    sequence number (seqlock) plus a monotonic byte position checked after the copy.
 *  - Restart safety (the third-party ring stalled its readers for hours after a writer restart):
 *    a writer never reuses a file. It builds a new file under a temporary name and rename()s it
 *    over the old one, after marking the old one CLOSED. Readers see CLOSED, a changed inode or a
 *    changed generation and reopen. Sequence numbers are only compared within one file.
 *  - No futex, eventfd or timerfd (this kernel has no eventfd/timerfd): readers poll. On the
 *    single Cortex-A7 nobody ever spins on another process: a frame that is being written right
 *    now reads as "not yet", the caller sleeps (poll() timeout) and tries again.
 *  - Fixed little-endian layout with explicit offsets, identical for ARM32 and x86-64 (tests).
 *
 * The functions below are the reference implementation (static inline, header only). Every
 * component uses them; do not re-implement the protocol.
 */
#ifndef VF_RING_H
#define VF_RING_H

#include "vf_common.h"
#include <signal.h>
#include <sys/mman.h>

/* ------------------------------------------------------------------ constants */
#define VF_RING_MAGIC      0x31524656u      /* bytes "VFR1" */
#define VF_RING_ABI_MAJOR  1u               /* incompatible layout change */
#define VF_RING_ABI_MINOR  0u               /* compatible additions (reserved space only) */
#define VF_RING_HDR_SIZE   4096u
#define VF_RING_SLOT_SIZE  64u
#define VF_RING_MIN_SLOTS  8u
#define VF_RING_MAX_SLOTS  4096u
#define VF_RING_MIN_CAP    4096u
#define VF_RING_MAX_CAP    (64u << 20)
#define VF_RING_PARAM_MAX  256u             /* bytes of SPS / PPS kept in the header */
#define VF_RING_NAME_MAX   32u
#define VF_RING_STALE_MS   3000u            /* no heartbeat for this long = writer stalled */
#define VF_RING_RECHECK_MS 1000u            /* readers stat() the path at most this often */
#define VF_RING_HB_MS      500u             /* writers heartbeat at least this often */

/* payload kinds */
#define VF_KIND_H264   1u   /* one Annex-B access unit per frame */
#define VF_KIND_JPEG   2u   /* one JFIF picture (SOI..EOI) per frame */
#define VF_KIND_PCMU   3u   /* G.711 mu-law, mono */
#define VF_KIND_PCMA   4u   /* G.711 A-law, mono */
#define VF_KIND_S16LE  5u   /* signed 16-bit little-endian PCM */
#define VF_KIND_NV21   6u   /* Y plane, then interleaved V/U plane (not what the VPSS gives: see NV12) */
#define VF_KIND_NV12   7u   /* Y plane, then interleaved U/V plane = VPSS pixel format 0, the AI
                               channel (run3: VERIFIED; format 2 is YUV-SP422, VI chn / VPSS pipe) */
#define VF_KIND_RGB888 8u   /* packed R,G,B per pixel (HWC) */
#define VF_KIND_RGBX8888 9u /* packed R,G,B,X per pixel, X = 0: the vendor's NPU input (run3) */
#define VF_KIND_MAX    9u

/* stream ids (header field "stream") */
#define VF_STREAM_MAIN    1u   /* H.264, sensor native 2304x1728 */
#define VF_STREAM_VIEW    2u   /* H.264, 960x720 (tablet / ONVIF default) */
#define VF_STREAM_SNAP    3u   /* JPEG snapshots */
#define VF_STREAM_AI      4u   /* raw frames for vf-npu (vf_frames.h) */
#define VF_STREAM_MIC     5u   /* G.711 microphone (vf_audio.h) */
#define VF_STREAM_MIC_PCM 6u   /* 16-bit PCM microphone, optional (vf_audio.h) */

/* writer state */
#define VF_RS_INIT   0u
#define VF_RS_LIVE   1u
#define VF_RS_CLOSED 2u

/* frame flags (slot "flags") */
#define VF_FF_KEY     0x0001u  /* decoder can start here: H.264 IDR AU; every JPEG/audio/raw frame */
#define VF_FF_PARAMS  0x0002u  /* this H.264 AU carries SPS + PPS */
#define VF_FF_DISCONT 0x0004u  /* frames were lost before this one (upstream drop, restart, reconfig) */
#define VF_FF_NIGHT   0x0008u  /* captured in night mode (IR-cut out, IR light, mono) */
#define VF_FF_CONFIG  0x0010u  /* stream description changed at this frame (re-read vf_ring_get_desc) */

/* return codes (negative errno values are system errors) */
#define VF_RING_OK          0
#define VF_RING_E_OVERRUN  (-1001)  /* reader was overtaken: position moved forward, f->lost frames lost */
#define VF_RING_E_TOOBIG   (-1002)  /* frame larger than the caller's buffer (skipped) / writer refused */
#define VF_RING_E_GONE     (-1003)  /* writer closed or replaced the ring: close and reopen */
#define VF_RING_E_BADFMT   (-1004)  /* not a vf ring, or incompatible ABI */
#define VF_RING_E_NOTREADY (-1005)  /* ring file exists but is not live (writer starting / stopped) */
#define VF_RING_E_STALE    (-1006)  /* vf_ring_alive(): writer heartbeat older than VF_RING_STALE_MS */

/* seek targets */
#define VF_SEEK_NEWEST 0  /* the newest committed frame is read next */
#define VF_SEEK_NEXT   1  /* only frames committed after this call */
#define VF_SEEK_KEY    2  /* the newest key frame still in the ring, else wait for the next one */
#define VF_SEEK_OLDEST 3  /* the oldest frame still intact */

/* ------------------------------------------------------------------ shared layout */
struct vf_ring_slot {              /* 64 bytes; nslots of them at file offset VF_RING_HDR_SIZE */
    uint32_t seq;                  /*  0  0 = empty / being rewritten; else this frame's sequence */
    uint32_t flags;                /*  4  VF_FF_* */
    uint32_t off;                  /*  8  payload offset in the data area */
    uint32_t len;                  /* 12  payload bytes */
    uint32_t pos;                  /* 16  byte position of the payload start (mod 2^32), see spec */
    uint32_t src_seq;              /* 20  source frame number (encoder seq, VPSS time_ref, ...) */
    uint64_t pts;                  /* 24  presentation time in clock_rate units */
    uint64_t mono_us;              /* 32  capture time, CLOCK_MONOTONIC microseconds */
    uint32_t meta[6];              /* 40  kind specific (vf_frames.h, vf_audio.h); 0 if unused */
};

struct vf_ring_hdr {               /* the first 4096 bytes of the file */
    /* identity: written once, before the file is renamed into place */
    uint32_t magic;                /*    0 VF_RING_MAGIC (written last at creation) */
    uint16_t abi_major;            /*    4 */
    uint16_t abi_minor;            /*    6 */
    uint32_t hdr_size;             /*    8 4096 */
    uint32_t slot_size;            /*   12 64 */
    uint32_t nslots;               /*   16 power of two */
    uint32_t data_off;             /*   20 file offset of the data area (4 KiB aligned) */
    uint32_t data_cap;             /*   24 bytes in the data area */
    uint32_t file_size;            /*   28 data_off + data_cap */
    uint32_t kind;                 /*   32 VF_KIND_* */
    uint32_t stream;               /*   36 VF_STREAM_* */
    uint32_t clock_rate;           /*   40 pts units per second (90000 video, sample rate audio) */
    uint32_t gen;                  /*   44 writer generation (changes with every writer start) */
    uint32_t writer_pid;           /*   48 */
    uint32_t max_frame;            /*   52 largest frame the writer accepts (<= data_cap / 2) */
    uint64_t created_mono_us;      /*   56 */
    char     name[VF_RING_NAME_MAX]; /* 64 file name, e.g. "main.h264" */
    /* hot fields: written by the writer while LIVE */
    uint32_t state;                /*   96 VF_RS_* */
    uint32_t head_seq;             /*  100 newest committed frame (0 = none yet) */
    uint32_t reserve_pos;          /*  104 end of the reserved byte range; advanced BEFORE payload writes */
    uint32_t write_pos;            /*  108 end of the committed byte range */
    uint32_t key_seq;              /*  112 newest key frame (0 = none) */
    uint32_t hb_mono_ms;           /*  116 writer heartbeat, CLOCK_MONOTONIC ms mod 2^32 */
    uint32_t frames;               /*  120 frames committed (mod 2^32) */
    uint32_t bytes_lo;             /*  124 payload bytes committed (informational, may tear) */
    uint32_t bytes_hi;             /*  128 */
    uint32_t drop_oversize;        /*  132 frames refused: larger than max_frame */
    uint32_t drop_source;          /*  136 frames lost before the ring (encoder overflow, ...) */
    uint32_t hot_rsv[13];          /*  140 .. 191 zero */
    /* stream description, seqlock'd by desc_gen (even = consistent) */
    uint32_t desc_gen;             /*  192 */
    uint32_t width;                /*  196 pixels (video / raw / jpeg) */
    uint32_t height;               /*  200 */
    uint32_t fps_num;              /*  204 nominal frame rate = fps_num / fps_den */
    uint32_t fps_den;              /*  208 */
    uint32_t bitrate_kbps;         /*  212 target / cap (informational) */
    uint32_t gop;                  /*  216 frames from key frame to key frame (H.264) */
    uint32_t pix_fmt;              /*  220 raw frames: VF_KIND_NV12 (AI) / NV21 / RGB888 / RGBX8888 */
    uint32_t stride;               /*  224 raw frames: bytes per luma row */
    uint32_t channels;             /*  228 audio */
    uint32_t frame_samples;        /*  232 audio: samples per frame */
    uint16_t sps_len;              /*  236 H.264 SPS NAL (no start code), 0 = unknown */
    uint16_t pps_len;              /*  238 H.264 PPS NAL */
    uint8_t  sps[VF_RING_PARAM_MAX]; /* 240 */
    uint8_t  pps[VF_RING_PARAM_MAX]; /* 496 */
    uint8_t  desc_rsv[272];        /*  752 .. 1023 zero */
    uint8_t  rsv[3072];            /* 1024 .. 4095 zero: room for minor versions */
};

_Static_assert(sizeof(struct vf_ring_slot) == VF_RING_SLOT_SIZE, "slot = 64 bytes");
_Static_assert(offsetof(struct vf_ring_slot, pts) == 24, "slot.pts");
_Static_assert(offsetof(struct vf_ring_slot, meta) == 40, "slot.meta");
_Static_assert(sizeof(struct vf_ring_hdr) == VF_RING_HDR_SIZE, "header = 4096 bytes");
_Static_assert(offsetof(struct vf_ring_hdr, created_mono_us) == 56, "hdr.created_mono_us");
_Static_assert(offsetof(struct vf_ring_hdr, state) == 96, "hdr.state");
_Static_assert(offsetof(struct vf_ring_hdr, hb_mono_ms) == 116, "hdr.hb_mono_ms");
_Static_assert(offsetof(struct vf_ring_hdr, desc_gen) == 192, "hdr.desc_gen");
_Static_assert(offsetof(struct vf_ring_hdr, sps) == 240, "hdr.sps");
_Static_assert(offsetof(struct vf_ring_hdr, pps) == 496, "hdr.pps");
_Static_assert(offsetof(struct vf_ring_hdr, rsv) == 1024, "hdr.rsv");

/* ------------------------------------------------------------------ video profile
 * Ring files of vf-capture in <rundir>/ring/. Sizes: ARCHITECTURE.md "Memory budget". */
#define VF_RING_MAIN "main.h264"       /* VF_STREAM_MAIN, 90 kHz */
#define VF_RING_VIEW "view.h264"       /* VF_STREAM_VIEW, 90 kHz */
#define VF_RING_SNAP "snap.jpg"        /* VF_STREAM_SNAP, 90 kHz */
#define VF_RING_MAIN_SLOTS 256u
#define VF_RING_MAIN_CAP   (2u << 20)
#define VF_RING_MAIN_MAXF  (1u << 20)
#define VF_RING_VIEW_SLOTS 256u
#define VF_RING_VIEW_CAP   (1u << 20)
#define VF_RING_VIEW_MAXF  (512u << 10)
#define VF_RING_SNAP_SLOTS 16u
#define VF_RING_SNAP_CAP   (1u << 20)
#define VF_RING_SNAP_MAXF  (512u << 10)
#define VF_CLOCK_VIDEO     90000u

/* ------------------------------------------------------------------ API types (not shared) */
struct vf_frame {                  /* one frame's metadata, filled by the reader / given to the writer */
    uint32_t seq;                  /* reader: sequence in this ring */
    uint32_t flags;                /* VF_FF_* */
    uint32_t len;                  /* payload bytes */
    uint32_t src_seq;
    uint64_t pts;                  /* clock_rate units */
    uint64_t mono_us;              /* CLOCK_MONOTONIC capture time */
    uint32_t meta[6];
    uint32_t lost;                 /* reader: frames lost by the overrun this call reports */
    uint32_t pos_;                 /* internal: byte position (vf_ring_peek/vf_ring_valid) */
};

struct vf_ring_desc {              /* stream description (vf_ring_set_desc / vf_ring_get_desc) */
    uint32_t width, height, fps_num, fps_den, bitrate_kbps, gop;
    uint32_t pix_fmt, stride, channels, frame_samples;
    uint16_t sps_len, pps_len;
    uint8_t  sps[VF_RING_PARAM_MAX], pps[VF_RING_PARAM_MAX];
};

struct vf_ring_cfg {               /* writer configuration */
    const char *name;              /* file name in the ring directory, < 32 chars, e.g. VF_RING_MAIN */
    uint32_t kind, stream, clock_rate;
    uint32_t nslots;               /* power of two, 8 .. 4096; more than the frames data_cap holds */
    uint32_t data_cap;             /* bytes */
    uint32_t max_frame;            /* 0 = data_cap / 2 */
    uint32_t gen;                  /* 0 = VF_GEN from the environment, else old file's gen + 1 */
    const struct vf_ring_desc *desc; /* optional initial description */
    uint32_t first_seq, first_pos; /* tests only (wrap-around); 0 = defaults */
};

struct vf_ring_w {                 /* writer handle */
    uint8_t *base;
    struct vf_ring_hdr *h;
    struct vf_ring_slot *slots;
    uint8_t *data;
    uint32_t map_size, mask, cap, max_frame;
    uint32_t next_seq;             /* sequence of the next frame */
    uint32_t wr_off, wr_pos;       /* where the next frame starts */
    uint32_t res_off, res_pos, res_len; /* open reservation (res_len 0 = none) */
    uint64_t bytes;
};

struct vf_ring_r {                 /* reader handle */
    const uint8_t *base;
    const struct vf_ring_hdr *h;
    const struct vf_ring_slot *slots;
    const uint8_t *data;
    uint32_t map_size, mask, cap, max_frame, kind, gen;
    uint32_t next;                 /* next sequence to read; 0 = not positioned yet */
    int      wait_key;             /* skip frames until a VF_FF_KEY frame */
    uint32_t lost_total;           /* frames lost to overruns since open */
    uint32_t skipped_total;        /* frames skipped while waiting for a key frame */
    uint32_t last_stat_ms;
    dev_t    dev;
    ino_t    ino;
    char     path[112];
};

/* ------------------------------------------------------------------ internals */
#define VF__LOAD_ACQ(p)     __atomic_load_n((p), __ATOMIC_ACQUIRE)
#define VF__LOAD_RLX(p)     __atomic_load_n((p), __ATOMIC_RELAXED)
#define VF__STORE_REL(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define VF__STORE_RLX(p, v) __atomic_store_n((p), (v), __ATOMIC_RELAXED)
#define VF__FENCE_ACQ()     __atomic_thread_fence(__ATOMIC_ACQUIRE)
#define VF__FENCE_REL()     __atomic_thread_fence(__ATOMIC_RELEASE)

static inline uint32_t vf__seq_next(uint32_t s) { s++; return s ? s : 1u; }  /* 0 is never a sequence */
static inline uint32_t vf__align4k(uint32_t v) { return (v + 4095u) & ~4095u; }
static inline int vf__pow2(uint32_t v) { return v && !(v & (v - 1u)); }

static inline int vf_ring_path(char *out, size_t n, const char *name)
{
    return vf_path(out, n, VF_SUB_RING, name);
}

/* Mark an existing ring file CLOSED (its writer is gone or being replaced); returns its gen. */
static inline uint32_t vf__ring_retire(const char *path)
{
    int fd = open(path, O_RDWR | O_CLOEXEC);
    if (fd < 0)
        return 0;
    uint32_t gen = 0;
    struct stat st;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_size >= (off_t)VF_RING_HDR_SIZE) {
        void *m = mmap(NULL, VF_RING_HDR_SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
        if (m != MAP_FAILED) {
            struct vf_ring_hdr *h = (struct vf_ring_hdr *)m;
            if (VF__LOAD_ACQ(&h->magic) == VF_RING_MAGIC && h->abi_major == VF_RING_ABI_MAJOR) {
                gen = h->gen;
                VF__STORE_REL(&h->state, VF_RS_CLOSED);
            }
            munmap(m, VF_RING_HDR_SIZE);
        }
    }
    close(fd);
    return gen;
}

/* Remove "<name>.tmp<pid>" leftovers of writers that died between create and rename. */
static inline void vf__ring_clean_tmp(const char *path)
{
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path || (size_t)(slash - path) >= 128)
        return;
    char dir[128];
    memcpy(dir, path, (size_t)(slash - path));
    dir[slash - path] = 0;
    const char *base = slash + 1;
    size_t bl = strlen(base);
    DIR *d = opendir(dir);
    if (!d)
        return;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *n = e->d_name;
        if (strncmp(n, base, bl) != 0 || strncmp(n + bl, ".tmp", 4) != 0)
            continue;
        char *end;
        long pid = strtol(n + bl + 4, &end, 10);
        if (*end || pid <= 0 || pid == (long)getpid())
            continue;
        if (kill((pid_t)pid, 0) == 0 || errno != ESRCH)
            continue;                /* its writer still runs (or cannot be checked): leave it */
        char p[256];
        if (snprintf(p, sizeof p, "%s/%s", dir, n) < (int)sizeof p)
            unlink(p);
    }
    closedir(d);
}

static inline void vf__desc_store(struct vf_ring_hdr *h, const struct vf_ring_desc *d)
{
    h->width = d->width;
    h->height = d->height;
    h->fps_num = d->fps_num;
    h->fps_den = d->fps_den;
    h->bitrate_kbps = d->bitrate_kbps;
    h->gop = d->gop;
    h->pix_fmt = d->pix_fmt;
    h->stride = d->stride;
    h->channels = d->channels;
    h->frame_samples = d->frame_samples;
    uint16_t sl = d->sps_len <= VF_RING_PARAM_MAX ? d->sps_len : 0;
    uint16_t pl = d->pps_len <= VF_RING_PARAM_MAX ? d->pps_len : 0;
    memcpy(h->sps, d->sps, sl);
    memcpy(h->pps, d->pps, pl);
    h->sps_len = sl;
    h->pps_len = pl;
}

/* ------------------------------------------------------------------ writer */

/* Create (or replace) the ring <path>. The old file, if any, is marked CLOSED first; the new
 * one is complete before it appears under <path>. Returns 0 or a negative code. */
static inline int vf_ring_create(struct vf_ring_w *w, const char *path, const struct vf_ring_cfg *c)
{
    memset(w, 0, sizeof *w);
    if (!c || !c->name || !c->name[0] || strlen(c->name) >= VF_RING_NAME_MAX || !c->kind ||
        c->kind > VF_KIND_MAX || !c->clock_rate || !vf__pow2(c->nslots) ||
        c->nslots < VF_RING_MIN_SLOTS || c->nslots > VF_RING_MAX_SLOTS ||
        c->data_cap < VF_RING_MIN_CAP || c->data_cap > VF_RING_MAX_CAP ||
        c->max_frame > c->data_cap / 2u)
        return -EINVAL;
    uint32_t data_off = vf__align4k(VF_RING_HDR_SIZE + c->nslots * VF_RING_SLOT_SIZE);
    uint32_t size = data_off + c->data_cap;

    char tmp[160];
    if (snprintf(tmp, sizeof tmp, "%s.tmp%ld", path, (long)getpid()) >= (int)sizeof tmp)
        return -ENAMETOOLONG;
    uint32_t old_gen = vf__ring_retire(path);
    uint32_t gen = c->gen ? c->gen : vf_gen_env();
    if (!gen)
        gen = (old_gen + 1u) ? old_gen + 1u : 1u;

    vf__ring_clean_tmp(path);
    unlink(tmp);
    int fd = open(tmp, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0)
        return -errno;
    if (ftruncate(fd, (off_t)size) != 0) {
        int e = errno;
        close(fd);
        unlink(tmp);
        return -e;
    }
    void *m = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    int e = errno;
    close(fd);
    if (m == MAP_FAILED) {
        unlink(tmp);
        return -e;
    }
    struct vf_ring_hdr *h = (struct vf_ring_hdr *)m;   /* ftruncate() zero-filled everything */
    h->abi_major = VF_RING_ABI_MAJOR;
    h->abi_minor = VF_RING_ABI_MINOR;
    h->hdr_size = VF_RING_HDR_SIZE;
    h->slot_size = VF_RING_SLOT_SIZE;
    h->nslots = c->nslots;
    h->data_off = data_off;
    h->data_cap = c->data_cap;
    h->file_size = size;
    h->kind = c->kind;
    h->stream = c->stream;
    h->clock_rate = c->clock_rate;
    h->gen = gen;
    h->writer_pid = (uint32_t)getpid();
    h->max_frame = c->max_frame ? c->max_frame : c->data_cap / 2u;
    h->created_mono_us = vf_mono_us();
    memcpy(h->name, c->name, strlen(c->name));
    h->state = VF_RS_INIT;
    h->reserve_pos = h->write_pos = c->first_pos;
    if (c->desc)
        vf__desc_store(h, c->desc);
    VF__STORE_REL(&h->magic, VF_RING_MAGIC);
    if (rename(tmp, path) != 0) {
        e = errno;
        munmap(m, size);
        unlink(tmp);
        return -e;
    }
    w->base = (uint8_t *)m;
    w->h = h;
    w->slots = (struct vf_ring_slot *)(w->base + VF_RING_HDR_SIZE);
    w->data = w->base + data_off;
    w->map_size = size;
    w->mask = c->nslots - 1u;
    w->cap = c->data_cap;
    w->max_frame = h->max_frame;
    w->next_seq = c->first_seq ? c->first_seq : 1u;
    w->wr_pos = c->first_pos;
    VF__STORE_RLX(&h->hb_mono_ms, vf_mono_ms32());
    VF__STORE_REL(&h->state, VF_RS_LIVE);
    return 0;
}

/* Reserve len contiguous payload bytes for the next frame and return where to write them
 * (e.g. the encoder packs of one access unit, copied one after the other). NULL: len is 0 or
 * larger than max_frame (counted in drop_oversize). The frame becomes visible at commit. */
static inline void *vf_ring_reserve(struct vf_ring_w *w, uint32_t len)
{
    if (!w->h || len == 0)
        return NULL;
    if (len > w->max_frame) {
        VF__STORE_RLX(&w->h->drop_oversize, VF__LOAD_RLX(&w->h->drop_oversize) + 1u);
        return NULL;
    }
    uint32_t off = w->wr_off, pos = w->wr_pos;
    if (len > w->cap - off) {        /* does not fit before the end: skip the tail */
        pos += w->cap - off;
        off = 0;
    }
    /* the slot this frame will use: its old frame dies now */
    VF__STORE_RLX(&w->slots[w->next_seq & w->mask].seq, 0u);
    uint32_t rp = pos + len;
    if ((int32_t)(rp - VF__LOAD_RLX(&w->h->reserve_pos)) > 0)
        VF__STORE_RLX(&w->h->reserve_pos, rp);
    VF__FENCE_REL();                 /* reserve_pos + slot invalidation before any payload byte */
    w->res_off = off;
    w->res_pos = pos;
    w->res_len = len;
    return w->data + off;
}

/* Publish the reserved frame with its first len (<= reserved) bytes. Returns the sequence. */
static inline int64_t vf_ring_commit(struct vf_ring_w *w, uint32_t len, const struct vf_frame *f)
{
    if (!w->h || !w->res_len || len == 0 || len > w->res_len)
        return -EINVAL;
    uint32_t seq = w->next_seq;
    struct vf_ring_slot *s = &w->slots[seq & w->mask];
    s->flags = f->flags;
    s->off = w->res_off;
    s->len = len;
    s->pos = w->res_pos;
    s->src_seq = f->src_seq;
    s->pts = f->pts;
    s->mono_us = f->mono_us;
    memcpy(s->meta, f->meta, sizeof s->meta);
    VF__STORE_REL(&s->seq, seq);     /* payload and fields become valid together */
    w->wr_off = w->res_off + len;
    w->wr_pos = w->res_pos + len;
    w->res_len = 0;
    w->bytes += len;
    struct vf_ring_hdr *h = w->h;
    if (f->flags & VF_FF_KEY)
        VF__STORE_REL(&h->key_seq, seq);
    VF__STORE_RLX(&h->frames, VF__LOAD_RLX(&h->frames) + 1u);
    VF__STORE_RLX(&h->bytes_lo, (uint32_t)w->bytes);
    VF__STORE_RLX(&h->bytes_hi, (uint32_t)(w->bytes >> 32));
    VF__STORE_REL(&h->write_pos, w->wr_pos);
    VF__STORE_REL(&h->head_seq, seq);
    VF__STORE_RLX(&h->hb_mono_ms, vf_mono_ms32());
    w->next_seq = vf__seq_next(seq);
    return seq;
}

/* Give up an open reservation (nothing becomes visible; the reused slot's old frame is lost). */
static inline void vf_ring_abort(struct vf_ring_w *w) { w->res_len = 0; }

/* reserve + copy + commit */
static inline int64_t vf_ring_put(struct vf_ring_w *w, const void *data, uint32_t len,
                                  const struct vf_frame *f)
{
    void *p = vf_ring_reserve(w, len);
    if (!p)
        return w->h ? VF_RING_E_TOOBIG : -EINVAL;
    memcpy(p, data, len);
    return vf_ring_commit(w, len, f);
}

/* Update the stream description (seqlock). Set VF_FF_CONFIG on the next frame after a change. */
static inline void vf_ring_set_desc(struct vf_ring_w *w, const struct vf_ring_desc *d)
{
    struct vf_ring_hdr *h = w->h;
    uint32_t g = VF__LOAD_RLX(&h->desc_gen) & ~1u;
    VF__STORE_RLX(&h->desc_gen, g + 1u);
    VF__FENCE_REL();
    vf__desc_store(h, d);
    VF__STORE_REL(&h->desc_gen, g + 2u);
}

/* The writer's view of its current stream description (no seqlock needed: only the writer
 * changes it). Typical use: compare the parameter sets of a new IDR with the published ones and
 * call vf_ring_set_desc() only when they changed. 0, or -EINVAL without a ring. */
static inline int vf_ring_get_desc_w(const struct vf_ring_w *w, struct vf_ring_desc *d)
{
    const struct vf_ring_hdr *h = w->h;
    if (!h)
        return -EINVAL;
    memset(d, 0, sizeof *d);
    d->width = h->width;
    d->height = h->height;
    d->fps_num = h->fps_num;
    d->fps_den = h->fps_den;
    d->bitrate_kbps = h->bitrate_kbps;
    d->gop = h->gop;
    d->pix_fmt = h->pix_fmt;
    d->stride = h->stride;
    d->channels = h->channels;
    d->frame_samples = h->frame_samples;
    d->sps_len = h->sps_len <= VF_RING_PARAM_MAX ? h->sps_len : 0;
    d->pps_len = h->pps_len <= VF_RING_PARAM_MAX ? h->pps_len : 0;
    memcpy(d->sps, h->sps, d->sps_len);
    memcpy(d->pps, h->pps, d->pps_len);
    return 0;
}

/* Frames lost before the ring (e.g. encoder overflow); mark the next frame VF_FF_DISCONT. */
static inline void vf_ring_note_drop(struct vf_ring_w *w, uint32_t n)
{
    VF__STORE_RLX(&w->h->drop_source, VF__LOAD_RLX(&w->h->drop_source) + n);
}

/* Heartbeat: call at least every VF_RING_HB_MS while no frames are committed (JPEG at 1 fps,
 * paused streams), so readers can tell "quiet" from "writer stalled". */
static inline void vf_ring_heartbeat(struct vf_ring_w *w)
{
    if (w->h)
        VF__STORE_RLX(&w->h->hb_mono_ms, vf_mono_ms32());
}

/* Clean stop: state CLOSED (readers reopen later), unmap. The file stays. */
static inline void vf_ring_close(struct vf_ring_w *w)
{
    if (!w->h)
        return;
    VF__STORE_REL(&w->h->state, VF_RS_CLOSED);
    munmap(w->base, w->map_size);
    memset(w, 0, sizeof *w);
}

/* ------------------------------------------------------------------ reader */

static inline void vf_ring_close_r(struct vf_ring_r *r)
{
    if (r->base)
        munmap((void *)r->base, r->map_size);
    memset(r, 0, sizeof *r);
}

/* Map the ring at <path> read-only and check it. 0, VF_RING_E_NOTREADY (absent / starting /
 * closed: retry later), VF_RING_E_BADFMT, or -errno. The reader starts unpositioned: the first
 * vf_ring_read() goes to the newest key frame (H.264) or the newest frame (other kinds). */
static inline int vf_ring_open(struct vf_ring_r *r, const char *path)
{
    memset(r, 0, sizeof *r);
    if (strlen(path) >= sizeof r->path)
        return -ENAMETOOLONG;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return errno == ENOENT ? VF_RING_E_NOTREADY : -errno;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < (off_t)VF_RING_HDR_SIZE ||
        st.st_size > (off_t)(VF_RING_MAX_CAP + (1u << 20))) {
        close(fd);
        return VF_RING_E_BADFMT;
    }
    uint32_t size = (uint32_t)st.st_size;
    void *m = mmap(NULL, size, PROT_READ, MAP_SHARED, fd, 0);
    int e = errno;
    close(fd);
    if (m == MAP_FAILED)
        return -e;
    const struct vf_ring_hdr *h = (const struct vf_ring_hdr *)m;
    int bad = VF__LOAD_ACQ(&h->magic) != VF_RING_MAGIC || h->abi_major != VF_RING_ABI_MAJOR ||
              h->hdr_size != VF_RING_HDR_SIZE || h->slot_size != VF_RING_SLOT_SIZE ||
              !vf__pow2(h->nslots) || h->nslots < VF_RING_MIN_SLOTS || h->nslots > VF_RING_MAX_SLOTS ||
              h->data_cap < VF_RING_MIN_CAP || h->data_cap > VF_RING_MAX_CAP ||
              h->data_off != vf__align4k(VF_RING_HDR_SIZE + h->nslots * VF_RING_SLOT_SIZE) ||
              h->file_size != h->data_off + h->data_cap || h->file_size != size ||
              !h->max_frame || h->max_frame > h->data_cap / 2u || !h->kind || h->kind > VF_KIND_MAX;
    if (bad) {
        munmap(m, size);
        return VF_RING_E_BADFMT;
    }
    if (VF__LOAD_ACQ(&h->state) != VF_RS_LIVE) {
        munmap(m, size);
        return VF_RING_E_NOTREADY;
    }
    r->base = (const uint8_t *)m;
    r->h = h;
    r->slots = (const struct vf_ring_slot *)(r->base + VF_RING_HDR_SIZE);
    r->data = r->base + h->data_off;
    r->map_size = size;
    r->mask = h->nslots - 1u;
    r->cap = h->data_cap;
    r->max_frame = h->max_frame;
    r->kind = h->kind;
    r->gen = h->gen;
    r->dev = st.st_dev;
    r->ino = st.st_ino;
    r->last_stat_ms = vf_mono_ms32();
    memcpy(r->path, path, strlen(path) + 1);
    return 0;
}

/* Liveness: VF_RING_OK, VF_RING_E_STALE (no heartbeat for VF_RING_STALE_MS: writer hung or
 * dead, nothing replaced it yet; keep waiting) or VF_RING_E_GONE (closed / replaced / deleted:
 * vf_ring_close_r() + vf_ring_open() again). Cheap; call it every poll round. */
static inline int vf_ring_alive(struct vf_ring_r *r, uint32_t now_ms)
{
    if (!r->h || VF__LOAD_ACQ(&r->h->state) != VF_RS_LIVE)
        return VF_RING_E_GONE;
    if ((uint32_t)(now_ms - r->last_stat_ms) >= VF_RING_RECHECK_MS) {
        r->last_stat_ms = now_ms;
        struct stat st;
        if (stat(r->path, &st) != 0 || st.st_ino != r->ino || st.st_dev != r->dev)
            return VF_RING_E_GONE;
    }
    if ((uint32_t)(now_ms - VF__LOAD_RLX(&r->h->hb_mono_ms)) > VF_RING_STALE_MS)
        return VF_RING_E_STALE;
    return VF_RING_OK;
}

/* 1 if frame `seq` is still intact in the ring (slot and bytes not reused). */
static inline int vf__ring_intact(const struct vf_ring_r *r, uint32_t seq)
{
    const struct vf_ring_slot *s = &r->slots[seq & r->mask];
    if (VF__LOAD_ACQ(&s->seq) != seq)
        return 0;
    uint32_t pos = s->pos;
    VF__FENCE_ACQ();
    return VF__LOAD_RLX(&s->seq) == seq &&
           (uint32_t)(VF__LOAD_RLX(&r->h->reserve_pos) - pos) <= r->cap;
}

static inline void vf_ring_seek(struct vf_ring_r *r, int where)
{
    uint32_t head = VF__LOAD_ACQ(&r->h->head_seq);
    r->wait_key = 0;
    switch (where) {
    case VF_SEEK_NEXT:
        r->next = head ? vf__seq_next(head) : 1u;
        break;
    case VF_SEEK_KEY: {
        uint32_t k = VF__LOAD_ACQ(&r->h->key_seq);
        if (k && vf__ring_intact(r, k) && (int32_t)(head - k) >= 0) {
            r->next = k;
        } else {
            r->next = head ? vf__seq_next(head) : 1u;
            r->wait_key = 1;
        }
        break;
    }
    case VF_SEEK_OLDEST: {
        uint32_t s = head, oldest = 0;
        for (uint32_t i = 0; s && i < r->mask && vf__ring_intact(r, s); i++) {
            oldest = s;
            s--;
        }
        r->next = oldest ? oldest : (head ? vf__seq_next(head) : 1u);
        break;
    }
    default: /* VF_SEEK_NEWEST */
        r->next = head ? head : 1u;
        break;
    }
}

/* overtaken: jump forward (H.264: newest intact key frame, else wait for the next one) */
static inline int vf__ring_resync(struct vf_ring_r *r, struct vf_frame *f)
{
    uint32_t old = r->next;
    if (r->kind == VF_KIND_H264)
        vf_ring_seek(r, VF_SEEK_KEY);
    else
        vf_ring_seek(r, VF_SEEK_NEWEST);
    uint32_t lost = (int32_t)(r->next - old) > 0 ? r->next - old : 0;
    r->lost_total += lost;
    f->lost = lost;
    return VF_RING_E_OVERRUN;
}

/* Common part of read/peek: find the next deliverable frame and its slot fields. Returns 1
 * (f filled, *off set), 0 (nothing new) or a negative code. */
static inline int vf__ring_next(struct vf_ring_r *r, struct vf_frame *f, uint32_t *off)
{
    memset(f, 0, sizeof *f);
    if (!r->h || VF__LOAD_ACQ(&r->h->state) != VF_RS_LIVE)
        return VF_RING_E_GONE;
    for (uint32_t guard = 0; guard < 2u * VF_RING_MAX_SLOTS; guard++) {
        uint32_t head = VF__LOAD_ACQ(&r->h->head_seq);
        if (!head)
            return 0;
        if (!r->next) {
            vf_ring_seek(r, r->kind == VF_KIND_H264 ? VF_SEEK_KEY : VF_SEEK_NEWEST);
            continue;
        }
        int32_t d = (int32_t)(head - r->next);
        if (d < 0) {
            if (d < -1)                    /* cannot happen within one file: be safe */
                return vf__ring_resync(r, f);
            return 0;                      /* caught up */
        }
        if ((uint32_t)d >= r->mask)        /* about to be overwritten / already reused */
            return vf__ring_resync(r, f);
        const struct vf_ring_slot *s = &r->slots[r->next & r->mask];
        if (VF__LOAD_ACQ(&s->seq) != r->next)
            return vf__ring_resync(r, f);
        uint32_t flags = s->flags, o = s->off, len = s->len, pos = s->pos;
        if (r->wait_key && !(flags & VF_FF_KEY)) {
            VF__FENCE_ACQ();
            if (VF__LOAD_RLX(&s->seq) != r->next)
                return vf__ring_resync(r, f);
            r->next = vf__seq_next(r->next);
            r->skipped_total++;
            continue;
        }
        f->seq = r->next;
        f->flags = flags;
        f->len = len;
        f->src_seq = s->src_seq;
        f->pts = s->pts;
        f->mono_us = s->mono_us;
        memcpy(f->meta, s->meta, sizeof f->meta);
        f->pos_ = pos;
        VF__FENCE_ACQ();
        if (VF__LOAD_RLX(&s->seq) != r->next)   /* fields torn: the slot is being reused */
            return vf__ring_resync(r, f);
        if (!len || len > r->max_frame || o > r->cap || len > r->cap - o)
            return vf__ring_resync(r, f);      /* inconsistent: treat like an overrun */
        *off = o;
        return 1;
    }
    return 0;
}

/* Copy the next frame into buf. Returns the byte count (> 0, f filled), 0 (nothing new: sleep
 * and call again), VF_RING_E_OVERRUN (reader was overtaken; f->lost frames lost; call again),
 * VF_RING_E_TOOBIG (f->len > cap; frame skipped) or VF_RING_E_GONE (reopen). */
static inline int vf_ring_read(struct vf_ring_r *r, struct vf_frame *f, void *buf, uint32_t cap)
{
    uint32_t off;
    int k = vf__ring_next(r, f, &off);
    if (k <= 0)
        return k;
    if (f->len > cap) {
        r->next = vf__seq_next(r->next);
        return VF_RING_E_TOOBIG;
    }
    memcpy(buf, r->data + off, f->len);
    VF__FENCE_ACQ();
    if (VF__LOAD_RLX(&r->slots[f->seq & r->mask].seq) != f->seq ||
        (uint32_t)(VF__LOAD_RLX(&r->h->reserve_pos) - f->pos_) > r->cap)
        return vf__ring_resync(r, f);          /* overwritten while we copied: discard */
    r->next = vf__seq_next(r->next);
    if (f->flags & VF_FF_KEY)
        r->wait_key = 0;
    return (int)f->len;
}

/* Zero-copy variant: *p points into the mapping. Use the bytes, THEN call vf_ring_valid(): if it
 * returns 0 the writer overwrote them meanwhile and every result computed from them must be
 * discarded. (vf-npu converts NV12 straight from the ring this way: vf_frames.h.) */
static inline int vf_ring_peek(struct vf_ring_r *r, struct vf_frame *f, const uint8_t **p)
{
    uint32_t off;
    int k = vf__ring_next(r, f, &off);
    if (k <= 0)
        return k;
    *p = r->data + off;
    r->next = vf__seq_next(r->next);
    if (f->flags & VF_FF_KEY)
        r->wait_key = 0;
    return (int)f->len;
}

static inline int vf_ring_valid(const struct vf_ring_r *r, const struct vf_frame *f)
{
    VF__FENCE_ACQ();
    return VF__LOAD_RLX(&r->slots[f->seq & r->mask].seq) == f->seq &&
           (uint32_t)(VF__LOAD_RLX(&r->h->reserve_pos) - f->pos_) <= r->cap;
}

/* Copy the newest intact frame, ignoring (and not moving) the read position: snapshots. */
static inline int vf_ring_latest(struct vf_ring_r *r, struct vf_frame *f, void *buf, uint32_t cap)
{
    for (int tries = 0; tries < 3; tries++) {
        memset(f, 0, sizeof *f);
        if (!r->h || VF__LOAD_ACQ(&r->h->state) != VF_RS_LIVE)
            return VF_RING_E_GONE;
        uint32_t head = VF__LOAD_ACQ(&r->h->head_seq);
        if (!head)
            return 0;
        const struct vf_ring_slot *s = &r->slots[head & r->mask];
        if (VF__LOAD_ACQ(&s->seq) != head)
            continue;
        uint32_t o = s->off, len = s->len, pos = s->pos;
        f->seq = head;
        f->flags = s->flags;
        f->len = len;
        f->src_seq = s->src_seq;
        f->pts = s->pts;
        f->mono_us = s->mono_us;
        memcpy(f->meta, s->meta, sizeof f->meta);
        f->pos_ = pos;
        VF__FENCE_ACQ();
        if (VF__LOAD_RLX(&s->seq) != head || !len || len > r->max_frame || o > r->cap ||
            len > r->cap - o)
            continue;
        if (len > cap)
            return VF_RING_E_TOOBIG;
        memcpy(buf, r->data + o, len);
        if (vf_ring_valid(r, f))
            return (int)len;
    }
    return 0;
}

/* Consistent copy of the stream description. 0, or -EAGAIN (writer is updating it right now:
 * try again later - never spin on the single core). */
static inline int vf_ring_get_desc(const struct vf_ring_r *r, struct vf_ring_desc *d)
{
    const struct vf_ring_hdr *h = r->h;
    if (!h)
        return VF_RING_E_GONE;
    for (int tries = 0; tries < 2; tries++) {
        uint32_t g1 = VF__LOAD_ACQ(&h->desc_gen);
        if (g1 & 1u)
            return -EAGAIN;
        d->width = h->width;
        d->height = h->height;
        d->fps_num = h->fps_num;
        d->fps_den = h->fps_den;
        d->bitrate_kbps = h->bitrate_kbps;
        d->gop = h->gop;
        d->pix_fmt = h->pix_fmt;
        d->stride = h->stride;
        d->channels = h->channels;
        d->frame_samples = h->frame_samples;
        d->sps_len = h->sps_len;
        d->pps_len = h->pps_len;
        if (d->sps_len > VF_RING_PARAM_MAX || d->pps_len > VF_RING_PARAM_MAX)
            continue;
        memcpy(d->sps, h->sps, d->sps_len);
        memcpy(d->pps, h->pps, d->pps_len);
        VF__FENCE_ACQ();
        if (VF__LOAD_RLX(&h->desc_gen) == g1)
            return 0;
    }
    return -EAGAIN;
}

/* ------------------------------------------------------------------ H.264 helpers */

/* Next Annex-B NAL unit (3- or 4-byte start codes) in p[0..len) from *pos on. Returns 1 with
 * *nal / *nal_len (start code and trailing zero bytes removed), or 0 at the end. */
static inline int vf_h264_next_nal(const uint8_t *p, uint32_t len, uint32_t *pos,
                                   const uint8_t **nal, uint32_t *nal_len)
{
    uint32_t i = *pos;
    for (;;) {                       /* a loop, not recursion: hostile input may hold many empty NALs */
        while (i + 3 <= len && !(p[i] == 0 && p[i + 1] == 0 && p[i + 2] == 1))
            i++;
        if (i + 3 > len) {
            *pos = len;
            return 0;
        }
        uint32_t start = i + 3, j = start;
        while (j + 3 <= len && !(p[j] == 0 && p[j + 1] == 0 && p[j + 2] == 1))
            j++;
        uint32_t end = (j + 3 <= len) ? j : len;
        i = end;
        while (end > start && p[end - 1] == 0)
            end--;
        if (end > start) {
            *pos = i;
            *nal = p + start;
            *nal_len = end - start;
            return 1;
        }
    }
}

/* Copy the SPS (type 7) and PPS (type 8) of an access unit into d. Returns a bit mask:
 * 1 = SPS found, 2 = PPS found (others left unchanged). */
static inline int vf_h264_find_params(const uint8_t *au, uint32_t len, struct vf_ring_desc *d)
{
    uint32_t pos = 0, n;
    const uint8_t *nal;
    int found = 0;
    while (vf_h264_next_nal(au, len, &pos, &nal, &n)) {
        uint8_t t = nal[0] & 0x1fu;
        if (t == 7 && n <= VF_RING_PARAM_MAX) {
            memcpy(d->sps, nal, n);
            d->sps_len = (uint16_t)n;
            found |= 1;
        } else if (t == 8 && n <= VF_RING_PARAM_MAX) {
            memcpy(d->pps, nal, n);
            d->pps_len = (uint16_t)n;
            found |= 2;
        }
    }
    return found;
}

#endif /* VF_RING_H */
