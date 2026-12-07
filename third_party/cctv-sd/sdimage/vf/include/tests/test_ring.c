/* SPDX-License-Identifier: MIT */
/* test_ring.c - deterministic tests of vf_ring.h (+ vf_frames.h helpers). */
#include "../vf_ring.h"
#include "../vf_frames.h"
#include "vft.h"
#include <sys/wait.h>

static uint8_t big[2u << 20], rbuf[2u << 20];

static void fill(uint8_t *p, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        seed = seed * 1103515245u + 12345u;
        p[i] = (uint8_t)(seed >> 16);
    }
}

static int same(const uint8_t *p, uint32_t len, uint32_t seed)
{
    for (uint32_t i = 0; i < len; i++) {
        seed = seed * 1103515245u + 12345u;
        if (p[i] != (uint8_t)(seed >> 16))
            return 0;
    }
    return 1;
}

static struct vf_ring_cfg cfg(const char *name, uint32_t kind, uint32_t nslots, uint32_t cap)
{
    struct vf_ring_cfg c;
    memset(&c, 0, sizeof c);
    c.name = name;
    c.kind = kind;
    c.stream = VF_STREAM_MAIN;
    c.clock_rate = kind == VF_KIND_PCMU ? 8000u : VF_CLOCK_VIDEO;
    c.nslots = nslots;
    c.data_cap = cap;
    return c;
}

static int64_t put(struct vf_ring_w *w, uint32_t len, uint32_t seed, uint32_t flags)
{
    struct vf_frame f;
    memset(&f, 0, sizeof f);
    f.flags = flags;
    f.pts = seed * 4500ull;
    f.mono_us = seed * 50000ull;
    f.src_seq = seed;
    f.meta[0] = seed ^ 0xabcdu;
    fill(big, len, seed);
    return vf_ring_put(w, big, len, &f);
}

static void path_of(char *p, size_t n, const char *name)
{
    vf_mkdirs(VF_SUB_RING, 0755);
    vf_ring_path(p, n, name);
}

static void test_layout_and_basic(void)
{
    char p[128];
    path_of(p, sizeof p, "basic.pcmu");
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("basic.pcmu", VF_KIND_PCMU, 16, 8192);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    CHECK_EQ(w.h->nslots, 16);
    CHECK_EQ(w.h->data_off, 8192);           /* 4096 + 16*64 rounded up to 4 KiB */
    CHECK_EQ(w.h->file_size, 8192 + 8192);
    CHECK_EQ(w.h->max_frame, 4096);
    CHECK_EQ(w.h->state, VF_RS_LIVE);
    CHECK_EQ(w.h->gen, 1);                   /* no VF_GEN, no old file */
    struct stat st;
    CHECK(stat(p, &st) == 0 && st.st_size == 16384);

    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    struct vf_frame f;
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);       /* empty */
    for (uint32_t i = 1; i <= 10; i++)
        CHECK_EQ(put(&w, 100 + i, i, VF_FF_KEY), (int64_t)i);
    vf_ring_seek(&r, VF_SEEK_OLDEST);
    for (uint32_t i = 1; i <= 10; i++) {
        int n = vf_ring_read(&r, &f, rbuf, sizeof rbuf);
        CHECK_EQ(n, 100 + i);
        CHECK_EQ(f.seq, i);
        CHECK(same(rbuf, (uint32_t)n, i));
        CHECK_EQ(f.pts, i * 4500ull);
        CHECK_EQ(f.mono_us, i * 50000ull);
        CHECK_EQ(f.src_seq, i);
        CHECK_EQ(f.meta[0], i ^ 0xabcdu);
    }
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);
    CHECK_EQ(r.h->frames, 10);
    CHECK_EQ(r.h->head_seq, 10);
    /* an unpositioned non-H.264 reader starts at the newest frame */
    struct vf_ring_r r2;
    CHECK_EQ(vf_ring_open(&r2, p), 0);
    CHECK_EQ(vf_ring_read(&r2, &f, rbuf, sizeof rbuf), 110);
    CHECK_EQ(f.seq, 10);
    /* latest() does not move the position */
    put(&w, 50, 11, VF_FF_KEY);
    CHECK_EQ(vf_ring_latest(&r2, &f, rbuf, sizeof rbuf), 50);
    CHECK_EQ(f.seq, 11);
    CHECK_EQ(vf_ring_read(&r2, &f, rbuf, sizeof rbuf), 50);
    CHECK_EQ(f.seq, 11);
    /* TOOBIG: frame skipped, next one readable */
    put(&w, 300, 12, VF_FF_KEY);
    put(&w, 20, 13, VF_FF_KEY);
    CHECK_EQ(vf_ring_read(&r2, &f, rbuf, 100), VF_RING_E_TOOBIG);
    CHECK_EQ(f.len, 300);
    CHECK_EQ(vf_ring_read(&r2, &f, rbuf, 100), 20);
    CHECK_EQ(f.seq, 13);
    /* writer refuses frames above max_frame */
    CHECK_EQ(put(&w, 5000, 14, 0), VF_RING_E_TOOBIG);
    CHECK_EQ(w.h->drop_oversize, 1);
    CHECK_EQ(w.h->head_seq, 13);
    vf_ring_close_r(&r);
    vf_ring_close_r(&r2);
    vf_ring_close(&w);
}

static void test_h264_keys(void)
{
    char p[128];
    path_of(p, sizeof p, "keys.h264");
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("keys.h264", VF_KIND_H264, 64, 65536);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    struct vf_frame f;
    /* P frames only: a new H.264 reader waits for a key frame */
    for (uint32_t i = 1; i <= 3; i++)
        put(&w, 200, i, 0);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);
    CHECK(r.wait_key == 1);
    put(&w, 900, 4, VF_FF_KEY | VF_FF_PARAMS);   /* IDR */
    put(&w, 210, 5, 0);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 900);
    CHECK_EQ(f.seq, 4);
    CHECK(f.flags & VF_FF_KEY);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 210);
    CHECK_EQ(f.seq, 5);
    /* a late reader starts at the newest intact key frame */
    struct vf_ring_r r2;
    CHECK_EQ(vf_ring_open(&r2, p), 0);
    CHECK_EQ(vf_ring_read(&r2, &f, rbuf, sizeof rbuf), 900);
    CHECK_EQ(f.seq, 4);
    CHECK_EQ(r2.h->key_seq, 4);
    vf_ring_close_r(&r);
    vf_ring_close_r(&r2);
    vf_ring_close(&w);
}

/* variable sizes over many laps; the reader keeps up; frames never cross the end */
static void test_wrap(uint32_t first_seq, uint32_t first_pos)
{
    char p[128];
    path_of(p, sizeof p, "wrap.h264");
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("wrap.h264", VF_KIND_H264, 32, 20000);
    c.first_seq = first_seq;
    c.first_pos = first_pos;
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    uint32_t rs = 7, bytes = 0, last_seq = 0;
    int ok = 1, crossed = 0;
    for (uint32_t i = 1; i <= 3000; i++) {
        uint32_t len = 1 + vft_rand(&rs) % 9000;
        uint32_t flags = (i % 10 == 1) ? VF_FF_KEY : 0;
        int64_t s = put(&w, len, i, flags);
        if (s <= 0) { ok = 0; break; }
        const struct vf_ring_slot *sl = &w.slots[(uint32_t)s & w.mask];
        if (sl->off + sl->len > w.cap)
            crossed = 1;
        struct vf_frame f;
        int n = vf_ring_read(&r, &f, rbuf, sizeof rbuf);
        if (i == 1) {
            CHECK_EQ(n, (int)len);
        }
        if (n > 0) {
            if (!same(rbuf, (uint32_t)n, f.src_seq) || f.src_seq != i)
                ok = 0;
            if (last_seq && f.seq != vf__seq_next(last_seq))
                ok = 0;
            last_seq = f.seq;
            bytes += (uint32_t)n;
        } else {
            ok = 0;
        }
    }
    CHECK(ok);
    CHECK(!crossed);
    CHECK(bytes > 3000u * 4000u);
    CHECK_EQ(r.lost_total, 0);
    if (first_seq) {
        CHECK(w.next_seq < 4000);            /* sequence wrapped past 0 */
        CHECK(w.wr_pos < first_pos);         /* byte position wrapped past 2^32 */
    }
    vf_ring_close_r(&r);
    vf_ring_close(&w);
}

static void test_overruns(void)
{
    char p[128];
    struct vf_frame f;
    /* (a) slot overrun: more frames than slots while the reader sleeps */
    path_of(p, sizeof p, "ovs.pcmu");
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("ovs.pcmu", VF_KIND_PCMU, 16, 65536);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    put(&w, 160, 1, VF_FF_KEY);
    vf_ring_seek(&r, VF_SEEK_OLDEST);
    CHECK_EQ(r.next, 1);
    for (uint32_t i = 2; i <= 40; i++)
        put(&w, 160, i, VF_FF_KEY);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), VF_RING_E_OVERRUN);
    CHECK_EQ(f.lost, 39);                     /* jumped to the newest (40) */
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 160);
    CHECK_EQ(f.seq, 40);
    CHECK(same(rbuf, 160, 40));
    vf_ring_close_r(&r);
    vf_ring_close(&w);

    /* (b) byte overrun: slots fine, bytes reused (big frames, many slots) */
    path_of(p, sizeof p, "ovb.h264");
    c = cfg("ovb.h264", VF_KIND_H264, 64, 65536);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    CHECK_EQ(vf_ring_open(&r, p), 0);
    put(&w, 20000, 1, VF_FF_KEY);
    vf_ring_seek(&r, VF_SEEK_OLDEST);
    put(&w, 20000, 2, 0);
    put(&w, 20000, 3, 0);
    put(&w, 20000, 4, VF_FF_KEY);            /* wraps: overwrites frame 1 */
    put(&w, 20000, 5, 0);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), VF_RING_E_OVERRUN);
    CHECK_EQ(f.lost, 3);                      /* resync to the newest key frame, 4 */
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 20000);
    CHECK_EQ(f.seq, 4);
    CHECK(same(rbuf, 20000, 4));
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 20000);
    CHECK_EQ(f.seq, 5);

    /* (c) zero copy: peek, writer overwrites, valid() says no */
    put(&w, 20000, 6, VF_FF_KEY);
    const uint8_t *ptr;
    CHECK_EQ(vf_ring_peek(&r, &f, &ptr), 20000);
    CHECK_EQ(f.seq, 6);
    CHECK(same(ptr, 20000, 6));
    CHECK(vf_ring_valid(&r, &f));
    put(&w, 20000, 7, 0);
    put(&w, 20000, 8, 0);
    CHECK(vf_ring_valid(&r, &f));             /* 6 still intact after 2 more */
    put(&w, 20000, 9, 0);
    CHECK(!vf_ring_valid(&r, &f));            /* now its bytes were reused */

    /* (d) no intact key frame after an overrun: wait for the next one */
    vf_ring_seek(&r, VF_SEEK_NEXT);
    for (uint32_t i = 10; i <= 14; i++)
        put(&w, 20000, i, 0);                 /* reader lapped, key 6 long gone */
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), VF_RING_E_OVERRUN);
    CHECK(r.wait_key == 1);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);
    put(&w, 20000, 15, 0);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);       /* still no key */
    put(&w, 20000, 16, VF_FF_KEY);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 20000);
    CHECK_EQ(f.seq, 16);
    CHECK(r.skipped_total >= 1);
    vf_ring_close_r(&r);
    vf_ring_close(&w);
}

static void test_restart_and_liveness(void)
{
    char p[128];
    path_of(p, sizeof p, "rs.h264");
    struct vf_ring_w w1, w2, w3;
    struct vf_ring_cfg c = cfg("rs.h264", VF_KIND_H264, 32, 65536);
    CHECK_EQ(vf_ring_create(&w1, p, &c), 0);
    CHECK_EQ(w1.h->gen, 1);
    put(&w1, 1000, 1, VF_FF_KEY);
    struct vf_ring_r r;
    struct vf_frame f;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 1000);
    CHECK_EQ(vf_ring_alive(&r, vf_mono_ms32()), VF_RING_OK);

    /* writer "crashes" and a new instance starts: old file CLOSED, new inode, gen 2 */
    CHECK_EQ(vf_ring_create(&w2, p, &c), 0);
    CHECK_EQ(w2.h->gen, 2);
    CHECK_EQ(w1.h->state, VF_RS_CLOSED);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), VF_RING_E_GONE);
    CHECK_EQ(vf_ring_alive(&r, vf_mono_ms32()), VF_RING_E_GONE);
    vf_ring_close_r(&r);
    CHECK_EQ(vf_ring_open(&r, p), 0);
    CHECK_EQ(r.gen, 2);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 0);       /* new ring: empty */
    put(&w2, 800, 1, VF_FF_KEY);
    CHECK_EQ(vf_ring_read(&r, &f, rbuf, sizeof rbuf), 800);
    CHECK_EQ(f.seq, 1);                       /* sequences restart: never compared across files */

    /* inode check alone (a replacement that did not mark the old file CLOSED) */
    {
        char tmp[160];
        snprintf(tmp, sizeof tmp, "%s.x", p);
        CHECK_EQ(rename(p, tmp), 0);          /* move the live file away ... */
        CHECK_EQ(vf_ring_create(&w3, p, &c), 0); /* ... nothing to retire at p */
        CHECK_EQ(w3.h->gen, 1);               /* no old file at p: generation starts again */
        CHECK_EQ(w2.h->state, VF_RS_LIVE);    /* w2 was not marked */
        CHECK_EQ(vf_ring_alive(&r, r.last_stat_ms + 10), VF_RING_OK);    /* not checked yet */
        CHECK_EQ(vf_ring_alive(&r, r.last_stat_ms + VF_RING_RECHECK_MS), VF_RING_E_GONE);
        unlink(tmp);
        vf_ring_close(&w2);
    }
    /* stale heartbeat */
    vf_ring_close_r(&r);
    CHECK_EQ(vf_ring_open(&r, p), 0);
    uint32_t now = vf_mono_ms32();
    w3.h->hb_mono_ms = now - 5000;
    r.last_stat_ms = now;
    CHECK_EQ(vf_ring_alive(&r, now), VF_RING_E_STALE);
    vf_ring_heartbeat(&w3);
    CHECK_EQ(vf_ring_alive(&r, vf_mono_ms32()), VF_RING_OK);
    /* clean stop: GONE, reopen says NOTREADY until a new writer exists */
    vf_ring_close(&w3);
    CHECK_EQ(vf_ring_alive(&r, vf_mono_ms32()), VF_RING_E_GONE);
    vf_ring_close_r(&r);
    CHECK_EQ(vf_ring_open(&r, p), VF_RING_E_NOTREADY);
    CHECK_EQ(vf_ring_create(&w1, p, &c), 0);
    CHECK_EQ(w1.h->gen, 2);                   /* w3's generation + 1 */
    CHECK_EQ(vf_ring_open(&r, p), 0);
    vf_ring_close_r(&r);
    vf_ring_close(&w1);
    /* VF_GEN from the supervisor wins */
    setenv("VF_GEN", "17", 1);
    CHECK_EQ(vf_ring_create(&w1, p, &c), 0);
    CHECK_EQ(w1.h->gen, 17);
    vf_ring_close(&w1);
    unsetenv("VF_GEN");
    /* a missing ring */
    char q[128];
    path_of(q, sizeof q, "absent.h264");
    CHECK_EQ(vf_ring_open(&r, q), VF_RING_E_NOTREADY);
}

static void test_badfmt_and_tmp(void)
{
    char p[128];
    path_of(p, sizeof p, "bad.h264");
    FILE *fp = fopen(p, "w");
    for (int i = 0; i < 9000; i++)
        fputc('x', fp);
    fclose(fp);
    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), VF_RING_E_BADFMT);
    /* a valid ring truncated behind the reader's back is refused at open */
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("bad.h264", VF_KIND_H264, 32, 65536);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);   /* replaces the junk file */
    CHECK_EQ(vf_ring_open(&r, p), 0);
    vf_ring_close_r(&r);
    CHECK_EQ(truncate(p, 8192), 0);
    CHECK_EQ(vf_ring_open(&r, p), VF_RING_E_BADFMT);
    vf_ring_close(&w);
    /* invalid configurations */
    struct vf_ring_cfg b = cfg("x.h264", VF_KIND_H264, 24, 65536);       /* not a power of 2 */
    CHECK(vf_ring_create(&w, p, &b) == -EINVAL);
    b = cfg("x.h264", 99, 32, 65536);
    CHECK(vf_ring_create(&w, p, &b) == -EINVAL);
    b = cfg("x.h264", VF_KIND_H264, 32, 65536);
    b.max_frame = 40000;
    CHECK(vf_ring_create(&w, p, &b) == -EINVAL);
    /* leftovers of a writer that died between create and rename are removed */
    pid_t ch = fork();
    if (ch == 0)
        _exit(0);
    waitpid(ch, NULL, 0);
    char tmp[160];
    snprintf(tmp, sizeof tmp, "%s.tmp%ld", p, (long)ch);
    fp = fopen(tmp, "w");
    fclose(fp);
    CHECK(access(tmp, F_OK) == 0);
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    CHECK(access(tmp, F_OK) != 0);
    vf_ring_close(&w);
}

static void test_desc_and_nal(void)
{
    static const uint8_t au[] = {
        0, 0, 0, 1, 0x67, 0x64, 0x00, 0x32, 0xac, 0x00, 0x00,     /* SPS + 2 trailing zeros */
        0, 0, 1, 0x68, 0xee, 0x3c, 0x80,                           /* PPS, 3-byte start code */
        0, 0, 0, 1, 0x06, 0x05, 0x01, 0x80,                        /* SEI */
        0, 0, 1, 0, 0, 1,                                          /* empty NAL units */
        0, 0, 0, 1, 0x65, 0x88, 0x80, 0x10, 0x00, 0x00, 0x03, 0x01 /* IDR slice */
    };
    struct vf_ring_desc d;
    memset(&d, 0, sizeof d);
    CHECK_EQ(vf_h264_find_params(au, sizeof au, &d), 3);
    CHECK_EQ(d.sps_len, 5);
    CHECK(d.sps[0] == 0x67 && d.sps[4] == 0xac);
    CHECK_EQ(d.pps_len, 4);
    CHECK(d.pps[0] == 0x68 && d.pps[3] == 0x80);
    uint32_t pos = 0, n, count = 0;
    const uint8_t *nal;
    uint8_t types[8];
    while (vf_h264_next_nal(au, sizeof au, &pos, &nal, &n) && count < 8)
        types[count++] = nal[0] & 0x1f;
    CHECK_EQ(count, 4);
    CHECK(types[0] == 7 && types[1] == 8 && types[2] == 6 && types[3] == 5);
    /* many empty start codes: no recursion, linear */
    static uint8_t junk[300000];
    for (size_t i = 0; i + 3 <= sizeof junk; i += 3) {
        junk[i] = 0;
        junk[i + 1] = 0;
        junk[i + 2] = 1;
    }
    pos = 0;
    CHECK_EQ(vf_h264_next_nal(junk, sizeof junk, &pos, &nal, &n), 0);
    pos = 0;
    CHECK_EQ(vf_h264_next_nal((const uint8_t *)"\x01\x02\x03", 3, &pos, &nal, &n), 0);

    char p[128];
    path_of(p, sizeof p, "desc.h264");
    struct vf_ring_w w;
    struct vf_ring_cfg c = cfg("desc.h264", VF_KIND_H264, 32, 65536);
    d.width = 2304;
    d.height = 1728;
    d.fps_num = 20;
    d.fps_den = 1;
    d.gop = 40;
    c.desc = &d;
    CHECK_EQ(vf_ring_create(&w, p, &c), 0);
    struct vf_ring_r r;
    CHECK_EQ(vf_ring_open(&r, p), 0);
    struct vf_ring_desc g;
    CHECK_EQ(vf_ring_get_desc(&r, &g), 0);
    CHECK(g.width == 2304 && g.height == 1728 && g.gop == 40 && g.sps_len == 5 && g.pps_len == 4);
    CHECK(!memcmp(g.sps, d.sps, 5) && !memcmp(g.pps, d.pps, 4));
    d.width = 2560;
    d.height = 1920;
    vf_ring_set_desc(&w, &d);
    CHECK_EQ(w.h->desc_gen, 2);
    CHECK_EQ(vf_ring_get_desc(&r, &g), 0);
    CHECK_EQ(g.width, 2560);
    w.h->desc_gen = 3;                         /* writer "in the middle of an update" */
    CHECK_EQ(vf_ring_get_desc(&r, &g), -EAGAIN);
    w.h->desc_gen = 4;
    vf_ring_close_r(&r);
    vf_ring_close(&w);
}

static void test_frames_meta(void)
{
    struct vf_frame f;
    memset(&f, 0, sizeof f);
    f.meta[0] = vf_ai_meta_wh(640, 360);
    f.meta[1] = 640;
    f.meta[2] = 0 | 1250u << 16;              /* a 4:3 -> 16:9 crop: y from 12.5 % */
    f.meta[3] = 10000u | 7500u << 16;         /* 100 % wide, 75 % high */
    CHECK_EQ(vf_ai_width(&f), 640);
    CHECK_EQ(vf_ai_height(&f), 360);
    CHECK_EQ(vf_ai_chroma_off(&f), 640 * 360);
    int32_t b[4];
    vf_ai_box_to_sensor(&f, 320, 180, 64, 36, b);
    CHECK_EQ(b[0], 5000);
    CHECK_EQ(b[1], 1250 + 3750);
    CHECK_EQ(b[2], 1000);
    CHECK_EQ(b[3], 750);
    f.meta[2] = f.meta[3] = 0;                /* no field of view: whole sensor */
    vf_ai_box_to_sensor(&f, 0, 0, 640, 360, b);
    CHECK(b[0] == 0 && b[1] == 0 && b[2] == 10000 && b[3] == 10000);
    CHECK_EQ(VF_AI_FRAME_NV, 345600);
    CHECK_EQ(VF_AI_CAP, 1382400);
}

int main(void)
{
    vft_rundir("ring");
    test_layout_and_basic();
    test_h264_keys();
    test_wrap(0, 0);
    test_wrap(0xfffffff0u, 0xffff0000u);
    test_overruns();
    test_restart_and_liveness();
    test_badfmt_and_tmp();
    test_desc_and_nal();
    test_frames_meta();
    vft_rundir_cleanup();
    return vft_report("test_ring");
}
