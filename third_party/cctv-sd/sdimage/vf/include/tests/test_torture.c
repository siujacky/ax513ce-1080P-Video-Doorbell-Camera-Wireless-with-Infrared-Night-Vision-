/* SPDX-License-Identifier: MIT */
/*
 * test_torture.c - one writer process, several reader processes, for N seconds:
 *  - the writer commits H.264-like frames (random sizes, a key frame every 20) and "restarts"
 *    every few hundred frames: sometimes a clean close, sometimes a crash-like replacement;
 *  - readers copy (vf_ring_read) or peek (vf_ring_peek + vf_ring_valid), sleep at random,
 *    sometimes long enough to be overtaken; the parent SIGSTOPs / SIGCONTs one of them;
 *  - every payload carries (gen, seq, len, checksum): a reader must NEVER accept a frame whose
 *    bytes do not match, must see sequences increase within a generation, must follow every
 *    writer restart, and must deliver frames of the newest generation shortly after a restart.
 * Usage: test_torture [seconds] [readers]
 */
#include "../vf_ring.h"
#include "vft.h"
#include <signal.h>
#include <sys/wait.h>

#define MAXF (256u << 10)

static volatile sig_atomic_t stop;
static void on_term(int s) { (void)s; stop = 1; }

static uint32_t csum(const uint8_t *p, uint32_t n)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = 0; i < n; i++)
        h = (h ^ p[i]) * 16777619u;
    return h;
}

static void make(uint8_t *b, uint32_t len, uint32_t gen, uint32_t seq)
{
    uint32_t s = gen * 2654435761u ^ seq;
    for (uint32_t i = 16; i < len; i++)
        b[i] = (uint8_t)vft_rand(&s);
    memcpy(b, &gen, 4);
    memcpy(b + 4, &seq, 4);
    memcpy(b + 8, &len, 4);
    uint32_t c = csum(b + 16, len - 16);
    memcpy(b + 12, &c, 4);
}

static int verify(const uint8_t *b, uint32_t len, uint32_t gen, uint32_t seq)
{
    uint32_t g, s, l, c;
    if (len < 16)
        return 0;
    memcpy(&g, b, 4);
    memcpy(&s, b + 4, 4);
    memcpy(&l, b + 8, 4);
    memcpy(&c, b + 12, 4);
    return g == gen && s == seq && l == len && c == csum(b + 16, len - 16);
}

static void writer(const char *path, int seconds)
{
    static uint8_t b[MAXF];
    struct vf_ring_cfg c;
    memset(&c, 0, sizeof c);
    c.name = "t.h264";
    c.kind = VF_KIND_H264;
    c.stream = VF_STREAM_MAIN;
    c.clock_rate = VF_CLOCK_VIDEO;
    c.nslots = 64;
    c.data_cap = 1u << 20;
    c.max_frame = MAXF;
    uint32_t rs = (uint32_t)getpid(), restarts = 0;
    uint64_t end = vf_mono_ms() + (uint64_t)seconds * 1000u;
    while (!stop && vf_mono_ms() < end) {
        struct vf_ring_w w;
        if (vf_ring_create(&w, path, &c) != 0) {
            fprintf(stderr, "writer: create failed\n");
            _exit(2);
        }
        uint32_t gen = w.h->gen, n = 500 + vft_rand(&rs) % 1500;
        for (uint32_t i = 0; i < n && !stop && vf_mono_ms() < end; i++) {
            uint32_t len = 16 + vft_rand(&rs) % (i % 20 == 0 ? MAXF - 16 : 30000);
            uint32_t seq = w.next_seq;
            make(b, len, gen, seq);
            struct vf_frame f;
            memset(&f, 0, sizeof f);
            f.flags = i % 20 == 0 ? VF_FF_KEY : 0;
            f.pts = seq;
            if (vf_ring_put(&w, b, len, &f) != (int64_t)seq) {
                fprintf(stderr, "writer: put failed\n");
                _exit(2);
            }
            if (vft_rand(&rs) % 4 == 0)
                usleep(vft_rand(&rs) % 2000);
        }
        restarts++;
        if (vft_rand(&rs) % 2) {
            vf_ring_close(&w);                 /* clean stop, short gap */
            usleep(20000);
        } else {
            munmap(w.base, w.map_size);        /* "crash": the next create retires the file */
        }
    }
    printf("writer: %u generations\n", restarts);
    fflush(stdout);
    _exit(0);
}

static void reader(const char *path, int id)
{
    static uint8_t buf[MAXF];
    uint32_t rs = (uint32_t)getpid() * 7u + (uint32_t)id;
    struct vf_ring_r r;
    memset(&r, 0, sizeof r);
    uint32_t ok = 0, bad = 0, overruns = 0, reopen = 0, seqerr = 0, last_seq = 0, cur_gen = 0,
             gens_seen = 0, max_follow_ms = 0;
    uint64_t gone_at = 0;
    while (!stop) {
        if (!r.h) {
            if (vf_ring_open(&r, path) != 0) {
                usleep(5000);
                continue;
            }
            reopen++;
            last_seq = 0;
        }
        struct vf_frame f;
        int n;
        int peek = (vft_rand(&rs) % 3) == 0;
        const uint8_t *p = NULL;
        n = peek ? vf_ring_peek(&r, &f, &p) : vf_ring_read(&r, &f, buf, sizeof buf);
        if (n > 0) {
            int good = verify(peek ? p : buf, (uint32_t)n, r.gen, f.seq);
            if (peek && !vf_ring_valid(&r, &f)) {
                overruns++;                    /* overwritten while we looked: result discarded */
                continue;
            }
            if (!good) {
                bad++;
                fprintf(stderr, "reader %d: CORRUPT frame gen %u seq %u len %d\n", id, r.gen, f.seq, n);
            }
            if (last_seq && (int32_t)(f.seq - last_seq) <= 0)
                seqerr++;
            last_seq = f.seq;
            ok++;
            if (r.gen != cur_gen) {
                cur_gen = r.gen;
                gens_seen++;
                if (gone_at) {
                    uint32_t ms = (uint32_t)(vf_mono_ms() - gone_at);
                    if (ms > max_follow_ms)
                        max_follow_ms = ms;
                    gone_at = 0;
                }
            }
        } else if (n == VF_RING_E_OVERRUN) {
            overruns++;
        } else if (n == VF_RING_E_GONE) {
            vf_ring_close_r(&r);
            if (!gone_at)
                gone_at = vf_mono_ms();
            continue;
        } else if (n == 0) {
            if (vf_ring_alive(&r, vf_mono_ms32()) == VF_RING_E_GONE) {
                vf_ring_close_r(&r);
                if (!gone_at)
                    gone_at = vf_mono_ms();
                continue;
            }
            usleep(1000 + vft_rand(&rs) % 3000);
        }
        uint32_t z = vft_rand(&rs) % 1000;
        if (z < 10)
            usleep(150000 + vft_rand(&rs) % 200000);   /* long nap: get overtaken */
        else if (z < 50)
            usleep(vft_rand(&rs) % 10000);
    }
    printf("reader %d: ok %u corrupt %u seq-errors %u overruns %u lost %u skipped %u opens %u gens %u max-follow %u ms\n",
           id, ok, bad, seqerr, overruns, r.lost_total, r.skipped_total, reopen, gens_seen, max_follow_ms);
    fflush(stdout);
    /* follow time includes up to 0.4 s SIGSTOP + 0.35 s naps; 5 s = something is broken */
    _exit(bad || seqerr || ok == 0 || gens_seen < 2 || max_follow_ms > 5000 ? 1 : 0);
}

int main(int argc, char **argv)
{
    int seconds = argc > 1 ? atoi(argv[1]) : 5;
    int nreaders = argc > 2 ? atoi(argv[2]) : 3;
    if (seconds < 1 || nreaders < 1 || nreaders > 8)
        return 64;
    vft_rundir("torture");
    vf_mkdirs(VF_SUB_RING, 0755);
    char path[128];
    vf_ring_path(path, sizeof path, "t.h264");
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_term;
    sigaction(SIGTERM, &sa, NULL);
    pid_t rd[8], wr;
    for (int i = 0; i < nreaders; i++) {
        rd[i] = fork();
        if (rd[i] == 0)
            reader(path, i);
    }
    wr = fork();
    if (wr == 0)
        writer(path, seconds);
    /* stop / continue reader 0 now and then, like a process the scheduler forgot */
    uint32_t rs = 99;
    uint64_t end = vf_mono_ms() + (uint64_t)seconds * 1000u;
    while (vf_mono_ms() < end) {
        usleep(200000 + vft_rand(&rs) % 300000);
        kill(rd[0], SIGSTOP);
        usleep(vft_rand(&rs) % 400000);
        kill(rd[0], SIGCONT);
    }
    int st, fails = 0;
    waitpid(wr, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
        fails++;
    usleep(300000);                            /* let readers catch the last generation */
    for (int i = 0; i < nreaders; i++) {
        kill(rd[i], SIGCONT);
        kill(rd[i], SIGTERM);
    }
    for (int i = 0; i < nreaders; i++) {
        waitpid(rd[i], &st, 0);
        if (!WIFEXITED(st) || WEXITSTATUS(st) != 0)
            fails++;
    }
    vft_rundir_cleanup();
    printf("test_torture: %s\n", fails ? "FAILED" : "ok");
    return fails ? 1 : 0;
}
