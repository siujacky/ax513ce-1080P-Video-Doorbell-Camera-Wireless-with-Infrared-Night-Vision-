/* SPDX-License-Identifier: MIT */
/* vft.h - minimal test helpers for the vf/include tests (no framework, no allocation). */
#ifndef VFT_H
#define VFT_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static int vft_fail, vft_checks;

#define CHECK(c) do { vft_checks++; if (!(c)) { vft_fail++; \
    fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); } } while (0)
#define CHECK_EQ(a, b) do { long long _a = (long long)(a), _b = (long long)(b); vft_checks++; \
    if (_a != _b) { vft_fail++; fprintf(stderr, "FAIL %s:%d: %s == %s (%lld != %lld)\n", \
    __FILE__, __LINE__, #a, #b, _a, _b); } } while (0)

/* make a private VF_RUNDIR under /tmp (or $TMPDIR) for this test process */
static inline void vft_rundir(const char *tag)
{
    static char d[96];
    const char *t = getenv("TMPDIR");
    snprintf(d, sizeof d, "%s/vft-%s-%ld", t && *t ? t : "/tmp", tag, (long)getpid());
    char cmd[160];
    snprintf(cmd, sizeof cmd, "rm -rf '%s'", d);
    if (system(cmd) != 0) { /* ignore */ }
    setenv("VF_RUNDIR", d, 1);
}

static inline void vft_rundir_cleanup(void)
{
    const char *d = getenv("VF_RUNDIR");
    if (d && !strncmp(d, "/tmp/vft-", 9)) {
        char cmd[160];
        snprintf(cmd, sizeof cmd, "rm -rf '%s'", d);
        if (system(cmd) != 0) { /* ignore */ }
    }
}

static inline int vft_report(const char *name)
{
    printf("%s: %d checks, %d failures\n", name, vft_checks, vft_fail);
    return vft_fail ? 1 : 0;
}

/* xorshift32 */
static inline uint32_t vft_rand(uint32_t *s)
{
    uint32_t x = *s ? *s : 0x9e3779b9u;
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    return *s = x;
}

#endif
