/* SPDX-License-Identifier: MIT */
/* test_misc.c - vf_common.h, vf_events.h, vf_ctl.h, vf_audio.h, hw/xm_mmz.h. */
#include "../vf_audio.h"
#include "../vf_ctl.h"
#include "../vf_events.h"
#include "../vf_isp_api.h"
#include "../hw/xm_mmz.h"
#include "vft.h"
#include <poll.h>

static void test_common(void)
{
    char p[128];
    CHECK_EQ(vf_path(p, sizeof p, VF_SUB_RING, "main.h264"), 0);
    CHECK(strstr(p, "/ring/main.h264") != NULL);
    CHECK(!strncmp(p, getenv("VF_RUNDIR"), strlen(getenv("VF_RUNDIR"))));
    CHECK(vf_path(p, 8, VF_SUB_RING, "main.h264") == -ENAMETOOLONG);
    setenv("VF_GEN", "12", 1);
    CHECK_EQ(vf_gen_env(), 12);
    setenv("VF_GEN", "12x", 1);
    CHECK_EQ(vf_gen_env(), 0);
    unsetenv("VF_GEN");
    CHECK_EQ(vf_gen_env(), 0);
    int a = vf_lock_instance("capture");
    CHECK(a >= 0);
    CHECK_EQ(vf_lock_instance("capture"), -EWOULDBLOCK);    /* second instance refused */
    int b = vf_lock_instance("npu");
    CHECK(b >= 0);
    close(a);
    a = vf_lock_instance("capture");                       /* free again */
    CHECK(a >= 0);
    close(a);
    close(b);
    CHECK_EQ(vf_process_running("no-such-process-xyz"), 0);
    uint64_t t1 = vf_mono_us(), t2 = vf_mono_us();
    CHECK(t2 >= t1);
}

static void test_events_parse(void)
{
    struct vf_ev_tok t[VF_EV_MAX_TOKENS];
    const char *ok = "v=1 src=npu gen=3 seq=1042 mono=5123456 ev=object cls=person state=1 track=4 score=870 box=3120,2200,1400,5100\n";
    int n = vf_ev_parse(ok, strlen(ok), t, VF_EV_MAX_TOKENS);
    CHECK_EQ(n, 11);
    size_t vl;
    const char *v = vf_ev_get(t, n, "cls", &vl);
    CHECK(v && vl == 6 && !memcmp(v, "person", 6));
    long x;
    CHECK(vf_ev_get_int(t, n, "seq", &x) == 0 && x == 1042);
    CHECK(vf_ev_get_int(t, n, "score", &x) == 0 && x == 870);
    CHECK(vf_ev_get_int(t, n, "cls", &x) == -1);
    CHECK(vf_ev_get_int(t, n, "nope", &x) == -1);
    int32_t b[4];
    CHECK(vf_ev_get_box(t, n, b) == 0 && b[0] == 3120 && b[3] == 5100);
    static const char *bad[] = {
        "",                                                   /* empty */
        "v=2 src=npu gen=1 seq=1 mono=1 ev=motion",           /* version */
        "src=npu v=1 gen=1 seq=1 mono=1 ev=motion",           /* order */
        "v=1 src=npu gen=1 seq=1 mono=1",                     /* missing ev */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion state=1 state=0",  /* duplicate */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion  state=1",  /* double space */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion ",          /* trailing space */
        " v=1 src=npu gen=1 seq=1 mono=1 ev=motion",          /* leading space */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion cls=a\"b",  /* quote */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion cls=",      /* empty value */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion =x",        /* empty key */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion Cls=x",     /* upper-case key */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion clsx",      /* no '=' */
        "v=1 src=npu gen=1 seq=1 mono=1 ev=motion cls=a\tb",  /* control char */
    };
    for (size_t i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        int r = vf_ev_parse(bad[i], strlen(bad[i]), t, VF_EV_MAX_TOKENS);
        if (r >= 0)
            fprintf(stderr, "accepted bad line %zu: %s\n", i, bad[i]);
        CHECK(r < 0);
    }
    /* a value of 65 characters, and too many tokens */
    char line[700];
    snprintf(line, sizeof line, "v=1 src=npu gen=1 seq=1 mono=1 ev=motion cls=%065d", 0);
    CHECK(vf_ev_parse(line, strlen(line), t, VF_EV_MAX_TOKENS) < 0);
    int m = snprintf(line, sizeof line, "v=1 src=npu gen=1 seq=1 mono=1 ev=motion");
    for (int i = 0; i < 20; i++)
        m += snprintf(line + m, sizeof line - (size_t)m, " k%d=1", i);
    CHECK(vf_ev_parse(line, strlen(line), t, VF_EV_MAX_TOKENS) < 0);
    /* boxes */
    const char *bx[] = { "box=1,2,3", "box=1,2,3,4,5", "box=9000,0,2000,10", "box=-1,0,1,1", "box=1,,2,3", "box=10001,0,0,0" };
    for (size_t i = 0; i < sizeof bx / sizeof bx[0]; i++) {
        snprintf(line, sizeof line, "v=1 src=npu gen=1 seq=1 mono=1 ev=object %s", bx[i]);
        n = vf_ev_parse(line, strlen(line), t, VF_EV_MAX_TOKENS);
        CHECK(n < 0 || vf_ev_get_box(t, n, b) != 0);
    }
    /* integer limits */
    snprintf(line, sizeof line, "v=1 src=npu gen=1 seq=1 mono=1 ev=object a=2147483647 b=-2147483648 c=2147483648 d=99999999999");
    n = vf_ev_parse(line, strlen(line), t, VF_EV_MAX_TOKENS);
    CHECK_EQ(n, 10);
    CHECK(vf_ev_get_int(t, n, "a", &x) == 0 && x == 2147483647L);
    CHECK(vf_ev_get_int(t, n, "b", &x) == 0 && x == -2147483647L - 1);
    CHECK(vf_ev_get_int(t, n, "c", &x) == -1);
    CHECK(vf_ev_get_int(t, n, "d", &x) == -1);
    /* random junk never crashes and never parses as more tokens than allowed */
    uint32_t s = 1;
    for (int it = 0; it < 200000; it++) {
        char j[80];
        size_t L = vft_rand(&s) % sizeof j;
        for (size_t i = 0; i < L; i++)
            j[i] = (char)(vft_rand(&s) % 3 ? "v=1 srcgenqmoev.,:-+abc0123456789"[vft_rand(&s) % 33] : (char)vft_rand(&s));
        int r = vf_ev_parse(j, L, t, VF_EV_MAX_TOKENS);
        CHECK(r <= VF_EV_MAX_TOKENS);
        if (r > 0)
            CHECK(r >= 6);
    }
}

static void test_events_socket(void)
{
    int sink = vf_ev_sink_open();
    CHECK(sink >= 0);
    struct vf_ev_writer w;
    CHECK_EQ(vf_ev_writer_open(&w, VF_D_NPU, 5), 0);
    CHECK_EQ(vf_ev_emit(&w, VF_EV_OBJECT, "cls=%s state=%d track=%u score=%d box=%d,%d,%d,%d",
                        "person", VF_OBJ_START, 4u, 870, 100, 200, 300, 400), 0);
    CHECK_EQ(vf_ev_emit(&w, VF_EV_MOTION, NULL), 0);
    CHECK(vf_ev_emit(&w, VF_EV_OBJECT, "cls=%s", "bad value") == -EINVAL);   /* producer bug: not sent */
    char buf[VF_EV_MAX + 1];
    struct vf_ev_tok t[VF_EV_MAX_TOKENS];
    ssize_t r = recv(sink, buf, sizeof buf, 0);
    CHECK(r > 0);
    int n = vf_ev_parse(buf, (size_t)r, t, VF_EV_MAX_TOKENS);
    CHECK_EQ(n, 11);
    long x;
    CHECK(vf_ev_get_int(t, n, "gen", &x) == 0 && x == 5);
    CHECK(vf_ev_get_int(t, n, "seq", &x) == 0 && x == 1);
    r = recv(sink, buf, sizeof buf, 0);
    CHECK(r > 0);
    n = vf_ev_parse(buf, (size_t)r, t, VF_EV_MAX_TOKENS);
    CHECK_EQ(n, 6);
    CHECK(vf_ev_get_int(t, n, "seq", &x) == 0 && x == 2);
    r = recv(sink, buf, sizeof buf, MSG_DONTWAIT);
    CHECK(r < 0);                                       /* the bad one was never sent */
    close(sink);
    /* no sink: the producer is told, counts it and goes on */
    char p[128];
    vf_path(p, sizeof p, VF_SUB_EV, VF_EV_SOCK);
    unlink(p);
    CHECK(vf_ev_emit(&w, VF_EV_MOTION, "state=1") < 0);
    CHECK_EQ(w.dropped, 1);
    CHECK_EQ(w.seq, 4);                                  /* gaps tell onvifd that events were lost */
    vf_ev_writer_close(&w);
}

static void test_status(void)
{
    char b[VF_STATUS_MAX];
    int n = vf_status_begin(b, sizeof b, VF_D_CAPTURE, "0.1.0", 3, VF_ST_RUNNING, "", 1234);
    CHECK(n > 0);
    n += snprintf(b + n, sizeof b - (size_t)n, ",\"streams\":{\"view\":{\"frames\":777,\"age_ms\":40}}}");
    CHECK_EQ(vf_status_write(VF_D_CAPTURE, b, (size_t)n), 0);
    char rd[VF_STATUS_MAX];
    CHECK_EQ(vf_status_read(VF_D_CAPTURE, rd, sizeof rd), n);
    long long v;
    CHECK(vf_status_get_int(rd, "gen", &v) == 0 && v == 3);
    CHECK(vf_status_get_int(rd, "frames", &v) == 0 && v == 777);
    CHECK(vf_status_get_int(rd, "mono_ms", &v) == 0 && v > 0);
    CHECK(vf_status_get_int(rd, "nope", &v) == -1);
    CHECK(strstr(rd, "\"state\":\"running\"") != NULL);
    CHECK(vf_status_begin(b, sizeof b, VF_D_CAPTURE, "0.1.0", 3, "bad state", "", 0) < 0);
    CHECK(vf_status_begin(b, 20, VF_D_CAPTURE, "0.1.0", 3, VF_ST_RUNNING, "", 0) < 0);
    CHECK_EQ(vf_status_read("absent", rd, sizeof rd), -ENOENT);
}

static void conf_cb(const struct vf_key *k, const char *value, void *ctx)
{
    char *acc = ctx;
    strcat(acc, k->name);
    strcat(acc, "=");
    strcat(acc, value);
    strcat(acc, ";");
}

static int nbad;
static void conf_bad(int lineno, const char *why, void *ctx)
{
    (void)lineno; (void)why; (void)ctx;
    nbad++;
}

static void test_ctl(void)
{
    /* registry sanity: unique names, valid owners, defaults valid for their own key */
    for (int i = 0; i < VF_NKEYS; i++) {
        const struct vf_key *k = &vf_keys[i];
        CHECK(vf_key_find(k->name) == k);
        CHECK(!strcmp(k->owner, VF_D_CAPTURE) || !strcmp(k->owner, VF_D_RTSPD) ||
              !strcmp(k->owner, VF_D_AUDIO) || !strcmp(k->owner, VF_D_NPU));
        if (vf_key_check(k, k->def, NULL) != 0)
            fprintf(stderr, "default of %s invalid\n", k->name);
        CHECK(vf_key_check(k, k->def, NULL) == 0);
        CHECK(k->min <= k->max);
        CHECK((k->type == VF_KT_ENUM) == (k->choices != NULL));
        CHECK(strlen(k->name) < 32 && k->help && *k->help);
        size_t pl = strchr(k->name, '.') ? (size_t)(strchr(k->name, '.') - k->name) : 0;
        CHECK(pl > 0);                         /* every key has a "<group>." prefix */
    }
    const struct vf_key *k = vf_key_find("venc.view.bitrate");
    long iv;
    CHECK(k && vf_key_check(k, "1024", &iv) == 0 && iv == 1024);
    CHECK(vf_key_check(k, "100", NULL) != 0);
    CHECK(vf_key_check(k, "5000", NULL) != 0);
    CHECK(vf_key_check(k, "+1024", NULL) != 0);
    CHECK(vf_key_check(k, " 1024", NULL) != 0);
    CHECK(vf_key_check(k, "1024x", NULL) != 0);
    CHECK(vf_key_check(k, "", NULL) != 0);
    CHECK(vf_key_check(k, "99999999999999999999", NULL) != 0);
    k = vf_key_find("isp.daynight");
    CHECK(k && vf_key_check(k, "night", NULL) == 0 && vf_key_check(k, "nigh", NULL) != 0 &&
          vf_key_check(k, "auto|day", NULL) != 0 && vf_key_check(k, "", NULL) != 0);
    k = vf_key_find("osd.label");
    CHECK(k && vf_key_check(k, "Living room (1)", NULL) == 0 && vf_key_check(k, "a;b", NULL) != 0 &&
          vf_key_check(k, "abcdefghijabcdefghijabcdefghijabc", NULL) != 0 && vf_key_check(k, "", NULL) == 0);
    k = vf_key_find("isp.mirror");
    CHECK(k && vf_key_check(k, "1", NULL) == 0 && vf_key_check(k, "2", NULL) != 0);
    CHECK(vf_key_find("no.such.key") == NULL);
    /* owner decisions are the defaults */
    CHECK(!strcmp(vf_key_find("venc.main.qp_min")->def, "26"));
    CHECK(!strcmp(vf_key_find("venc.view.iqp_min")->def, "26"));
    CHECK(!strcmp(vf_key_find("venc.main.bitrate")->def, "3072"));
    CHECK(!strcmp(vf_key_find("venc.view.bitrate")->def, "1536"));
    CHECK(!strcmp(vf_key_find("venc.main.gop")->def, "40"));
    CHECK(!strcmp(vf_key_find("ai.fps")->def, "4"));

    /* request lines */
    struct vf_ctl_req q;
    char l1[] = "t1 SET osd.label Living room\n";
    CHECK(vf_ctl_parse(l1, &q) == 0 && !strcmp(q.tag, "t1") && !strcmp(q.verb, "SET") &&
          !strcmp(q.arg, "osd.label") && !strcmp(q.rest, "Living room"));
    char l2[] = "42 GET isp.daynight\r\n";
    CHECK(vf_ctl_parse(l2, &q) == 0 && !strcmp(q.arg, "isp.daynight") && !*q.rest);
    char l3[] = "a LIST";
    CHECK(vf_ctl_parse(l3, &q) == 0 && !*q.arg);
    char l4[] = "a LIST venc.";
    CHECK(vf_ctl_parse(l4, &q) == 0 && !strcmp(q.arg, "venc."));
    char l5[] = "x DO idr main";
    CHECK(vf_ctl_parse(l5, &q) == 0 && !strcmp(q.arg, "idr") && !strcmp(q.rest, "main"));
    char l6[] = "x SET osd.label ";
    CHECK(vf_ctl_parse(l6, &q) == 0 && !*q.rest);       /* empty value */
    char l7[] = "p PING";
    CHECK(vf_ctl_parse(l7, &q) == 0);
    const char *badl[] = { "", "t1", "t1 ", "t1 FOO x", "toolongtag GET a", "t-1 GET a", "t1 GET",
                           "t1 SET key", "t1 PING x", "t1 STATUS x", "t1 GET a\tb", "t1 DO", "t1 GET \x80" };
    for (size_t i = 0; i < sizeof badl / sizeof badl[0]; i++) {
        char tmp[64];
        snprintf(tmp, sizeof tmp, "%s", badl[i]);
        int r = vf_ctl_parse(tmp, &q);
        if (r == 0)
            fprintf(stderr, "accepted bad request %zu: %s\n", i, badl[i]);
        CHECK(r != 0);
    }
    char longl[VF_CTL_LINE_MAX + 8];
    memset(longl, 'a', sizeof longl - 1);
    longl[sizeof longl - 1] = 0;
    CHECK(vf_ctl_parse(longl, &q) != 0);

    /* vf.conf */
    char p[128];
    vf_path(p, sizeof p, "vf.conf", NULL);
    vf_mkdirs(NULL, 0755);
    FILE *f = fopen(p, "w");
    fprintf(f, "# comment\n\nvenc.view.bitrate=1024\nvenc.main.bitrate=99\nisp.daynight=night\n"
               "no.such=1\nnoequals\nnpu.person_score=600\nosd.label=Mum's room\n");
    for (int i = 0; i < 1500; i++)
        fputc('x', f);
    fprintf(f, "\nvenc.view.gop=20\n");
    fclose(f);
    setenv("VF_CONF", p, 1);
    char acc[1024] = "";
    nbad = 0;
    CHECK_EQ(vf_conf_load(VF_D_CAPTURE, conf_cb, conf_bad, acc), 3);
    CHECK(!strcmp(acc, "venc.view.bitrate=1024;isp.daynight=night;venc.view.gop=20;"));
    CHECK_EQ(nbad, 5);           /* bitrate 99, no.such, noequals, the label's quote, long line */
    acc[0] = 0;
    CHECK_EQ(vf_conf_load(NULL, conf_cb, NULL, acc), 4);
    CHECK(strstr(acc, "npu.person_score=600;") != NULL);
    unlink(p);
    CHECK_EQ(vf_conf_load(NULL, conf_cb, NULL, acc), 0);    /* no file: defaults */
    unsetenv("VF_CONF");

    /* socket round trip */
    int ls = vf_ctl_listen(VF_D_CAPTURE);
    CHECK(ls >= 0);
    char sp[128];
    vf_path(sp, sizeof sp, VF_SUB_CTL, NULL);
    struct stat st;
    CHECK(stat(sp, &st) == 0 && (st.st_mode & 0777) == 0700);
    int c = vf_ctl_connect(VF_D_CAPTURE);
    CHECK(c >= 0);
    struct pollfd pf = { ls, POLLIN, 0 };
    CHECK(poll(&pf, 1, 1000) == 1);
    int s = accept(ls, NULL, NULL);
    CHECK(s >= 0);
    if (getuid() == 0) {
        CHECK(vf_ctl_peer_ok(s) == 1);
    } else {
        CHECK(vf_ctl_peer_ok(s) == 0);                      /* tests usually run unprivileged */
    }
    close(s);
    close(c);
    close(ls);
    CHECK(vf_ctl_connect(VF_D_NPU) < 0);
}

static void test_audio(void)
{
    /* G.711 mu-law: decode then encode is the identity, except the negative zero 0x7f */
    int bad = 0;
    for (int u = 0; u < 256; u++) {
        uint8_t back = vf_ulaw_encode(vf_ulaw_decode((uint8_t)u));
        if (back != (uint8_t)u && !(u == 0x7f && back == 0xff))
            bad++;
    }
    CHECK_EQ(bad, 0);
    CHECK_EQ(vf_ulaw_encode(0), 0xff);
    CHECK_EQ(vf_ulaw_encode(32767), 0x80);
    CHECK_EQ(vf_ulaw_encode(-32768), 0x00);
    CHECK_EQ(vf_ulaw_decode(0x80), 32124);
    CHECK_EQ(vf_ulaw_decode(0x00), -32124);
    /* monotonic: larger input never gives a smaller decoded value */
    int prev = -40000, mono = 1;
    for (int x = -32768; x <= 32767; x += 7) {
        int d = vf_ulaw_decode(vf_ulaw_encode((int16_t)x));
        if (d < prev)
            mono = 0;
        prev = d;
    }
    CHECK(mono);
    CHECK_EQ(vf_alaw_decode(0xd5), 8);
    CHECK_EQ(vf_alaw_decode(0x55), -8);
    CHECK_EQ(vf_alaw_decode(0xaa), 32256);

    /* talk-back datagram */
    vf_mkdirs(VF_SUB_AUDIO, 0755);
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_AUDIO, VF_TALK_SOCK);
    unlink(a.sun_path);
    int rx = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    CHECK(rx >= 0 && bind(rx, (struct sockaddr *)&a, sizeof a) == 0);
    int tx = vf_talk_open();
    CHECK(tx >= 0);
    struct vf_talk_hdr h = { VF_TALK_MAGIC, VF_TALK_VERSION, VF_KIND_PCMU, VF_TALK_F_START,
                             VF_TALK_SRC_RTSP, 0x1234, 7, 160 };
    uint8_t pl[160];
    memset(pl, 0xff, sizeof pl);
    CHECK_EQ(vf_talk_send(tx, &h, pl), 0);
    uint8_t buf[2048];
    ssize_t n = recv(rx, buf, sizeof buf, 0);
    CHECK_EQ(n, 176);
    struct vf_talk_hdr g;
    const uint8_t *pp;
    CHECK_EQ(vf_talk_parse(buf, (size_t)n, &g, &pp), 160);
    CHECK(g.talker == 0x1234 && g.seq == 7 && pp[0] == 0xff);
    CHECK(vf_talk_parse(buf, (size_t)n - 1, &g, &pp) < 0);      /* length mismatch */
    buf[0] ^= 1;
    CHECK(vf_talk_parse(buf, (size_t)n, &g, &pp) < 0);          /* magic */
    h.len = 1000;
    CHECK(vf_talk_send(tx, &h, pl) == -EMSGSIZE);
    h.len = 3;
    h.codec = VF_KIND_S16LE;                                    /* odd byte count of 16-bit PCM */
    memcpy(buf, &h, sizeof h);
    CHECK(vf_talk_parse(buf, sizeof h + 3, &g, &pp) < 0);
    close(rx);
    unlink(a.sun_path);
    CHECK(vf_talk_send(tx, &h, pl) < 0);                       /* nobody listening: an error, no block */
    close(tx);
}

static void test_hw(void)
{
    CHECK_EQ(sizeof(struct xm_mmb_info), 80);
    CHECK(xm_mmz_contains(0x3C300000u, 4096));
    CHECK(xm_mmz_contains(0x3C300000u + (61u << 20) - 4096, 4096));
    CHECK(!xm_mmz_contains(0x3C300000u + (61u << 20) - 4095, 4096));
    CHECK(!xm_mmz_contains(0x3C2FF000u, 4096));
    CHECK(!xm_mmz_contains(0x3C300000u, 0xffffffffu));
    CHECK_EQ(VF_ISP_API_VERSION, 1);
}

int main(void)
{
    vft_rundir("misc");
    test_common();
    test_events_parse();
    test_events_socket();
    test_status();
    test_ctl();
    test_audio();
    test_hw();
    vft_rundir_cleanup();
    return vft_report("test_misc");
}
