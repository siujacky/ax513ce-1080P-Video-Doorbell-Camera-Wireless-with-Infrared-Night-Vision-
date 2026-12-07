/* SPDX-License-Identifier: MIT */
/*
 * ax513-qrsetup: Camera-lens QR Code Reader & Wi-Fi QR Provisioning daemon for AX513CE doorbell.
 *
 * Captures 16:9 square-pixel NV12 luma frames from /dev/vps ch 1 (640x360, shared cleanly with
 * VENC; automatic fallback to ch 4 480x320) or --pgm in offline tests, and runs a fast multi-pass
 * decoder (2-D integral-image adaptive local thresholding + raw quirc + dark-mode inverted +
 * 2x bilinear upscale fallback) so glowing phone screens, dark-mode QR codes, uneven lighting,
 * and small/distant QR codes decode reliably on real hardware.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ax513_hw.h"
#include "ax513_ipc.h"
#include "ax513_voice.h"
#include "quirc.h"
#include "wifi_qr.h"

static volatile sig_atomic_t g_stop = 0;
static void on_sig(int s) { (void)s; g_stop = 1; }

void cctv_log(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-qrsetup: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static int wifi_conf_has_ssid(const char *path) {
    char ssid[64] = {0};
    return (ax513_conf_get(path, "ssid", ssid, sizeof(ssid)) && ssid[0] != '\0');
}

static int wifi_status_is_connected(const char *path) {
    if (!path || !*path) return 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char buf[2048];
    size_t n = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    buf[n] = '\0';
    const char *p = strstr(buf, "\"connected\"");
    if (!p) return 0;
    p += 11;
    while (*p == ' ' || *p == '\t' || *p == ':') p++;
    return (*p == '1');
}

struct qr_diag {
    int  candidates;
    int  luma_mean;
    char last_err[64];
};

static void write_qr_status(const char *status_path, int scanning, const char *mode,
                            uint32_t frames, uint32_t w, uint32_t h, uint32_t vps_chn,
                            const struct qr_diag *diag,
                            int decoded, uint32_t decoded_count,
                            const char *ssid, const char *text, int64_t last_ts) {
    if (!status_path || !*status_path) return;
    char ssid_esc[128], text_esc[1024], err_esc[128];
    ax513_json_escape(ssid ? ssid : "", ssid_esc, sizeof(ssid_esc));
    ax513_json_escape(text ? text : "", text_esc, sizeof(text_esc));
    ax513_json_escape((diag && diag->last_err[0]) ? diag->last_err : "", err_esc, sizeof(err_esc));
    int cand = diag ? diag->candidates : 0;
    int luma = diag ? diag->luma_mean : 0;
    char buf[1792];
    int n = snprintf(buf, sizeof(buf),
        "{\"scanning\":%d,\"mode\":\"%s\",\"frames\":%u,\"width\":%u,\"height\":%u,\"vps_chn\":%u,"
        "\"candidates\":%d,\"luma\":%d,\"last_err\":\"%s\","
        "\"decoded\":%d,\"decoded_count\":%u,\"last_ssid\":\"%s\",\"last_text\":\"%s\",\"last_ts\":%lld}\n",
        scanning ? 1 : 0, (mode && *mode) ? mode : "wifi_setup",
        frames, w, h, vps_chn, cand, luma, err_esc,
        decoded ? 1 : 0, decoded_count, ssid_esc, text_esc, (long long)last_ts);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)ax513_write_file_atomic(status_path, buf, (size_t)n, 0644);
    }
}

/* Reusable scratch buffers for zero per-frame heap churn */
struct qr_scratch {
    uint8_t  *ycopy;
    size_t    ycopy_cap;
    uint32_t *ii;
    size_t    ii_cap;
    uint8_t  *bin;
    size_t    bin_cap;
    uint8_t  *up;
    size_t    up_cap;
};

static void qr_scratch_free(struct qr_scratch *sc) {
    if (!sc) return;
    free(sc->ycopy); sc->ycopy = NULL; sc->ycopy_cap = 0;
    free(sc->ii);    sc->ii = NULL;    sc->ii_cap = 0;
    free(sc->bin);   sc->bin = NULL;   sc->bin_cap = 0;
    free(sc->up);    sc->up = NULL;    sc->up_cap = 0;
}

static uint8_t *qr_scratch_copy_luma(struct qr_scratch *sc, const uint8_t *y,
                                     int w, int h, int stride) {
    size_t npix = (size_t)w * (size_t)h;
    if (npix > sc->ycopy_cap) {
        uint8_t *p = realloc(sc->ycopy, npix);
        if (!p) return NULL;
        sc->ycopy = p;
        sc->ycopy_cap = npix;
    }
    if (stride == w) {
        memcpy(sc->ycopy, y, npix);
    } else {
        for (int r = 0; r < h; r++) {
            memcpy(sc->ycopy + (size_t)r * (size_t)w, y + (size_t)r * (size_t)stride, (size_t)w);
        }
    }
    return sc->ycopy;
}

static int qr_scratch_ensure(struct qr_scratch *sc, int w, int h, int need_up) {
    size_t npix = (size_t)w * (size_t)h;
    size_t nii  = (size_t)(w + 1) * (size_t)(h + 1);
    if (nii > sc->ii_cap) {
        uint32_t *p = realloc(sc->ii, nii * sizeof(uint32_t));
        if (!p) return -1;
        sc->ii = p;
        sc->ii_cap = nii;
    }
    if (npix > sc->bin_cap) {
        uint8_t *p = realloc(sc->bin, npix);
        if (!p) return -1;
        sc->bin = p;
        sc->bin_cap = npix;
    }
    if (need_up && npix > sc->up_cap) {
        uint8_t *p = realloc(sc->up, npix);
        if (!p) return -1;
        sc->up = p;
        sc->up_cap = npix;
    }
    return 0;
}

static int compute_luma_mean(const uint8_t *y, int w, int h, int stride) {
    uint64_t sum = 0;
    uint32_t cnt = 0;
    for (int r = 0; r < h; r += 4) {
        const uint8_t *row = y + (size_t)r * (size_t)stride;
        for (int c = 0; c < w; c += 4) {
            sum += row[c];
            cnt++;
        }
    }
    return cnt ? (int)(sum / cnt) : 0;
}

/* O(W*H) 2-D summed-area table (integral image) */
static void build_integral_image(const uint8_t *src, int w, int h, int stride, uint32_t *ii) {
    size_t iw = (size_t)(w + 1);
    memset(ii, 0, iw * sizeof(uint32_t));
    for (int y = 0; y < h; y++) {
        const uint8_t *srow = src + (size_t)y * (size_t)stride;
        const uint32_t *prev = ii + (size_t)y * iw;
        uint32_t *cur = ii + (size_t)(y + 1) * iw;
        uint32_t rs = 0;
        cur[0] = 0;
        for (int x = 0; x < w; x++) {
            rs += srow[x];
            cur[x + 1] = prev[x + 1] + rs;
        }
    }
}

/* Fast division-free O(W*H) 2-D local mean adaptive binarization (beats 1-D threshold on backlit screens) */
static void adaptive_binarize(const uint8_t *src, int w, int h, int stride,
                              const uint32_t *ii, int rad, int bias, int invert,
                              uint8_t *dst) {
    size_t iw = (size_t)(w + 1);
    for (int y = 0; y < h; y++) {
        int y0 = y - rad;
        if (y0 < 0) y0 = 0;
        int y1 = y + rad + 1;
        if (y1 > h) y1 = h;
        const uint32_t *r0 = ii + (size_t)y0 * iw;
        const uint32_t *r1 = ii + (size_t)y1 * iw;
        const uint8_t *srow = src + (size_t)y * (size_t)stride;
        uint8_t *drow = dst + (size_t)y * (size_t)w;
        uint32_t dy = (uint32_t)(y1 - y0);
        for (int x = 0; x < w; x++) {
            int x0 = x - rad;
            if (x0 < 0) x0 = 0;
            int x1 = x + rad + 1;
            if (x1 > w) x1 = w;
            uint32_t sum = r1[x1] - r0[x1] - r1[x0] + r0[x0];
            uint32_t cnt = dy * (uint32_t)(x1 - x0);
            int pix = (int)srow[x];
            int dark;
            if (!invert) {
                dark = ((uint32_t)(pix + bias) * cnt < sum);
            } else {
                dark = (pix > bias) && ((uint32_t)(pix - bias) * cnt > sum);
            }
            drow[x] = dark ? 0u : 255u;
        }
    }
}

/* Fixed-point 2x bilinear upscale for small / distant QR codes */
static void upscale_2x_bilinear(const uint8_t *src, int sw, int sh, int stride, uint8_t *dst) {
    int dw = sw * 2;
    int dh = sh * 2;
    for (int y = 0; y < dh; y++) {
        int fy = y * 128 - 64;
        if (fy < 0) fy = 0;
        int max_y = (sh - 1) * 256;
        if (fy > max_y) fy = max_y;
        int y0 = fy >> 8;
        int y1 = (y0 + 1 < sh) ? (y0 + 1) : y0;
        int wy = fy & 255;
        int iwy = 256 - wy;
        const uint8_t *row0 = src + (size_t)y0 * (size_t)stride;
        const uint8_t *row1 = src + (size_t)y1 * (size_t)stride;
        uint8_t *drow = dst + (size_t)y * (size_t)dw;
        for (int x = 0; x < dw; x++) {
            int fx = x * 128 - 64;
            if (fx < 0) fx = 0;
            int max_x = (sw - 1) * 256;
            if (fx > max_x) fx = max_x;
            int x0 = fx >> 8;
            int x1 = (x0 + 1 < sw) ? (x0 + 1) : x0;
            int wx = fx & 255;
            int iwx = 256 - wx;
            int v0 = row0[x0] * iwx + row0[x1] * wx;
            int v1 = row1[x0] * iwx + row1[x1] * wx;
            drow[x] = (uint8_t)((v0 * iwy + v1 * wy + 32768) >> 16);
        }
    }
}

static int try_quirc_pass(struct quirc *q, const uint8_t *img, int w, int h, int stride,
                          int read_any, struct wifi_qr_cfg *creds,
                          char *out_text, size_t out_text_sz, struct qr_diag *diag) {
    if (stride < w) stride = w;
    if (quirc_resize(q, w, h) < 0) return 0;
    int qw = 0, qh = 0;
    uint8_t *dst = quirc_begin(q, &qw, &qh);
    if (!dst || qw != w || qh != h) return 0;
    if (stride == w) {
        memcpy(dst, img, (size_t)w * (size_t)h);
    } else {
        for (int r = 0; r < h; r++) {
            memcpy(dst + (size_t)r * (size_t)w, img + (size_t)r * (size_t)stride, (size_t)w);
        }
    }
    quirc_end(q);

    int count = quirc_count(q);
    if (diag && count > diag->candidates) diag->candidates = count;

    for (int i = 0; i < count; i++) {
        struct quirc_code code;
        struct quirc_data data;
        quirc_extract(q, i, &code);
        quirc_decode_error_t err = quirc_decode(&code, &data);
        if (err != QUIRC_SUCCESS) {
            quirc_flip(&code);
            err = quirc_decode(&code, &data);
        }
        if (err != QUIRC_SUCCESS) {
            if (diag && !diag->last_err[0]) {
                snprintf(diag->last_err, sizeof(diag->last_err), "%s", quirc_strerror(err));
            }
            continue;
        }
        char text[512];
        size_t n = (size_t)data.payload_len;
        if (n >= sizeof(text)) n = sizeof(text) - 1;
        memcpy(text, data.payload, n);
        text[n] = '\0';
        if (read_any) {
            /* Trim trailing CR/LF and sanitize control bytes so event JSON stays clean */
            while (n > 0 && (text[n - 1] == '\r' || text[n - 1] == '\n')) text[--n] = '\0';
            for (size_t j = 0; j < n; j++) {
                unsigned char c = (unsigned char)text[j];
                if (c < 0x20u && c != '\t') text[j] = ' ';
            }
            if (n > 0) {
                if (out_text && out_text_sz > 0) snprintf(out_text, out_text_sz, "%s", text);
                if (diag) diag->last_err[0] = '\0';
                return 1;
            }
        } else if (creds && wifi_qr_parse(text, n, creds, NULL, 0) == 0 && creds->ssid[0] != '\0') {
            if (out_text && out_text_sz > 0) snprintf(out_text, out_text_sz, "%s", text);
            if (diag) diag->last_err[0] = '\0';
            return 1;
        } else if (diag && !diag->last_err[0]) {
            snprintf(diag->last_err, sizeof(diag->last_err), "not a WIFI: QR");
        }
    }
    return 0;
}

static int decode_luma_frame_multi(struct quirc *q, struct qr_scratch *sc,
                                   const uint8_t *y, int w, int h, int stride,
                                   int allow_upscale, int read_any,
                                   struct wifi_qr_cfg *creds,
                                   char *out_text, size_t out_text_sz,
                                   struct qr_diag *diag) {
    if (out_text && out_text_sz > 0) out_text[0] = '\0';
    if (stride < w) stride = w;
    if (diag) {
        diag->candidates = 0;
        diag->last_err[0] = '\0';
        diag->luma_mean = compute_luma_mean(y, w, h, stride);
    }

    int have_ii = (sc && qr_scratch_ensure(sc, w, h, 0) == 0);
    if (have_ii) {
        build_integral_image(y, w, h, stride, sc->ii);

        /* Pass 1: 2-D adaptive local threshold (rad=12, bias=8) — excels on backlit phone screens */
        adaptive_binarize(y, w, h, stride, sc->ii, 12, 8, 0, sc->bin);
        if (try_quirc_pass(q, sc->bin, w, h, w, read_any, creds, out_text, out_text_sz, diag))
            return 1;
    }

    /* Pass 2: Raw luma into quirc (handles very large close-up QR codes with >24px modules) */
    if (g_stop) return 0;
    if (try_quirc_pass(q, y, w, h, stride, read_any, creds, out_text, out_text_sz, diag))
        return 1;

    if (have_ii) {
        /* Pass 3: Fine-scale 2-D adaptive (rad=6, bias=4) — denser or lower-contrast QR codes */
        if (g_stop) return 0;
        adaptive_binarize(y, w, h, stride, sc->ii, 6, 4, 0, sc->bin);
        if (try_quirc_pass(q, sc->bin, w, h, w, read_any, creds, out_text, out_text_sz, diag))
            return 1;

        /* Pass 4: Wide-scale 2-D adaptive (rad=24, bias=10) — large close-up phone QR codes */
        if (g_stop) return 0;
        adaptive_binarize(y, w, h, stride, sc->ii, 24, 10, 0, sc->bin);
        if (try_quirc_pass(q, sc->bin, w, h, w, read_any, creds, out_text, out_text_sz, diag))
            return 1;

        /* Pass 5: Inverted 2-D adaptive (rad=12, bias=8) — dark-mode white-on-black QR codes */
        if (g_stop) return 0;
        adaptive_binarize(y, w, h, stride, sc->ii, 12, 8, 1, sc->bin);
        if (try_quirc_pass(q, sc->bin, w, h, w, read_any, creds, out_text, out_text_sz, diag))
            return 1;

        /* Pass 6: 2x bilinear upscale + 2-D adaptive — small or distant QR codes */
        if (!g_stop && allow_upscale && w <= 640 && h <= 480) {
            int uw = w * 2, uh = h * 2;
            if (qr_scratch_ensure(sc, uw, uh, 1) == 0) {
                upscale_2x_bilinear(y, w, h, stride, sc->up);
                build_integral_image(sc->up, uw, uh, uw, sc->ii);
                adaptive_binarize(sc->up, uw, uh, uw, sc->ii, 22, 7, 0, sc->bin);
                if (try_quirc_pass(q, sc->bin, uw, uh, uw, read_any, creds, out_text, out_text_sz, diag))
                    return 1;
            }
        }
    }

    return 0;
}

static int write_wifi_conf(const char *conf_path, const struct wifi_qr_cfg *creds) {
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "ssid=%s\npassword=%s\n", creds->ssid, creds->pass);
    if (n <= 0 || (size_t)n >= sizeof(buf)) return -1;
    return ax513_write_file_atomic(conf_path, buf, (size_t)n, 0600);
}

static uint8_t *load_pgm(const char *path, int *out_w, int *out_h) {
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    char magic[4] = {0};
    int w = 0, h = 0, maxv = 0;
    if (fscanf(f, "%2s %d %d %d", magic, &w, &h, &maxv) != 4 ||
        strcmp(magic, "P5") != 0 || w <= 0 || h <= 0 || w > 2048 || h > 2048 || maxv != 255) {
        fclose(f);
        return NULL;
    }
    fgetc(f); /* single whitespace separator */
    size_t sz = (size_t)w * (size_t)h;
    uint8_t *buf = malloc(sz);
    if (!buf || fread(buf, 1, sz, f) != sz) {
        free(buf);
        fclose(f);
        return NULL;
    }
    fclose(f);
    *out_w = w;
    *out_h = h;
    return buf;
}

static void play_named_voice(const char *voice_dir, const char *name, int wait_ms) {
    if (!voice_dir || !*voice_dir || !name || !*name) return;
    char vp[256];
    if (snprintf(vp, sizeof(vp), "%s/%s", voice_dir, name) < (int)sizeof(vp)) {
        (void)ax513_voice_play_file(vp, wait_ms);
    }
}

static void play_two_voices(const char *voice_dir, const char *name1, const char *name2, int wait_ms) {
    if (!voice_dir || !*voice_dir || !name1 || !*name1) return;
    char p1[256], p2[256];
    if (snprintf(p1, sizeof(p1), "%s/%s", voice_dir, name1) >= (int)sizeof(p1)) return;
    if (name2 && *name2 && snprintf(p2, sizeof(p2), "%s/%s", voice_dir, name2) < (int)sizeof(p2) &&
        access(p2, R_OK) == 0) {
        const char *seq[2] = { p1, p2 };
        const uint16_t gaps[2] = { 100u, 0u };
        (void)ax513_voice_play_seq(seq, gaps, 2u, wait_ms);
    } else {
        (void)ax513_voice_play_file(p1, wait_ms);
    }
}

int main(int argc, char **argv) {
    const char *pgm_file    = NULL;
    const char *play_file   = NULL;
    const char *speak_ip    = NULL;
    const char *wifi_conf   = AX513_WIFI_CONF;
    const char *wifi_status = AX513_WIFI_STATUS_JSON;
    const char *voice_dir   = AX513_VOICE_DIR_DEFAULT;
    const char *status_json = AX513_RUN_DIR "/qr_status.json";
    const char *pid_file    = AX513_RUN_DIR "/qrsetup.pid";
    const char *events_sock = AX513_EVENTS_SOCK;
    const char *events_log  = AX513_EVENTS_LOG;
    int timeout_s     = 180;
    int vps_chn       = 1; /* Default VPS ch1 (640x360 16:9 square pixels; auto-fallback to ch4) */
    int no_voice      = 0;
    int no_persist    = 0;
    int force_scan    = 0;
    int setup_mode    = 0;
    int boot_announce = 0;
    int only_announce = 0;
    int read_any      = 0;
    int continuous    = 0;
    int speak_repeat  = 1;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--pgm") && i + 1 < argc)         pgm_file = argv[++i];
        else if (!strcmp(argv[i], "--play") && i + 1 < argc)   play_file = argv[++i];
        else if (!strcmp(argv[i], "--speak-ip") && i + 1 < argc) { speak_ip = argv[++i]; speak_repeat = 1; }
        else if (!strcmp(argv[i], "--speak-ip-once") && i + 1 < argc) { speak_ip = argv[++i]; speak_repeat = 0; }
        else if (!strcmp(argv[i], "--wifi-conf") && i + 1 < argc) wifi_conf = argv[++i];
        else if (!strcmp(argv[i], "--wifi-status") && i + 1 < argc) wifi_status = argv[++i];
        else if (!strcmp(argv[i], "--voice-dir") && i + 1 < argc) voice_dir = argv[++i];
        else if (!strcmp(argv[i], "--status") && i + 1 < argc) status_json = argv[++i];
        else if (!strcmp(argv[i], "--pid") && i + 1 < argc)    pid_file = argv[++i];
        else if (!strcmp(argv[i], "--events-sock") && i + 1 < argc) events_sock = argv[++i];
        else if (!strcmp(argv[i], "--events-log") && i + 1 < argc) events_log = argv[++i];
        else if (!strcmp(argv[i], "--timeout") && i + 1 < argc) timeout_s = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--vps-chn") && i + 1 < argc) vps_chn = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--no-voice"))               no_voice = 1;
        else if (!strcmp(argv[i], "--no-persist"))             no_persist = 1;
        else if (!strcmp(argv[i], "--force"))                  force_scan = 1;
        else if (!strcmp(argv[i], "--setup-mode"))             setup_mode = 1;
        else if (!strcmp(argv[i], "--boot-announce"))          boot_announce = 1;
        else if (!strcmp(argv[i], "--only-announce"))          only_announce = 1;
        else if (!strcmp(argv[i], "--read-any"))               { read_any = 1; force_scan = 1; }
        else if (!strcmp(argv[i], "--continuous"))             continuous = 1;
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-qrsetup 1.6");
            return 0;
        }
    }
    if (vps_chn < 0 || vps_chn > 4) vps_chn = 1;
    const char *mode_str = read_any ? "reader" : (setup_mode ? "setup_mode" : "wifi_setup");

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGPIPE, SIG_IGN);

    /* Standalone voice prompt / spoken IP playback modes (used by init scripts & diagnostics) */
    if (play_file) {
        return ax513_voice_play_file(play_file, 15000) == 0 ? 0 : 1;
    }
    if (speak_ip) {
        return ax513_voice_speak_ip(voice_dir, speak_ip, 1, speak_repeat, 15000) == 0 ? 0 : 1;
    }

    struct quirc *q = quirc_new();
    if (!q) return 1;

    struct qr_scratch sc;
    memset(&sc, 0, sizeof(sc));

    struct wifi_qr_cfg creds;
    memset(&creds, 0, sizeof(creds));

    /* Single-frame PGM test mode */
    if (pgm_file) {
        int w = 0, h = 0;
        uint8_t *img = load_pgm(pgm_file, &w, &h);
        if (!img) { quirc_destroy(q); cctv_log("bad PGM %s", pgm_file); return 2; }
        char qr_text[512] = "";
        struct qr_diag diag;
        memset(&diag, 0, sizeof(diag));
        int ok = decode_luma_frame_multi(q, &sc, img, w, h, w, 1, read_any, &creds,
                                         qr_text, sizeof(qr_text), &diag);
        free(img);
        qr_scratch_free(&sc);
        quirc_destroy(q);
        if (!ok) {
            cctv_log("no %s QR found in %s (cand=%d err=%s)",
                     read_any ? "valid" : "Wi-Fi", pgm_file, diag.candidates,
                     diag.last_err[0] ? diag.last_err : "none");
            return 1;
        }
        if (read_any) {
            int64_t ts = (int64_t)time(NULL);
            write_qr_status(status_json, 0, mode_str, 1u, (uint32_t)w, (uint32_t)h, 0u,
                            &diag, 1, 1u, "", qr_text, ts);
            ax513_emit_event(events_sock, events_log, "qr_code");
            printf("decoded qr=%s\n", qr_text);
            return 0;
        }
        if (write_wifi_conf(wifi_conf, &creds) != 0) return 3;
        printf("decoded ssid=%s\n", creds.ssid);
        return 0;
    }

    (void)ax513_mkdir_p(AX513_RUN_DIR, 0755);

    /* Boot announce: wait for ax513-capture talk.sock, announce ready, exit if --only-announce or configured */
    if (boot_announce) {
        if (!no_voice) play_named_voice(voice_dir, "power_up.ulaw", 15000);
        if (only_announce || (!force_scan && !setup_mode && wifi_conf_has_ssid(wifi_conf))) {
            cctv_log("boot voice done (only_announce=%d); exiting cleanly", only_announce);
            if (!only_announce || access(status_json, F_OK) != 0) {
                write_qr_status(status_json, 0, mode_str, 0, 0, 0, (uint32_t)vps_chn, NULL, 0, 0, "", "", 0);
            }
            quirc_destroy(q);
            return 0;
        }
    }

    if (!force_scan && !setup_mode && !read_any && wifi_conf_has_ssid(wifi_conf)) {
        cctv_log("wifi.conf already configured (pass --force or --setup-mode to scan)");
        write_qr_status(status_json, 0, mode_str, 0, 0, 0, (uint32_t)vps_chn, NULL, 0, 0, "", "", 0);
        quirc_destroy(q);
        return 0;
    }

    /* Single-instance lock so repeated Web UI clicks never open duplicate VPS scanners */
    const char *lock_env = getenv("AX513_QR_LOCK");
    const char *lock_path = (lock_env && lock_env[0]) ? lock_env : (AX513_RUN_DIR "/qrsetup.lock");
    int lock_fd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lock_fd >= 0 && flock(lock_fd, LOCK_EX | LOCK_NB) != 0) {
        cctv_log("QR scanner already running");
        close(lock_fd);
        quirc_destroy(q);
        return 0;
    }

    if (pid_file && *pid_file) {
        char pbuf[32];
        int pn = snprintf(pbuf, sizeof(pbuf), "%ld\n", (long)getpid());
        if (pn > 0) (void)ax513_write_file_atomic(pid_file, pbuf, (size_t)pn, 0644);
    }

    cctv_log("starting lens QR scanner (mode=%s ch=%d continuous=%d timeout=%ds voice=%d)",
             mode_str, vps_chn, continuous, timeout_s, !no_voice);

    /* Wait up to 15s during early boot for ax513-capture to initialize /dev/vps */
    int vps_fd = -1, mem_fd = -1;
    int64_t vps_wait_end = ax513_mono_ms() + (setup_mode ? 15000LL : 2000LL);
    while (!g_stop) {
        if (vps_fd < 0) vps_fd = open(AX513_DEV_VPS, O_RDWR | O_CLOEXEC);
        if (mem_fd < 0) mem_fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
        if (vps_fd >= 0 && mem_fd >= 0) break;
        if (ax513_mono_ms() >= vps_wait_end) break;
        usleep(250000);
    }
    if (vps_fd < 0 || mem_fd < 0) {
        cctv_log("cannot open /dev/vps (%d) or /dev/mem (%d): %s", vps_fd, mem_fd, strerror(errno));
        write_qr_status(status_json, 0, mode_str, 0, 0, 0, (uint32_t)vps_chn, NULL, 0, 0, "", "", 0);
        if (vps_fd >= 0) close(vps_fd);
        if (mem_fd >= 0) close(mem_fd);
        if (pid_file && *pid_file) unlink(pid_file);
        if (lock_fd >= 0) close(lock_fd);
        quirc_destroy(q);
        return 1;
    }
    uint32_t active_chn = (uint32_t)vps_chn;
    if (ioctl(vps_fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)AX513_VPS_CHN_ID(0u, active_chn)) != 0) {
        cctv_log("VPS_SET_CHN(0,%u) failed (%s); falling back to ch4", active_chn, strerror(errno));
        active_chn = 4u;
        (void)ioctl(vps_fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)AX513_VPS_CHN_ID(0u, active_chn));
    }

    /* Write live scanning status immediately before optional setup voice so Web UI reflects active state at once */
    write_qr_status(status_json, 1, mode_str, 0, 0, 0, active_chn, NULL, 0, 0, "", "", 0);

    /* In --setup-mode, ax513-wifid already announces setup_mode.ulaw on entry (avoid double speech) */
    if (!no_voice && !read_any && !setup_mode) {
        if (boot_announce) play_named_voice(voice_dir, "setup_mode.ulaw", 5000);
        else               play_named_voice(voice_dir, "looking_qr.ulaw", 5000);
    }

    int64_t deadline = (timeout_s > 0) ? (ax513_mono_ms() + (int64_t)timeout_s * 1000LL) : 0;
    int64_t last_conf_chk = ax513_mono_ms();
    int64_t last_status_ms = 0;
    int64_t last_dec_mono = 0;
    int64_t last_dec_ts = 0;
    uint32_t frames = 0, fails = 0, consec_fails = 0, last_w = 0, last_h = 0, decoded_count = 0;
    int found = 0;
    int external_cfg = 0;
    char last_text[512] = "";
    struct qr_diag last_diag;
    memset(&last_diag, 0, sizeof(last_diag));

    while (!g_stop) {
        int64_t now = ax513_mono_ms();
        if (deadline > 0 && now >= deadline) break;

        /* In setup/unconfigured Wi-Fi mode, exit cleanly if Wi-Fi connects externally (BLE/USB/Web) */
        if (!force_scan && !read_any && now - last_conf_chk >= 2000) {
            last_conf_chk = now;
            if (setup_mode) {
                if (wifi_status_is_connected(wifi_status)) {
                    cctv_log("Wi-Fi connected externally; stopping setup-mode QR scan");
                    external_cfg = 1;
                    break;
                }
            } else if (wifi_conf_has_ssid(wifi_conf)) {
                cctv_log("wifi.conf configured externally (BLE/USB/Web); stopping QR scan");
                external_cfg = 1;
                break;
            }
        }

        ax513_vps_frame_t frm;
        memset(&frm, 0, sizeof(frm));
        struct { uint32_t ptr; uint32_t timeout_ms; } req = { (uint32_t)(uintptr_t)&frm, 500u };
        if (ioctl(vps_fd, AX513_VPS_GET_FRAME, &req) == 0) {
            consec_fails = 0;
            char cur_text[512] = "";
            int hit = 0;
            uint8_t *cached_y = NULL;
            uint32_t fw = 0, fh = 0;
            if (frm.u32Width >= 160 && frm.u32Width <= 1920 &&
                frm.u32Height >= 120 && frm.u32Height <= 1080 &&
                frm.u32PhysAddr[0] >= 0x01000000u) {
                frames++;
                fw = last_w = frm.u32Width;
                fh = last_h = frm.u32Height;
                uint32_t y_stride = (frm.u32Stride[0] >= frm.u32Width && frm.u32Stride[0] <= 4096u)
                                  ? frm.u32Stride[0] : ((frm.u32Width + 63u) & ~63u);
                if (frames == 1u) {
                    cctv_log("first VPS ch%u frame received (%ux%u phys=0x%x stride=%u)",
                             active_chn, last_w, last_h, frm.u32PhysAddr[0], y_stride);
                } else if ((frames % 200u) == 0u) {
                    cctv_log("scanning live VPS ch%u... frames=%u (%ux%u luma=%d cand=%d)",
                             active_chn, frames, last_w, last_h, last_diag.luma_mean, last_diag.candidates);
                }
                size_t ysz = (size_t)y_stride * (size_t)fh;
                uint32_t pg_off = frm.u32PhysAddr[0] & 4095u;
                void *m = mmap(NULL, ysz + pg_off, PROT_READ, MAP_SHARED,
                               mem_fd, (off_t)(frm.u32PhysAddr[0] & ~4095u));
                if (m != MAP_FAILED) {
                    /* Single fast memcpy from uncached /dev/mem -> L1/L2 cached RAM, then release VPS immediately */
                    cached_y = qr_scratch_copy_luma(&sc, (const uint8_t *)m + pg_off,
                                                    (int)fw, (int)fh, (int)y_stride);
                    munmap(m, ysz + pg_off);
                }
            }
            (void)ioctl(vps_fd, AX513_VPS_REL_FRAME, &frm);
            if (cached_y && !g_stop) {
                /* Run 2x upscale pass every 3rd frame when native passes miss, keeping scanning >=5 fps */
                int allow_up = ((frames % 3u) == 0u);
                hit = decode_luma_frame_multi(q, &sc, cached_y, (int)fw, (int)fh, (int)fw,
                                              allow_up, read_any, &creds,
                                              cur_text, sizeof(cur_text), &last_diag);
            }
            if (hit) {
                if (read_any) {
                    /* Deduplicate identical QR held continuously within 4 s; distinct QR logs immediately */
                    int dup = (last_text[0] && strcmp(last_text, cur_text) == 0 && (now - last_dec_mono) < 4000LL);
                    if (!dup) {
                        found = 1;
                        decoded_count++;
                        last_dec_mono = now;
                        last_dec_ts = (int64_t)time(NULL);
                        snprintf(last_text, sizeof(last_text), "%s", cur_text);
                        cctv_log("decoded QR #%u (ch%u %ux%u f=%u): %s",
                                 decoded_count, active_chn, last_w, last_h, frames, last_text);
                        write_qr_status(status_json, continuous ? 1 : 0, mode_str,
                                        frames, last_w, last_h, active_chn, &last_diag,
                                        1, decoded_count, "", last_text, last_dec_ts);
                        last_status_ms = now;
                        ax513_emit_event(events_sock, events_log, "qr_code");
                        if (!no_voice) play_named_voice(voice_dir, "scan_beep.ulaw", 1200);
                        if (!continuous) break;
                    }
                } else {
                    found = 1;
                    decoded_count++;
                    last_dec_ts = (int64_t)time(NULL);
                    snprintf(last_text, sizeof(last_text), "%s", cur_text);
                    break;
                }
            }
        } else {
            fails++;
            consec_fails++;
            if (fails == 1u || (fails % 100u) == 0u) {
                cctv_log("VPS_GET_FRAME ch%u wait/retry count=%u (%s)", active_chn, fails, strerror(errno));
            }
            if (active_chn != 4u && consec_fails >= 3u) {
                cctv_log("VPS ch%u returned %u consecutive failures; falling back to ch4",
                         active_chn, consec_fails);
                active_chn = 4u;
                consec_fails = 0;
                (void)ioctl(vps_fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)AX513_VPS_CHN_ID(0u, active_chn));
            }
        }

        if (frames == 1u || now - last_status_ms >= 500) {
            last_status_ms = now;
            write_qr_status(status_json, 1, mode_str, frames, last_w, last_h, active_chn,
                            &last_diag, decoded_count > 0, decoded_count, "", last_text, last_dec_ts);
        }
        /* ~4-5 fps responsive scanning while keeping Cortex-A7 CPU low and sharing VPS ch1 cleanly */
        usleep(120000);
    }

    close(vps_fd);
    close(mem_fd);
    qr_scratch_free(&sc);
    quirc_destroy(q);

    int rc = (external_cfg || (read_any && found)) ? 0 : 1;
    if (read_any) {
        cctv_log("QR reader stopped (ch%u frames=%u decoded=%u)", active_chn, frames, decoded_count);
        write_qr_status(status_json, 0, mode_str, frames, last_w, last_h, active_chn,
                        &last_diag, decoded_count > 0, decoded_count, "", last_text, last_dec_ts);
    } else if (found) {
        cctv_log("decoded Wi-Fi QR code (ssid=%s) on ch%u after %u frames", creds.ssid, active_chn, frames);
        if (!no_voice) {
            play_two_voices(voice_dir, "scan_beep.ulaw", "qr_received.ulaw", 2000);
        }
        if (write_wifi_conf(wifi_conf, &creds) == 0) {
            if (!no_persist) ax513_persist_save_async();
            FILE *pf = fopen("/run/ax513/wifid.pid", "r");
            if (pf) {
                long pid = 0;
                if (fscanf(pf, "%ld", &pid) == 1 && pid > 1) (void)kill((pid_t)pid, SIGHUP);
                fclose(pf);
            }
            write_qr_status(status_json, 0, mode_str, frames, last_w, last_h, active_chn,
                            &last_diag, 1, decoded_count, creds.ssid, last_text, last_dec_ts);
            rc = 0;
        } else {
            cctv_log("failed to write %s: %s", wifi_conf, strerror(errno));
            write_qr_status(status_json, 0, mode_str, frames, last_w, last_h, active_chn,
                            &last_diag, 0, 0, "", "", 0);
        }
    } else {
        cctv_log("scanner stopped (ch%u frames=%u external_cfg=%d)", active_chn, frames, external_cfg);
        write_qr_status(status_json, 0, mode_str, frames, last_w, last_h, active_chn,
                        &last_diag, 0, 0, "", "", 0);
    }

    if (pid_file && *pid_file) unlink(pid_file);
    if (lock_fd >= 0) close(lock_fd);
    return rc;
}
