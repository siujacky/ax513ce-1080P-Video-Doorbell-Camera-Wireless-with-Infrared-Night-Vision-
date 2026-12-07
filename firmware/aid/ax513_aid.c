/* SPDX-License-Identifier: MIT */
/*
 * ax513-aid: Clean non-cloud 0.5 TOPS Hardware NPU (XSNN) AI Person Detection daemon.
 *
 * Uses the stock AX513CE /dev/xsnn 0.5 TOPS CNN accelerator, /dev/mmz_userdev (dedicated 28 MiB
 * hardware MMZ pool — zero Linux RAM overhead), /dev/VPS NV12 frames, and the pre-installed
 * /system/net_model_yolo_model_480x320_pd_v2.bin (54-layer INT8 YOLOv5 Person Detector).
 *
 * Exact reverse-engineered model & post-processing parameters (from AX513CE pd_v1.0.0_158051):
 *   - Input  : 480x320 3-plane planar RGB888 (BT.601 YUV->RGB)
 *   - Head 0 : 30x20 grid (stride 16, 32-aligned width, 3 anchors, Q4.3 INT8 scale=0.125)
 *              anchors = (9,22), (25,18), (22,59)
 *   - Head 1 : 15x10 grid (stride 32, 16-aligned width, 3 anchors, Q4.3 INT8 scale=0.125)
 *              anchors = (59,47), (76,151), (310,185)
 *   - NMS IoU: 0.45
 *
 * On verified person detection:
 *   - Emits "person_detected" to /run/ax513/events.sock (ax513-notifyd -> HTTPS push w/ JPEG
 *     + ONVIF "EVENT - HumanDetection" -> tns1:RuleEngine/MyRuleDetector/PeopleDetect!)
 *   - Writes live JSON telemetry to /run/ax513/ai_status.json for onvifd Web UI
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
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

static volatile sig_atomic_t g_stop   = 0;
static volatile sig_atomic_t g_reload = 0;

static void on_sig(int s) {
    if (s == SIGHUP) g_reload = 1;
    else g_stop = 1;
}

static void alog(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-aid: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ------------------------------------------------------------------ Config & State */
struct ai_opts {
    const char *conf_path;
    const char *model_path;
    const char *events_sock;
    const char *status_json;
    const char *mock_tensor_path; /* optional raw head0+head1 int8 tensor file for offline E2E */
    int         selftest_npu;     /* run 1 real /dev/xsnn hardware NPU forward pass with test image */
    int         oneshot;
};

struct ai_cfg {
    int   enabled;        /* 0 or 1 (default 1) */
    int   boxes_enabled;  /* 0 or 1 (default 1: draw boxes on /dev/osd + Web UI) */
    int   threshold_pct;  /* 20..95 (default 55 -> 0.55) */
    int   fps;            /* 1..5 (default 2) */
    int   cooldown_s;     /* 1..300 (default 10) */
    char  wm_label[40];   /* Video watermark / label (camera.conf label or vf.conf osd.label) */
    int   wm_time;        /* 0 or 1 (default 1: draw YYYY-MM-DD HH:MM:SS on /dev/osd) */
};

struct ai_head_meta {
    uint32_t grid_w;
    uint32_t grid_h;
    uint32_t q_bits;
    uint32_t bytes;
    uint32_t aligned_w;
};

struct ai_model_meta {
    uint32_t total_size;
    uint32_t inner_off;      /* 0x20 when wrapped with outer 32-byte container */
    uint16_t in_w;
    uint16_t in_h;
    uint16_t layer_num;
    uint16_t out_num;
    uint32_t scratch_size;
    uint32_t cmd_off;
    uint32_t cmd_size;
    uint32_t weight_off;
    uint32_t weight_size;
    uint32_t in_fmt;
    struct ai_head_meta heads[4];
};

struct ai_det {
    float x1, y1, x2, y2;    /* normalized 0..1 */
    float score;
};

#define AI_MAX_BOXES 8

struct ai_stats {
    uint64_t      inferences;
    uint64_t      detections;
    uint64_t      events_emitted;
    int64_t       last_event_ms;
    int64_t       last_person_ts;
    int64_t       active_box_ms;
    float         last_score;
    float         last_max_score;
    float         last_box[4];
    int           active_count;
    struct ai_det active_boxes[AI_MAX_BOXES];
    int           hw_ready;
    int           osd_hw_ready;
    uint64_t      osd_draws;
    char          mode[24];
    char          model_info[64];
};

/* Exact YOLOv5 Person Detection anchors extracted from AX513CE pd_v1.0.0_158051 (0x353cf0) */
static const float PD_ANCHORS[2][3][2] = {
    { {  9.0f,  22.0f }, {  25.0f,  18.0f }, {  22.0f,  59.0f } }, /* Head 0: 30x20 (stride 16) */
    { { 59.0f,  47.0f }, {  76.0f, 151.0f }, { 310.0f, 185.0f } }, /* Head 1: 15x10 (stride 32) */
};
#define PD_NMS_IOU 0.45f

static uint16_t rd_u16(const uint8_t *p) { return (uint16_t)(p[0] | ((uint16_t)p[1] << 8)); }
static uint32_t rd_u32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void load_ai_cfg(const char *path, struct ai_cfg *c) {
    c->enabled       = 1;
    c->boxes_enabled = 1;
    c->threshold_pct = 45;
    c->fps           = 2;
    c->cooldown_s    = 10;
    c->wm_label[0]   = '\0';
    c->wm_time       = 1;
    char v[64];
    if (path && *path) {
        if (ax513_conf_get(path, "ai_enabled", v, sizeof(v)))     c->enabled = atoi(v) ? 1 : 0;
        if (ax513_conf_get(path, "ai_boxes", v, sizeof(v)))       c->boxes_enabled = atoi(v) ? 1 : 0;
        if (ax513_conf_get(path, "ai_threshold", v, sizeof(v)))   c->threshold_pct = atoi(v);
        if (ax513_conf_get(path, "ai_fps", v, sizeof(v)))         c->fps = atoi(v);
        if (ax513_conf_get(path, "ai_cooldown_s", v, sizeof(v)))  c->cooldown_s = atoi(v);
    }
    if (ax513_conf_get("/mnt/persist/cctv/camera.conf", "tz", v, sizeof(v)) && v[0]) {
        setenv("TZ", v, 1);
        tzset();
    }
    if (ax513_conf_get("/mnt/persist/cctv/camera.conf", "label", v, sizeof(v)) && v[0]) {
        snprintf(c->wm_label, sizeof(c->wm_label), "%.32s", v);
    }
    if (ax513_conf_get("/mnt/persist/cctv/vf.conf", "osd.label", v, sizeof(v)) && v[0] && !c->wm_label[0]) {
        snprintf(c->wm_label, sizeof(c->wm_label), "%.32s", v);
    }
    if (ax513_conf_get("/run/vf/capture.conf", "osd.label", v, sizeof(v)) && v[0] && !c->wm_label[0]) {
        snprintf(c->wm_label, sizeof(c->wm_label), "%.32s", v);
    }
    if (ax513_conf_get("/mnt/persist/cctv/vf.conf", "osd.time", v, sizeof(v))) {
        c->wm_time = atoi(v) ? 1 : 0;
    }
    if (ax513_conf_get("/run/vf/capture.conf", "osd.time", v, sizeof(v))) {
        c->wm_time = atoi(v) ? 1 : 0;
    }
    if (c->threshold_pct < 20) c->threshold_pct = 20;
    if (c->threshold_pct > 95) c->threshold_pct = 95;
    if (c->fps < 1) c->fps = 1;
    if (c->fps > 5) c->fps = 5;
    if (c->cooldown_s < 1) c->cooldown_s = 1;
    if (c->cooldown_s > 300) c->cooldown_s = 300;
}

static void write_ai_status(const struct ai_opts *opt, const struct ai_cfg *cfg,
                            const struct ai_model_meta *mm, const struct ai_stats *st) {
    if (!opt->status_json || !*opt->status_json) return;
    char boxes_js[1024];
    size_t bp = 0;
    boxes_js[bp++] = '[';
    int show_n = (cfg->enabled && cfg->boxes_enabled) ? st->active_count : 0;
    if (show_n > AI_MAX_BOXES) show_n = AI_MAX_BOXES;
    for (int i = 0; i < show_n; i++) {
        int m = snprintf(boxes_js + bp, sizeof(boxes_js) - bp,
                         "%s{\"x1\":%.3f,\"y1\":%.3f,\"x2\":%.3f,\"y2\":%.3f,\"score\":%.3f,\"label\":\"person\"}",
                         i ? "," : "",
                         (double)st->active_boxes[i].x1, (double)st->active_boxes[i].y1,
                         (double)st->active_boxes[i].x2, (double)st->active_boxes[i].y2,
                         (double)st->active_boxes[i].score);
        if (m <= 0 || bp + (size_t)m + 2 >= sizeof(boxes_js)) break;
        bp += (size_t)m;
    }
    boxes_js[bp++] = ']';
    boxes_js[bp] = '\0';

    char buf[2048];
    int n = snprintf(buf, sizeof(buf),
        "{\"ok\":true,\"enabled\":%s,\"ai_boxes\":%s,\"hw_ready\":%s,\"osd_hw_ready\":%s,"
        "\"mode\":\"%s\",\"model\":\"%s\",\"input\":\"%ux%u\",\"layers\":%u,"
        "\"threshold_pct\":%d,\"fps\":%d,\"cooldown_s\":%d,"
        "\"inferences\":%llu,\"detections\":%llu,\"events_emitted\":%llu,\"osd_draws\":%llu,"
        "\"last_person_ts\":%lld,\"last_score\":%.3f,\"last_max_score\":%.3f,"
        "\"last_box\":[%.3f,%.3f,%.3f,%.3f],\"active_count\":%d,\"boxes\":%s}\n",
        cfg->enabled ? "true" : "false",
        cfg->boxes_enabled ? "true" : "false",
        st->hw_ready ? "true" : "false",
        st->osd_hw_ready ? "true" : "false",
        st->mode,
        st->model_info,
        (unsigned)mm->in_w, (unsigned)mm->in_h, (unsigned)mm->layer_num,
        cfg->threshold_pct, cfg->fps, cfg->cooldown_s,
        (unsigned long long)st->inferences,
        (unsigned long long)st->detections,
        (unsigned long long)st->events_emitted,
        (unsigned long long)st->osd_draws,
        (long long)st->last_person_ts,
        (double)st->last_score,
        (double)st->last_max_score,
        (double)st->last_box[0], (double)st->last_box[1],
        (double)st->last_box[2], (double)st->last_box[3],
        show_n, boxes_js);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)ax513_write_file_atomic(opt->status_json, buf, (size_t)n, 0644);
    }
}

/* ------------------------------------------------------------------ Model Binary Parser */
static int parse_xsnn_model(const uint8_t *buf, size_t len, struct ai_model_meta *m) {
    memset(m, 0, sizeof(*m));
    if (len < 0x100) return -1;
    if (rd_u32(buf) != AX513_XSNN_MODEL_MAGIC) return -1;

    /* Standard AX520 model binary has a 32-byte outer container followed by inner 0x20220411 header */
    size_t b = 0;
    if (rd_u32(buf + 0x20) == AX513_XSNN_MODEL_MAGIC) b = 0x20;
    if (b + 0xD0 > len) return -1;

    m->total_size   = (uint32_t)len;
    m->inner_off    = (uint32_t)b;
    m->in_w         = rd_u16(buf + b + 0x12);
    m->in_h         = rd_u16(buf + b + 0x14);
    m->layer_num    = rd_u16(buf + b + 0xA0);
    m->out_num      = rd_u16(buf + b + 0xA2);
    m->scratch_size = rd_u32(buf + b + 0xA8);
    m->cmd_off      = rd_u32(buf + b + 0xAC);
    m->cmd_size     = rd_u32(buf + b + 0xB0);
    m->weight_off   = rd_u32(buf + b + 0xB4);
    m->weight_size  = rd_u32(buf + b + 0xB8);
    m->in_fmt       = rd_u32(buf + b + 0xBC);
    if (m->in_fmt == 0) m->in_fmt = 7;

    if (m->in_w == 0 || m->in_h == 0 || m->in_w > 1920 || m->in_h > 1080) return -1;
    if (m->out_num == 0 || m->out_num > 4 || m->layer_num == 0) return -1;
    if (b + m->cmd_off + m->cmd_size > len) return -1;
    if (b + m->weight_off + m->weight_size > len) return -1;

    for (uint16_t i = 0; i < m->out_num; i++) {
        const uint8_t *ho = buf + b + 0x30 + (size_t)i * 16u;
        m->heads[i].grid_w    = rd_u32(ho + 0);
        m->heads[i].grid_h    = rd_u32(ho + 4);
        m->heads[i].q_bits    = rd_u32(ho + 8);
        m->heads[i].bytes     = rd_u32(ho + 12);
        m->heads[i].aligned_w = (m->heads[i].grid_w + 15u) & ~15u;
        if (m->heads[i].grid_w == 0 || m->heads[i].grid_h == 0 || m->heads[i].bytes == 0)
            return -1;
        uint32_t need = m->heads[i].aligned_w * m->heads[i].grid_h * 18u;
        if (m->heads[i].bytes < need) return -1;
    }
    return 0;
}

/* ------------------------------------------------------------------ Exact YOLOv5 INT8 Decoder + NMS */
static inline float fast_sigmoid(float x) {
    if (x < -16.0f) return 0.0f;
    if (x >  16.0f) return 1.0f;
    return 1.0f / (1.0f + expf(-x));
}

static float box_iou(const struct ai_det *a, const struct ai_det *b) {
    float ix1 = (a->x1 > b->x1) ? a->x1 : b->x1;
    float iy1 = (a->y1 > b->y1) ? a->y1 : b->y1;
    float ix2 = (a->x2 < b->x2) ? a->x2 : b->x2;
    float iy2 = (a->y2 < b->y2) ? a->y2 : b->y2;
    float iw = ix2 - ix1, ih = iy2 - iy1;
    if (iw <= 0.0f || ih <= 0.0f) return 0.0f;
    float inter = iw * ih;
    float area_a = (a->x2 - a->x1) * (a->y2 - a->y1);
    float area_b = (b->x2 - b->x1) * (b->y2 - b->y1);
    float uni = area_a + area_b - inter;
    return (uni > 1e-6f) ? (inter / uni) : 0.0f;
}

static int det_cmp_desc(const void *pa, const void *pb) {
    const struct ai_det *a = (const struct ai_det *)pa;
    const struct ai_det *b = (const struct ai_det *)pb;
    if (b->score > a->score) return 1;
    if (b->score < a->score) return -1;
    return 0;
}

static int yolo_decode_and_nms(const struct ai_model_meta *m, const int8_t * const head_bufs[4],
                               float conf_thresh, struct ai_det *out_dets, int max_dets,
                               float *out_max_score) {
    struct ai_det raw[128];
    int nraw = 0;
    float max_sc = 0.0f;

    float inv_in_w = 1.0f / (float)m->in_w;
    float inv_in_h = 1.0f / (float)m->in_h;

    for (uint16_t h = 0; h < m->out_num && h < 2; h++) {
        const struct ai_head_meta *hm = &m->heads[h];
        const int8_t *tb = head_bufs[h];
        if (!tb) continue;

        float q_scale = 1.0f / (float)(1u << (hm->q_bits <= 7u ? hm->q_bits : 3u));
        float lut[256];
        for (int q = -128; q <= 127; q++) {
            lut[q + 128] = fast_sigmoid((float)q * q_scale);
        }

        uint32_t plane_sz = hm->aligned_w * hm->grid_h;
        uint32_t anc_stride = 6u * plane_sz; /* 5 + 1 class (person) */
        float inv_gw = 1.0f / (float)hm->grid_w;
        float inv_gh = 1.0f / (float)hm->grid_h;

        for (uint32_t a = 0; a < 3; a++) {
            const int8_t *ab = tb + a * anc_stride;
            float aw = PD_ANCHORS[h][a][0];
            float ah = PD_ANCHORS[h][a][1];
            for (uint32_t gy = 0; gy < hm->grid_h; gy++) {
                uint32_t row_off = gy * hm->aligned_w;
                for (uint32_t gx = 0; gx < hm->grid_w; gx++) {
                    uint32_t idx = row_off + gx;
                    float obj = lut[(int)ab[4u * plane_sz + idx] + 128];
                    float cls = lut[(int)ab[5u * plane_sz + idx] + 128];
                    float score = obj * cls;
                    if (score > max_sc) max_sc = score;
                    if (obj < conf_thresh || score < conf_thresh) continue;

                    float tx = lut[(int)ab[0u * plane_sz + idx] + 128];
                    float ty = lut[(int)ab[1u * plane_sz + idx] + 128];
                    float tw = lut[(int)ab[2u * plane_sz + idx] + 128];
                    float th = lut[(int)ab[3u * plane_sz + idx] + 128];

                    float cx = (2.0f * tx - 0.5f + (float)gx) * inv_gw;
                    float cy = (2.0f * ty - 0.5f + (float)gy) * inv_gh;
                    float bw = (4.0f * tw * tw * aw) * inv_in_w;
                    float bh = (4.0f * th * th * ah) * inv_in_h;

                    float x1 = cx - 0.5f * bw;
                    float y1 = cy - 0.5f * bh;
                    float x2 = cx + 0.5f * bw;
                    float y2 = cy + 0.5f * bh;
                    if (x1 < 0.0f) x1 = 0.0f;
                    if (y1 < 0.0f) y1 = 0.0f;
                    if (x2 > 1.0f) x2 = 1.0f;
                    if (y2 > 1.0f) y2 = 1.0f;
                    if (x2 <= x1 || y2 <= y1) continue;

                    if (nraw < (int)(sizeof(raw) / sizeof(raw[0]))) {
                        raw[nraw++] = (struct ai_det){ x1, y1, x2, y2, score };
                    }
                }
            }
        }
    }

    if (out_max_score) *out_max_score = max_sc;
    if (nraw == 0) return 0;
    qsort(raw, (size_t)nraw, sizeof(raw[0]), det_cmp_desc);

    int kept = 0;
    uint8_t suppressed[128] = {0};
    for (int i = 0; i < nraw && kept < max_dets; i++) {
        if (suppressed[i]) continue;
        out_dets[kept++] = raw[i];
        for (int j = i + 1; j < nraw; j++) {
            if (!suppressed[j] && box_iou(&raw[i], &raw[j]) > PD_NMS_IOU) {
                suppressed[j] = 1;
            }
        }
    }
    return kept;
}

/* ------------------------------------------------------------------ Hardware /dev/osd 2-bpp Box Engine */
#define OSD_CHN_SLOTS 3 /* 0=VPS ch0 (HD 1920x1080), 1=VPS ch1 (SD 640x360), 2=VPS ch2 (JPEG 640x360) */

struct osd_slot {
    int       fd;
    uint32_t  handle;
    uint32_t  vps_chn;
    uint32_t  w;
    uint32_t  h;
    uint32_t  buf_phys;
    uint32_t  buf_size;
    uint8_t  *buf_virt;
    uint8_t  *mmap_base;
    size_t    mmap_len;
    int       ready;
    int       has_drawn;
};

struct osd_ctx {
    struct osd_slot slots[OSD_CHN_SLOTS];
    int             ready_count;
};

/* Compact 5x7 uppercase/digit/symbol bitmap font (5 columns, bit0=top..bit6=bottom) */
static const uint8_t *osd_glyph_5x7(char ch) {
    static const uint8_t sp[5] = {0,0,0,0,0};
    static const struct { char c; uint8_t g[5]; } tbl[] = {
        {'0',{0x3E,0x51,0x49,0x45,0x3E}}, {'1',{0x00,0x42,0x7F,0x40,0x00}},
        {'2',{0x42,0x61,0x51,0x49,0x46}}, {'3',{0x21,0x41,0x45,0x4B,0x31}},
        {'4',{0x18,0x14,0x12,0x7F,0x10}}, {'5',{0x27,0x45,0x45,0x45,0x39}},
        {'6',{0x3C,0x4A,0x49,0x49,0x30}}, {'7',{0x01,0x71,0x09,0x05,0x03}},
        {'8',{0x36,0x49,0x49,0x49,0x36}}, {'9',{0x06,0x49,0x49,0x29,0x1E}},
        {'A',{0x7E,0x11,0x11,0x11,0x7E}}, {'B',{0x7F,0x49,0x49,0x49,0x36}},
        {'C',{0x3E,0x41,0x41,0x41,0x22}}, {'D',{0x7F,0x41,0x41,0x22,0x1C}},
        {'E',{0x7F,0x49,0x49,0x49,0x41}}, {'F',{0x7F,0x09,0x09,0x09,0x01}},
        {'G',{0x3E,0x41,0x49,0x49,0x7A}}, {'H',{0x7F,0x08,0x08,0x08,0x7F}},
        {'I',{0x00,0x41,0x7F,0x41,0x00}}, {'J',{0x20,0x40,0x41,0x3F,0x01}},
        {'K',{0x7F,0x08,0x14,0x22,0x41}}, {'L',{0x7F,0x40,0x40,0x40,0x40}},
        {'M',{0x7F,0x02,0x0C,0x02,0x7F}}, {'N',{0x7F,0x04,0x08,0x10,0x7F}},
        {'O',{0x3E,0x41,0x41,0x41,0x3E}}, {'P',{0x7F,0x09,0x09,0x09,0x06}},
        {'Q',{0x3E,0x41,0x51,0x21,0x5E}}, {'R',{0x7F,0x09,0x19,0x29,0x46}},
        {'S',{0x46,0x49,0x49,0x49,0x31}}, {'T',{0x01,0x01,0x7F,0x01,0x01}},
        {'U',{0x3F,0x40,0x40,0x40,0x3F}}, {'V',{0x1F,0x20,0x40,0x20,0x1F}},
        {'W',{0x3F,0x40,0x38,0x40,0x3F}}, {'X',{0x63,0x14,0x08,0x14,0x63}},
        {'Y',{0x07,0x08,0x70,0x08,0x07}}, {'Z',{0x61,0x51,0x49,0x45,0x43}},
        {'-',{0x08,0x08,0x08,0x08,0x08}}, {'.',{0x00,0x60,0x60,0x00,0x00}},
        {':',{0x00,0x36,0x36,0x00,0x00}}, {'_', {0x40,0x40,0x40,0x40,0x40}},
        {'/',{0x20,0x10,0x08,0x04,0x02}}, {'#',{0x14,0x7F,0x14,0x7F,0x14}},
        {'(',{0x00,0x1C,0x22,0x41,0x00}}, {')',{0x00,0x41,0x22,0x1C,0x00}},
    };
    if (ch >= 'a' && ch <= 'z') ch = (char)(ch - 'a' + 'A');
    for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
        if (tbl[i].c == ch) return tbl[i].g;
    }
    return sp;
}

/* AX520 /dev/osd 2-bpp LSB-first pixel write (verified from stock ciapp 0x24d2c & 0x219a8) */
static inline void osd_set_px2(uint8_t *buf, uint32_t stride, uint32_t x, uint32_t y, uint8_t col) {
    uint32_t sh = (x & 3u) * 2u;
    uint8_t *p = &buf[(size_t)y * stride + (x >> 2)];
    *p = (uint8_t)((*p & ~(0x03u << sh)) | ((col & 0x03u) << sh));
}

static uint32_t osd_rasterize_text_2bpp(uint8_t *buf, uint32_t w, uint32_t h, const char *txt) {
    if (!txt || !*txt || w < 160u || h < 64u) return 0u;
    uint32_t stride = w >> 2;
    uint32_t sc = (w >= 1280u) ? 4u : 2u;
    uint32_t pad = sc * 2u;
    size_t len = strlen(txt);
    uint32_t max_chars = (w - 4u * pad) / (6u * sc);
    if (len > max_chars) len = max_chars;
    if (len == 0) return 0u;

    uint32_t x0 = pad, y0 = pad;
    uint32_t bw = (uint32_t)len * 6u * sc + pad;
    uint32_t bh = 7u * sc + pad;
    if (x0 + bw >= w) bw = w - x0 - 1u;
    if (y0 + bh >= h) bh = h - y0 - 1u;

    /* Semi-transparent dark pill background (palette index 1) */
    for (uint32_t y = y0; y < y0 + bh; y++) {
        for (uint32_t x = x0; x < x0 + bw; x++) osd_set_px2(buf, stride, x, y, 1u);
    }
    /* Crisp white foreground glyphs (palette index 2) */
    uint32_t written = bw * bh;
    uint32_t cx = x0 + (pad >> 1);
    uint32_t cy = y0 + (pad >> 1);
    for (size_t i = 0; i < len; i++) {
        const uint8_t *g = osd_glyph_5x7(txt[i]);
        for (uint32_t col = 0; col < 5u; col++) {
            uint8_t bits = g[col];
            for (uint32_t row = 0; row < 7u; row++) {
                if (!(bits & (1u << row))) continue;
                for (uint32_t dy = 0; dy < sc; dy++) {
                    for (uint32_t dx = 0; dx < sc; dx++) {
                        uint32_t px = cx + col * sc + dx;
                        uint32_t py = cy + row * sc + dy;
                        if (px < w && py < h) osd_set_px2(buf, stride, px, py, 2u);
                    }
                }
            }
        }
        cx += 6u * sc;
    }
    return written;
}

static void osd_format_watermark(const struct ai_cfg *cfg, char *out, size_t out_sz) {
    out[0] = '\0';
    char ts[24] = "";
    if (cfg->wm_time) {
        time_t now = time(NULL);
        struct tm tm_loc;
        if (localtime_r(&now, &tm_loc)) {
            strftime(ts, sizeof(ts), "%Y-%m-%d %H:%M:%S", &tm_loc);
        }
    }
    if (cfg->wm_label[0] && ts[0]) {
        snprintf(out, out_sz, "%s  %s", cfg->wm_label, ts);
    } else if (cfg->wm_label[0]) {
        snprintf(out, out_sz, "%s", cfg->wm_label);
    } else if (ts[0]) {
        snprintf(out, out_sz, "%s", ts);
    }
}

/* Portable 2-bpp (4 pixels/byte) bounding-box + watermark rasterizer matching stock IAS_OSD_DrawRect (0x219a4) */
static uint32_t osd_rasterize_boxes_2bpp(uint8_t *buf, uint32_t w, uint32_t h,
                                         const struct ai_det *dets, int nd) {
    uint32_t stride = w >> 2;
    size_t total = (size_t)stride * (size_t)h;
    memset(buf, 0, total);
    if (!dets || nd <= 0 || stride < 4 || h < 8) return 0u;

    uint32_t thick_y = (w >= 1280u) ? 4u : 2u;
    uint32_t pixels_written = 0u;
    for (int i = 0; i < nd && i < AI_MAX_BOXES; i++) {
        int lx = (int)(dets[i].x1 * (float)w);
        int ty = (int)(dets[i].y1 * (float)h);
        int rx = (int)(dets[i].x2 * (float)w);
        int by = (int)(dets[i].y2 * (float)h);
        if (lx < 0) lx = 0;
        if (ty < 0) ty = 0;
        if (rx > (int)w - 4) rx = (int)w - 4;
        if (by > (int)h - (int)thick_y) by = (int)h - (int)thick_y;
        uint32_t bx0 = (uint32_t)lx >> 2;
        uint32_t bx1 = (uint32_t)rx >> 2;
        if (bx1 <= bx0 || by <= ty + (int)thick_y) continue;

        /* Top & bottom horizontal green bars (0xFF = four color-3 pixels per byte) */
        for (uint32_t dy = 0; dy < thick_y; dy++) {
            uint32_t y_top = (uint32_t)ty + dy;
            uint32_t y_bot = (uint32_t)by + dy;
            if (y_top < h) {
                memset(buf + (size_t)y_top * stride + bx0, 0xFF, (size_t)(bx1 - bx0 + 1u));
                pixels_written += (bx1 - bx0 + 1u) * 4u;
            }
            if (y_bot < h) {
                memset(buf + (size_t)y_bot * stride + bx0, 0xFF, (size_t)(bx1 - bx0 + 1u));
                pixels_written += (bx1 - bx0 + 1u) * 4u;
            }
        }
        /* Left & right vertical green bars (4 px wide = 1 byte) */
        for (uint32_t y = (uint32_t)ty; y <= (uint32_t)by && y < h; y++) {
            buf[(size_t)y * stride + bx0] = 0xFFu;
            buf[(size_t)y * stride + bx1] = 0xFFu;
            pixels_written += 8u;
        }
    }
    return pixels_written;
}

static void osd_slot_close(struct osd_slot *s) {
    if (!s) return;
    if (s->ready && s->fd >= 0) {
        ax513_osd_chn_t chn = { AX513_SYS_MOD_VPS, 0u, s->vps_chn };
        ax513_osd_disp_attr_t da;
        memset(&da, 0, sizeof(da));
        da.bShow = 0u;
        da.u32Width = s->w;
        da.u32Height = s->h;
        da.u32Layer = 1u;
        da.u32AlphaMode = 1u;
        ax513_osd_paint_req_t pr = { (uint32_t)(uintptr_t)&chn, (uint32_t)(uintptr_t)&da, 500u };
        (void)ioctl(s->fd, AX513_OSD_CLEAR_FROM_CHN, &pr);
        (void)ioctl(s->fd, AX513_OSD_DESTROY, 0);
    }
    if (s->mmap_base && s->mmap_len) munmap(s->mmap_base, s->mmap_len);
    if (s->fd >= 0) close(s->fd);
    memset(s, 0, sizeof(*s));
    s->fd = -1;
}

static void osd_hw_close(struct osd_ctx *o) {
    if (!o) return;
    for (int i = 0; i < OSD_CHN_SLOTS; i++) osd_slot_close(&o->slots[i]);
    o->ready_count = 0;
}

static int osd_slot_init(struct osd_slot *s, int mem_fd, uint32_t handle, uint32_t vps_chn, uint32_t w, uint32_t h) {
    memset(s, 0, sizeof(*s));
    s->fd = -1;
    s->handle = handle;
    s->vps_chn = vps_chn;
    s->w = w;
    s->h = h;
    if (mem_fd < 0) return -1;

    s->fd = open(AX513_DEV_OSD, O_RDWR | O_SYNC | O_CLOEXEC);
    if (s->fd < 0) return -1;

    uint32_t hid = (handle == 0u) ? 0x400u : handle;
    if (ioctl(s->fd, AX513_OSD_SET_HANDLE, (void *)(uintptr_t)hid) != 0) {
        osd_slot_close(s);
        return -1;
    }

    ax513_osd_create_t cr = { .ePixelFormat = AX513_OSD_FMT_2BIT, .u32BufNum = 1u, .u32Reserved = 0u, .bCache = 0u };
    if (ioctl(s->fd, AX513_OSD_CREATE, &cr) != 0) {
        /* Destroy stale handle from prior crashed daemon and retry once */
        (void)ioctl(s->fd, AX513_OSD_DESTROY, 0);
        if (ioctl(s->fd, AX513_OSD_CREATE, &cr) != 0) {
            osd_slot_close(s);
            return -1;
        }
    }

    ax513_osd_buf_t ob = { .u32PhysAddr = 0u, .pVirAddr = 0u, .u32Size = (w >> 2) * h };
    if (ioctl(s->fd, AX513_OSD_GET_BUFFER, &ob) != 0 || ob.u32PhysAddr == 0u) {
        (void)ioctl(s->fd, AX513_OSD_DESTROY, 0);
        osd_slot_close(s);
        return -1;
    }
    s->buf_phys = ob.u32PhysAddr;
    s->buf_size = (ob.u32Size >= (w >> 2) * h) ? ob.u32Size : ((w >> 2) * h);

    uint32_t pg_off = s->buf_phys & 4095u;
    size_t mlen = (s->buf_size + pg_off + 4095u) & ~4095u;
    void *m = mmap(NULL, mlen, PROT_READ | PROT_WRITE, MAP_SHARED, mem_fd, (off_t)(s->buf_phys & ~4095u));
    if (m == MAP_FAILED) {
        (void)ioctl(s->fd, AX513_OSD_DESTROY, 0);
        osd_slot_close(s);
        return -1;
    }
    s->mmap_base = (uint8_t *)m;
    s->mmap_len  = mlen;
    s->buf_virt  = s->mmap_base + pg_off;
    memset(s->buf_virt, 0, s->buf_size);

    /* 16-entry YUV palette:
     *   0 = transparent
     *   1 = semi-transparent dark bar (watermark background)
     *   2 = bright opaque white (watermark label & timestamp)
     *   3 = bright opaque green (AI person detection bounding box) */
    ax513_osd_palette_t pal;
    for (int i = 0; i < 16; i++) {
        pal.astPalette[i] = (ax513_osd_color_t){ 31u, 173u, 42u, 26u };
    }
    pal.astPalette[0] = (ax513_osd_color_t){ 0u,   0u, 128u, 128u };
    pal.astPalette[1] = (ax513_osd_color_t){ 20u, 16u, 128u, 128u };
    pal.astPalette[2] = (ax513_osd_color_t){ 31u, 235u, 128u, 128u };
    pal.astPalette[3] = (ax513_osd_color_t){ 31u, 173u, 42u, 26u };

    ax513_osd_chn_t chn = { AX513_SYS_MOD_VPS, 0u, vps_chn };
    uint32_t pal_req[2] = { (uint32_t)(uintptr_t)&chn, (uint32_t)(uintptr_t)&pal };
    (void)ioctl(s->fd, AX513_OSD_SET_PALETTE, pal_req);
    ax513_osd_layer_pal_req_t lpal = { (uint32_t)(uintptr_t)&chn, (uint32_t)(uintptr_t)&pal, 1u, {0, 0, 0} };
    (void)ioctl(s->fd, AX513_OSD_SET_LAYER_PAL, &lpal);

    ax513_osd_disp_attr_t da;
    memset(&da, 0, sizeof(da));
    da.bShow = 1u;
    da.u32Width = w;
    da.u32Height = h;
    da.u32Layer = 1u;
    da.u32AlphaMode = 1u;
    ax513_osd_paint_req_t pr = { (uint32_t)(uintptr_t)&chn, (uint32_t)(uintptr_t)&da, 1000u };
    int prc = ioctl(s->fd, AX513_OSD_PAINT_TO_CHN, &pr);
    if (prc != 0) {
        alog("osd h=%u chn=%u PAINT_TO_CHN rc=0x%x errno=%d", handle, vps_chn, (unsigned)prc, errno);
        (void)ioctl(s->fd, AX513_OSD_DESTROY, 0);
        osd_slot_close(s);
        return -1;
    }
    s->ready = 1;
    s->has_drawn = 0;
    return 0;
}

static void osd_hw_init(struct osd_ctx *o, int mem_fd) {
    memset(o, 0, sizeof(*o));
    for (int i = 0; i < OSD_CHN_SLOTS; i++) o->slots[i].fd = -1;
    static const struct { uint32_t handle, chn, w, h; } defs[OSD_CHN_SLOTS] = {
        { 16u, 0u, 1920u, 1080u }, /* HD main stream */
        { 17u, 1u,  640u,  360u }, /* SD view stream */
        { 18u, 2u,  640u,  360u }, /* JPEG snapshot stream */
    };
    for (int i = 0; i < OSD_CHN_SLOTS; i++) {
        if (osd_slot_init(&o->slots[i], mem_fd, defs[i].handle, defs[i].chn, defs[i].w, defs[i].h) == 0) {
            o->ready_count++;
        }
    }
    if (o->ready_count > 0) {
        alog("hardware /dev/osd AI box overlay ready (%d/%d VPS channels active)", o->ready_count, OSD_CHN_SLOTS);
    } else {
        alog("hardware /dev/osd unavailable; AI boxes remain active in Web UI canvas & JSON");
    }
}

static int osd_hw_update(struct osd_ctx *o, const struct ai_det *dets, int nd, const char *wm_txt) {
    if (!o || o->ready_count == 0) return 0;
    int has_wm = (wm_txt && wm_txt[0]) ? 1 : 0;
    int has_any = (nd > 0 || has_wm) ? 1 : 0;
    int painted = 0;
    for (int i = 0; i < OSD_CHN_SLOTS; i++) {
        struct osd_slot *s = &o->slots[i];
        if (!s->ready || !s->buf_virt) continue;
        if (!has_any && !s->has_drawn) continue;
        (void)osd_rasterize_boxes_2bpp(s->buf_virt, s->w, s->h, dets, nd);
        if (has_wm) (void)osd_rasterize_text_2bpp(s->buf_virt, s->w, s->h, wm_txt);
        ax513_osd_chn_t chn = { AX513_SYS_MOD_VPS, 0u, s->vps_chn };
        ax513_osd_disp_attr_t da;
        memset(&da, 0, sizeof(da));
        da.bShow = 1u;
        da.u32Width = s->w;
        da.u32Height = s->h;
        da.u32Layer = 1u;
        da.u32AlphaMode = 1u;
        ax513_osd_paint_req_t pr = { (uint32_t)(uintptr_t)&chn, (uint32_t)(uintptr_t)&da, 1000u };
        if (ioctl(s->fd, AX513_OSD_PAINT_TO_CHN, &pr) == 0) {
            s->has_drawn = has_any;
            painted++;
        }
    }
    return painted;
}

/* ------------------------------------------------------------------ Hardware MMZ + XSNN Engine */
struct mmz_buf {
    uint32_t phys;
    uint8_t *virt;
    uint32_t size;
};

struct xsnn_hw {
    int            lock_fd;
    int            mmz_fd;
    int            xsnn_fd;
    int            vps_fd;
    int            dvp_fd;
    int            mem_fd;
    uint8_t       *dvp_cmd;
    struct mmz_buf model_mem;
    struct mmz_buf work_mem;  /* [0..input_sz) input RGB (Q1.6), [scratch_off..) scratchpad + outputs */
    struct osd_ctx osd;
    uint32_t       input_sz;
    uint32_t       scratch_off;
    uint32_t       out_off[4];
    uint32_t       out_sz[4];
    int            ready;
};

static int mmz_alloc_cached(int mmz_fd, uint32_t size, const char *name, struct mmz_buf *out) {
    memset(out, 0, sizeof(*out));
    ax513_mmb_info_t info;
    memset(&info, 0, sizeof(info));
    info.align = 4096u;
    info.size = (size + 4095u) & ~4095u;
    snprintf(info.mmb_name, sizeof(info.mmb_name), "%.15s", name);
    /* mmz_name left "" -> selects default "anonymous" 28 MiB MMZ zone */
    if (ioctl(mmz_fd, AX513_MMZ_ALLOC, &info) != 0) {
        alog("MMZ_ALLOC(%s, %u B) failed: %s", name, info.size, strerror(errno));
        return -1;
    }
    info.prot_flags = 0x103u; /* PROT_READ|PROT_WRITE | (MAP_SHARED << 8) */
    if (ioctl(mmz_fd, AX513_MMZ_REMAP_CACHED, &info) != 0) {
        alog("MMZ_REMAP_CACHED(%s, phys=0x%x) failed: %s", name, info.phys_addr, strerror(errno));
        (void)ioctl(mmz_fd, AX513_MMZ_FREE, &info);
        return -1;
    }
    out->phys = info.phys_addr;
    out->virt = (uint8_t *)(uintptr_t)info.mapped;
    out->size = info.size;
    return 0;
}

static void mmz_flush(int mmz_fd, uint32_t phys, const void *virt, uint32_t size) {
    ax513_mmz_flush_t fl = { .phys_addr = phys, .virt_addr = (uint32_t)(uintptr_t)virt, .size = size };
    (void)ioctl(mmz_fd, AX513_MMZ_FLUSH_CACHE, &fl);
}

static void mmz_free_buf(int mmz_fd, struct mmz_buf *b) {
    if (mmz_fd < 0 || !b->phys) return;
    ax513_mmb_info_t info;
    memset(&info, 0, sizeof(info));
    info.phys_addr = b->phys;
    (void)ioctl(mmz_fd, AX513_MMZ_UNMAP, &info);
    (void)ioctl(mmz_fd, AX513_MMZ_FREE, &info);
    memset(b, 0, sizeof(*b));
}

/* Convert strided NV12 (src_w x src_h) -> 3-plane planar RGB quantized to model s32InputFt
 * (verified live on AX513CE /dev/dvp: for s32InputFt=6, Q1.6 output is (rgb8 >> 2) in 0..63). */
static void nv12_to_planar_rgb(const uint8_t *y_plane, const uint8_t *uv_plane,
                               uint32_t sw, uint32_t sh,
                               uint32_t y_stride, uint32_t uv_stride,
                               uint8_t *dst_rgb, uint32_t dw, uint32_t dh,
                               uint32_t in_fmt) {
    uint32_t plane_sz = dw * dh;
    uint32_t rshift = (in_fmt > 0u && in_fmt <= 8u) ? (8u - in_fmt) : 1u;
    uint8_t *r_out = dst_rgb;
    uint8_t *g_out = dst_rgb + plane_sz;
    uint8_t *b_out = dst_rgb + 2u * plane_sz;
    for (uint32_t dy = 0; dy < dh; dy++) {
        uint32_t sy = (dy * sh) / dh;
        const uint8_t *yrow  = y_plane + (size_t)sy * y_stride;
        const uint8_t *uvrow = uv_plane + (size_t)(sy >> 1) * uv_stride;
        for (uint32_t dx = 0; dx < dw; dx++) {
            uint32_t sx = (dx * sw) / dw;
            int y = (int)yrow[sx] - 16;
            int u = (int)uvrow[(sx & ~1u) + 0] - 128;
            int v = (int)uvrow[(sx & ~1u) + 1] - 128;
            int c = 298 * y;
            int r = (c + 409 * v + 128) >> 8;
            int g = (c - 100 * u - 208 * v + 128) >> 8;
            int b = (c + 516 * u + 128) >> 8;
            r = (r < 0) ? 0 : (r > 255 ? 255 : r);
            g = (g < 0) ? 0 : (g > 255 ? 255 : g);
            b = (b < 0) ? 0 : (b > 255 ? 255 : b);
            uint32_t oi = dy * dw + dx;
            r_out[oi] = (uint8_t)(r >> rshift);
            g_out[oi] = (uint8_t)(g >> rshift);
            b_out[oi] = (uint8_t)(b >> rshift);
        }
    }
}

/* Hardware /dev/dvp DMA NV12 -> planar RGB + Q-format normalization (exact ciapp 0x83edc match) */
static int dvp_hw_convert(struct xsnn_hw *hw, const struct ai_model_meta *m,
                          uint32_t sw, uint32_t sh, uint32_t y_phys, uint32_t uv_phys,
                          uint32_t y_stride, uint32_t uv_stride) {
    if (hw->dvp_fd < 0 || !hw->dvp_cmd) return -1;
    uint8_t *cmd = hw->dvp_cmd;
    memset(cmd, 0, 0x2a08u);
    uint32_t dw = (uint32_t)m->in_w;
    uint32_t dh = (uint32_t)m->in_h;
    uint32_t dw16 = (dw + 15u) & ~15u;
    uint32_t dh16 = (dh + 15u) & ~15u;
    uint32_t psz  = dw16 * dh16;

    uint32_t one = 1u, nv12 = 23u, fmt_rgbp = 11u, pre_sh = 4u, timeout = 1000u;
    uint16_t sw16 = (uint16_t)sw, sh16 = (uint16_t)sh;
    uint16_t ys16 = (uint16_t)y_stride, uvs16 = (uint16_t)uv_stride;
    uint16_t dw_u16 = (uint16_t)dw, dh_u16 = (uint16_t)dh, ds16 = (uint16_t)dw16;
    uint32_t p0 = hw->work_mem.phys;
    uint32_t p1 = p0 + psz;
    uint32_t p2 = p1 + psz;
    uint8_t  ft = (uint8_t)(m->in_fmt ? m->in_fmt : 7u);

    memcpy(cmd + 0x00, &one, 4);
    memcpy(cmd + 0x04, &sw16, 2);
    memcpy(cmd + 0x06, &sh16, 2);
    memcpy(cmd + 0x08, &nv12, 4);
    memcpy(cmd + 0x0C, &y_phys, 4);
    memcpy(cmd + 0x10, &uv_phys, 4);
    memcpy(cmd + 0x18, &ys16, 2);
    memcpy(cmd + 0x1A, &uvs16, 2);
    memcpy(cmd + 0x28, &sw, 4);
    memcpy(cmd + 0x2C, &sh, 4);
    memcpy(cmd + 0x30, &dw_u16, 2);
    memcpy(cmd + 0x32, &dh_u16, 2);
    memcpy(cmd + 0x34, &fmt_rgbp, 4);
    memcpy(cmd + 0x38, &p0, 4);
    memcpy(cmd + 0x3C, &p1, 4);
    memcpy(cmd + 0x40, &p2, 4);
    memcpy(cmd + 0x44, &ds16, 2);
    memcpy(cmd + 0x46, &ds16, 2);
    memcpy(cmd + 0x48, &ds16, 2);
    memcpy(cmd + 0x140, &one, 4);    /* NormEn = 1 */
    cmd[0x144] = ft;                 /* NormOutType = s32InputFt (6 for pd_v2 -> Q1.6 0..63) */
    memcpy(cmd + 0x14C, &pre_sh, 4); /* NormPreShift = 4 */
    memcpy(cmd + 0x2a04, &timeout, 4);

    uint32_t handle = 0;
    uint32_t req[9];
    memset(req, 0, sizeof(req));
    req[0] = (uint32_t)(uintptr_t)cmd;
    req[1] = (uint32_t)(uintptr_t)&handle;
    if (ioctl(hw->dvp_fd, AX513_DVP_DO_CMD, req) != 0) return -1;
    mmz_flush(hw->mmz_fd, hw->work_mem.phys, hw->work_mem.virt, hw->input_sz);
    return 0;
}

static void xsnn_hw_close(struct xsnn_hw *hw) {
    if (!hw) return;
    osd_hw_close(&hw->osd);
    mmz_free_buf(hw->mmz_fd, &hw->work_mem);
    mmz_free_buf(hw->mmz_fd, &hw->model_mem);
    free(hw->dvp_cmd); hw->dvp_cmd = NULL;
    if (hw->dvp_fd  >= 0) { close(hw->dvp_fd);  hw->dvp_fd  = -1; }
    if (hw->xsnn_fd >= 0) { close(hw->xsnn_fd); hw->xsnn_fd = -1; }
    if (hw->mmz_fd  >= 0) { close(hw->mmz_fd);  hw->mmz_fd  = -1; }
    if (hw->vps_fd  >= 0) { close(hw->vps_fd);  hw->vps_fd  = -1; }
    if (hw->mem_fd  >= 0) { close(hw->mem_fd);  hw->mem_fd  = -1; }
    if (hw->lock_fd >= 0) { close(hw->lock_fd); hw->lock_fd = -1; }
    hw->ready = 0;
}

static int xsnn_hw_init(struct xsnn_hw *hw, const uint8_t *model_bytes, const struct ai_model_meta *m) {
    memset(hw, 0, sizeof(*hw));
    hw->lock_fd = hw->mmz_fd = hw->xsnn_fd = hw->vps_fd = hw->dvp_fd = hw->mem_fd = -1;
    for (int i = 0; i < OSD_CHN_SLOTS; i++) hw->osd.slots[i].fd = -1;

    /* Single-instance lock: stock AX513CE kernel /dev/xsnn driver oopses on concurrent close() */
    (void)ax513_mkdir_p(AX513_RUN_DIR, 0755);
    hw->lock_fd = open(AX513_RUN_DIR "/xsnn.lock", O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (hw->lock_fd >= 0 && flock(hw->lock_fd, LOCK_EX | LOCK_NB) != 0) {
        alog("another process holds %s/xsnn.lock; refusing concurrent /dev/xsnn open", AX513_RUN_DIR);
        xsnn_hw_close(hw);
        return -1;
    }

    hw->mmz_fd = open(AX513_DEV_MMZ, O_RDWR | O_CLOEXEC);
    hw->vps_fd = open(AX513_DEV_VPS, O_RDWR | O_CLOEXEC);
    hw->mem_fd = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
    if (hw->mem_fd < 0) hw->mem_fd = open("/dev/mem", O_RDONLY | O_SYNC | O_CLOEXEC);
    if (hw->mmz_fd < 0 || hw->vps_fd < 0 || hw->mem_fd < 0) {
        alog("open failed: mmz=%d vps=%d mem=%d (%s)",
             hw->mmz_fd, hw->vps_fd, hw->mem_fd, strerror(errno));
        xsnn_hw_close(hw);
        return -1;
    }

    /* Bind /dev/vps to grp 0 ch 4 (IAS 480x320 NV12 channel; arg passed BY VALUE) */
    (void)ioctl(hw->vps_fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)AX513_VPS_CHN_ID(0u, 4u));

    if (mmz_alloc_cached(hw->mmz_fd, m->total_size, "ax513_ai_mdl", &hw->model_mem) != 0) {
        xsnn_hw_close(hw);
        return -1;
    }
    memcpy(hw->model_mem.virt, model_bytes, m->total_size);
    mmz_flush(hw->mmz_fd, hw->model_mem.phys, hw->model_mem.virt, m->total_size);

    uint32_t in_w16 = ((uint32_t)m->in_w + 15u) & ~15u;
    uint32_t in_h16 = ((uint32_t)m->in_h + 15u) & ~15u;
    hw->input_sz = in_w16 * in_h16 * 3u;

    uint32_t scr_sz = (m->scratch_size + 15u) & ~15u;
    if (scr_sz < hw->input_sz) scr_sz = (hw->input_sz + 15u) & ~15u;
    /* Exact stock ciapp (0x842a8..0x842cc): Layer 0 reads input from workspace base (offset 0)! */
    hw->scratch_off = 0u;
    uint32_t cur = scr_sz;
    for (uint16_t i = 0; i < m->out_num; i++) {
        uint32_t osz = (m->heads[i].bytes + 15u) & ~15u;
        hw->out_off[i] = cur;
        hw->out_sz[i]  = osz;
        cur += osz;
    }

    if (mmz_alloc_cached(hw->mmz_fd, cur, "ax513_ai_wrk", &hw->work_mem) != 0) {
        xsnn_hw_close(hw);
        return -1;
    }

    /* Open hardware /dev/dvp for zero-CPU NV12->RGB + Q-format normalization (optional; CPU fallback exists) */
    hw->dvp_fd = open(AX513_DEV_DVP, O_RDWR | O_SYNC | O_CLOEXEC);
    if (hw->dvp_fd >= 0) {
        uint32_t csc[7] = { 298u, 409u, 298u, 1948u, 1840u, 298u, 516u };
        if (ioctl(hw->dvp_fd, AX513_DVP_SET_CSC, csc) == 0) {
            hw->dvp_cmd = calloc(1u, 0x2a08u);
        }
        if (!hw->dvp_cmd) { close(hw->dvp_fd); hw->dvp_fd = -1; }
    }

    /* Open /dev/xsnn LAST only after MMZ & VPS are ready */
    hw->xsnn_fd = open(AX513_DEV_XSNN, O_RDWR | O_CLOEXEC);
    if (hw->xsnn_fd < 0) {
        alog("open %s failed: %s", AX513_DEV_XSNN, strerror(errno));
        xsnn_hw_close(hw);
        return -1;
    }

    hw->ready = 1;
    osd_hw_init(&hw->osd, hw->mem_fd);
    alog("0.5 TOPS XSNN NPU ready (%ux%u in_fmt=%u dvp=%d, %u layers, MMZ model=%u B work=%u B, osd_chns=%d)",
         (unsigned)m->in_w, (unsigned)m->in_h, (unsigned)m->in_fmt, (hw->dvp_fd >= 0 ? 1 : 0),
         (unsigned)m->layer_num, hw->model_mem.size, hw->work_mem.size, hw->osd.ready_count);
    return 0;
}

static int xsnn_hw_run_forward(struct xsnn_hw *hw, const struct ai_model_meta *m,
                               const int8_t *out_ptrs[4]) {
    /* Populate exact 136-byte ax513_xsnn_forward_t descriptor (verified from ciapp 0x0843e8) */
    ax513_xsnn_forward_t fwd;
    memset(&fwd, 0, sizeof(fwd));
    fwd.layer_num = m->layer_num;

    fwd.input.virt       = (uint32_t)(uintptr_t)hw->work_mem.virt;
    fwd.input.phys       = hw->work_mem.phys;
    fwd.input.size       = hw->input_sz;
    fwd.input.valid_size = hw->input_sz;

    uint32_t base_off = m->inner_off;
    fwd.cmd.virt       = (uint32_t)(uintptr_t)(hw->model_mem.virt + base_off + m->cmd_off);
    fwd.cmd.phys       = hw->model_mem.phys + base_off + m->cmd_off;
    fwd.cmd.size       = m->cmd_size;
    fwd.cmd.valid_size = m->cmd_size;

    fwd.weight.virt       = (uint32_t)(uintptr_t)(hw->model_mem.virt + base_off + m->weight_off);
    fwd.weight.phys       = hw->model_mem.phys + base_off + m->weight_off;
    fwd.weight.size       = m->weight_size;
    fwd.weight.valid_size = m->weight_size;

    uint32_t scr_sz = (m->scratch_size + 15u) & ~15u;
    fwd.workspace.virt       = (uint32_t)(uintptr_t)(hw->work_mem.virt + hw->scratch_off);
    fwd.workspace.phys       = hw->work_mem.phys + hw->scratch_off;
    fwd.workspace.size       = scr_sz;
    fwd.workspace.valid_size = scr_sz;

    for (uint16_t i = 0; i < m->out_num && i < 4; i++) {
        fwd.outputs[i].virt       = (uint32_t)(uintptr_t)(hw->work_mem.virt + hw->out_off[i]);
        fwd.outputs[i].phys       = hw->work_mem.phys + hw->out_off[i];
        fwd.outputs[i].size       = hw->out_sz[i];
        fwd.outputs[i].valid_size = hw->out_sz[i];
    }

    uint64_t handle = 0;
    ax513_xsnn_fwd_req_t freq = {
        .fwd_ptr    = (uint32_t)(uintptr_t)&fwd,
        .handle_ptr = (uint32_t)(uintptr_t)&handle,
    };
    if (ioctl(hw->xsnn_fd, AX513_XSNN_FORWARD_BIN, &freq) != 0) {
        alog("XSNN_FORWARD_BIN failed: %s", strerror(errno));
        return -1;
    }

    uint32_t result_buf[8] = {0};
    ax513_xsnn_query_req_t qreq = {
        .handle_lo  = (uint32_t)(handle & 0xFFFFFFFFu),
        .handle_hi  = (uint32_t)(handle >> 32),
        .result_ptr = (uint32_t)(uintptr_t)result_buf,
        .timeout_ms = 2000u,
    };
    if (ioctl(hw->xsnn_fd, AX513_XSNN_QUERY_RESULT, &qreq) != 0) {
        alog("XSNN_QUERY_RESULT failed: %s", strerror(errno));
        return -1;
    }
    if (result_buf[0] != 0) {
        alog("XSNN_QUERY_RESULT status=%u", result_buf[0]);
        return -1;
    }

    mmz_flush(hw->mmz_fd, hw->work_mem.phys, hw->work_mem.virt, hw->work_mem.size);
    for (uint16_t i = 0; i < m->out_num && i < 4; i++) {
        out_ptrs[i] = (const int8_t *)(hw->work_mem.virt + hw->out_off[i]);
    }
    return 0;
}

static int xsnn_hw_infer_frame(struct xsnn_hw *hw, const struct ai_model_meta *m,
                               const int8_t *out_ptrs[4]) {
    ax513_vps_frame_t frm;
    memset(&frm, 0, sizeof(frm));
    struct { uint32_t ptr; uint32_t timeout_ms; } req = { (uint32_t)(uintptr_t)&frm, 500u };
    if (ioctl(hw->vps_fd, AX513_VPS_GET_FRAME, &req) != 0) return -1;

    int ok = -1;
    if (frm.u32Width >= 160 && frm.u32Width <= 1920 &&
        frm.u32Height >= 120 && frm.u32Height <= 1080 &&
        frm.u32PhysAddr[0] >= 0x01000000u) {
        static int logged_geom = 0;
        uint32_t y_stride  = (frm.u32Stride[0] >= frm.u32Width && frm.u32Stride[0] <= 4096u)
                           ? frm.u32Stride[0] : ((frm.u32Width + 63u) & ~63u);
        uint32_t uv_stride = (frm.u32Stride[1] >= frm.u32Width && frm.u32Stride[1] <= 4096u)
                           ? frm.u32Stride[1] : y_stride;
        uint32_t y_phys    = frm.u32PhysAddr[0];
        uint32_t uv_phys   = (frm.u32PhysAddr[1] >= 0x01000000u)
                           ? frm.u32PhysAddr[1] : (y_phys + y_stride * frm.u32Height);
        size_t   y_bytes   = (size_t)y_stride * (size_t)frm.u32Height;
        size_t   uv_bytes  = (size_t)uv_stride * (size_t)(frm.u32Height >> 1);
        if (!logged_geom) {
            logged_geom = 1;
            alog("first VPS ch4 frame: %ux%u fmt=%u phys=[0x%x,0x%x] stride=[%u,%u] (eff=[%u,%u])",
                 frm.u32Width, frm.u32Height, frm.u32PixelFormat,
                 frm.u32PhysAddr[0], frm.u32PhysAddr[1],
                 frm.u32Stride[0], frm.u32Stride[1], y_stride, uv_stride);
        }
        if (hw->dvp_fd >= 0 && dvp_hw_convert(hw, m, frm.u32Width, frm.u32Height,
                                              y_phys, uv_phys, y_stride, uv_stride) == 0) {
            ok = 0;
        } else {
            uint32_t y_pg = y_phys & 4095u;
            void *ymap = mmap(NULL, y_bytes + y_pg, PROT_READ, MAP_SHARED,
                              hw->mem_fd, (off_t)(y_phys & ~4095u));
            uint32_t uv_pg = uv_phys & 4095u;
            void *uvmap = (ymap != MAP_FAILED)
                        ? mmap(NULL, uv_bytes + uv_pg, PROT_READ, MAP_SHARED,
                               hw->mem_fd, (off_t)(uv_phys & ~4095u))
                        : MAP_FAILED;
            if (ymap != MAP_FAILED && uvmap != MAP_FAILED) {
                const uint8_t *y  = (const uint8_t *)ymap + y_pg;
                const uint8_t *uv = (const uint8_t *)uvmap + uv_pg;
                nv12_to_planar_rgb(y, uv, frm.u32Width, frm.u32Height, y_stride, uv_stride,
                                   hw->work_mem.virt, m->in_w, m->in_h, m->in_fmt);
                mmz_flush(hw->mmz_fd, hw->work_mem.phys, hw->work_mem.virt, hw->input_sz);
                ok = 0;
            }
            if (uvmap != MAP_FAILED) munmap(uvmap, uv_bytes + uv_pg);
            if (ymap != MAP_FAILED) munmap(ymap, y_bytes + y_pg);
        }
    }
    (void)ioctl(hw->vps_fd, AX513_VPS_REL_FRAME, &frm);
    if (ok != 0) return -1;

    return xsnn_hw_run_forward(hw, m, out_ptrs);
}

static uint8_t *read_whole_file(const char *path, size_t max_bytes, size_t *out_len) {
    *out_len = 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || (size_t)st.st_size > max_bytes) {
        close(fd);
        return NULL;
    }
    uint8_t *buf = malloc((size_t)st.st_size);
    if (!buf) { close(fd); return NULL; }
    size_t off = 0;
    while (off < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + off, (size_t)st.st_size - off);
        if (r <= 0) { free(buf); close(fd); return NULL; }
        off += (size_t)r;
    }
    close(fd);
    *out_len = off;
    return buf;
}

int main(int argc, char **argv) {
    struct ai_opts opt = {
        .conf_path        = AX513_DOORBELL_CONF,
        .model_path       = AX513_XSNN_DEFAULT_MODEL,
        .events_sock      = AX513_EVENTS_SOCK,
        .status_json      = "/run/ax513/ai_status.json",
        .mock_tensor_path = NULL,
        .oneshot          = 0,
    };

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--conf") && i + 1 < argc)             opt.conf_path = argv[++i];
        else if (!strcmp(argv[i], "--model") && i + 1 < argc)       opt.model_path = argv[++i];
        else if (!strcmp(argv[i], "--events-sock") && i + 1 < argc) opt.events_sock = argv[++i];
        else if (!strcmp(argv[i], "--status") && i + 1 < argc)      opt.status_json = argv[++i];
        else if (!strcmp(argv[i], "--mock-tensor") && i + 1 < argc) opt.mock_tensor_path = argv[++i];
        else if (!strcmp(argv[i], "--selftest-npu"))                opt.selftest_npu = 1;
        else if (!strcmp(argv[i], "--oneshot"))                     opt.oneshot = 1;
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-aid 1.0");
            return 0;
        }
    }

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, on_sig);
    signal(SIGPIPE, SIG_IGN);

    size_t model_len = 0;
    uint8_t *model_bytes = read_whole_file(opt.model_path, 4u << 20, &model_len);
    if (!model_bytes) {
        alog("cannot read model %s: %s", opt.model_path, strerror(errno));
        return 1;
    }

    struct ai_model_meta mm;
    if (parse_xsnn_model(model_bytes, model_len, &mm) != 0) {
        alog("invalid XSNN model header in %s", opt.model_path);
        free(model_bytes);
        return 2;
    }

    struct ai_cfg cfg;
    load_ai_cfg(opt.conf_path, &cfg);

    struct ai_stats st;
    memset(&st, 0, sizeof(st));
    snprintf(st.model_info, sizeof(st.model_info), "yolo_pd_v2 (%ux%u, %uL)",
             (unsigned)mm.in_w, (unsigned)mm.in_h, (unsigned)mm.layer_num);

    struct xsnn_hw hw;
    memset(&hw, 0, sizeof(hw));
    hw.lock_fd = hw.mmz_fd = hw.xsnn_fd = hw.vps_fd = hw.mem_fd = -1;

    uint8_t *mock_buf = NULL;
    size_t mock_len = 0;
    if (opt.mock_tensor_path) {
        mock_buf = read_whole_file(opt.mock_tensor_path, 1u << 20, &mock_len);
        size_t need = (size_t)mm.heads[0].bytes + (mm.out_num > 1 ? (size_t)mm.heads[1].bytes : 0u);
        if (!mock_buf || mock_len < need) {
            alog("invalid mock tensor file %s (got %zu, need %zu)", opt.mock_tensor_path, mock_len, need);
            free(mock_buf);
            free(model_bytes);
            return 3;
        }
        st.hw_ready = 1;
        snprintf(st.mode, sizeof(st.mode), "mock-tensor");
    } else {
        if (xsnn_hw_init(&hw, model_bytes, &mm) == 0) {
            st.hw_ready = 1;
            st.osd_hw_ready = (hw.osd.ready_count > 0) ? 1 : 0;
            snprintf(st.mode, sizeof(st.mode), "xsnn-npu-0.5tops");
        } else {
            st.hw_ready = 0;
            st.osd_hw_ready = 0;
            snprintf(st.mode, sizeof(st.mode), "hw-unavailable");
            alog("hardware /dev/xsnn or /dev/mmz_userdev unavailable; standing by");
        }
    }
    free(model_bytes); /* already copied into MMZ (or parsed for mock) */

    write_ai_status(&opt, &cfg, &mm, &st);

    if (opt.selftest_npu) {
        if (!st.hw_ready) {
            alog("selftest-npu failed: hardware not ready");
            xsnn_hw_close(&hw);
            return 4;
        }
        memset(hw.work_mem.virt, 0x20, hw.input_sz);
        mmz_flush(hw.mmz_fd, hw.work_mem.phys, hw.work_mem.virt, hw.input_sz);
        const int8_t *heads[4] = { NULL, NULL, NULL, NULL };
        int64_t t0 = ax513_mono_ms();
        int rc = xsnn_hw_run_forward(&hw, &mm, heads);
        int64_t dt = ax513_mono_ms() - t0;
        if (rc != 0) {
            alog("selftest-npu forward FAILED after %lld ms", (long long)dt);
            xsnn_hw_close(&hw);
            return 5;
        }
        struct ai_det dets[16];
        float max_sc = 0.0f;
        int nd = yolo_decode_and_nms(&mm, heads, (float)cfg.threshold_pct / 100.0f, dets, 16, &max_sc);
        printf("NPU_SELFTEST_OK elapsed_ms=%lld layers=%u head0_b0=%d head1_b0=%d max_score=%.3f detections=%d\n",
               (long long)dt, (unsigned)mm.layer_num,
               (int)heads[0][0], mm.out_num > 1 ? (int)heads[1][0] : 0, (double)max_sc, nd);
        xsnn_hw_close(&hw);
        return 0;
    }

    char last_wm[80] = "";
    char cur_wm[80]  = "";
    if (hw.osd.ready_count > 0) {
        osd_format_watermark(&cfg, cur_wm, sizeof(cur_wm));
        if (cur_wm[0]) {
            (void)osd_hw_update(&hw.osd, NULL, 0, cur_wm);
            snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
        }
    }

    while (!g_stop) {
        if (g_reload) {
            g_reload = 0;
            load_ai_cfg(opt.conf_path, &cfg);
            osd_format_watermark(&cfg, cur_wm, sizeof(cur_wm));
            if (!cfg.enabled || !cfg.boxes_enabled) st.active_count = 0;
            (void)osd_hw_update(&hw.osd,
                                (cfg.enabled && cfg.boxes_enabled) ? st.active_boxes : NULL,
                                (cfg.enabled && cfg.boxes_enabled) ? st.active_count : 0,
                                cur_wm);
            snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
            write_ai_status(&opt, &cfg, &mm, &st);
            alog("reloaded config (enabled=%d boxes=%d threshold=%d%% fps=%d cooldown=%ds wm='%s' time=%d)",
                 cfg.enabled, cfg.boxes_enabled, cfg.threshold_pct, cfg.fps, cfg.cooldown_s,
                 cfg.wm_label, cfg.wm_time);
        }

        if (!cfg.enabled || !st.hw_ready) {
            if (hw.osd.ready_count > 0) {
                osd_format_watermark(&cfg, cur_wm, sizeof(cur_wm));
                if (strcmp(cur_wm, last_wm) != 0) {
                    (void)osd_hw_update(&hw.osd, NULL, 0, cur_wm);
                    snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
                }
            }
            if (opt.oneshot) break;
            usleep(250000);
            continue;
        }

        const int8_t *heads[4] = { NULL, NULL, NULL, NULL };
        int infer_ok = -1;
        if (mock_buf) {
            heads[0] = (const int8_t *)mock_buf;
            if (mm.out_num > 1) heads[1] = (const int8_t *)(mock_buf + mm.heads[0].bytes);
            infer_ok = 0;
        } else {
            infer_ok = xsnn_hw_infer_frame(&hw, &mm, heads);
        }

        if (infer_ok == 0) {
            st.inferences++;
            struct ai_det dets[16];
            float max_sc = 0.0f;
            int nd = yolo_decode_and_nms(&mm, heads, (float)cfg.threshold_pct / 100.0f, dets, 16, &max_sc);
            st.last_max_score = max_sc;
            int64_t now_ms = ax513_mono_ms();
            osd_format_watermark(&cfg, cur_wm, sizeof(cur_wm));
            int wm_changed = (strcmp(cur_wm, last_wm) != 0);
            if (nd > 0) {
                st.detections += (uint64_t)nd;
                st.last_person_ts = (int64_t)time(NULL);
                st.last_score     = dets[0].score;
                st.last_box[0]    = dets[0].x1;
                st.last_box[1]    = dets[0].y1;
                st.last_box[2]    = dets[0].x2;
                st.last_box[3]    = dets[0].y2;
                st.active_count   = (nd > AI_MAX_BOXES) ? AI_MAX_BOXES : nd;
                for (int i = 0; i < st.active_count; i++) st.active_boxes[i] = dets[i];
                st.active_box_ms  = now_ms;

                if (cfg.boxes_enabled) {
                    if (hw.osd.ready_count > 0) {
                        if (osd_hw_update(&hw.osd, st.active_boxes, st.active_count, cur_wm) > 0) {
                            st.osd_draws++;
                            snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
                        }
                    } else if (mock_buf) {
                        /* Verify 2-bpp OSD box + watermark rasterizer under ASan/UBSan in offline mock tests */
                        uint8_t mock_plane[(640u >> 2) * 360u];
                        uint32_t px = osd_rasterize_boxes_2bpp(mock_plane, 640u, 360u, st.active_boxes, st.active_count);
                        px += osd_rasterize_text_2bpp(mock_plane, 640u, 360u, cur_wm);
                        if (px > 0u) st.osd_draws++;
                    }
                } else if (wm_changed) {
                    (void)osd_hw_update(&hw.osd, NULL, 0, cur_wm);
                    snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
                }

                if (st.last_event_ms == 0 ||
                    now_ms - st.last_event_ms >= (int64_t)cfg.cooldown_s * 1000LL) {
                    st.last_event_ms = now_ms;
                    st.events_emitted++;
                    ax513_emit_event(opt.events_sock, NULL, "person_detected");
                    alog("person detected (count=%d top=%.1f%% box=[%.2f,%.2f,%.2f,%.2f])",
                         nd, (double)(dets[0].score * 100.0f),
                         (double)dets[0].x1, (double)dets[0].y1,
                         (double)dets[0].x2, (double)dets[0].y2);
                }
            } else if (st.active_count > 0 && (now_ms - st.active_box_ms >= 1500LL)) {
                st.active_count = 0;
                (void)osd_hw_update(&hw.osd, NULL, 0, cur_wm);
                snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
            } else if (wm_changed && hw.osd.ready_count > 0) {
                (void)osd_hw_update(&hw.osd,
                                    (cfg.boxes_enabled && st.active_count > 0) ? st.active_boxes : NULL,
                                    (cfg.boxes_enabled && st.active_count > 0) ? st.active_count : 0,
                                    cur_wm);
                snprintf(last_wm, sizeof(last_wm), "%s", cur_wm);
            }
            write_ai_status(&opt, &cfg, &mm, &st);
        }

        if (opt.oneshot) break;
        usleep((useconds_t)(1000000u / (unsigned)cfg.fps));
    }

    free(mock_buf);
    xsnn_hw_close(&hw);
    return 0;
}
