/* SPDX-License-Identifier: MIT */
/*
 * ax513-capture: Clean non-cloud AX513CE video, JPEG, YUV, audio, IR-cut & watchdog daemon.
 *
 * Publishes directly to the cctv-1-fuss-cam shared-memory ring ABI (vf_ring.h / vf_audio.h):
 *   - <VF_RUNDIR>/ring/main.h264   (VF_STREAM_MAIN, HD H.264 Annex-B from /dev/VENC ch 0)
 *   - <VF_RUNDIR>/ring/view.h264   (VF_STREAM_VIEW, SD H.264 Annex-B from /dev/VENC ch 1)
 *   - <VF_RUNDIR>/ring/snap.jpg    (VF_STREAM_SNAP, JPEG snapshots from /dev/VENC ch 2)
 *   - <VF_RUNDIR>/ring/mic.pcmu    (VF_STREAM_MIC,  8 kHz G.711 u-law from /dev/aenc ch 0)
 *   - <VF_RUNDIR>/audio/talk.sock  (VF_TALK_MAGIC   2-way talkback & chimes -> /dev/adec ch 0)
 *   - /run/ax513/snap.jpg          (latest atomic JPEG for onvifd & ax513-notifyd push alerts)
 *   - /run/ax513/capture.sock      (local control: "night 0|1", "irled 0|1", "snap", "idr", "status")
 *
 * Supports --mock mode to synthesize valid H.264 Annex-B (SPS+PPS+IDR), JFIF JPEG, and PCMU
 * audio for full offline end-to-end testing with vf-rtspd, cctv-mediad, onvifd, and cctv-fusslink.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "ax513_hw.h"
#include "ax513_ipc.h"
#include "g711.h"
#include "vf_audio.h"
#include "vf_ring.h"

/* Memory-conscious ring capacities for AX513CE 36 MiB Linux RAM */
#define AX513_RING_MAIN_SLOTS  128u
#define AX513_RING_MAIN_CAP    (1536u << 10)  /* 1.5 MiB */
#define AX513_RING_MAIN_MAXF   (512u << 10)
#define AX513_RING_VIEW_SLOTS  128u
#define AX513_RING_VIEW_CAP    (768u << 10)   /* 768 KiB */
#define AX513_RING_VIEW_MAXF   (256u << 10)
#define AX513_RING_SNAP_SLOTS  8u
#define AX513_RING_SNAP_CAP    (512u << 10)   /* 512 KiB */
#define AX513_RING_SNAP_MAXF   (256u << 10)

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static void on_sig(int s) {
    if (s == SIGHUP) g_reload = 1;
    else g_stop = 1;
}

static void cap_log(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-capture: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

/* ------------------------------------------------------------------ GPIO & Watchdog HAL */
struct gpio_hw {
    int mock;
    int irled_on;        /* 0 = OFF, 1 = ON (GPIO3) */
    int ircut_on;        /* 1 = ON (Day filter IN, GPIO14 pulse), 0 = OFF (Night filter OUT, GPIO21 pulse) */
    int spk_muted;
    uint32_t last_ircut_pin;
    _Atomic uint32_t write_count;
    pthread_mutex_t mu;
};

static int ax513_gpio_write_pin(struct gpio_hw *g, uint32_t pin, uint32_t val) {
    if (g) atomic_fetch_add(&g->write_count, 1u);
    if (g && g->mock) return 0;
    int fd = open(AX513_DEV_GPIO, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    ax513_gpio_req_t req = { .pin = pin, .value = val ? 1u : 0u, .dir = 0u, .reserved = 0u };
    int rc = ioctl(fd, AX513_GPIO_IOCTL_SETDIR, &req);
    if (rc == 0) rc = ioctl(fd, AX513_GPIO_IOCTL_WRITE, &req);
    close(fd);
    return rc;
}

static void ax513_set_irled(struct gpio_hw *g, int on) {
    on = on ? 1 : 0;
    pthread_mutex_lock(&g->mu);
    if (g->irled_on != on) {
        if (ax513_gpio_write_pin(g, AX513_GPIO_IR_LED, (uint32_t)on) == 0) {
            g->irled_on = on;
            cap_log("IR LED -> %s (GPIO%u=%d)", on ? "ON" : "OFF", AX513_GPIO_IR_LED, on);
        }
    }
    pthread_mutex_unlock(&g->mu);
}

/*
 * Verified from stock ciapp @ 0x3833c..0x383c4 & FastBootAispSetIrcut @ 0x20434:
 *   ircut_on == 1 (Normal / Day, filter IN)  -> GPIO21=0, GPIO14=1, 100 ms, GPIO14=0
 *   ircut_on == 0 (Night Vision, filter OUT) -> GPIO14=0, GPIO21=1, 100 ms, GPIO21=0
 */
static void ax513_set_ircut(struct gpio_hw *g, int ircut_on) {
    ircut_on = ircut_on ? 1 : 0;
    pthread_mutex_lock(&g->mu);
    if (g->ircut_on != ircut_on) {
        if (ircut_on == 1) {
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_B, 0);
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_A, 1);
            if (!g->mock) usleep(AX513_IRCUT_PULSE_MS * 1000u);
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_A, 0);
            g->last_ircut_pin = AX513_GPIO_IRCUT_A;
        } else {
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_A, 0);
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_B, 1);
            if (!g->mock) usleep(AX513_IRCUT_PULSE_MS * 1000u);
            (void)ax513_gpio_write_pin(g, AX513_GPIO_IRCUT_B, 0);
            g->last_ircut_pin = AX513_GPIO_IRCUT_B;
        }
        g->ircut_on = ircut_on;
        cap_log("IR-Cut -> %s (pulsed GPIO%u)", ircut_on ? "ON/DAY" : "OFF/NIGHT", g->last_ircut_pin);
    }
    pthread_mutex_unlock(&g->mu);
}

static void ax513_set_spk_mute(struct gpio_hw *g, int mute) {
    mute = mute ? 1 : 0;
    pthread_mutex_lock(&g->mu);
    if (g->spk_muted != mute) {
        /* Verified from ciapp HalAudioOut_setMute @ 0x1fd72: GPIO18=1 unmutes PA, GPIO18=0 mutes PA */
        int rc = ax513_gpio_write_pin(g, AX513_GPIO_SPK_MUTE, (uint32_t)(!mute));
        if (rc == 0) {
            g->spk_muted = mute;
            cap_log("SPK PA -> %s (GPIO%u=%u)", mute ? "MUTED" : "UNMUTED",
                    AX513_GPIO_SPK_MUTE, (uint32_t)(!mute));
        } else {
            cap_log("SPK PA write failed (GPIO%u=%u rc=%d)",
                    AX513_GPIO_SPK_MUTE, (uint32_t)(!mute), rc);
        }
    }
    pthread_mutex_unlock(&g->mu);
}

static int wdt_open_and_start(int mock, uint32_t timeout_sec) {
    if (mock) return -1;
    int fd = open(AX513_DEV_WATCHDOG, O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        cap_log("hardware watchdog open(%s) failed: %s", AX513_DEV_WATCHDOG, strerror(errno));
        return -1;
    }
    ax513_wdt_cfg_t cfg = { .timeout_ms = timeout_sec * 1000u, .reserved = 0 };
    if (ioctl(fd, AX513_WDT_IOCTL_START, &cfg) != 0) {
        cap_log("hardware watchdog start(%us) failed: %s", timeout_sec, strerror(errno));
        close(fd);
        return -1;
    }
    cap_log("hardware watchdog armed (%s, timeout=%us)", AX513_DEV_WATCHDOG, timeout_sec);
    return fd;
}

/* ------------------------------------------------------------------ H.264 Annex-B SPS/PPS parser */
static void extract_h264_params(const uint8_t *buf, size_t len,
                                struct vf_ring_desc *desc, int *is_idr, int *has_params) {
    *is_idr = 0;
    *has_params = 0;
    size_t i = 0;
    while (i + 4 < len) {
        size_t sc = 0;
        if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 1) sc = 3;
        else if (buf[i] == 0 && buf[i+1] == 0 && buf[i+2] == 0 && buf[i+3] == 1) sc = 4;
        else { i++; continue; }

        size_t nal_start = i + sc;
        size_t j = nal_start;
        while (j + 3 < len) {
            if (buf[j] == 0 && buf[j+1] == 0 &&
                (buf[j+2] == 1 || (buf[j+2] == 0 && j + 3 < len && buf[j+3] == 1)))
                break;
            j++;
        }
        size_t nal_end = (j + 3 < len) ? j : len;
        if (nal_start < nal_end) {
            uint8_t ntype = buf[nal_start] & 0x1Fu;
            size_t nlen = nal_end - nal_start;
            if (ntype == 7 && nlen <= VF_RING_PARAM_MAX) {
                memcpy(desc->sps, buf + nal_start, nlen);
                desc->sps_len = (uint16_t)nlen;
                *has_params = 1;
            } else if (ntype == 8 && nlen <= VF_RING_PARAM_MAX) {
                memcpy(desc->pps, buf + nal_start, nlen);
                desc->pps_len = (uint16_t)nlen;
                *has_params = 1;
            } else if (ntype == 5) {
                *is_idr = 1;
            }
        }
        i = nal_end;
    }
}

/* ------------------------------------------------------------------ Mock media generators */
/* Compliant H.264 Baseline Profile 16x16 SPS + PPS + IDR + non-IDR Annex-B NAL units */
static const uint8_t MOCK_SPS[] = {
    0x00,0x00,0x00,0x01, 0x67,0x42,0xc0,0x0a,0xd9,0x0f,0x88,0x40
};
static const uint8_t MOCK_PPS[] = {
    0x00,0x00,0x00,0x01, 0x68,0xce,0x38,0x80
};
static const uint8_t MOCK_IDR[] = {
    0x00,0x00,0x00,0x01, 0x65,0x88,0x84,0x00,0x33,0xff,0xfe,0xf6,0xf0,0xfe,0x05,0x36,
    0x56,0x04,0x50,0x96,0x7b,0xdf,0xff,0x00,0x80
};
static const uint8_t MOCK_PFRAME[] = {
    0x00,0x00,0x00,0x01, 0x41,0x9a,0x24,0x6c,0x41,0xff,0xf8,0x00
};

/* Minimal valid 1x1 JFIF JPEG (SOI..EOI) for offline push/snapshot testing */
static const uint8_t MOCK_JPEG[] = {
    0xFF,0xD8,0xFF,0xE0,0x00,0x10,0x4A,0x46,0x49,0x46,0x00,0x01,0x01,0x00,0x00,0x01,
    0x00,0x01,0x00,0x00,0xFF,0xDB,0x00,0x43,0x00,0x03,0x02,0x02,0x03,0x02,0x02,0x03,
    0x03,0x03,0x03,0x04,0x03,0x03,0x04,0x05,0x08,0x05,0x05,0x04,0x04,0x05,0x0A,0x07,
    0x07,0x06,0x08,0x0C,0x0A,0x0C,0x0C,0x0B,0x0A,0x0B,0x0B,0x0D,0x0E,0x12,0x10,0x0D,
    0x0E,0x11,0x0E,0x0B,0x0B,0x10,0x16,0x10,0x11,0x13,0x14,0x15,0x15,0x15,0x0C,0x0F,
    0x17,0x18,0x16,0x14,0x18,0x12,0x14,0x15,0x14,0xFF,0xC0,0x00,0x0B,0x08,0x00,0x01,
    0x00,0x01,0x01,0x01,0x11,0x00,0xFF,0xC4,0x00,0x14,0x00,0x01,0x00,0x00,0x00,0x00,
    0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x08,0xFF,0xC4,0x00,0x14,
    0x10,0x01,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
    0x00,0x00,0xFF,0xDA,0x00,0x08,0x01,0x01,0x00,0x00,0x3F,0x00,0xD2,0xCF,0x20,0xFF,
    0xD9
};

/* ------------------------------------------------------------------ AX513CE Hardware Video & Audio Backend */
struct ax_venc_chn {
    int       fd;
    uint32_t  chn;
    uint32_t  buf_phys;
    uint32_t  buf_size;
    uint8_t  *buf_virt;
    uint8_t  *mmap_base;
    size_t    mmap_len;
};

struct ax_hw_ctx {
    int                mock;
    int                mem_fd;
    int                sys_fd;
    int                base_fd;
    int                pm_fd;
    int                vi_fd;
    int                isp_fd;
    int                ai_fd;
    int                ao_fd;
    int                aenc_fd;
    int                adec_fd;
    int                codec_fd;
    int                i2c_fd;
    int                ae_ready;
    uint32_t           ae_shutter;
    int                ae_gain_idx;
    int                ae_settled;
    uint32_t           aenc_phys;
    uint32_t           aenc_size;
    uint8_t           *aenc_virt;
    uint8_t           *aenc_mmap;
    size_t             aenc_mmap_len;
    uint32_t           adec_phys;
    uint32_t           adec_size;
    uint8_t           *adec_virt;
    uint8_t           *adec_mmap;
    size_t             adec_mmap_len;
    struct ax_venc_chn venc[3]; /* 0=HD, 1=SD, 2=JPEG */
    struct gpio_hw     gpio;
    int                isp_bw;
    int                csccds_saved;
    uint8_t            csccds_day[84];
    int                mic_gain_pct;
    uint32_t           sen_fps;
};

static int ax_codec_apply_mic_gain(struct ax_hw_ctx *hw, int gain_pct) {
    if (gain_pct < 0) gain_pct = 0;
    if (gain_pct > 100) gain_pct = 100;
    hw->mic_gain_pct = gain_pct;
    if (hw->mock || hw->codec_fd < 0) return 0;

    /* Live-calibrated to connected AX513CE P_Diff mic & stock ciapp (0x1f670..0x1f6a6):
     *   boost: 0..6 (0..+18 dB), adc_a_g: -27..+18 dB, adc_d_g: 0 dB (zero digital clipping).
     *   75% -> +27 dB (b=5, a=12, exact stock ciapp); 80% default -> +29 dB (b=5, a=14, d=0);
     *   100% -> +36 dB (b=6, a=18, d=0, verified 0.0% clipping on live connected mic). */
    uint32_t boost = 0u;
    int8_t adc_a_g = -27;
    int8_t adc_d_g = -50;
    if (gain_pct > 0) {
        int db = (gain_pct * 36 + 50) / 100; /* 0..36 dB calibrated clean analog mic gain */
        int b_max = (gain_pct > 88) ? 6 : 5;
        int b = db / 3;
        if (b > b_max) b = b_max;
        int ag = db - b * 3;
        if (ag > 18) ag = 18;
        boost = (uint32_t)b;
        adc_a_g = (int8_t)ag;
        adc_d_g = 0;
    }

    struct __attribute__((packed)) {
        uint32_t chn;
        int8_t   adc_a_g;
        int8_t   adc_d_g;
        int16_t  dac_d_g;
        uint32_t boost;
    } cg;
    _Static_assert(sizeof(cg) == 12, "codec gain struct must be 12 bytes");
    memset(&cg, 0, sizeof(cg));
    cg.chn = 1u; /* Left channel (P_Diff differential mic input, verified live on silicon) */
    (void)ioctl(hw->codec_fd, AX513_CODEC_GET_GAIN, &cg);
    cg.chn     = 1u;
    cg.adc_a_g = adc_a_g;
    cg.adc_d_g = adc_d_g;
    cg.dac_d_g = 0; /* 0 dB full DAC playback volume */
    cg.boost   = boost;
    int rc = ioctl(hw->codec_fd, AX513_CODEC_SET_GAIN, &cg);
    cap_log("codec L-mic gain=%d%% -> boost=%u(+%udB) adc_a=%ddB adc_d=%ddB dac=%ddB (rc=%d)",
            gain_pct, boost, boost * 3u, (int)adc_a_g, (int)adc_d_g, (int)cg.dac_d_g, rc);
    return rc;
}

static int csccds_has_color(const uint8_t cfg[84]) {
    int16_t uv[6];
    memcpy(uv, cfg + 62, sizeof(uv));
    for (int i = 0; i < 6; i++) {
        if (uv[i] != 0) return 1;
    }
    return 0;
}

static void csccds_ensure_day_color(struct ax_hw_ctx *hw) {
    if (!hw || hw->mock || hw->isp_fd < 0) return;
    if (!hw->csccds_saved) {
        memset(hw->csccds_day, 0, sizeof(hw->csccds_day));
        if (ioctl(hw->isp_fd, AX513_ISP_GET_CSCCDS, hw->csccds_day) == 0) {
            hw->csccds_saved = 1;
        } else {
            return;
        }
    }
    /* If OneOS fastboot started in Night/B&W (zeroed U/V chroma rows), seed standard BT.601 Day Color */
    if (!csccds_has_color(hw->csccds_day)) {
        static const int16_t kBt601Day[12] = {
             77,  150,   29,  /* Y =  0.299 R + 0.587 G + 0.114 B (Q8) */
            -43,  -85,  128,  /* U = -0.169 R - 0.331 G + 0.500 B (Q8) */
            128, -107,  -21,  /* V =  0.500 R - 0.419 G - 0.081 B (Q8) */
              0,  128,  128   /* Y/U/V offsets */
        };
        uint32_t one = 1u;
        memcpy(hw->csccds_day, &one, 4);
        memcpy(hw->csccds_day + 56, kBt601Day, sizeof(kBt601Day));
        memset(hw->csccds_day + 80, 0, 4);
        cap_log("isp CSCCDS boot matrix was B&W; seeded BT.601 Day Color matrix");
    }
}

static void ax513_isp_set_bw_force(struct ax_hw_ctx *hw, int bw, int force) {
    bw = bw ? 1 : 0;
    if (!force && hw->isp_bw == bw) return;
    hw->isp_bw = bw;
    if (hw->mock || hw->isp_fd < 0) return;

    csccds_ensure_day_color(hw);
    if (!hw->csccds_saved) {
        cap_log("isp CSCCDS GET unsupported (keeping SubCore ISP color state)");
        return;
    }

    uint8_t cfg[84];
    memcpy(cfg, hw->csccds_day, sizeof(cfg));
    if (bw) {
        /* Verified from ciapp ADAPT_CSCCDS_Run (0x93152..0x9321a) & 0xaf1d4:
         * Bytes +56..+73 hold the 3x3 Q8 RGB->YUV matrix (int16_t[9]).
         * Zeroing rows 1 & 2 (indices 3..8 = U & V chroma coefficients) while keeping
         * Y row (0..2) and Y/U/V offsets (+74..+79 = {Y_off, 128, 128}) produces pure B&W. */
        int16_t zero6[6] = { 0, 0, 0, 0, 0, 0 };
        memcpy(cfg + 62, zero6, sizeof(zero6));
    }
    memset(cfg + 80, 0, 4);
    int rc = ioctl(hw->isp_fd, AX513_ISP_SET_CSCCDS, cfg);
    cap_log("isp CSCCDS -> %s (rc=%d)", bw ? "B&W" : "COLOR", rc);
}

static void ax513_isp_set_bw(struct ax_hw_ctx *hw, int bw) {
    ax513_isp_set_bw_force(hw, bw, 0);
}

/* ------------------------------------------------------------------ GC2083 Closed-Loop Auto-Exposure (I2C) */
/* Exact 17-step 1.0x..16.0x analog gain table from GC2083 datasheet / stock ciapp gastGC2083GainTable */
static const struct {
    uint32_t w0;         /* [21:16]=0x00b8, [13:8]=0x00b9, [7:0]=0x0155 */
    uint16_t w1;         /* [8]=0x0dc1, [7:0]=0x00d0 */
    float    gain_x;     /* linear analog gain multiplier */
} GC2083_GAIN_TBL[17] = {
    { 0x010003u, 0x0000u,  1.00f }, { 0x010c03u, 0x0010u,  1.19f },
    { 0x011a03u, 0x0001u,  1.41f }, { 0x012b03u, 0x0011u,  1.67f },
    { 0x020003u, 0x0002u,  2.00f }, { 0x021803u, 0x0012u,  2.38f },
    { 0x023303u, 0x0003u,  2.80f }, { 0x031503u, 0x0013u,  3.33f },
    { 0x040003u, 0x0004u,  4.00f }, { 0x04e003u, 0x0014u,  4.77f },
    { 0x052603u, 0x0005u,  5.59f }, { 0x062b03u, 0x0015u,  6.67f },
    { 0x080003u, 0x0044u,  8.00f }, { 0x092203u, 0x0054u,  9.53f },
    { 0x0b0d03u, 0x0045u, 11.20f }, { 0x0d1603u, 0x0055u, 13.34f },
    { 0x100019u, 0x0104u, 16.00f },
};

static int gc2083_i2c_read(int fd, uint16_t reg, uint8_t *out) {
    uint32_t rv = reg, val = 0;
    ax513_i2c_msg_t m = { AX513_GC2083_SLAVE, 1u, (uint32_t)(uintptr_t)&rv, (uint32_t)(uintptr_t)&val, 2u, {0,0,0} };
    if (ioctl(fd, AX513_I2C_READ, &m) <= 0) return -1;
    *out = (uint8_t)(val & 0xFFu);
    return 0;
}

static int gc2083_i2c_write(int fd, uint16_t reg, uint8_t val) {
    uint32_t rv = reg, vv = val;
    ax513_i2c_msg_t m = { AX513_GC2083_SLAVE, 1u, (uint32_t)(uintptr_t)&rv, (uint32_t)(uintptr_t)&vv, 2u, {0,0,0} };
    return (ioctl(fd, AX513_I2C_WRITE, &m) > 0) ? 0 : -1;
}

static int gc2083_apply_exp(struct ax_hw_ctx *hw, uint32_t shutter, int gain_idx) {
    if (!hw || hw->mock || !hw->ae_ready || hw->i2c_fd < 0) return -1;
    if (shutter < 4u) shutter = 4u;
    if (shutter > 1280u) shutter = 1280u;
    if (gain_idx < 0) gain_idx = 0;
    if (gain_idx > 16) gain_idx = 16;

    int rc = 0;
    if (shutter != hw->ae_shutter) {
        rc |= gc2083_i2c_write(hw->i2c_fd, 0x0d03u, (uint8_t)((shutter >> 8) & 0x3Fu));
        rc |= gc2083_i2c_write(hw->i2c_fd, 0x0d04u, (uint8_t)(shutter & 0xFFu));
        if (rc == 0) hw->ae_shutter = shutter;
    }
    if (gain_idx != hw->ae_gain_idx) {
        uint32_t w0 = GC2083_GAIN_TBL[gain_idx].w0;
        uint16_t w1 = GC2083_GAIN_TBL[gain_idx].w1;
        int grc = 0;
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x031du, 0x2Eu);
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x0dc1u, (uint8_t)((w1 >> 8) & 1u));
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x031du, 0x28u);
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x00d0u, (uint8_t)(w1 & 0xFFu));
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x00b8u, (uint8_t)((w0 >> 16) & 0x3Fu));
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x00b9u, (uint8_t)((w0 >> 8) & 0x3Fu));
        grc |= gc2083_i2c_write(hw->i2c_fd, 0x0155u, (uint8_t)(w0 & 0xFFu));
        if (grc == 0) hw->ae_gain_idx = gain_idx;
        rc |= grc;
    }
    return rc;
}

static void gc2083_ae_init(struct ax_hw_ctx *hw) {
    hw->i2c_fd = open(AX513_DEV_I2C0, O_RDWR | O_CLOEXEC);
    hw->ae_ready = 0;
    hw->ae_shutter = 300u;
    hw->ae_gain_idx = 0;
    hw->ae_settled = 0;
    if (hw->i2c_fd < 0) return;

    uint8_t id_h = 0, id_l = 0, sh_h = 0, sh_l = 0;
    if (gc2083_i2c_read(hw->i2c_fd, 0x03f0u, &id_h) == 0 &&
        gc2083_i2c_read(hw->i2c_fd, 0x03f1u, &id_l) == 0 &&
        id_h == 0x20u && id_l == 0x83u) {
        if (gc2083_i2c_read(hw->i2c_fd, 0x0d03u, &sh_h) == 0 &&
            gc2083_i2c_read(hw->i2c_fd, 0x0d04u, &sh_l) == 0) {
            uint32_t cur_sh = (((uint32_t)(sh_h & 0x3Fu)) << 8) | (uint32_t)sh_l;
            if (cur_sh >= 4u && cur_sh <= 1280u) hw->ae_shutter = cur_sh;
        }
        hw->ae_ready = 1;
        /* Reset gain to 1.0x cleanly so AE tracks exact shutter*gain product */
        hw->ae_gain_idx = -1;
        (void)gc2083_apply_exp(hw, hw->ae_shutter, 0);
        cap_log("GC2083 AE ready (chip=0x%02x%02x init_shutter=%u gain_idx=%d)",
                id_h, id_l, hw->ae_shutter, hw->ae_gain_idx);
    } else {
        close(hw->i2c_fd);
        hw->i2c_fd = -1;
    }
}

static void gc2083_ae_step(struct ax_hw_ctx *hw, int luma) {
    if (!hw || hw->mock || !hw->ae_ready || luma < 0) return;
    /* Target mid-tone luma 108 with deadband [94..122] to eliminate flicker/hunting */
    if (luma >= 94 && luma <= 122) {
        hw->ae_settled = 1;
        return;
    }
    hw->ae_settled = 0;
    int eff_luma = (luma < 8) ? 8 : luma;
    double cur_ev = (double)hw->ae_shutter * (double)GC2083_GAIN_TBL[hw->ae_gain_idx].gain_x;
    double ratio = 108.0 / (double)eff_luma;
    /* Smooth exponential damping (faster pull-down on severe overexposure) */
    double gamma = (luma > 165) ? 0.80 : 0.60;
    double step = pow(ratio, gamma);
    if (step < 0.40) step = 0.40;
    if (step > 1.85) step = 1.85;
    double new_ev = cur_ev * step;
    if (new_ev < 4.0) new_ev = 4.0;
    double max_ev = 1280.0 * (double)GC2083_GAIN_TBL[16].gain_x;
    if (new_ev > max_ev) new_ev = max_ev;

    uint32_t new_sh = 1280u;
    int new_gi = 0;
    if (new_ev <= 1280.0) {
        new_sh = (uint32_t)(new_ev + 0.5);
        if (new_sh < 4u) new_sh = 4u;
        new_gi = 0;
    } else {
        new_sh = 1280u;
        double need_g = new_ev / 1280.0;
        new_gi = 0;
        for (int i = 1; i <= 16; i++) {
            if ((double)GC2083_GAIN_TBL[i].gain_x <= need_g * 1.06) new_gi = i;
        }
    }
    if (new_sh != hw->ae_shutter || new_gi != hw->ae_gain_idx) {
        (void)gc2083_apply_exp(hw, new_sh, new_gi);
    }
}

static void *ax_mmap_phys(int mem_fd, uint32_t phys, size_t len, int prot,
                          uint8_t **out_base, size_t *out_mlen) {
    if (mem_fd < 0 || phys == 0 || len == 0) return NULL;
    uint32_t pg_off = phys & 4095u;
    size_t mlen = (len + pg_off + 4095u) & ~4095u;
    void *m = mmap(NULL, mlen, prot, MAP_SHARED, mem_fd, (off_t)(phys & ~4095u));
    if (m == MAP_FAILED) return NULL;
    if (out_base) *out_base = (uint8_t *)m;
    if (out_mlen) *out_mlen = mlen;
    return (uint8_t *)m + pg_off;
}

static int ax_sys_write_reg(int sys_fd, uint32_t addr, uint32_t val) {
    struct { uint32_t rsv0, rsv1, addr, val; } r = { 0u, 0u, addr, val };
    return ioctl(sys_fd, AX513_SYS_WRITEREG, &r);
}

static int ax_sys_bind(int sys_fd, uint32_t smod, uint32_t sdev, uint32_t schn,
                       uint32_t dmod, uint32_t ddev, uint32_t dchn) {
    uint32_t b[6] = { smod, sdev, schn, dmod, ddev, dchn };
    return ioctl(sys_fd, AX513_SYS_BIND, b);
}

static int ax_vps_setup_chn(uint32_t grp, uint32_t chn, uint32_t w, uint32_t h,
                            uint32_t attr_type, uint32_t fps, int user_get) {
    int fd = open(AX513_DEV_VPS, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    uint32_t cid = AX513_VPS_CHN_ID(grp, chn);
    if (ioctl(fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)cid) != 0) {
        close(fd);
        return -1;
    }
    uint32_t ca[21] = {0}; /* 84 bytes (0x54) verified from ciapp 0x21ed8..0x2215a */
    ca[5] = w; /* +0x14 */
    ca[6] = h; /* +0x18 */
    if (user_get) {
        ca[7]  = 2u;   /* +0x1C: USER_GET mode (IAS ch 4) */
        ca[8]  = 23u;  /* +0x20: NV12 pixfmt */
        ca[9]  = 3u;   /* +0x24: buffer count */
        ca[10] = fps;  /* +0x28: out fps */
    } else {
        ca[8]  = attr_type; /* +0x20: 96=H264, 26=JPEG */
        ca[11] = 23u;       /* +0x2C: NV12 pixfmt */
        ca[12] = fps;       /* +0x30: out fps */
        ca[14] = 1u;        /* +0x38 */
        ca[15] = (attr_type == AX513_PT_JPEG) ? 3u : ((chn == 1u) ? 10u : 1u); /* +0x3C */
        ca[16] = 120u;      /* +0x40 */
    }
    int rc = ioctl(fd, AX513_VPS_SET_CHN_ATTR, ca);
    if (rc == 0) rc = ioctl(fd, AX513_VPS_ENABLE_CHN, 0);
    cap_log("vps grp%u ch%u (%ux%u %s) -> rc=%d",
            grp, chn, w, h, user_get ? "NV12-IAS" : (attr_type == AX513_PT_JPEG ? "JPEG" : "H264"), rc);
    close(fd);
    return rc;
}

static int ax_venc_create_and_open(struct ax_hw_ctx *hw, uint32_t chn, uint32_t w, uint32_t h,
                                   uint32_t pt_type, uint32_t fps, uint32_t kbps) {
    struct ax_venc_chn *vc = &hw->venc[chn];
    vc->fd = -1;
    vc->chn = chn;
    if (hw->sys_fd >= 0) {
        int brc = ax_sys_bind(hw->sys_fd, AX513_SYS_MOD_VPS, 0u, chn,
                              AX513_SYS_MOD_VENC, 0u, chn);
        if (brc != 0) cap_log("sys_bind VPS ch%u->VENC ch%u rc=%d (%s)", chn, chn, brc, strerror(errno));
    }
    int fd = open(AX513_DEV_VENC, O_RDWR | O_CLOEXEC);
    if (fd < 0) return -1;
    if (ioctl(fd, AX513_VENC_SET_CHN, (void *)(uintptr_t)chn) != 0) {
        cap_log("venc ch%u SET_CHN failed: %s", chn, strerror(errno));
        close(fd);
        return -1;
    }

    /* Exact 124-byte (0x7C) VENC_CREATE_CHN layout verified from ciapp 0x21fa4..0x22100 */
    uint32_t va[31] = {0};
    va[0] = pt_type;   /* +0x00: enType (96=H264, 26=JPEG) */
    va[3] = w;         /* +0x0C: u32MaxWidth */
    va[4] = h;         /* +0x10: u32MaxHeight */
    va[5] = 23u;       /* +0x14: enPixFmt (NV12) */
    va[6] = w;         /* +0x18: u32Width */
    va[7] = h;         /* +0x1C: u32Height */
    va[13] = fps;      /* +0x34: u32FrmRateNum */
    va[14] = 1u;       /* +0x38: u32FrmRateDen */
    if (pt_type == AX513_PT_JPEG) {
        va[2]  = (w * h) / 2u + 163840u; /* +0x08: u32StrmBufSize */
        va[12] = 2u;                     /* +0x30: JPEG RC mode */
        va[15] = 70u;                    /* +0x3C: JPEG quality */
    } else {
        va[1]  = 77u;                    /* +0x04: Main profile */
        va[2]  = (chn == 0u) ? (1024u << 10) : (512u << 10);
        va[12] = 0u;                     /* +0x30: CBR */
        va[15] = kbps;                   /* +0x3C: target bitrate kbps */
        va[16] = 1u;                     /* +0x40 */
        va[17] = 32u;                    /* +0x44: init/min QP */
        va[18] = 34u;                    /* +0x48 */
        va[19] = 32u;                    /* +0x4C */
        va[20] = 34u;                    /* +0x50 */
        va[21] = 48u;                    /* +0x54 */
        va[22] = 32u;                    /* +0x58 */
        va[23] = 50u;                    /* +0x5C */
        va[24] = 60u;                    /* +0x60 */
        va[27] = fps * 2u;               /* +0x6C: GOP */
    }

    int crc = ioctl(fd, AX513_VENC_CREATE_CHN, va);
    if (crc != 0) {
        cap_log("venc ch%u CREATE_CHN (%ux%u pt=%u) rc=%d (%s)", chn, w, h, pt_type, crc, strerror(errno));
    }

    vc->fd = fd;
    uint32_t mode = 0;
    if (ioctl(fd, AX513_VENC_GET_BUF_MODE, &mode) == 0 && mode != 1u) {
        ax513_venc_bufinfo_t bi = {0, 0};
        if (ioctl(fd, AX513_VENC_GET_BUF_INFO, &bi) == 0 && bi.size > 0 && hw->mem_fd >= 0) {
            uint8_t *v = (uint8_t *)ax_mmap_phys(hw->mem_fd, bi.phys_addr, bi.size,
                                                 PROT_READ, &vc->mmap_base, &vc->mmap_len);
            if (v) {
                vc->buf_phys = bi.phys_addr;
                vc->buf_size = bi.size;
                vc->buf_virt = v;
            }
        }
    }
    if (pt_type != AX513_PT_JPEG) {
        int src = ioctl(fd, AX513_VENC_START_RECV, 0);
        cap_log("venc ch%u (%ux%u H264) start rc=%d mmap=%uB @0x%x",
                chn, w, h, src, vc->buf_size, vc->buf_phys);
    } else {
        cap_log("venc ch%u (%ux%u JPEG) ready mmap=%uB @0x%x",
                chn, w, h, vc->buf_size, vc->buf_phys);
    }
    return 0;
}

static void ax_hw_close(struct ax_hw_ctx *hw) {
    if (!hw || hw->mock) return;
    for (int i = 0; i < 3; i++) {
        if (hw->venc[i].fd >= 0) {
            (void)ioctl(hw->venc[i].fd, AX513_VENC_STOP_RECV, 0);
            (void)ioctl(hw->venc[i].fd, AX513_VENC_DESTROY_CHN, 0);
            close(hw->venc[i].fd);
            hw->venc[i].fd = -1;
        }
        if (hw->venc[i].mmap_base) {
            munmap(hw->venc[i].mmap_base, hw->venc[i].mmap_len);
            hw->venc[i].mmap_base = NULL;
            hw->venc[i].buf_virt = NULL;
        }
    }
    if (hw->aenc_mmap) { munmap(hw->aenc_mmap, hw->aenc_mmap_len); hw->aenc_mmap = NULL; hw->aenc_virt = NULL; }
    if (hw->adec_mmap) { munmap(hw->adec_mmap, hw->adec_mmap_len); hw->adec_mmap = NULL; hw->adec_virt = NULL; }
    if (hw->aenc_fd >= 0) {
        (void)ioctl(hw->aenc_fd, AX513_AENC_STOP, 0);
        (void)ioctl(hw->aenc_fd, AX513_AENC_DESTROY_CHN, 0);
        close(hw->aenc_fd);
        hw->aenc_fd = -1;
    }
    if (hw->adec_fd >= 0) {
        (void)ioctl(hw->adec_fd, AX513_ADEC_STOP, 0);
        (void)ioctl(hw->adec_fd, AX513_ADEC_DESTROY_CHN, 0);
        close(hw->adec_fd);
        hw->adec_fd = -1;
    }
    if (hw->codec_fd >= 0) { close(hw->codec_fd); hw->codec_fd = -1; }
    if (hw->i2c_fd   >= 0) { close(hw->i2c_fd);   hw->i2c_fd   = -1; }
    if (hw->ai_fd >= 0) { close(hw->ai_fd); hw->ai_fd = -1; }
    if (hw->ao_fd >= 0) { close(hw->ao_fd); hw->ao_fd = -1; }
    if (hw->isp_fd >= 0) { close(hw->isp_fd); hw->isp_fd = -1; }
    if (hw->vi_fd >= 0) { close(hw->vi_fd); hw->vi_fd = -1; }
    if (hw->pm_fd >= 0) { close(hw->pm_fd); hw->pm_fd = -1; }
    if (hw->base_fd >= 0) { close(hw->base_fd); hw->base_fd = -1; }
    if (hw->sys_fd >= 0) { close(hw->sys_fd); hw->sys_fd = -1; }
    if (hw->mem_fd >= 0) { close(hw->mem_fd); hw->mem_fd = -1; }
}

struct mbx_drain_arg {
    const char *name;
    uint32_t    want_msg;
    volatile int *stop_flag;
    int         got_msg;
};

static void *mbx_drain_thread(void *arg) {
    struct mbx_drain_arg *a = (struct mbx_drain_arg *)arg;
    int fd = open(AX513_DEV_MBX, O_RDWR | O_CLOEXEC);
    if (fd < 0) return NULL;
    char name[32] = {0};
    snprintf(name, sizeof(name), "%s", a->name);
    (void)ioctl(fd, AX513_MBX_CREATE, name);

    for (int tries = 0; tries < 5 && !(*a->stop_flag); tries++) {
        uint32_t msg[3] = {0, 0, 0};
        struct {
            char     name[32];
            uint32_t msg_ptr;
            uint32_t msg_len;
            uint32_t timeout_ms;
        } rreq;
        memset(&rreq, 0, sizeof(rreq));
        snprintf(rreq.name, sizeof(rreq.name), "%s", a->name);
        rreq.msg_ptr = (uint32_t)(uintptr_t)msg;
        rreq.msg_len = sizeof(msg);
        rreq.timeout_ms = 3000u;
        if (ioctl(fd, AX513_MBX_RECV, &rreq) != 0) break;
        if (msg[0] == a->want_msg) {
            a->got_msg = 1;
            break;
        }
    }
    (void)ioctl(fd, AX513_MBX_DESTROY, name);
    close(fd);
    return NULL;
}

static int ax_hw_init(struct ax_hw_ctx *hw, int mock) {
    memset(hw, 0, sizeof(*hw));
    pthread_mutex_init(&hw->gpio.mu, NULL);
    hw->mock = mock;
    hw->mic_gain_pct = 80;
    hw->gpio.mock = mock;
    hw->gpio.irled_on = -1;
    hw->gpio.ircut_on = -1;
    hw->gpio.spk_muted = -1;
    hw->isp_bw = 0;
    hw->mem_fd = hw->sys_fd = hw->base_fd = hw->pm_fd = hw->vi_fd = hw->isp_fd = -1;
    hw->ai_fd = hw->ao_fd = hw->aenc_fd = hw->adec_fd = hw->codec_fd = hw->i2c_fd = -1;
    for (int i = 0; i < 3; i++) hw->venc[i].fd = -1;

    /* Default safe boot state: Normal Day (IR-Cut ON, IR LED OFF), speaker muted */
    ax513_set_irled(&hw->gpio, 0);
    ax513_set_ircut(&hw->gpio, 1);
    ax513_set_spk_mute(&hw->gpio, 1);

    if (mock) {
        cap_log("initialized in MOCK capture mode (synthetic H.264/JPEG/PCMU)");
        return 0;
    }

    hw->mem_fd  = open("/dev/mem", O_RDWR | O_SYNC | O_CLOEXEC);
    hw->sys_fd  = open(AX513_DEV_SYS, O_RDWR | O_CLOEXEC);
    hw->base_fd = open(AX513_DEV_BASE, O_RDWR | O_CLOEXEC);

    /* Fastboot clock/pinmux register setup (exact values from FASTBOOT_videoInit @ 0x20cae) */
    if (hw->sys_fd >= 0) {
        (void)ax_sys_write_reg(hw->sys_fd, 0x09001014u, 0x02222011u);
        (void)ax_sys_write_reg(hw->sys_fd, 0x09040010u, 0x00000040u);
        (void)ax_sys_write_reg(hw->sys_fd, 0x0905000cu, 0x00000040u);
    }

    /*
     * Exact ciapp NI_MDK_FASTBOOT_MASTER_Init (@ 0x222d4 -> 0x2360c -> 0x22bec) sequence:
     * MUST drain fastboot_mbx0/1/2 until slave sends msg 8 (after 'slave video stop')
     * AND power off OneOS subcore BEFORE MBUF_Init/SYS_Init(mvx_dev_reset)/VENC_StartRecv!
     * Otherwise OneOS still owns 8400000.enc (MVE) when mvx_dev_reset + VEFW_StrmStart run.
     */
    uint32_t fb_words[110] = {0}; /* 440-byte SubCore fastboot config */
    int have_fb_cfg = 0;
    if (access(AX513_RUN_DIR "/subcore_off", F_OK) != 0) {
        volatile int drain_stop = 0;
        struct mbx_drain_arg arg0 = { "fastboot_mbx0", 5u, &drain_stop, 0 };
        struct mbx_drain_arg arg1 = { "fastboot_mbx1", 6u, &drain_stop, 0 };
        pthread_t t_mbx0, t_mbx1;
        int has_t0 = (pthread_create(&t_mbx0, NULL, mbx_drain_thread, &arg0) == 0);
        int has_t1 = (pthread_create(&t_mbx1, NULL, mbx_drain_thread, &arg1) == 0);

        int mbx2_fd = open(AX513_DEV_MBX, O_RDWR | O_CLOEXEC);
        int got_done = 0;
        if (mbx2_fd >= 0) {
            char name2[32] = {0};
            snprintf(name2, sizeof(name2), "%s", "fastboot_mbx2");
            (void)ioctl(mbx2_fd, AX513_MBX_CREATE, name2);
            for (int tries = 0; tries < 6; tries++) {
                uint32_t msg[3] = {0, 0, 0};
                struct {
                    char     name[32];
                    uint32_t msg_ptr;
                    uint32_t msg_len;
                    uint32_t timeout_ms;
                } rreq;
                memset(&rreq, 0, sizeof(rreq));
                snprintf(rreq.name, sizeof(rreq.name), "%s", "fastboot_mbx2");
                rreq.msg_ptr = (uint32_t)(uintptr_t)msg;
                rreq.msg_len = sizeof(msg);
                rreq.timeout_ms = 3000u;
                if (ioctl(mbx2_fd, AX513_MBX_RECV, &rreq) != 0) break;
                if (msg[0] == 50u && msg[1] != 0u && hw->mem_fd >= 0) {
                    uint8_t *mbase = NULL;
                    size_t mlen = 0;
                    void *v = ax_mmap_phys(hw->mem_fd, msg[1], sizeof(fb_words), PROT_READ, &mbase, &mlen);
                    if (v) {
                        memcpy(fb_words, v, sizeof(fb_words));
                        munmap(mbase, mlen);
                        have_fb_cfg = 1;
                        (void)ax513_write_file_atomic(AX513_RUN_DIR "/fastboot_cfg.bin",
                                                      fb_words, sizeof(fb_words), 0600);
                    }
                } else if (msg[0] == 8u) {
                    got_done = 1;
                    break;
                }
            }
            (void)ioctl(mbx2_fd, AX513_MBX_DESTROY, name2);
            close(mbx2_fd);
        }

        /* Power off OneOS subcore & reclaim 11 MiB DDR BEFORE SYS_Init / mvx_dev_reset */
        int scfd = open(AX513_DEV_SUBCORE, O_RDWR | O_CLOEXEC);
        if (scfd >= 0) {
            int p_rc = ioctl(scfd, AX513_SUBCORE_POWEROFF, 0);
            int f_rc = (p_rc == 0) ? ioctl(scfd, AX513_SUBCORE_FREEMEM, 0) : -1;
            cap_log("OneOS subcore handoff (msg8=%d yuv=%d strm=%d) poweroff=%d freemem=%d",
                    got_done, arg0.got_msg, arg1.got_msg, p_rc, f_rc);
            close(scfd);
        }
        drain_stop = 1;
        if (has_t0) pthread_join(t_mbx0, NULL);
        if (has_t1) pthread_join(t_mbx1, NULL);
        (void)ax513_write_file_atomic(AX513_RUN_DIR "/subcore_off", "1\n", 2, 0644);
    }
    if (!have_fb_cfg) {
        FILE *cf = fopen(AX513_RUN_DIR "/fastboot_cfg.bin", "rb");
        if (cf) {
            if (fread(fb_words, 1, sizeof(fb_words), cf) == sizeof(fb_words)) have_fb_cfg = 1;
            fclose(cf);
        }
    }

    uint32_t sen_w     = (have_fb_cfg && fb_words[3] >= 320u && fb_words[3] <= 2560u) ? fb_words[3] : 1920u;
    uint32_t sen_h     = (have_fb_cfg && fb_words[4] >= 240u && fb_words[4] <= 1440u) ? fb_words[4] : 1080u;
    uint32_t sen_fps   = (have_fb_cfg && fb_words[5] >= 5u   && fb_words[5] <= 60u)   ? fb_words[5] : 20u;
    uint32_t sen_wdr   = have_fb_cfg ? fb_words[6]  : 0u;
    uint32_t sen_lanes = (have_fb_cfg && fb_words[14] >= 1u && fb_words[14] <= 4u) ? fb_words[14] : 2u;
    uint32_t sen_mclk  = (have_fb_cfg && fb_words[19] >= 6000u) ? fb_words[19] : 24000u;
    uint32_t mipi_freq = (have_fb_cfg && fb_words[20] > 0u) ? fb_words[20] : 300u;
    uint32_t bayer_b   = (have_fb_cfg && fb_words[21] >= 8u) ? fb_words[21] : 10u;
    uint32_t bayer_seq = have_fb_cfg ? fb_words[22] : 0u;
    cap_log("sensor cfg (fb=%d): %ux%u @%ufps lanes=%u mclk=%u mipi=%u raw=%u seq=%u wdr=%u",
            have_fb_cfg, sen_w, sen_h, sen_fps, sen_lanes, sen_mclk, mipi_freq, bayer_b, bayer_seq, sen_wdr);

    /* MBUF_SetConf(128) -> MBUF_Init -> SYS_Init(AX513_MDK_VERSION) (exact 0x2277c order) */
    if (hw->base_fd >= 0) {
        uint8_t mbuf_cfg[324] = {0};
        uint32_t max_pools = 128u;
        memcpy(mbuf_cfg, &max_pools, 4);
        int rc1 = ioctl(hw->base_fd, AX513_BASE_MBUF_SET_CONF, mbuf_cfg);
        int rc2 = ioctl(hw->base_fd, AX513_BASE_MBUF_INIT, 0);
        cap_log("mbuf SetConf=%d Init=%d", rc1, rc2);
    }
    if (hw->sys_fd >= 0) {
        char sys_cfg[72] = {0};
        snprintf(sys_cfg, 64, "%s", AX513_MDK_VERSION);
        int rc = ioctl(hw->sys_fd, AX513_SYS_INIT, sys_cfg);
        cap_log("sys Init=%d", rc);
    }

    /* Fastboot sensor clock (/dev/pm), VI (/dev/vi), ISP (/dev/isp) */
    hw->pm_fd = open(AX513_DEV_PM, O_RDWR | O_CLOEXEC);
    if (hw->pm_fd >= 0) {
        uint32_t clk_cfg[76] = {0}; /* 304 bytes */
        if (ioctl(hw->pm_fd, AX513_PM_GET_CLK_CFG, clk_cfg) == 0) {
            clk_cfg[0] = 1u;
            clk_cfg[2] = sen_mclk;
            clk_cfg[4] = 1u;
            struct { uint32_t dev; uint32_t ptr; } setclk = { 1u, (uint32_t)(uintptr_t)clk_cfg };
            int rc = ioctl(hw->pm_fd, AX513_PM_SET_CLK_CFG, &setclk);
            cap_log("pm SetClk(mclk=%u) rc=%d", sen_mclk, rc);
        }
    }

    hw->vi_fd = open(AX513_DEV_VI, O_RDWR | O_CLOEXEC);
    if (hw->vi_fd >= 0) {
        (void)ioctl(hw->vi_fd, AX513_VI_SET_DEV, (void *)(uintptr_t)0u);
        uint32_t vi_wm[8] = {0}; /* 32B */
        uint32_t vi_mipi[18] = {0}; /* 72B */
        vi_mipi[0] = (bayer_b == 10u) ? 43u : 44u;
        vi_mipi[1] = (sen_lanes > 0u) ? (sen_lanes - 1u) : 1u;
        vi_mipi[2] = mipi_freq;
        vi_mipi[3] = sen_wdr ? 4u : 0u;
        uint32_t vi_dev[43] = {0}; /* 172B */
        vi_dev[0]  = 1u; /* MIPI */
        vi_dev[3]  = bayer_seq;
        vi_dev[7]  = sen_w;
        vi_dev[8]  = sen_h;
        vi_dev[9]  = sen_w;
        vi_dev[10] = sen_h;
        vi_dev[11] = sen_wdr ? 4u : 0u;
        int r1 = ioctl(hw->vi_fd, AX513_VI_SET_WORKMODE, vi_wm);
        int r2 = ioctl(hw->vi_fd, AX513_VI_SET_MIPI_ATTR, vi_mipi);
        int r3 = ioctl(hw->vi_fd, AX513_VI_SET_DEV_ATTR, vi_dev);
        int r4 = ioctl(hw->vi_fd, AX513_VI_ENABLE_DEV, 0);
        cap_log("vi wm=%d mipi=%d attr=%d en=%d", r1, r2, r3, r4);
    }

    hw->isp_fd = open(AX513_DEV_ISP, O_RDWR | O_CLOEXEC);
    if (hw->isp_fd >= 0) {
        (void)ioctl(hw->isp_fd, AX513_ISP_SET_DEV, (void *)(uintptr_t)0u);
        uint32_t isp_pub[6] = { 0u, 0u, sen_w, sen_h, sen_fps, 0u };
        int r1 = ioctl(hw->isp_fd, AX513_ISP_SET_PUBATTR, isp_pub);
        int r2 = ioctl(hw->isp_fd, AX513_ISP_INIT_DEV, (void *)(uintptr_t)0u);
        uint32_t fb_wdr = sen_wdr;
        int r3 = ioctl(hw->isp_fd, AX513_ISP_SET_FASTBOOT, &fb_wdr);
        uint32_t awes[6] = {
            (sen_wdr == 0u) ? 1u : 0u,
            (64u << 16) | 64u,
            0u, 0u,
            (sen_w / 64u) * 64u,
            (sen_h / 64u) * 64u
        };
        int r4 = ioctl(hw->isp_fd, AX513_ISP_SET_AWES_WIN, awes);
        cap_log("isp pub=%d init=%d fb=%d awes=%d", r1, r2, r3, r4);
    }

    uint32_t venc_fps = (sen_fps >= 15u && sen_fps <= 30u) ? sen_fps : 25u;
    hw->sen_fps = venc_fps;

    /* Configure VPS group 0 + channels 0 (HD), 1 (SD), 2 (JPEG), 4 (480x320 NV12 for NPU/QR) */
    int vps_grp_fd = open(AX513_DEV_VPS, O_RDWR | O_CLOEXEC);
    if (vps_grp_fd >= 0) {
        (void)ioctl(vps_grp_fd, AX513_VPS_SET_CHN, (void *)(uintptr_t)AX513_VPS_CHN_ID(0u, 0u));
        uint32_t ga[16] = {0}; /* 64B VPS_SET_GRP_ATTR */
        ga[0]  = sen_w;
        ga[1]  = sen_h;
        ga[2]  = venc_fps; /* out fps matches true sensor cadence to avoid VENC CBR overshoot */
        ga[10] = sen_fps;  /* in fps */
        int grc = ioctl(vps_grp_fd, AX513_VPS_SET_GRP_ATTR, ga);
        cap_log("vps grp0 SetGrpAttr(%ux%u @%ufps) rc=%d", sen_w, sen_h, venc_fps, grc);
        close(vps_grp_fd);
    }
    (void)ax_vps_setup_chn(0u, 0u, sen_w, sen_h, AX513_PT_H264, venc_fps, 0);
    (void)ax_vps_setup_chn(0u, 1u, 640u,  360u,  AX513_PT_H264, venc_fps, 0);
    (void)ax_vps_setup_chn(0u, 2u, 640u,  360u,  AX513_PT_JPEG, 5u,       0);
    (void)ax_vps_setup_chn(0u, 4u, 480u,  320u,  23u,           15u,      1);

    /* Bind VPS -> VENC and create channels 0 (HD 1024kbps CBR), 1 (SD 448kbps CBR), 2 (JPEG).
     * Passing true venc_fps prevents 2x CBR bitrate overshoot & oversized 120KB+ 1s IDRs over XR806 SPI Wi-Fi. */
    (void)ax_venc_create_and_open(hw, 0u, sen_w, sen_h, AX513_PT_H264, venc_fps, 1024u);
    (void)ax_venc_create_and_open(hw, 1u, 640u,  360u,  AX513_PT_H264, venc_fps, 448u);
    (void)ax_venc_create_and_open(hw, 2u, 640u,  360u,  AX513_PT_JPEG, 5u,       0u);

    /* Audio hardware init matching verified stock ciapp 16 kHz wideband sequence (0x1f7c0..0x1fa0a):
     *   1. GPIO17=1 (audio amp/mic bias), GPIO18=0 (PA muted until speech/chime)
     *   2. /dev/pm PM_SET_CLK_CFG(0x40) to enable audio + internal CODEC clocks
     *   3. AO/AI SetPubAttr (16 kHz, 32-bit slot, audio_mode=1 [internal CODEC], MCLK=12.288 MHz)
     *   4. ADEC/AENC CreateChn (640B / 20ms) + AUDIO_SET_WORKMODE(0)
     *   5. /dev/CODEC SetPubAttr (Intf=1, Role=1, Ratio=2 [768X = 12.288MHz/16kHz], 24-bit)
     *      + Gain (0 dB DAC, +18 dB ADC, +15 dB mic boost) + ADC HPF ON + DAC POP ON + DAC/ADC EN
     *   6. ADEC_START + AENC_START */
    (void)ax513_gpio_write_pin(&hw->gpio, AX513_GPIO_AUDIO_AMP, 1);
    hw->gpio.spk_muted = -1;
    ax513_set_spk_mute(&hw->gpio, 1); /* Keep speaker PA muted (GPIO18=0) until chime/talkback */

    int pm_fd = open(AX513_DEV_PM, O_RDWR | O_CLOEXEC);
    if (pm_fd >= 0) {
        uint32_t clk[76]; /* 304 bytes (0x130) PM_GET_CLK_CFG */
        memset(clk, 0, sizeof(clk));
        int gr = ioctl(pm_fd, AX513_PM_GET_CLK_CFG, clk);
        if (gr == 0) {
            clk[46] = 1u; /* +0xB8 (184): audio clock enable */
            clk[48] = 1u; /* +0xC0 (192): codec clock enable */
            struct { uint32_t mask; uint32_t ptr; } sc = { 0x40u, (uint32_t)(uintptr_t)clk };
            int sr = ioctl(pm_fd, AX513_PM_SET_CLK_CFG, &sc);
            cap_log("pm audio/codec clk get=%d set=%d", gr, sr);
        }
        close(pm_fd);
    }

    hw->ai_fd    = open(AX513_DEV_AI, O_RDWR | O_CLOEXEC);
    hw->ao_fd    = open(AX513_DEV_AO, O_RDWR | O_CLOEXEC);
    hw->aenc_fd  = open(AX513_DEV_AENC, O_RDWR | O_CLOEXEC);
    hw->adec_fd  = open(AX513_DEV_ADEC, O_RDWR | O_CLOEXEC);
    hw->codec_fd = open(AX513_DEV_CODEC, O_RDWR | O_CLOEXEC);

    if (hw->ai_fd >= 0) {
        (void)ioctl(hw->ai_fd, AX513_AUDIO_INIT, 0);
        ax513_audio_pubattr_t ao_attr = {
            .work_mode   = 0u,
            .sample_rate = AX513_AUDIO_HW_RATE,
            .sample_edge = 1u,
            .bit_width   = 32u,
            .lrck_choose = 0u,
            .bclk_choose = 0u,
            .mclk_hz     = 12288000u,
            .audio_mode  = 1u
        };
        ax513_audio_pubattr_t ai_attr = ao_attr;
        ai_attr.sample_edge = 0u;
        int r2 = (hw->ao_fd >= 0) ? ioctl(hw->ao_fd, AX513_AO_SET_PUBATTR, &ao_attr) : -1;
        int r1 = ioctl(hw->ai_fd, AX513_AI_SET_PUBATTR, &ai_attr);
        cap_log("audio AO=%d AI=%d (16kHz 32b mode=1)", r2, r1);
    }
    if (hw->aenc_fd >= 0) {
        uint32_t nodes = 12u;
        (void)ioctl(hw->aenc_fd, AX513_AENC_BIND_CHN, (void *)(uintptr_t)0u);
        (void)ioctl(hw->aenc_fd, AX513_AENC_SET_NODES, &nodes);
        ax513_audio_chnattr_t ca = {
            .pt_type = AX513_AUDIO_PT_LPCM,
            .packet_period = AX513_AUDIO_PERIOD_MS,
            .phys_addr = 0u,
            .pool_size = 0u
        };
        int r1 = ioctl(hw->aenc_fd, AX513_AENC_CREATE_CHN, &ca);
        if (r1 == 0 && ca.phys_addr != 0u && hw->mem_fd >= 0) {
            uint32_t msz = nodes * 4096u;
            hw->aenc_virt = (uint8_t *)ax_mmap_phys(hw->mem_fd, ca.phys_addr, msz,
                                                    PROT_READ, &hw->aenc_mmap, &hw->aenc_mmap_len);
            if (hw->aenc_virt) {
                hw->aenc_phys = ca.phys_addr;
                hw->aenc_size = msz;
            }
        }
        cap_log("aenc ch0 create=%d phys=0x%x mmap=%p", r1, ca.phys_addr, (void *)hw->aenc_virt);
    }
    if (hw->adec_fd >= 0) {
        uint32_t nodes = 12u;
        (void)ioctl(hw->adec_fd, AX513_ADEC_BIND_CHN, (void *)(uintptr_t)0u);
        (void)ioctl(hw->adec_fd, AX513_ADEC_SET_NODES, &nodes);
        ax513_audio_chnattr_t ca = {
            .pt_type = AX513_AUDIO_PT_LPCM,
            .packet_period = AX513_AUDIO_PERIOD_MS,
            .phys_addr = 0u,
            .pool_size = 0u
        };
        int r1 = ioctl(hw->adec_fd, AX513_ADEC_CREATE_CHN, &ca);
        if (r1 == 0 && ca.phys_addr != 0u && hw->mem_fd >= 0) {
            uint32_t msz = nodes * 4096u;
            hw->adec_virt = (uint8_t *)ax_mmap_phys(hw->mem_fd, ca.phys_addr, msz,
                                                    PROT_READ | PROT_WRITE, &hw->adec_mmap, &hw->adec_mmap_len);
            if (hw->adec_virt) {
                hw->adec_phys = ca.phys_addr;
                hw->adec_size = msz;
            }
        }
        cap_log("adec ch0 create=%d phys=0x%x mmap=%p", r1, ca.phys_addr, (void *)hw->adec_virt);
    }
    if (hw->ai_fd >= 0) {
        uint32_t wm = 0u;
        int r3 = ioctl(hw->ai_fd, AX513_AUDIO_SET_WORKMODE, &wm);
        cap_log("audio WorkMode=%d", r3);
    }
    usleep(5000);
    if (hw->codec_fd >= 0) {
        /* Exact stock ciapp 16 kHz wideband CODEC config (0x1f9a0..0x1f9ce):
         *   Intf=1 (I2S), Role=1 (Slave), Ratio=2 (768X -> 768*16000 = 12.288MHz), 24-bit */
        uint32_t cp[9] = {0};
        (void)ioctl(hw->codec_fd, AX513_CODEC_GET_PUBATTR, cp);
        cp[0] = 1u; /* Intf = 1 (I2S) */
        cp[1] = 1u; /* Role = 1 (Slave; matches AO I2S_MASTER) */
        cp[2] = 2u; /* AdcRatio = 2 (768X for 12.288MHz / 16kHz) */
        cp[3] = 2u; /* DacRatio = 2 (768X for 12.288MHz / 16kHz) */
        cp[5] = 1u; /* LeftSrc = 1 (P_Diff) */
        cp[6] = AX513_AUDIO_HW_RATE;
        cp[7] = AX513_AUDIO_HW_RATE;
        cp[8] = 24u;
        int pr = ioctl(hw->codec_fd, AX513_CODEC_SET_PUBATTR, cp);

        /* Live-calibrated Left-channel P_Diff mic gain (default 80% -> b=5/+15 dB, a=+14 dB, d=0 dB = +29 dB) */
        int g1 = ax_codec_apply_mic_gain(hw, hw->mic_gain_pct > 0 ? hw->mic_gain_pct : 80);

        /* Enable hardware ADC HPF (removes DC bias); keep DAC_EXT at clean hardware default */
        uint32_t aext[5] = {0};
        (void)ioctl(hw->codec_fd, AX513_CODEC_GET_ADC_EXT, aext);
        aext[3] = 1u; /* adc_hpf_en = 1 */
        int aer = ioctl(hw->codec_fd, AX513_CODEC_SET_ADC_EXT, aext);
        int der = 0;

        /* Match stock ciapp (0x1f9f2..0x1f9fa): enable Left (chn 1 = P_Diff mic + speaker DAC) ONLY,
         * and keep unconnected Right channel (chn 0 = Single_E) powered down for cleanest noise floor */
        uint32_t c0_off[2] = { 0u, 0u };
        uint32_t c1_on[2]  = { 1u, 1u };
        int a0 = ioctl(hw->codec_fd, AX513_CODEC_SET_ADC_EN, c0_off);
        int a1 = ioctl(hw->codec_fd, AX513_CODEC_SET_ADC_EN, c1_on);
        int d0 = ioctl(hw->codec_fd, AX513_CODEC_SET_DAC_EN, c0_off);
        int d1 = ioctl(hw->codec_fd, AX513_CODEC_SET_DAC_EN, c1_on);
        cap_log("codec pub=%d gain_L=%d aext=%d dext=%d adc=(%d,%d) dac=(%d,%d)",
                pr, g1, aer, der, a0, a1, d0, d1);
    }
    if (hw->adec_fd >= 0) {
        int rs = ioctl(hw->adec_fd, AX513_ADEC_START, 0);
        cap_log("adec ch0 start=%d", rs);
    }
    if (hw->aenc_fd >= 0) {
        int rs = ioctl(hw->aenc_fd, AX513_AENC_START, 0);
        cap_log("aenc ch0 start=%d", rs);
    }
    gc2083_ae_init(hw);
    return 0;
}

static int ax_venc_read_frame(struct ax_hw_ctx *hw, uint32_t chn, uint8_t *out, size_t out_cap,
                              uint32_t timeout_ms, uint32_t *out_len, int *out_idr,
                              uint32_t *out_seq, uint64_t *out_pts_us) {
    struct ax_venc_chn *vc = &hw->venc[chn];
    if (vc->fd < 0) return -1;

    ax513_venc_stream_t pkt;
    memset(&pkt, 0, sizeof(pkt));
    struct { uint32_t pkt_ptr; uint32_t timeout_ms; } req = {
        .pkt_ptr = (uint32_t)(uintptr_t)&pkt,
        .timeout_ms = timeout_ms
    };
    if (ioctl(vc->fd, AX513_VENC_GET_STREAM, &req) != 0) return -1;

    uint32_t npacks = pkt.u32PackNum;
    if (npacks > AX513_VENC_MAX_PACKS) npacks = AX513_VENC_MAX_PACKS;
    size_t total = 0;
    for (uint32_t i = 0; i < npacks; i++) {
        uint32_t plen = pkt.au32PackLen[i];
        if (plen == 0 || total + plen > out_cap) continue;
        const uint8_t *src = NULL;
        if (vc->buf_virt && pkt.au32PackPhys[i] >= vc->buf_phys &&
            (pkt.au32PackPhys[i] - vc->buf_phys) + plen <= vc->buf_size) {
            src = vc->buf_virt + (pkt.au32PackPhys[i] - vc->buf_phys);
        } else if (pkt.au32PackVirt[i] != 0) {
            src = (const uint8_t *)(uintptr_t)pkt.au32PackVirt[i];
        }
        if (src) {
            memcpy(out + total, src, plen);
            total += plen;
        }
    }
    (void)ioctl(vc->fd, AX513_VENC_REL_STREAM, &pkt);

    *out_len = (uint32_t)total;
    *out_idr = (pkt.u32FrameType == AX513_VENC_FTYPE_IDR) ? 1 : 0;
    *out_seq = pkt.u32Seq;
    *out_pts_us = pkt.u64Pts;
    return (total > 0) ? 0 : -1;
}

/* Send 16 kHz PCM16 frame(s) (640B / 320 samples per 20 ms node) to AX513CE ADEC */
static void ax_hw_play_pcm16_16k(struct ax_hw_ctx *hw, const int16_t *pcm, size_t nsamples) {
    if (hw->mock || hw->adec_fd < 0 || nsamples == 0) return;
    static int logged_once = 0;
    size_t off = 0;
    while (off < nsamples) {
        size_t chunk = nsamples - off;
        if (chunk > AX513_AUDIO_HW_SAMPLES) chunk = AX513_AUDIO_HW_SAMPLES;
        int16_t padded[AX513_AUDIO_HW_SAMPLES];
        const int16_t *src = pcm + off;
        if (chunk < AX513_AUDIO_HW_SAMPLES) {
            memcpy(padded, src, chunk * sizeof(int16_t));
            memset(padded + chunk, 0, (AX513_AUDIO_HW_SAMPLES - chunk) * sizeof(int16_t));
            src = padded;
        }
        uint8_t sbuf[48] = {0};
        uint32_t to = 100u;
        memcpy(sbuf + 40, &to, 4);
        int node = ioctl(hw->adec_fd, AX513_ADEC_REQ_BUF, sbuf);
        if (node < 0) break;

        uint32_t vaddr = 0, paddr = 0, req_len = 0;
        memcpy(&vaddr, sbuf + 8, 4);
        memcpy(&paddr, sbuf + 12, 4);
        memcpy(&req_len, sbuf + 16, 4);
        size_t bytes = (req_len >= 320u && req_len <= 1280u) ? req_len : (AX513_AUDIO_HW_SAMPLES * sizeof(int16_t));
        uint8_t *dst = NULL;
        if (hw->adec_virt && paddr >= hw->adec_phys &&
            (paddr - hw->adec_phys) + bytes <= hw->adec_size) {
            dst = hw->adec_virt + (paddr - hw->adec_phys);
        } else if (vaddr != 0) {
            dst = (uint8_t *)(uintptr_t)vaddr;
        }
        int sr = -99;
        if (dst) {
            size_t cp = AX513_AUDIO_HW_SAMPLES * sizeof(int16_t);
            if (cp > bytes) cp = bytes;
            memcpy(dst, src, cp);
            if (bytes > cp) memset(dst + cp, 0, bytes - cp);
            uint32_t blen = (uint32_t)bytes;
            uint32_t nidx = (uint32_t)node;
            memcpy(sbuf + 16, &blen, 4);
            memcpy(sbuf + 36, &nidx, 4);
            sr = ioctl(hw->adec_fd, AX513_ADEC_SEND_STREAM, sbuf);
        }
        if (!logged_once) {
            logged_once = 1;
            cap_log("adec first play: node=%d paddr=0x%x base=0x%x sz=%u req_len=%u dst=%p bytes=%u send=%d",
                    node, paddr, hw->adec_phys, hw->adec_size, req_len, (void *)dst, (unsigned)bytes, sr);
        }
        off += chunk;
    }
}

/* Non-blocking 16 kHz harmonic 2-tone brass doorbell chime generator (E5 659 Hz -> C5 523 Hz).
 * Generates one 20 ms frame per tick inside audio_io_thread so live mic streaming never stalls. */
struct chime_gen {
    int     active;
    int     blk;       /* 0..1 lead-in, 2..15 ding (14 blks), 16..33 dong (18 blks), 34..39 tail silence, 40..48 PA hold */
    int64_t next_ms;
};

static void chime_start(struct chime_gen *cg, struct ax_hw_ctx *hw, int64_t now) {
    ax513_set_spk_mute(&hw->gpio, 0);
    if (hw->mock) {
        cap_log("MOCK speaker: ding-dong played");
        ax513_set_spk_mute(&hw->gpio, 1);
        cg->active = 0;
        return;
    }
    cg->active = 1;
    cg->blk = 0;
    cg->next_ms = now;
}

static int chime_tick(struct chime_gen *cg, struct ax_hw_ctx *hw, int64_t now) {
    if (!cg->active || now < cg->next_ms) return 0;
    cg->next_ms = now + 18;
    int16_t pcm[AX513_AUDIO_HW_SAMPLES];
    if (cg->blk < 2) {
        memset(pcm, 0, sizeof(pcm));
        ax_hw_play_pcm16_16k(hw, pcm, AX513_AUDIO_HW_SAMPLES);
    } else if (cg->blk < 34) {
        int note = (cg->blk < 16) ? 0 : 1;
        int nblk = (note == 0) ? (cg->blk - 2) : (cg->blk - 16);
        double freq = (note == 0) ? 659.25 : 523.25;
        for (size_t i = 0; i < AX513_AUDIO_HW_SAMPLES; i++) {
            size_t si = (size_t)nblk * AX513_AUDIO_HW_SAMPLES + i;
            double t = (double)si / (double)AX513_AUDIO_HW_RATE;
            double atk = (si < 240u) ? 0.5 * (1.0 - cos(3.1415926535 * (double)si / 240.0)) : 1.0;
            double dec = exp(-t * 5.2);
            double w = 2.0 * 3.1415926535 * freq * t;
            double sig = 0.78 * sin(w) + 0.16 * sin(2.0 * w) + 0.06 * sin(3.0 * w);
            pcm[i] = (int16_t)(19000.0 * atk * dec * sig);
        }
        ax_hw_play_pcm16_16k(hw, pcm, AX513_AUDIO_HW_SAMPLES);
    } else if (cg->blk < 40) {
        memset(pcm, 0, sizeof(pcm));
        ax_hw_play_pcm16_16k(hw, pcm, AX513_AUDIO_HW_SAMPLES);
    } else if (cg->blk >= 49) {
        cg->active = 0;
        ax513_set_spk_mute(&hw->gpio, 1);
        return 1; /* chime finished */
    }
    cg->blk++;
    return 0;
}

#define AX513_TALK_F_16K 0x04u

/* ------------------------------------------------------------------ Shared Capture State */
struct capture_app {
    struct ax_hw_ctx hw;
    struct vf_ring_w r_main;
    struct vf_ring_w r_view;
    struct vf_ring_w r_snap;
    struct vf_ring_w r_mic;
    struct vf_ring_desc d_main;
    struct vf_ring_desc d_view;
    struct vf_ring_desc d_snap;
    struct vf_ring_desc d_mic;
    const char *conf_path;
    const char *status_json;
    const char *snap_file;
    const char *ctl_sock_path;
    int talk_fd;
    int ctl_fd;
    int wdt_fd;
    int wdt_armed;
    uint32_t wdt_timeout_s;
    uint32_t wdt_feeds;
    int oneshot_ms;
    uint32_t main_frames;
    uint32_t view_frames;
    uint32_t snap_frames;
    _Atomic uint32_t mic_frames;
    _Atomic uint32_t talk_pkts;
    _Atomic uint32_t chimes_played;
    _Atomic int      mic_dbfs10;
    int64_t  last_talk_ms;
    int      want_snap;
    int      want_idr;
    _Atomic int want_chime;
    _Atomic int audio_stop;
    /* Split Night Vision & Auto Day/Night state */
    int      nv_auto;            /* 1 = Auto Day/Night, 0 = Manual split controls */
    int      scene_luma;         /* 0..255 current mean scene luminance */
    int      mock_luma_override; /* >=0 overrides scene_luma in mock/test mode */
    int      dn_night_thresh;    /* default 45: Day -> Night when luma < thresh */
    int      dn_day_thresh;      /* default 70: Night -> Day ambient threshold */
    int      dn_ir_bright_thresh;/* default 135: trigger dark-check probe while IR LED ON */
    int      dn_debounce;        /* consecutive samples required (5 live / 3 mock) */
    int      dn_dark_cnt;
    int      dn_bright_cnt;
    int      dn_probe_active;
    int      dn_probe_snapped;
    uint32_t dn_probe_snap_seq;
    int64_t  dn_probe_start_ms;
    int64_t  dn_last_probe_ms;
    int64_t  dn_last_tick_ms;
    int64_t  last_status_ms;
    /* Audio DSP states (owned exclusively by audio_io_thread) */
    int16_t  up_hist[3];     /* Catmull-Rom 8k -> 16k upsampler history */
    int      talk_fade_rem;  /* Soft 12ms fade-in sample countdown (192 samples @ 16kHz) */
    float    mic_hpf_x1;     /* 2-pole cascaded 185 Hz voice HPF (stage 1) */
    float    mic_hpf_y1;
    float    mic_hpf2_x1;    /* 2-pole cascaded 185 Hz voice HPF (stage 2: crushes 60 Hz mains hum) */
    float    mic_hpf2_y1;
    uint64_t audio_pts;
};

/* ------------------------------------------------------------------ Fast Baseline JPEG Y-DC Luma Estimator */
struct jpg_huff {
    int      valid;
    int32_t  maxcode[17];
    int32_t  valoffset[17];
    uint8_t  syms[256];
};

struct jpg_bits {
    const uint8_t *p;
    const uint8_t *end;
    uint32_t       buf;
    int            cnt;
    int            eof;
};

static int jpg_next_bit(struct jpg_bits *b) {
    if (b->cnt == 0) {
        if (b->p >= b->end) { b->eof = 1; return 0; }
        uint8_t c = *b->p++;
        if (c == 0xFFu) {
            if (b->p >= b->end) { b->eof = 1; return 0; }
            uint8_t c2 = *b->p++;
            if (c2 != 0x00u) { b->eof = 1; return 0; }
        }
        b->buf = c;
        b->cnt = 8;
    }
    b->cnt--;
    return (int)((b->buf >> b->cnt) & 1u);
}

static int jpg_read_bits(struct jpg_bits *b, int n) {
    int v = 0;
    for (int i = 0; i < n; i++) v = (v << 1) | jpg_next_bit(b);
    return v;
}

static int jpg_huff_decode(struct jpg_bits *b, const struct jpg_huff *h) {
    int code = 0;
    for (int len = 1; len <= 16; len++) {
        code = (code << 1) | jpg_next_bit(b);
        if (b->eof) return -1;
        if (code <= h->maxcode[len]) {
            int idx = code - h->valoffset[len];
            if (idx < 0 || idx >= 256) return -1;
            return (int)h->syms[idx];
        }
    }
    return -1;
}

static int jpg_extend(int v, int bits) {
    if (bits <= 0) return 0;
    int vt = 1 << (bits - 1);
    return (v < vt) ? (v - ((1 << bits) - 1)) : v;
}

static int jpg_skip_block(struct jpg_bits *b, const struct jpg_huff *dc, const struct jpg_huff *ac, int *pred) {
    int s = jpg_huff_decode(b, dc);
    if (s < 0 || s > 11) return -1;
    int diff = s ? jpg_extend(jpg_read_bits(b, s), s) : 0;
    if (b->eof) return -1;
    *pred += diff;
    int k = 1;
    while (k < 64) {
        int rs = jpg_huff_decode(b, ac);
        if (rs < 0) return -1;
        int r = rs >> 4;
        int sz = rs & 0x0F;
        if (sz == 0) {
            if (r == 0) break;      /* EOB */
            if (r == 15) { k += 16; continue; } /* ZRL */
            break;
        }
        k += r;
        if (k >= 64) break;
        (void)jpg_read_bits(b, sz);
        if (b->eof) return -1;
        k++;
    }
    return 0;
}

/* Estimate average luminance (0..255) directly from baseline JPEG Y DC coefficients; -1 if unavailable */
static int estimate_jpeg_luma(const uint8_t *jpg, size_t len) {
    if (!jpg || len < 64 || jpg[0] != 0xFFu || jpg[1] != 0xD8u) return -1;
    int q0 = 16;
    int h0 = 1, v0 = 1, ncomp = 0;
    struct jpg_huff huff[4];
    memset(huff, 0, sizeof(huff));

    size_t i = 2;
    size_t sos_data = 0;
    while (i + 4 <= len) {
        if (jpg[i] != 0xFFu) { i++; continue; }
        while (i < len && jpg[i] == 0xFFu) i++;
        if (i >= len) break;
        uint8_t m = jpg[i++];
        if (m == 0xD9u) break;
        if (m == 0x01u || (m >= 0xD0u && m <= 0xD7u)) continue;
        if (i + 2 > len) break;
        uint16_t seg_len = (uint16_t)(((uint16_t)jpg[i] << 8) | jpg[i + 1]);
        if (seg_len < 2u || i + seg_len > len) break;
        const uint8_t *seg = jpg + i + 2;
        size_t slen = seg_len - 2u;

        if (m == 0xDBu) { /* DQT */
            size_t p = 0;
            while (p + 65 <= slen) {
                uint8_t pq_tq = seg[p++];
                int prec = pq_tq >> 4;
                int tid = pq_tq & 0x0F;
                if (prec == 0) {
                    if (tid == 0) q0 = seg[p];
                    p += 64;
                } else {
                    if (p + 128 > slen) break;
                    if (tid == 0) q0 = (seg[p] << 8) | seg[p + 1];
                    p += 128;
                }
            }
        } else if (m == 0xC0u && slen >= 9) { /* SOF0 baseline */
            ncomp = seg[5];
            if (ncomp >= 1 && slen >= (size_t)(6 + ncomp * 3)) {
                h0 = seg[7] >> 4;
                v0 = seg[7] & 0x0F;
                if (h0 < 1 || h0 > 2) h0 = 1;
                if (v0 < 1 || v0 > 2) v0 = 1;
            }
        } else if (m == 0xC4u) { /* DHT */
            size_t p = 0;
            while (p + 17 <= slen) {
                uint8_t tc_th = seg[p++];
                int tc = tc_th >> 4;
                int th = tc_th & 0x0F;
                const uint8_t *counts = seg + p;
                p += 16;
                int total = 0;
                for (int b = 0; b < 16; b++) total += counts[b];
                if (total > 256 || p + (size_t)total > slen) break;
                if (tc <= 1 && th <= 1) {
                    struct jpg_huff *h = &huff[(tc << 1) | th];
                    int code = 0, si = 0;
                    for (int l = 1; l <= 16; l++) {
                        if (counts[l - 1] == 0) {
                            h->maxcode[l] = -1;
                        } else {
                            h->valoffset[l] = code - si;
                            si += counts[l - 1];
                            code += counts[l - 1];
                            h->maxcode[l] = code - 1;
                        }
                        code <<= 1;
                    }
                    memcpy(h->syms, seg + p, (size_t)total);
                    h->valid = 1;
                }
                p += (size_t)total;
            }
        } else if (m == 0xDAu) { /* SOS */
            sos_data = i + seg_len;
            break;
        }
        i += seg_len;
    }

    if (sos_data == 0 || sos_data >= len || !huff[0].valid || !huff[2].valid) return -1;
    const struct jpg_huff *dc1 = huff[1].valid ? &huff[1] : &huff[0];
    const struct jpg_huff *ac1 = huff[3].valid ? &huff[3] : &huff[2];

    struct jpg_bits bs = { .p = jpg + sos_data, .end = jpg + len, .buf = 0, .cnt = 0, .eof = 0 };
    int pred_y = 0, pred_cb = 0, pred_cr = 0;
    int64_t luma_sum = 0;
    int y_cnt = 0;
    int y_per_mcu = h0 * v0;
    for (int mcu = 0; mcu < 900 && !bs.eof; mcu++) {
        for (int yb = 0; yb < y_per_mcu; yb++) {
            if (jpg_skip_block(&bs, &huff[0], &huff[2], &pred_y) != 0) { bs.eof = 1; break; }
            int yv = 128 + ((pred_y * q0) / 8);
            if (yv < 0) yv = 0;
            if (yv > 255) yv = 255;
            luma_sum += yv;
            y_cnt++;
        }
        if (bs.eof) break;
        if (ncomp >= 3) {
            if (jpg_skip_block(&bs, dc1, ac1, &pred_cb) != 0) break;
            if (jpg_skip_block(&bs, dc1, ac1, &pred_cr) != 0) break;
        }
    }
    return (y_cnt >= 8) ? (int)(luma_sum / y_cnt) : -1;
}

static void apply_ircut_and_isp(struct capture_app *app, int ircut_on) {
    ircut_on = ircut_on ? 1 : 0;
    int was_night = (app->hw.gpio.ircut_on == 0);
    ax513_set_ircut(&app->hw.gpio, ircut_on);
    ax513_isp_set_bw(&app->hw, ircut_on == 0 ? 1 : 0);
    /* When switching Night -> Day with high night gain, reset AE to clean 1.0x mid-day shutter so
     * Day mode doesn't flash white or falsely bounce back into Night mode. */
    if (was_night && ircut_on && app->hw.ae_ready && !app->hw.mock && app->hw.ae_gain_idx > 0) {
        (void)gc2083_apply_exp(&app->hw, 320u, 0);
        app->hw.ae_settled = 0;
    }
}

static void write_capture_status(const struct capture_app *app) {
    if (!app->status_json || !*app->status_json) return;
    int is_night = (!app->hw.gpio.ircut_on && app->hw.gpio.irled_on) ? 1 : 0;
    const char *nvm = app->nv_auto ? "auto" : "manual";
    int db10 = atomic_load(&app->mic_dbfs10);
    char buf[768];
    int n = snprintf(buf, sizeof(buf),
        "{\"mock\":%d,\"mode\":\"%s\",\"night_vision_mode\":\"%s\","
        "\"ir_cut\":%d,\"ir_led\":%d,\"is_night\":%d,\"night\":%d,\"night_mode\":%d,"
        "\"irled\":%d,\"isp_bw\":%d,\"scene_luma\":%d,\"audio_hw_rate\":%u,"
        "\"mic_gain\":%d,\"mic_rms_db\":%.1f,"
        "\"ae_ready\":%d,\"ae_shutter\":%u,\"ae_gain_idx\":%d,"
        "\"watchdog_armed\":%d,\"watchdog_timeout_s\":%u,\"watchdog_feeds\":%u,"
        "\"main_frames\":%u,\"view_frames\":%u,\"snap_frames\":%u,"
        "\"mic_frames\":%u,\"talk_pkts\":%u,\"chimes\":%u,\"gpio_writes\":%u,\"last_ircut_pin\":%u}\n",
        app->hw.mock, nvm, nvm,
        app->hw.gpio.ircut_on ? 1 : 0,
        app->hw.gpio.irled_on ? 1 : 0,
        is_night, is_night, is_night,
        app->hw.gpio.irled_on ? 1 : 0,
        app->hw.isp_bw ? 1 : 0,
        app->scene_luma,
        (unsigned)AX513_AUDIO_HW_RATE,
        app->hw.mic_gain_pct,
        -(double)db10 / 10.0,
        app->hw.ae_ready,
        app->hw.ae_shutter,
        app->hw.ae_gain_idx,
        app->wdt_armed ? 1 : 0,
        app->wdt_timeout_s,
        app->wdt_feeds,
        app->main_frames, app->view_frames, app->snap_frames,
        (unsigned)atomic_load(&app->mic_frames),
        (unsigned)atomic_load(&app->talk_pkts),
        (unsigned)atomic_load(&app->chimes_played),
        (unsigned)atomic_load(&app->hw.gpio.write_count),
        (unsigned)app->hw.gpio.last_ircut_pin);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)ax513_write_file_atomic(app->status_json, buf, (size_t)n, 0644);
    }
}

static void capture_load_cfg(struct capture_app *app) {
    if (!app->conf_path || !*app->conf_path) return;
    char v[64];
    int has_mode = ax513_conf_get(app->conf_path, "night_vision_mode", v, sizeof(v));
    if (has_mode && !strcmp(v, "auto")) {
        app->nv_auto = 1;
    } else if (has_mode && !strcmp(v, "manual")) {
        app->nv_auto = 0;
    } else if (ax513_conf_get(app->conf_path, "night_mode", v, sizeof(v))) {
        /* Backward compat with legacy single night_mode=0|1 */
        int nm = atoi(v) ? 1 : 0;
        app->nv_auto = 0;
        apply_ircut_and_isp(app, nm ? 0 : 1);
        ax513_set_irled(&app->hw.gpio, nm ? 1 : 0);
    }
    if (!app->nv_auto) {
        if (ax513_conf_get(app->conf_path, "ir_cut", v, sizeof(v))) {
            apply_ircut_and_isp(app, atoi(v) ? 1 : 0);
        }
        if (ax513_conf_get(app->conf_path, "ir_led", v, sizeof(v))) {
            ax513_set_irled(&app->hw.gpio, atoi(v) ? 1 : 0);
        }
    }
    if (ax513_conf_get(app->conf_path, "dn_night_thresh", v, sizeof(v))) {
        int t = atoi(v);
        if (t >= 10 && t <= 120) app->dn_night_thresh = t;
    }
    if (ax513_conf_get(app->conf_path, "dn_day_thresh", v, sizeof(v))) {
        int t = atoi(v);
        if (t >= 30 && t <= 200) app->dn_day_thresh = t;
    }
    if (ax513_conf_get(app->conf_path, "mic_gain", v, sizeof(v))) {
        int mg = atoi(v);
        if (mg < 0) mg = 0;
        if (mg > 100) mg = 100;
        (void)ax_codec_apply_mic_gain(&app->hw, mg);
    }
    app->dn_dark_cnt = 0;
    app->dn_bright_cnt = 0;
    app->dn_probe_active = 0;
    cap_log("config loaded: nv_mode=%s ir_cut=%d ir_led=%d (night_thr=%d day_thr=%d)",
            app->nv_auto ? "auto" : "manual", app->hw.gpio.ircut_on, app->hw.gpio.irled_on,
            app->dn_night_thresh, app->dn_day_thresh);
}

/* Auto Day/Night state machine with anti-IR-reflection hysteresis & exposure-normalized dark-check probe */
static void auto_dn_tick(struct capture_app *app, int64_t now) {
    if (!app->nv_auto) {
        app->dn_probe_active = 0;
        app->dn_probe_snapped = 0;
        app->dn_dark_cnt = 0;
        app->dn_bright_cnt = 0;
        return;
    }

    int luma = (app->mock_luma_override >= 0) ? app->mock_luma_override : app->scene_luma;
    int is_night = (app->hw.gpio.ircut_on == 0);

    /* Fast sub-second dark-check probe state machine (not gated by 1 s main tick) */
    if (app->dn_probe_active) {
        int64_t settle_ms = app->hw.mock ? 20 : 250;
        int64_t max_wait  = app->hw.mock ? 45 : 850;
        int64_t dt = now - app->dn_probe_start_ms;
        if (!app->dn_probe_snapped && dt >= settle_ms) {
            app->dn_probe_snapped = 1;
            app->dn_probe_snap_seq = app->snap_frames;
            app->want_snap = 1;
            return;
        }
        int got_fresh = (app->dn_probe_snapped && app->snap_frames > app->dn_probe_snap_seq);
        if (got_fresh || dt >= max_wait) {
            app->dn_probe_active = 0;
            app->dn_probe_snapped = 0;
            app->dn_last_probe_ms = now;
            int eff_l = (luma < 2) ? 2 : luma;
            double est_ev = 99999.0;
            if (app->hw.ae_ready && app->mock_luma_override < 0) {
                int gi = app->hw.ae_gain_idx;
                if (gi < 0) gi = 0;
                if (gi > 16) gi = 16;
                est_ev = ((double)app->hw.ae_shutter * (double)GC2083_GAIN_TBL[gi].gain_x * 108.0) / (double)eff_l;
            }
            int ambient_bright = (luma >= app->dn_day_thresh) ||
                                 (app->hw.ae_ready && app->mock_luma_override < 0 && luma >= 12 && est_ev <= 2400.0);
            if (ambient_bright) {
                cap_log("Auto Day/Night: dark-check probe ambient luma=%d est_ev=%.0f -> DAY (IR-Cut ON, IR LED OFF, COLOR)",
                        luma, est_ev);
                apply_ircut_and_isp(app, 1);
                ax513_set_irled(&app->hw.gpio, 0);
                app->dn_bright_cnt = 0;
                app->dn_dark_cnt = 0;
                write_capture_status(app);
            } else {
                cap_log("Auto Day/Night: dark-check probe ambient luma=%d est_ev=%.0f -> staying NIGHT (restoring IR LED)",
                        luma, est_ev);
                ax513_set_irled(&app->hw.gpio, 1);
                app->dn_bright_cnt = 0;
            }
        }
        return;
    }

    int64_t interval_ms = app->hw.mock ? 50 : 1000;
    if (now - app->dn_last_tick_ms < interval_ms) return;
    app->dn_last_tick_ms = now;

    if (!is_night) {
        /* Currently Normal/Day (IR-Cut ON, IR LED OFF).
         * With closed-loop GC2083 AE active, only treat maxed exposure + high gain (>=4x) as dark
         * when luma is NOT bright (<= 125) so Night->Day transitions never falsely bounce back. */
        int ae_very_dark = (app->hw.ae_ready && app->mock_luma_override < 0 &&
                            app->hw.ae_shutter >= 1150u && app->hw.ae_gain_idx >= 8 && luma <= 125);
        if (luma < app->dn_night_thresh || ae_very_dark) {
            app->dn_dark_cnt++;
            if (app->dn_dark_cnt >= app->dn_debounce) {
                cap_log("Auto Day/Night: luma=%d (<%d) ae=(sh=%u g=%d) -> NIGHT (IR-Cut OFF, IR LED ON)",
                        luma, app->dn_night_thresh, app->hw.ae_shutter, app->hw.ae_gain_idx);
                apply_ircut_and_isp(app, 0);
                ax513_set_irled(&app->hw.gpio, 1);
                app->dn_dark_cnt = 0;
                app->dn_bright_cnt = 0;
                app->dn_last_probe_ms = now;
                write_capture_status(app);
            }
        } else {
            app->dn_dark_cnt = 0;
        }
    } else {
        /* Currently Night Vision (IR-Cut OFF) */
        if (app->hw.gpio.irled_on == 0) {
            /* IR LED already off: direct ambient threshold */
            int ae_bright = (app->hw.ae_ready && app->mock_luma_override < 0 &&
                             app->hw.ae_shutter <= 900u && app->hw.ae_gain_idx == 0 && luma >= 85);
            if (luma >= app->dn_day_thresh || ae_bright) {
                app->dn_bright_cnt++;
                if (app->dn_bright_cnt >= app->dn_debounce) {
                    cap_log("Auto Day/Night: luma=%d (>=%d) ae=(sh=%u g=%d) -> DAY (IR-Cut ON, IR LED OFF, COLOR)",
                            luma, app->dn_day_thresh, app->hw.ae_shutter, app->hw.ae_gain_idx);
                    apply_ircut_and_isp(app, 1);
                    app->dn_bright_cnt = 0;
                    write_capture_status(app);
                }
            } else {
                app->dn_bright_cnt = 0;
            }
        } else {
            /* IR LED ON: probe ambient light after short 8 s cooldown whenever bright or low AE shutter */
            int64_t cooldown_ms = app->hw.mock ? 150 : 8000;
            int ae_ir_bright = (app->hw.ae_ready && app->mock_luma_override < 0 &&
                                app->hw.ae_shutter <= 900u && app->hw.ae_gain_idx == 0);
            if (luma >= app->dn_ir_bright_thresh || ae_ir_bright) {
                app->dn_bright_cnt++;
                if (app->dn_bright_cnt >= app->dn_debounce &&
                    (app->dn_last_probe_ms == 0 || now - app->dn_last_probe_ms >= cooldown_ms)) {
                    app->dn_probe_active = 1;
                    app->dn_probe_snapped = 0;
                    app->dn_probe_start_ms = now;
                    ax513_set_irled(&app->hw.gpio, 0);
                }
            } else {
                app->dn_bright_cnt = 0;
            }
        }
    }
}

static int bind_unix_dgram(const char *path) {
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path) >= (int)sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0600);
    return fd;
}

static void publish_snapshot(struct capture_app *app, const uint8_t *jpg, uint32_t len) {
    if (!jpg || len < 4) return;
    if (app->mock_luma_override < 0) {
        int est = estimate_jpeg_luma(jpg, len);
        if (est >= 0) {
            app->scene_luma = est;
            if (!app->dn_probe_active) gc2083_ae_step(&app->hw, est);
        }
    }
    struct vf_frame f;
    memset(&f, 0, sizeof(f));
    f.flags = VF_FF_KEY | (app->hw.gpio.ircut_on == 0 ? VF_FF_NIGHT : 0u);
    f.len = len;
    f.src_seq = ++app->snap_frames;
    f.mono_us = vf_mono_us();
    f.pts = (f.mono_us * 9ULL) / 100ULL;
    (void)vf_ring_put(&app->r_snap, jpg, len, &f);
    if (app->snap_file && *app->snap_file) {
        (void)ax513_write_file_atomic(app->snap_file, jpg, len, 0644);
    }
}

static void handle_ctl_dgram(struct capture_app *app) {
    char cmd[256];
    struct sockaddr_un peer;
    socklen_t plen = sizeof(peer);
    ssize_t n = recvfrom(app->ctl_fd, cmd, sizeof(cmd) - 1, 0, (struct sockaddr *)&peer, &plen);
    if (n <= 0) return;
    cmd[n] = '\0';
    while (n > 0 && (cmd[n-1] == '\n' || cmd[n-1] == '\r')) cmd[--n] = '\0';

    char resp[640] = "OK\n";
    if (!strncmp(cmd, "nvmode ", 7)) {
        if (!strcmp(cmd + 7, "auto")) {
            app->nv_auto = 1;
            app->dn_dark_cnt = 0;
            app->dn_bright_cnt = 0;
            app->dn_probe_active = 0;
            app->dn_probe_snapped = 0;
            app->dn_last_probe_ms = 0;
        } else {
            app->nv_auto = 0;
            app->dn_probe_active = 0;
        }
        write_capture_status(app);
    } else if (!strncmp(cmd, "night ", 6)) {
        /* Preset: night 1 = Night Vision (IR-Cut OFF + IR LED ON); night 0 = Normal (IR-Cut ON + IR LED OFF) */
        int v = atoi(cmd + 6) ? 1 : 0;
        app->nv_auto = 0;
        app->dn_probe_active = 0;
        apply_ircut_and_isp(app, v ? 0 : 1);
        ax513_set_irled(&app->hw.gpio, v ? 1 : 0);
        write_capture_status(app);
    } else if (!strncmp(cmd, "irled ", 6)) {
        app->nv_auto = 0;
        app->dn_probe_active = 0;
        ax513_set_irled(&app->hw.gpio, atoi(cmd + 6) ? 1 : 0);
        write_capture_status(app);
    } else if (!strncmp(cmd, "ircut ", 6)) {
        /* 1 = IR-Cut ON (Day filter IN), 0 = IR-Cut OFF (Night filter OUT) */
        app->nv_auto = 0;
        app->dn_probe_active = 0;
        apply_ircut_and_isp(app, atoi(cmd + 6) ? 1 : 0);
        write_capture_status(app);
    } else if (!strncmp(cmd, "luma ", 5)) {
        int lv = atoi(cmd + 5);
        if (lv < 0) {
            app->mock_luma_override = -1;
        } else {
            if (lv > 255) lv = 255;
            app->mock_luma_override = lv;
            app->scene_luma = lv;
        }
        write_capture_status(app);
    } else if (!strncmp(cmd, "micgain ", 8)) {
        int mg = atoi(cmd + 8);
        if (mg < 0) mg = 0;
        if (mg > 100) mg = 100;
        (void)ax_codec_apply_mic_gain(&app->hw, mg);
        write_capture_status(app);
    } else if (!strcmp(cmd, "snap")) {
        app->want_snap = 1;
    } else if (!strcmp(cmd, "idr")) {
        app->want_idr = 1;
        if (!app->hw.mock && app->hw.venc[0].fd >= 0) {
            uint32_t one = 1;
            (void)ioctl(app->hw.venc[0].fd, AX513_VENC_REQ_IDR, &one);
            if (app->hw.venc[1].fd >= 0) (void)ioctl(app->hw.venc[1].fd, AX513_VENC_REQ_IDR, &one);
        }
    } else if (!strcmp(cmd, "chime")) {
        atomic_store(&app->want_chime, 1);
    } else if (!strcmp(cmd, "status")) {
        int is_night = (!app->hw.gpio.ircut_on && app->hw.gpio.irled_on) ? 1 : 0;
        const char *nvm = app->nv_auto ? "auto" : "manual";
        snprintf(resp, sizeof(resp),
                 "{\"mock\":%d,\"mode\":\"%s\",\"night_vision_mode\":\"%s\","
                 "\"ir_cut\":%d,\"ir_led\":%d,\"is_night\":%d,\"night\":%d,\"night_mode\":%d,"
                 "\"irled\":%d,\"isp_bw\":%d,\"scene_luma\":%d,\"last_ircut_pin\":%u,"
                 "\"mic_gain\":%d,\"watchdog_armed\":%d,\"watchdog_timeout_s\":%u,\"watchdog_feeds\":%u,"
                 "\"main_frames\":%u,\"view_frames\":%u,\"snap_frames\":%u,"
                 "\"mic_frames\":%u,\"talk_pkts\":%u,\"chimes\":%u,\"gpio_writes\":%u}\n",
                 app->hw.mock, nvm, nvm,
                 app->hw.gpio.ircut_on ? 1 : 0, app->hw.gpio.irled_on ? 1 : 0,
                 is_night, is_night, is_night, app->hw.gpio.irled_on ? 1 : 0,
                 app->hw.isp_bw ? 1 : 0, app->scene_luma,
                 (unsigned)app->hw.gpio.last_ircut_pin,
                 app->hw.mic_gain_pct, app->wdt_armed ? 1 : 0, app->wdt_timeout_s, app->wdt_feeds,
                 app->main_frames, app->view_frames, app->snap_frames,
                 (unsigned)atomic_load(&app->mic_frames), (unsigned)atomic_load(&app->talk_pkts),
                 (unsigned)atomic_load(&app->chimes_played),
                 (unsigned)atomic_load(&app->hw.gpio.write_count));
    } else {
        snprintf(resp, sizeof(resp), "ERR unknown\n");
    }

    if (plen > sizeof(peer.sun_family) && peer.sun_path[0]) {
        (void)sendto(app->ctl_fd, resp, strlen(resp), MSG_DONTWAIT, (struct sockaddr *)&peer, plen);
    }
}

static inline int16_t clamp_s16(int32_t v) {
    if (v > 32767) return 32767;
    if (v < -32768) return -32768;
    return (int16_t)v;
}

/* Smooth 4-tap Catmull-Rom cubic 2x upsampler (8 kHz -> 16 kHz) to eliminate metallic aliasing */
static size_t upsample_8k_to_16k(struct capture_app *app, const int16_t *in, size_t n_in, int16_t *out, size_t out_cap) {
    size_t n_out = 0;
    int16_t xm1 = app->up_hist[0];
    int16_t x0  = app->up_hist[1];
    int16_t x1  = app->up_hist[2];
    for (size_t i = 0; i < n_in && n_out + 2 <= out_cap; i++) {
        int16_t x2 = in[i];
        /* Output original sample x0, then cubic midpoint between x0 and x1: (-xm1 + 9*x0 + 9*x1 - x2) / 16 */
        int32_t mid = (-(int32_t)xm1 + 9 * (int32_t)x0 + 9 * (int32_t)x1 - (int32_t)x2 + 8) >> 4;
        out[n_out++] = x0;
        out[n_out++] = clamp_s16(mid);
        xm1 = x0;
        x0 = x1;
        x1 = x2;
    }
    app->up_hist[0] = xm1;
    app->up_hist[1] = x0;
    app->up_hist[2] = x1;
    return n_out;
}

static int handle_talk_dgram(struct capture_app *app) {
    uint8_t buf[sizeof(struct vf_talk_hdr) + VF_TALK_MAX_PAYLOAD];
    ssize_t n = recv(app->talk_fd, buf, sizeof(buf), 0);
    if (n <= 0) return 0;
    struct vf_talk_hdr hdr;
    const uint8_t *pay = NULL;
    int plen = vf_talk_parse(buf, (size_t)n, &hdr, &pay);
    if (plen < 0) return 1;

    atomic_fetch_add(&app->talk_pkts, 1u);
    int64_t now = ax513_mono_ms();
    app->last_talk_ms = now;
    if (hdr.flags & VF_TALK_F_END) {
        /* Drain 40 ms silence + keep PA unmuted 350 ms so 12-node ADEC FIFO finishes cleanly */
        if (app->hw.mock) {
            ax513_set_spk_mute(&app->hw.gpio, 1);
        } else {
            int16_t sil[AX513_AUDIO_HW_SAMPLES] = {0};
            ax_hw_play_pcm16_16k(&app->hw, sil, AX513_AUDIO_HW_SAMPLES);
            ax_hw_play_pcm16_16k(&app->hw, sil, AX513_AUDIO_HW_SAMPLES);
            app->last_talk_ms = now - (VF_TALK_IDLE_MS - 350);
        }
        return 1;
    }
    if (plen == 0) return 1;

    int waking = (app->hw.gpio.spk_muted != 0) || (hdr.flags & VF_TALK_F_START);
    if (waking) {
        ax513_set_spk_mute(&app->hw.gpio, 0);
        memset(app->up_hist, 0, sizeof(app->up_hist));
        app->talk_fade_rem = 192; /* 12 ms soft ramp-in @ 16 kHz (zero click) */
    }

    int16_t dec[VF_TALK_MAX_PAYLOAD];
    size_t nsmp = 0;
    if (hdr.codec == VF_KIND_PCMU) {
        nsmp = (size_t)plen;
        ax513_ulaw_to_pcm16_buf(pay, dec, nsmp);
    } else if (hdr.codec == VF_KIND_PCMA) {
        nsmp = (size_t)plen;
        for (size_t i = 0; i < nsmp; i++) dec[i] = vf_alaw_decode(pay[i]);
    } else if (hdr.codec == VF_KIND_S16LE) {
        nsmp = (size_t)plen / 2u;
        memcpy(dec, pay, nsmp * 2u);
    }
    if (nsmp == 0) return 1;

    int16_t pcm16k[VF_TALK_MAX_PAYLOAD * 2];
    size_t out_n = 0;
    if (hdr.flags & AX513_TALK_F_16K) {
        out_n = nsmp;
        if (out_n > sizeof(pcm16k) / sizeof(pcm16k[0])) out_n = sizeof(pcm16k) / sizeof(pcm16k[0]);
        memcpy(pcm16k, dec, out_n * sizeof(int16_t));
    } else {
        out_n = upsample_8k_to_16k(app, dec, nsmp, pcm16k, sizeof(pcm16k) / sizeof(pcm16k[0]));
    }

    if (app->talk_fade_rem > 0) {
        for (size_t i = 0; i < out_n && app->talk_fade_rem > 0; i++) {
            int pos = 192 - app->talk_fade_rem;
            pcm16k[i] = (int16_t)(((int32_t)pcm16k[i] * pos) / 192);
            app->talk_fade_rem--;
        }
    }
    if (out_n > 0) ax_hw_play_pcm16_16k(&app->hw, pcm16k, out_n);
    return 1;
}

static void drain_talk_queue(struct capture_app *app) {
    if (app->talk_fd < 0) return;
    for (int k = 0; k < 16; k++) {
        if (!handle_talk_dgram(app)) break;
    }
}

static inline int16_t soft_limit_s16(float v) {
    /* Gentle soft-knee limiter above +/-24000 so loud close speech never harshly clips */
    if (v > 24000.0f) {
        float ex = (v - 24000.0f) / 8767.0f;
        v = 24000.0f + 8767.0f * (ex / (1.0f + ex));
    } else if (v < -24000.0f) {
        float ex = (-v - 24000.0f) / 8767.0f;
        v = -24000.0f - 8767.0f * (ex / (1.0f + ex));
    }
    return clamp_s16((int32_t)v);
}

/* Dedicated real-time audio thread: decouples speaker playback & mic capture from VENC stalls */
static void *audio_io_thread(void *arg) {
    struct capture_app *app = (struct capture_app *)arg;
    struct chime_gen cg = { 0, 0, 0 };
    int64_t last_mic_ms = 0, last_hb_ms = 0;

    while (!g_stop && !atomic_load(&app->audio_stop)) {
        if (app->talk_fd >= 0) {
            struct pollfd pfd = { .fd = app->talk_fd, .events = POLLIN };
            if (poll(&pfd, 1, 5) > 0 && (pfd.revents & POLLIN)) {
                cg.active = 0; /* Live push-to-talk preempts any ongoing chime cleanly */
                drain_talk_queue(app);
            }
        } else {
            usleep(5000);
        }

        int64_t now = ax513_mono_ms();
        if (!cg.active && app->hw.gpio.spk_muted == 0 && now - app->last_talk_ms >= VF_TALK_IDLE_MS) {
            ax513_set_spk_mute(&app->hw.gpio, 1);
        }
        if (atomic_exchange(&app->want_chime, 0)) {
            chime_start(&cg, &app->hw, now);
            if (app->hw.mock) atomic_fetch_add(&app->chimes_played, 1u);
        }
        if (cg.active) {
            app->last_talk_ms = now;
            if (chime_tick(&cg, &app->hw, now)) {
                atomic_fetch_add(&app->chimes_played, 1u);
            }
        }

        if (app->hw.mock) {
            if (now - last_mic_ms >= 20) {
                last_mic_ms = now;
                int16_t pcm[VF_AUDIO_FRAME_SMP];
                uint8_t ulaw[VF_AUDIO_FRAME_SMP];
                for (size_t i = 0; i < VF_AUDIO_FRAME_SMP; i++) {
                    double t = (double)(app->audio_pts + i) / 8000.0;
                    pcm[i] = (int16_t)(4000.0 * sin(2.0 * 3.1415926535 * 440.0 * t));
                }
                ax513_pcm16_to_ulaw_buf(pcm, ulaw, VF_AUDIO_FRAME_SMP);
                struct vf_frame af;
                memset(&af, 0, sizeof(af));
                af.flags = VF_FF_KEY;
                af.len = VF_AUDIO_FRAME_SMP;
                af.src_seq = atomic_fetch_add(&app->mic_frames, 1u) + 1u;
                af.pts = app->audio_pts;
                af.mono_us = vf_mono_us();
                af.meta[0] = VF_AUDIO_FRAME_SMP;
                af.meta[1] = 200; /* -20.0 dBFS */
                (void)vf_ring_put(&app->r_mic, ulaw, VF_AUDIO_FRAME_SMP, &af);
                app->audio_pts += VF_AUDIO_FRAME_SMP;
            }
        } else if (app->hw.aenc_fd >= 0) {
            /* Drain hardware 16 kHz /dev/aenc -> DC-blocking HPF -> 2x avg decimator -> 8 kHz PCMU */
            for (int ak = 0; ak < 4; ak++) {
                uint8_t abuf[48] = {0};
                uint32_t to = (ak == 0) ? 5u : 0u;
                memcpy(abuf + 40, &to, 4);
                if (ioctl(app->hw.aenc_fd, AX513_AENC_GET_STREAM, abuf) != 0) break;
                uint32_t vptr = 0, pptr = 0, alen = 0;
                memcpy(&vptr, abuf + 8, 4);
                memcpy(&pptr, abuf + 12, 4);
                memcpy(&alen, abuf + 16, 4);
                const int16_t *pcm_src = NULL;
                if (app->hw.aenc_virt && pptr >= app->hw.aenc_phys &&
                    alen >= 320u && (pptr - app->hw.aenc_phys) + alen <= app->hw.aenc_size) {
                    pcm_src = (const int16_t *)(const void *)(app->hw.aenc_virt + (pptr - app->hw.aenc_phys));
                } else if (vptr != 0u && alen >= 320u && alen <= 1280u) {
                    pcm_src = (const int16_t *)(uintptr_t)vptr;
                }
                if (pcm_src) {
                    size_t raw_smp = alen / 2u;
                    int16_t out8k[VF_AUDIO_FRAME_SMP];
                    size_t out_n = 0;
                    int duck = (app->hw.gpio.spk_muted == 0);
                    float x1 = app->mic_hpf_x1, y1 = app->mic_hpf_y1;
                    float x2 = app->mic_hpf2_x1, y2 = app->mic_hpf2_y1;
                    double sq_sum = 0.0;

                    if (raw_smp >= AX513_AUDIO_HW_SAMPLES) {
                        /* 16 kHz -> 8 kHz: 2-pole 185 Hz voice HPF (crushes 55/60 Hz hum) + 2x avg + 1.25x (+2 dB) clean voice makeup */
                        for (size_t i = 0; i < VF_AUDIO_FRAME_SMP; i++) {
                            float a = (float)pcm_src[2u * i];
                            float ya1 = 0.93f * (y1 + a - x1); x1 = a; y1 = ya1;
                            float ya2 = 0.93f * (y2 + ya1 - x2); x2 = ya1; y2 = ya2;
                            float b = (float)pcm_src[2u * i + 1u];
                            float yb1 = 0.93f * (y1 + b - x1); x1 = b; y1 = yb1;
                            float yb2 = 0.93f * (y2 + yb1 - x2); x2 = yb1; y2 = yb2;
                            float v = 0.625f * (ya2 + yb2); /* 0.5*(ya2+yb2) * 1.25 (+2 dB post-HPF makeup, zero harsh hiss) */
                            if (duck) v *= 0.125f; /* -18 dB half-duplex echo ducking */
                            int16_t s = soft_limit_s16(v);
                            out8k[i] = s;
                            sq_sum += (double)s * (double)s;
                        }
                        out_n = VF_AUDIO_FRAME_SMP;
                    } else {
                        out_n = raw_smp > VF_AUDIO_FRAME_SMP ? VF_AUDIO_FRAME_SMP : raw_smp;
                        for (size_t i = 0; i < out_n; i++) {
                            float a = (float)pcm_src[i];
                            float ya1 = 0.87f * (y1 + a - x1); x1 = a; y1 = ya1;
                            float ya2 = 0.87f * (y2 + ya1 - x2); x2 = ya1; y2 = ya2;
                            float v = 1.25f * ya2;
                            if (duck) v *= 0.125f;
                            int16_t s = soft_limit_s16(v);
                            out8k[i] = s;
                            sq_sum += (double)s * (double)s;
                        }
                    }
                    app->mic_hpf_x1 = x1;
                    app->mic_hpf_y1 = y1;
                    app->mic_hpf2_x1 = x2;
                    app->mic_hpf2_y1 = y2;

                    uint8_t ulaw[VF_AUDIO_FRAME_SMP];
                    ax513_pcm16_to_ulaw_buf(out8k, ulaw, out_n);
                    double rms = sqrt(sq_sum / (double)(out_n ? out_n : 1u)) / 32768.0;
                    uint32_t dbfs10 = (rms > 1e-5) ? (uint32_t)(-200.0 * log10(rms)) : 900u;
                    if (dbfs10 > 900u) dbfs10 = 900u;
                    atomic_store(&app->mic_dbfs10, (int)dbfs10);

                    struct vf_frame af;
                    memset(&af, 0, sizeof(af));
                    af.flags = VF_FF_KEY;
                    af.len = (uint32_t)out_n;
                    af.src_seq = atomic_fetch_add(&app->mic_frames, 1u) + 1u;
                    af.pts = app->audio_pts;
                    af.mono_us = vf_mono_us();
                    af.meta[0] = (uint32_t)out_n;
                    af.meta[1] = dbfs10;
                    af.meta[2] = duck ? VF_AUF_DUCKED : 0u;
                    (void)vf_ring_put(&app->r_mic, ulaw, (uint32_t)out_n, &af);
                    app->audio_pts += out_n;
                }
                (void)ioctl(app->hw.aenc_fd, AX513_AENC_REL_STREAM, abuf);
            }
        }

        if (now - last_hb_ms >= 400) {
            last_hb_ms = now;
            vf_ring_heartbeat(&app->r_mic);
        }
    }
    return NULL;
}

static void push_video_au(struct vf_ring_w *ring, struct vf_ring_desc *desc,
                          const uint8_t *au, uint32_t len, uint32_t seq, uint64_t pts90k, int night) {
    int is_idr = 0, has_params = 0;
    struct vf_ring_desc nd = *desc;
    extract_h264_params(au, len, &nd, &is_idr, &has_params);
    int desc_changed = (nd.sps_len != desc->sps_len || nd.pps_len != desc->pps_len ||
                        memcmp(nd.sps, desc->sps, nd.sps_len) != 0 ||
                        memcmp(nd.pps, desc->pps, nd.pps_len) != 0);
    if (desc_changed) {
        *desc = nd;
        vf_ring_set_desc(ring, desc);
    }
    struct vf_frame f;
    memset(&f, 0, sizeof(f));
    f.flags = (is_idr ? VF_FF_KEY : 0u) |
              (has_params ? VF_FF_PARAMS : 0u) |
              (desc_changed ? VF_FF_CONFIG : 0u) |
              (night ? VF_FF_NIGHT : 0u);
    f.len = len;
    f.src_seq = seq;
    f.pts = pts90k;
    f.mono_us = vf_mono_us();
    (void)vf_ring_put(ring, au, len, &f);
}

int main(int argc, char **argv) {
    struct capture_app app;
    memset(&app, 0, sizeof(app));
    app.conf_path = AX513_DOORBELL_CONF;
    app.status_json = AX513_CAPTURE_STATUS_JSON;
    app.snap_file = AX513_SNAP_PATH;
    app.ctl_sock_path = AX513_CAPTURE_SOCK;
    app.talk_fd = app.ctl_fd = app.wdt_fd = -1;
    app.nv_auto = 1;
    app.scene_luma = 128;
    app.mock_luma_override = -1;
    app.dn_night_thresh = 45;
    app.dn_day_thresh = 70;
    app.dn_ir_bright_thresh = 135;
    app.dn_debounce = 3;
    atomic_store(&app.mic_dbfs10, 200);
    int mock = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--mock")) mock = 1;
        else if (!strcmp(argv[i], "--conf") && i + 1 < argc) app.conf_path = argv[++i];
        else if (!strcmp(argv[i], "--status") && i + 1 < argc) app.status_json = argv[++i];
        else if (!strcmp(argv[i], "--snap") && i + 1 < argc) app.snap_file = argv[++i];
        else if (!strcmp(argv[i], "--ctl") && i + 1 < argc) app.ctl_sock_path = argv[++i];
        else if (!strcmp(argv[i], "--mock-luma") && i + 1 < argc) {
            app.mock_luma_override = atoi(argv[++i]);
            app.scene_luma = app.mock_luma_override;
        }
        else if (!strcmp(argv[i], "--oneshot-ms") && i + 1 < argc) app.oneshot_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-capture 1.1");
            return 0;
        }
    }
    if (mock) app.dn_debounce = 3;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, on_sig);
    signal(SIGPIPE, SIG_IGN);

    (void)ax513_mkdir_p(AX513_RUN_DIR, 0755);
    if (vf_mkdirs(VF_SUB_RING, 0755) != 0 || vf_mkdirs(VF_SUB_AUDIO, 0755) != 0) {
        cap_log("failed to create %s subdirectories", vf_rundir());
        return VF_EXIT_CANTCREAT;
    }

    app.hw.mic_gain_pct = 80;
    if (ax_hw_init(&app.hw, mock) != 0) return VF_EXIT_HW;
    /* Force-initialize ISP CSCCDS Day Color matrix so booting in a dark room never locks B&W */
    ax513_isp_set_bw_force(&app.hw, app.hw.gpio.ircut_on == 0 ? 1 : 0, 1);
    capture_load_cfg(&app);
    app.wdt_timeout_s = 60u;
    app.wdt_fd = wdt_open_and_start(mock, app.wdt_timeout_s);
    app.wdt_armed = (app.wdt_fd >= 0 || mock) ? 1 : 0;
    if (app.wdt_fd >= 0 && ioctl(app.wdt_fd, AX513_WDT_IOCTL_FEED, 0) == 0) app.wdt_feeds++;
    else if (mock) app.wdt_feeds = 1u;
    write_capture_status(&app);

    /* Create VF shared-memory rings (main HD, view SD, snap JPEG, mic PCMU) */
    char rpath[128];
    uint32_t ring_fps = (!mock && app.hw.sen_fps >= 15u) ? app.hw.sen_fps : 15u;
    app.d_main = (struct vf_ring_desc){
        .width = mock ? 640u : 1920u, .height = mock ? 360u : 1080u,
        .fps_num = ring_fps, .fps_den = 1u, .bitrate_kbps = 1024u, .gop = ring_fps * 2u
    };
    app.d_view = (struct vf_ring_desc){
        .width = mock ? 320u : 640u, .height = mock ? 180u : 360u,
        .fps_num = ring_fps, .fps_den = 1u, .bitrate_kbps = 448u, .gop = ring_fps * 2u
    };
    app.d_snap = (struct vf_ring_desc){
        .width = mock ? 320u : 640u, .height = mock ? 180u : 360u, .fps_num = 1u, .fps_den = 1u
    };
    app.d_mic = (struct vf_ring_desc){
        .channels = 1u, .frame_samples = VF_AUDIO_FRAME_SMP
    };

    struct vf_ring_cfg c_main = {
        .name = VF_RING_MAIN, .kind = VF_KIND_H264, .stream = VF_STREAM_MAIN,
        .clock_rate = VF_CLOCK_VIDEO, .nslots = AX513_RING_MAIN_SLOTS,
        .data_cap = AX513_RING_MAIN_CAP, .max_frame = AX513_RING_MAIN_MAXF, .desc = &app.d_main
    };
    struct vf_ring_cfg c_view = {
        .name = VF_RING_VIEW, .kind = VF_KIND_H264, .stream = VF_STREAM_VIEW,
        .clock_rate = VF_CLOCK_VIDEO, .nslots = AX513_RING_VIEW_SLOTS,
        .data_cap = AX513_RING_VIEW_CAP, .max_frame = AX513_RING_VIEW_MAXF, .desc = &app.d_view
    };
    struct vf_ring_cfg c_snap = {
        .name = VF_RING_SNAP, .kind = VF_KIND_JPEG, .stream = VF_STREAM_SNAP,
        .clock_rate = VF_CLOCK_VIDEO, .nslots = AX513_RING_SNAP_SLOTS,
        .data_cap = AX513_RING_SNAP_CAP, .max_frame = AX513_RING_SNAP_MAXF, .desc = &app.d_snap
    };
    struct vf_ring_cfg c_mic = {
        .name = VF_RING_MIC, .kind = VF_KIND_PCMU, .stream = VF_STREAM_MIC,
        .clock_rate = VF_AUDIO_RATE, .nslots = VF_RING_MIC_SLOTS,
        .data_cap = VF_RING_MIC_CAP, .max_frame = VF_RING_MIC_MAXF, .desc = &app.d_mic
    };

    if (vf_ring_path(rpath, sizeof(rpath), VF_RING_MAIN) != 0 || vf_ring_create(&app.r_main, rpath, &c_main) != 0 ||
        vf_ring_path(rpath, sizeof(rpath), VF_RING_VIEW) != 0 || vf_ring_create(&app.r_view, rpath, &c_view) != 0 ||
        vf_ring_path(rpath, sizeof(rpath), VF_RING_SNAP) != 0 || vf_ring_create(&app.r_snap, rpath, &c_snap) != 0 ||
        vf_ring_path(rpath, sizeof(rpath), VF_RING_MIC)  != 0 || vf_ring_create(&app.r_mic,  rpath, &c_mic)  != 0) {
        cap_log("failed to create vf rings in %s", vf_rundir());
        return VF_EXIT_CANTCREAT;
    }

    char talk_path[128];
    if (vf_path(talk_path, sizeof(talk_path), VF_SUB_AUDIO, VF_TALK_SOCK) == 0) {
        app.talk_fd = bind_unix_dgram(talk_path);
    }
    app.ctl_fd = bind_unix_dgram(app.ctl_sock_path);

    uint8_t *vbuf = malloc(AX513_RING_MAIN_MAXF);
    if (!vbuf) return VF_EXIT_ERROR;

    int64_t start_ms = ax513_mono_ms();
    int64_t last_vid_ms = 0, last_snap_ms = 0, last_hb_ms = 0, last_wdt_ms = 0;

    /* Immediately publish an initial snapshot in mock mode so tests see snap.jpg right away */
    if (mock) publish_snapshot(&app, MOCK_JPEG, (uint32_t)sizeof(MOCK_JPEG));

    pthread_t audio_tid;
    int has_audio_thr = (pthread_create(&audio_tid, NULL, audio_io_thread, &app) == 0);
    cap_log("streaming started (rundir=%s mock=%d audio_thr=%d)", vf_rundir(), mock, has_audio_thr);

    int got_any = 0;
    while (!g_stop) {
        int64_t now = ax513_mono_ms();
        if (app.oneshot_ms > 0 && now - start_ms >= app.oneshot_ms) break;

        if (app.ctl_fd >= 0) {
            struct pollfd pfd = { .fd = app.ctl_fd, .events = POLLIN };
            if (poll(&pfd, 1, (mock || !got_any) ? 5 : 0) > 0 && (pfd.revents & POLLIN)) {
                handle_ctl_dgram(&app);
            }
        } else if (mock || !got_any) {
            usleep(5000);
        }
        got_any = 0;

        now = ax513_mono_ms();
        if (g_reload) {
            g_reload = 0;
            capture_load_cfg(&app);
            write_capture_status(&app);
        }
        auto_dn_tick(&app, now);
        int is_night_flag = (app.hw.gpio.ircut_on == 0) ? 1 : 0;

        if (mock) {
            /* 15 fps H.264 main + view */
            if (now - last_vid_ms >= 66) {
                last_vid_ms = now;
                int key = (app.main_frames % 15 == 0) || app.want_idr;
                app.want_idr = 0;
                uint32_t len = 0;
                if (key) {
                    memcpy(vbuf + len, MOCK_SPS, sizeof(MOCK_SPS)); len += sizeof(MOCK_SPS);
                    memcpy(vbuf + len, MOCK_PPS, sizeof(MOCK_PPS)); len += sizeof(MOCK_PPS);
                    memcpy(vbuf + len, MOCK_IDR, sizeof(MOCK_IDR)); len += sizeof(MOCK_IDR);
                } else {
                    memcpy(vbuf + len, MOCK_PFRAME, sizeof(MOCK_PFRAME)); len += sizeof(MOCK_PFRAME);
                }
                uint64_t pts90k = (uint64_t)app.main_frames * 6000ULL;
                push_video_au(&app.r_main, &app.d_main, vbuf, len, ++app.main_frames, pts90k, is_night_flag);
                push_video_au(&app.r_view, &app.d_view, vbuf, len, ++app.view_frames, pts90k, is_night_flag);
            }
            if (app.want_snap || now - last_snap_ms >= 2000) {
                app.want_snap = 0;
                last_snap_ms = now;
                publish_snapshot(&app, MOCK_JPEG, (uint32_t)sizeof(MOCK_JPEG));
            }
        } else {
            /* Hardware AX513CE video capture (audio I/O runs concurrently in audio_io_thread).
             * Short timeout + multi-frame drain prevents HD/SD channel starvation & jitter. */
            uint32_t flen = 0, fseq = 0;
            int fidr = 0;
            uint64_t fpts = 0;
            for (int k = 0; k < 4; k++) {
                if (ax_venc_read_frame(&app.hw, 0, vbuf, AX513_RING_MAIN_MAXF,
                                       k == 0 ? 5u : 1u, &flen, &fidr, &fseq, &fpts) != 0) break;
                app.main_frames++;
                got_any = 1;
                push_video_au(&app.r_main, &app.d_main, vbuf, flen, fseq, (fpts * 9ULL) / 100ULL, is_night_flag);
            }
            for (int k = 0; k < 4; k++) {
                if (ax_venc_read_frame(&app.hw, 1, vbuf, AX513_RING_VIEW_MAXF,
                                       k == 0 ? 5u : 1u, &flen, &fidr, &fseq, &fpts) != 0) break;
                app.view_frames++;
                got_any = 1;
                push_video_au(&app.r_view, &app.d_view, vbuf, flen, fseq, (fpts * 9ULL) / 100ULL, is_night_flag);
            }
            int64_t snap_period_ms = (app.hw.ae_ready && !app.hw.ae_settled) ? 400 : 2000;
            if ((app.want_snap || now - last_snap_ms >= snap_period_ms) && app.hw.venc[2].fd >= 0) {
                app.want_snap = 0;
                last_snap_ms = now;
                uint32_t one = 1;
                if (ioctl(app.hw.venc[2].fd, AX513_VENC_START_RECV_EX, &one) == 0) {
                    if (ax_venc_read_frame(&app.hw, 2, vbuf, AX513_RING_SNAP_MAXF,
                                           60u, &flen, &fidr, &fseq, &fpts) == 0)
                        publish_snapshot(&app, vbuf, flen);
                    (void)ioctl(app.hw.venc[2].fd, AX513_VENC_STOP_RECV, 0);
                }
            }
        }

        if (now - app.last_status_ms >= 2000) {
            app.last_status_ms = now;
            write_capture_status(&app);
        }

        if (now - last_hb_ms >= 400) {
            last_hb_ms = now;
            vf_ring_heartbeat(&app.r_main);
            vf_ring_heartbeat(&app.r_view);
            vf_ring_heartbeat(&app.r_snap);
        }
        if (app.wdt_fd >= 0 && now - last_wdt_ms >= 2000) {
            last_wdt_ms = now;
            if (ioctl(app.wdt_fd, AX513_WDT_IOCTL_FEED, 0) == 0) app.wdt_feeds++;
        } else if (mock && now - last_wdt_ms >= 2000) {
            last_wdt_ms = now;
            app.wdt_feeds++;
        }
    }

    atomic_store(&app.audio_stop, 1);
    if (has_audio_thr) pthread_join(audio_tid, NULL);

    if (app.wdt_fd >= 0) {
        (void)ioctl(app.wdt_fd, AX513_WDT_IOCTL_STOP, 0);
        close(app.wdt_fd);
    }
    if (app.talk_fd >= 0) close(app.talk_fd);
    if (app.ctl_fd >= 0) { close(app.ctl_fd); unlink(app.ctl_sock_path); }
    vf_ring_close(&app.r_main);
    vf_ring_close(&app.r_view);
    vf_ring_close(&app.r_snap);
    vf_ring_close(&app.r_mic);
    ax_hw_close(&app.hw);
    pthread_mutex_destroy(&app.hw.gpio.mu);
    free(vbuf);
    return 0;
}
