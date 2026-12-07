/* SPDX-License-Identifier: MIT */
/*
 * vf_isp_api.h - contract between vf-capture (the process; caller) and libvfisp (vf/isp/; the
 * image-quality library linked into vf-capture). Spec: vf_isp_api.md.
 *
 * DECISION (ARCHITECTURE.md D1): the ISP logic is a LIBRARY inside vf-capture, not a process.
 * libvfisp owns everything image-specific: the MIS4001 sensor driver (I2C on /dev/i2c-0: probe,
 * mode table, exposure / gain / mirror registers), /dev/isp (pipe, statistics and algorithm
 * buffers), the PQBin tuning files, AE, AWB, colour matrix, gamma, per-light-level tuning and
 * the day/night state machine. vf-capture owns the process, the threads, SYS/VB/VI/VPSS/VENC,
 * the sensor clock + reset (/dev/sys, verified sequence of sdimage/enable_sensor) and motor.ko
 * (IR requests go through host->ir_request so that the motor write, which blocks 12.3-13.7 ms in
 * all 10 recorded switches (spec/run3/RUN3_TRACE.md 4.1), never runs on the ISP thread).
 *
 * THREADING: every function below is called from ONE thread, vf-capture's ISP thread.
 * vf-capture forwards control-channel requests (isp.* keys) to that thread and calls
 * vf_isp_set() between two vf_isp_run() calls. libvfisp starts no threads, installs no signal
 * handlers, never calls exit(), never blocks longer than the timeout it is given.
 *
 * ORDER: vf-capture calls the lifecycle hooks in the order the vendor app uses (taken from the
 * xmtrace recording); vf_isp_api.md lists the expected order and what each hook may touch.
 */
#ifndef VF_ISP_API_H
#define VF_ISP_API_H

#include <stddef.h>
#include <stdint.h>

#define VF_ISP_API_VERSION 1

/* return codes */
#define VF_ISP_OK         0
#define VF_ISP_TIMEOUT    1        /* vf_isp_run(): no frame event within the timeout */
#define VF_ISP_E_NOSENSOR (-2001)  /* sensor did not answer / wrong chip id */
#define VF_ISP_E_KEY      (-2002)  /* vf_isp_set(): not an isp.* key libvfisp knows */
#define VF_ISP_E_RANGE    (-2003)  /* vf_isp_set(): invalid value */
#define VF_ISP_E_DATA     (-2004)  /* PQBin / sensor table missing or malformed */
#define VF_ISP_E_HW       (-2005)  /* an ioctl failed; errno-style detail in the log */
#define VF_ISP_E_STATE    (-2006)  /* hook called in the wrong order */

enum vf_dn { VF_DN_DAY = 0, VF_DN_NIGHT = 1 };

#define VF_ISP_LOG_ERR  3
#define VF_ISP_LOG_WARN 4
#define VF_ISP_LOG_INFO 6
#define VF_ISP_LOG_DBG  7

struct vf_isp_host {               /* provided by vf-capture; callbacks never block */
    void *ctx;
    int   sys_fd;                  /* /dev/sys, opened by vf-capture (read-only use by libvfisp) */
    void (*log)(void *ctx, int level, const char *msg);
    /* queue an IR request: on=1 "6 1" (IR-cut out, IR LED on), on=0 "6 0"; returns 0 when queued.
     * motor.ko applies it asynchronously (after a running pan/tilt move). */
    int  (*ir_request)(void *ctx, int on);
    /* day/night changed (after the IR request and the tuning switch were issued) */
    void (*daynight_changed)(void *ctx, enum vf_dn dn, const char *reason);
};

struct vf_isp_cfg {
    const char *data_dir;          /* PQBin files: "/mnt/data" */
    const char *sensor_table;      /* vendor-derived MIS4001 mode table (data file of vf/isp/data/) */
    const char *state_path;        /* warm-restart state, "<rundir>/state/isp.json" (may be NULL) */
    uint32_t sensor_w, sensor_h;   /* 2304 x 1728 */
    uint32_t fps;                  /* 20 */
    uint32_t i2c_bus;              /* 0 -> /dev/i2c-0 */
    uint32_t i2c_addr7;            /* 0x30 (VERIFIED: enable_sensor I2C_SLAVE_FORCE 0x30) */
};

/* What vf-capture needs for the VI device / pipe configuration (from the sensor mode). */
struct vf_isp_vi_params {
    uint32_t width, height;        /* active pixels of the mode */
    uint32_t mipi_lanes;           /* 2 for the MIS4001 mode in use */
    uint32_t data_bits;            /* 10 */
    uint32_t bayer;                /* 0 RGGB, 1 GRBG, 2 GBRG, 3 BGGR */
    uint32_t mipi_mbps;            /* per lane */
    uint32_t fps;
    uint32_t wdr;                  /* 0 = linear */
};

struct vf_isp_status {             /* snapshot for capture.json "isp" and the UI */
    int      dn;                   /* enum vf_dn */
    int      ir_on;                /* last IR request */
    int      ae_settled;
    uint32_t exp_us;               /* exposure time */
    uint32_t again_x1024, dgain_x1024, ispgain_x1024;
    uint32_t luma_x100;            /* mean luma 0..255 * 100 */
    uint32_t ev_x100;              /* scene brightness index (log2 units * 100), the day/night input */
    uint32_t rgain_x1024, bgain_x1024, cct_k;
    uint32_t frames, late_frames, dn_switches;
    char     dn_reason[16];        /* "auto" "manual" "start" */
};

struct vf_isp;                     /* opaque */

/* --- lifecycle, in the order of vf_isp_api.md --------------------------------------------- */
int  vf_isp_create(struct vf_isp **out, const struct vf_isp_host *host, const struct vf_isp_cfg *cfg);
int  vf_isp_sensor_probe(struct vf_isp *isp);           /* I2C chip id */
int  vf_isp_get_vi_params(struct vf_isp *isp, struct vf_isp_vi_params *p);
int  vf_isp_sensor_init(struct vf_isp *isp);            /* mode table, streaming off */
int  vf_isp_pipe_open(struct vf_isp *isp, uint32_t pipe_id);  /* /dev/isp: bind, open, buffers */
int  vf_isp_pipe_start(struct vf_isp *isp);             /* initial tuning (PQBin), AE/AWB state */
int  vf_isp_sensor_stream(struct vf_isp *isp, int on);  /* sensor streaming on / off */
/* one iteration: wait (<= timeout_ms) for the next frame event, read statistics, run AE / AWB /
 * CCM / gamma / per-gain tuning / day-night, write the algorithm buffer and sensor registers. */
int  vf_isp_run(struct vf_isp *isp, int timeout_ms);
void vf_isp_pipe_close(struct vf_isp *isp);
void vf_isp_destroy(struct vf_isp *isp);                /* also writes the warm-restart state */

/* --- control ------------------------------------------------------------------------------ */
/* isp.* keys of vf_ctl.h (isp.daynight, isp.awb, isp.mains_hz, isp.brightness, isp.mirror,
 * isp.flip, isp.dn_dwell_s). Values were validated with vf_key_check() already. */
int  vf_isp_set(struct vf_isp *isp, const char *key, const char *value);
int  vf_isp_get_status(struct vf_isp *isp, struct vf_isp_status *st);
/* JSON object (no surrounding name) for capture.json "isp"; returns the length or -1 */
int  vf_isp_status_json(struct vf_isp *isp, char *buf, size_t n);

#endif /* VF_ISP_API_H */
