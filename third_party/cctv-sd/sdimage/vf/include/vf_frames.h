/* SPDX-License-Identifier: MIT */
/*
 * vf_frames.h - raw-frame handoff vf-capture -> vf-npu (the AI input). Spec: vf_frames.md.
 *
 * DECISION: vf-capture is the only process that touches /dev/vpss. It acquires frames from its
 * own AI output channel (640x360) at ai.fps, copies each one into the ring below and releases
 * the VPSS frame at once. vf-npu never opens /dev/vpss; it reads the ring (zero copy with
 * vf_ring_peek() + vf_ring_valid()) and owns /dev/npu.0 alone. Reasons: ARCHITECTURE.md
 * ("Decisions", D3).
 *
 * Ring: <rundir>/ring/ai.nv12, generic layout of vf_ring.h, kind VF_KIND_NV12, every frame
 * VF_FF_KEY, clock 90 kHz in the CLOCK_MONOTONIC domain.
 *
 * What the vendor feeds its NPU (run3-lit, spec/run3/RUN3_NPU_UMAP.md 1.4, 2.1-2.3, VERIFIED):
 *  - VPSS(1,2) delivers 640x360 YUV 4:2:0 semi-planar with U first = NV12 (VPSS pixel format 0;
 *    format 2 is YUV-SP422, the VI channel and the VPSS pipe), full range (Y 0..255).
 *  - The image is the WHOLE 2304x1728 sensor field squeezed 4:3 -> 16:9 (x / 3.6, y / 4.8), no
 *    crop: meta[2] = 0, meta[3] = 10000 | 10000 << 16 (anamorphic; objects look 4/3 wider).
 *  - The NPU input is RGBX8888, 640x360x4 = 921,600 bytes, byte order R, G, B, X with X = 0,
 *    converted with BT.601 FULL range (never limited):
 *        R = Y + 1.402 (V - 128)
 *        G = Y - 0.344136 (U - 128) - 0.714136 (V - 128)
 *        B = Y + 1.772 (U - 128)            rounded, clipped to 0..255
 *    (the vendor's VGS job; chroma upsampling nearest or bilinear cannot be told apart).
 *  - The person/pet model reads AI rows 0..351 only (640x352 + one zero row and column):
 *    nothing below AI row 352 (sensor row 1690) is ever detected.
 *  - At night the frames are grey: U = V = 128 in every pixel (R = G = B).
 */
#ifndef VF_FRAMES_H
#define VF_FRAMES_H

#include "vf_ring.h"

#define VF_RING_AI        "ai.nv12"
#define VF_AI_KIND        VF_KIND_NV12
#define VF_AI_W           640u
#define VF_AI_H           360u
#define VF_AI_STRIDE      640u                                   /* tightly packed rows */
#define VF_AI_FRAME_NV    (VF_AI_STRIDE * VF_AI_H * 3u / 2u)     /* 345600 bytes NV12 */
#define VF_AI_FRAME_RGB   (VF_AI_W * VF_AI_H * 4u)               /* 921600 bytes RGBX8888 (the NPU input) */
#define VF_AI_NET_ROWS    352u                                   /* rows the person/pet model reads (0..351) */
#define VF_AI_FOV_POS     0u                                     /* meta[2]: the whole sensor ... */
#define VF_AI_FOV_SIZE    (10000u | 10000u << 16)                /* meta[3]: ... no crop */
#define VF_AI_SLOTS       8u
#define VF_AI_NFRAMES     4u                                     /* frames the data area holds */
#define VF_AI_CAP         (VF_AI_FRAME_NV * VF_AI_NFRAMES)       /* 1382400 bytes */
#define VF_AI_FPS_DEFAULT 4u                                     /* vf.conf ai.fps */
#define VF_AI_FPS_MAX     10u

/* Per-frame metadata in vf_ring_slot.meta[] / vf_frame.meta[] (all little-endian u32):
 *  meta[0]  width | height << 16
 *  meta[1]  luma stride (bytes) | chroma offset / 256 << 16  (chroma plane starts at
 *           (meta[1] >> 16) * 256 bytes from the frame start; 0 = stride * height)
 *  meta[2]  field of view, top-left:  x | y << 16, in 1/10000 of the sensor frame
 *  meta[3]  field of view, size:      w | h << 16, in 1/10000 (10000,10000 = whole sensor)
 *  meta[4]  ISP exposure index: exposure time [us] * total gain / 1024 (saturates at 2^32-1)
 *  meta[5]  VF_AIF_* flags
 * Boxes that vf-npu reports (vf_events.h) are in 1/10000 of the WHOLE sensor frame: map them
 * through the field of view above, so a crop in vf-capture never shifts them. */
#define VF_AIF_NIGHT      0x0001u   /* night mode (IR on, mono) */
#define VF_AIF_IR_ON      0x0002u   /* IR LEDs requested on */
#define VF_AIF_AE_SETTLE  0x0004u   /* exposure still settling (day/night switch, start-up) */

static inline uint32_t vf_ai_meta_wh(uint32_t w, uint32_t h) { return (w & 0xffffu) | h << 16; }
static inline uint32_t vf_ai_width(const struct vf_frame *f) { return f->meta[0] & 0xffffu; }
static inline uint32_t vf_ai_height(const struct vf_frame *f) { return f->meta[0] >> 16; }
static inline uint32_t vf_ai_stride(const struct vf_frame *f) { return f->meta[1] & 0xffffu; }
static inline uint32_t vf_ai_chroma_off(const struct vf_frame *f)
{
    uint32_t c = (f->meta[1] >> 16) * 256u;
    return c ? c : vf_ai_stride(f) * vf_ai_height(f);
}

/* Map a box from AI-frame pixels to 1/10000 of the whole sensor frame (field of view in meta). */
static inline void vf_ai_box_to_sensor(const struct vf_frame *f, int32_t x, int32_t y, int32_t w,
                                       int32_t h, int32_t out[4])
{
    int64_t fx = f->meta[2] & 0xffffu, fy = f->meta[2] >> 16;
    int64_t fw = f->meta[3] & 0xffffu, fh = f->meta[3] >> 16;
    int64_t W = vf_ai_width(f), H = vf_ai_height(f);
    if (!fw || !fh) { fx = fy = 0; fw = fh = 10000; }
    if (!W || !H) { out[0] = out[1] = out[2] = out[3] = 0; return; }
    out[0] = (int32_t)(fx + (int64_t)x * fw / W);
    out[1] = (int32_t)(fy + (int64_t)y * fh / H);
    out[2] = (int32_t)((int64_t)w * fw / W);
    out[3] = (int32_t)((int64_t)h * fh / H);
}

#endif /* VF_FRAMES_H */
