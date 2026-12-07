/* SPDX-License-Identifier: MIT */
/*
 * vf_audio.h - audio interfaces of vf-audio. Spec: vf_audio.md.
 *
 *  1. Microphone ring (vf-audio -> vf-rtspd, later the sound detector): G.711 mu-law, 8 kHz,
 *     mono, one 20 ms frame (160 bytes) per ring frame. Generic layout of vf_ring.h.
 *     pts = sample index (8 kHz), continuous within one writer generation: every frame advances
 *     it by exactly frame_samples, so RTP timestamps are smooth. mono_us = best estimate of the
 *     capture time of the first sample (CLOCK_MONOTONIC), used for RTCP sender reports / lip
 *     sync. A gap (overrun of the capture driver) is flagged VF_FF_DISCONT, pts jumps by the
 *     samples really lost.
 *  2. Optional 16-bit PCM ring (same rules) for analysis (level meter, yamnet on the NPU).
 *  3. Talk-back (vf-rtspd's ONVIF back channel, later onvifd's chimes -> vf-audio): datagrams
 *     on a unix socket owned by vf-audio. One talker at a time; see vf_audio.md.
 */
#ifndef VF_AUDIO_H
#define VF_AUDIO_H

#include "vf_ring.h"
#include <sys/socket.h>
#include <sys/un.h>

/* ------------------------------------------------------------------ microphone rings */
#define VF_RING_MIC        "mic.pcmu"
#define VF_RING_MIC_PCM    "mic.s16"
#define VF_AUDIO_RATE      8000u          /* G.711 */
#define VF_AUDIO_FRAME_MS  20u
#define VF_AUDIO_FRAME_SMP (VF_AUDIO_RATE * VF_AUDIO_FRAME_MS / 1000u)   /* 160 */
#define VF_RING_MIC_SLOTS  512u           /* 10.24 s of 20 ms frames */
#define VF_RING_MIC_CAP    (64u << 10)    /* 8.2 s of PCMU */
#define VF_RING_MIC_MAXF   4096u
#define VF_RING_PCM_RATE   8000u          /* optional PCM ring: the rate the mic runs at - ADC0 8 kHz mono 16 bit,
                                             160 samples / 20 ms (run3 /proc/umap ai + aio pages, VERIFIED;
                                             spec/run3/RUN3_NPU_UMAP.md 3.7). A 16 kHz consumer (YAMNet)
                                             resamples 8 -> 16 kHz in software */
#define VF_RING_PCM_SLOTS  512u
#define VF_RING_PCM_CAP    (256u << 10)
#define VF_RING_PCM_MAXF   8192u

/* slot meta of audio frames:
 *  meta[0]  samples in this frame
 *  meta[1]  frame RMS level, dBFS * -10 (0 = 0 dBFS, 900 = -90 dBFS or silence)
 *  meta[2]  VF_AUF_* flags */
#define VF_AUF_DUCKED    0x0001u   /* mic attenuated because the speaker was playing (half duplex) */
#define VF_AUF_MUTED     0x0002u   /* microphone switched off by audio.mic=0: frame is digital silence */
#define VF_AUF_CLIPPED   0x0004u   /* input clipped */

/* ------------------------------------------------------------------ talk-back datagrams */
#define VF_TALK_SOCK        "talk.sock"     /* <rundir>/audio/talk.sock, SOCK_DGRAM, bound by vf-audio */
#define VF_TALK_MAGIC       0x4b544656u     /* bytes "VFTK" */
#define VF_TALK_VERSION     1u
#define VF_TALK_MAX_PAYLOAD 960u            /* 120 ms of PCMU */
#define VF_TALK_F_START     0x01u           /* first datagram of a talk burst (optional) */
#define VF_TALK_F_END       0x02u           /* talker done: release the speaker now */
#define VF_TALK_SRC_RTSP    1u              /* vf-rtspd back channel */
#define VF_TALK_SRC_ONVIFD  2u              /* onvifd (chime, siren - later) */
#define VF_TALK_SRC_TEST    3u
#define VF_TALK_IDLE_MS     1000u           /* a talker silent this long loses the speaker */

struct vf_talk_hdr {                        /* 16 bytes, little-endian, then `len` payload bytes */
    uint32_t magic;                         /*  0 VF_TALK_MAGIC */
    uint8_t  version;                       /*  4 VF_TALK_VERSION */
    uint8_t  codec;                         /*  5 VF_KIND_PCMU, VF_KIND_PCMA or VF_KIND_S16LE (8 kHz mono) */
    uint8_t  flags;                         /*  6 VF_TALK_F_* */
    uint8_t  source;                        /*  7 VF_TALK_SRC_* */
    uint32_t talker;                        /*  8 sender-chosen id of this talker (e.g. RTSP session) */
    uint16_t seq;                           /* 12 datagram counter of this talker (loss / reorder) */
    uint16_t len;                           /* 14 payload bytes, <= VF_TALK_MAX_PAYLOAD */
};
_Static_assert(sizeof(struct vf_talk_hdr) == 16, "talk header = 16 bytes");

/* Sender side (vf-rtspd): an unbound datagram socket, non-blocking. */
static inline int vf_talk_open(void)
{
    return socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
}

/* Send one chunk of talk-back audio. 0, or -errno (-ENOENT / -ECONNREFUSED: vf-audio not
 * running; -EAGAIN: its queue is full). Never blocks; the caller drops the chunk on error. */
static inline int vf_talk_send(int fd, const struct vf_talk_hdr *h, const void *payload)
{
    if (h->len > VF_TALK_MAX_PAYLOAD)
        return -EMSGSIZE;
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    if (vf_path(a.sun_path, sizeof a.sun_path, VF_SUB_AUDIO, VF_TALK_SOCK) != 0)
        return -ENAMETOOLONG;
    uint8_t buf[sizeof *h + VF_TALK_MAX_PAYLOAD];
    memcpy(buf, h, sizeof *h);
    if (h->len)
        memcpy(buf + sizeof *h, payload, h->len);
    ssize_t n = sendto(fd, buf, sizeof *h + h->len, MSG_DONTWAIT | MSG_NOSIGNAL,
                       (const struct sockaddr *)&a, sizeof a);
    return n < 0 ? -errno : 0;
}

/* Receiver side (vf-audio): validate one datagram. Returns the payload length (>= 0) and sets
 * *hdr / *payload, or -EINVAL. */
static inline int vf_talk_parse(const void *dgram, size_t n, struct vf_talk_hdr *hdr,
                                const uint8_t **payload)
{
    if (n < sizeof *hdr)
        return -EINVAL;
    memcpy(hdr, dgram, sizeof *hdr);
    if (hdr->magic != VF_TALK_MAGIC || hdr->version != VF_TALK_VERSION ||
        hdr->len > VF_TALK_MAX_PAYLOAD || n != sizeof *hdr + hdr->len ||
        (hdr->codec != VF_KIND_PCMU && hdr->codec != VF_KIND_PCMA && hdr->codec != VF_KIND_S16LE) ||
        (hdr->codec == VF_KIND_S16LE && (hdr->len & 1u)))
        return -EINVAL;
    *payload = (const uint8_t *)dgram + sizeof *hdr;
    return (int)hdr->len;
}

/* ------------------------------------------------------------------ G.711 (ITU-T G.711) */
static inline uint8_t vf_ulaw_encode(int16_t pcm)
{
    const int BIAS = 0x84, CLIP = 32635;
    int s = pcm, sign = (s >> 8) & 0x80;
    if (sign)
        s = -s;
    if (s > CLIP)
        s = CLIP;
    s += BIAS;
    int exp = 7;
    for (int mask = 0x4000; !(s & mask) && exp > 0; mask >>= 1)
        exp--;
    int mant = (s >> (exp + 3)) & 0x0f;
    return (uint8_t)~(sign | exp << 4 | mant);
}

static inline int16_t vf_ulaw_decode(uint8_t u)
{
    u = (uint8_t)~u;
    int t = ((u & 0x0f) << 3) + 0x84;
    t <<= (u & 0x70) >> 4;
    return (int16_t)((u & 0x80) ? (0x84 - t) : (t - 0x84));
}

static inline int16_t vf_alaw_decode(uint8_t a)
{
    a ^= 0x55;
    int t = (a & 0x0f) << 4, seg = (a & 0x70) >> 4;
    if (seg == 0)
        t += 8;
    else if (seg == 1)
        t += 0x108;
    else
        t = (t + 0x108) << (seg - 1);
    return (int16_t)((a & 0x80) ? t : -t);
}

#endif /* VF_AUDIO_H */
