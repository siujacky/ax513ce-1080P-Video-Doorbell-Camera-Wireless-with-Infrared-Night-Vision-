/* SPDX-License-Identifier: MIT */
/* rtp_h264.c - see rtp_h264.h (packetization after the third-party h264_rtp.c, fixed). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "rtp_h264.h"
#include "../../include/vf_ring.h"
#include "../../../onvif/cctv_crypto.h"

#include <stdio.h>
#include <string.h>

static void be16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void hdr(uint8_t *p, struct rtp_state *st, uint16_t seq, int marker, uint32_t ts)
{
    p[0] = 0x80;                                   /* V=2, no padding, no extension, no CSRC */
    p[1] = (uint8_t)((marker ? 0x80 : 0) | RTP_PT_H264);
    be16(p + 2, seq);
    be32(p + 4, ts);
    be32(p + 8, st->ssrc);
}

uint32_t rtp_h264_bound(uint32_t au_len, int *npk)
{
    /* worst case: every byte in FU-A fragments of RTP_MAX_PAYLOAD - 2, plus one header per NAL */
    uint32_t frags = au_len / (RTP_MAX_PAYLOAD - 2u) + 64u;
    if (npk)
        *npk = (int)frags;
    return au_len + frags * (RTP_HDR + 2u);
}

int rtp_h264_au(struct rtp_state *st, const uint8_t *au, uint32_t au_len, uint32_t rtp_ts,
                uint8_t *out, uint32_t out_cap, struct rtp_pkt *pk, int pk_cap)
{
    /* pass 1: how many packets, where the last one is */
    uint32_t pos = 0, nl, need = 0;
    const uint8_t *nal;
    int n = 0;
    while (vf_h264_next_nal(au, au_len, &pos, &nal, &nl)) {
        if (nl <= RTP_MAX_PAYLOAD) {
            n++;
            need += RTP_HDR + nl;
        } else {
            uint32_t rest = nl - 1u, k = (rest + RTP_MAX_PAYLOAD - 3u) / (RTP_MAX_PAYLOAD - 2u);
            n += (int)k;
            need += k * (RTP_HDR + 2u) + rest;
        }
    }
    if (n == 0)
        return 0;
    if (n > pk_cap || need > out_cap)
        return -1;
    /* pass 2: the packets */
    uint16_t seq = st->seq;
    uint32_t o = 0;
    int i = 0;
    pos = 0;
    while (vf_h264_next_nal(au, au_len, &pos, &nal, &nl)) {
        if (nl <= RTP_MAX_PAYLOAD) {               /* single NAL unit packet (RFC 6184 5.6) */
            hdr(out + o, st, seq++, i == n - 1, rtp_ts);
            memcpy(out + o + RTP_HDR, nal, nl);
            pk[i].off = o;
            pk[i].len = RTP_HDR + nl;
            o += pk[i].len;
            i++;
            st->octets += nl;
        } else {                                   /* FU-A (RFC 6184 5.8) */
            uint8_t ind = (uint8_t)((nal[0] & 0xe0) | 28), type = nal[0] & 0x1f;
            const uint8_t *p = nal + 1;
            uint32_t rest = nl - 1u;
            int first = 1;
            while (rest) {
                uint32_t c = rest > RTP_MAX_PAYLOAD - 2u ? RTP_MAX_PAYLOAD - 2u : rest;
                int last = c == rest;
                hdr(out + o, st, seq++, i == n - 1, rtp_ts);
                out[o + RTP_HDR] = ind;
                out[o + RTP_HDR + 1] = (uint8_t)((first ? 0x80 : 0) | (last ? 0x40 : 0) | type);
                memcpy(out + o + RTP_HDR + 2, p, c);
                pk[i].off = o;
                pk[i].len = RTP_HDR + 2u + c;
                o += pk[i].len;
                i++;
                st->octets += 2u + c;
                p += c;
                rest -= c;
                first = 0;
            }
        }
    }
    st->seq = seq;
    st->packets += (uint32_t)n;
    st->last_ts = rtp_ts;
    return n;
}

int rtp_h264_sdp(char *dst, size_t cap, uint32_t sess_id, const char *ip, const uint8_t *sps, size_t sps_len,
                 const uint8_t *pps, size_t pps_len, unsigned width, unsigned height, unsigned fps)
{
    char fmtp[640] = "";
    size_t f = 0;
    if (sps && sps_len >= 4)
        f += (size_t)snprintf(fmtp + f, sizeof fmtp - f, ";profile-level-id=%02x%02x%02x", sps[1], sps[2], sps[3]);
    if (sps && sps_len && pps && pps_len && sps_len <= 256 && pps_len <= 256 && f < sizeof fmtp) {
        char a[400], b[400];
        if (base64_encode(sps, sps_len, a, sizeof a) && base64_encode(pps, pps_len, b, sizeof b))
            f += (size_t)snprintf(fmtp + f, sizeof fmtp - f, ";sprop-parameter-sets=%s,%s", a, b);
    }
    if (f >= sizeof fmtp)
        return -1;
    int n = snprintf(dst, cap,
                     "v=0\r\n"
                     "o=- %u 1 IN IP4 %s\r\n"
                     "s=cctv-sd\r\n"
                     "c=IN IP4 0.0.0.0\r\n"
                     "t=0 0\r\n"
                     "a=control:*\r\n"
                     "a=range:npt=now-\r\n"
                     "m=video 0 RTP/AVP %u\r\n"
                     "a=rtpmap:%u H264/90000\r\n"
                     "a=fmtp:%u packetization-mode=1%s\r\n"
                     "a=framerate:%u\r\n"
                     "a=x-dimensions:%u,%u\r\n"
                     "a=control:track0\r\n",
                     (unsigned)sess_id, ip, RTP_PT_H264, RTP_PT_H264, RTP_PT_H264, fmtp, fps, width, height);
    return (n < 0 || (size_t)n >= cap) ? -1 : n;
}
