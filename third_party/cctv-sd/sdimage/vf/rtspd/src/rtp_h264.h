/* SPDX-License-Identifier: MIT */
/*
 * rtp_h264.h - RFC 6184 H.264 RTP packetizer (single NAL unit + FU-A, marker on the last packet
 * of the access unit) and RFC 4566 SDP for vf-rtspd.
 *
 * The packetization follows the third-party h264_rtp.c ("rtsp replacement/src/xmtap/h264_rtp.c"),
 * whose output was found bit-exact against RFC 6184 for 111/111 access units of real camera
 * captures (RTSP_REPLACEMENT_REVIEW_2.md section 6.4, "xm_rtspd positives"; tap review in the
 * follow-ups). Changes: NAL splitting by vf_ring.h's vf_h264_next_nal() (trailing zero bytes
 * stripped), the marker goes on the last packet of the access unit, the caller sees the RTP
 * timestamp it gets (RTP-Info), and packets are written into a caller buffer instead of a
 * callback, so a whole access unit can be queued (or dropped) atomically.
 */
#ifndef VF_RTP_H264_H
#define VF_RTP_H264_H

#include <stddef.h>
#include <stdint.h>

#define RTP_MAX_PAYLOAD 1400u    /* RTP payload bytes per packet (fits a 1500-byte MTU with IP/UDP) */
#define RTP_HDR         12u
#define RTP_PT_H264     96u

struct rtp_state {
    uint32_t ssrc;
    uint16_t seq;
    uint32_t ts_offset;
    uint32_t packets;
    uint64_t octets;           /* payload octets (RTCP SR) */
    uint32_t last_ts;
};

/* One packet produced by rtp_h264_au(): offset and length inside the output buffer. */
struct rtp_pkt { uint32_t off, len; };

/* Packetize one Annex-B access unit. Packets are written back to back into out (each starting
 * with its 12-byte RTP header) and described in pk[]. Returns the number of packets, or -1 when
 * out / pk are too small (nothing is consumed: the sequence number is unchanged). rtp_ts is the
 * timestamp all packets carry (90 kHz, with the session offset added by the caller). */
int rtp_h264_au(struct rtp_state *st, const uint8_t *au, uint32_t au_len, uint32_t rtp_ts,
                uint8_t *out, uint32_t out_cap, struct rtp_pkt *pk, int pk_cap);

/* Bytes rtp_h264_au() needs at most for an access unit of au_len bytes (for queue checks). */
uint32_t rtp_h264_bound(uint32_t au_len, int *npk);

/* SDP for one H.264 stream. sps/pps may be NULL (no sprop-parameter-sets then). Returns the
 * length, or -1 if dst is too small. */
int rtp_h264_sdp(char *dst, size_t cap, uint32_t sess_id, const char *ip, const uint8_t *sps, size_t sps_len,
                 const uint8_t *pps, size_t pps_len, unsigned width, unsigned height, unsigned fps);

#endif
