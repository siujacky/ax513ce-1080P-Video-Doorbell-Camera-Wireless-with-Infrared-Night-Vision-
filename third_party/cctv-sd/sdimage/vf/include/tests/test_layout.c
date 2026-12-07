/* SPDX-License-Identifier: MIT */
/* test_layout.c - print every shared-memory / wire layout; run.sh compares ARM32 and x86-64. */
#include "../vf_audio.h"
#include "../vf_frames.h"
#include "../hw/xm_mmz.h"
#include <stdio.h>

#define F(T, m) printf("%s.%s %zu %zu\n", #T, #m, offsetof(struct T, m), sizeof(((struct T *)0)->m))

int main(void)
{
    printf("vf_ring_hdr %zu\n", sizeof(struct vf_ring_hdr));
    F(vf_ring_hdr, magic); F(vf_ring_hdr, abi_major); F(vf_ring_hdr, abi_minor);
    F(vf_ring_hdr, hdr_size); F(vf_ring_hdr, slot_size); F(vf_ring_hdr, nslots);
    F(vf_ring_hdr, data_off); F(vf_ring_hdr, data_cap); F(vf_ring_hdr, file_size);
    F(vf_ring_hdr, kind); F(vf_ring_hdr, stream); F(vf_ring_hdr, clock_rate); F(vf_ring_hdr, gen);
    F(vf_ring_hdr, writer_pid); F(vf_ring_hdr, max_frame); F(vf_ring_hdr, created_mono_us);
    F(vf_ring_hdr, name); F(vf_ring_hdr, state); F(vf_ring_hdr, head_seq);
    F(vf_ring_hdr, reserve_pos); F(vf_ring_hdr, write_pos); F(vf_ring_hdr, key_seq);
    F(vf_ring_hdr, hb_mono_ms); F(vf_ring_hdr, frames); F(vf_ring_hdr, bytes_lo);
    F(vf_ring_hdr, bytes_hi); F(vf_ring_hdr, drop_oversize); F(vf_ring_hdr, drop_source);
    F(vf_ring_hdr, hot_rsv); F(vf_ring_hdr, desc_gen); F(vf_ring_hdr, width); F(vf_ring_hdr, height);
    F(vf_ring_hdr, fps_num); F(vf_ring_hdr, fps_den); F(vf_ring_hdr, bitrate_kbps);
    F(vf_ring_hdr, gop); F(vf_ring_hdr, pix_fmt); F(vf_ring_hdr, stride); F(vf_ring_hdr, channels);
    F(vf_ring_hdr, frame_samples); F(vf_ring_hdr, sps_len); F(vf_ring_hdr, pps_len);
    F(vf_ring_hdr, sps); F(vf_ring_hdr, pps); F(vf_ring_hdr, desc_rsv); F(vf_ring_hdr, rsv);
    printf("vf_ring_slot %zu\n", sizeof(struct vf_ring_slot));
    F(vf_ring_slot, seq); F(vf_ring_slot, flags); F(vf_ring_slot, off); F(vf_ring_slot, len);
    F(vf_ring_slot, pos); F(vf_ring_slot, src_seq); F(vf_ring_slot, pts); F(vf_ring_slot, mono_us);
    F(vf_ring_slot, meta);
    printf("vf_talk_hdr %zu\n", sizeof(struct vf_talk_hdr));
    F(vf_talk_hdr, magic); F(vf_talk_hdr, version); F(vf_talk_hdr, codec); F(vf_talk_hdr, flags);
    F(vf_talk_hdr, source); F(vf_talk_hdr, talker); F(vf_talk_hdr, seq); F(vf_talk_hdr, len);
    printf("xm_mmb_info %zu\n", sizeof(struct xm_mmb_info));
    F(xm_mmb_info, phys_addr); F(xm_mmb_info, size); F(xm_mmb_info, mapped);
    F(xm_mmb_info, prot_flags); F(xm_mmb_info, mmb_name); F(xm_mmb_info, mmz_name); F(xm_mmb_info, gfp);
    printf("constants %u %u %u %u %u\n", VF_RING_MAGIC, VF_TALK_MAGIC, VF_AI_FRAME_NV, VF_AI_CAP,
           VF_AUDIO_FRAME_SMP);
    return 0;
}
