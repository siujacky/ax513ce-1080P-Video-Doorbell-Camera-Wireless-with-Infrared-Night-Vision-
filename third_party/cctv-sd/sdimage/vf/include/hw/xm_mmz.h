/* SPDX-License-Identifier: MIT */
/*
 * hw/xm_mmz.h - media memory (MMZ) user interface of the stock xm_osal.ko, shared by vf-capture
 * (maps VB / ISP buffers) and vf-npu (allocates its NPU buffers). The ONLY place these facts live.
 *
 * Annotation grammar (hw/README.md; checked by tools/hwfacts.py):
 *   VERIFIED   ev="..."    evidence: binary + address, or a test on the camera
 *   UNVERIFIED check="..." what the xmtrace recording must show; src="..." where the value came from
 *   ioctl dev=...         an ioctl request; expect="+off:u32=value,..." = argument bytes to compare
 */
#ifndef VF_HW_XM_MMZ_H
#define VF_HW_XM_MMZ_H

#include <stdint.h>

#define XM_MMZ_DEV  "/dev/mmz_userdev"   /*@hw VERIFIED ev="xm_osal.ko creates it (STOCK_AUDIT.md 2.7); opened by swann_2505ac" */
#define XM_MMZ_BASE 0x3C300000u          /*@hw VERIFIED ev="S97media: insmod xm_osal mmz=anonymous,0,0x3c300000,61M; boot log '[sd] media: MMZ 0x3c300000 size 61M'" */
#define XM_MMZ_SIZE (61u << 20)          /*@hw VERIFIED ev="same; kernel cmdline mem=67M of 128 MiB DDR at 0x38000000" */

/* ioctl requests ('m' = 0x6d, 'd' = 0x64). The argument size is encoded in each number. */
#define XM_MMB_IOC_ALLOC         0xc0506d0au /*@hw UNVERIFIED ioctl dev=/dev/mmz_userdev src="third-party xmtap_abi.h (OpenIPC mpi_neo mmz_userdev.h)" check="vf-npu style allocation in the recording: arg 80 B, phys_addr in the MMZ window after the call" */
#define XM_MMB_IOC_FREE          0x40506d0cu /*@hw UNVERIFIED ioctl dev=/dev/mmz_userdev src="third-party xmtap_abi.h" check="paired with ALLOC in the recording" */
#define XM_MMB_IOC_USER_REMAP    0xc0506d14u /*@hw VERIFIED ioctl dev=/dev/mmz_userdev ev="swann_2505ac call site 0x49e4ac (tap review 2026-11-29)" */
#define XM_MMB_IOC_USER_REMAP_CACHED 0xc0506d15u /*@hw VERIFIED ioctl dev=/dev/mmz_userdev ev="swann_2505ac call site 0x49e4ac (tap review 2026-11-29)" */
#define XM_MMB_IOC_USER_UNMAP    0xc0506d16u /*@hw UNVERIFIED ioctl dev=/dev/mmz_userdev src="third-party xmtap_abi.h" check="seen after REMAP when the app unmaps" */
#define XM_MMB_IOC_VIRT_GET_PHYS 0xc0506d17u /*@hw UNVERIFIED ioctl dev=/dev/mmz_userdev src="third-party xmtap_abi.h" */
#define XM_MMB_IOC_FLUSH_DCACHE_DIRTY 0x400c6432u /*@hw UNVERIFIED ioctl dev=/dev/mmz_userdev src="third-party xmtap_abi.h" check="12-byte arg {phys, virt, size}; needed before the NPU reads a CPU-written cached buffer" */

#define XM_MMB_REMAP_PROT_APP    0x103u      /*@hw VERIFIED ev="value the app passes at 0x49e4ac (tap review)" check="meaning of the bits (prot vs flags) UNVERIFIED" */

/* struct mmb_info: size 80 VERIFIED (it is encoded in the request numbers); field layout
 * UNVERIFIED - from the third-party header; the recording's REMAP arguments decide. */
/*@hw-struct xm_mmb_info UNVERIFIED size=80 src="third-party xmtap_abi.h" check="REMAP in/out bytes: +0 phys in MMZ window, +8 size, +16 user address after the call" */
struct xm_mmb_info {
    uint32_t phys_addr;      /*  0 */ /*@hw UNVERIFIED */
    uint32_t align;          /*  4 */ /*@hw UNVERIFIED */
    uint32_t size;           /*  8 */ /*@hw UNVERIFIED */
    uint32_t order;          /* 12 */ /*@hw UNVERIFIED */
    uint32_t mapped;         /* 16 user virtual address (ARM32) */ /*@hw UNVERIFIED */
    uint32_t prot_flags;     /* 20 prot:8 | flags:12 bit field */ /*@hw UNVERIFIED */
    char     mmb_name[16];   /* 24 */ /*@hw UNVERIFIED */
    char     mmz_name[32];   /* 40 */ /*@hw UNVERIFIED */
    uint32_t gfp;            /* 72 */ /*@hw UNVERIFIED */
    uint32_t pad;            /* 76 */
};
_Static_assert(sizeof(struct xm_mmb_info) == ((XM_MMB_IOC_USER_REMAP >> 16) & 0x3fffu),
               "mmb_info size must match the request number");

/*@hw-struct xm_dirty_area UNVERIFIED size=12 src="third-party xmtap_abi.h" */
struct xm_dirty_area {
    uint32_t phys_start;     /* 0 */
    uint32_t virt_start;     /* 4 */
    uint32_t size;           /* 8 */
};
_Static_assert(sizeof(struct xm_dirty_area) == ((XM_MMB_IOC_FLUSH_DCACHE_DIRTY >> 16) & 0x3fffu),
               "dirty_area size must match the request number");

static inline int xm_mmz_contains(uint32_t phys, uint32_t len)
{
    return phys >= XM_MMZ_BASE && len <= XM_MMZ_SIZE && phys - XM_MMZ_BASE <= XM_MMZ_SIZE - len;
}

#endif /* VF_HW_XM_MMZ_H */
