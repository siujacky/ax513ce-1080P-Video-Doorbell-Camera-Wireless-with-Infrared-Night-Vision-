/* SPDX-License-Identifier: MIT */
/*
 * ax513_hw.h - AX513CE / AX520 (Board LP, Model M500) Linux 3.10.108 kernel ABI definitions.
 *
 * Every ioctl number, struct size, and GPIO pin below was verified directly from the stock
 * AX513CE Linux 3.10.108 kernel modules and HAL binary disassembly.
 */
#ifndef AX513_HW_H
#define AX513_HW_H

#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>

/* ------------------------------------------------------------------ Board GPIO pinout */
#define AX513_GPIO_IR_LED       3u    /* 0 = off, 1 = on */
#define AX513_GPIO_IRCUT_A      14u   /* IR-Cut H-bridge leg A (Day / IR-Cut ON pulse; ciapp @0x3836a) */
#define AX513_GPIO_AUDIO_AMP    17u   /* Audio subsystem / mic bias enable (1 = on) */
#define AX513_GPIO_SPK_MUTE     18u   /* Speaker PA enable (1 = unmuted/ON, 0 = muted/OFF; ciapp @0x1fd72) */
#define AX513_GPIO_IRCUT_B      21u   /* IR-Cut H-bridge leg B (Night / IR-Cut OFF pulse; ciapp @0x3839c) */
#define AX513_IRCUT_PULSE_MS    100u

/* ------------------------------------------------------------------ /dev/gpio */
#define AX513_DEV_GPIO          "/dev/gpio"
#define AX513_GPIO_IOCTL_WRITE  0xC0044901u
#define AX513_GPIO_IOCTL_READ   0xC0044902u
#define AX513_GPIO_IOCTL_SETDIR 0xC0044908u /* dir: 0 = output, 1 = input */

typedef struct {
    uint32_t pin;
    uint32_t value;
    uint32_t dir;
    uint32_t reserved;
} ax513_gpio_req_t;

_Static_assert(sizeof(ax513_gpio_req_t) == 16, "ax513_gpio_req_t must be 16 bytes");

/* ------------------------------------------------------------------ /dev/rf433 */
#define AX513_DEV_RF433         "/dev/rf433"
#define AX513_RF433_IOCTL_RING  1u

/* ------------------------------------------------------------------ /dev/watchdog */
#define AX513_DEV_WATCHDOG      "/dev/watchdog"
#define AX513_WDT_IOCTL_START   0x40084E00u
#define AX513_WDT_IOCTL_STOP    0x00004E02u
#define AX513_WDT_IOCTL_FEED    0x00004E03u

typedef struct {
    uint32_t timeout_ms;
    uint32_t reserved;
} ax513_wdt_cfg_t;

_Static_assert(sizeof(ax513_wdt_cfg_t) == 8, "ax513_wdt_cfg_t must be 8 bytes");

/* ------------------------------------------------------------------ /dev/eonet (XR806 MCU) */
#define AX513_DEV_EONET         "/dev/eonet"
#define AX513_NET_IFACE         "eonet"

/* Wire framing: 8-byte little-endian header followed immediately by payload_len bytes */
typedef struct {
    uint32_t msg_type;
    uint32_t payload_len;
} ax513_eonet_hdr_t;

_Static_assert(sizeof(ax513_eonet_hdr_t) == 8, "ax513_eonet_hdr_t must be 8 bytes");

/* Verified XR806 <-> Linux message types (HalWifi.c dispatch table @ 0x352a28) */
#define EONET_MSG_BLE_MODE        0x03u  /* Linux -> XR806 (1B: 1=BLE pair, 0=normal STA, 2=err) */
#define EONET_MSG_GET_WIFI_DATA   0x03u  /* XR806 -> Linux (137B) */
#define EONET_MSG_WIFI_CONNECT    0x04u  /* Linux -> XR806 (96B: ssid[32] + pass[64], or 128B) */
#define EONET_MSG_PIR_LEVEL       0x05u  /* Linux -> XR806 (1B: 0=off, 1=low, 2=med, 3=high; ciapp @0x27324) */
#define EONET_MSG_SET_MODE        0x05u  /* Legacy alias for EONET_MSG_PIR_LEVEL */
#define EONET_MSG_POWER_OFF       0x06u  /* Linux -> XR806 (0B): power-off/shutdown SoC (ciapp @0x27574/0x2eeda) */
#define EONET_MSG_DISCONNECT      0x06u  /* Legacy alias (CAUTION: cuts SoC power on stock XR806!) */
#define EONET_MSG_TELEMETRY       0x07u  /* Poll (0B) / Resp (>=34B: bat, rssi, whiteLight) */
#define EONET_MSG_RTC_SYNC        0x0Eu  /* Linux -> XR806 (6B: yr-2000, mon, day, hr, min, sec) */
#define EONET_MSG_SLEEP_REQ       0x12u  /* Linux -> XR806 (0B): allow low-power sleep */
#define EONET_MSG_LED_CTRL        0x13u  /* Linux -> XR806 (2B: {red_state, blue_state}; ciapp @0x2759c & LedManager @0x38e9c) */
#define EONET_MSG_NET_DATA        0x14u  /* XR806 -> Linux (36B: ip/mask/gw/dns[4]/mac/state) */
#define EONET_MSG_EVENT_WAKE      0x15u  /* XR806 -> Linux: doorbell RING / PIR / wake event (ciapp @0x27e30) */
#define EONET_MSG_HOST_READY      0x19u  /* Linux -> XR806 (0B): sent immediately on startup */
#define EONET_MSG_BLE_RX          0x1Au  /* XR806 -> Linux: BLE GATT write payload (ciapp @0x3745c; verified live RF!) */
#define EONET_MSG_WHITE_LIGHT     0x1Bu  /* Bidir (1B): white light state (ciapp @0x275bc) */
#define EONET_MSG_KEEPALIVE_REQ   0x1Cu  /* XR806 -> Linux: keepalive ping (reply 0x1D!) */
#define EONET_MSG_KEEPALIVE_ACK   0x1Du  /* Linux -> XR806 (0B): keepalive ACK / stay awake */
#define EONET_MSG_BLE_TX          0x1Eu  /* Linux -> XR806: BLE GATT notify/status response */
#define EONET_MSG_EVENT_PIR       0x20u  /* XR806 -> Linux: PIR motion event */
#define EONET_MSG_EVENT_USB       0x21u  /* XR806 -> Linux: USB detect / power event */
#define EONET_MSG_REBOOT_SOC      0x22u  /* Linux -> XR806 (0B): immediate hard-reboot of AX513CE (wakeup_type=7; ciapp @0x2760c) */
#define EONET_MSG_WIFI_RESET      0x22u  /* Legacy alias (CAUTION: hard-reboots AX513CE immediately on stock XR806!) */
#define EONET_MSG_PIR_LIMIT       0x23u  /* Linux -> XR806 (12B: check_sec, check_cnt, sleep_sec; ciapp @0x27628) */

/* XR806 wakeup_type / EONET_MSG_EVENT_WAKE (0x15) event codes */
#define AX513_WAKE_EVENT_PIR      2u
#define AX513_WAKE_EVENT_RING     3u
#define AX513_WAKE_EVENT_QRCODE   5u     /* Doorbell button long-press / pairing mode wakeup */
#define AX513_WAKE_EVENT_BAT_LOW  8u
#define AX513_WAKE_EVENT_USB      9u
#define EONET_MSG_BLE_SCAN_CTRL   0x40u  /* Phase-2 Linux -> XR806 (8B): BLE central scan ctrl */
#define EONET_MSG_BLE_SCAN_RESULT 0x41u  /* Phase-2 XR806 -> Linux (64B): BLE/iBeacon scan hit */
#define EONET_MSG_IBEACON_CFG     0x42u  /* Phase-2 Linux -> XR806 (28B): iBeacon advertise cfg */
#define EONET_MSG_RF433_TX        0x43u  /* Phase-2 Linux -> XR806 (8B): EV1527 433 MHz TX */
#define EONET_MSG_SOFTAP_CFG      0x44u  /* Phase-2 Linux -> XR806 (112B): SoftAP + DHCP config */
#define EONET_MSG_SOFTAP_STATUS   0x45u  /* Phase-2 XR806 -> Linux (44B): SoftAP active/IP/SSID */
#define EONET_MSG_CAPABILITIES    0x46u  /* Phase-2 Bidir: query (0B) / reply (16B capability mask) */
#define EONET_MSG_LED_PWM         0x47u  /* Phase-2 Linux -> XR806 (4B: red_duty, blue_duty, freq_hz_lo, hi) */
#define EONET_MSG_USER_CMD        0x3E6u /* Bidir: text/vendor user command */

/* Verified stock ciapp LedManager.cpp (0x29490 [1,0]=Blue, 0x372ba [3,1]=Red blink)
 * and live AX513CE XR806 silicon: EONET_MSG_LED_CTRL (0x13) [red, blue] is ACTIVE-LOW!
 *   0 = SOLID ON, 1 = OFF, 2 = SLOW BLINK, 3 = FAST BLINK
 *   [1,1]=Off, [0,1]=Red, [1,0]=Blue, [0,0]=Purple (Red+Blue) */
#define AX513_LED_SOLID           0u
#define AX513_LED_OFF             1u
#define AX513_LED_BLINK_SLOW      2u     /* ~800 ms period */
#define AX513_LED_BLINK_FAST      3u     /* ~400 ms period */

#define XR806_CAP_SOFTAP          (1u << 0)
#define XR806_CAP_BLE_SCAN        (1u << 1)
#define XR806_CAP_IBEACON         (1u << 2)
#define XR806_CAP_RF433           (1u << 3)
#define XR806_CAP_LED_PWM         (1u << 4)

typedef struct __attribute__((packed)) {
    uint32_t check_sec;
    uint32_t check_cnt;
    uint32_t sleep_sec;
} ax513_eonet_pir_limit_t;

_Static_assert(sizeof(ax513_eonet_pir_limit_t) == 12, "ax513_eonet_pir_limit_t must be 12 bytes");

typedef struct __attribute__((packed)) {
    uint8_t wlan_mode;       /* +0 */
    uint8_t ip[4];           /* +1 */
    uint8_t netmask[4];      /* +5 */
    uint8_t gateway[4];      /* +9 */
    uint8_t dns[4][4];       /* +13..+28 */
    uint8_t mac[6];          /* +29..+34 */
    uint8_t connect_state;   /* +35: 1 = connected */
} ax513_eonet_netinfo_t;

_Static_assert(sizeof(ax513_eonet_netinfo_t) == 36, "ax513_eonet_netinfo_t must be 36 bytes");

typedef struct __attribute__((packed)) {
    char ssid[32];
    char password[64];
} ax513_eonet_wifi_cfg_t;

_Static_assert(sizeof(ax513_eonet_wifi_cfg_t) == 96, "ax513_eonet_wifi_cfg_t must be 96 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  enable;
    uint8_t  channel;
    uint8_t  hidden;
    uint8_t  max_sta;
    uint8_t  ap_ip[4];
    uint8_t  ap_mask[4];
    uint8_t  dhcp_start[4];
    uint8_t  dhcp_end[4];
    char     ssid[32];
    char     password[60];
} ax513_eonet_softap_cfg_t;

_Static_assert(sizeof(ax513_eonet_softap_cfg_t) == 112, "ax513_eonet_softap_cfg_t must be 112 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  active;
    uint8_t  channel;
    uint8_t  sta_count;
    uint8_t  reserved;
    uint8_t  ap_ip[4];
    uint8_t  ap_mask[4];
    char     ssid[32];
} ax513_eonet_softap_status_t;

_Static_assert(sizeof(ax513_eonet_softap_status_t) == 44, "ax513_eonet_softap_status_t must be 44 bytes");

typedef struct __attribute__((packed)) {
    uint32_t magic;       /* 0x36303858u = "X806" */
    uint16_t proto_ver;   /* 2 */
    uint16_t reserved;
    uint32_t caps_mask;   /* XR806_CAP_* bitmask */
    uint32_t fw_version;  /* e.g. 0x00020000 */
} ax513_eonet_caps_t;

_Static_assert(sizeof(ax513_eonet_caps_t) == 16, "ax513_eonet_caps_t must be 16 bytes");
#define XR806_CAPS_MAGIC 0x36303858u

typedef struct __attribute__((packed)) {
    uint8_t  enable;
    uint8_t  active;
    uint16_t interval_ms;
    uint16_t window_ms;
    uint8_t  ibeacon_only;
    uint8_t  reserved;
} ax513_eonet_ble_scan_ctrl_t;

_Static_assert(sizeof(ax513_eonet_ble_scan_ctrl_t) == 8, "ax513_eonet_ble_scan_ctrl_t must be 8 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  addr[6];
    uint8_t  addr_type;
    int8_t   rssi;
    uint8_t  is_ibeacon;
    int8_t   ibeacon_tx_pwr;
    uint16_t ibeacon_major;
    uint16_t ibeacon_minor;
    uint8_t  ibeacon_uuid[16];
    char     name[32];
    uint8_t  reserved[2];
} ax513_eonet_ble_scan_result_t;

_Static_assert(sizeof(ax513_eonet_ble_scan_result_t) == 64, "ax513_eonet_ble_scan_result_t must be 64 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  enable;
    int8_t   tx_power_1m;
    uint16_t major;
    uint16_t minor;
    uint16_t interval_ms;
    uint8_t  uuid[16];
    uint8_t  reserved[4];
} ax513_eonet_ibeacon_cfg_t;

_Static_assert(sizeof(ax513_eonet_ibeacon_cfg_t) == 28, "ax513_eonet_ibeacon_cfg_t must be 28 bytes");

/* ------------------------------------------------------------------ Subcore / MBX / SYS / MMZ */
#define AX513_DEV_SUBCORE         "/dev/subcore"
#define AX513_SUBCORE_POWEROFF    0x00005300u
#define AX513_SUBCORE_FREEMEM     0x00005301u

#define AX513_DEV_MBX             "/dev/mbx"
#define AX513_MBX_CREATE          0x40207A00u
#define AX513_MBX_DESTROY         0x40207A01u

#define AX513_DEV_SYS             "/dev/sys"
#define AX513_MDK_VERSION         "[AX520_MDK_V1.1.0.1 B020 Release], code:aaa590e8-dirty-runner"
#define AX513_SYS_INIT            0xC0486300u
#define AX513_SYS_EXIT            0xC0486301u
#define AX513_SYS_WRITEREG        0x40106302u
#define AX513_SYS_READREG         0xC0106303u
#define AX513_SYS_BIND            0x40186304u
#define AX513_SYS_UNBIND          0x40186305u

#define AX513_SYS_MOD_VPS         4u
#define AX513_SYS_MOD_VENC        5u

#define AX513_MBX_RECV            0xC02C7A03u

#define AX513_DEV_BASE            "/dev/base"
#define AX513_BASE_MBUF_SET_CONF  0x41444400u
#define AX513_BASE_MBUF_GET_CONF  0xC1444401u
#define AX513_BASE_MBUF_INIT      0x00004402u
#define AX513_BASE_MBUF_EXIT      0x00004403u

#define AX513_DEV_PM              "/dev/pm"
#define AX513_PM_SET_CLK_CFG      0xC0085606u
#define AX513_PM_GET_CLK_CFG      0xC1305607u

#define AX513_DEV_VI              "/dev/vi"
#define AX513_VI_SET_DEV          0xC0044100u /* arg = (uintptr_t)dev BY VALUE */
#define AX513_VI_SET_DEV_ATTR     0xC0AC4101u
#define AX513_VI_ENABLE_DEV       0x00004103u
#define AX513_VI_SET_WORKMODE     0xC0204105u
#define AX513_VI_SET_MIPI_ATTR    0xC048410Au

#define AX513_DEV_ISP             "/dev/isp"
#define AX513_ISP_SET_DEV         0x40047300u /* arg = (uintptr_t)dev BY VALUE */
#define AX513_ISP_INIT_DEV        0x40047301u /* arg = (uintptr_t)dev BY VALUE */
#define AX513_ISP_SET_PUBATTR     0x40187303u
#define AX513_ISP_SET_CSCCDS      0x40547320u /* 84B CSC/CDS RGB->YUV 3x3 matrix (ciapp @0xabab0, ADAPT_CSCCDS_Run) */
#define AX513_ISP_GET_CSCCDS      0xC0547321u /* 84B CSC/CDS readback (ciapp @0xabb24) */
#define AX513_ISP_SET_AWES_WIN    0x4018733Eu
#define AX513_ISP_SET_FASTBOOT    0x40047353u

/* ------------------------------------------------------------------ /dev/osd (Hardware Video OSD) */
/* Verified from stock ciapp NI_MDK_OSD_* (0xa9f44..0xaa418) & IAS_OSD_DrawRect (0x213a0..0x21a80) */
#define AX513_DEV_OSD             "/dev/osd"
#define AX513_OSD_SET_HANDLE      0xC0046F02u /* arg = handle (1..127, or 0x400 for handle 0) BY VALUE */
#define AX513_OSD_SET_PALETTE     0xC0086F03u /* 8B { pChn, pPalette } */
#define AX513_OSD_SET_LAYER_PAL   0xC0086F04u /* 12B { pChn, pPalette, u8 layer } */
#define AX513_OSD_GET_PALETTE     0xC0086F05u
#define AX513_OSD_GET_LAYER_PAL   0xC0086F06u
#define AX513_OSD_CREATE          0x40106F07u /* 16B ax513_osd_create_t */
#define AX513_OSD_DESTROY         0x00006F08u /* no arg */
#define AX513_OSD_GET_BUFFER      0xC00C6F09u /* 12B ax513_osd_buf_t */
#define AX513_OSD_PAINT_TO_CHN    0xC00C6F0Au /* 12B ax513_osd_paint_req_t */
#define AX513_OSD_CLEAR_FROM_CHN  0xC00C6F0Bu /* 12B ax513_osd_paint_req_t */

#define AX513_OSD_FMT_2BIT        0u          /* 2-bpp indexed palette (4 pixels / byte) */

typedef struct {
    uint32_t ePixelFormat;  /* +0x00: 0 = 2-bit indexed */
    uint32_t u32BufNum;     /* +0x04: 1 */
    uint32_t u32Reserved;   /* +0x08: 0 */
    uint32_t bCache;        /* +0x0C: 0 = uncached (/dev/mem mmap), 1 = cached */
} ax513_osd_create_t;

_Static_assert(sizeof(ax513_osd_create_t) == 16, "ax513_osd_create_t must be 16 bytes");

typedef struct {
    uint32_t u32PhysAddr;   /* +0x00: OUT from kernel */
    uint32_t pVirAddr;      /* +0x04: userspace virtual ptr */
    uint32_t u32Size;       /* +0x08: IN/OUT byte size = (W >> 2) * H for 2-bit */
} ax513_osd_buf_t;

_Static_assert(sizeof(ax513_osd_buf_t) == 12, "ax513_osd_buf_t must be 12 bytes");

typedef struct {
    uint32_t enModId;       /* +0x00: AX513_SYS_MOD_VPS (4) */
    uint32_t s32DevId;      /* +0x04: VPS group (0) */
    uint32_t s32ChnId;      /* +0x08: VPS channel (0=HD, 1=SD, 2=JPEG) */
} ax513_osd_chn_t;

_Static_assert(sizeof(ax513_osd_chn_t) == 12, "ax513_osd_chn_t must be 12 bytes");

typedef struct {
    uint8_t u8Alpha;        /* 0 = transparent, 31 (0x1F) = opaque */
    uint8_t u8Y;
    uint8_t u8U;
    uint8_t u8V;
} ax513_osd_color_t;

typedef struct {
    ax513_osd_color_t astPalette[16]; /* 64 bytes */
} ax513_osd_palette_t;

_Static_assert(sizeof(ax513_osd_palette_t) == 64, "ax513_osd_palette_t must be 64 bytes");

typedef struct {
    uint32_t pChn;          /* +0x00: ptr to ax513_osd_chn_t */
    uint32_t pPalette;      /* +0x04: ptr to ax513_osd_palette_t */
    uint8_t  u8Layer;       /* +0x08: layer index (1) */
    uint8_t  u8Pad[3];
} ax513_osd_layer_pal_req_t;

_Static_assert(sizeof(ax513_osd_layer_pal_req_t) == 12, "ax513_osd_layer_pal_req_t must be 12 bytes");

typedef struct {
    uint32_t bShow;         /* +0x00: 1 */
    uint32_t u32Width;      /* +0x04: region width (e.g. 1920 or 640) */
    uint32_t u32Height;     /* +0x08: region height (e.g. 1080 or 360) */
    int32_t  s32StartX;     /* +0x0C: 0 */
    int32_t  s32StartY;     /* +0x10: 0 */
    uint32_t u32Layer;      /* +0x14: 1 */
    uint32_t u32AlphaMode;  /* +0x18: 1 (pixel palette alpha) */
    uint32_t u32Reserved[9];/* +0x1C..+0x3C: u32RegionAlpha, bInvert, enInvertBlkMode, bOutSide, bResHide... = 0 */
} ax513_osd_disp_attr_t;

_Static_assert(sizeof(ax513_osd_disp_attr_t) == 64, "ax513_osd_disp_attr_t must be 64 bytes");

typedef struct {
    uint32_t pChn;          /* +0x00: ptr to ax513_osd_chn_t */
    uint32_t pDispAttr;     /* +0x04: ptr to ax513_osd_disp_attr_t */
    uint32_t u32TimeoutMs;  /* +0x08: 1000 */
} ax513_osd_paint_req_t;

_Static_assert(sizeof(ax513_osd_paint_req_t) == 12, "ax513_osd_paint_req_t must be 12 bytes");

#define AX513_DEV_MMZ             "/dev/mmz_userdev"
#define AX513_MMZ_ALLOC           0xC04C6D0Au
#define AX513_MMZ_FREE            0x404C6D0Cu
#define AX513_MMZ_REMAP_NOCACHE   0xC04C6D14u
#define AX513_MMZ_REMAP_CACHED    0xC04C6D15u
#define AX513_MMZ_UNMAP           0xC04C6D16u
#define AX513_MMZ_FLUSH_CACHE     0x400C6328u

/* ------------------------------------------------------------------ /dev/venc & /dev/vps */
#define AX513_DEV_VENC            "/dev/venc"
#define AX513_VENC_SET_CHN        0x40044200u /* arg = (uintptr_t)chn BY VALUE */
#define AX513_VENC_CREATE_CHN     0x407C4203u
#define AX513_VENC_DESTROY_CHN    0x00004204u
#define AX513_VENC_RESET_CHN      0x00004205u
#define AX513_VENC_START_RECV     0x00004206u /* continuous receive (no arg) */
#define AX513_VENC_START_RECV_EX  0x40044207u /* &u32RecvPicNum (e.g. 1 for JPEG) */
#define AX513_VENC_STOP_RECV      0x00004208u /* stop receive (no arg) */
#define AX513_VENC_GET_STREAM     0xC008420Bu
#define AX513_VENC_REL_STREAM     0xC0A8420Cu
#define AX513_VENC_GET_BUF_INFO   0xC008420Du
#define AX513_VENC_MAKE_IFRAME    0x4004420Eu
#define AX513_VENC_GET_BUF_MODE   0xC004422Au
#define AX513_VENC_REQ_IDR        0x40044229u

#define AX513_VENC_MAX_PACKS      3u
#define AX513_VENC_FTYPE_IDR      0xFDu
#define AX513_PT_JPEG             0x1Au
#define AX513_PT_H264             0x60u
#define AX513_PT_H265             0x109u

/* Verified 168-byte (0xA8) NI_MDK_VENC stream packet layout */
typedef struct {
    uint32_t u32PackNum;                     /* 0x00 */
    uint32_t au32PackLen[3];                 /* 0x04..0x0C */
    uint32_t au32PackPhys[3];                /* 0x10..0x18 */
    uint32_t au32PackVirt[3];                /* 0x1C..0x24 */
    uint32_t au32PackOffset[3];              /* 0x28..0x30 */
    uint32_t u32FrameType;                   /* 0x34 (0xFD = IDR) */
    uint32_t u32Reserved0[3];                /* 0x38..0x40 */
    uint32_t u32Seq;                         /* 0x44 */
    uint32_t u32Reserved1[2];                /* 0x48..0x4C */
    uint64_t u64Pts;                         /* 0x50 (microseconds) */
    uint32_t u32Reserved2[2];                /* 0x58..0x5C */
    uint32_t u32CuInfoEn;                    /* 0x60 */
    uint32_t u32Reserved3[17];               /* 0x64..0xA4 */
} ax513_venc_stream_t;

_Static_assert(sizeof(ax513_venc_stream_t) == 0xA8, "ax513_venc_stream_t must be 168 bytes");
_Static_assert(offsetof(ax513_venc_stream_t, u32FrameType) == 0x34, "u32FrameType offset");
_Static_assert(offsetof(ax513_venc_stream_t, u32Seq) == 0x44, "u32Seq offset");
_Static_assert(offsetof(ax513_venc_stream_t, u64Pts) == 0x50, "u64Pts offset");

typedef struct {
    uint32_t phys_addr;
    uint32_t size;
} ax513_venc_bufinfo_t;

_Static_assert(sizeof(ax513_venc_bufinfo_t) == 8, "ax513_venc_bufinfo_t must be 8 bytes");

/* ------------------------------------------------------------------ /dev/vps (YUV frames) */
#define AX513_DEV_VPS             "/dev/vps"
#define AX513_VPS_CHN_ID(g, c)    ((((uint32_t)(g)) << 8) | ((uint32_t)(c)))
#define AX513_VPS_SET_CHN         0x40044500u /* arg = (uintptr_t)((grp<<8)|chn) BY VALUE */
#define AX513_VPS_SET_GRP_ATTR    0x40404501u
#define AX513_VPS_ENABLE_CHN      0x00004505u
#define AX513_VPS_SET_CHN_ATTR    0x4054450Fu
#define AX513_VPS_GET_FRAME       0xC0084511u
#define AX513_VPS_REL_FRAME       0xC0B84512u
#define AX513_VPS_SET_GRP_WMODE   0xC0044516u

/* Verified from stock ciapp 0x212fc (memcpy +0x18, 80B), 0x83f5a (DVP src descriptors),
 * and live AX513CE silicon VPS ch4 frames:
 *   +0x18: u32Width (480), +0x1C: u32Height (320), +0x20: u32Field (0)
 *   +0x24: u32PixelFormat (0x17 = NV12 / YUV420SP)
 *   +0x28: u32PhysAddr[0..2] (0=Y e.g. 0x1296e000, 1=UV, 2=V), +0x34: u32VirtAddr[0..2]
 *   +0x40: u32Stride[0..2] (e.g. 480 for 480x320) */
typedef struct {
    uint32_t u32PoolId;                      /* 0x00 */
    uint32_t u32Size;                        /* 0x04 */
    uint32_t u32Reserved0[4];                /* 0x08..0x14 */
    uint32_t u32Width;                       /* 0x18 */
    uint32_t u32Height;                      /* 0x1C */
    uint32_t u32Field;                       /* 0x20 (enField / enVideoFormat) */
    uint32_t u32PixelFormat;                 /* 0x24 (0x17 = NV12 / YUV420SP) */
    uint32_t u32PhysAddr[3];                 /* 0x28..0x30 (0=Y, 1=UV, 2=V) */
    uint32_t u32VirtAddr[3];                 /* 0x34..0x3C */
    uint32_t u32Stride[3];                   /* 0x40..0x48 (0=Y stride, 1=UV stride) */
    uint32_t u32Tail[27];                    /* 0x4C..0xB4 */
} ax513_vps_frame_t;

_Static_assert(sizeof(ax513_vps_frame_t) == 0xB8, "ax513_vps_frame_t must be 184 bytes");
_Static_assert(offsetof(ax513_vps_frame_t, u32Width) == 0x18, "u32Width offset");
_Static_assert(offsetof(ax513_vps_frame_t, u32PixelFormat) == 0x24, "u32PixelFormat offset");
_Static_assert(offsetof(ax513_vps_frame_t, u32PhysAddr) == 0x28, "u32PhysAddr offset");
_Static_assert(offsetof(ax513_vps_frame_t, u32Stride) == 0x40, "u32Stride offset");

/* ------------------------------------------------------------------ Audio (/dev/ai, /dev/ao, /dev/aenc, /dev/adec, /dev/CODEC) */
#define AX513_DEV_AI              "/dev/ai"
#define AX513_DEV_AO              "/dev/ao"
#define AX513_DEV_AENC            "/dev/aenc"
#define AX513_DEV_ADEC            "/dev/adec"
#define AX513_DEV_CODEC           "/dev/CODEC"

#define AX513_AUDIO_INIT          0x00004301u
#define AX513_AUDIO_DEINIT        0x00004302u
#define AX513_AUDIO_SET_WORKMODE  0x40044303u
#define AX513_AI_SET_PUBATTR      0x40204305u
#define AX513_AI_GET_PUBATTR      0xC0204306u
#define AX513_AO_SET_PUBATTR      0x40204307u
#define AX513_AO_GET_PUBATTR      0xC0204308u
#define AX513_AENC_CREATE_CHN     0x40104309u
#define AX513_AENC_DESTROY_CHN    0x0000430Au
#define AX513_AENC_START          0x0000430Bu
#define AX513_AENC_STOP           0x0000430Cu
#define AX513_AENC_GET_STREAM     0xC030430Du
#define AX513_AENC_REL_STREAM     0xC028430Eu
#define AX513_ADEC_CREATE_CHN     0x4010430Fu
#define AX513_ADEC_DESTROY_CHN    0x00004310u
#define AX513_ADEC_START          0x00004311u
#define AX513_ADEC_STOP           0x00004312u
#define AX513_ADEC_SEND_STREAM    0xC0284313u
#define AX513_ADEC_REQ_BUF        0xC0304314u
#define AX513_AENC_BIND_CHN       0x40044321u
#define AX513_ADEC_BIND_CHN       0x40044322u
#define AX513_AENC_SET_NODES      0xC0044323u
#define AX513_ADEC_SET_NODES      0xC0044325u

#define AX513_CODEC_SET_PUBATTR   0x40245700u /* 36 bytes */
#define AX513_CODEC_GET_PUBATTR   0xC0245701u /* 36 bytes */
#define AX513_CODEC_SET_GAIN      0x400C5702u /* 12 bytes */
#define AX513_CODEC_GET_GAIN      0xC00C5703u /* 12 bytes */
#define AX513_CODEC_SET_ADC_EXT   0x40145707u /* 20 bytes: { dem, dwa, inv, hpf, pop } */
#define AX513_CODEC_GET_ADC_EXT   0xC0145708u /* 20 bytes */
#define AX513_CODEC_SET_DAC_EXT   0x40185709u /* 24 bytes: { dem, dwa, inv, deemph, pop, mix } */
#define AX513_CODEC_GET_DAC_EXT   0xC018570Au /* 24 bytes */
#define AX513_CODEC_SET_ADC_EN    0x4008570Bu /* 8 bytes: { chn_id (0=R,1=L), en } */
#define AX513_CODEC_SET_DAC_EN    0x4008570Cu /* 8 bytes: { chn_id (0=R,1=L), en } */

#define AX513_AUDIO_PT_LPCM       0x322u
#define AX513_AUDIO_SAMPLE_RATE   8000u       /* 8 kHz G.711 PCMU ring / RTSP ABI */
#define AX513_AUDIO_HW_RATE       16000u      /* 16 kHz wideband hardware AO/AI/CODEC (matches stock ciapp) */
#define AX513_AUDIO_PERIOD_MS     20u
#define AX513_AUDIO_FRAME_SAMPLES 160u        /* 20ms @ 8kHz */
#define AX513_AUDIO_HW_SAMPLES    320u        /* 20ms @ 16kHz (640B PCM16) */

typedef struct {
    uint32_t work_mode;     /* +0x00: 0 = I2S_MASTER */
    uint32_t sample_rate;   /* +0x04: 8000 Hz */
    uint32_t sample_edge;   /* +0x08: 0 = positive, 1 = negative */
    uint32_t bit_width;     /* +0x0C: 16 (valid: 8,16,20,24,32) */
    uint32_t lrck_choose;   /* +0x10: 0 */
    uint32_t bclk_choose;   /* +0x14: 0 */
    uint32_t mclk_hz;       /* +0x18: 12288000 */
    uint32_t audio_mode;    /* +0x1C: 0 = I2S normal (1 = TDM 32-bit) */
} ax513_audio_pubattr_t;

_Static_assert(sizeof(ax513_audio_pubattr_t) == 32, "ax513_audio_pubattr_t must be 32 bytes");

typedef struct {
    uint32_t pt_type;       /* +0x00: 0x322 = LPCM */
    uint32_t packet_period; /* +0x04: ms (20ms @ 8kHz 16-bit = 320B) */
    uint32_t phys_addr;     /* +0x08: OUT from CREATE_CHN */
    uint32_t pool_size;     /* +0x0C: OUT from CREATE_CHN */
} ax513_audio_chnattr_t;

_Static_assert(sizeof(ax513_audio_chnattr_t) == 16, "ax513_audio_chnattr_t must be 16 bytes");

/* ------------------------------------------------------------------ /dev/dvp (Hardware NV12->RGB+Norm DMA) */
/* Verified from stock ciapp 0xaa7e4 (SetCsc) & 0xaa6dc (DoCmd) and live AX513CE silicon */
#define AX513_DEV_DVP             "/dev/dvp"
#define AX513_DVP_DO_CMD          0xC0247700u /* 36B req: { cmd_array_ptr, handle_ptr, ... } */
#define AX513_DVP_SET_CSC         0x401C7702u /* 28B uint32_t[7]: BT.601 YUV->RGB matrix */

/* ------------------------------------------------------------------ /dev/i2c-dev-0 (GC2083 Sensor I2C) */
/* Verified from stock ciapp 0x5a7d0 (write) & 0x5a8d0 (read) and live GC2083 chip ID 0x2083 */
#define AX513_DEV_I2C0            "/dev/i2c-dev-0"
#define AX513_I2C_READ            0xC0107600u /* 16B ax513_i2c_msg_t */
#define AX513_I2C_WRITE           0x40107601u /* 16B ax513_i2c_msg_t */
#define AX513_GC2083_SLAVE        0x6Eu       /* 8-bit I2C addr from fastboot_cfg.bin (+0x28) */

typedef struct {
    uint16_t addr;     /* 8-bit I2C slave addr (0x6E for GC2083) */
    uint16_t count;    /* number of reg/val pairs */
    uint32_t reg_ptr;  /* pointer to reg addr array (uint16_t[] for mode=2) */
    uint32_t val_ptr;  /* pointer to val array (uint8_t[] / uint32_t for single) */
    uint8_t  flags;    /* bits 0..2: 2 = 16-bit reg / 8-bit val, 0 = 8-bit / 8-bit */
    uint8_t  pad[3];
} ax513_i2c_msg_t;

_Static_assert(sizeof(ax513_i2c_msg_t) == 16, "ax513_i2c_msg_t must be 16 bytes");

/* ------------------------------------------------------------------ /dev/usb_s_gadget (AXU1) */
#define AX513_DEV_USB_GADGET      "/dev/usb_s_gadget"
#define AX513_USB_VID             0x18D1u
#define AX513_USB_PID             0x0001u
#define AX513_USB_MAGIC           0x31555841u /* "AXU1" LE */
#define AX513_USB_MAX_PAYLOAD     65536u

enum ax513_usb_cmd {
    AXU_CMD_PING         = 0x01,
    AXU_CMD_INFO         = 0x02,
    AXU_CMD_EXEC         = 0x03,
    AXU_CMD_PULL         = 0x04,
    AXU_CMD_PUSH_START   = 0x05,
    AXU_CMD_PUSH_DATA    = 0x06,
    AXU_CMD_PUSH_FINISH  = 0x07,
    AXU_CMD_FLASH_START  = 0x10,
    AXU_CMD_FLASH_DATA   = 0x11,
    AXU_CMD_FLASH_COMMIT = 0x12,
    AXU_CMD_REBOOT       = 0x20,
    AXU_RESP_OK          = 0x80,
    AXU_RESP_ERR         = 0x81,
    AXU_RESP_DATA        = 0x82
};

typedef struct __attribute__((packed)) {
    uint32_t magic;       /* AX513_USB_MAGIC */
    uint8_t  cmd;         /* enum ax513_usb_cmd */
    uint8_t  flags;
    uint16_t seq;
    uint32_t len;         /* payload length (<= AX513_USB_MAX_PAYLOAD) */
    uint32_t crc32;       /* IEEE CRC32 over payload bytes */
} ax513_usb_hdr_t;

_Static_assert(sizeof(ax513_usb_hdr_t) == 16, "ax513_usb_hdr_t must be 16 bytes");

/* MTD flash layout (16 MiB XM25QH128C) */
#define AX513_ROOTFS_MAX_BYTES    (3648u * 1024u) /* mtd2 / mtd4 = 3,735,552 B */
#define AX513_ERASE_BLOCK_SIZE    65536u          /* 64 KiB */

/* ------------------------------------------------------------------ /dev/mmz_userdev structs */
/* Verified from master_vmlinux.bin _do_mmb_alloc (0xc000b568) & mmz_userdev_ioctl (0xc000c34c):
 *   +0x18 (16B): mmb_name (block label)
 *   +0x28 (32B): mmz_name (MMZ zone name; "" selects default "anonymous" 28 MiB pool) */
typedef struct {
    uint32_t phys_addr;   /* +0x00 */
    uint32_t align;       /* +0x04 */
    uint32_t size;        /* +0x08 */
    uint32_t reserved0;   /* +0x0C */
    uint32_t mapped;      /* +0x10 virtual pointer (32-bit on ARMv7) */
    uint32_t prot_flags;  /* +0x14 prot(low 8) | (map_flags << 8), e.g. 0x103 */
    char     mmb_name[16];/* +0x18 block name (max 15 chars) */
    char     mmz_name[32];/* +0x28 zone name ("" or "anonymous") */
    uint32_t reserved1;   /* +0x48 gfp flags */
} ax513_mmb_info_t;

_Static_assert(sizeof(ax513_mmb_info_t) == 76, "ax513_mmb_info_t must be 76 bytes");
_Static_assert(offsetof(ax513_mmb_info_t, mmb_name) == 0x18, "mmb_name must be at +0x18");
_Static_assert(offsetof(ax513_mmb_info_t, mmz_name) == 0x28, "mmz_name must be at +0x28");

typedef struct {
    uint32_t phys_addr;
    uint32_t virt_addr;
    uint32_t size;
} ax513_mmz_flush_t;

_Static_assert(sizeof(ax513_mmz_flush_t) == 12, "ax513_mmz_flush_t must be 12 bytes");

/* ------------------------------------------------------------------ /dev/xsnn (0.5 TOPS NPU) */
#define AX513_DEV_XSNN            "/dev/xsnn"
#define AX513_DEV_DVP             "/dev/dvp"
#define AX513_XSNN_MODEL_MAGIC    0x20220411u
#define AX513_XSNN_DEFAULT_MODEL  "/system/net_model_yolo_model_480x320_pd_v2.bin"

#define AX513_XSNN_FORWARD_BIN    0xC0087800u /* 8-byte { fwd_ptr, handle_ptr } */
#define AX513_XSNN_QUERY_RESULT   0xC0107801u /* 16-byte { h_lo, h_hi, res_ptr, timeout_ms } */
#define AX513_XSNN_IOCTL_INIT     0x00007802u
#define AX513_XSNN_IOCTL_DEINIT   0x00007803u
#define AX513_XSNN_IOCTL_DESTROY  0x00007804u

#define AX513_DVP_DO_CMDS         0xC0247700u
#define AX513_DVP_WAIT_DONE       0x40047701u
#define AX513_DVP_SET_CSC         0x401C7702u

typedef struct {
    uint32_t virt;
    uint32_t phys;
    uint32_t size;
    uint32_t valid_size;
} ax513_xsnn_buf_t;

_Static_assert(sizeof(ax513_xsnn_buf_t) == 16, "ax513_xsnn_buf_t must be 16 bytes");

typedef struct {
    uint32_t         reserved0;   /* +0x00: 0 */
    uint32_t         layer_num;   /* +0x04: u16 from model+0xa0 (54 for pd_v2) */
    ax513_xsnn_buf_t input;       /* +0x08: 480x320 planar RGB888 in MMZ */
    ax513_xsnn_buf_t cmd;         /* +0x18: model microcode stream */
    ax513_xsnn_buf_t weight;      /* +0x28: model INT8 weights */
    ax513_xsnn_buf_t workspace;   /* +0x38: MMZ scratchpad (1.25 MiB for pd_v2) */
    ax513_xsnn_buf_t outputs[4];  /* +0x48: output tensors (head 0..3) */
} ax513_xsnn_forward_t;

_Static_assert(sizeof(ax513_xsnn_forward_t) == 136, "ax513_xsnn_forward_t must be 136 bytes");

typedef struct {
    uint32_t fwd_ptr;
    uint32_t handle_ptr;
} ax513_xsnn_fwd_req_t;

_Static_assert(sizeof(ax513_xsnn_fwd_req_t) == 8, "ax513_xsnn_fwd_req_t must be 8 bytes");

typedef struct {
    uint32_t handle_lo;
    uint32_t handle_hi;
    uint32_t result_ptr;
    uint32_t timeout_ms;
} ax513_xsnn_query_req_t;

_Static_assert(sizeof(ax513_xsnn_query_req_t) == 16, "ax513_xsnn_query_req_t must be 16 bytes");

#endif /* AX513_HW_H */
