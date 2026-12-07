/* SPDX-License-Identifier: MIT */
/*
 * xr806_eonet_proto.h - Phase-2 experimental /dev/eonet extensions for custom xr806_rtos firmware.
 *
 * Backward-compatible with stock opcodes 0x03..0x23 used by ax513-wifid v1.1.
 * NEVER flash custom XR806 firmware without a verified SWD/UART backup of XR806 internal flash!
 */
#ifndef XR806_EONET_PROTO_H
#define XR806_EONET_PROTO_H

#include <stddef.h>
#include <stdint.h>

#define EONET_MSG_BLE_SCAN_CTRL    0x40u  /* Host -> XR806: xr806_ble_scan_ctrl_t (8 B) */
#define EONET_MSG_BLE_SCAN_RESULT  0x41u  /* XR806 -> Host: xr806_ble_scan_result_t (64 B) */
#define EONET_MSG_IBEACON_CFG      0x42u  /* Host -> XR806: xr806_ibeacon_cfg_t (28 B) */
#define EONET_MSG_RF433_TX         0x43u  /* Host -> XR806: xr806_rf433_tx_t (8 B) */
#define EONET_MSG_SOFTAP_CFG       0x44u  /* Host -> XR806: xr806_softap_cfg_t (112 B) */
#define EONET_MSG_SOFTAP_STATUS    0x45u  /* XR806 -> Host: xr806_softap_status_t (44 B) */
#define EONET_MSG_CAPABILITIES     0x46u  /* Bidir: query (0 B) / reply xr806_caps_t (16 B) */

#define XR806_CAPS_MAGIC           0x36303858u /* "X806" */
#define XR806_CAP_SOFTAP           (1u << 0)
#define XR806_CAP_BLE_SCAN         (1u << 1)
#define XR806_CAP_IBEACON          (1u << 2)
#define XR806_CAP_RF433            (1u << 3)

typedef struct __attribute__((packed)) {
    uint8_t  enable;       /* 1 = start scan, 0 = stop scan */
    uint8_t  active;       /* 1 = active scan (SCAN_REQ), 0 = passive */
    uint16_t interval_ms;  /* scan interval in ms (e.g. 100) */
    uint16_t window_ms;    /* scan window in ms (e.g. 50) */
    uint8_t  ibeacon_only; /* 1 = report only Apple iBeacon frames */
    uint8_t  reserved;
} xr806_ble_scan_ctrl_t;

_Static_assert(sizeof(xr806_ble_scan_ctrl_t) == 8, "xr806_ble_scan_ctrl_t must be 8 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  addr[6];         /* BLE address (MSB..LSB) */
    uint8_t  addr_type;       /* 0 = public, 1 = random */
    int8_t   rssi;            /* dBm */
    uint8_t  is_ibeacon;      /* 1 if Apple 0x004C 0x0215 iBeacon parsed */
    int8_t   ibeacon_tx_pwr;  /* measured RSSI @ 1 m */
    uint16_t ibeacon_major;   /* host-order Major */
    uint16_t ibeacon_minor;   /* host-order Minor */
    uint8_t  ibeacon_uuid[16];/* 16-byte proximity UUID */
    char     name[32];        /* NUL-terminated local name (if present) */
    uint8_t  reserved[2];
} xr806_ble_scan_result_t;

_Static_assert(sizeof(xr806_ble_scan_result_t) == 64, "xr806_ble_scan_result_t must be 64 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  enable;          /* 1 = broadcast iBeacon, 0 = stop */
    int8_t   tx_power_1m;     /* calibrated RSSI @ 1 m (e.g. -59) */
    uint16_t major;           /* Major ID */
    uint16_t minor;           /* Minor ID */
    uint16_t interval_ms;     /* advertising interval in ms (e.g. 500) */
    uint8_t  uuid[16];        /* 16-byte Proximity UUID */
    uint8_t  reserved[4];
} xr806_ibeacon_cfg_t;

_Static_assert(sizeof(xr806_ibeacon_cfg_t) == 28, "xr806_ibeacon_cfg_t must be 28 bytes");

typedef struct __attribute__((packed)) {
    uint32_t code24;          /* 24-bit EV1527 code (bits 23..0) */
    uint16_t pulse_us;        /* base pulse width T in microseconds (typical 320..420 us) */
    uint8_t  repeats;         /* number of frames to transmit (typical 6..12) */
    uint8_t  reserved;
} xr806_rf433_tx_t;

_Static_assert(sizeof(xr806_rf433_tx_t) == 8, "xr806_rf433_tx_t must be 8 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  enable;          /* 1 = start SoftAP + DHCP server, 0 = return to STA */
    uint8_t  channel;         /* 2.4 GHz Wi-Fi channel 1..11 (0 -> default 6) */
    uint8_t  hidden;          /* 0 = broadcast SSID, 1 = hidden */
    uint8_t  max_sta;         /* max concurrent clients (1..4) */
    uint8_t  ap_ip[4];        /* e.g. 192.168.4.1 */
    uint8_t  ap_mask[4];      /* e.g. 255.255.255.0 */
    uint8_t  dhcp_start[4];   /* e.g. 192.168.4.10 */
    uint8_t  dhcp_end[4];     /* e.g. 192.168.4.50 */
    char     ssid[32];        /* NUL-padded AP SSID (e.g. "AX513-Setup-A914") */
    char     password[60];    /* NUL-padded WPA2-PSK (empty = open, or 8..59 chars) */
} xr806_softap_cfg_t;

_Static_assert(sizeof(xr806_softap_cfg_t) == 112, "xr806_softap_cfg_t must be 112 bytes");

typedef struct __attribute__((packed)) {
    uint8_t  active;          /* 1 = SoftAP running, 0 = stopped */
    uint8_t  channel;         /* active 2.4 GHz channel */
    uint8_t  sta_count;       /* connected Wi-Fi clients */
    uint8_t  reserved;
    uint8_t  ap_ip[4];        /* active AP IPv4 (e.g. 192.168.4.1) */
    uint8_t  ap_mask[4];      /* active AP netmask (e.g. 255.255.255.0) */
    char     ssid[32];        /* active AP SSID */
} xr806_softap_status_t;

_Static_assert(sizeof(xr806_softap_status_t) == 44, "xr806_softap_status_t must be 44 bytes");

typedef struct __attribute__((packed)) {
    uint32_t magic;           /* XR806_CAPS_MAGIC ("X806") */
    uint16_t proto_ver;       /* 2 */
    uint16_t reserved;
    uint32_t caps_mask;       /* XR806_CAP_* bitmask */
    uint32_t fw_version;      /* 0x00020000 = v2.0 */
} xr806_caps_t;

_Static_assert(sizeof(xr806_caps_t) == 16, "xr806_caps_t must be 16 bytes");

/* Portable builders/parsers implemented in xr806_ble_beacon_scan.c, xr806_rf433_ev1527.c, xr806_softap.c */
int xr806_ibeacon_build_ad(const xr806_ibeacon_cfg_t *cfg, uint8_t out_ad[30]);
int xr806_ble_parse_ad(const uint8_t *ad, size_t ad_len, xr806_ble_scan_result_t *res);

typedef void (*xr806_rf433_emit_fn)(int level, uint32_t duration_us, void *ctx);
int xr806_rf433_ev1527_tx(const xr806_rf433_tx_t *req, xr806_rf433_emit_fn emit, void *ctx);

int xr806_softap_build_default(const uint8_t mac[6], const char *wpa2_psk, xr806_softap_cfg_t *out);
int xr806_softap_validate(const xr806_softap_cfg_t *cfg);

/* Portable Phase-2 XR806 eonet command dispatcher (xr806_skylark_app.c) */
typedef int (*xr806_eonet_tx_fn)(uint32_t msg_type, const void *payload, uint32_t len, void *ctx);

typedef struct {
    uint8_t  mac[6];
    uint8_t  softap_active;
    uint8_t  ble_pairing;
    uint8_t  sta_connecting;
    xr806_softap_cfg_t ap_cfg;
    char     sta_ssid[33];
    char     sta_pass[65];
} xr806_app_state_t;

void xr806_app_init(xr806_app_state_t *st, const uint8_t mac[6]);
int  xr806_app_handle_eonet(xr806_app_state_t *st, uint32_t msg_type,
                            const uint8_t *payload, uint32_t len,
                            xr806_eonet_tx_fn tx_cb, void *tx_ctx);

#endif /* XR806_EONET_PROTO_H */
