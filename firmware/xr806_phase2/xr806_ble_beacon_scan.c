/* SPDX-License-Identifier: MIT */
/*
 * xr806_ble_beacon_scan.c - Apple iBeacon broadcaster & BLE GAP advertisement scanner parser.
 *
 * Compiles standalone for host unit testing AND inside Allwinner's open-source xr_skylark /
 * OpenHarmony XR806 FreeRTOS SDK when built with -DXR806_SDK.
 */
#include "xr806_eonet_proto.h"

#include <string.h>

#define BLE_AD_TYPE_FLAGS         0x01u
#define BLE_AD_TYPE_SHORT_NAME    0x08u
#define BLE_AD_TYPE_COMPLETE_NAME 0x09u
#define BLE_AD_TYPE_MFG_SPECIFIC  0xFFu

/*
 * Build standard 30-byte Apple iBeacon BLE Advertising Data payload:
 *   [0..2]   : 02 01 06                (Flags: LE General Discoverable + BR/EDR Not Supported)
 *   [3..8]   : 1A FF 4C 00 02 15       (Len=26, MfgSpecific, Apple 0x004C LE, iBeacon 0x02 0x15)
 *   [9..24]  : 16-byte Proximity UUID
 *   [25..26] : Major (big-endian)
 *   [27..28] : Minor (big-endian)
 *   [29]     : Measured TX Power @ 1 m (signed int8)
 */
int xr806_ibeacon_build_ad(const xr806_ibeacon_cfg_t *cfg, uint8_t out_ad[30]) {
    if (!cfg || !out_ad) return -1;
    out_ad[0] = 0x02u;
    out_ad[1] = BLE_AD_TYPE_FLAGS;
    out_ad[2] = 0x06u;

    out_ad[3] = 0x1Au;
    out_ad[4] = BLE_AD_TYPE_MFG_SPECIFIC;
    out_ad[5] = 0x4Cu; /* Apple Company ID 0x004C (little-endian) */
    out_ad[6] = 0x00u;
    out_ad[7] = 0x02u; /* iBeacon type */
    out_ad[8] = 0x15u; /* remaining length = 21 bytes */

    memcpy(out_ad + 9, cfg->uuid, 16u);
    out_ad[25] = (uint8_t)((cfg->major >> 8) & 0xFFu);
    out_ad[26] = (uint8_t)(cfg->major & 0xFFu);
    out_ad[27] = (uint8_t)((cfg->minor >> 8) & 0xFFu);
    out_ad[28] = (uint8_t)(cfg->minor & 0xFFu);
    out_ad[29] = (uint8_t)cfg->tx_power_1m;
    return 30;
}

/*
 * Parse raw BLE GAP Advertising Data (AD) structures from a scanner report.
 * Populates res->name and (if Apple iBeacon 0x004C 0x0215) res->is_ibeacon/uuid/major/minor/tx_pwr.
 * Returns 0 on valid walk (even if no name/iBeacon found), -1 on invalid args or truncated AD framing.
 */
int xr806_ble_parse_ad(const uint8_t *ad, size_t ad_len, xr806_ble_scan_result_t *res) {
    if (!ad || !res) return -1;
    res->is_ibeacon = 0;
    res->ibeacon_tx_pwr = 0;
    res->ibeacon_major = 0;
    res->ibeacon_minor = 0;
    memset(res->ibeacon_uuid, 0, sizeof(res->ibeacon_uuid));
    memset(res->name, 0, sizeof(res->name));

    size_t pos = 0;
    while (pos < ad_len) {
        uint8_t flen = ad[pos];
        if (flen == 0) break; /* zero-padded end of AD packet */
        if (pos + 1u + (size_t)flen > ad_len) return -1; /* truncated AD element */
        uint8_t ftype = ad[pos + 1u];
        const uint8_t *val = ad + pos + 2u;
        size_t vlen = (size_t)flen - 1u;

        if ((ftype == BLE_AD_TYPE_COMPLETE_NAME || ftype == BLE_AD_TYPE_SHORT_NAME) && vlen > 0) {
            if (ftype == BLE_AD_TYPE_COMPLETE_NAME || res->name[0] == '\0') {
                size_t cp = (vlen < sizeof(res->name) - 1u) ? vlen : (sizeof(res->name) - 1u);
                memcpy(res->name, val, cp);
                res->name[cp] = '\0';
            }
        } else if (ftype == BLE_AD_TYPE_MFG_SPECIFIC && vlen >= 25u) {
            /* Apple Inc. (0x004C LE) + iBeacon header (0x02, 0x15) */
            if (val[0] == 0x4Cu && val[1] == 0x00u && val[2] == 0x02u && val[3] == 0x15u) {
                res->is_ibeacon = 1;
                memcpy(res->ibeacon_uuid, val + 4, 16u);
                res->ibeacon_major = (uint16_t)(((uint16_t)val[20] << 8) | val[21]);
                res->ibeacon_minor = (uint16_t)(((uint16_t)val[22] << 8) | val[23]);
                res->ibeacon_tx_pwr = (int8_t)val[24];
            }
        }
        pos += 1u + (size_t)flen;
    }
    return 0;
}

#ifdef XR806_SDK
/*
 * Integration glue for Allwinner xr_skylark / OpenHarmony XR806 FreeRTOS BLE stack.
 * Wire xr806_on_eonet_ibeacon() and xr806_on_eonet_scan_ctrl() into the SPI eonet dispatcher.
 */
#include "ble/bluetooth/bluetooth.h"

extern void xr806_eonet_send_frame(uint32_t msg_type, const void *payload, uint32_t len);
static uint8_t g_scan_ibeacon_only = 0;

static void sdk_scan_cb(const bt_addr_le_t *addr, int8_t rssi, uint8_t adv_type,
                        struct net_buf_simple *ad) {
    (void)adv_type;
    xr806_ble_scan_result_t res;
    memset(&res, 0, sizeof(res));
    for (int i = 0; i < 6; i++) res.addr[i] = addr->a.val[5 - i];
    res.addr_type = addr->type;
    res.rssi = rssi;
    if (xr806_ble_parse_ad(ad->data, ad->len, &res) != 0) return;
    if (g_scan_ibeacon_only && !res.is_ibeacon) return;
    xr806_eonet_send_frame(EONET_MSG_BLE_SCAN_RESULT, &res, (uint32_t)sizeof(res));
}

int xr806_on_eonet_ibeacon(const xr806_ibeacon_cfg_t *cfg) {
    (void)bt_le_adv_stop();
    if (!cfg || !cfg->enable) return 0;
    uint8_t raw[30];
    if (xr806_ibeacon_build_ad(cfg, raw) != 30) return -1;
    struct bt_data ad[2] = {
        BT_DATA_BYTES(BT_DATA_FLAGS, (BT_LE_AD_GENERAL | BT_LE_AD_NO_BREDR)),
        BT_DATA(BT_DATA_MANUFACTURER_DATA, raw + 5, 25),
    };
    uint16_t itv = (cfg->interval_ms >= 20u) ? (uint16_t)((cfg->interval_ms * 16u) / 10u) : 800u;
    struct bt_le_adv_param p = BT_LE_ADV_PARAM_INIT(0, itv, itv, NULL);
    return bt_le_adv_start(&p, ad, 2, NULL, 0);
}

int xr806_on_eonet_scan_ctrl(const xr806_ble_scan_ctrl_t *ctrl) {
    (void)bt_le_scan_stop();
    if (!ctrl || !ctrl->enable) return 0;
    g_scan_ibeacon_only = ctrl->ibeacon_only ? 1u : 0u;
    struct bt_le_scan_param sp = {
        .type     = ctrl->active ? BT_HCI_LE_SCAN_ACTIVE : BT_HCI_LE_SCAN_PASSIVE,
        .options  = BT_LE_SCAN_OPT_NONE,
        .interval = (uint16_t)((ctrl->interval_ms ? ctrl->interval_ms : 100u) * 16u / 10u),
        .window   = (uint16_t)((ctrl->window_ms ? ctrl->window_ms : 50u) * 16u / 10u),
    };
    return bt_le_scan_start(&sp, sdk_scan_cb);
}
#endif
