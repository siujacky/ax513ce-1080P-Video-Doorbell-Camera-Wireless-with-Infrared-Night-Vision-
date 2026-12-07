/* SPDX-License-Identifier: MIT */
/* Host ASan/UBSan unit tests for Phase-2 XR806 iBeacon, BLE scanner parser, and EV1527 433 MHz TX. */
#include "xr806_eonet_proto.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

struct pulse_rec {
    int      level;
    uint32_t us;
};

struct pulse_buf {
    struct pulse_rec items[512];
    size_t           count;
};

static void record_pulse(int level, uint32_t us, void *ctx) {
    struct pulse_buf *pb = (struct pulse_buf *)ctx;
    if (pb->count < sizeof(pb->items) / sizeof(pb->items[0])) {
        pb->items[pb->count].level = level;
        pb->items[pb->count].us = us;
        pb->count++;
    }
}

struct eonet_rec {
    uint32_t msg_type;
    uint32_t len;
    uint8_t  data[128];
};

struct eonet_tx_log {
    struct eonet_rec items[8];
    size_t           count;
};

static int record_eonet_tx(uint32_t msg_type, const void *payload, uint32_t len, void *ctx) {
    struct eonet_tx_log *log = (struct eonet_tx_log *)ctx;
    if (log->count < 8 && len <= sizeof(log->items[0].data)) {
        log->items[log->count].msg_type = msg_type;
        log->items[log->count].len = len;
        if (payload && len) memcpy(log->items[log->count].data, payload, len);
        log->count++;
    }
    return 0;
}

int main(void) {
    /* 1. iBeacon build -> parse round-trip */
    xr806_ibeacon_cfg_t cfg = {
        .enable = 1,
        .tx_power_1m = -59,
        .major = 0x1234u,
        .minor = 0xABCDu,
        .interval_ms = 500u,
        .uuid = {0xE2,0xC5,0x6D,0xB5,0xDF,0xFB,0x48,0xD2,0xB0,0x60,0xD0,0xF5,0xA7,0x10,0x96,0xE0},
        .reserved = {0}
    };
    uint8_t ad[30] = {0};
    assert(xr806_ibeacon_build_ad(&cfg, ad) == 30);
    assert(ad[0] == 0x02 && ad[1] == 0x01 && ad[2] == 0x06);
    assert(ad[3] == 0x1A && ad[4] == 0xFF && ad[5] == 0x4C && ad[6] == 0x00 && ad[7] == 0x02 && ad[8] == 0x15);

    xr806_ble_scan_result_t res;
    memset(&res, 0, sizeof(res));
    assert(xr806_ble_parse_ad(ad, sizeof(ad), &res) == 0);
    assert(res.is_ibeacon == 1);
    assert(memcmp(res.ibeacon_uuid, cfg.uuid, 16) == 0);
    assert(res.ibeacon_major == 0x1234u);
    assert(res.ibeacon_minor == 0xABCDu);
    assert(res.ibeacon_tx_pwr == -59);

    /* 2. BLE scanner non-iBeacon device with complete local name */
    const uint8_t named_ad[] = {
        0x02, 0x01, 0x06,
        0x0B, 0x09, 'A','X','5','1','3','-','D','O','O','R'
    };
    assert(xr806_ble_parse_ad(named_ad, sizeof(named_ad), &res) == 0);
    assert(res.is_ibeacon == 0);
    assert(strcmp(res.name, "AX513-DOOR") == 0);

    /* 3. Truncated AD element safely rejected */
    const uint8_t bad_ad[] = { 0x10, 0xFF, 0x4C, 0x00 };
    assert(xr806_ble_parse_ad(bad_ad, sizeof(bad_ad), &res) == -1);

    /* 4. EV1527 433 MHz 24-bit OOK/ASK pulse-train verification */
    xr806_rf433_tx_t rf = { .code24 = 0xA50001u, .pulse_us = 350u, .repeats = 2u, .reserved = 0u };
    struct pulse_buf pb;
    memset(&pb, 0, sizeof(pb));
    assert(xr806_rf433_ev1527_tx(&rf, record_pulse, &pb) == 2);
    /* 2 repeats * (24 bits * 2 edges + 2 sync edges) + 1 final idle = 101 records */
    assert(pb.count == 101u);
    /* MSB (bit 23 of 0xA50001 = 1): 3T high (1050us), 1T low (350us) */
    assert(pb.items[0].level == 1 && pb.items[0].us == 1050u);
    assert(pb.items[1].level == 0 && pb.items[1].us == 350u);
    /* Bit 22 of 0xA50001 = 0: 1T high (350us), 3T low (1050us) */
    assert(pb.items[2].level == 1 && pb.items[2].us == 350u);
    assert(pb.items[3].level == 0 && pb.items[3].us == 1050u);
    /* Sync pulse of frame 0 (indices 48, 49): 1T high (350us), 31T low (10850us) */
    assert(pb.items[48].level == 1 && pb.items[48].us == 350u);
    assert(pb.items[49].level == 0 && pb.items[49].us == 10850u);
    /* Idle carrier OFF at end */
    assert(pb.items[100].level == 0 && pb.items[100].us == 0u);

    /* 5. Phase-2 SoftAP config builder & validator */
    const uint8_t mac[6] = { 0xf0, 0xb3, 0xd0, 0x2f, 0xa9, 0x14 };
    xr806_softap_cfg_t ap;
    assert(xr806_softap_build_default(mac, "SetupPass123", &ap) == 0);
    assert(strcmp(ap.ssid, "AX513-Setup-A914") == 0);
    assert(ap.channel == 6u && ap.ap_ip[0] == 192 && ap.ap_ip[3] == 1);
    assert(xr806_softap_build_default(mac, "short", &ap) == -1);
    ap.channel = 14u;
    assert(xr806_softap_validate(&ap) == -1);
    ap.channel = 6u; ap.dhcp_start[3] = 60u; ap.dhcp_end[3] = 50u;
    assert(xr806_softap_validate(&ap) == -1);

    /* 6. Phase-2 XR806 eonet SoftAP state machine (0x46 caps -> 0x44 SoftAP -> 0x45 status -> 0x04 STA auto-off) */
    struct eonet_tx_log tlog;
    memset(&tlog, 0, sizeof(tlog));
    xr806_app_state_t app;
    xr806_app_init(&app, mac);
    assert(xr806_softap_build_default(mac, "", &ap) == 0);

    assert(xr806_app_handle_eonet(&app, EONET_MSG_CAPABILITIES, NULL, 0, record_eonet_tx, &tlog) == 0);
    assert(tlog.count == 1u && tlog.items[0].msg_type == EONET_MSG_CAPABILITIES && tlog.items[0].len == sizeof(xr806_caps_t));
    xr806_caps_t caps_out;
    memcpy(&caps_out, tlog.items[0].data, sizeof(caps_out));
    assert(caps_out.magic == XR806_CAPS_MAGIC && (caps_out.caps_mask & XR806_CAP_SOFTAP));

    assert(xr806_app_handle_eonet(&app, EONET_MSG_SOFTAP_CFG, (const uint8_t *)&ap, sizeof(ap), record_eonet_tx, &tlog) == 0);
    assert(app.softap_active == 1u && tlog.count == 2u && tlog.items[1].msg_type == EONET_MSG_SOFTAP_STATUS);
    xr806_softap_status_t st_on;
    memcpy(&st_on, tlog.items[1].data, sizeof(st_on));
    assert(st_on.active == 1u && st_on.ap_ip[0] == 192 && st_on.ap_ip[3] == 1 && strcmp(st_on.ssid, "AX513-Setup-A914") == 0);

    uint8_t sta_cfg[96] = {0};
    memcpy(sta_cfg, "MyHomeWiFi", 10);
    memcpy(sta_cfg + 32, "MySecretPass123", 15);
    assert(xr806_app_handle_eonet(&app, 0x04u, sta_cfg, sizeof(sta_cfg), record_eonet_tx, &tlog) == 0);
    assert(app.softap_active == 0u && app.sta_connecting == 1u && strcmp(app.sta_ssid, "MyHomeWiFi") == 0);
    assert(tlog.count == 3u && tlog.items[2].msg_type == EONET_MSG_SOFTAP_STATUS);
    xr806_softap_status_t st_off;
    memcpy(&st_off, tlog.items[2].data, sizeof(st_off));
    assert(st_off.active == 0u);

    puts("PASS: xr806_phase2 (iBeacon AD, BLE scanner, EV1527 433 MHz, SoftAP config + skylark state machine) OK");
    return 0;
}
