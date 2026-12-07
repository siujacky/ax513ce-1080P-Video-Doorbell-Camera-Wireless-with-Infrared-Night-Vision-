/* SPDX-License-Identifier: MIT */
/*
 * xr806_skylark_app.c - Phase-2 open-source Allwinner XR806 (xr_skylark) eonet bridge + SoftAP.
 *
 * Implements the stock AX513CE /dev/eonet binary SPI protocol (0x03..0x1E) PLUS Phase-2 extensions:
 *   - 0x46 EONET_MSG_CAPABILITIES  -> advertises SoftAP, BLE scanner, iBeacon, EV1527 433 MHz
 *   - 0x44 EONET_MSG_SOFTAP_CFG    -> switches xr_skylark to WLAN_MODE_HOSTAP + lwip DHCP server
 *   - 0x45 EONET_MSG_SOFTAP_STATUS -> notifies ax513-wifid of active SoftAP IPv4/SSID/clients
 *
 * Compiles both standalone (for host ASan/UBSan verification) and inside Allwinner's Apache-2.0
 * xr_skylark SDK when -DXR806_SDK is defined. NEVER flash to XR806 without a verified SWD/UART backup!
 */
#include "xr806_eonet_proto.h"

#include <string.h>

#ifdef XR806_SDK
#include "net/wlan/wlan.h"
#include "net/wlan/wlan_defs.h"
#include "common/framework/net_ctrl.h"
#include "net/udhcp/usr_dhcpd.h"
#endif

static int skylark_apply_softap(const xr806_softap_cfg_t *cfg) {
#ifdef XR806_SDK
    if (!cfg->enable) {
        dhcp_server_stop();
        wlan_ap_disable();
        net_switch_mode(WLAN_MODE_STA);
        return 0;
    }
    net_switch_mode(WLAN_MODE_HOSTAP);
    wlan_ap_config_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.field = WLAN_AP_FIELD_SSID;
    ap.u.ssid.ssid_len = (uint8_t)strlen(cfg->ssid);
    memcpy(ap.u.ssid.ssid, cfg->ssid, ap.u.ssid.ssid_len);
    wlan_ap_set_config(&ap);

    ap.field = WLAN_AP_FIELD_CHANNEL;
    ap.u.channel = cfg->channel;
    wlan_ap_set_config(&ap);

    ap.field = WLAN_AP_FIELD_MAX_NUM_STA;
    ap.u.max_num_sta = cfg->max_sta;
    wlan_ap_set_config(&ap);

    if (cfg->password[0] != '\0') {
        ap.field = WLAN_AP_FIELD_PSK;
        memcpy(ap.u.psk, cfg->password, strlen(cfg->password));
        wlan_ap_set_config(&ap);
    }
    if (wlan_ap_enable() != 0) return -1;

    struct dhcp_server_info dinfo;
    memset(&dinfo, 0, sizeof(dinfo));
    dinfo.addr_start = ((uint32_t)cfg->dhcp_start[3] << 24) | ((uint32_t)cfg->dhcp_start[2] << 16) |
                       ((uint32_t)cfg->dhcp_start[1] << 8)  |  (uint32_t)cfg->dhcp_start[0];
    dinfo.addr_end   = ((uint32_t)cfg->dhcp_end[3]   << 24) | ((uint32_t)cfg->dhcp_end[2]   << 16) |
                       ((uint32_t)cfg->dhcp_end[1]   << 8)  |  (uint32_t)cfg->dhcp_end[0];
    dinfo.client_num = cfg->max_sta;
    dhcp_server_start(&dinfo);
    return 0;
#else
    (void)cfg;
    return 0;
#endif
}

static int skylark_connect_sta(const char *ssid, const char *pass) {
#ifdef XR806_SDK
    net_switch_mode(WLAN_MODE_STA);
    wlan_sta_set((const uint8_t *)ssid, (uint8_t)strlen(ssid),
                 (pass && pass[0]) ? (const uint8_t *)pass : NULL);
    return wlan_sta_connect();
#else
    (void)ssid;
    (void)pass;
    return 0;
#endif
}

void xr806_app_init(xr806_app_state_t *st, const uint8_t mac[6]) {
    memset(st, 0, sizeof(*st));
    if (mac) memcpy(st->mac, mac, 6);
}

static void emit_softap_status(const xr806_app_state_t *st, xr806_eonet_tx_fn tx_cb, void *tx_ctx) {
    if (!tx_cb) return;
    xr806_softap_status_t status;
    memset(&status, 0, sizeof(status));
    status.active  = st->softap_active;
    status.channel = st->softap_active ? st->ap_cfg.channel : 0u;
    if (st->softap_active) {
        memcpy(status.ap_ip, st->ap_cfg.ap_ip, 4);
        memcpy(status.ap_mask, st->ap_cfg.ap_mask, 4);
        memcpy(status.ssid, st->ap_cfg.ssid, sizeof(status.ssid));
    }
    (void)tx_cb(EONET_MSG_SOFTAP_STATUS, &status, (uint32_t)sizeof(status), tx_ctx);
}

int xr806_app_handle_eonet(xr806_app_state_t *st, uint32_t msg_type,
                           const uint8_t *payload, uint32_t len,
                           xr806_eonet_tx_fn tx_cb, void *tx_ctx) {
    if (!st) return -1;

    switch (msg_type) {
    case EONET_MSG_CAPABILITIES: {
        xr806_caps_t caps;
        memset(&caps, 0, sizeof(caps));
        caps.magic      = XR806_CAPS_MAGIC;
        caps.proto_ver  = 2u;
        caps.caps_mask  = XR806_CAP_SOFTAP | XR806_CAP_BLE_SCAN | XR806_CAP_IBEACON | XR806_CAP_RF433;
        caps.fw_version = 0x00020000u;
        return tx_cb ? tx_cb(EONET_MSG_CAPABILITIES, &caps, (uint32_t)sizeof(caps), tx_ctx) : 0;
    }

    case EONET_MSG_SOFTAP_CFG: {
        if (!payload || len < sizeof(xr806_softap_cfg_t)) return -1;
        xr806_softap_cfg_t cfg;
        memcpy(&cfg, payload, sizeof(cfg));
        if (xr806_softap_validate(&cfg) != 0) return -1;
        if (skylark_apply_softap(&cfg) != 0) return -1;
        st->softap_active = cfg.enable ? 1u : 0u;
        if (st->softap_active) {
            st->ap_cfg = cfg;
            st->sta_connecting = 0u;
        }
        emit_softap_status(st, tx_cb, tx_ctx);
        return 0;
    }

    case 0x03u: { /* EONET_MSG_BLE_MODE */
        if (!payload || len < 1u) return -1;
        st->ble_pairing = (payload[0] == 1u) ? 1u : 0u;
        return 0;
    }

    case 0x04u: { /* EONET_MSG_WIFI_CONNECT (96 B: ssid[32] + pass[64]) */
        if (!payload || len < 96u) return -1;
        if (st->softap_active) {
            xr806_softap_cfg_t off;
            memset(&off, 0, sizeof(off));
            (void)skylark_apply_softap(&off);
            st->softap_active = 0u;
            emit_softap_status(st, tx_cb, tx_ctx);
        }
        memcpy(st->sta_ssid, payload, 32);
        st->sta_ssid[32] = '\0';
        memcpy(st->sta_pass, payload + 32, 64);
        st->sta_pass[64] = '\0';
        st->sta_connecting = 1u;
        return skylark_connect_sta(st->sta_ssid, st->sta_pass);
    }

    default:
        return 0;
    }
}
