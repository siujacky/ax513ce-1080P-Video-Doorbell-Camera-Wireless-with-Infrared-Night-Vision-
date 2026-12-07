/* SPDX-License-Identifier: MIT */
/*
 * xr806_softap.c - Phase-2 experimental XR806 SoftAP + DHCP config builder & validator.
 *
 * Targets Allwinner's open-source Apache-2.0 xr_skylark SDK (wlan_ap_enable + lwip dhcpd).
 * Stock AX513CE XR806 firmware only exposes STA + BLE GATT over /dev/eonet; do NOT flash
 * custom XR806 firmware until XR806 internal flash has been backed up via SWD/UART.
 */
#include "xr806_eonet_proto.h"

#include <stdio.h>
#include <string.h>

static size_t bounded_strnlen(const char *s, size_t cap) {
    size_t n = 0;
    while (n < cap && s[n] != '\0') n++;
    return n;
}

int xr806_softap_build_default(const uint8_t mac[6], const char *wpa2_psk, xr806_softap_cfg_t *out) {
    if (!mac || !out) return -1;
    memset(out, 0, sizeof(*out));
    out->enable  = 1u;
    out->channel = 6u;
    out->hidden  = 0u;
    out->max_sta = 4u;
    out->ap_ip[0] = 192; out->ap_ip[1] = 168; out->ap_ip[2] = 4; out->ap_ip[3] = 1;
    out->ap_mask[0] = 255; out->ap_mask[1] = 255; out->ap_mask[2] = 255; out->ap_mask[3] = 0;
    out->dhcp_start[0] = 192; out->dhcp_start[1] = 168; out->dhcp_start[2] = 4; out->dhcp_start[3] = 10;
    out->dhcp_end[0] = 192; out->dhcp_end[1] = 168; out->dhcp_end[2] = 4; out->dhcp_end[3] = 50;
    snprintf(out->ssid, sizeof(out->ssid), "AX513-Setup-%02X%02X", mac[4], mac[5]);
    if (wpa2_psk && wpa2_psk[0]) {
        size_t plen = strlen(wpa2_psk);
        if (plen < 8u || plen >= sizeof(out->password)) return -1;
        memcpy(out->password, wpa2_psk, plen);
    }
    return xr806_softap_validate(out);
}

int xr806_softap_validate(const xr806_softap_cfg_t *cfg) {
    if (!cfg) return -1;
    if (cfg->enable == 0u) return 0;
    if (cfg->channel < 1u || cfg->channel > 11u) return -1;
    if (cfg->max_sta < 1u || cfg->max_sta > 4u) return -1;
    size_t slen = bounded_strnlen(cfg->ssid, sizeof(cfg->ssid));
    if (slen == 0u || slen >= sizeof(cfg->ssid)) return -1;
    for (size_t i = 0; i < slen; i++) {
        unsigned char c = (unsigned char)cfg->ssid[i];
        if (c < 0x20u || c >= 0x7fu) return -1;
    }
    size_t plen = bounded_strnlen(cfg->password, sizeof(cfg->password));
    if (plen >= sizeof(cfg->password)) return -1;
    if (plen > 0u && plen < 8u) return -1;
    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)cfg->password[i];
        if (c < 0x20u || c >= 0x7fu) return -1;
    }
    if (cfg->ap_ip[0] == 0u || cfg->ap_mask[0] != 255u) return -1;
    if (memcmp(cfg->ap_ip, cfg->dhcp_start, 3) != 0 ||
        memcmp(cfg->ap_ip, cfg->dhcp_end, 3) != 0 ||
        cfg->dhcp_start[3] < 2u || cfg->dhcp_start[3] > cfg->dhcp_end[3] ||
        cfg->dhcp_end[3] >= 255u) {
        return -1;
    }
    return 0;
}
