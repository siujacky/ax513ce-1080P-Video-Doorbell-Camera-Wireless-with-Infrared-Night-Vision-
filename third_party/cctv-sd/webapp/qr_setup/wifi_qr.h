/* SPDX-License-Identifier: MIT */
/*
 * wifi_qr.h - Standard WIFI:T:<type>;S:<ssid>;P:<pass>;H:<hidden>;; QR parser
 * and atomic wpa.conf.try writer (reusing cctv_crypto.c PBKDF2-SHA1).
 */
#ifndef WIFI_QR_H
#define WIFI_QR_H

#include <stddef.h>
#include <stdint.h>

enum wifi_qr_sec {
    WIFI_SEC_OPEN = 0,
    WIFI_SEC_WPA  = 1,
};

struct wifi_qr_cfg {
    char ssid[33];          /* 1..32 bytes, NUL-terminated */
    char pass[65];          /* 8..63 ASCII passphrase, or 64-char hex PSK, or "" for open */
    int  sec;               /* enum wifi_qr_sec */
    int  hidden;            /* H:true */
};

/* Parse a standard WIFI: QR payload (ZXing / Wi-Fi Alliance format).
 * Supports T:WPA, T:WPA2, T:WPA/WPA2, T:WPA2-PSK, T:SAE, T:nopass, or omitted T:.
 * Unescapes \\ \; \: \, \" per spec. Rejects WEP, control chars, out-of-range lengths.
 * Returns 0 on valid Wi-Fi QR, -1 otherwise (reason written to err if non-NULL). */
int wifi_qr_parse(const char *payload, size_t len, struct wifi_qr_cfg *out,
                  char *err, size_t err_cap);

/* Write wpa.conf.try atomically (mode 0600, PBKDF2-SHA1 PSK, NEVER plaintext password)
 * matching onvifd.c's exact write_wpa_try() format. Returns 0 on success, -1 on error. */
int wifi_qr_write_wpa_try(const struct wifi_qr_cfg *cfg, const char *wpa_try_path,
                          char *err, size_t err_cap);

/* Atomically signal S99network via /tmp/net_request ("try\n"). Returns 0 on success. */
int wifi_qr_request_net_try(const char *req_path);

#endif /* WIFI_QR_H */
