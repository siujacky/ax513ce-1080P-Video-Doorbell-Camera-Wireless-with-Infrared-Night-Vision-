/* SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include "wifi_qr.h"
#include "cctv_crypto.h"

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_err(char *err, size_t cap, const char *msg) {
    if (err && cap) snprintf(err, cap, "%s", msg);
}

static int is_printable_ascii(const char *s, size_t n) {
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < 0x20 || c > 0x7e) return 0;
    }
    return 1;
}

static int is_hex64(const char *s, size_t n) {
    if (n != 64) return 0;
    for (size_t i = 0; i < 64; i++) {
        if (!isxdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

int wifi_qr_parse(const char *payload, size_t len, struct wifi_qr_cfg *out,
                  char *err, size_t err_cap)
{
    if (!payload || !out || len < 7 || len > 512) {
        set_err(err, err_cap, "payload too short or too long");
        return -1;
    }
    if (strncasecmp(payload, "WIFI:", 5) != 0) {
        set_err(err, err_cap, "not a WIFI: QR payload");
        return -1;
    }
    memset(out, 0, sizeof *out);

    char type[24] = "";
    int has_type = 0, has_ssid = 0, has_pass = 0;
    size_t i = 5;

    while (i < len) {
        /* Terminating empty field (";;") or trailing CR/LF */
        if (payload[i] == ';') { i++; continue; }
        if (payload[i] == '\r' || payload[i] == '\n') break;

        /* Key is single letter (or token) before ':' */
        size_t kstart = i;
        while (i < len && payload[i] != ':' && payload[i] != ';') i++;
        if (i >= len || payload[i] != ':') {
            set_err(err, err_cap, "malformed WIFI: field (missing ':')");
            return -1;
        }
        size_t klen = i - kstart;
        i++; /* skip ':' */

        /* Unescape value up to unescaped ';' */
        char val[128];
        size_t vlen = 0;
        int closed = 0;
        while (i < len) {
            char c = payload[i++];
            if (c == ';') { closed = 1; break; }
            if (c == '\\') {
                if (i >= len) {
                    set_err(err, err_cap, "dangling backslash escape");
                    return -1;
                }
                c = payload[i++];
            }
            if (c == '\0' || c == '\r' || c == '\n') {
                set_err(err, err_cap, "control byte in field");
                return -1;
            }
            if (vlen + 1 >= sizeof val) {
                set_err(err, err_cap, "field value too long");
                return -1;
            }
            val[vlen++] = c;
        }
        val[vlen] = '\0';
        (void)closed;

        if (klen == 1) {
            char key = (char)toupper((unsigned char)payload[kstart]);
            if (key == 'S') {
                if (vlen < 1 || vlen > 32) {
                    set_err(err, err_cap, "SSID must be 1..32 bytes");
                    return -1;
                }
                memcpy(out->ssid, val, vlen + 1);
                has_ssid = 1;
            } else if (key == 'P') {
                if (vlen > 64) {
                    set_err(err, err_cap, "password too long");
                    return -1;
                }
                memcpy(out->pass, val, vlen + 1);
                has_pass = 1;
            } else if (key == 'T') {
                snprintf(type, sizeof type, "%.23s", val);
                has_type = 1;
            } else if (key == 'H') {
                out->hidden = (!strcasecmp(val, "true") || !strcmp(val, "1"));
            }
        }
        explicit_bzero(val, sizeof val);
    }

    if (!has_ssid) {
        set_err(err, err_cap, "missing S: (SSID) field");
        return -1;
    }

    size_t plen = strlen(out->pass);
    if (!has_type || !type[0]) {
        out->sec = (has_pass && plen > 0) ? WIFI_SEC_WPA : WIFI_SEC_OPEN;
    } else if (!strcasecmp(type, "nopass") || !strcasecmp(type, "none") || !strcasecmp(type, "open")) {
        if (plen > 0) {
            set_err(err, err_cap, "nopass QR must not carry a password");
            return -1;
        }
        out->sec = WIFI_SEC_OPEN;
    } else if (!strcasecmp(type, "WPA") || !strcasecmp(type, "WPA2") ||
               !strcasecmp(type, "WPA/WPA2") || !strcasecmp(type, "WPA2-PSK") ||
               !strcasecmp(type, "SAE")) {
        out->sec = WIFI_SEC_WPA;
    } else {
        set_err(err, err_cap, "unsupported Wi-Fi security type (only WPA/WPA2/nopass)");
        return -1;
    }

    if (out->sec == WIFI_SEC_WPA) {
        if (is_hex64(out->pass, plen)) {
            /* valid raw 64-hex PSK */
        } else if (plen < 8 || plen > 63 || !is_printable_ascii(out->pass, plen)) {
            set_err(err, err_cap, "WPA2 password must be 8..63 printable ASCII characters");
            return -1;
        }
    }

    return 0;
}

int wifi_qr_write_wpa_try(const struct wifi_qr_cfg *cfg, const char *wpa_try_path,
                          char *err, size_t err_cap)
{
    if (!cfg || !wpa_try_path || !wpa_try_path[0]) {
        set_err(err, err_cap, "invalid arguments");
        return -1;
    }
    size_t sl = strlen(cfg->ssid);
    size_t pl = strlen(cfg->pass);
    if (sl < 1 || sl > 32) {
        set_err(err, err_cap, "SSID must be 1..32 bytes");
        return -1;
    }

    char hex_ssid[65];
    char psk[65] = "";
    hex_encode((const uint8_t *)cfg->ssid, sl, hex_ssid);

    if (cfg->sec == WIFI_SEC_WPA) {
        if (is_hex64(cfg->pass, pl)) {
            for (size_t i = 0; i < 64; i++) psk[i] = (char)tolower((unsigned char)cfg->pass[i]);
            psk[64] = '\0';
        } else if (wpa_psk_hex(cfg->pass, (const uint8_t *)cfg->ssid, sl, psk) != 0) {
            set_err(err, err_cap, "PBKDF2 PSK derivation failed");
            return -1;
        }
    }

    char shown[33];
    snprintf(shown, sizeof shown, "%s", cfg->ssid);
    for (char *c = shown; *c; c++) {
        if ((unsigned char)*c < 0x20 || (unsigned char)*c >= 0x7f) *c = '?';
    }

    char tmp[280];
    snprintf(tmp, sizeof tmp, "%s.new", wpa_try_path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) {
        explicit_bzero(psk, sizeof psk);
        if (err && err_cap) snprintf(err, err_cap, "open %s: %s", tmp, strerror(errno));
        return -1;
    }
    FILE *f = fdopen(fd, "w");
    if (!f) {
        close(fd);
        unlink(tmp);
        explicit_bzero(psk, sizeof psk);
        set_err(err, err_cap, "fdopen failed");
        return -1;
    }

    fprintf(f, "#ssid=%s\nnetwork={\n\tssid=%s\n\tscan_ssid=1\n", shown, hex_ssid);
    if (cfg->sec == WIFI_SEC_WPA)
        fprintf(f, "\tkey_mgmt=WPA-PSK\n\tpsk=%s\n", psk);
    else
        fprintf(f, "\tkey_mgmt=NONE\n");
    fprintf(f, "}\n");
    int ok = (fflush(f) == 0 && fsync(fileno(f)) == 0 && !ferror(f));
    fclose(f);
    explicit_bzero(psk, sizeof psk);

    if (!ok || chmod(tmp, 0600) != 0 || rename(tmp, wpa_try_path) != 0) {
        unlink(tmp);
        if (err && err_cap) snprintf(err, err_cap, "write/rename %s: %s", wpa_try_path, strerror(errno));
        return -1;
    }
    return 0;
}

int wifi_qr_request_net_try(const char *req_path)
{
    char tmp[280];
    snprintf(tmp, sizeof tmp, "%s.qr", req_path);
    unlink(tmp);
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
    if (fd < 0) return -1;
    ssize_t w = write(fd, "try\n", 4);
    close(fd);
    if (w != 4 || rename(tmp, req_path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}
