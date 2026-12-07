/* SPDX-License-Identifier: MIT */
/*
 * ax513_ipc.h - Shared config/status helpers, CRC32, and local doorbell event bus.
 */
#ifndef AX513_IPC_H
#define AX513_IPC_H

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define AX513_PERSIST_DIR           "/mnt/persist/cctv"
#define AX513_RUN_DIR               "/run/ax513"
#define AX513_EVENTS_SOCK           "/run/ax513/events.sock"
#define AX513_EVENTS_LOG            "/run/ax513/events.log"
#define AX513_CAPTURE_SOCK          "/run/ax513/capture.sock"
#define AX513_WIFID_SOCK            "/run/ax513/wifid.sock"
#define AX513_WIFI_CONF             "/mnt/persist/cctv/wifi.conf"
#define AX513_WIFI_STATUS_JSON      "/run/ax513/wifi_status.json"
#define AX513_CAPTURE_STATUS_JSON   "/run/ax513/capture_status.json"
#define AX513_AI_STATUS_JSON        "/run/ax513/ai_status.json"
#define AX513_BLE_SCAN_JSON         "/run/ax513/ble_scan.json"
#define AX513_DOORBELL_CONF         "/mnt/persist/cctv/doorbell.conf"
#define AX513_SNAP_PATH             "/run/ax513/snap.jpg"
#define AX513_QR_YUV_PATH           "/run/ax513/qr.yuv"
#define AX513_ONVIF_EVENTS_LOG      "/var/log/main/current"

static inline uint32_t ax513_crc32(const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= p[i];
        for (int b = 0; b < 8; b++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
    }
    return ~crc;
}

static inline int64_t ax513_mono_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000LL + ts.tv_nsec / 1000000LL;
}

static inline int ax513_mkdir_p(const char *path, mode_t mode) {
    char tmp[256];
    size_t n = strlen(path);
    if (n == 0 || n >= sizeof(tmp)) return -1;
    memcpy(tmp, path, n + 1);
    for (size_t i = 1; i < n; i++) {
        if (tmp[i] == '/') {
            tmp[i] = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
            tmp[i] = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST) return -1;
    return 0;
}

static inline int ax513_write_file_atomic(const char *path, const void *buf, size_t len, mode_t mode) {
    char tmp[300];
    if (snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", path, (long)getpid()) >= (int)sizeof(tmp))
        return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd);
            unlink(tmp);
            return -1;
        }
        off += (size_t)w;
    }
    if (fchmod(fd, mode) != 0 || close(fd) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, path) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

/* Parse key=value from a simple config file into out[outsz]. Returns 1 if found. */
static inline int ax513_conf_get(const char *path, const char *key, char *out, size_t outsz) {
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    char line[512];
    size_t klen = strlen(key);
    int found = 0;
    while (fgets(line, sizeof(line), f)) {
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '#' || *s == '\n' || *s == '\r' || *s == '\0') continue;
        if (strncmp(s, key, klen) == 0 && s[klen] == '=') {
            char *v = s + klen + 1;
            size_t vl = strlen(v);
            /* Strip ONLY line endings (preserve intentional trailing spaces in SSID/passwords) */
            while (vl > 0 && (v[vl - 1] == '\n' || v[vl - 1] == '\r'))
                v[--vl] = '\0';
            if (vl >= outsz) vl = outsz - 1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            found = 1;
        }
    }
    fclose(f);
    return found;
}

/* Escape a string safely for inclusion inside a JSON "..." literal */
static inline void ax513_json_escape(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) { dst[0] = '\0'; return; }
    size_t o = 0;
    for (size_t i = 0; src[i] != '\0' && o + 1 < dst_sz; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '"' || c == '\\') {
            if (o + 2 >= dst_sz) break;
            dst[o++] = '\\';
            dst[o++] = (char)c;
        } else if (c < 0x20u) {
            if (o + 6 >= dst_sz) break;
            int n = snprintf(dst + o, dst_sz - o, "\\u%04x", (unsigned)c);
            if (n > 0) o += (size_t)n;
        } else {
            dst[o++] = (char)c;
        }
    }
    dst[o] = '\0';
}

/* Send a short event string ("ring", "pir", "person", "usb", "battery_low") to events.sock */
static inline void ax513_emit_event(const char *sock_path, const char *log_path, const char *event_name) {
    if (!event_name || !*event_name) return;
    if (sock_path && *sock_path) {
        int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd >= 0) {
            struct sockaddr_un sa;
            memset(&sa, 0, sizeof(sa));
            sa.sun_family = AF_UNIX;
            snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", sock_path);
            (void)sendto(fd, event_name, strlen(event_name), MSG_DONTWAIT,
                         (struct sockaddr *)&sa, sizeof(sa));
            close(fd);
        }
    }
    if (log_path && *log_path) {
        int fd = open(log_path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644);
        if (fd >= 0) {
            char line[160];
            time_t now = time(NULL);
            int n = snprintf(line, sizeof(line), "%lld %s\n", (long long)now, event_name);
            if (n > 0) {
                ssize_t wr = write(fd, line, (size_t)n);
                (void)wr;
            }
            close(fd);
        }
    }
}

#endif /* AX513_IPC_H */
