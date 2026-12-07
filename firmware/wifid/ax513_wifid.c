/* SPDX-License-Identifier: MIT */
/*
 * ax513-wifid: Clean open-source Allwinner XR806 (/dev/eonet) Wi-Fi & MCU daemon for AX513CE.
 *
 * Replaces the closed-source HalWifi/xrlink thread in ciapp without any cloud endpoints or
 * shell-injection system() calls. Communicates over /dev/eonet's 8-byte binary protocol:
 *   - Sends EONET_MSG_HOST_READY (0x19) on startup
 *   - Sends EONET_MSG_WIFI_CONNECT (0x04) from /mnt/persist/cctv/wifi.conf (reloaded on SIGHUP)
 *   - Applies IPv4 / netmask / MAC / default gateway via ioctl + /etc/resolv.conf atomically
 *   - Replies EONET_MSG_KEEPALIVE_ACK (0x1D) to XR806 keepalive pings (always-on RTSP mode)
 *   - Polls battery %, charging state, RSSI, and white-light state (0x07)
 *   - Forwards doorbell RING, PIR, USB, and BATTERY_LOW wake events to ax513-notifyd & onvifd
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "ax513_hw.h"
#include "ax513_ipc.h"
#include "ax513_voice.h"

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;
static volatile sig_atomic_t g_ble_pair = 0;
static volatile sig_atomic_t g_softap_toggle = 0;

static void on_sig(int s) {
    if (s == SIGHUP) g_reload = 1;
    else if (s == SIGUSR1) g_ble_pair = 1;
    else if (s == SIGUSR2) g_softap_toggle = 1;
    else g_stop = 1;
}

static void wlog(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "ax513-wifid: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

struct wifid_opts {
    const char *dev_path;
    const char *wifi_conf;
    const char *doorbell_conf;
    const char *persist_dir;
    const char *status_json;
    const char *ble_scan_json;
    const char *ctl_sock;
    const char *resolv_path;
    const char *events_sock;
    const char *events_log;
    const char *iface;
    const char *voice_dir;
    const char *qrsetup_bin;
    int         qrsetup_explicit;
    int         no_voice;
    int         dry_net;        /* 1 = skip real SIOCSIFADDR/SIOCADDRT (for offline tests) */
    int         always_on;      /* 1 = keep XR806 awake via keepalive ACKs */
    int         oneshot_ms;     /* >0 = exit cleanly after N ms (tests) */
    int         offline_warn_s; /* 60s default: speak "No Wi-Fi. Please enter setup mode." once */
    int         button_hold_ms; /* 10000ms default: 10s doorbell hold clears settings & enters setup */
    int         startup_btn_window_s; /* 30s default: doorbell button pressed during startup enters setup */
    int         setup_boot_delay_ms;
    int         setup_connect_timeout_s;
};

#define BLE_MAX_DEVICES 32

struct ble_device_rec {
    char     addr[20];
    uint8_t  addr_type;
    int8_t   rssi;
    uint8_t  is_ibeacon;
    int8_t   tx_power;
    uint16_t major;
    uint16_t minor;
    char     uuid[37];
    char     name[33];
    char     source[16];
    int64_t  last_seen_ts;
};

struct wifid_state {
    int     connected;
    int     was_connected;
    uint8_t wlan_mode;
    char    ssid[33];
    char    applied_ssid[33];
    char    applied_pass[65];
    int     wifi_creds_sent;
    char    ip[20];
    char    netmask[20];
    char    gateway[20];
    char    dns[4][20];
    char    mac[20];
    uint8_t mac_raw[6];
    char    ble_name[32];
    int     bat_charge;
    int     bat_percent;
    int     rssi;
    int     white_light;
    int     low_bat_sent;
    int     ble_pairing;
    int     pir_enabled;
    int     pir_sensitivity;
    char    front_led_mode[24];
    uint8_t front_led_red;
    uint8_t front_led_blue;
    uint8_t front_led_eff_red;
    uint8_t front_led_eff_blue;
    int     led_pwm_supported;
    int     led_alt_phase;
    int64_t last_led_alt_ms;
    int64_t breathe_t0_ms;
    int64_t last_led_breathe_ms;
    uint16_t breathe_acc;
    uint8_t breathe_last_phase;
    uint32_t xr806_caps;
    int     softap_supported;
    int     softap_active;
    int     softap_sta_count;
    char    softap_ssid[33];
    int     ble_scan_supported;
    int     ble_scan_enable_cfg;
    int     ble_scan_active;
    int     ble_dev_count;
    struct ble_device_rec ble_devs[BLE_MAX_DEVICES];
    int64_t last_ble_emit_ms;
    int     last_wifi_data_state;
    char    ble_rx_buf[512];
    size_t  ble_rx_len;
    char    last_applied_ip[20];
    char    last_spoken_ip[20];
    int     speak_ip_on_connect;
    int     setup_mode;
    char    setup_reason[32];
    int     setup_pending_qr;
    int     setup_waiting_connect;
    int64_t setup_connect_start_ms;
    int     had_wifi_conf_at_boot;
    int     no_wifi_warned;
    int64_t boot_ms;
    int64_t boot_flash_until_ms;
    int64_t ring_hold_start_ms;
    int64_t ring_hold_last_ms;
    int     ring_hold_count;
    int64_t last_reset_ms;
    int64_t last_disconnect_kick_ms;
    int     mac_applied;
    int64_t last_rx_ms;
    int64_t last_poll_ms;
    int64_t last_keepalive_ms;
    int64_t last_rtc_ms;
    uint32_t rx_packets;
    uint32_t tx_packets;
};

static int eonet_send(int fd, uint32_t msg_type, const void *payload, uint32_t len, struct wifid_state *st) {
    if (fd < 0 || len > 1024) return -1;
    uint8_t buf[sizeof(ax513_eonet_hdr_t) + 1024];
    ax513_eonet_hdr_t hdr;
    hdr.msg_type = msg_type;
    hdr.payload_len = len;
    memcpy(buf, &hdr, sizeof(hdr));
    if (payload && len > 0) memcpy(buf + sizeof(hdr), payload, len);
    size_t total = sizeof(hdr) + len;
    size_t off = 0;
    while (off < total) {
        ssize_t w = write(fd, buf + off, total - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (w == 0) {
            /* Verified stock AX513CE kernel eonet_write() calls eo_spi_send() and returns 0 on success */
            if (off == 0) break;
            return -1;
        }
        off += (size_t)w;
    }
    if (st) st->tx_packets++;
    return 0;
}

static void update_ble_name(struct wifid_state *st, const uint8_t mac[6]) {
    if (!(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5])) return;
    memcpy(st->mac_raw, mac, 6);
    snprintf(st->ble_name, sizeof(st->ble_name), "EKDBTR-%02x%02x%02x%02x%02x%02x",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

static int voice_allowed(const struct wifid_opts *opt) {
    if (opt->no_voice) return 0;
    if (opt->dry_net && !getenv("VF_RUNDIR")) return 0;
    return 1;
}

static const char *qrsetup_pid_path(void) {
    const char *e = getenv("AX513_QRSETUP_PID");
    return (e && e[0]) ? e : AX513_RUN_DIR "/qrsetup.pid";
}

static const char *qrsetup_status_path(void) {
    const char *e = getenv("AX513_QR_STATUS");
    return (e && e[0]) ? e : AX513_RUN_DIR "/qr_status.json";
}

static void stop_qrsetup_if_running(void) {
    FILE *f = fopen(qrsetup_pid_path(), "r");
    if (!f) return;
    long pid = 0;
    if (fscanf(f, "%ld", &pid) == 1 && pid > 1) (void)kill((pid_t)pid, SIGTERM);
    fclose(f);
}

static void spawn_qrsetup_setup_mode(const struct wifid_opts *opt) {
    if (!opt->qrsetup_bin || !opt->qrsetup_bin[0]) return;
    if (opt->dry_net && !opt->qrsetup_explicit) return;
    if (access(opt->qrsetup_bin, X_OK) != 0) {
        wlog("setup mode QR scanner unavailable (%s)", opt->qrsetup_bin);
        return;
    }
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        pid_t gc = fork();
        if (gc == 0) {
            const char *argv_buf[20];
            int ai = 0;
            argv_buf[ai++] = "ax513-qrsetup";
            argv_buf[ai++] = "--setup-mode";
            argv_buf[ai++] = "--wifi-conf";
            argv_buf[ai++] = opt->wifi_conf;
            argv_buf[ai++] = "--voice-dir";
            argv_buf[ai++] = opt->voice_dir;
            argv_buf[ai++] = "--status";
            argv_buf[ai++] = qrsetup_status_path();
            argv_buf[ai++] = "--wifi-status";
            argv_buf[ai++] = opt->status_json;
            argv_buf[ai++] = "--pid";
            argv_buf[ai++] = qrsetup_pid_path();
            argv_buf[ai++] = "--timeout";
            argv_buf[ai++] = "0";
            if (!voice_allowed(opt)) argv_buf[ai++] = "--no-voice";
            if (opt->dry_net) argv_buf[ai++] = "--no-persist";
            argv_buf[ai] = NULL;
            execv(opt->qrsetup_bin, (char *const *)argv_buf);
            _exit(127);
        }
        _exit(0);
    }
    (void)waitpid(pid, NULL, 0);
}

static void apply_mac_if_needed(const struct wifid_opts *opt, struct wifid_state *st, const uint8_t mac[6]) {
    if (opt->dry_net || st->mac_applied) return;
    if (!(mac[0] | mac[1] | mac[2] | mac[3] | mac[4] | mac[5])) return;

    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", opt->iface);

    if (ioctl(s, SIOCGIFHWADDR, &ifr) == 0 && memcmp(ifr.ifr_hwaddr.sa_data, mac, 6) == 0) {
        st->mac_applied = 1;
        close(s);
        return;
    }

    short orig_flags = 0;
    int had_flags = (ioctl(s, SIOCGIFFLAGS, &ifr) == 0);
    if (had_flags) {
        orig_flags = ifr.ifr_flags;
        if (orig_flags & IFF_UP) {
            ifr.ifr_flags = (short)(orig_flags & ~IFF_UP);
            (void)ioctl(s, SIOCSIFFLAGS, &ifr);
        }
    }

    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", opt->iface);
    ifr.ifr_hwaddr.sa_family = 1; /* ARPHRD_ETHER */
    memcpy(ifr.ifr_hwaddr.sa_data, mac, 6);
    if (ioctl(s, SIOCSIFHWADDR, &ifr) == 0) {
        st->mac_applied = 1;
        wlog("applied XR806 MAC %02x:%02x:%02x:%02x:%02x:%02x to %s",
             mac[0], mac[1], mac[2], mac[3], mac[4], mac[5], opt->iface);
    }

    if (had_flags && (orig_flags & IFF_UP)) {
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", opt->iface);
        ifr.ifr_flags = orig_flags;
        (void)ioctl(s, SIOCSIFFLAGS, &ifr);
    }
    close(s);
}

static void reload_tlsd_for_new_ip(void) {
    /* Stop cctv-tlsd so S75tlsd's supervisor restarts it with the new LAN IP SAN leaf cert */
    FILE *f = fopen("/run/ax513/tlsd.pid", "r");
    if (f) {
        long pid = 0;
        if (fscanf(f, "%ld", &pid) == 1 && pid > 1) (void)kill((pid_t)pid, SIGTERM);
        fclose(f);
    }
}

static int apply_ipv4_net(const struct wifid_opts *opt, struct wifid_state *st, const ax513_eonet_netinfo_t *ni) {
    /* Write /etc/resolv.conf atomically (no shell invocation) */
    if (opt->resolv_path && *opt->resolv_path) {
        char rbuf[256];
        size_t pos = 0;
        for (int i = 0; i < 4; i++) {
            if (ni->dns[i][0] == 0 && ni->dns[i][1] == 0 && ni->dns[i][2] == 0 && ni->dns[i][3] == 0)
                continue;
            int n = snprintf(rbuf + pos, sizeof(rbuf) - pos, "nameserver %u.%u.%u.%u\n",
                             ni->dns[i][0], ni->dns[i][1], ni->dns[i][2], ni->dns[i][3]);
            if (n > 0 && pos + (size_t)n < sizeof(rbuf)) pos += (size_t)n;
        }
        if (pos > 0) (void)ax513_write_file_atomic(opt->resolv_path, rbuf, pos, 0644);
    }

    if (opt->dry_net) return 0;

    apply_mac_if_needed(opt, st, ni->mac);

    int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (s < 0) return -1;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", opt->iface);

    /* Set IPv4 address */
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    memcpy(&sin.sin_addr.s_addr, ni->ip, 4);
    memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
    if (ioctl(s, SIOCSIFADDR, &ifr) != 0)
        wlog("SIOCSIFADDR %s failed: %s", opt->iface, strerror(errno));

    /* Set Netmask */
    memcpy(&sin.sin_addr.s_addr, ni->netmask, 4);
    memcpy(&ifr.ifr_netmask, &sin, sizeof(sin));
    (void)ioctl(s, SIOCSIFNETMASK, &ifr);

    /* Bring interface UP */
    if (ioctl(s, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= (short)(IFF_UP | IFF_RUNNING);
        (void)ioctl(s, SIOCSIFFLAGS, &ifr);
    }

    /* Set Default Gateway if non-zero */
    if (ni->gateway[0] | ni->gateway[1] | ni->gateway[2] | ni->gateway[3]) {
        struct rtentry rt;
        memset(&rt, 0, sizeof(rt));
        struct sockaddr_in *dst = (struct sockaddr_in *)&rt.rt_dst;
        struct sockaddr_in *gw  = (struct sockaddr_in *)&rt.rt_gateway;
        struct sockaddr_in *msk = (struct sockaddr_in *)&rt.rt_genmask;
        dst->sin_family = AF_INET;
        gw->sin_family  = AF_INET;
        msk->sin_family = AF_INET;
        memcpy(&gw->sin_addr.s_addr, ni->gateway, 4);
        rt.rt_flags = RTF_UP | RTF_GATEWAY;
        rt.rt_dev = (char *)opt->iface;
        (void)ioctl(s, SIOCADDRT, &rt);
    }

    close(s);

    if (strcmp(st->ip, "0.0.0.0") != 0 && strcmp(st->ip, st->last_applied_ip) != 0) {
        snprintf(st->last_applied_ip, sizeof(st->last_applied_ip), "%s", st->ip);
        reload_tlsd_for_new_ip();
    }
    return 0;
}

static void write_ble_scan_json(const struct wifid_opts *opt, const struct wifid_state *st) {
    if (!opt->ble_scan_json || !*opt->ble_scan_json) return;
    size_t cap = 512u + (size_t)BLE_MAX_DEVICES * 256u;
    char *buf = malloc(cap);
    if (!buf) return;
    size_t pos = 0;
    int n = snprintf(buf + pos, cap - pos,
        "{\"supported\":%s,\"scanning\":%s,\"count\":%d,\"updated_ts\":%lld,\"devices\":[",
        st->ble_scan_supported ? "true" : "false",
        st->ble_scan_active ? "true" : "false",
        st->ble_dev_count, (long long)time(NULL));
    if (n > 0) pos += (size_t)n;
    for (int i = 0; i < st->ble_dev_count && pos + 240u < cap; i++) {
        const struct ble_device_rec *d = &st->ble_devs[i];
        char name_esc[80], src_esc[32];
        ax513_json_escape(d->name, name_esc, sizeof(name_esc));
        ax513_json_escape(d->source, src_esc, sizeof(src_esc));
        n = snprintf(buf + pos, cap - pos,
            "%s{\"addr\":\"%s\",\"addr_type\":%u,\"rssi\":%d,\"name\":\"%s\","
            "\"is_ibeacon\":%s,\"uuid\":\"%s\",\"major\":%u,\"minor\":%u,"
            "\"tx_power\":%d,\"source\":\"%s\",\"last_seen\":%lld}",
            i ? "," : "",
            d->addr, (unsigned)d->addr_type, (int)d->rssi, name_esc,
            d->is_ibeacon ? "true" : "false", d->uuid,
            (unsigned)d->major, (unsigned)d->minor, (int)d->tx_power,
            src_esc, (long long)d->last_seen_ts);
        if (n > 0 && pos + (size_t)n + 8u < cap) pos += (size_t)n;
    }
    if (pos + 4u < cap) {
        buf[pos++] = ']';
        buf[pos++] = '}';
        buf[pos++] = '\n';
        buf[pos] = '\0';
        (void)ax513_write_file_atomic(opt->ble_scan_json, buf, pos, 0644);
    }
    free(buf);
}

static void write_status_json(const struct wifid_opts *opt, const struct wifid_state *st) {
    char ssid_esc[128], ap_esc[128], led_esc[48], sr_esc[64];
    ax513_json_escape(st->ssid, ssid_esc, sizeof(ssid_esc));
    ax513_json_escape(st->softap_ssid, ap_esc, sizeof(ap_esc));
    ax513_json_escape(st->front_led_mode[0] ? st->front_led_mode : "auto", led_esc, sizeof(led_esc));
    ax513_json_escape(st->setup_reason, sr_esc, sizeof(sr_esc));
    char buf[1920];
    int n = snprintf(buf, sizeof(buf),
        "{\"connected\":%d,\"wlan_mode\":%u,\"ble_pairing\":%d,\"ble_name\":\"%s\","
        "\"setup_mode\":%d,\"setup_reason\":\"%s\",\"speak_ip_on_connect\":%d,"
        "\"ble_scan_supported\":%s,\"ble_scan_active\":%d,\"ble_device_count\":%d,"
        "\"pir_enabled\":%d,\"pir_sensitivity\":%d,"
        "\"front_led_mode\":\"%s\",\"front_led_red\":%u,\"front_led_blue\":%u,"
        "\"front_led_cfg_red\":%u,\"front_led_cfg_blue\":%u,\"led_pwm_supported\":%s,"
        "\"softap_supported\":%s,\"softap_active\":%d,\"softap_ssid\":\"%s\",\"softap_clients\":%d,"
        "\"xr806_caps\":%u,\"iface\":\"%s\",\"ssid\":\"%s\","
        "\"ip\":\"%s\",\"netmask\":\"%s\",\"gateway\":\"%s\",\"mac\":\"%s\","
        "\"battery_charging\":%d,\"battery_percent\":%d,\"rssi\":%d,"
        "\"white_light\":%d,\"always_on\":%d,\"rx_packets\":%u,\"tx_packets\":%u}\n",
        st->connected, st->wlan_mode, st->ble_pairing, st->ble_name,
        st->setup_mode, sr_esc, st->speak_ip_on_connect,
        st->ble_scan_supported ? "true" : "false", st->ble_scan_active, st->ble_dev_count,
        st->pir_enabled, st->pir_sensitivity,
        led_esc, (unsigned)(st->front_led_eff_red <= 3u ? st->front_led_eff_red : AX513_LED_OFF),
        (unsigned)(st->front_led_eff_blue <= 3u ? st->front_led_eff_blue : AX513_LED_OFF),
        (unsigned)st->front_led_red, (unsigned)st->front_led_blue,
        st->led_pwm_supported ? "true" : "false",
        st->softap_supported ? "true" : "false", st->softap_active, ap_esc, st->softap_sta_count,
        st->xr806_caps, opt->iface, ssid_esc,
        st->ip, st->netmask, st->gateway, st->mac,
        st->bat_charge, st->bat_percent, st->rssi,
        st->white_light, opt->always_on, st->rx_packets, st->tx_packets);
    if (n > 0 && (size_t)n < sizeof(buf)) {
        (void)ax513_write_file_atomic(opt->status_json, buf, (size_t)n, 0644);
    }
}

/* Send verified stock 1-byte EONET_MSG_PIR_LEVEL (0x05) to XR806 (ciapp @ 0x27324 / 0x27b02) */
static void send_pir_config(int fd, struct wifid_state *st) {
    int sens = st->pir_sensitivity;
    if (sens < 1) sens = 1;
    if (sens > 3) sens = 3;
    uint8_t pir_val = st->pir_enabled ? (uint8_t)sens : 0u;
    (void)eonet_send(fd, EONET_MSG_PIR_LEVEL, &pir_val, 1u, st);
    wlog("XR806 PIR_LEVEL (0x05) -> enable=%d sensitivity=%d wire=%u",
         st->pir_enabled, sens, (unsigned)pir_val);
}

static int front_led_mode_valid(const char *m) {
    return m && (!strcmp(m, "off") || !strcmp(m, "blue_solid") || !strcmp(m, "red_solid") ||
                 !strcmp(m, "purple_solid") ||
                 !strcmp(m, "blue_blink_slow") || !strcmp(m, "blue_blink_fast") ||
                 !strcmp(m, "red_blink_slow") || !strcmp(m, "red_blink_fast") ||
                 !strcmp(m, "purple_blink_slow") || !strcmp(m, "purple_blink_fast") ||
                 !strcmp(m, "red_blue_alt") || !strcmp(m, "breathe_3color") ||
                 !strcmp(m, "auto") || !strcmp(m, "custom"));
}

static void front_led_resolve(const struct wifid_state *st, uint8_t *out_r, uint8_t *out_b) {
    uint8_t r = AX513_LED_OFF, b = AX513_LED_OFF;
    /* Brief Purple (Red+Blue) boot-ready cue so user knows the exact instant Linux is listening for startup button press */
    if (!st->setup_mode && st->boot_flash_until_ms > 0 && ax513_mono_ms() < st->boot_flash_until_ms) {
        *out_r = AX513_LED_SOLID;
        *out_b = AX513_LED_SOLID;
        return;
    }
    const char *m = st->front_led_mode[0] ? st->front_led_mode : "auto";
    if (!strcmp(m, "off")) {
        r = AX513_LED_OFF; b = AX513_LED_OFF;
    } else if (!strcmp(m, "blue_solid")) {
        r = AX513_LED_OFF; b = AX513_LED_SOLID;
    } else if (!strcmp(m, "red_solid")) {
        r = AX513_LED_SOLID; b = AX513_LED_OFF;
    } else if (!strcmp(m, "purple_solid")) {
        r = AX513_LED_SOLID; b = AX513_LED_SOLID;
    } else if (!strcmp(m, "blue_blink_slow")) {
        r = AX513_LED_OFF; b = AX513_LED_BLINK_SLOW;
    } else if (!strcmp(m, "blue_blink_fast")) {
        r = AX513_LED_OFF; b = AX513_LED_BLINK_FAST;
    } else if (!strcmp(m, "red_blink_slow")) {
        r = AX513_LED_BLINK_SLOW; b = AX513_LED_OFF;
    } else if (!strcmp(m, "red_blink_fast")) {
        r = AX513_LED_BLINK_FAST; b = AX513_LED_OFF;
    } else if (!strcmp(m, "purple_blink_slow")) {
        r = AX513_LED_BLINK_SLOW; b = AX513_LED_BLINK_SLOW;
    } else if (!strcmp(m, "purple_blink_fast")) {
        r = AX513_LED_BLINK_FAST; b = AX513_LED_BLINK_FAST;
    } else if (!strcmp(m, "red_blue_alt")) {
        if (st->led_alt_phase & 1) { r = AX513_LED_OFF; b = AX513_LED_SOLID; }
        else                       { r = AX513_LED_SOLID; b = AX513_LED_OFF; }
    } else if (!strcmp(m, "breathe_3color")) {
        r = AX513_LED_OFF; b = AX513_LED_OFF;
    } else if (!strcmp(m, "custom")) {
        r = (st->front_led_red  <= 3u) ? st->front_led_red  : AX513_LED_OFF;
        b = (st->front_led_blue <= 3u) ? st->front_led_blue : AX513_LED_OFF;
    } else { /* "auto" */
        if (st->setup_mode || st->ble_pairing) {
            r = AX513_LED_BLINK_FAST; b = AX513_LED_OFF;
        } else if (st->connected) {
            r = AX513_LED_OFF; b = AX513_LED_SOLID;
        } else {
            r = AX513_LED_BLINK_SLOW; b = AX513_LED_OFF;
        }
    }
    *out_r = r;
    *out_b = b;
}

/* Gamma-2.0 raised-cosine breathing LUT: round(255 * (0.5 * (1 - cos(2*pi*k/64)))^2) */
static const uint8_t kBreatheLut[64] = {
      0,   0,   0,   0,   0,   1,   2,   3,   5,   8,  12,  17,  24,  32,  41,  52,
     64,  77,  91, 107, 123, 139, 155, 171, 186, 200, 213, 224, 234, 242, 248, 253,
    255, 253, 248, 242, 234, 224, 213, 200, 186, 171, 155, 139, 123, 107,  91,  77,
     64,  52,  41,  32,  24,  17,  12,   8,   5,   3,   2,   1,   0,   0,   0,   0
};

/*
 * 3-Color Breathing Light (Red -> Purple -> Blue, 6.0 s cycle = 2.0 s per color).
 * Uses 1st-order Sigma-Delta (PDM) at ~83 Hz over EONET_MSG_LED_CTRL (0x13)
 * with active-low wire polarity (AX513_LED_SOLID=0, AX513_LED_OFF=1).
 * During Purple, both channels switch synchronously so Red+Blue always blend cleanly.
 * Sends SPI packet ONLY when the [red, blue] wire state changes (no log/JSON churn).
 */
static void front_led_breathe_tick(int fd, struct wifid_state *st, int64_t now) {
    if (strcmp(st->front_led_mode, "breathe_3color") != 0) return;
    if (!st->setup_mode && st->boot_flash_until_ms > 0 && now < st->boot_flash_until_ms) return;
    if (st->last_led_breathe_ms != 0 && (now - st->last_led_breathe_ms) < 8) return;
    st->last_led_breathe_ms = now;
    if (st->breathe_t0_ms <= 0) st->breathe_t0_ms = now;

    int64_t elapsed = now - st->breathe_t0_ms;
    if (elapsed < 0) elapsed = 0;
    uint32_t cyc_ms = (uint32_t)(elapsed % 6000LL);
    uint8_t phase = (uint8_t)(cyc_ms / 2000u);       /* 0=Red, 1=Purple, 2=Blue */
    uint32_t sub_ms = cyc_ms % 2000u;
    uint32_t idx = (sub_ms * 64u) / 2000u;
    if (idx > 63u) idx = 63u;
    uint8_t duty = kBreatheLut[idx];

    if (phase != st->breathe_last_phase) {
        st->breathe_last_phase = phase;
        st->breathe_acc = 0u;
    }

    int lit = 0;
    if (duty >= 255u) {
        lit = 1;
        st->breathe_acc = 0u;
    } else if (duty == 0u) {
        lit = 0;
        st->breathe_acc = 0u;
    } else {
        st->breathe_acc = (uint16_t)(st->breathe_acc + (uint16_t)duty);
        if (st->breathe_acc >= 256u) {
            st->breathe_acc = (uint16_t)(st->breathe_acc - 256u);
            lit = 1;
        }
    }

    uint8_t led[2] = { AX513_LED_OFF, AX513_LED_OFF };
    if (lit) {
        if (phase == 0u) {
            led[0] = AX513_LED_SOLID; led[1] = AX513_LED_OFF;   /* Red */
        } else if (phase == 1u) {
            led[0] = AX513_LED_SOLID; led[1] = AX513_LED_SOLID; /* Purple (Red + Blue) */
        } else {
            led[0] = AX513_LED_OFF;   led[1] = AX513_LED_SOLID; /* Blue */
        }
    }

    if (led[0] != st->front_led_eff_red || led[1] != st->front_led_eff_blue) {
        st->front_led_eff_red = led[0];
        st->front_led_eff_blue = led[1];
        (void)eonet_send(fd, EONET_MSG_LED_CTRL, led, sizeof(led), st);
    }
}

/* Send verified stock 2-byte EONET_MSG_LED_CTRL (0x13) to XR806 (ciapp @ 0x2759c & LedManager @ 0x390ec) */
static void send_front_led(int fd, struct wifid_state *st, int force) {
    int in_boot_flash = (!st->setup_mode && st->boot_flash_until_ms > 0 && ax513_mono_ms() < st->boot_flash_until_ms);
    if (!in_boot_flash && !strcmp(st->front_led_mode, "breathe_3color")) {
        int64_t now = ax513_mono_ms();
        if (force || st->breathe_t0_ms == 0) {
            st->breathe_t0_ms = (now > 300) ? (now - 300) : now;
            st->last_led_breathe_ms = 0;
            st->breathe_acc = 0u;
            st->breathe_last_phase = 0u;
            wlog("XR806 LED_CTRL (0x13) -> mode=breathe_3color (Red/Purple/Blue PDM breathing)");
        }
        front_led_breathe_tick(fd, st, now);
        return;
    }
    uint8_t led[2];
    front_led_resolve(st, &led[0], &led[1]);
    if (!force && led[0] == st->front_led_eff_red && led[1] == st->front_led_eff_blue) return;
    st->front_led_eff_red = led[0];
    st->front_led_eff_blue = led[1];
    (void)eonet_send(fd, EONET_MSG_LED_CTRL, led, sizeof(led), st);
    wlog("XR806 LED_CTRL (0x13) -> mode=%s red=%u blue=%u",
         st->front_led_mode[0] ? st->front_led_mode : "auto",
         (unsigned)led[0], (unsigned)led[1]);
}

static void ble_scan_set_mode(int fd, const struct wifid_opts *opt, struct wifid_state *st, int enable) {
    enable = enable ? 1 : 0;
    if (!st->ble_scan_supported) {
        st->ble_scan_active = 0;
        write_ble_scan_json(opt, st);
        write_status_json(opt, st);
        return;
    }
    ax513_eonet_ble_scan_ctrl_t ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.enable = (uint8_t)enable;
    ctrl.active = 1u;
    ctrl.interval_ms = 200u;
    ctrl.window_ms = 60u;
    ctrl.ibeacon_only = 0u;
    if (eonet_send(fd, EONET_MSG_BLE_SCAN_CTRL, &ctrl, sizeof(ctrl), st) == 0) {
        st->ble_scan_active = enable;
        wlog("Phase-2 XR806 BLE scan -> %d", enable);
    }
    write_ble_scan_json(opt, st);
    write_status_json(opt, st);
}

static void ble_record_device(const struct wifid_opts *opt, struct wifid_state *st,
                              const struct ble_device_rec *rec, int force_emit) {
    int idx = -1;
    for (int i = 0; i < st->ble_dev_count; i++) {
        if (strcmp(st->ble_devs[i].addr, rec->addr) == 0) { idx = i; break; }
    }
    int is_new = (idx < 0);
    if (idx < 0) {
        if (st->ble_dev_count < BLE_MAX_DEVICES) {
            idx = st->ble_dev_count++;
        } else {
            /* Evict oldest entry */
            idx = 0;
            for (int i = 1; i < BLE_MAX_DEVICES; i++) {
                if (st->ble_devs[i].last_seen_ts < st->ble_devs[idx].last_seen_ts) idx = i;
            }
        }
    }
    st->ble_devs[idx] = *rec;
    write_ble_scan_json(opt, st);
    write_status_json(opt, st);

    int64_t now_ms = ax513_mono_ms();
    if (force_emit || is_new || st->last_ble_emit_ms == 0 || (now_ms - st->last_ble_emit_ms >= 10000LL)) {
        st->last_ble_emit_ms = now_ms;
        ax513_emit_event(opt->events_sock, opt->events_log, "ble_scan");
    }
}

static void load_doorbell_wifid_cfg(const struct wifid_opts *opt, struct wifid_state *st, int *always_on_io) {
    char v[64];
    st->pir_enabled = 1;
    st->pir_sensitivity = 2;
    st->ble_scan_enable_cfg = 1;
    st->speak_ip_on_connect = 1; /* Default ON: speak IP twice after connect until disabled in Web Admin */
    snprintf(st->front_led_mode, sizeof(st->front_led_mode), "auto");
    st->front_led_red = AX513_LED_OFF;
    st->front_led_blue = AX513_LED_SOLID;
    if (ax513_conf_get(opt->doorbell_conf, "always_on", v, sizeof(v))) {
        *always_on_io = (atoi(v) != 0);
    }
    if (ax513_conf_get(opt->doorbell_conf, "speak_ip_on_connect", v, sizeof(v))) {
        st->speak_ip_on_connect = atoi(v) ? 1 : 0;
    }
    if (ax513_conf_get(opt->doorbell_conf, "pir_enabled", v, sizeof(v))) {
        st->pir_enabled = atoi(v) ? 1 : 0;
    }
    if (ax513_conf_get(opt->doorbell_conf, "pir_sensitivity", v, sizeof(v))) {
        st->pir_sensitivity = atoi(v);
        if (st->pir_sensitivity < 1) st->pir_sensitivity = 1;
        if (st->pir_sensitivity > 3) st->pir_sensitivity = 3;
    }
    if (ax513_conf_get(opt->doorbell_conf, "ble_scan_enable", v, sizeof(v))) {
        st->ble_scan_enable_cfg = atoi(v) ? 1 : 0;
    }
    if (ax513_conf_get(opt->doorbell_conf, "front_led_mode", v, sizeof(v)) && front_led_mode_valid(v)) {
        snprintf(st->front_led_mode, sizeof(st->front_led_mode), "%.23s", v);
    }
    if (ax513_conf_get(opt->doorbell_conf, "front_led_red", v, sizeof(v))) {
        int r = atoi(v);
        if (r < 0) r = 0;
        if (r > 3) r = 3;
        st->front_led_red = (uint8_t)r;
    }
    if (ax513_conf_get(opt->doorbell_conf, "front_led_blue", v, sizeof(v))) {
        int b = atoi(v);
        if (b < 0) b = 0;
        if (b > 3) b = 3;
        st->front_led_blue = (uint8_t)b;
    }
}

static void softap_set_mode(int fd, const struct wifid_opts *opt, struct wifid_state *st, int enable) {
    if (!st->softap_supported) {
        wlog("SoftAP requested (enable=%d) but stock XR806 has no SoftAP capability (requires Phase-2 XR806 firmware)", enable);
        return;
    }
    ax513_eonet_softap_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.enable = enable ? 1u : 0u;
    if (enable) {
        cfg.channel = 6u;
        cfg.hidden = 0u;
        cfg.max_sta = 4u;
        cfg.ap_ip[0] = 192; cfg.ap_ip[1] = 168; cfg.ap_ip[2] = 4; cfg.ap_ip[3] = 1;
        cfg.ap_mask[0] = 255; cfg.ap_mask[1] = 255; cfg.ap_mask[2] = 255; cfg.ap_mask[3] = 0;
        cfg.dhcp_start[0] = 192; cfg.dhcp_start[1] = 168; cfg.dhcp_start[2] = 4; cfg.dhcp_start[3] = 10;
        cfg.dhcp_end[0] = 192; cfg.dhcp_end[1] = 168; cfg.dhcp_end[2] = 4; cfg.dhcp_end[3] = 50;
        if (st->mac_raw[4] | st->mac_raw[5]) {
            snprintf(cfg.ssid, sizeof(cfg.ssid), "AX513-Setup-%02X%02X", st->mac_raw[4], st->mac_raw[5]);
        } else {
            snprintf(cfg.ssid, sizeof(cfg.ssid), "AX513-Doorbell-Setup");
        }
        char ap_psk[64] = {0};
        if (ax513_conf_get(opt->doorbell_conf, "softap_password", ap_psk, sizeof(ap_psk)) &&
            strlen(ap_psk) >= 8u && strlen(ap_psk) < sizeof(cfg.password)) {
            memcpy(cfg.password, ap_psk, strlen(ap_psk));
        }
        snprintf(st->softap_ssid, sizeof(st->softap_ssid), "%s", cfg.ssid);
    } else {
        st->softap_active = 0;
        st->softap_sta_count = 0;
        st->softap_ssid[0] = '\0';
    }
    (void)eonet_send(fd, EONET_MSG_SOFTAP_CFG, &cfg, sizeof(cfg), st);
    wlog("Phase-2 XR806 SoftAP -> %d (ssid=%s)", enable ? 1 : 0, enable ? cfg.ssid : "off");
    write_status_json(opt, st);
}

static void ble_set_mode(int fd, const struct wifid_opts *opt, struct wifid_state *st, uint8_t mode) {
    st->ble_pairing = (mode == 1) ? 1 : 0;
    st->ble_rx_len = 0;
    (void)eonet_send(fd, EONET_MSG_BLE_MODE, &mode, 1, st);
    wlog("XR806 BLE pairing mode -> %u", (unsigned)mode);
    if (!strcmp(st->front_led_mode, "auto")) send_front_led(fd, st, 0);
    write_status_json(opt, st);
}

static void ble_send_status(int fd, struct wifid_state *st, const char *msg) {
    if (!msg || !*msg) return;
    (void)eonet_send(fd, EONET_MSG_BLE_TX, msg, (uint32_t)strlen(msg), st);
}

static void signal_pid_file(const char *path, int sig) {
    FILE *f = fopen(path, "r");
    if (!f) return;
    long pid = 0;
    if (fscanf(f, "%ld", &pid) == 1 && pid > 1) (void)kill((pid_t)pid, sig);
    fclose(f);
}

/* Delay web/TLS daemon restart + IPv4 drop slightly so onvifd finishes replying 200 OK to the browser first */
static void reload_web_daemons_and_drop_ip_async(const char *iface) {
    pid_t pid = fork();
    if (pid < 0) return;
    if (pid == 0) {
        pid_t gc = fork();
        if (gc == 0) {
            usleep(300000);
            signal_pid_file("/run/ax513/onvifd.pid", SIGTERM);
            signal_pid_file("/run/ax513/tlsd.pid", SIGTERM);
            if (iface && iface[0]) {
                int s = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
                if (s >= 0) {
                    struct ifreq ifr;
                    memset(&ifr, 0, sizeof(ifr));
                    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
                    struct sockaddr_in sin;
                    memset(&sin, 0, sizeof(sin));
                    sin.sin_family = AF_INET;
                    memcpy(&ifr.ifr_addr, &sin, sizeof(sin));
                    (void)ioctl(s, SIOCSIFADDR, &ifr);
                    close(s);
                }
            }
            _exit(0);
        }
        _exit(0);
    }
    (void)waitpid(pid, NULL, 0);
}

static void unlink_dir_files(const char *dir) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *de;
    while ((de = readdir(d)) != NULL) {
        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
        char fp[512];
        if (snprintf(fp, sizeof(fp), "%s/%s", dir, de->d_name) >= (int)sizeof(fp)) continue;
        struct stat st;
        if (lstat(fp, &st) == 0 && !S_ISDIR(st.st_mode)) {
            (void)unlink(fp);
        }
    }
    closedir(d);
}

static int read_acked_wake_type(const struct wifid_opts *opt) {
    if (!opt || !opt->persist_dir || !opt->persist_dir[0]) return -1;
    char path[320];
    if (snprintf(path, sizeof(path), "%s/wake_acked", opt->persist_dir) >= (int)sizeof(path)) return -1;
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    int v = -1;
    if (fscanf(f, "%d", &v) != 1) v = -1;
    fclose(f);
    return v;
}

static void write_acked_wake_type(const struct wifid_opts *opt, int wake_type) {
    if (!opt || !opt->persist_dir || !opt->persist_dir[0]) return;
    char path[320];
    if (snprintf(path, sizeof(path), "%s/wake_acked", opt->persist_dir) >= (int)sizeof(path)) return;
    if (wake_type < 0) {
        (void)unlink(path);
        return;
    }
    char buf[16];
    int n = snprintf(buf, sizeof(buf), "%d\n", wake_type);
    if (n > 0 && n < (int)sizeof(buf)) {
        (void)ax513_write_file_atomic(path, buf, (size_t)n, 0600);
    }
}

static void clear_all_old_settings(const struct wifid_opts *opt, struct wifid_state *st, int *always_on_io) {
    /* 1. Clear Wi-Fi config & all persisted settings/auth/TLS files */
    if (opt->wifi_conf && opt->wifi_conf[0]) (void)unlink(opt->wifi_conf);
    if (opt->persist_dir && opt->persist_dir[0]) {
        unlink_dir_files(opt->persist_dir);
        char tls_dir[320];
        if (snprintf(tls_dir, sizeof(tls_dir), "%s/tls", opt->persist_dir) < (int)sizeof(tls_dir)) {
            unlink_dir_files(tls_dir);
            (void)ax513_mkdir_p(tls_dir, 0700);
        }
        /* Re-seed clean default camera.conf & doorbell.conf (speak_ip_on_connect=1) */
        char cam_path[320];
        if (snprintf(cam_path, sizeof(cam_path), "%s/camera.conf", opt->persist_dir) < (int)sizeof(cam_path)) {
            static const char kDefaultCam[] =
                "name=ax513-doorbell\nlabel=Front Doorbell\ntz=UTC0\nmediad=1\n";
            (void)ax513_write_file_atomic(cam_path, kDefaultCam, sizeof(kDefaultCam) - 1u, 0600);
        }
        /* If XR806 currently has wakeup_type=5/3 latched in MCU RAM, record ack so post-setup Linux reboots never re-wipe Wi-Fi */
        if (st->last_wifi_data_state == (int)AX513_WAKE_EVENT_QRCODE ||
            st->last_wifi_data_state == (int)AX513_WAKE_EVENT_RING) {
            write_acked_wake_type(opt, st->last_wifi_data_state);
        }
    }
    if (opt->doorbell_conf && opt->doorbell_conf[0]) {
        static const char kDefaultDb[] =
            "device_name=ax513-doorbell\nwebhook_url=\nwebhook_format=json\nattach_jpeg=1\n"
            "rf433_enabled=1\nrf433_sn=0x123456\nspeaker_chime=1\nring_cooldown_s=5\n"
            "pir_cooldown_s=15\nble_cooldown_s=30\nalways_on=1\nnight_vision_mode=auto\n"
            "ir_cut=1\nir_led=0\nnight_mode=0\ninsecure_tls=0\nai_enabled=1\nai_boxes=1\n"
            "ai_threshold=55\nai_fps=2\nai_cooldown_s=10\npir_enabled=1\npir_sensitivity=2\n"
            "ble_scan_enable=1\nfront_led_mode=auto\nfront_led_red=1\nfront_led_blue=0\n"
            "mic_gain=80\nspeak_ip_on_connect=1\n"
            "webhook_ring=1\nwebhook_pir=1\nwebhook_ai=1\nwebhook_ble=1\n";
        (void)ax513_write_file_atomic(opt->doorbell_conf, kDefaultDb, sizeof(kDefaultDb) - 1u, 0600);
    }

    /* 2. Reset in-memory Wi-Fi, BLE cache & config state */
    st->ssid[0] = '\0';
    st->applied_ssid[0] = '\0';
    st->applied_pass[0] = '\0';
    st->wifi_creds_sent = 0;
    st->connected = 0;
    st->was_connected = 0;
    snprintf(st->ip, sizeof(st->ip), "0.0.0.0");
    snprintf(st->netmask, sizeof(st->netmask), "0.0.0.0");
    snprintf(st->gateway, sizeof(st->gateway), "0.0.0.0");
    st->last_applied_ip[0] = '\0';
    st->last_spoken_ip[0] = '\0';
    st->had_wifi_conf_at_boot = 0;
    st->no_wifi_warned = 0;
    st->ble_dev_count = 0;
    write_ble_scan_json(opt, st);
    load_doorbell_wifid_cfg(opt, st, always_on_io);
    ax513_emit_event(opt->events_sock, opt->events_log, "events_clear");

    /* 3. Commit cleared defaults SYNCHRONOUSLY to read-only JFFS2 flash & reload sibling daemons */
    if (!opt->dry_net) {
        (void)unlink(AX513_RUN_DIR "/qr_status.json");
        int ps_rc = ax513_persist_save_sync();
        wlog("factory setup reset: ax513-persist-save --wait -> rc=%d", ps_rc);
        signal_pid_file("/run/ax513/notifyd.pid", SIGHUP);
        signal_pid_file("/run/ax513/aid.pid", SIGHUP);
        reload_web_daemons_and_drop_ip_async(opt->iface);
    }
    wlog("factory setup reset: cleared all old settings and restored clean defaults");
}

static void enter_setup_mode(int fd, const struct wifid_opts *opt, struct wifid_state *st,
                             const char *reason, int announce_voice, int defer_qr) {
    st->setup_mode = 1;
    st->boot_flash_until_ms = 0;
    st->setup_waiting_connect = 0;
    snprintf(st->setup_reason, sizeof(st->setup_reason), "%.31s", (reason && reason[0]) ? reason : "setup");
    ble_set_mode(fd, opt, st, 1);
    if (announce_voice && voice_allowed(opt)) {
        ax513_voice_play_async2(opt->voice_dir, "setup_mode.ulaw", NULL, 20000);
    }
    if (defer_qr && opt->setup_boot_delay_ms > 0) {
        st->setup_pending_qr = 1;
    } else {
        st->setup_pending_qr = 0;
        spawn_qrsetup_setup_mode(opt);
    }
    send_front_led(fd, st, 1);
    write_status_json(opt, st);
    wlog("entered setup mode (reason=%s defer_qr=%d)", st->setup_reason, st->setup_pending_qr);
}

static void exit_setup_mode(int fd, const struct wifid_opts *opt, struct wifid_state *st) {
    if (st->setup_mode || st->setup_pending_qr || st->setup_waiting_connect) {
        st->setup_mode = 0;
        st->setup_pending_qr = 0;
        st->setup_waiting_connect = 0;
        st->setup_reason[0] = '\0';
        stop_qrsetup_if_running();
    }
    if (st->ble_pairing) {
        ble_set_mode(fd, opt, st, 0);
    }
}

static void trigger_button_hold_setup_reset(int fd, const struct wifid_opts *opt,
                                            struct wifid_state *st, int *always_on_io,
                                            const char *reason) {
    int64_t now = ax513_mono_ms();
    if (st->last_reset_ms > 0 && (now - st->last_reset_ms) < 5000LL) return;
    st->last_reset_ms = now;
    st->ring_hold_start_ms = 0;
    st->ring_hold_last_ms = 0;
    st->ring_hold_count = 0;

    wlog("setup reset triggered (%s)", reason ? reason : "button");
    stop_qrsetup_if_running();
    ax513_voice_stop();
    clear_all_old_settings(opt, st, always_on_io);
    /* Verified on live AX513CE + XR806 silicon & ciapp (@0x2eeda / @0x2760c):
     *   0x06 cuts AX513CE power (POWER_OFF) and 0x22 immediately hard-reboots AX513CE (REBOOT_SOC)!
     *   Enter Setup Mode cleanly via BLE_MODE (0x03, [1]) without power-cutting or rebooting the SoC. */
    st->last_disconnect_kick_ms = now;
    send_pir_config(fd, st);
    ax513_emit_event(opt->events_sock, opt->events_log, "setup_reset");
    int defer_qr = (opt->setup_boot_delay_ms > 0 && (now - st->boot_ms) < (int64_t)opt->setup_boot_delay_ms) ? 1 : 0;
    enter_setup_mode(fd, opt, st, reason ? reason : "button_hold_10s", 1, defer_qr);
}

/* Parse clean BLE Wi-Fi provisioning payload:
 *   1) Standard URI: WIFI:T:WPA;S:<SSID>;P:<PASS>;; (supports \; \: \\ escapes)
 *   2) Key-value lines: ssid=<SSID>\npassword=<PASS>\n
 *   3) Stock 6-line newline payload (line 2 = SSID, line 3 = PASS; ignores cloud fields) */
static int parse_ble_wifi_payload(const char *txt, size_t len, char ssid[33], char pass[65]) {
    ssid[0] = '\0';
    pass[0] = '\0';
    if (!txt || len < 5) return 0;

    const char *wp = strstr(txt, "WIFI:");
    if (wp) {
        /* Wait for standard ';;' terminator so multi-chunk 20-byte BLE MTU writes are never truncated */
        if (!strstr(wp, ";;")) return 0;
        const char *p = wp + 5;
        const char *end = txt + len;
        while (p < end) {
            if (*p == ';') { p++; continue; }
            if (p + 2 < end && (p[0] == 'S' || p[0] == 'P') && p[1] == ':') {
                char kind = p[0];
                p += 2;
                char *dst = (kind == 'S') ? ssid : pass;
                size_t cap = (kind == 'S') ? 32u : 64u;
                size_t o = 0;
                while (p < end && *p != ';') {
                    if (*p == '\\' && p + 1 < end) p++;
                    if (o < cap) dst[o++] = *p;
                    p++;
                }
                dst[o] = '\0';
            } else {
                while (p < end && *p != ';') {
                    if (*p == '\\' && p + 1 < end) p++;
                    p++;
                }
            }
            if (p < end && *p == ';') p++;
        }
        return ssid[0] != '\0';
    }

    /* Key-value format: ssid=...\npassword=...\n (wait for trailing newline on password= or empty line) */
    const char *sp = strstr(txt, "ssid=");
    if (sp && (sp == txt || sp[-1] == '\n' || sp[-1] == '\r')) {
        sp += 5;
        const char *snl = strchr(sp, '\n');
        if (!snl) return 0;
        size_t sl = strcspn(sp, "\r\n");
        if (sl > 32) sl = 32;
        const char *pp = strstr(txt, "password=");
        if (pp && (pp == txt || pp[-1] == '\n' || pp[-1] == '\r')) {
            pp += 9;
            if (!strchr(pp, '\n')) return 0;
            size_t pl = strcspn(pp, "\r\n");
            if (pl > 64) pl = 64;
            memcpy(pass, pp, pl);
            pass[pl] = '\0';
        } else if (snl[1] != '\n') {
            return 0; /* Wait for either password=...\n or second newline for open SSID */
        }
        memcpy(ssid, sp, sl);
        ssid[sl] = '\0';
        return ssid[0] != '\0';
    }

    /* 6-line provisioning text (only completes once >= 6 newlines received) */
    int nl = 0;
    const char *lines[7] = {0};
    lines[0] = txt;
    for (size_t i = 0; i < len && nl < 6; i++) {
        if (txt[i] == '\n') {
            nl++;
            lines[nl] = txt + i + 1;
        }
    }
    if (nl >= 6 && lines[2] && lines[3]) {
        size_t sl = strcspn(lines[2], "\r\n");
        size_t pl = strcspn(lines[3], "\r\n");
        if (sl > 0 && sl <= 32 && pl <= 64) {
            memcpy(ssid, lines[2], sl); ssid[sl] = '\0';
            memcpy(pass, lines[3], pl); pass[pl] = '\0';
            return 1;
        }
    }
    return 0;
}

static int send_wifi_credentials(int fd, const struct wifid_opts *opt, struct wifid_state *st, int force) {
    char ssid[64] = {0}, pass[128] = {0};
    if (!ax513_conf_get(opt->wifi_conf, "ssid", ssid, sizeof(ssid)) || ssid[0] == '\0') {
        wlog("no ssid in %s (waiting for BLE/QR/USB Wi-Fi setup)", opt->wifi_conf);
        return 0;
    }
    (void)ax513_conf_get(opt->wifi_conf, "password", pass, sizeof(pass));

    ax513_eonet_wifi_cfg_t cfg;
    memset(&cfg, 0, sizeof(cfg));
    size_t sl = strlen(ssid);
    if (sl >= sizeof(cfg.ssid)) sl = sizeof(cfg.ssid) - 1;
    memcpy(cfg.ssid, ssid, sl);
    size_t pl = strlen(pass);
    if (pl >= sizeof(cfg.password)) pl = sizeof(cfg.password) - 1;
    memcpy(cfg.password, pass, pl);

    /* Never drop active Wi-Fi / live video on SIGHUP when credentials are unchanged and already connected */
    if (!force && st->connected && st->wifi_creds_sent &&
        strcmp(cfg.ssid, st->applied_ssid) == 0 &&
        strcmp(cfg.password, st->applied_pass) == 0) {
        return 1;
    }

    memcpy(st->ssid, cfg.ssid, sizeof(cfg.ssid));
    st->ssid[sizeof(st->ssid) - 1] = '\0';
    memcpy(st->applied_ssid, cfg.ssid, sizeof(cfg.ssid));
    st->applied_ssid[sizeof(st->applied_ssid) - 1] = '\0';
    memcpy(st->applied_pass, cfg.password, sizeof(cfg.password));
    st->applied_pass[sizeof(st->applied_pass) - 1] = '\0';
    st->wifi_creds_sent = 1;

    wlog("sending Wi-Fi connect to XR806 (ssid=%s)", cfg.ssid);
    if (st->softap_active) softap_set_mode(fd, opt, st, 0);
    if (eonet_send(fd, EONET_MSG_WIFI_CONNECT, &cfg, sizeof(cfg), st) != 0)
        wlog("failed to write EONET_MSG_WIFI_CONNECT: %s", strerror(errno));
    return 1;
}

static void handle_ble_rx_chunk(int fd, const struct wifid_opts *opt, struct wifid_state *st,
                                const uint8_t *payload, uint32_t plen) {
    wlog("BLE RX %u bytes (hdr=%02x %02x)", plen,
         plen > 0 ? payload[0] : 0u, plen > 1 ? payload[1] : 0u);

    /* Stock XR806 emits "ble_conn.." / "ble_disc.." link-state notifications on 0x1A:
     * reset the reassembly buffer and record BLE GATT client presence for webhook export */
    if (plen >= 4 && memcmp(payload, "ble_", 4) == 0) {
        st->ble_rx_len = 0;
        if (plen >= 8 && memcmp(payload, "ble_conn", 8) == 0) {
            struct ble_device_rec rec;
            memset(&rec, 0, sizeof(rec));
            snprintf(rec.addr, sizeof(rec.addr), "%s", st->mac[0] ? st->mac : "00:00:00:00:00:00");
            rec.rssi = -50;
            snprintf(rec.name, sizeof(rec.name), "BLE-GATT-Client");
            snprintf(rec.source, sizeof(rec.source), "gatt_client");
            rec.last_seen_ts = (int64_t)time(NULL);
            ble_record_device(opt, st, &rec, 0);
        }
        return;
    }

    /* Diagnostic BLE ping (non-destructive live link check) */
    if (plen >= 4 && memcmp(payload, "PING", 4) == 0) {
        char pong[128];
        snprintf(pong, sizeof(pong), "PONG name=%s mac=%s ble=%d connected=%d ip=%s\n",
                 st->ble_name[0] ? st->ble_name : "AX513CE", st->mac[0] ? st->mac : "00:00:00:00:00:00",
                 st->ble_pairing, st->connected, st->ip[0] ? st->ip : "0.0.0.0");
        ble_send_status(fd, st, pong);
        return;
    }

    /* Stock BLE UDID / device info query (0x81 0x01 or 0xAA 0xBB) */
    if (plen >= 2 && ((payload[0] == 0x81u && payload[1] == 0x01u) ||
                      (payload[0] == 0xAAu && payload[1] == 0xBBu))) {
        char info[128];
        snprintf(info, sizeof(info), "name:AX513CE-Doorbell\nble:%s\nmac:%s\n",
                 st->ble_name[0] ? st->ble_name : "AX513CE", st->mac[0] ? st->mac : "00:00:00:00:00:00");
        ble_send_status(fd, st, info);
        return;
    }

    /* Optional stock XOR obfuscation unwrap (0x81 0x52 / 0x81 0x03 <seq> <all> <len> <chk> <xor_body>) */
    const uint8_t *src = payload;
    uint32_t slen = plen;
    uint8_t dec[256];
    if (plen > 6 && payload[0] == 0x81u && (payload[1] == 0x52u || payload[1] == 0x03u)) {
        static const char xkey[] = "jq_Q#`@Ui{&Nx:1HVMrvw$zKT[GX<9Wg";
        _Static_assert(sizeof(xkey) - 1u == 32u, "xkey length");
        if (payload[2] == 1u) st->ble_rx_len = 0;
        uint32_t dlen = payload[4];
        if (dlen > plen - 6u) dlen = plen - 6u;
        if (dlen > sizeof(dec)) dlen = (uint32_t)sizeof(dec);
        for (uint32_t i = 0; i < dlen; i++) dec[i] = payload[6u + i] ^ (uint8_t)xkey[i & 31u];
        src = dec;
        slen = dlen;
    }

    if ((slen >= 5 && memcmp(src, "WIFI:", 5) == 0) ||
        (slen >= 5 && memcmp(src, "ssid=", 5) == 0)) {
        st->ble_rx_len = 0;
    }
    if (st->ble_rx_len + slen >= sizeof(st->ble_rx_buf)) st->ble_rx_len = 0;
    if (slen >= sizeof(st->ble_rx_buf)) slen = (uint32_t)(sizeof(st->ble_rx_buf) - 1u);
    memcpy(st->ble_rx_buf + st->ble_rx_len, src, slen);
    st->ble_rx_len += slen;
    st->ble_rx_buf[st->ble_rx_len] = '\0';

    char ssid[33], pass[65];
    if (!parse_ble_wifi_payload(st->ble_rx_buf, st->ble_rx_len, ssid, pass)) return;

    st->ble_rx_len = 0;
    if (strpbrk(ssid, "\r\n") || strpbrk(pass, "\r\n") ||
        (pass[0] && strlen(pass) < 8)) {
        ble_send_status(fd, st, "s:err\np:0\n");
        wlog("BLE setup rejected invalid credentials");
        return;
    }

    char wbuf[160];
    int wn = snprintf(wbuf, sizeof(wbuf), "ssid=%s\npassword=%s\n", ssid, pass);
    if (wn > 0 && (size_t)wn < sizeof(wbuf) &&
        ax513_write_file_atomic(opt->wifi_conf, wbuf, (size_t)wn, 0600) == 0) {
        wlog("BLE setup saved Wi-Fi credentials (ssid=%s)", ssid);
        if (!opt->dry_net) ax513_persist_save_async();
        if (voice_allowed(opt))
            ax513_voice_play_async2(opt->voice_dir, "scan_beep.ulaw", "qr_received.ulaw", 2000);
        ble_send_status(fd, st, "s:connecting\np:50\n");
        if (send_wifi_credentials(fd, opt, st, 1) && st->setup_mode) {
            st->setup_waiting_connect = 1;
            st->setup_connect_start_ms = ax513_mono_ms();
        }
    } else {
        ble_send_status(fd, st, "s:err\np:0\n");
    }
}

static void sync_rtc_to_xr806(int fd, struct wifid_state *st) {
    time_t now = time(NULL);
    struct tm tm_utc;
    if (!gmtime_r(&now, &tm_utc)) return;
    if (tm_utc.tm_year + 1900 < 2024) return;
    uint8_t payload[6];
    payload[0] = (uint8_t)((tm_utc.tm_year + 1900) - 2000);
    payload[1] = (uint8_t)(tm_utc.tm_mon + 1);
    payload[2] = (uint8_t)tm_utc.tm_mday;
    payload[3] = (uint8_t)tm_utc.tm_hour;
    payload[4] = (uint8_t)tm_utc.tm_min;
    payload[5] = (uint8_t)tm_utc.tm_sec;
    (void)eonet_send(fd, EONET_MSG_RTC_SYNC, payload, sizeof(payload), st);
}

static void handle_eonet_packet(int fd, struct wifid_opts *opt, struct wifid_state *st,
                                uint32_t msg_type, const uint8_t *payload, uint32_t plen) {
    st->rx_packets++;
    st->last_rx_ms = ax513_mono_ms();

    switch (msg_type) {
    case EONET_MSG_GET_WIFI_DATA: {
        /* Verified stock ciapp (0x26645 & 0x27228) + live XR806 silicon:
         *   137-byte 0x03 reply stores wakeup_type at offset 110 (0x6E), AND XR806 latches it in MCU RAM
         *   across 0x03[0], 0x04 Wi-Fi connect, and Linux reboots! Only act on a genuine NEW wakeup_type
         *   that has not already been acknowledged, and NEVER re-trigger setup reset after connecting. */
        int wake_type = (plen >= 111u) ? (int)payload[110] : ((plen > 0u) ? (int)payload[0] : -1);
        int wake_changed = (wake_type != st->last_wifi_data_state);
        if (wake_changed) {
            st->last_wifi_data_state = wake_type;
            wlog("XR806 wifi_data: len=%u wakeup_type=%d (b0=0x%02x)",
                 plen, wake_type, (plen > 0u) ? (unsigned)payload[0] : 0u);
        }
        int acked_wake = read_acked_wake_type(opt);
        if (wake_type >= 0 && wake_type != (int)AX513_WAKE_EVENT_QRCODE &&
            wake_type != (int)AX513_WAKE_EVENT_RING && acked_wake >= 0) {
            write_acked_wake_type(opt, -1);
            if (!opt->dry_net) ax513_persist_save_async();
            acked_wake = -1;
        }
        if ((wake_type == (int)AX513_WAKE_EVENT_QRCODE || wake_type == (int)AX513_WAKE_EVENT_RING) &&
            (st->was_connected || st->setup_mode)) {
            if (acked_wake != wake_type) {
                write_acked_wake_type(opt, wake_type);
                if (!opt->dry_net && st->was_connected) ax513_persist_save_async();
            }
            break;
        }
        if (wake_changed && !st->setup_mode && !st->was_connected) {
            int64_t now = ax513_mono_ms();
            int in_startup_win = (opt->startup_btn_window_s > 0 &&
                                  (now - st->boot_ms) <= (int64_t)opt->startup_btn_window_s * 1000LL);
            if (wake_type == (int)AX513_WAKE_EVENT_QRCODE) {
                if (acked_wake == wake_type) {
                    wlog("ignoring stale XR806 latched wakeup_type=%d (already handled before reboot)", wake_type);
                } else {
                    trigger_button_hold_setup_reset(fd, opt, st, &opt->always_on, "button_hold_10s");
                }
            } else if (wake_type == (int)AX513_WAKE_EVENT_RING && opt->always_on && in_startup_win) {
                if (acked_wake == wake_type) {
                    wlog("ignoring stale XR806 latched wakeup_type=%d (already handled before reboot)", wake_type);
                } else {
                    wlog("doorbell button wakeup (type=3) detected at startup -> entering Setup Mode");
                    trigger_button_hold_setup_reset(fd, opt, st, &opt->always_on, "startup_button");
                }
            }
        }
        break;
    }

    case EONET_MSG_NET_DATA: {
        if (plen < sizeof(ax513_eonet_netinfo_t)) {
            wlog("short NET_DATA packet (%u < 36)", plen);
            return;
        }
        ax513_eonet_netinfo_t ni;
        memcpy(&ni, payload, sizeof(ni));
        st->wlan_mode = ni.wlan_mode;
        int raw_connected = (ni.connect_state == 1) ? 1 : 0;
        /* While in Setup Mode with no configured SSID, NEVER accept stale XR806 connected=1 */
        if (raw_connected && st->setup_mode && st->ssid[0] == '\0') {
            int64_t now_ms = ax513_mono_ms();
            wlog("ignoring stale XR806 connected=1 in setup mode (no wifi.conf saved)");
            st->connected = 0;
            if (st->last_disconnect_kick_ms == 0 || (now_ms - st->last_disconnect_kick_ms) >= 3000LL) {
                st->last_disconnect_kick_ms = now_ms;
                uint8_t bmode = 1u;
                (void)eonet_send(fd, EONET_MSG_BLE_MODE, &bmode, 1, st);
            }
            write_status_json(opt, st);
            break;
        }
        st->connected = raw_connected;
        snprintf(st->ip, sizeof(st->ip), "%u.%u.%u.%u", ni.ip[0], ni.ip[1], ni.ip[2], ni.ip[3]);
        snprintf(st->netmask, sizeof(st->netmask), "%u.%u.%u.%u",
                 ni.netmask[0], ni.netmask[1], ni.netmask[2], ni.netmask[3]);
        snprintf(st->gateway, sizeof(st->gateway), "%u.%u.%u.%u",
                 ni.gateway[0], ni.gateway[1], ni.gateway[2], ni.gateway[3]);
        snprintf(st->mac, sizeof(st->mac), "%02x:%02x:%02x:%02x:%02x:%02x",
                 ni.mac[0], ni.mac[1], ni.mac[2], ni.mac[3], ni.mac[4], ni.mac[5]);
        update_ble_name(st, ni.mac);
        for (int i = 0; i < 4; i++) {
            snprintf(st->dns[i], sizeof(st->dns[i]), "%u.%u.%u.%u",
                     ni.dns[i][0], ni.dns[i][1], ni.dns[i][2], ni.dns[i][3]);
        }
        wlog("XR806 net: connected=%d ip=%s gw=%s mac=%s ble_name=%s",
             st->connected, st->ip, st->gateway, st->mac, st->ble_name);
        apply_mac_if_needed(opt, st, ni.mac);
        if (st->connected) {
            apply_ipv4_net(opt, st, &ni);
            if (ax513_voice_valid_ipv4(st->ip)) {
                int was_in_setup = (st->setup_mode || st->ble_pairing);
                int should_announce = (!st->was_connected || strcmp(st->ip, st->last_spoken_ip) != 0);
                st->was_connected = 1;
                st->no_wifi_warned = 1;
                st->had_wifi_conf_at_boot = 0;
                if (st->ble_pairing) {
                    char reply[64];
                    snprintf(reply, sizeof(reply), "s:connected\nip:%s\n", st->ip);
                    ble_send_status(fd, st, reply);
                }
                exit_setup_mode(fd, opt, st);
                if (was_in_setup &&
                    (st->last_wifi_data_state == (int)AX513_WAKE_EVENT_QRCODE ||
                     st->last_wifi_data_state == (int)AX513_WAKE_EVENT_RING)) {
                    write_acked_wake_type(opt, st->last_wifi_data_state);
                    if (!opt->dry_net) ax513_persist_save_async();
                } else if (was_in_setup && !opt->dry_net) {
                    ax513_persist_save_async();
                }
                if (should_announce) {
                    snprintf(st->last_spoken_ip, sizeof(st->last_spoken_ip), "%s", st->ip);
                    if (voice_allowed(opt)) {
                        if (st->speak_ip_on_connect) {
                            wlog("announcing connected IPv4 %s twice over speaker (speak_ip_on_connect=1)", st->ip);
                            ax513_voice_speak_ip_async(opt->voice_dir, st->ip, 1, 1, 20000);
                        } else if (was_in_setup) {
                            ax513_voice_play_async2(opt->voice_dir, "connected.ulaw", NULL, 5000);
                        }
                    }
                }
            } else if (st->ble_pairing) {
                char reply[64];
                snprintf(reply, sizeof(reply), "s:connected\nip:%s\n", st->ip);
                ble_send_status(fd, st, reply);
                ble_set_mode(fd, opt, st, 0);
            }
        } else {
            st->was_connected = 0;
            st->last_spoken_ip[0] = '\0';
        }
        if (!strcmp(st->front_led_mode, "auto")) send_front_led(fd, st, 0);
        write_status_json(opt, st);
        break;
    }

    case EONET_MSG_TELEMETRY: {
        if (plen >= 3) {
            st->bat_charge  = payload[0];
            st->bat_percent = payload[1];
            st->rssi        = (int)(int8_t)payload[2];
            if (plen >= 34) st->white_light = payload[33];
            if (st->bat_percent > 0 && st->bat_percent <= 15 && !st->bat_charge) {
                if (!st->low_bat_sent) {
                    st->low_bat_sent = 1;
                    ax513_emit_event(opt->events_sock, opt->events_log, "battery_low");
                }
            } else if (st->bat_percent > 20 || st->bat_charge) {
                st->low_bat_sent = 0;
            }
            write_status_json(opt, st);
        }
        break;
    }

    case EONET_MSG_KEEPALIVE_REQ:
        if (opt->always_on) {
            (void)eonet_send(fd, EONET_MSG_KEEPALIVE_ACK, NULL, 0, st);
            st->last_keepalive_ms = ax513_mono_ms();
        }
        break;

    case EONET_MSG_BLE_RX:
        if (plen > 0) {
            handle_ble_rx_chunk(fd, opt, st, payload, plen);
        }
        break;

    case EONET_MSG_EVENT_PIR:
        wlog("event: PIR motion");
        ax513_emit_event(opt->events_sock, opt->events_log, "pir_motion");
        break;

    case EONET_MSG_EVENT_USB:
        wlog("event: USB power/button event");
        ax513_emit_event(opt->events_sock, opt->events_log, "usb_detect");
        break;

    case EONET_MSG_EVENT_WAKE: {
        /* Verified ciapp @0x27e30: opcode 0x15 is XR806 MCU doorbell RING / PIR / wake / long-press event */
        uint8_t ev = (plen >= 1) ? payload[0] : 0u;
        wlog("event: MCU wake/ring (len=%u code=%u)", plen, (unsigned)ev);
        if (ev == AX513_WAKE_EVENT_PIR) {
            ax513_emit_event(opt->events_sock, opt->events_log, "pir_motion");
        } else if (ev == AX513_WAKE_EVENT_QRCODE) {
            /* XR806 hardware doorbell long-press (~8-10s) -> clear all old settings & enter Setup Mode */
            trigger_button_hold_setup_reset(fd, opt, st, &opt->always_on, "button_hold_10s");
        } else if (ev == AX513_WAKE_EVENT_BAT_LOW) {
            ax513_emit_event(opt->events_sock, opt->events_log, "battery_low");
        } else if (ev == AX513_WAKE_EVENT_USB) {
            ax513_emit_event(opt->events_sock, opt->events_log, "usb_detect");
        } else {
            int64_t now = ax513_mono_ms();
            if (!st->setup_mode && opt->startup_btn_window_s > 0 &&
                (now - st->boot_ms) <= (int64_t)opt->startup_btn_window_s * 1000LL) {
                wlog("doorbell button pressed during startup (%llds <= %ds) -> entering Setup Mode",
                     (long long)((now - st->boot_ms) / 1000LL), opt->startup_btn_window_s);
                trigger_button_hold_setup_reset(fd, opt, st, &opt->always_on, "startup_button");
                break;
            }
            ax513_emit_event(opt->events_sock, opt->events_log, "doorbell_ring");
            /* Fallback 10s continuous button-hold detector when XR806 streams repeated ring pulses while held */
            if (st->ring_hold_last_ms == 0 || (now - st->ring_hold_last_ms) > 2500LL) {
                st->ring_hold_start_ms = now;
                st->ring_hold_count = 1;
            } else {
                st->ring_hold_count++;
            }
            st->ring_hold_last_ms = now;
            if (opt->button_hold_ms > 0 && st->ring_hold_count >= 5 &&
                (now - st->ring_hold_start_ms) >= (int64_t)opt->button_hold_ms) {
                trigger_button_hold_setup_reset(fd, opt, st, &opt->always_on, "button_hold_10s");
            }
        }
        break;
    }

    case EONET_MSG_WHITE_LIGHT:
        if (plen >= 1) {
            st->white_light = payload[0];
            write_status_json(opt, st);
        }
        break;

    case EONET_MSG_CAPABILITIES:
        if (plen >= sizeof(ax513_eonet_caps_t)) {
            ax513_eonet_caps_t caps;
            memcpy(&caps, payload, sizeof(caps));
            if (caps.magic == XR806_CAPS_MAGIC) {
                st->xr806_caps = caps.caps_mask;
                st->softap_supported = (caps.caps_mask & XR806_CAP_SOFTAP) ? 1 : 0;
                st->ble_scan_supported = (caps.caps_mask & XR806_CAP_BLE_SCAN) ? 1 : 0;
                st->led_pwm_supported = (caps.caps_mask & XR806_CAP_LED_PWM) ? 1 : 0;
                wlog("Phase-2 XR806 capabilities detected: caps=0x%x softap=%d ble_scan=%d led_pwm=%d fw=0x%x",
                     caps.caps_mask, st->softap_supported, st->ble_scan_supported, st->led_pwm_supported, caps.fw_version);
                /* If unconfigured & Phase-2 SoftAP is supported, bring up setup AP automatically */
                if (st->softap_supported && !st->connected && st->ssid[0] == '\0' && !st->softap_active) {
                    softap_set_mode(fd, opt, st, 1);
                }
                if (st->ble_scan_supported && st->ble_scan_enable_cfg && !st->ble_scan_active) {
                    ble_scan_set_mode(fd, opt, st, 1);
                }
                write_ble_scan_json(opt, st);
                write_status_json(opt, st);
            }
        }
        break;

    case EONET_MSG_BLE_SCAN_RESULT:
        if (plen >= sizeof(ax513_eonet_ble_scan_result_t)) {
            ax513_eonet_ble_scan_result_t sr;
            memcpy(&sr, payload, sizeof(sr));
            st->ble_scan_supported = 1;
            struct ble_device_rec rec;
            memset(&rec, 0, sizeof(rec));
            snprintf(rec.addr, sizeof(rec.addr), "%02X:%02X:%02X:%02X:%02X:%02X",
                     sr.addr[0], sr.addr[1], sr.addr[2], sr.addr[3], sr.addr[4], sr.addr[5]);
            rec.addr_type = sr.addr_type;
            rec.rssi = sr.rssi;
            rec.is_ibeacon = sr.is_ibeacon ? 1u : 0u;
            rec.tx_power = sr.ibeacon_tx_pwr;
            rec.major = sr.ibeacon_major;
            rec.minor = sr.ibeacon_minor;
            if (rec.is_ibeacon) {
                const uint8_t *u = sr.ibeacon_uuid;
                snprintf(rec.uuid, sizeof(rec.uuid),
                         "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x",
                         u[0], u[1], u[2], u[3], u[4], u[5], u[6], u[7],
                         u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]);
            }
            sr.name[sizeof(sr.name) - 1] = '\0';
            snprintf(rec.name, sizeof(rec.name), "%.32s", sr.name);
            snprintf(rec.source, sizeof(rec.source), "ble_scan");
            rec.last_seen_ts = (int64_t)time(NULL);
            wlog("BLE scan hit: %s rssi=%d ibeacon=%u name='%s'",
                 rec.addr, (int)rec.rssi, (unsigned)rec.is_ibeacon, rec.name);
            ble_record_device(opt, st, &rec, 0);
        }
        break;

    case EONET_MSG_SOFTAP_STATUS:
        if (plen >= sizeof(ax513_eonet_softap_status_t)) {
            ax513_eonet_softap_status_t aps;
            memcpy(&aps, payload, sizeof(aps));
            st->softap_supported = 1;
            st->softap_active = aps.active ? 1 : 0;
            st->softap_sta_count = aps.sta_count;
            snprintf(st->softap_ssid, sizeof(st->softap_ssid), "%.32s", aps.ssid);
            if (aps.active && (aps.ap_ip[0] | aps.ap_ip[1] | aps.ap_ip[2] | aps.ap_ip[3])) {
                ax513_eonet_netinfo_t ni;
                memset(&ni, 0, sizeof(ni));
                ni.wlan_mode = 2u; /* HOSTAP */
                memcpy(ni.ip, aps.ap_ip, 4);
                memcpy(ni.netmask, aps.ap_mask, 4);
                memcpy(ni.mac, st->mac_raw, 6);
                snprintf(st->ip, sizeof(st->ip), "%u.%u.%u.%u", aps.ap_ip[0], aps.ap_ip[1], aps.ap_ip[2], aps.ap_ip[3]);
                snprintf(st->netmask, sizeof(st->netmask), "%u.%u.%u.%u", aps.ap_mask[0], aps.ap_mask[1], aps.ap_mask[2], aps.ap_mask[3]);
                snprintf(st->gateway, sizeof(st->gateway), "0.0.0.0");
                st->wlan_mode = 2u;
                apply_ipv4_net(opt, st, &ni);
            }
            wlog("Phase-2 XR806 SoftAP status: active=%d ssid=%s ip=%s clients=%d",
                 st->softap_active, st->softap_ssid, st->ip, st->softap_sta_count);
            write_status_json(opt, st);
        }
        break;

    default:
        wlog("XR806 unhandled msg=0x%x len=%u b0=0x%02x",
             msg_type, plen, (plen > 0u) ? (unsigned)payload[0] : 0u);
        break;
    }
}

static int bind_wifid_ctl(const char *path) {
    if (!path || !*path) return -1;
    unlink(path);
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un sa;
    memset(&sa, 0, sizeof(sa));
    sa.sun_family = AF_UNIX;
    if (snprintf(sa.sun_path, sizeof(sa.sun_path), "%s", path) >= (int)sizeof(sa.sun_path)) {
        close(fd);
        return -1;
    }
    if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        close(fd);
        return -1;
    }
    chmod(path, 0600);
    return fd;
}

static void handle_wifid_ctl(int ctl_fd, int eonet_fd, struct wifid_opts *opt, struct wifid_state *st) {
    if (ctl_fd < 0) return;
    for (;;) {
        char cmd[256];
        ssize_t n = recv(ctl_fd, cmd, sizeof(cmd) - 1, MSG_DONTWAIT);
        if (n <= 0) break;
        cmd[n] = '\0';
        while (n > 0 && (cmd[n - 1] == '\n' || cmd[n - 1] == '\r')) cmd[--n] = '\0';

        if (!strncmp(cmd, "ble_scan ", 9)) {
            int en = atoi(cmd + 9) ? 1 : 0;
            st->ble_scan_enable_cfg = en;
            ble_scan_set_mode(eonet_fd, opt, st, en);
        } else if (!strncmp(cmd, "pir ", 4)) {
            int en = 1, sens = 2;
            if (sscanf(cmd + 4, "%d %d", &en, &sens) >= 1) {
                st->pir_enabled = en ? 1 : 0;
                st->pir_sensitivity = (sens < 1) ? 1 : (sens > 3 ? 3 : sens);
                send_pir_config(eonet_fd, st);
                write_status_json(opt, st);
            }
        } else if (!strncmp(cmd, "led ", 4)) {
            char mode[32] = {0};
            int r = -1, b = -1;
            int got = sscanf(cmd + 4, "%31s %d %d", mode, &r, &b);
            if (got >= 1 && front_led_mode_valid(mode)) {
                snprintf(st->front_led_mode, sizeof(st->front_led_mode), "%.23s", mode);
                if (got >= 3) {
                    if (r < 0) r = 0;
                    if (r > 3) r = 3;
                    if (b < 0) b = 0;
                    if (b > 3) b = 3;
                    st->front_led_red = (uint8_t)r;
                    st->front_led_blue = (uint8_t)b;
                }
                st->boot_flash_until_ms = 0;
                st->led_alt_phase = 0;
                st->last_led_alt_ms = ax513_mono_ms();
                send_front_led(eonet_fd, st, 1);
                write_status_json(opt, st);
            }
        } else if (!strncmp(cmd, "led_pwm ", 8)) {
            int rd = 0, bd = 0, hz = 1000;
            if (sscanf(cmd + 8, "%d %d %d", &rd, &bd, &hz) >= 2) {
                if (!st->led_pwm_supported) {
                    wlog("LED PWM requested (%d,%d,%d Hz) but stock XR806 firmware only supports discrete 0..3 LED states on 0x13",
                         rd, bd, hz);
                } else {
                    if (rd < 0) rd = 0;
                    if (rd > 255) rd = 255;
                    if (bd < 0) bd = 0;
                    if (bd > 255) bd = 255;
                    if (hz < 100) hz = 100;
                    if (hz > 20000) hz = 20000;
                    uint8_t pwm[4] = { (uint8_t)rd, (uint8_t)bd, (uint8_t)(hz & 0xFF), (uint8_t)((hz >> 8) & 0xFF) };
                    (void)eonet_send(eonet_fd, EONET_MSG_LED_PWM, pwm, sizeof(pwm), st);
                    wlog("Phase-2 XR806 LED_PWM (0x47) -> red=%d blue=%d freq=%d Hz", rd, bd, hz);
                }
            }
        } else if (!strcmp(cmd, "ble_clear")) {
            st->ble_dev_count = 0;
            write_ble_scan_json(opt, st);
            write_status_json(opt, st);
        } else if (!strcmp(cmd, "ble_test")) {
            struct ble_device_rec rec;
            memset(&rec, 0, sizeof(rec));
            snprintf(rec.addr, sizeof(rec.addr), "AA:BB:CC:DD:EE:01");
            rec.addr_type = 1u;
            rec.rssi = -58;
            rec.is_ibeacon = 1u;
            rec.tx_power = -59;
            rec.major = 1u;
            rec.minor = 101u;
            snprintf(rec.uuid, sizeof(rec.uuid), "e2c56db5-dffb-48d2-b060-d0f5a71096e0");
            snprintf(rec.name, sizeof(rec.name), "AX513-BLE-Test");
            snprintf(rec.source, sizeof(rec.source), "test");
            rec.last_seen_ts = (int64_t)time(NULL);
            ble_record_device(opt, st, &rec, 1);
        } else if (!strcmp(cmd, "speak_ip")) {
            if (st->connected && ax513_voice_valid_ipv4(st->ip) && voice_allowed(opt)) {
                wlog("on-demand speak IPv4 %s (twice)", st->ip);
                ax513_voice_speak_ip_async(opt->voice_dir, st->ip, 0, 1, 5000);
            } else {
                wlog("on-demand speak_ip skipped (connected=%d ip=%s)", st->connected, st->ip);
            }
        } else if (!strncmp(cmd, "speak_ip_cfg ", 13)) {
            st->speak_ip_on_connect = atoi(cmd + 13) ? 1 : 0;
            wlog("speak_ip_on_connect -> %d", st->speak_ip_on_connect);
            write_status_json(opt, st);
        } else if (!strcmp(cmd, "factory_setup_reset")) {
            trigger_button_hold_setup_reset(eonet_fd, opt, st, &opt->always_on, "manual_reset");
        } else if (!strncmp(cmd, "setup_mode ", 11)) {
            int en = atoi(cmd + 11) ? 1 : 0;
            if (en) enter_setup_mode(eonet_fd, opt, st, "manual", 1, 0);
            else    { exit_setup_mode(eonet_fd, opt, st); write_status_json(opt, st); }
        }
    }
}

int main(int argc, char **argv) {
    struct wifid_opts opt = {
        .dev_path      = AX513_DEV_EONET,
        .wifi_conf     = AX513_WIFI_CONF,
        .doorbell_conf = AX513_DOORBELL_CONF,
        .persist_dir   = AX513_PERSIST_DIR,
        .status_json   = AX513_WIFI_STATUS_JSON,
        .ble_scan_json = AX513_BLE_SCAN_JSON,
        .ctl_sock      = AX513_WIFID_SOCK,
        .resolv_path   = "/etc/resolv.conf",
        .events_sock   = AX513_EVENTS_SOCK,
        .events_log    = AX513_EVENTS_LOG,
        .iface         = AX513_NET_IFACE,
        .voice_dir     = AX513_VOICE_DIR_DEFAULT,
        .qrsetup_bin   = "/usr/sbin/ax513-qrsetup",
        .qrsetup_explicit = 0,
        .no_voice      = 0,
        .dry_net       = 0,
        .always_on     = 1,
        .oneshot_ms    = 0,
        .offline_warn_s = 60,
        .button_hold_ms = 10000,
        .startup_btn_window_s = 30,
        .setup_boot_delay_ms = 5500,
        .setup_connect_timeout_s = 25
    };
    int setup_boot_delay_set = 0;
    int startup_btn_window_set = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--dev") && i + 1 < argc)              opt.dev_path = argv[++i];
        else if (!strcmp(argv[i], "--wifi-conf") && i + 1 < argc)   opt.wifi_conf = argv[++i];
        else if (!strcmp(argv[i], "--doorbell-conf") && i + 1 < argc) opt.doorbell_conf = argv[++i];
        else if (!strcmp(argv[i], "--persist-dir") && i + 1 < argc) opt.persist_dir = argv[++i];
        else if (!strcmp(argv[i], "--status") && i + 1 < argc)      opt.status_json = argv[++i];
        else if (!strcmp(argv[i], "--ble-scan") && i + 1 < argc)    opt.ble_scan_json = argv[++i];
        else if (!strcmp(argv[i], "--ctl") && i + 1 < argc)         opt.ctl_sock = argv[++i];
        else if (!strcmp(argv[i], "--resolv") && i + 1 < argc)      opt.resolv_path = argv[++i];
        else if (!strcmp(argv[i], "--events-sock") && i + 1 < argc) opt.events_sock = argv[++i];
        else if (!strcmp(argv[i], "--events-log") && i + 1 < argc)  opt.events_log = argv[++i];
        else if (!strcmp(argv[i], "--iface") && i + 1 < argc)       opt.iface = argv[++i];
        else if (!strcmp(argv[i], "--voice-dir") && i + 1 < argc)   opt.voice_dir = argv[++i];
        else if (!strcmp(argv[i], "--qrsetup-bin") && i + 1 < argc) { opt.qrsetup_bin = argv[++i]; opt.qrsetup_explicit = 1; }
        else if (!strcmp(argv[i], "--offline-warn-s") && i + 1 < argc) opt.offline_warn_s = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--button-hold-ms") && i + 1 < argc) opt.button_hold_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--startup-btn-window-s") && i + 1 < argc) { opt.startup_btn_window_s = atoi(argv[++i]); startup_btn_window_set = 1; }
        else if (!strcmp(argv[i], "--setup-boot-delay-ms") && i + 1 < argc) { opt.setup_boot_delay_ms = atoi(argv[++i]); setup_boot_delay_set = 1; }
        else if (!strcmp(argv[i], "--setup-connect-timeout-s") && i + 1 < argc) opt.setup_connect_timeout_s = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--no-voice"))                    opt.no_voice = 1;
        else if (!strcmp(argv[i], "--dry-net"))                     opt.dry_net = 1;
        else if (!strcmp(argv[i], "--low-power"))                   opt.always_on = 0;
        else if (!strcmp(argv[i], "--oneshot-ms") && i + 1 < argc)  opt.oneshot_ms = atoi(argv[++i]);
        else if (!strcmp(argv[i], "-V") || !strcmp(argv[i], "--version")) {
            puts("ax513-wifid 1.4");
            return 0;
        }
    }
    if (opt.dry_net && !setup_boot_delay_set) opt.setup_boot_delay_ms = 0;
    if (opt.dry_net && !startup_btn_window_set) opt.startup_btn_window_s = 0;

    signal(SIGINT, on_sig);
    signal(SIGTERM, on_sig);
    signal(SIGHUP, on_sig);
    signal(SIGUSR1, on_sig);
    signal(SIGUSR2, on_sig);
    signal(SIGPIPE, SIG_IGN);

    (void)ax513_mkdir_p(AX513_RUN_DIR, 0755);

    struct wifid_state st;
    memset(&st, 0, sizeof(st));
    st.bat_percent = -1;
    st.rssi = -127;
    st.last_wifi_data_state = -2;
    st.front_led_eff_red = 0xFFu;
    st.front_led_eff_blue = 0xFFu;
    st.boot_ms = ax513_mono_ms();
    load_doorbell_wifid_cfg(&opt, &st, &opt.always_on);

    int ctl_fd = bind_wifid_ctl(opt.ctl_sock);

    int fd = -1;
    for (int tries = 0; tries < 50 && !g_stop; tries++) {
        fd = open(opt.dev_path, O_RDWR | O_NONBLOCK | O_CLOEXEC);
        if (fd >= 0) break;
        usleep(100000);
    }
    if (fd < 0) {
        wlog("failed to open %s: %s", opt.dev_path, strerror(errno));
        write_ble_scan_json(&opt, &st);
        write_status_json(&opt, &st);
        if (ctl_fd >= 0) { close(ctl_fd); unlink(opt.ctl_sock); }
        return 1;
    }

    wlog("opened %s (always_on=%d speak_ip=%d pir=%d/%d led=%s)",
         opt.dev_path, opt.always_on, st.speak_ip_on_connect,
         st.pir_enabled, st.pir_sensitivity, st.front_led_mode);
    (void)eonet_send(fd, EONET_MSG_HOST_READY, NULL, 0, &st);
    send_pir_config(fd, &st);
    (void)eonet_send(fd, EONET_MSG_CAPABILITIES, NULL, 0, &st);
    /* Match stock ciapp @0x393aa: query 137-byte 0x03 wifi_data first so XR806 returns wakeup_type at byte 110 */
    {
        char probe_ssid[64] = {0};
        int has_wifi = (ax513_conf_get(opt.wifi_conf, "ssid", probe_ssid, sizeof(probe_ssid)) && probe_ssid[0] != '\0');
        if (has_wifi) {
            uint8_t qmode = 0u;
            (void)eonet_send(fd, EONET_MSG_BLE_MODE, &qmode, 1, &st);
        }
    }
    if (!send_wifi_credentials(fd, &opt, &st, 1)) {
        /* Condition 1: No Wi-Fi config -> enter Setup Mode (BLE + Wi-Fi QR scanner + voice prompt) */
        st.had_wifi_conf_at_boot = 0;
        enter_setup_mode(fd, &opt, &st, "no_wifi_config", 1, 1);
    } else {
        st.had_wifi_conf_at_boot = 1;
        if (!opt.dry_net && opt.startup_btn_window_s > 0) {
            st.boot_flash_until_ms = st.boot_ms + 2500LL;
        }
    }
    send_front_led(fd, &st, 0);
    st.last_led_alt_ms = ax513_mono_ms();
    (void)eonet_send(fd, EONET_MSG_TELEMETRY, NULL, 0, &st);
    write_ble_scan_json(&opt, &st);
    write_status_json(&opt, &st);

    int64_t start_ms = ax513_mono_ms();
    uint8_t rxbuf[1024];

    while (!g_stop) {
        int64_t now = ax513_mono_ms();
        if (opt.oneshot_ms > 0 && now - start_ms >= opt.oneshot_ms) break;

        if (g_reload) {
            g_reload = 0;
            load_doorbell_wifid_cfg(&opt, &st, &opt.always_on);
            send_pir_config(fd, &st);
            send_front_led(fd, &st, 1);
            if (st.ble_scan_supported) ble_scan_set_mode(fd, &opt, &st, st.ble_scan_enable_cfg);
            if (send_wifi_credentials(fd, &opt, &st, 0) && st.setup_mode && !st.connected) {
                st.setup_waiting_connect = 1;
                st.setup_connect_start_ms = now;
            }
            write_status_json(&opt, &st);
        }
        if (g_ble_pair) {
            g_ble_pair = 0;
            uint8_t next_mode = st.ble_pairing ? 0u : 1u;
            ble_set_mode(fd, &opt, &st, next_mode);
            if (next_mode == 1u && voice_allowed(&opt))
                ax513_voice_play_async2(opt.voice_dir, "setup_mode.ulaw", NULL, 2000);
        }
        if (g_softap_toggle) {
            g_softap_toggle = 0;
            int next_ap = st.softap_active ? 0 : 1;
            softap_set_mode(fd, &opt, &st, next_ap);
            if (next_ap && st.softap_supported && voice_allowed(&opt))
                ax513_voice_play_async2(opt.voice_dir, "setup_mode.ulaw", NULL, 2000);
        }

        handle_wifid_ctl(ctl_fd, fd, &opt, &st);

        struct pollfd pfds[2] = {
            { .fd = fd,     .events = POLLIN, .revents = 0 },
            { .fd = ctl_fd, .events = POLLIN, .revents = 0 }
        };
        nfds_t nfds = (ctl_fd >= 0) ? 2u : 1u;
        int breathing = (!strcmp(st.front_led_mode, "breathe_3color"));
        int pr = poll(pfds, nfds, breathing ? 8 : 250);
        if (pr > 0 && nfds == 2u && (pfds[1].revents & POLLIN)) {
            handle_wifid_ctl(ctl_fd, fd, &opt, &st);
        }
        if (pr > 0 && (pfds[0].revents & POLLIN)) {
            ssize_t n = read(fd, rxbuf, sizeof(rxbuf));
            if (n >= (ssize_t)sizeof(ax513_eonet_hdr_t)) {
                ax513_eonet_hdr_t hdr;
                memcpy(&hdr, rxbuf, sizeof(hdr));
                uint32_t avail = (uint32_t)n - (uint32_t)sizeof(hdr);
                uint32_t plen = (hdr.payload_len <= avail) ? hdr.payload_len : avail;
                handle_eonet_packet(fd, &opt, &st, hdr.msg_type, rxbuf + sizeof(hdr), plen);
            } else if (n == 0 && opt.oneshot_ms > 0) {
                break; /* EOF on mock pipe/socketpair */
            } else if (n <= 0) {
                /* /dev/eonet has no kernel .poll() handler so poll() returns POLLIN immediately */
                usleep(breathing ? 8000 : 20000);
            }
        } else if (pr > 0 && (pfds[0].revents & (POLLHUP | POLLERR))) {
            if (opt.oneshot_ms > 0) break;
            usleep(100000);
        }

        now = ax513_mono_ms();
        /* End 2.5s Purple boot-ready ring flash and restore user's configured front_led_mode */
        if (st.boot_flash_until_ms > 0 && now >= st.boot_flash_until_ms) {
            st.boot_flash_until_ms = 0;
            send_front_led(fd, &st, 1);
        }
        /* Deferred launch of setup-mode QR scanner once capture has initialized /dev/vps */
        if (st.setup_mode && st.setup_pending_qr && (now - st.boot_ms) >= (int64_t)opt.setup_boot_delay_ms) {
            st.setup_pending_qr = 0;
            spawn_qrsetup_setup_mode(&opt);
        }
        /* Saved wifi.conf exists but still offline 1 min after boot -> speak "No Wi-Fi. Please enter setup mode." once */
        if (!st.connected && !st.setup_mode && st.had_wifi_conf_at_boot && !st.no_wifi_warned &&
            opt.offline_warn_s > 0 && (now - st.boot_ms) >= (int64_t)opt.offline_warn_s * 1000LL) {
            st.no_wifi_warned = 1;
            wlog("offline %ds after boot with saved ssid=%s -> speaking no_wifi_setup prompt",
                 opt.offline_warn_s, st.ssid);
            if (voice_allowed(&opt)) {
                ax513_voice_play_async2(opt.voice_dir, "no_wifi_setup.ulaw", NULL, 15000);
            }
        }
        /* While in Setup Mode, if QR/BLE Wi-Fi attempt fails to connect within timeout, announce fail & rescan */
        if (st.setup_mode && st.setup_waiting_connect && !st.connected &&
            opt.setup_connect_timeout_s > 0 &&
            (now - st.setup_connect_start_ms) >= (int64_t)opt.setup_connect_timeout_s * 1000LL) {
            st.setup_waiting_connect = 0;
            wlog("setup mode Wi-Fi connect timed out after %ds; announcing failure and resuming QR scan",
                 opt.setup_connect_timeout_s);
            if (voice_allowed(&opt)) {
                ax513_voice_play_async2(opt.voice_dir, "wifi_failed.ulaw", "looking_qr.ulaw", 5000);
            }
            spawn_qrsetup_setup_mode(&opt);
        }
        if (now - st.last_poll_ms >= 15000) {
            st.last_poll_ms = now;
            (void)eonet_send(fd, EONET_MSG_TELEMETRY, NULL, 0, &st);
        }
        if (opt.always_on && now - st.last_keepalive_ms >= 10000) {
            st.last_keepalive_ms = now;
            (void)eonet_send(fd, EONET_MSG_KEEPALIVE_ACK, NULL, 0, &st);
        }
        if (now - st.last_rtc_ms >= 600000) {
            st.last_rtc_ms = now;
            sync_rtc_to_xr806(fd, &st);
        }
        if (!strcmp(st.front_led_mode, "red_blue_alt") && now - st.last_led_alt_ms >= 1000) {
            st.last_led_alt_ms = now;
            st.led_alt_phase ^= 1;
            send_front_led(fd, &st, 1);
            write_status_json(&opt, &st);
        } else if (!strcmp(st.front_led_mode, "breathe_3color")) {
            front_led_breathe_tick(fd, &st, now);
        }
    }

    write_ble_scan_json(&opt, &st);
    write_status_json(&opt, &st);
    if (ctl_fd >= 0) { close(ctl_fd); unlink(opt.ctl_sock); }
    close(fd);
    return 0;
}
