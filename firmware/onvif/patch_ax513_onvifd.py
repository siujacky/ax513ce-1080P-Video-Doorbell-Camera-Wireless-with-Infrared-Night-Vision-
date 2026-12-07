#!/usr/bin/env python3
"""Apply AX513CE Doorbell Edition patches cleanly to staged onvifd.c and index.html."""
import sys


def replace_once(src: str, old: str, new: str, label: str) -> str:
    n = src.count(old)
    if n != 1:
        raise RuntimeError(f"patch {label}: expected 1 match, found {n}")
    return src.replace(old, new, 1)


AX513_DOORBELL_C = r'''
/* ================================================= AX513CE Doorbell & Push API */
#include <sys/file.h>
#include <sys/un.h>

static const char *ax513_db_conf_path(void) {
    const char *e = getenv("AX513_DOORBELL_CONF");
    return (e && e[0]) ? e : PERSIST "/doorbell.conf";
}
static const char *ax513_wifi_conf_path(void) {
    const char *e = getenv("AX513_WIFI_CONF");
    return (e && e[0]) ? e : PERSIST "/wifi.conf";
}
static const char *ax513_wifi_status_path(void) {
    const char *e = getenv("AX513_WIFI_STATUS");
    return (e && e[0]) ? e : "/run/ax513/wifi_status.json";
}
static const char *ax513_notify_status_path(void) {
    const char *e = getenv("AX513_NOTIFY_STATUS");
    return (e && e[0]) ? e : "/run/ax513/notify_status.json";
}
static const char *ax513_ai_status_path(void) {
    const char *e = getenv("AX513_AI_STATUS");
    return (e && e[0]) ? e : "/run/ax513/ai_status.json";
}
static const char *ax513_qr_status_path(void) {
    const char *e = getenv("AX513_QR_STATUS");
    return (e && e[0]) ? e : "/run/ax513/qr_status.json";
}
static const char *ax513_event_history_path(void) {
    const char *e = getenv("AX513_EVENT_HISTORY");
    return (e && e[0]) ? e : "/run/ax513/event_history.json";
}
static const char *ax513_capture_status_path(void) {
    const char *e = getenv("AX513_CAPTURE_STATUS");
    return (e && e[0]) ? e : "/run/ax513/capture_status.json";
}
static const char *ax513_ble_scan_path(void) {
    const char *e = getenv("AX513_BLE_SCAN");
    return (e && e[0]) ? e : "/run/ax513/ble_scan.json";
}
static const char *ax513_events_sock_path(void) {
    const char *e = getenv("AX513_EVENTS_SOCK");
    return (e && e[0]) ? e : "/run/ax513/events.sock";
}
static const char *ax513_capture_sock_path(void) {
    const char *e = getenv("AX513_CAPTURE_SOCK");
    return (e && e[0]) ? e : "/run/ax513/capture.sock";
}
static const char *ax513_wifid_sock_path(void) {
    const char *e = getenv("AX513_WIFID_SOCK");
    return (e && e[0]) ? e : "/run/ax513/wifid.sock";
}
static const char *ax513_pid_path(const char *env_k, const char *defp) {
    const char *e = getenv(env_k);
    return (e && e[0]) ? e : defp;
}

static int ax513_send_dgram(const char *sock_path, const char *msg) {
    if (!sock_path || !*sock_path || !msg) return -1;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un a;
    memset(&a, 0, sizeof a);
    a.sun_family = AF_UNIX;
    snprintf(a.sun_path, sizeof a.sun_path, "%s", sock_path);
    ssize_t r = sendto(fd, msg, strlen(msg), MSG_DONTWAIT, (struct sockaddr *)&a, sizeof a);
    close(fd);
    return (r > 0) ? 0 : -1;
}

static void ax513_signal_pidfile(const char *pidfile, int sig) {
    FILE *f = fopen(pidfile, "r");
    if (!f) return;
    long pid = 0;
    if (fscanf(f, "%ld", &pid) == 1 && pid > 1) (void)kill((pid_t)pid, sig);
    fclose(f);
}

static void ax513_sighup_pidfile(const char *pidfile) {
    ax513_signal_pidfile(pidfile, SIGHUP);
}

static int ax513_kv_get(const char *path, const char *key, char *out, size_t out_sz) {
    out[0] = 0;
    FILE *f = fopen(path, "r");
    if (!f) return 0;
    size_t klen = strlen(key);
    char line[512];
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n') continue;
        if (strncmp(line, key, klen) == 0 && line[klen] == '=') {
            char *v = line + klen + 1;
            v[strcspn(v, "\r\n")] = 0;
            snprintf(out, out_sz, "%s", v);
            found = 1;
        }
    }
    fclose(f);
    return found;
}

static void ax513_read_json_obj(const char *path, char *out, size_t out_sz) {
    ssize_t n = read_file(path, out, out_sz);
    if (n <= 1) { snprintf(out, out_sz, "{}"); return; }
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r' || out[n - 1] == ' ' || out[n - 1] == '\t'))
        out[--n] = 0;
    if (n < 2 || out[0] != '{' || out[n - 1] != '}')
        snprintf(out, out_sz, "{}");
}

static int ax513_host_blocked_ssrf(const char *host) {
    if (!host || !host[0]) return 1;
    if (!strcasecmp(host, "localhost") || !strcasecmp(host, "localhost.")) return 1;
    size_t hl = strlen(host);
    if (hl > 10 && !strcasecmp(host + hl - 10, ".localhost")) return 1;
    if (host[0] == '[' || strchr(host, ':')) return 1; /* block IPv6 literal / malformed host */
    struct in_addr a;
    if (inet_pton(AF_INET, host, &a) == 1) {
        uint32_t ip = ntohl(a.s_addr);
        uint8_t o0 = (uint8_t)(ip >> 24), o1 = (uint8_t)((ip >> 16) & 0xffu);
        if (o0 == 127u || o0 == 0u || (o0 == 169u && o1 == 254u) || o0 >= 224u) return 1;
    }
    return 0;
}

static int valid_webhook_url(const char *s) {
    if (!s || !s[0]) return 1; /* empty disables webhooks */
    const char *p = NULL;
    if (!strncmp(s, "https://", 8)) p = s + 8;
    else if (!strncmp(s, "http://", 7)) p = s + 7;
    else return 0;
    size_t n = strlen(s);
    if (n > 240) return 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\'' || c == '\\') return 0;
    }
    const char *slash = strchr(p, '/');
    size_t alen = slash ? (size_t)(slash - p) : strlen(p);
    if (alen == 0 || alen >= 128 || memchr(p, '@', alen) != NULL) return 0;
    char host[128];
    const char *col = memchr(p, ':', alen);
    size_t hlen = col ? (size_t)(col - p) : alen;
    if (hlen == 0 || hlen >= sizeof host) return 0;
    memcpy(host, p, hlen);
    host[hlen] = 0;
    if (col) {
        size_t plen = alen - hlen - 1;
        if (plen == 0 || plen > 5) return 0;
        for (size_t i = 0; i < plen; i++) if (!isdigit((unsigned char)col[1 + i])) return 0;
        long pv = strtol(col + 1, NULL, 10);
        if (pv < 1 || pv > 65535) return 0;
    }
    for (size_t i = 0; i < hlen; i++) {
        unsigned char c = (unsigned char)host[i];
        if (!(isalnum(c) || c == '.' || c == '-')) return 0;
    }
    if (ax513_host_blocked_ssrf(host)) return 0;
    return 1;
}

struct ax513_db_cfg {
    char url[256];
    char tok[128];
    char sec[128];
    char fmt[16];
    char ca_file[256];
    char rf_sn[32];
    char nv_mode[16];
    char front_led_mode[24];
    int front_led_red;
    int front_led_blue;
    int mic_gain;
    int speak_ip_on_connect;
    int attach_jpeg;
    int rf433_en;
    int spk_chime;
    int ring_cd;
    int pir_cd;
    int ble_cd;
    int always_on;
    int ir_cut;
    int ir_led;
    int night_mode;
    int insecure;
    int ai_enabled;
    int ai_boxes;
    int ai_thr;
    int ai_fps;
    int ai_cd;
    int pir_enabled;
    int pir_sensitivity;
    int ble_scan_enable;
    int webhook_ring;
    int webhook_pir;
    int webhook_ai;
    int webhook_ble;
};

static int ax513_front_led_valid(const char *m) {
    return m && (!strcmp(m, "off") || !strcmp(m, "blue_solid") || !strcmp(m, "red_solid") ||
                 !strcmp(m, "purple_solid") ||
                 !strcmp(m, "blue_blink_slow") || !strcmp(m, "blue_blink_fast") ||
                 !strcmp(m, "red_blink_slow") || !strcmp(m, "red_blink_fast") ||
                 !strcmp(m, "purple_blink_slow") || !strcmp(m, "purple_blink_fast") ||
                 !strcmp(m, "red_blue_alt") || !strcmp(m, "breathe_3color") ||
                 !strcmp(m, "auto") || !strcmp(m, "custom"));
}

static void ax513_load_db_cfg(struct ax513_db_cfg *c) {
    const char *cp = ax513_db_conf_path();
    char tmp[32] = "";
    memset(c, 0, sizeof *c);
    ax513_kv_get(cp, "webhook_url", c->url, sizeof c->url);
    ax513_kv_get(cp, "webhook_token", c->tok, sizeof c->tok);
    ax513_kv_get(cp, "webhook_secret", c->sec, sizeof c->sec);
    ax513_kv_get(cp, "ca_file", c->ca_file, sizeof c->ca_file);
    if (!ax513_kv_get(cp, "webhook_format", c->fmt, sizeof c->fmt) || !c->fmt[0])
        snprintf(c->fmt, sizeof c->fmt, "json");
    c->attach_jpeg = ax513_kv_get(cp, "attach_jpeg", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->rf433_en    = ax513_kv_get(cp, "rf433_enabled", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    if (!ax513_kv_get(cp, "rf433_sn", c->rf_sn, sizeof c->rf_sn) || !c->rf_sn[0])
        snprintf(c->rf_sn, sizeof c->rf_sn, "0x123456");
    c->spk_chime   = ax513_kv_get(cp, "speaker_chime", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->ring_cd     = ax513_kv_get(cp, "ring_cooldown_s", tmp, sizeof tmp) ? atoi(tmp) : 5;
    c->pir_cd      = ax513_kv_get(cp, "pir_cooldown_s", tmp, sizeof tmp) ? atoi(tmp) : 15;
    c->ble_cd      = ax513_kv_get(cp, "ble_cooldown_s", tmp, sizeof tmp) ? atoi(tmp) : 30;
    c->always_on   = ax513_kv_get(cp, "always_on", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    int has_nm = ax513_kv_get(cp, "night_mode", tmp, sizeof tmp);
    c->night_mode  = has_nm ? (atoi(tmp) != 0) : 0;
    int has_nv = ax513_kv_get(cp, "night_vision_mode", c->nv_mode, sizeof c->nv_mode);
    if (!has_nv || (strcmp(c->nv_mode, "auto") && strcmp(c->nv_mode, "manual")))
        snprintf(c->nv_mode, sizeof c->nv_mode, (has_nm && c->night_mode) ? "manual" : "auto");
    int has_ic = ax513_kv_get(cp, "ir_cut", tmp, sizeof tmp);
    c->ir_cut      = has_ic ? (atoi(tmp) != 0) : (c->night_mode ? 0 : 1);
    int has_il = ax513_kv_get(cp, "ir_led", tmp, sizeof tmp);
    c->ir_led      = has_il ? (atoi(tmp) != 0) : (c->night_mode ? 1 : 0);
    c->night_mode  = (!c->ir_cut && c->ir_led) ? 1 : 0;
    c->insecure    = ax513_kv_get(cp, "insecure_tls", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 0;
    c->ai_enabled  = ax513_kv_get(cp, "ai_enabled", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->ai_boxes    = ax513_kv_get(cp, "ai_boxes", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->ai_thr      = ax513_kv_get(cp, "ai_threshold", tmp, sizeof tmp) ? atoi(tmp) : 45;
    c->ai_fps      = ax513_kv_get(cp, "ai_fps", tmp, sizeof tmp) ? atoi(tmp) : 2;
    c->ai_cd       = ax513_kv_get(cp, "ai_cooldown_s", tmp, sizeof tmp) ? atoi(tmp) : 10;
    c->pir_enabled = ax513_kv_get(cp, "pir_enabled", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->pir_sensitivity = ax513_kv_get(cp, "pir_sensitivity", tmp, sizeof tmp) ? atoi(tmp) : 2;
    if (c->pir_sensitivity < 1) c->pir_sensitivity = 1;
    if (c->pir_sensitivity > 3) c->pir_sensitivity = 3;
    if (!ax513_kv_get(cp, "front_led_mode", c->front_led_mode, sizeof c->front_led_mode) ||
        !ax513_front_led_valid(c->front_led_mode))
        snprintf(c->front_led_mode, sizeof c->front_led_mode, "auto");
    c->front_led_red  = ax513_kv_get(cp, "front_led_red", tmp, sizeof tmp) ? atoi(tmp) : 1;
    if (c->front_led_red < 0) c->front_led_red = 0;
    if (c->front_led_red > 3) c->front_led_red = 3;
    c->front_led_blue = ax513_kv_get(cp, "front_led_blue", tmp, sizeof tmp) ? atoi(tmp) : 0;
    if (c->front_led_blue < 0) c->front_led_blue = 0;
    if (c->front_led_blue > 3) c->front_led_blue = 3;
    c->mic_gain = ax513_kv_get(cp, "mic_gain", tmp, sizeof tmp) ? atoi(tmp) : 80;
    if (c->mic_gain < 0) c->mic_gain = 0;
    if (c->mic_gain > 100) c->mic_gain = 100;
    c->speak_ip_on_connect = ax513_kv_get(cp, "speak_ip_on_connect", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->ble_scan_enable = ax513_kv_get(cp, "ble_scan_enable", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->webhook_ring = ax513_kv_get(cp, "webhook_ring", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->webhook_pir  = ax513_kv_get(cp, "webhook_pir", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->webhook_ai   = ax513_kv_get(cp, "webhook_ai", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
    c->webhook_ble  = ax513_kv_get(cp, "webhook_ble", tmp, sizeof tmp) ? (atoi(tmp) != 0) : 1;
}

static int ax513_save_db_cfg(const struct ax513_db_cfg *c) {
    const char *cp = ax513_db_conf_path();
    char tmpp[280];
    snprintf(tmpp, sizeof tmpp, "%s.tmp", cp);
    int wfd = open(tmpp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (wfd < 0) return -1;
    char cfg_buf[3584];
    int n = snprintf(cfg_buf, sizeof cfg_buf,
        "device_name=%s\nwebhook_url=%s\nwebhook_token=%s\nwebhook_secret=%s\n"
        "webhook_format=%s\nca_file=%s\nattach_jpeg=%d\nrf433_enabled=%d\nrf433_sn=%s\n"
        "speaker_chime=%d\nring_cooldown_s=%d\npir_cooldown_s=%d\nble_cooldown_s=%d\n"
        "always_on=%d\nnight_vision_mode=%s\nir_cut=%d\nir_led=%d\nnight_mode=%d\ninsecure_tls=%d\n"
        "ai_enabled=%d\nai_boxes=%d\nai_threshold=%d\nai_fps=%d\nai_cooldown_s=%d\n"
        "pir_enabled=%d\npir_sensitivity=%d\nble_scan_enable=%d\n"
        "front_led_mode=%s\nfront_led_red=%d\nfront_led_blue=%d\nmic_gain=%d\nspeak_ip_on_connect=%d\n"
        "webhook_ring=%d\nwebhook_pir=%d\nwebhook_ai=%d\nwebhook_ble=%d\n",
        cam_name(), c->url, c->tok, c->sec, c->fmt, c->ca_file,
        c->attach_jpeg, c->rf433_en, c->rf_sn,
        c->spk_chime, c->ring_cd, c->pir_cd, c->ble_cd,
        c->always_on, c->nv_mode, c->ir_cut, c->ir_led, c->night_mode, c->insecure,
        c->ai_enabled, c->ai_boxes, c->ai_thr, c->ai_fps, c->ai_cd,
        c->pir_enabled, c->pir_sensitivity, c->ble_scan_enable,
        c->front_led_mode[0] ? c->front_led_mode : "auto",
        c->front_led_red, c->front_led_blue, c->mic_gain, c->speak_ip_on_connect,
        c->webhook_ring, c->webhook_pir, c->webhook_ai, c->webhook_ble);
    if (n <= 0 || (size_t)n >= sizeof cfg_buf || write(wfd, cfg_buf, (size_t)n) != n) {
        close(wfd); unlink(tmpp); return -1;
    }
    (void)fsync(wfd);
    close(wfd);
    if (rename(tmpp, cp) != 0) { unlink(tmpp); return -1; }
    return 0;
}

static void ax513_doorbell_json(struct buf *b) {
    struct ax513_db_cfg c;
    ax513_load_db_cfg(&c);

    char wifi_js[1792], notif_js[1024], ai_js[2560], qr_js[2048], cap_js[1024], ble_js[4096];
    ax513_read_json_obj(ax513_wifi_status_path(), wifi_js, sizeof wifi_js);
    ax513_read_json_obj(ax513_notify_status_path(), notif_js, sizeof notif_js);
    ax513_read_json_obj(ax513_ai_status_path(), ai_js, sizeof ai_js);
    ax513_read_json_obj(ax513_qr_status_path(), qr_js, sizeof qr_js);
    ax513_read_json_obj(ax513_capture_status_path(), cap_js, sizeof cap_js);
    ax513_read_json_obj(ax513_ble_scan_path(), ble_js, sizeof ble_js);

    bprintf(b, "{\"ok\":true,\"model\":\"" MODEL "\",\"webhook_url\":");
    json_str(b, c.url);
    bprintf(b, ",\"webhook_token_set\":%s,\"webhook_secret_set\":%s,\"webhook_format\":",
            c.tok[0] ? "true" : "false", c.sec[0] ? "true" : "false");
    json_str(b, c.fmt);
    bprintf(b, ",\"attach_jpeg\":%s,\"rf433_enabled\":%s,\"rf433_sn\":",
            c.attach_jpeg ? "true" : "false", c.rf433_en ? "true" : "false");
    json_str(b, c.rf_sn);
    bprintf(b, ",\"speaker_chime\":%s,\"ring_cooldown_s\":%d,\"pir_cooldown_s\":%d,\"ble_cooldown_s\":%d,"
               "\"always_on\":%s,\"night_vision_mode\":",
            c.spk_chime ? "true" : "false", c.ring_cd, c.pir_cd, c.ble_cd,
            c.always_on ? "true" : "false");
    json_str(b, c.nv_mode);
    bprintf(b, ",\"ir_cut\":%d,\"ir_led\":%d,\"night_mode\":%s,\"insecure_tls\":%s,"
               "\"front_led_mode\":",
            c.ir_cut, c.ir_led, c.night_mode ? "true" : "false", c.insecure ? "true" : "false");
    json_str(b, c.front_led_mode[0] ? c.front_led_mode : "auto");
    bprintf(b, ",\"front_led_red\":%d,\"front_led_blue\":%d,\"mic_gain\":%d,\"speak_ip_on_connect\":%s,"
               "\"ai_enabled\":%s,\"ai_boxes\":%s,\"ai_threshold\":%d,\"ai_fps\":%d,\"ai_cooldown_s\":%d,"
               "\"pir_enabled\":%s,\"pir_sensitivity\":%d,\"ble_scan_enable\":%s,"
               "\"webhook_ring\":%s,\"webhook_pir\":%s,\"webhook_ai\":%s,\"webhook_ble\":%s,"
               "\"wifi\":%s,\"notify\":%s,\"ai\":%s,\"qr\":%s,\"capture\":%s,\"ble\":%s}",
            c.front_led_red, c.front_led_blue, c.mic_gain, c.speak_ip_on_connect ? "true" : "false",
            c.ai_enabled ? "true" : "false", c.ai_boxes ? "true" : "false",
            c.ai_thr, c.ai_fps, c.ai_cd,
            c.pir_enabled ? "true" : "false", c.pir_sensitivity,
            c.ble_scan_enable ? "true" : "false",
            c.webhook_ring ? "true" : "false", c.webhook_pir ? "true" : "false",
            c.webhook_ai ? "true" : "false", c.webhook_ble ? "true" : "false",
            wifi_js, notif_js, ai_js, qr_js, cap_js, ble_js);
}

static void ax513_doorbell_events_json(struct buf *b) {
    char qr_js[2048];
    ax513_read_json_obj(ax513_qr_status_path(), qr_js, sizeof qr_js);
    size_t hcap = 32768;
    char *hist_js = malloc(hcap);
    if (hist_js) {
        ax513_read_json_obj(ax513_event_history_path(), hist_js, hcap);
        if (!strcmp(hist_js, "{}")) snprintf(hist_js, hcap, "{\"count\":0,\"events\":[]}");
    }
    bprintf(b, "{\"ok\":true,\"qr\":%s,\"history\":%s}", qr_js, hist_js ? hist_js : "{\"count\":0,\"events\":[]}");
    free(hist_js);
}

static void ax513_doorbell_post(int fd, const char *body, struct buf *out) {
    char act[24] = "";
    form_get(body, "action", act, sizeof act);
    if (!strcmp(act, "ring")) {
        ax513_send_dgram(ax513_events_sock_path(), "doorbell_ring");
        bprintf(out, "{\"ok\":true,\"msg\":\"Doorbell ring triggered (RF433 + speaker + ONVIF + push)\"}");
        return;
    }
    if (!strcmp(act, "chime")) {
        ax513_send_dgram(ax513_capture_sock_path(), "chime");
        bprintf(out, "{\"ok\":true,\"msg\":\"Doorbell speaker chime played\"}");
        return;
    }
    if (!strcmp(act, "test_push")) {
        ax513_send_dgram(ax513_events_sock_path(), "test_push");
        bprintf(out, "{\"ok\":true,\"msg\":\"Test push notification queued\"}");
        return;
    }
    if (!strcmp(act, "test_pir")) {
        ax513_send_dgram(ax513_events_sock_path(), "test_pir");
        bprintf(out, "{\"ok\":true,\"msg\":\"Test PIR motion push notification queued\"}");
        return;
    }
    if (!strcmp(act, "test_ble")) {
        if (ax513_send_dgram(ax513_wifid_sock_path(), "ble_test") != 0)
            ax513_send_dgram(ax513_events_sock_path(), "test_ble");
        bprintf(out, "{\"ok\":true,\"msg\":\"Test BLE scan result webhook queued\"}");
        return;
    }
    if (!strcmp(act, "test_qr")) {
        ax513_send_dgram(ax513_events_sock_path(), "test_qr");
        bprintf(out, "{\"ok\":true,\"msg\":\"Test QR code event recorded\"}");
        return;
    }
    if (!strcmp(act, "events_clear")) {
        ax513_send_dgram(ax513_events_sock_path(), "events_clear");
        const char *ehp = ax513_event_history_path();
        char tmpp[280];
        snprintf(tmpp, sizeof tmpp, "%s.tmp", ehp);
        int efd = open(tmpp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
        if (efd >= 0) {
            const char *empty_js = "{\"count\":0,\"events\":[]}\n";
            ssize_t wr = write(efd, empty_js, strlen(empty_js));
            (void)wr;
            close(efd);
            if (rename(tmpp, ehp) != 0) unlink(tmpp);
        }
        bprintf(out, "{\"ok\":true,\"msg\":\"Event list cleared\"}");
        return;
    }
    static ms_t qrr_last_ms = 0;
    if (!strcmp(act, "qr_stop")) {
        const char *qpid = ax513_pid_path("AX513_QR_PID", "/run/ax513/qrsetup.pid");
        ax513_signal_pidfile(qpid, SIGTERM);
        qrr_last_ms = 0;
        for (int i = 0; i < 10 && access(qpid, F_OK) == 0; i++) usleep(30000);
        bprintf(out, "{\"ok\":true,\"msg\":\"QR code reader stopped\"}");
        return;
    }
    if (!strcmp(act, "qr_read")) {
        ms_t now = now_ms();
        if (qrr_last_ms && now - qrr_last_ms < 800) {
            json_err(fd, 429, "QR reader rate-limited; wait 1 second");
            return;
        }
        const char *qbin = getenv("AX513_QRSETUP_BIN");
        if (!qbin || !qbin[0]) qbin = "/usr/sbin/ax513-qrsetup";
        if (access(qbin, X_OK) != 0) {
            bprintf(out, "{\"ok\":false,\"msg\":\"ax513-qrsetup binary unavailable\"}");
            return;
        }
        const char *qlock = getenv("AX513_QR_LOCK");
        if (!qlock || !qlock[0]) qlock = "/run/ax513/qrsetup.lock";
        int lfd = open(qlock, O_RDONLY | O_CLOEXEC);
        if (lfd >= 0) {
            if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
                close(lfd);
                bprintf(out, "{\"ok\":true,\"msg\":\"Camera QR reader is already running\"}");
                return;
            }
            (void)flock(lfd, LOCK_UN);
            close(lfd);
        }
        qrr_last_ms = now;
        pid_t p = fork();
        if (p == 0) {
            pid_t g = fork();
            if (g == 0) {
                execl(qbin, "ax513-qrsetup", "--read-any", "--continuous", "--timeout", "300",
                      "--status", ax513_qr_status_path(),
                      "--events-sock", ax513_events_sock_path(), (char *)NULL);
                _exit(127);
            }
            _exit(0);
        }
        if (p > 0) (void)waitpid(p, NULL, 0);
        bprintf(out, "{\"ok\":true,\"msg\":\"Camera QR reader started (300s continuous)\"}");
        return;
    }
    if (!strcmp(act, "snap")) {
        ax513_send_dgram(ax513_capture_sock_path(), "snap");
        bprintf(out, "{\"ok\":true,\"msg\":\"Snapshot requested\"}");
        return;
    }
    if (!strcmp(act, "ble_pair")) {
        ax513_signal_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"), SIGUSR1);
        bprintf(out, "{\"ok\":true,\"msg\":\"XR806 BLE setup pairing mode toggled\"}");
        return;
    }
    if (!strcmp(act, "ble_scan_on") || !strcmp(act, "ble_scan_off")) {
        int on = !strcmp(act, "ble_scan_on");
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        c.ble_scan_enable = on;
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_send_dgram(ax513_wifid_sock_path(), on ? "ble_scan 1" : "ble_scan 0");
        ax513_sighup_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"));
        bprintf(out, "{\"ok\":true,\"ble_scan_enable\":%s,\"msg\":\"%s\"}",
                on ? "true" : "false", on ? "BLE scanner enabled" : "BLE scanner stopped");
        return;
    }
    if (!strcmp(act, "ble_clear")) {
        ax513_send_dgram(ax513_wifid_sock_path(), "ble_clear");
        bprintf(out, "{\"ok\":true,\"msg\":\"BLE scan device list cleared\"}");
        return;
    }
    if (!strcmp(act, "speak_ip_now")) {
        static ms_t spk_last_ms = 0;
        ms_t now = now_ms();
        if (spk_last_ms && now - spk_last_ms < 3000) {
            json_err(fd, 429, "Speak IP rate-limited; wait 3 seconds");
            return;
        }
        spk_last_ms = now;
        ax513_send_dgram(ax513_wifid_sock_path(), "speak_ip");
        bprintf(out, "{\"ok\":true,\"msg\":\"Speaking current IP address over doorbell speaker\"}");
        return;
    }
    if (!strcmp(act, "speak_ip_on") || !strcmp(act, "speak_ip_off")) {
        int on = !strcmp(act, "speak_ip_on");
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        c.speak_ip_on_connect = on;
        if (ax513_save_db_cfg(&c) != 0) {
            json_err(fd, 500, "cannot save doorbell.conf");
            return;
        }
        persist_sync();
        ax513_send_dgram(ax513_wifid_sock_path(), on ? "speak_ip_cfg 1" : "speak_ip_cfg 0");
        ax513_sighup_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"));
        bprintf(out, "{\"ok\":true,\"speak_ip_on_connect\":%s,\"msg\":\"%s\"}",
                on ? "true" : "false",
                on ? "Spoken IP announcement on Wi-Fi connect enabled"
                   : "Spoken IP announcement on Wi-Fi connect disabled");
        return;
    }
    if (!strcmp(act, "factory_setup_reset")) {
        ax513_send_dgram(ax513_wifid_sock_path(), "factory_setup_reset");
        bprintf(out, "{\"ok\":true,\"msg\":\"Clearing all settings and entering Setup Mode (QR + BLE)\"}");
        return;
    }
    if (!strcmp(act, "softap")) {
        char wjs[1024] = "";
        int ap_sup = 0;
        if (read_file(ax513_wifi_status_path(), wjs, sizeof wjs) > 0) {
            const char *p = strstr(wjs, "\"softap_supported\"");
            if (p) {
                p += 18;
                while (*p == ' ' || *p == '\t' || *p == ':') p++;
                if (!strncmp(p, "true", 4) || *p == '1') ap_sup = 1;
            }
        }
        if (!ap_sup) {
            bprintf(out, "{\"ok\":false,\"softap_supported\":false,"
                         "\"msg\":\"Stock XR806 has no SoftAP mode (requires Phase-2 XR806 firmware after SWD/UART backup); use BLE Setup or QR Scan Mode\"}");
            return;
        }
        ax513_signal_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"), SIGUSR2);
        bprintf(out, "{\"ok\":true,\"softap_supported\":true,\"msg\":\"Phase-2 XR806 Wi-Fi SoftAP mode toggled\"}");
        return;
    }
    if (!strcmp(act, "qr_pair")) {
        static ms_t qr_last_ms = 0;
        ms_t now = now_ms();
        if (qr_last_ms && now - qr_last_ms < 3000) {
            json_err(fd, 429, "QR scan rate-limited; wait 3 seconds");
            return;
        }
        const char *qbin = getenv("AX513_QRSETUP_BIN");
        if (!qbin || !qbin[0]) qbin = "/usr/sbin/ax513-qrsetup";
        if (access(qbin, X_OK) != 0) {
            bprintf(out, "{\"ok\":false,\"msg\":\"ax513-qrsetup binary unavailable\"}");
            return;
        }
        const char *qlock = getenv("AX513_QR_LOCK");
        if (!qlock || !qlock[0]) qlock = "/run/ax513/qrsetup.lock";
        int lfd = open(qlock, O_RDONLY | O_CLOEXEC);
        if (lfd >= 0) {
            if (flock(lfd, LOCK_EX | LOCK_NB) != 0) {
                close(lfd);
                bprintf(out, "{\"ok\":true,\"msg\":\"Lens QR Wi-Fi scan already running\"}");
                return;
            }
            (void)flock(lfd, LOCK_UN);
            close(lfd);
        }
        qr_last_ms = now;
        pid_t p = fork();
        if (p == 0) {
            pid_t g = fork();
            if (g == 0) {
                execl(qbin, "ax513-qrsetup", "--force", "--timeout", "180",
                      "--wifi-conf", ax513_wifi_conf_path(),
                      "--status", ax513_qr_status_path(), (char *)NULL);
                _exit(127);
            }
            _exit(0);
        }
        if (p > 0) (void)waitpid(p, NULL, 0);
        bprintf(out, "{\"ok\":true,\"msg\":\"Lens QR Wi-Fi scan started (180s)\"}");
        return;
    }
    if (!strcmp(act, "nv_auto")) {
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        snprintf(c.nv_mode, sizeof c.nv_mode, "auto");
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_send_dgram(ax513_capture_sock_path(), "nvmode auto");
        bprintf(out, "{\"ok\":true,\"night_vision_mode\":\"auto\",\"msg\":\"Auto Day/Night vision enabled\"}");
        return;
    }
    if (!strcmp(act, "nv_night") || !strcmp(act, "night_on") ||
        !strcmp(act, "nv_day")   || !strcmp(act, "night_off")) {
        int night = (!strcmp(act, "nv_night") || !strcmp(act, "night_on"));
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        snprintf(c.nv_mode, sizeof c.nv_mode, "manual");
        c.ir_cut = night ? 0 : 1;
        c.ir_led = night ? 1 : 0;
        c.night_mode = night;
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_send_dgram(ax513_capture_sock_path(), night ? "night 1" : "night 0");
        bprintf(out, "{\"ok\":true,\"night_vision_mode\":\"manual\",\"ir_cut\":%d,\"ir_led\":%d,\"night_mode\":%s,\"msg\":\"%s\"}",
                c.ir_cut, c.ir_led, night ? "true" : "false",
                night ? "Night Vision enabled (IR-Cut OFF + IR LED ON)" : "Normal Day mode enabled (IR-Cut ON + IR LED OFF)");
        return;
    }
    if (!strcmp(act, "ircut_on") || !strcmp(act, "ircut_off")) {
        int on = !strcmp(act, "ircut_on");
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        snprintf(c.nv_mode, sizeof c.nv_mode, "manual");
        c.ir_cut = on;
        c.night_mode = (!c.ir_cut && c.ir_led) ? 1 : 0;
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_send_dgram(ax513_capture_sock_path(), on ? "ircut 1" : "ircut 0");
        bprintf(out, "{\"ok\":true,\"night_vision_mode\":\"manual\",\"ir_cut\":%d,\"ir_led\":%d,\"msg\":\"%s\"}",
                c.ir_cut, c.ir_led, on ? "IR-Cut filter ON (Day color)" : "IR-Cut filter OFF (IR pass / B&W)");
        return;
    }
    if (!strcmp(act, "irled_on") || !strcmp(act, "irled_off")) {
        int on = !strcmp(act, "irled_on");
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        snprintf(c.nv_mode, sizeof c.nv_mode, "manual");
        c.ir_led = on;
        c.night_mode = (!c.ir_cut && c.ir_led) ? 1 : 0;
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_send_dgram(ax513_capture_sock_path(), on ? "irled 1" : "irled 0");
        bprintf(out, "{\"ok\":true,\"night_vision_mode\":\"manual\",\"ir_cut\":%d,\"ir_led\":%d,\"msg\":\"%s\"}",
                c.ir_cut, c.ir_led, on ? "IR LED illuminator ON" : "IR LED illuminator OFF");
        return;
    }
    if (!strcmp(act, "ai_boxes_on") || !strcmp(act, "ai_boxes_off")) {
        int on = !strcmp(act, "ai_boxes_on");
        struct ax513_db_cfg c;
        ax513_load_db_cfg(&c);
        c.ai_boxes = on;
        (void)ax513_save_db_cfg(&c);
        persist_sync();
        ax513_sighup_pidfile(ax513_pid_path("AX513_AID_PID", "/run/ax513/aid.pid"));
        bprintf(out, "{\"ok\":true,\"ai_boxes\":%s,\"msg\":\"%s\"}",
                on ? "true" : "false", on ? "AI detection boxes enabled (OSD + Live UI)" : "AI detection boxes disabled");
        return;
    }
    if (!strncmp(act, "led_", 4)) {
        const char *mode = NULL;
        if (!strcmp(act, "led_off")) mode = "off";
        else if (!strcmp(act, "led_blue")) mode = "blue_solid";
        else if (!strcmp(act, "led_red")) mode = "red_solid";
        else if (!strcmp(act, "led_purple")) mode = "purple_solid";
        else if (!strcmp(act, "led_blue_slow")) mode = "blue_blink_slow";
        else if (!strcmp(act, "led_blue_fast") || !strcmp(act, "led_blue_blink")) mode = "blue_blink_fast";
        else if (!strcmp(act, "led_red_slow")) mode = "red_blink_slow";
        else if (!strcmp(act, "led_red_fast") || !strcmp(act, "led_red_blink")) mode = "red_blink_fast";
        else if (!strcmp(act, "led_purple_slow")) mode = "purple_blink_slow";
        else if (!strcmp(act, "led_purple_fast") || !strcmp(act, "led_purple_blink")) mode = "purple_blink_fast";
        else if (!strcmp(act, "led_alt")) mode = "red_blue_alt";
        else if (!strcmp(act, "led_breathe") || !strcmp(act, "led_breathe_3color")) mode = "breathe_3color";
        else if (!strcmp(act, "led_auto")) mode = "auto";
        if (mode) {
            struct ax513_db_cfg c;
            ax513_load_db_cfg(&c);
            snprintf(c.front_led_mode, sizeof c.front_led_mode, "%s", mode);
            (void)ax513_save_db_cfg(&c);
            cfg_led = strcmp(mode, "off") != 0 ? 1 : 0;
            conf_persist("led", cfg_led ? "1" : "0");
            persist_sync();
            char lcmd[64];
            snprintf(lcmd, sizeof lcmd, "led %s %d %d", mode, c.front_led_red, c.front_led_blue);
            ax513_send_dgram(ax513_wifid_sock_path(), lcmd);
            bprintf(out, "{\"ok\":true,\"front_led_mode\":\"%s\",\"msg\":\"Front LED -> %s\"}", mode, mode);
            return;
        }
    }

    struct ax513_db_cfg c;
    ax513_load_db_cfg(&c);

    char v[256];
    int split_nv_set = 0, pir_set = 0, ble_set = 0, led_set = 0, mic_set = 0, spk_ip_set = 0, fr = 0;
    if ((fr = form_get(body, "webhook_url", v, sizeof v)) != 0) {
        if (fr < 0 || !valid_webhook_url(v)) {
            json_err(fd, 400, "webhook_url must be http(s):// and cannot target loopback or link-local addresses");
            return;
        }
        snprintf(c.url, sizeof c.url, "%s", v);
    }
    if (form_get(body, "clear_token", v, sizeof v) == 1 && !strcmp(v, "1")) c.tok[0] = 0;
    else if ((fr = form_get(body, "webhook_token", v, sizeof v)) != 0) {
        if (fr < 0 || strlen(v) > 120 || (v[0] && !printable_ascii(v, 0))) {
            json_err(fd, 400, "webhook_token: printable ASCII only (no spaces or newlines, max 120)");
            return;
        }
        if (v[0]) snprintf(c.tok, sizeof c.tok, "%s", v);
    }
    if (form_get(body, "clear_secret", v, sizeof v) == 1 && !strcmp(v, "1")) c.sec[0] = 0;
    else if ((fr = form_get(body, "webhook_secret", v, sizeof v)) != 0) {
        if (fr < 0 || strlen(v) > 120 || (v[0] && !printable_ascii(v, 0))) {
            json_err(fd, 400, "webhook_secret: printable ASCII only (no spaces or newlines, max 120)");
            return;
        }
        if (v[0]) snprintf(c.sec, sizeof c.sec, "%s", v);
    }
    if (form_get(body, "webhook_format", v, sizeof v) == 1 && v[0]) {
        if (strcmp(v, "json") && strcmp(v, "ntfy")) { json_err(fd, 400, "webhook_format: json or ntfy"); return; }
        snprintf(c.fmt, sizeof c.fmt, "%s", v);
    }
    if (form_get(body, "attach_jpeg", v, sizeof v) == 1) c.attach_jpeg = atoi(v) ? 1 : 0;
    if (form_get(body, "rf433_enabled", v, sizeof v) == 1) c.rf433_en = atoi(v) ? 1 : 0;
    if (form_get(body, "rf433_sn", v, sizeof v) == 1 && v[0]) {
        if (strspn(v, "0123456789abcdefABCDEFxX") != strlen(v)) { json_err(fd, 400, "rf433_sn: hex or integer"); return; }
        snprintf(c.rf_sn, sizeof c.rf_sn, "%s", v);
    }
    if (form_get(body, "speaker_chime", v, sizeof v) == 1) c.spk_chime = atoi(v) ? 1 : 0;
    if (form_get(body, "ring_cooldown_s", v, sizeof v) == 1) { c.ring_cd = atoi(v); if (c.ring_cd < 1) c.ring_cd = 1; if (c.ring_cd > 300) c.ring_cd = 300; }
    if (form_get(body, "pir_cooldown_s", v, sizeof v) == 1) { c.pir_cd = atoi(v); if (c.pir_cd < 1) c.pir_cd = 1; if (c.pir_cd > 600) c.pir_cd = 600; }
    if (form_get(body, "ble_cooldown_s", v, sizeof v) == 1) { c.ble_cd = atoi(v); if (c.ble_cd < 1) c.ble_cd = 1; if (c.ble_cd > 600) c.ble_cd = 600; }
    if (form_get(body, "always_on", v, sizeof v) == 1) c.always_on = atoi(v) ? 1 : 0;
    if (form_get(body, "night_vision_mode", v, sizeof v) == 1 && v[0]) {
        if (strcmp(v, "auto") && strcmp(v, "manual")) { json_err(fd, 400, "night_vision_mode: auto or manual"); return; }
        snprintf(c.nv_mode, sizeof c.nv_mode, "%s", v);
        split_nv_set = 1;
    }
    if (form_get(body, "ir_cut", v, sizeof v) == 1) { c.ir_cut = atoi(v) ? 1 : 0; split_nv_set = 1; }
    if (form_get(body, "ir_led", v, sizeof v) == 1) { c.ir_led = atoi(v) ? 1 : 0; split_nv_set = 1; }
    if (split_nv_set) {
        c.night_mode = (!c.ir_cut && c.ir_led) ? 1 : 0;
    } else if (form_get(body, "night_mode", v, sizeof v) == 1) {
        c.night_mode = atoi(v) ? 1 : 0;
        snprintf(c.nv_mode, sizeof c.nv_mode, "manual");
        c.ir_cut = c.night_mode ? 0 : 1;
        c.ir_led = c.night_mode ? 1 : 0;
        split_nv_set = 1;
    }
    if (form_get(body, "insecure_tls", v, sizeof v) == 1) c.insecure = atoi(v) ? 1 : 0;
    if (form_get(body, "ai_enabled", v, sizeof v) == 1) c.ai_enabled = atoi(v) ? 1 : 0;
    if (form_get(body, "ai_boxes", v, sizeof v) == 1) c.ai_boxes = atoi(v) ? 1 : 0;
    if (form_get(body, "ai_threshold", v, sizeof v) == 1) { c.ai_thr = atoi(v); if (c.ai_thr < 20) c.ai_thr = 20; if (c.ai_thr > 95) c.ai_thr = 95; }
    if (form_get(body, "ai_fps", v, sizeof v) == 1) { c.ai_fps = atoi(v); if (c.ai_fps < 1) c.ai_fps = 1; if (c.ai_fps > 5) c.ai_fps = 5; }
    if (form_get(body, "ai_cooldown_s", v, sizeof v) == 1) { c.ai_cd = atoi(v); if (c.ai_cd < 1) c.ai_cd = 1; if (c.ai_cd > 300) c.ai_cd = 300; }
    if (form_get(body, "pir_enabled", v, sizeof v) == 1) { c.pir_enabled = atoi(v) ? 1 : 0; pir_set = 1; }
    if (form_get(body, "pir_sensitivity", v, sizeof v) == 1) {
        c.pir_sensitivity = atoi(v);
        if (c.pir_sensitivity < 1) c.pir_sensitivity = 1;
        if (c.pir_sensitivity > 3) c.pir_sensitivity = 3;
        pir_set = 1;
    }
    if (form_get(body, "ble_scan_enable", v, sizeof v) == 1) { c.ble_scan_enable = atoi(v) ? 1 : 0; ble_set = 1; }
    if (form_get(body, "front_led_mode", v, sizeof v) == 1 && v[0]) {
        if (!ax513_front_led_valid(v)) { json_err(fd, 400, "invalid front_led_mode"); return; }
        snprintf(c.front_led_mode, sizeof c.front_led_mode, "%s", v);
        led_set = 1;
    }
    if (form_get(body, "front_led_red", v, sizeof v) == 1) {
        c.front_led_red = atoi(v);
        if (c.front_led_red < 0) c.front_led_red = 0;
        if (c.front_led_red > 3) c.front_led_red = 3;
        led_set = 1;
    }
    if (form_get(body, "front_led_blue", v, sizeof v) == 1) {
        c.front_led_blue = atoi(v);
        if (c.front_led_blue < 0) c.front_led_blue = 0;
        if (c.front_led_blue > 3) c.front_led_blue = 3;
        led_set = 1;
    }
    if (form_get(body, "mic_gain", v, sizeof v) == 1) {
        c.mic_gain = atoi(v);
        if (c.mic_gain < 0) c.mic_gain = 0;
        if (c.mic_gain > 100) c.mic_gain = 100;
        mic_set = 1;
    }
    if (form_get(body, "speak_ip_on_connect", v, sizeof v) == 1) {
        c.speak_ip_on_connect = atoi(v) ? 1 : 0;
        spk_ip_set = 1;
    }
    if (form_get(body, "webhook_ring", v, sizeof v) == 1) c.webhook_ring = atoi(v) ? 1 : 0;
    if (form_get(body, "webhook_pir", v, sizeof v) == 1) c.webhook_pir = atoi(v) ? 1 : 0;
    if (form_get(body, "webhook_ai", v, sizeof v) == 1) c.webhook_ai = atoi(v) ? 1 : 0;
    if (form_get(body, "webhook_ble", v, sizeof v) == 1) c.webhook_ble = atoi(v) ? 1 : 0;

    if (ax513_save_db_cfg(&c) != 0) {
        json_err(fd, 500, "cannot save doorbell.conf");
        return;
    }
    if (led_set) {
        cfg_led = strcmp(c.front_led_mode, "off") != 0 ? 1 : 0;
        conf_persist("led", cfg_led ? "1" : "0");
    }
    persist_sync();

    if (split_nv_set) {
        if (!strcmp(c.nv_mode, "auto")) {
            ax513_send_dgram(ax513_capture_sock_path(), "nvmode auto");
        } else {
            ax513_send_dgram(ax513_capture_sock_path(), c.ir_cut ? "ircut 1" : "ircut 0");
            ax513_send_dgram(ax513_capture_sock_path(), c.ir_led ? "irled 1" : "irled 0");
        }
    }
    if (pir_set) {
        char pcmd[32];
        snprintf(pcmd, sizeof pcmd, "pir %d %d", c.pir_enabled, c.pir_sensitivity);
        ax513_send_dgram(ax513_wifid_sock_path(), pcmd);
    }
    if (led_set) {
        char lcmd[64];
        snprintf(lcmd, sizeof lcmd, "led %s %d %d", c.front_led_mode, c.front_led_red, c.front_led_blue);
        ax513_send_dgram(ax513_wifid_sock_path(), lcmd);
    }
    if (mic_set) {
        char mcmd[32];
        snprintf(mcmd, sizeof mcmd, "micgain %d", c.mic_gain);
        ax513_send_dgram(ax513_capture_sock_path(), mcmd);
    }
    if (ble_set) {
        ax513_send_dgram(ax513_wifid_sock_path(), c.ble_scan_enable ? "ble_scan 1" : "ble_scan 0");
    }
    if (spk_ip_set) {
        ax513_send_dgram(ax513_wifid_sock_path(), c.speak_ip_on_connect ? "speak_ip_cfg 1" : "speak_ip_cfg 0");
    }

    ax513_sighup_pidfile(ax513_pid_path("AX513_NOTIFYD_PID", "/run/ax513/notifyd.pid"));
    ax513_sighup_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"));
    ax513_sighup_pidfile(ax513_pid_path("AX513_AID_PID", "/run/ax513/aid.pid"));
    ax513_sighup_pidfile(ax513_pid_path("AX513_CAPTURE_PID", "/run/ax513/capture.pid"));
    bprintf(out, "{\"ok\":true,\"msg\":\"Doorbell, Night Vision, AI & push settings saved\"}");
}
'''

LIVE_NV_BAR_HTML = r'''        <div class="pbar" id="nv_qbar" style="background:rgba(127,127,127,.03)">
          <div class="seg" style="width:auto;min-width:228px" role="group" aria-label="Night Vision Mode">
            <button id="nvq_auto" type="button" aria-pressed="true">Auto</button>
            <button id="nvq_day" type="button" aria-pressed="false">Day</button>
            <button id="nvq_night" type="button" aria-pressed="false">Night</button>
          </div>
          <div class="ag">
            <button class="btn sm sec" id="nvq_ircut" type="button" aria-pressed="true">IR-Cut: ON</button>
            <button class="btn sm sec" id="nvq_irled" type="button" aria-pressed="false">IR LED: OFF</button>
            <span class="subt" id="nvq_meta">Auto · Day</span>
          </div>
        </div>
'''

DEBUG_EVENTS_HTML = r'''      <section id="dbg_events_sec">
        <h2 class="hdr">Event List &amp; QR Code Reader</h2>
        <div class="group">
          <div class="cell" style="justify-content:space-between;gap:12px;flex-wrap:wrap;align-items:center">
            <img id="dbg_qr_img" src="/api/snapshot.jpg" alt="Camera QR alignment preview" title="Click to refresh preview" style="width:240px;height:135px;object-fit:cover;border-radius:8px;background:#111;border:1px solid var(--sep);cursor:pointer;flex:none">
            <div class="grow" style="min-width:200px">
              <p class="title">Live Camera QR Code Reader</p>
              <p class="subt" id="dbg_qr_stat">Idle · Click Start QR Reader and hold any QR code in front of the camera</p>
              <div class="ag" style="margin-top:8px">
                <button class="btn sm" id="dbg_qr_start" type="button">Start QR Reader</button>
                <button class="btn sm sec" id="dbg_qr_stop" type="button">Stop QR</button>
                <button class="btn sm sec" id="dbg_ev_ref" type="button">Refresh</button>
                <button class="btn sm sec" id="dbg_ev_clr" type="button">Clear</button>
              </div>
            </div>
          </div>
          <div class="cell" id="dbg_qr_box" hidden style="justify-content:space-between;gap:8px;flex-wrap:wrap;background:rgba(48,209,88,.08)">
            <div class="grow" style="min-width:0">
              <p class="subt">Last Decoded QR Code</p>
              <code id="dbg_qr_last" style="word-break:break-all;font-size:13.5px;font-weight:600;color:var(--text)"></code>
            </div>
            <button class="btn sm sec" id="dbg_qr_copy" type="button">Copy</button>
          </div>
          <div id="dbg_ev_list" style="padding:6px 14px;font-size:12.5px;color:var(--sub)">Loading recent events…</div>
        </div>
      </section>
'''

DOORBELL_NAV_HTML = (
    '      <a class="nav" href="#doorbell" data-route="doorbell">'
    '<span class="tile" style="background:#FF9500"><svg class="ic" aria-hidden="true">'
    '<use href="#i-pulse"/></svg></span>Doorbell &amp; Push</a>\n'
)

DOORBELL_SECTION_HTML = r'''
      <section id="p_doorbell" aria-label="Doorbell and Push Notifications">
        <h2 class="hdr">Doorbell, Night Vision, AI &amp; Push Webhooks</h2>
        <div class="group icons">
          <div class="cell">
            <span class="tile" style="background:#FF9500"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span>
            <div class="grow">
              <p class="title">AX513CE Doorbell Telemetry</p>
              <p class="subt" id="db_telem">Loading battery, RSSI, night vision &amp; push status…</p>
            </div>
          </div>
          <div class="cell" style="justify-content:flex-end;gap:8px;flex-wrap:wrap">
            <button class="btn sm" id="db_ring" type="button">Ring Chime &amp; Push</button>
            <button class="btn sm sec" id="db_test_pir" type="button">Test PIR Push</button>
            <button class="btn sm sec" id="db_test_ble" type="button">Test BLE Push</button>
            <button class="btn sm sec" id="db_test" type="button">Test Push</button>
            <button class="btn sm sec" id="db_chime" type="button">Speaker Ding-Dong</button>
            <button class="btn sm sec" id="db_speak_now" type="button">Speak IP Now</button>
            <button class="btn sm sec" id="db_ble" type="button">BLE Setup Mode</button>
            <button class="btn sm sec" id="db_qr" type="button">Wi-Fi QR Scan Mode</button>
            <button class="btn sm sec" id="db_ap" type="button">Wi-Fi AP Mode</button>
          </div>
        </div>

        <h2 class="hdr">Night Vision (Split IR-Cut &amp; IR LED + Auto)</h2>
        <div class="group icons">
          <div class="cell">
            <span class="tile" style="background:#1C1C1E"><svg class="ic" aria-hidden="true"><use href="#i-bulb"/></svg></span>
            <label class="lbl" for="db_nvmode">Day / Night Mode</label>
            <select id="db_nvmode" class="field">
              <option value="auto">Auto (Ambient Luma + Anti-IR Hysteresis)</option>
              <option value="manual">Manual (Independent IR-Cut &amp; IR LED)</option>
            </select>
          </div>
          <div class="cell">
            <span class="tile" style="background:#34C759"><svg class="ic" aria-hidden="true"><use href="#i-video"/></svg></span>
            <div class="grow"><p class="title">IR-Cut Filter</p><p class="subt">ON = Normal Day Color (filter in) · OFF = Night Vision IR (filter out + B&amp;W)</p></div>
            <button type="button" class="sw" id="db_ircut" role="switch" aria-checked="true" aria-label="IR-Cut Filter"></button>
          </div>
          <div class="cell">
            <span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-bulb"/></svg></span>
            <div class="grow"><p class="title">IR LED Illuminator</p><p class="subt">850 nm night vision LED (OFF in Normal Day · ON in Night Vision)</p></div>
            <button type="button" class="sw" id="db_irled" role="switch" aria-checked="false" aria-label="IR LED Illuminator"></button>
          </div>
          <div class="cell" style="justify-content:space-between;gap:8px;flex-wrap:wrap">
            <span class="subt" id="db_nvstat">Mode: Auto · IR-Cut ON · IR LED OFF</span>
            <div class="ag">
              <button class="btn sm sec" id="db_nv_day" type="button">Normal (IR-Cut ON + LED OFF)</button>
              <button class="btn sm sec" id="db_nv_night" type="button">Night Vision (IR-Cut OFF + LED ON)</button>
            </div>
          </div>
        </div>

        <h2 class="hdr">Front Ring LED (Red / Purple / Blue) &amp; Audio Gain</h2>
        <div class="group icons">
          <div class="cell">
            <span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-bulb"/></svg></span>
            <label class="lbl" for="db_led_mode">Front LED Mode</label>
            <select id="db_led_mode" class="field">
              <option value="auto">Auto (Solid Blue on Wi-Fi · Blink Red offline)</option>
              <option value="breathe_3color">Breathing Light · 3-Color (Red → Purple → Blue)</option>
              <option value="off">Off (No Light / No Flashing)</option>
              <option value="blue_solid">Solid Blue (Stay On)</option>
              <option value="red_solid">Solid Red (Stay On)</option>
              <option value="purple_solid">Solid Purple (Red + Blue Stay On)</option>
              <option value="blue_blink_slow">Slow Flashing Blue (~800 ms)</option>
              <option value="blue_blink_fast">Fast Flashing Blue (~400 ms)</option>
              <option value="red_blink_slow">Slow Flashing Red (~800 ms)</option>
              <option value="red_blink_fast">Fast Flashing Red (~400 ms)</option>
              <option value="purple_blink_slow">Slow Flashing Purple (~800 ms)</option>
              <option value="purple_blink_fast">Fast Flashing Purple (~400 ms)</option>
              <option value="red_blue_alt">Alternating Red / Blue (1 s)</option>
              <option value="custom">Custom Red &amp; Blue States (Active-Low 0–3)</option>
            </select>
          </div>
          <div class="cell" style="justify-content:flex-end;gap:6px;flex-wrap:wrap">
            <button class="btn sm sec" id="db_led_off" type="button">Off</button>
            <button class="btn sm sec" id="db_led_blue" type="button">Solid Blue</button>
            <button class="btn sm sec" id="db_led_red" type="button">Solid Red</button>
            <button class="btn sm sec" id="db_led_purple" type="button">Purple</button>
            <button class="btn sm sec" id="db_led_breathe" type="button">3-Color Breathe</button>
            <button class="btn sm sec" id="db_led_bf" type="button">Flash Blue</button>
            <button class="btn sm sec" id="db_led_rf" type="button">Flash Red</button>
            <button class="btn sm sec" id="db_led_alt" type="button">Alt R/B</button>
            <button class="btn sm sec" id="db_led_auto" type="button">Auto</button>
          </div>
          <div class="cell">
            <span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-bulb"/></svg></span>
            <label class="lbl" for="db_led_r">Custom Red State</label>
            <select id="db_led_r" class="field">
              <option value="1">1 · Off</option>
              <option value="0">0 · Solid On</option>
              <option value="2">2 · Slow Blink</option>
              <option value="3">3 · Fast Blink</option>
            </select>
          </div>
          <div class="cell">
            <span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-bulb"/></svg></span>
            <label class="lbl" for="db_led_b">Custom Blue State</label>
            <select id="db_led_b" class="field">
              <option value="1">1 · Off</option>
              <option value="0">0 · Solid On</option>
              <option value="2">2 · Slow Blink</option>
              <option value="3">3 · Fast Blink</option>
            </select>
          </div>
          <div class="cell">
            <span class="tile" style="background:#34C759"><svg class="ic" aria-hidden="true"><use href="#i-mic"/></svg></span>
            <label class="lbl" for="db_mic_gain">Microphone Gain (<span id="db_mic_val">80</span>%)</label>
            <input id="db_mic_gain" class="field" type="range" min="0" max="100" value="80">
          </div>
          <div class="cell">
            <div class="grow">
              <p class="subt" id="db_led_stat">Front LED: Auto · Supports Solid Red/Blue/Purple, Blink, and 3-Color PDM Breathing</p>
            </div>
          </div>
        </div>

        <h2 class="hdr">Push Webhook &amp; Event Export</h2>
        <div class="group icons">
          <div class="cell"><span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-globe"/></svg></span><label class="lbl" for="db_url">Push Webhook URL</label><input id="db_url" class="field" maxlength="240" placeholder="https://nvr-or-ha/api/webhook/doorbell" autocapitalize="off" spellcheck="false"></div>
          <div class="cell"><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-key"/></svg></span><label class="lbl" for="db_tok">Bearer Token</label><input id="db_tok" class="field" type="password" maxlength="120" placeholder="Optional Authorization: Bearer"></div>
          <div class="cell"><span class="tile" style="background:#3A3A3C"><svg class="ic" aria-hidden="true"><use href="#i-lock"/></svg></span><label class="lbl" for="db_sec">HMAC-SHA256 Secret</label><input id="db_sec" class="field" type="password" maxlength="120" placeholder="Optional X-Doorbell-Signature"></div>
          <div class="cell"><span class="tile" style="background:#2E9E4F"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg></span><label class="lbl" for="db_fmt">Payload Format</label><select id="db_fmt" class="field"><option value="json">JSON + Telemetry + Boxes + BLE + Base64 JPEG</option><option value="ntfy">ntfy raw JPEG push</option></select></div>
          <div class="cell"><span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-video"/></svg></span><div class="grow"><p class="title">Attach Live JPEG Snapshot</p><p class="subt">Includes current frame in push alert</p></div><button type="button" class="sw" id="db_jpg" role="switch" aria-checked="true" aria-label="Attach JPEG"></button></div>
          <div class="cell"><span class="tile" style="background:#FF9500"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span><div class="grow"><p class="title">Export Doorbell Button Push</p><p class="subt">Send webhook on physical/UI doorbell ring</p></div><button type="button" class="sw" id="db_wh_ring" role="switch" aria-checked="true" aria-label="Export Doorbell Push"></button></div>
          <div class="cell"><span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span><div class="grow"><p class="title">Export PIR Motion Events</p><p class="subt">Send webhook when XR806 PIR triggers</p></div><button type="button" class="sw" id="db_wh_pir" role="switch" aria-checked="true" aria-label="Export PIR Push"></button></div>
          <div class="cell"><span class="tile" style="background:#AF52DE"><svg class="ic" aria-hidden="true"><use href="#i-chip"/></svg></span><div class="grow"><p class="title">Export AI Person Detection</p><p class="subt">Send webhook with NPU confidence &amp; boxes[]</p></div><button type="button" class="sw" id="db_wh_ai" role="switch" aria-checked="true" aria-label="Export AI Push"></button></div>
          <div class="cell"><span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg></span><div class="grow"><p class="title">Export BLE / BT Scan Results</p><p class="subt">Send webhook with nearby BLE devices &amp; iBeacons</p></div><button type="button" class="sw" id="db_wh_ble" role="switch" aria-checked="true" aria-label="Export BLE Push"></button></div>
          <div class="cell"><span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-clock"/></svg></span><label class="lbl" for="db_ble_cd">BLE Webhook Cooldown (s)</label><input id="db_ble_cd" class="field" type="number" min="1" max="600" value="30"></div>
        </div>

        <h2 class="hdr">Hardware Sensors, Chime &amp; 0.5 TOPS AI</h2>
        <div class="group icons">
          <div class="cell"><span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span><div class="grow"><p class="title">PIR Motion Sensor (XR806)</p><p class="subt">Hardware passive infrared detection over /dev/eonet</p></div><button type="button" class="sw" id="db_pir_en" role="switch" aria-checked="true" aria-label="PIR Enabled"></button></div>
          <div class="cell"><span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg></span><label class="lbl" for="db_pir_sens">PIR Sensitivity</label><select id="db_pir_sens" class="field"><option value="1">Low (1)</option><option value="2">Medium (2)</option><option value="3">High (3)</option></select></div>
          <div class="cell"><span class="tile" style="background:#FF9500"><svg class="ic" aria-hidden="true"><use href="#i-vol"/></svg></span><div class="grow"><p class="title">433 MHz Indoor Chime (RF433)</p><p class="subt">Autonomous via XR806 on button press; /dev/rf433 optional</p></div><button type="button" class="sw" id="db_rf" role="switch" aria-checked="true" aria-label="RF433 Chime"></button></div>
          <div class="cell"><span class="tile" style="background:#8E8E93"><svg class="ic" aria-hidden="true"><use href="#i-tag"/></svg></span><label class="lbl" for="db_rfsn">RF433 Chime Code</label><input id="db_rfsn" class="field" maxlength="18" placeholder="0x123456" autocapitalize="off" spellcheck="false"></div>
          <div class="cell"><span class="tile" style="background:#34C759"><svg class="ic" aria-hidden="true"><use href="#i-vol"/></svg></span><div class="grow"><p class="title">Doorbell Speaker Ding-Dong</p><p class="subt">Plays local chime tone on button press</p></div><button type="button" class="sw" id="db_spk" role="switch" aria-checked="true" aria-label="Speaker Chime"></button></div>
          <div class="cell"><span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-vol"/></svg></span><div class="grow"><p class="title">Speak IP Address on Wi-Fi Connect</p><p class="subt">Speaks the assigned IPv4 twice every time Wi-Fi connects until disabled here</p></div><button type="button" class="sw" id="db_speak_ip" role="switch" aria-checked="true" aria-label="Speak IP Address on Wi-Fi Connect"></button></div>
          <div class="cell"><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-chip"/></svg></span><div class="grow"><p class="title">Always-On IP Cam Mode</p><p class="subt">Keep RTSP/ONVIF live 24/7 (USB power recommended)</p></div><button type="button" class="sw" id="db_always" role="switch" aria-checked="true" aria-label="Always On"></button></div>
          <div class="cell"><span class="tile" style="background:#AF52DE"><svg class="ic" aria-hidden="true"><use href="#i-chip"/></svg></span><div class="grow"><p class="title">0.5 TOPS AI Person Detection (NPU)</p><p class="subt">Local INT8 YOLOv5 on /dev/xsnn (zero cloud, emits ONVIF PeopleDetect + push)</p></div><button type="button" class="sw" id="db_ai" role="switch" aria-checked="true" aria-label="AI Person Detection"></button></div>
          <div class="cell"><span class="tile" style="background:#30D158"><svg class="ic" aria-hidden="true"><use href="#i-video"/></svg></span><div class="grow"><p class="title">AI Detection Boxes (Hardware OSD + Live UI)</p><p class="subt">Draws green person boxes on RTSP/snapshots (/dev/osd) and Live View</p></div><button type="button" class="sw" id="db_aibox" role="switch" aria-checked="true" aria-label="AI Detection Boxes"></button></div>
          <div class="cell"><span class="tile" style="background:#AF52DE"><svg class="ic" aria-hidden="true"><use href="#i-sliders"/></svg></span><label class="lbl" for="db_aithr">AI Confidence (%)</label><input id="db_aithr" class="field" type="number" min="20" max="95" value="45"></div>
          <div class="cell"><span class="tile" style="background:#AF52DE"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg></span><label class="lbl" for="db_aifps">AI Scan Rate</label><select id="db_aifps" class="field"><option value="1">1 FPS (low power)</option><option value="2">2 FPS (balanced)</option><option value="3">3 FPS (fast)</option><option value="5">5 FPS (max)</option></select></div>
        </div>

        <h2 class="hdr">BLE / BT Scanner &amp; Nearby Devices</h2>
        <div class="group icons">
          <div class="cell">
            <span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-wifi"/></svg></span>
            <div class="grow"><p class="title">BLE / BT Scan Bridge</p><p class="subt">Captures stock BLE GATT clients &amp; Phase-2 passive BLE/iBeacon scans</p></div>
            <button type="button" class="sw" id="db_ble_scan" role="switch" aria-checked="true" aria-label="BLE Scanner"></button>
          </div>
          <div class="cell" style="justify-content:space-between;gap:8px;flex-wrap:wrap">
            <span class="subt" id="db_ble_meta">0 nearby BLE/BT devices</span>
            <button class="btn sm sec" id="db_ble_clr" type="button">Clear BLE List</button>
          </div>
          <div id="db_ble_list" style="padding:8px 14px;font-size:12.5px;color:var(--sub);border-top:1px solid var(--sep)">No BLE devices recorded yet.</div>
        </div>

        <p class="foot">Zero third-party cloud: button pushes, PIR motion, local 0.5 TOPS NPU person detections (with bounding boxes), and BLE/BT scan results emit ONVIF events and verified TLS 1.2 webhooks directly to Home Assistant, Frigate, ntfy, or your private server.</p>
        <button type="button" class="btn" id="db_save">Save Doorbell, Night Vision, AI &amp; Push Settings</button>
        <p class="msg" id="msg_db" role="status"></p>
      </section>
'''

DOORBELL_JS = r'''
// ---- AX513CE Doorbell, Split Night Vision, AI Boxes (OSD + Canvas), BLE Scan & Push Webhooks
let axLastDb = null;
for (const id of ['db_jpg', 'db_rf', 'db_spk', 'db_speak_ip', 'db_always', 'db_ai', 'db_aibox',
                  'db_ircut', 'db_irled', 'db_pir_en', 'db_ble_scan',
                  'db_wh_ring', 'db_wh_pir', 'db_wh_ai', 'db_wh_ble']) {
  $(id).onclick = () => {
    setSwitch(id, $(id).dataset.v != 1);
    if (id === 'db_ircut' || id === 'db_irled') $('db_nvmode').value = 'manual';
  };
}

function drawAiBoxes(ai, boxesOn) {
  const cv = $('ai_ov'), v = $('lvid'), st = $('vstage');
  if (!cv || !v || !st) return;
  const cw = st.clientWidth | 0, ch = st.clientHeight | 0;
  if (cw <= 0 || ch <= 0) return;
  if (cv.width !== cw || cv.height !== ch) { cv.width = cw; cv.height = ch; }
  const ctx = cv.getContext('2d');
  if (!ctx) return;
  ctx.clearRect(0, 0, cw, ch);
  if (!boxesOn || !ai || !Array.isArray(ai.boxes) || !ai.boxes.length) return;
  const vw = v.videoWidth || 1920, vh = v.videoHeight || 1080;
  const sc = Math.min(cw / vw, ch / vh);
  const rw = vw * sc, rh = vh * sc;
  const ox = (cw - rw) * 0.5, oy = (ch - rh) * 0.5;
  ctx.lineWidth = 2.5;
  ctx.font = '600 12px -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif';
  for (const b of ai.boxes) {
    const x1 = ox + Math.max(0, Math.min(1, Number(b.x1) || 0)) * rw;
    const y1 = oy + Math.max(0, Math.min(1, Number(b.y1) || 0)) * rh;
    const x2 = ox + Math.max(0, Math.min(1, Number(b.x2) || 0)) * rw;
    const y2 = oy + Math.max(0, Math.min(1, Number(b.y2) || 0)) * rh;
    const bw = Math.max(4, x2 - x1), bh = Math.max(4, y2 - y1);
    ctx.fillStyle = 'rgba(48,209,88,0.12)';
    ctx.fillRect(x1, y1, bw, bh);
    ctx.strokeStyle = '#30D158';
    ctx.strokeRect(x1, y1, bw, bh);
    const pct = Math.round((Number(b.score) || 0) * 100);
    const lbl = (b.label || 'Person') + ' ' + pct + '%';
    const tw = ctx.measureText(lbl).width + 10;
    const ty = (y1 > 20) ? (y1 - 20) : (y1 + 2);
    ctx.fillStyle = 'rgba(20,24,20,0.82)';
    ctx.fillRect(x1, ty, tw, 18);
    ctx.fillStyle = '#30D158';
    ctx.fillText(lbl, x1 + 5, ty + 13);
  }
}

function updateLiveNvBar(d) {
  if (!d) return;
  const cap = d.capture || {};
  const mode = cap.night_vision_mode || d.night_vision_mode || 'auto';
  const ircut = (typeof cap.ir_cut === 'number') ? cap.ir_cut : ((typeof d.ir_cut === 'number') ? d.ir_cut : 1);
  const irled = (typeof cap.ir_led === 'number') ? cap.ir_led : ((typeof d.ir_led === 'number') ? d.ir_led : 0);
  const isAuto = (mode === 'auto');
  const isNight = (!ircut && !!irled);
  const isDay = (!!ircut && !irled);
  $('nvq_auto').setAttribute('aria-pressed', isAuto ? 'true' : 'false');
  $('nvq_day').setAttribute('aria-pressed', (!isAuto && isDay) ? 'true' : 'false');
  $('nvq_night').setAttribute('aria-pressed', (!isAuto && isNight) ? 'true' : 'false');
  $('nvq_ircut').textContent = 'IR-Cut: ' + (ircut ? 'ON' : 'OFF');
  $('nvq_ircut').setAttribute('aria-pressed', ircut ? 'true' : 'false');
  $('nvq_irled').textContent = 'IR LED: ' + (irled ? 'ON' : 'OFF');
  $('nvq_irled').setAttribute('aria-pressed', irled ? 'true' : 'false');
  const luma = (typeof cap.scene_luma === 'number') ? (' · Luma ' + cap.scene_luma) : '';
  const bw = cap.isp_bw ? ' · B&W' : ' · Color';
  const stTxt = (isAuto ? 'Auto' : 'Manual') + ' · IR-Cut ' + (ircut ? 'ON' : 'OFF') + ' · LED ' + (irled ? 'ON' : 'OFF') + luma + bw;
  $('nvq_meta').textContent = stTxt;
  if ($('db_nvstat')) $('db_nvstat').textContent = stTxt;
  if (!pending.highlight) setSwitch('highlight', d.ai_boxes !== false);
  drawAiBoxes(d.ai || {}, d.ai_boxes !== false);
  const w = d.wifi || {};
  const bp = (typeof w.battery_percent === 'number') ? w.battery_percent : w.battery_pct;
  const bc = (typeof w.battery_charging === 'number') ? w.battery_charging : w.charging;
  if ($('g_ping')) {
    if (typeof bp === 'number' && bp >= 0) {
      $('g_ping').textContent = bp + '%';
      $('g_ping').className = 'vv' + (bp <= 15 && !bc ? ' bad' : ' ok');
      $('g_ping2').textContent = (bc ? 'Charging' : 'On battery') + (typeof w.rssi === 'number' && w.rssi > -127 ? ' · ' + w.rssi + ' dBm' : '');
    } else {
      $('g_ping').textContent = w.connected ? 'XR806 OK' : '–';
      $('g_ping2').textContent = w.ip || 'XR806 Wi-Fi bridge';
    }
  }
}

function renderBleList(ble) {
  const devs = (ble && Array.isArray(ble.devices)) ? ble.devices : [];
  $('db_ble_meta').textContent = devs.length + ' nearby BLE/BT device' + (devs.length === 1 ? '' : 's') +
    ((ble && (ble.scanning || ble.active)) ? ' (scanning)' : '');
  if (!devs.length) {
    $('db_ble_list').textContent = 'No BLE devices recorded yet. Use Test BLE Push or connect via BLE Setup.';
    return;
  }
  $('db_ble_list').innerHTML = devs.map(dev => {
    const addr = dev.addr || dev.mac || 'unknown';
    const uuid = String(dev.uuid || dev.ibeacon_uuid || '');
    const rssi = Number(dev.rssi) || 0;
    const maj = Number(dev.major) || 0, min = Number(dev.minor) || 0;
    const nm = dev.name ? (' · <b>' + esc(dev.name) + '</b>') : '';
    const ib = uuid ? (' · iBeacon ' + esc(uuid.slice(0, 8)) + '… M:' + maj + ' m:' + min) : '';
    return '<div style="padding:4px 0;border-bottom:1px solid var(--sep);font-variant-numeric:tabular-nums">' +
      '<code>' + esc(addr) + '</code> · ' + rssi + ' dBm' + nm + ib +
      ' <span style="opacity:.7">(' + esc(dev.source || 'ble') + ')</span></div>';
  }).join('');
}

async function loadDoorbell(liveOnly) {
  const d = await get('/api/doorbell'); if (!d || !d.ok) return;
  axLastDb = d;
  updateLiveNvBar(d);
  if (liveOnly) return;
  $('db_url').value = d.webhook_url || '';
  $('db_tok').placeholder = d.webhook_token_set ? '•••••••• (saved; leave blank to keep)' : 'Optional Authorization: Bearer';
  $('db_sec').placeholder = d.webhook_secret_set ? '•••••••• (saved; leave blank to keep)' : 'Optional X-Doorbell-Signature';
  $('db_fmt').value = d.webhook_format || 'json';
  $('db_rfsn').value = d.rf433_sn || '0x123456';
  $('db_nvmode').value = d.night_vision_mode || 'auto';
  setSwitch('db_ircut', d.ir_cut !== 0);
  setSwitch('db_irled', !!d.ir_led);
  $('db_led_mode').value = d.front_led_mode || 'auto';
  $('db_led_r').value = String(typeof d.front_led_red === 'number' ? d.front_led_red : 1);
  $('db_led_b').value = String(typeof d.front_led_blue === 'number' ? d.front_led_blue : 0);
  const mg = (typeof d.mic_gain === 'number') ? d.mic_gain : 80;
  $('db_mic_gain').value = String(mg);
  $('db_mic_val').textContent = String(mg);
  setSwitch('db_jpg', d.attach_jpeg !== false);
  setSwitch('db_wh_ring', d.webhook_ring !== false);
  setSwitch('db_wh_pir', d.webhook_pir !== false);
  setSwitch('db_wh_ai', d.webhook_ai !== false);
  setSwitch('db_wh_ble', d.webhook_ble !== false);
  $('db_ble_cd').value = d.ble_cooldown_s || 30;
  setSwitch('db_pir_en', d.pir_enabled !== false);
  $('db_pir_sens').value = String(d.pir_sensitivity || 2);
  setSwitch('db_rf', d.rf433_enabled !== false);
  setSwitch('db_spk', d.speaker_chime !== false);
  setSwitch('db_speak_ip', d.speak_ip_on_connect !== false);
  if ($('wifi_speak_ip')) setSwitch('wifi_speak_ip', d.speak_ip_on_connect !== false);
  setSwitch('db_always', d.always_on !== false);
  setSwitch('db_ai', d.ai_enabled !== false);
  setSwitch('db_aibox', d.ai_boxes !== false);
  $('db_aithr').value = d.ai_threshold || 45;
  $('db_aifps').value = String(d.ai_fps || 2);
  setSwitch('db_ble_scan', d.ble_scan_enable !== false);
  renderBleList(d.ble || {});
  const w = d.wifi || {}, n = d.notify || {}, a = d.ai || {}, q = d.qr || {}, cap = d.capture || {}, ble = d.ble || {};
  const parts = [];
  const bp = (typeof w.battery_percent === 'number') ? w.battery_percent : w.battery_pct;
  const bc = (typeof w.battery_charging === 'number') ? w.battery_charging : w.charging;
  if (typeof bp === 'number' && bp >= 0) parts.push('Battery ' + bp + '%' + (bc ? ' (charging)' : ''));
  if (typeof w.rssi === 'number' && w.rssi > -127) parts.push('RSSI ' + w.rssi + ' dBm');
  if (cap.night_vision_mode) parts.push('NV: ' + cap.night_vision_mode + ' (IR-Cut ' + (cap.ir_cut ? 'ON' : 'OFF') + ', LED ' + (cap.ir_led ? 'ON' : 'OFF') + ')');
  if (cap.ae_ready) parts.push('AE: sh=' + (cap.ae_shutter || 0) + ' g=' + (cap.ae_gain_idx || 0));
  if (w.setup_mode) parts.push('Setup Mode ON' + (w.setup_reason ? ' (' + w.setup_reason + ')' : ''));
  if (w.ble_pairing) parts.push('BLE Setup ON' + (w.ble_name ? ' (' + w.ble_name + ')' : ''));
  if (typeof ble.count === 'number' && ble.count > 0) parts.push('BLE: ' + ble.count + ' dev');
  if (w.softap_active) parts.push('SoftAP ON (' + (w.softap_ssid || '192.168.4.1') + ')');
  if (q.scanning) parts.push('QR scan ON (' + (q.frames || 0) + 'f)');
  if (a.mode) parts.push('AI: ' + (a.enabled ? (a.mode + ' · ' + (a.detections || 0) + ' det' + (a.osd_hw_ready ? ' · OSD' : '')) : 'off'));
  const lnames = ['Solid On', 'Off', 'Slow Blink', 'Fast Blink'];
  const lmode = w.front_led_mode || d.front_led_mode || 'auto';
  const lr = (typeof w.front_led_red === 'number') ? (lnames[w.front_led_red] || String(w.front_led_red)) : 'Off';
  const lb = (typeof w.front_led_blue === 'number') ? (lnames[w.front_led_blue] || String(w.front_led_blue)) : 'Solid On';
  const pwmTxt = (lmode === 'breathe_3color')
    ? '3-Color PDM Breathing active (Red → Purple → Blue)'
    : (w.led_pwm_supported ? 'Hardware PWM ready' : 'Active-low 0x13 (0=On, 1=Off, 2=Slow, 3=Fast) + 3-Color PDM Breathing');
  if ($('db_led_stat')) $('db_led_stat').textContent =
    'Mode: ' + lmode + ' · Red: ' + lr + ' · Blue: ' + lb + ' · ' + pwmTxt;
  if (cap.watchdog_armed) parts.push('WDT: armed (' + (cap.watchdog_feeds || 0) + ' feeds)');
  if (typeof cap.mic_gain === 'number') parts.push('Mic ' + cap.mic_gain + '%');
  if (w.front_led_mode) parts.push('LED: ' + w.front_led_mode);
  const httpCode = n.last_http_status || n.last_http_code || 0;
  if (n.last_event) parts.push('Last: ' + n.last_event + (httpCode ? ' (HTTP ' + httpCode + ')' : ''));
  $('db_telem').textContent = parts.length ? parts.join(' · ') : 'Ready (XR806 link active)';
}

// Instant Live View controls (Night Vision + AI Boxes)
$('nvq_auto').onclick = async () => { const j = await post('/api/doorbell', { action: 'nv_auto' }); toast(j.msg || 'Auto Day/Night'); loadDoorbell(true); };
$('nvq_day').onclick = async () => { const j = await post('/api/doorbell', { action: 'nv_day' }); toast(j.msg || 'Normal Day mode'); loadDoorbell(true); };
$('nvq_night').onclick = async () => { const j = await post('/api/doorbell', { action: 'nv_night' }); toast(j.msg || 'Night Vision'); loadDoorbell(true); };
$('nvq_ircut').onclick = async () => {
  const cur = $('nvq_ircut').getAttribute('aria-pressed') === 'true';
  const j = await post('/api/doorbell', { action: cur ? 'ircut_off' : 'ircut_on' });
  toast(j.msg || 'IR-Cut updated'); loadDoorbell(true);
};
$('nvq_irled').onclick = async () => {
  const cur = $('nvq_irled').getAttribute('aria-pressed') === 'true';
  const j = await post('/api/doorbell', { action: cur ? 'irled_off' : 'irled_on' });
  toast(j.msg || 'IR LED updated'); loadDoorbell(true);
};
$('highlight').onclick = async () => {
  const want = $('highlight').dataset.v != 1;
  pending.highlight = 1; setSwitch('highlight', want); setSwitch('db_aibox', want);
  const j = await post('/api/doorbell', { action: want ? 'ai_boxes_on' : 'ai_boxes_off' });
  if (!j.ok) { toast(j.error || 'failed'); setSwitch('highlight', !want); setSwitch('db_aibox', !want); }
  else toast(j.msg || (want ? 'AI boxes ON' : 'AI boxes OFF'));
  if (axLastDb) { axLastDb.ai_boxes = want; drawAiBoxes(axLastDb.ai || {}, want); }
  setTimeout(() => { pending.highlight = 0; loadDoorbell(true); }, 600);
};

// Settings panel actions
$('db_nv_day').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'nv_day' });
  say('msg_db', j, j.msg || 'Normal Day mode'); loadDoorbell();
};
$('db_nv_night').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'nv_night' });
  say('msg_db', j, j.msg || 'Night Vision enabled'); loadDoorbell();
};
$('db_save').onclick = async () => {
  const payload = {
    webhook_url: $('db_url').value.trim(),
    webhook_format: $('db_fmt').value,
    attach_jpeg: $('db_jpg').dataset.v,
    webhook_ring: $('db_wh_ring').dataset.v,
    webhook_pir: $('db_wh_pir').dataset.v,
    webhook_ai: $('db_wh_ai').dataset.v,
    webhook_ble: $('db_wh_ble').dataset.v,
    ble_cooldown_s: $('db_ble_cd').value || '30',
    night_vision_mode: $('db_nvmode').value,
    ir_cut: $('db_ircut').dataset.v,
    ir_led: $('db_irled').dataset.v,
    front_led_mode: $('db_led_mode').value,
    front_led_red: $('db_led_r').value || '1',
    front_led_blue: $('db_led_b').value || '0',
    mic_gain: $('db_mic_gain').value || '80',
    pir_enabled: $('db_pir_en').dataset.v,
    pir_sensitivity: $('db_pir_sens').value || '2',
    rf433_enabled: $('db_rf').dataset.v,
    rf433_sn: $('db_rfsn').value.trim() || '0x123456',
    speaker_chime: $('db_spk').dataset.v,
    speak_ip_on_connect: $('db_speak_ip').dataset.v,
    always_on: $('db_always').dataset.v,
    ai_enabled: $('db_ai').dataset.v,
    ai_boxes: $('db_aibox').dataset.v,
    ai_threshold: $('db_aithr').value || '45',
    ai_fps: $('db_aifps').value || '2',
    ble_scan_enable: $('db_ble_scan').dataset.v
  };
  if ($('db_tok').value) payload.webhook_token = $('db_tok').value;
  if ($('db_sec').value) payload.webhook_secret = $('db_sec').value;
  const j = await post('/api/doorbell', payload);
  say('msg_db', j, j.msg || 'Saved');
  if (j.ok) { $('db_tok').value = ''; $('db_sec').value = ''; loadDoorbell(); }
};
$('db_ring').onclick = async () => say('msg_db', await post('/api/doorbell', { action: 'ring' }), 'Doorbell ring triggered');
$('db_test_pir').onclick = async () => say('msg_db', await post('/api/doorbell', { action: 'test_pir' }), 'Test PIR push queued');
$('db_test_ble').onclick = async () => { const j = await post('/api/doorbell', { action: 'test_ble' }); say('msg_db', j, j.msg || 'Test BLE push queued'); setTimeout(loadDoorbell, 400); };
$('db_test').onclick = async () => say('msg_db', await post('/api/doorbell', { action: 'test_push' }), 'Test push sent');
$('db_chime').onclick = async () => say('msg_db', await post('/api/doorbell', { action: 'chime' }), 'Speaker chime played');
if ($('db_speak_now')) $('db_speak_now').onclick = async () => { const j = await post('/api/doorbell', { action: 'speak_ip_now' }); say('msg_db', j, j.msg || 'Speaking IP address'); };
if ($('wifi_speak_ip')) $('wifi_speak_ip').onclick = async () => {
  const want = $('wifi_speak_ip').dataset.v != 1;
  setSwitch('wifi_speak_ip', want);
  setSwitch('db_speak_ip', want);
  const j = await post('/api/doorbell', { action: want ? 'speak_ip_on' : 'speak_ip_off' });
  say('msg_wifi', j, j.msg || (want ? 'Spoken IP enabled' : 'Spoken IP disabled'));
  if (!j.ok) { setSwitch('wifi_speak_ip', !want); setSwitch('db_speak_ip', !want); }
};
if ($('wifi_speak_now')) $('wifi_speak_now').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'speak_ip_now' });
  say('msg_wifi', j, j.msg || 'Speaking current IP address');
};
if ($('wifi_qr_btn')) $('wifi_qr_btn').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'qr_pair' });
  say('msg_wifi', j, j.msg || 'Wi-Fi QR scan started');
};
if ($('wifi_reset_setup')) $('wifi_reset_setup').onclick = async () => {
  if (!await ask('Erase ALL saved Wi-Fi, password, webhook, TLS, event log, and camera settings and enter Setup Mode (QR + BLE)?', 'Erase & Reset All')) return;
  const j = await post('/api/doorbell', { action: 'factory_setup_reset' });
  say('msg_wifi', j, j.msg || 'All settings erased — entering Setup Mode (QR + BLE)');
};
if ($('sys_erase_all')) $('sys_erase_all').onclick = async () => {
  if (!await ask('Erase ALL settings on this camera (Wi-Fi credentials, admin password, webhooks, TLS certificates, event history, and preferences) and reset to factory defaults? The camera will disconnect from Wi-Fi and enter Setup Mode.', 'Erase All Settings')) return;
  $('sys_erase_all').disabled = true;
  const j = await post('/api/doorbell', { action: 'factory_setup_reset' });
  say('msg_sys_reset', j, j.msg || 'All settings erased — camera is disconnecting Wi-Fi and entering Setup Mode (QR + BLE).');
  if (!j || !j.ok) $('sys_erase_all').disabled = false;
};
$('db_ble').onclick = async () => { const j = await post('/api/doorbell', { action: 'ble_pair' }); say('msg_db', j, j.msg || 'BLE setup toggled'); loadDoorbell(); };
$('db_ble_clr').onclick = async () => { const j = await post('/api/doorbell', { action: 'ble_clear' }); say('msg_db', j, j.msg || 'BLE list cleared'); setTimeout(loadDoorbell, 300); };
$('db_qr').onclick = async () => { const j = await post('/api/doorbell', { action: 'qr_pair' }); say('msg_db', j, j.msg || 'QR scan started'); setTimeout(loadDoorbell, 600); };
$('db_ap').onclick = async () => { const j = await post('/api/doorbell', { action: 'softap' }); say('msg_db', j, j.msg || 'SoftAP toggled'); setTimeout(loadDoorbell, 600); };
for (const [id, act] of [['db_led_off', 'led_off'], ['db_led_blue', 'led_blue'], ['db_led_red', 'led_red'],
                         ['db_led_purple', 'led_purple'], ['db_led_breathe', 'led_breathe'],
                         ['db_led_bf', 'led_blue_fast'], ['db_led_rf', 'led_red_fast'],
                         ['db_led_alt', 'led_alt'], ['db_led_auto', 'led_auto']]) {
  $(id).onclick = async () => {
    const j = await post('/api/doorbell', { action: act });
    say('msg_db', j, j.msg || 'Front LED updated');
    setTimeout(loadDoorbell, 250);
  };
}
$('db_led_r').onchange = $('db_led_b').onchange = () => { $('db_led_mode').value = 'custom'; };
$('db_mic_gain').oninput = () => { $('db_mic_val').textContent = $('db_mic_gain').value; };
$('db_mic_gain').onchange = async () => {
  const j = await post('/api/doorbell', { mic_gain: $('db_mic_gain').value });
  toast(j.ok ? ('Mic gain -> ' + $('db_mic_gain').value + '%') : (j.error || 'Mic gain failed'));
};

let dbgEvBusy = false, dbgLastQr = '', dbgSnapAt = 0;
function refreshDbgSnap(force) {
  const img = $('dbg_qr_img');
  if (!img) return;
  const now = Date.now();
  if (!force && now - dbgSnapAt < 1100) return;
  dbgSnapAt = now;
  img.src = '/api/snapshot.jpg?t=' + now;
}
function fmtEvBadge(ev) {
  const map = {
    qr_code:         ['QR CODE', '#0A7AFF'],
    person_detected: ['PERSON',  '#30D158'],
    doorbell_ring:   ['RING',    '#FF9500'],
    pir_motion:      ['PIR',     '#FF3B30'],
    ble_scan:        ['BLE',     '#AF52DE'],
    setup_reset:     ['RESET',   '#FF3B30'],
    test_push:       ['TEST',    '#8E8E93']
  };
  const [lbl, bg] = map[ev] || [String(ev || 'EVENT').toUpperCase(), '#636366'];
  return '<span style="display:inline-block;padding:1px 6px;border-radius:5px;font-size:10.5px;font-weight:700;color:#fff;background:' + bg + ';margin-right:6px">' + esc(lbl) + '</span>';
}

async function loadDebugEvents() {
  if (dbgEvBusy) return;
  dbgEvBusy = true;
  try {
    const r = await get('/api/doorbell/events');
    if (!r || !r.ok) return;
    const qr = r.qr || {};
    const hist = (r.history && Array.isArray(r.history.events)) ? r.history.events : [];
    const stEl = $('dbg_qr_stat');
    const sb = $('dbg_qr_start');
    if (sb) {
      sb.textContent = qr.scanning ? 'Scanning…' : 'Start QR Reader';
      sb.classList.toggle('danger', !!qr.scanning);
    }
    if (curView === 'debug') refreshDbgSnap(false);
    if (stEl) {
      if (qr.scanning) {
        const res = (qr.width && qr.height) ? (qr.width + '×' + qr.height) : 'camera';
        const hint = Number(qr.candidates) > 0
          ? (' · QR spotted' + (qr.last_err ? ' (' + qr.last_err + ' — hold steady)' : ' — decoding…'))
          : ' · Hold QR centered in preview';
        const luma = Number(qr.luma) > 0 ? (' · luma ' + Number(qr.luma)) : '';
        stEl.textContent = 'Scanning ' + res + ' (' + (qr.frames || 0) + 'f · ' + (qr.decoded_count || 0) + ' decoded' + luma + ')' + hint;
      } else if (qr.last_text) {
        stEl.textContent = 'Idle · Decoded ' + (qr.decoded_count || 1) + ' QR code(s) · Click Start QR Reader to scan more';
      } else {
        stEl.textContent = 'Idle · Click Start QR Reader and hold any QR code in front of the camera (reads Wi-Fi, URLs, IDs & text)';
      }
    }
    if (qr.last_text) {
      dbgLastQr = String(qr.last_text);
      if ($('dbg_qr_box')) $('dbg_qr_box').hidden = false;
      if ($('dbg_qr_last')) $('dbg_qr_last').textContent = dbgLastQr;
    }
    const listEl = $('dbg_ev_list');
    if (listEl) {
      if (!hist.length) {
        listEl.textContent = 'No events recorded yet. Scan a QR code, press the doorbell, or trigger AI/PIR detection.';
      } else {
        listEl.innerHTML = hist.map(ev => {
          const ts = Number(ev.ts) > 100000 ? new Date(Number(ev.ts) * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' }) : ('#' + (ev.id || 0));
          const http = Number(ev.http_status) > 0 ? (' <span style="opacity:.75">· HTTP ' + Number(ev.http_status) + '</span>') : '';
          return '<div style="padding:6px 0;border-bottom:1px solid var(--sep);display:flex;gap:8px;align-items:flex-start;justify-content:space-between;flex-wrap:wrap">' +
            '<div style="min-width:0;flex:1">' + fmtEvBadge(ev.event) + '<code style="word-break:break-all;color:var(--text)">' + esc(ev.detail || ev.event || '') + '</code>' + http + '</div>' +
            '<span style="font-variant-numeric:tabular-nums;opacity:.7;white-space:nowrap">' + esc(ts) + '</span></div>';
        }).join('');
      }
    }
  } finally {
    dbgEvBusy = false;
  }
}

if ($('dbg_qr_img')) $('dbg_qr_img').onclick = () => refreshDbgSnap(true);
if ($('dbg_qr_start')) $('dbg_qr_start').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'qr_read' });
  toast(j.msg || (j.ok ? 'QR Reader started' : (j.error || 'QR Reader failed')));
  refreshDbgSnap(true);
  setTimeout(loadDebugEvents, 350);
};
if ($('dbg_qr_stop')) $('dbg_qr_stop').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'qr_stop' });
  toast(j.msg || 'QR Reader stopped');
  setTimeout(loadDebugEvents, 350);
};
if ($('dbg_ev_ref')) $('dbg_ev_ref').onclick = () => { refreshDbgSnap(true); loadDebugEvents(); };
if ($('dbg_ev_clr')) $('dbg_ev_clr').onclick = async () => {
  const j = await post('/api/doorbell', { action: 'events_clear' });
  dbgLastQr = '';
  if ($('dbg_qr_box')) $('dbg_qr_box').hidden = true;
  toast(j.msg || 'Event list cleared');
  setTimeout(loadDebugEvents, 250);
};
if ($('dbg_qr_copy')) $('dbg_qr_copy').onclick = async () => {
  if (!dbgLastQr) return;
  try { await navigator.clipboard.writeText(dbgLastQr); toast('Copied QR text'); }
  catch (e) { toast('Copy failed — select text manually'); }
};

let dbLiveBusy = false;
setInterval(async () => {
  if (document.hidden) return;
  if (curView === 'live' && !dbLiveBusy) {
    dbLiveBusy = true;
    try { await loadDoorbell(true); } finally { dbLiveBusy = false; }
  }
}, 500);
setInterval(() => {
  if (!document.hidden && curView === 'debug') loadDebugEvents();
}, 1000);
loadDoorbell(true);
loadDebugEvents();
'''


def patch_onvifd(path: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        s = f.read()

    # 1. Model / Firmware / Realm / Default interface / Native AX513CE HD resolution
    s = replace_once(s, '#define MODEL      "SWIFI-SE3KPT"', '#define MODEL      "AX513CE-Doorbell"', "MODEL")
    s = replace_once(s, '#define FIRMWARE   "cctv-sd v0.8"', '#define FIRMWARE   "ax513-open v1.2"', "FIRMWARE")
    s = replace_once(s, '#define REALM      "cctv-sd"', '#define REALM      "ax513-doorbell"', "REALM")
    s = replace_once(s, 'if (!p || !p[0]) p = "/etc/fuss-fw-ver";', 'if (!p || !p[0]) p = "/etc/ax513-fw-ver";', "fw-ver path")
    s = replace_once(s, '#define WIDTH      960', '#define WIDTH      1920', "WIDTH")
    s = replace_once(s, '#define HEIGHT     720', '#define HEIGHT     1080', "HEIGHT")
    s = replace_once(s, 'static const char *iface = "wlan0";', 'static const char *iface = "eonet";', "iface")

    # 2. Native ONVIF DoorbellButton DigitalInput event topic (index 7)
    s = replace_once(
        s,
        '    { "tns1:Device/Trigger/DigitalInput",             "LogicalState",    "presence",           "presence", 2, 0, 0 },\n};',
        '    { "tns1:Device/Trigger/DigitalInput",             "LogicalState",    "presence",           "presence", 2, 0, 0 },\n'
        '    { "tns1:Device/Trigger/DigitalInput",             "LogicalState",    "DoorbellButton",     "doorbell", 2, 0, 0 },\n};',
        "doorbell topic",
    )
    s = replace_once(
        s,
        '    else if (!strncmp(name, "MotionDetection", 15) || !strncmp(name, "PirDetection", 12)) trigger(0);',
        '    else if (!strncmp(name, "DoorbellRing", 12)) trigger(7);\n'
        '    else if (!strncmp(name, "MotionDetection", 15) || !strncmp(name, "PirDetection", 12)) trigger(0);',
        "doorbell event trigger",
    )

    # 3. Local-only build (no fuss-server-plugin / cctv-fusslink): strip all /api/fusscam handlers & helpers
    s = replace_once(
        s,
        'static const char *fusslink_bin_path(void) {\n'
        '    const char *p = getenv("CCTV_FUSSLINK_BIN");\n'
        '    return (p && p[0]) ? p : "/usr/sbin/cctv-fusslink";\n'
        '}\n\n'
        'static int valid_fuss_url(const char *s) {\n'
        '    return !strcmp(s, "https://fuss-cam.us") || !strcmp(s, "https://fuss-cam.us/");\n'
        '}\n\n'
        'static int valid_fuss_label(const char *s) {\n'
        '    size_t n = strlen(s);\n'
        '    if (n > 48) return 0;\n'
        '    return strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ._:#()-") == n;\n'
        '}\n\n'
        'static void fusscam_status_json(struct buf *b) {\n'
        '    char *argv[] = { (char *)fusslink_bin_path(), "status", NULL };\n'
        '    char out[2048];\n'
        '    int rc = ota_run_capture(argv, out, sizeof out);\n'
        '    if (rc == 0 && out[0] == \'{\') { bprintf(b, "%s", out); return; }\n'
        '    bprintf(b, "{\\"ok\\":true,\\"available\\":false,\\"enabled\\":false,\\"registered\\":false,\\"connected\\":false,"\n'
        '               "\\"streaming\\":false,\\"state\\":\\"unavailable\\",\\"server\\":\\"https://fuss-cam.us\\",\\"cam_id\\":\\"\\","\n'
        '               "\\"label\\":\\"\\",\\"stream\\":\\"sd\\",\\"pair_code\\":\\"\\",\\"claim_url\\":\\"\\",\\"pair_expires_at\\":0,"\n'
        '               "\\"active_viewers\\":0,\\"frames_sent\\":0,\\"bytes_sent\\":0,\\"last_error\\":\\"\\"}");\n'
        '}\n',
        '/* Local-only build: fuss-server-plugin / cctv-fusslink removed */\n',
        "strip fusslink helpers",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/fusscam")) {\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); free(out.p); return; }\n'
        '        if (!cfg_pass[0]) { json_err(fd, 403, "set a camera password before using Fuss-Cam Cloud Proxy"); free(out.p); return; }\n'
        '        fusscam_status_json(&out);\n',
        '',
        "strip GET /api/fusscam",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/fusscam")) {\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); return; }\n'
        '        if (!cfg_pass[0]) { json_err(fd, 403, "set a camera password before using Fuss-Cam Cloud Proxy"); return; }\n'
        '        char act[16] = "", en[8] = "", stm[8] = "", srv[192] = "", lbl[64] = "";\n'
        '        int has_act = form_get(body, "action", act, sizeof act) == 1 && act[0];\n'
        '        int has_en  = form_get(body, "enabled", en, sizeof en) == 1 && en[0];\n'
        '        int has_stm = form_get(body, "stream", stm, sizeof stm) == 1 && stm[0];\n'
        '        int has_srv = form_get(body, "server", srv, sizeof srv) == 1 && srv[0];\n'
        '        int has_lbl = form_get(body, "label", lbl, sizeof lbl) == 1;\n'
        '        if (!has_act) snprintf(act, sizeof act, "save");\n'
        '        if (strcmp(act, "pair") && strcmp(act, "unpair") && strcmp(act, "save")) {\n'
        '            json_err(fd, 400, "action: pair, unpair, or save");\n'
        '            return;\n'
        '        }\n'
        '        if (has_en && strcmp(en, "0") && strcmp(en, "1")) { json_err(fd, 400, "enabled: 0 or 1"); return; }\n'
        '        if (has_stm && strcmp(stm, "sd") && strcmp(stm, "hd")) { json_err(fd, 400, "stream: sd or hd"); return; }\n'
        '        if (has_srv && !valid_fuss_url(srv)) { json_err(fd, 400, "server: must be https://fuss-cam.us"); return; }\n'
        '        if (has_lbl && !valid_fuss_label(lbl)) { json_err(fd, 400, "label: safe ASCII up to 48 chars"); return; }\n'
        '        char *argv[12];\n'
        '        int ai = 0;\n'
        '        argv[ai++] = (char *)fusslink_bin_path();\n'
        '        if (!strcmp(act, "pair")) {\n'
        '            argv[ai++] = "pair";\n'
        '            if (has_srv) { argv[ai++] = "--server"; argv[ai++] = srv; }\n'
        '            if (has_lbl && lbl[0]) { argv[ai++] = "--label"; argv[ai++] = lbl; }\n'
        '        } else if (!strcmp(act, "unpair")) {\n'
        '            argv[ai++] = "unpair";\n'
        '        } else {\n'
        '            argv[ai++] = "set";\n'
        '            if (has_en)  { argv[ai++] = "--enabled"; argv[ai++] = en; }\n'
        '            if (has_stm) { argv[ai++] = "--stream";  argv[ai++] = stm; }\n'
        '            if (has_srv) { argv[ai++] = "--server";  argv[ai++] = srv; }\n'
        '            if (has_lbl) { argv[ai++] = "--label";   argv[ai++] = lbl; }\n'
        '        }\n'
        '        argv[ai] = NULL;\n'
        '        char fout[2048];\n'
        '        int rc = ota_run_capture(argv, fout, sizeof fout);\n'
        '        if (wdt_fd >= 0) ioctl(wdt_fd, WDIOC_KEEPALIVE, 0);\n'
        '        if (rc == 0 && fout[0] == \'{\') {\n'
        '            if (has_en) net_request("reload", 1500);\n'
        '            bprintf(&out, "%s", fout);\n'
        '        } else if (fout[0] == \'{\') {\n'
        '            bprintf(&out, "%s", fout);\n'
        '            json_reply(fd, 400, &out);\n'
        '            free(out.p);\n'
        '            return;\n'
        '        } else {\n'
        '            size_t fl = strlen(fout);\n'
        '            while (fl && (fout[fl - 1] == \'\\n\' || fout[fl - 1] == \'\\r\')) fout[--fl] = 0;\n'
        '            json_err(fd, 400, fl ? fout : "cctv-fusslink not installed or failed");\n'
        '            return;\n'
        '        }\n',
        '',
        "strip POST /api/fusscam",
    )

    # 3b. Harden persist_sync() to invoke /usr/sbin/ax513-persist-save (commits RAM tmpfs -> RO JFFS2 /mnt/flash)
    s = replace_once(
        s,
        'static void persist_sync(void) {\n'
        '    int fd = open("/mnt/persist", O_RDONLY | O_DIRECTORY);\n'
        '    if (fd >= 0) { syncfs(fd); close(fd); }\n'
        '}',
        'static void persist_sync(void) {\n'
        '    int fd = open("/mnt/persist", O_RDONLY | O_DIRECTORY | O_CLOEXEC);\n'
        '    if (fd >= 0) { syncfs(fd); close(fd); }\n'
        '    if (access("/usr/sbin/ax513-persist-save", X_OK) == 0) {\n'
        '        pid_t p = fork();\n'
        '        if (p == 0) {\n'
        '            int dn = open("/dev/null", O_RDWR);\n'
        '            if (dn >= 0) { dup2(dn, 0); dup2(dn, 1); dup2(dn, 2); if (dn > 2) close(dn); }\n'
        '            execl("/usr/sbin/ax513-persist-save", "ax513-persist-save", (char *)NULL);\n'
        '            _exit(127);\n'
        '        } else if (p > 0) {\n'
        '            int st = 0;\n'
        '            while (waitpid(p, &st, 0) < 0 && errno == EINTR) {}\n'
        '        }\n'
        '    }\n'
        '}',
        "persist_sync ax513-persist-save",
    )

    # 3c. Harden conf_persist() to ALWAYS enforce mode 0600 + O_NOFOLLOW (never leak admin_pass as 0644)
    s = replace_once(
        s,
        '    FILE *f = fopen(CONF_PATH ".new", "w");\n'
        '    if (f) {\n'
        '        if (nb.n) fwrite(nb.p, 1, nb.n, f);\n'
        '        fflush(f);\n'
        '        fsync(fileno(f));\n'
        '        fclose(f);\n'
        '        if (rename(CONF_PATH ".new", CONF_PATH) != 0) logmsg("could not save %s: %s", key, strerror(errno));\n'
        '    } else {\n'
        '        logmsg("could not save %s: %s", key, strerror(errno));\n'
        '    }',
        '    unlink(CONF_PATH ".new");\n'
        '    int wfd = open(CONF_PATH ".new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);\n'
        '    if (wfd >= 0) {\n'
        '        size_t off = 0;\n'
        '        int wok = 1;\n'
        '        while (off < nb.n) {\n'
        '            ssize_t w = write(wfd, nb.p + off, nb.n - off);\n'
        '            if (w <= 0) { if (w < 0 && errno == EINTR) continue; wok = 0; break; }\n'
        '            off += (size_t)w;\n'
        '        }\n'
        '        if (fchmod(wfd, 0600) != 0) wok = 0;\n'
        '        if (wok && fsync(wfd) == 0 && close(wfd) == 0) {\n'
        '            if (rename(CONF_PATH ".new", CONF_PATH) != 0) { unlink(CONF_PATH ".new"); logmsg("could not save %s: %s", key, strerror(errno)); }\n'
        '        } else {\n'
        '            close(wfd); unlink(CONF_PATH ".new"); logmsg("could not save %s: write failed", key);\n'
        '        }\n'
        '    } else {\n'
        '        logmsg("could not save %s: %s", key, strerror(errno));\n'
        '    }',
        "conf_persist 0600 O_NOFOLLOW",
    )

    # 3d. Fix -Werror=unused-function on Swann app_str_set/app_str_get & remove dead killall swann_2505ac calls
    s = replace_once(s, 'static int app_str_set(', 'static __attribute__((unused)) int app_str_set(', "unused app_str_set")
    s = replace_once(s, 'static void app_str_get(', 'static __attribute__((unused)) void app_str_get(', "unused app_str_get")
    s = replace_once(
        s,
        '    logmsg("timezone %s - restarting the vendor app", val);\n'
        '    if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }',
        '    logmsg("AX513CE timezone -> %s (updating /dev/osd clock)", val);\n'
        '    { FILE *af = fopen(getenv("AX513_AID_PID") ? getenv("AX513_AID_PID") : "/run/ax513/aid.pid", "r");\n'
        '      long apid = 0; if (af) { if (fscanf(af, "%ld", &apid) == 1 && apid > 1) (void)kill((pid_t)apid, SIGHUP); fclose(af); } }',
        "set_tz sighup aid",
    )
    s = replace_once(
        s,
        '    logmsg("%s %s - restarting the vendor app", what, on ? "on" : "off");\n'
        '    if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }',
        '    logmsg("AX513CE feature %s -> %s", what, on ? "on" : "off");',
        "set_feature no swann killall",
    )
    s = replace_once(
        s,
        '        if (system("killall swann_2505ac 2>/dev/null") != 0) {}',
        '        { FILE *af = fopen(getenv("AX513_AID_PID") ? getenv("AX513_AID_PID") : "/run/ax513/aid.pid", "r");\n'
        '          long apid = 0; if (af) { if (fscanf(af, "%ld", &apid) == 1 && apid > 1) (void)kill((pid_t)apid, SIGHUP); fclose(af); } }',
        "adopt tz sighup aid",
    )

    # 4. Inject AX513CE Doorbell API helpers right before JSON section (available to config/apply/export/import/api)
    s = replace_once(
        s,
        '/* ------------------------------------------------------------------ JSON */',
        AX513_DOORBELL_C + '\n/* ------------------------------------------------------------------ JSON */',
        "inject doorbell helpers",
    )

    # 5. Wire GET /api/doorbell, GET /api/doorbell/events and POST /api/doorbell
    s = replace_once(
        s,
        '    if (!strcmp(path, "/api/status")) status_json(&out, ip);',
        '    if (!strcmp(path, "/api/status")) status_json(&out, ip);\n'
        '    else if (!strcmp(path, "/api/doorbell")) ax513_doorbell_json(&out);\n'
        '    else if (!strcmp(path, "/api/doorbell/events")) ax513_doorbell_events_json(&out);',
        "GET /api/doorbell and /api/doorbell/events",
    )
    s = replace_once(
        s,
        '    if (!strcmp(path, "/api/config")) {',
        '    if (!strcmp(path, "/api/doorbell")) {\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); return; }\n'
        '        ax513_doorbell_post(fd, body, &out);\n'
        '        if (!out.n) return;\n'
        '    } else if (!strcmp(path, "/api/config")) {',
        "POST /api/doorbell",
    )

    # 6. AX513CE clean capture daemon awareness, Watchdog supervision, GPIO safety, & passwordless LAN PTT
    s = replace_once(
        s,
        '    if (on && cfg_pass[0]) media_token(b, \'t\');',
        '    if (on) media_token(b, \'t\');',
        "media_token talk without password",
    )
    s = replace_once(
        s,
        'static char wdt_state[96] = "not set up";              /* shown in /api/debug; set by wdt_init/wdt_service */',
        'static char wdt_state[96] = "not set up";              /* shown in /api/debug; set by wdt_init/wdt_service */\n'
        'static void ax513_refresh_wdt_state(void) {\n'
        '    char cap[1024] = "";\n'
        '    const char *cp = getenv("AX513_CAPTURE_STATUS");\n'
        '    if (!cp || !cp[0]) cp = "/run/ax513/capture_status.json";\n'
        '    if (read_file(cp, cap, sizeof cap) > 0) {\n'
        '        const char *ap = strstr(cap, "\\"watchdog_armed\\":");\n'
        '        if (ap && atoi(ap + 17) != 0) {\n'
        '            int tmo = 60;\n'
        '            unsigned long feeds = 0;\n'
        '            const char *tp = strstr(cap, "\\"watchdog_timeout_s\\":");\n'
        '            const char *fp = strstr(cap, "\\"watchdog_feeds\\":");\n'
        '            if (tp) tmo = atoi(tp + 21);\n'
        '            if (tmo <= 0) tmo = 60;\n'
        '            if (fp) feeds = strtoul(fp + 17, NULL, 10);\n'
        '            snprintf(wdt_state, sizeof wdt_state,\n'
        '                     "armed, %d s timeout, fed every 2 s (ax513-capture, %lu feeds)", tmo, feeds);\n'
        '            return;\n'
        '        }\n'
        '    }\n'
        '    if (access("/dev/watchdog", F_OK) == 0 && proc_running("ax513-capture")) {\n'
        '        snprintf(wdt_state, sizeof wdt_state, "armed, 60 s timeout, fed every 2 s (ax513-capture)");\n'
        '    } else if (access("/dev/watchdog", F_OK) == 0) {\n'
        '        snprintf(wdt_state, sizeof wdt_state, "not armed (waiting for ax513-capture)");\n'
        '    } else {\n'
        '        snprintf(wdt_state, sizeof wdt_state, "not available (no /dev/watchdog)");\n'
        '    }\n'
        '}',
        "ax513_refresh_wdt_state",
    )
    s = replace_once(
        s,
        '    if (wifi_sig_ok) {\n'
        '        snprintf(rssi, sizeof rssi, "%d", wifi_rssi);\n'
        '        if (wifi_speed) snprintf(speed, sizeof speed, "%d", wifi_speed);\n'
        '    }',
        '    if (wifi_sig_ok) {\n'
        '        snprintf(rssi, sizeof rssi, "%d", wifi_rssi);\n'
        '        if (wifi_speed) snprintf(speed, sizeof speed, "%d", wifi_speed);\n'
        '    } else {\n'
        '        char wjs[1536] = "";\n'
        '        const char *wp = getenv("AX513_WIFI_STATUS");\n'
        '        if (!wp || !wp[0]) wp = "/run/ax513/wifi_status.json";\n'
        '        if (read_file(wp, wjs, sizeof wjs) > 0) {\n'
        '            const char *rp = strstr(wjs, "\\"rssi\\":");\n'
        '            if (rp) {\n'
        '                int rv = atoi(rp + 7);\n'
        '                if (rv > -127 && rv < 0) snprintf(rssi, sizeof rssi, "%d", rv);\n'
        '            }\n'
        '        }\n'
        '    }',
        "debug_json xr806 rssi",
    )
    s = replace_once(
        s,
        '    bprintf(b, ",\\"watchdog\\":");\n'
        '    json_str(b, wdt_state);',
        '    ax513_refresh_wdt_state();\n'
        '    bprintf(b, ",\\"watchdog\\":");\n'
        '    json_str(b, wdt_state);',
        "debug_json refresh watchdog",
    )
    s = replace_once(
        s,
        'static void ui_init(void) {\n'
        '    if (gpio_init("/sys/class/gpio") != 0) {',
        'static void ui_init(void) {\n'
        '    if (!getenv("AX513_ENABLE_SWANN_GPIO")) {\n'
        '        logmsg("AX513CE: button/LEDs handled by XR806 MCU (skipping Swann GPIO16/19/21)");\n'
        '        return;\n'
        '    }\n'
        '    if (gpio_init("/sys/class/gpio") != 0) {',
        "ui_init skip swann gpio",
    )
    s = replace_once(
        s,
        'static void wdt_init(void) {\n'
        '    char cmdline[1024] = "";',
        'static void wdt_init(void) {\n'
        '    if (!getenv("AX513_ENABLE_SWANN_WDT")) {\n'
        '        ax513_refresh_wdt_state();\n'
        '        logmsg("AX513CE hardware watchdog: %s", wdt_state);\n'
        '        return;\n'
        '    }\n'
        '    char cmdline[1024] = "";',
        "wdt_init ax513",
    )
    s = replace_once(
        s,
        'static void wdt_service(ms_t now) {\n'
        '    if (wdt_fd < 0) return;',
        'static void wdt_service(ms_t now) {\n'
        '    if (wdt_fd < 0) {\n'
        '        if (now - wdt_last_kick >= 2000L) {\n'
        '            ax513_refresh_wdt_state();\n'
        '            wdt_last_kick = now;\n'
        '        }\n'
        '        return;\n'
        '    }',
        "wdt_service ax513",
    )
    s = replace_once(
        s,
        'access("/usr/bin/vf-capture", X_OK) == 0 ? "true" : "false",',
        '(access("/usr/bin/vf-capture", X_OK) == 0 || access("/usr/sbin/ax513-capture", X_OK) == 0) ? "true" : "false",',
        "adopt vf/ax513-capture",
    )
    assert 'proc_running("vf-capture") ? "true" : "false",' in s
    s = s.replace(
        'proc_running("vf-capture") ? "true" : "false",',
        '(proc_running("vf-capture") || proc_running("ax513-capture")) ? "true" : "false",',
    )
    assert 'proc_running("wpa_supplicant") ? "true" : "false",' in s
    s = s.replace(
        'proc_running("wpa_supplicant") ? "true" : "false",',
        '(proc_running("wpa_supplicant") || proc_running("ax513-wifid")) ? "true" : "false",',
    )
    assert 'proc_running("udhcpc") ? "true" : "false"' in s
    s = s.replace(
        'proc_running("udhcpc") ? "true" : "false"',
        '(proc_running("udhcpc") || proc_running("ax513-wifid")) ? "true" : "false"',
    )

    # 7. Read XR806 wifi.conf in wifi_ssid() and persist + SIGHUP ax513-wifid on POST /api/wifi
    s = replace_once(
        s,
        'static void wifi_ssid(char *out, size_t n) {\n    char w[2048];\n    out[0] = 0;\n    if (read_file(WPA_PATH, w, sizeof w) <= 0) return;',
        'static void wifi_ssid(char *out, size_t n) {\n'
        '    char w[2048];\n    out[0] = 0;\n'
        '    const char *wc = getenv("AX513_WIFI_CONF");\n'
        '    if (read_file((wc && wc[0]) ? wc : PERSIST "/wifi.conf", w, sizeof w) > 0) {\n'
        '        char *sp = strstr(w, "ssid=");\n'
        '        if (sp && (sp == w || sp[-1] == \'\\n\')) {\n'
        '            sp += 5;\n'
        '            snprintf(out, n, "%.*s", (int)strcspn(sp, "\\r\\n"), sp);\n'
        '            if (out[0]) return;\n'
        '        }\n'
        '    }\n'
        '    if (read_file(WPA_PATH, w, sizeof w) <= 0) return;',
        "wifi_ssid xr806",
    )
    s = replace_once(
        s,
        '        if (write_wpa_try(ssid, pass, err, sizeof err) != 0) { json_err(fd, 400, err); return; }\n'
        '        net_request("try", 1500);',
        '        if (!ssid[0] || strlen(ssid) > 32 || (pass[0] && (strlen(pass) < 8 || strlen(pass) > 63)) ||\n'
        '            strpbrk(ssid, "\\r\\n") || strpbrk(pass, "\\r\\n")) {\n'
        '            json_err(fd, 400, "invalid SSID or Wi-Fi password"); return;\n'
        '        }\n'
        '        const char *wcp = ax513_wifi_conf_path();\n'
        '        char wtmp[280], wbuf[160];\n'
        '        snprintf(wtmp, sizeof wtmp, "%s.tmp", wcp);\n'
        '        int wn = snprintf(wbuf, sizeof wbuf, "ssid=%s\\npassword=%s\\n", ssid, pass);\n'
        '        int wfd = open(wtmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);\n'
        '        if (wfd < 0 || wn <= 0 || write(wfd, wbuf, (size_t)wn) != wn) {\n'
        '            if (wfd >= 0) close(wfd);\n'
        '            unlink(wtmp);\n'
        '            json_err(fd, 500, "cannot save wifi.conf"); return;\n'
        '        }\n'
        '        (void)fsync(wfd); close(wfd);\n'
        '        if (rename(wtmp, wcp) != 0) { unlink(wtmp); json_err(fd, 500, "rename wifi.conf failed"); return; }\n'
        '        ax513_sighup_pidfile(ax513_pid_path("AX513_WIFID_PID", "/run/ax513/wifid.pid"));\n'
        '        persist_sync();\n'
        '        (void)write_wpa_try(ssid, pass, err, sizeof err);\n'
        '        net_request("try", 1500);',
        "POST /api/wifi xr806",
    )

    # 7a. Security & hardware wiring: sync Camera Status Light (#led) to XR806 front LED, reject dead Swann Static IP,
    #     disable hazardous Swann OTA/RawISP/SSH/PTZ APIs, fix platform/capabilities, real AX513CE Debug logs, and safe doorbell backup/restore
    s = replace_once(
        s,
        '    bprintf(b, ",\\"tracking\\":%d,\\"highlight\\":%d,\\"pan_invert\\":%d,\\"tilt_invert\\":%d,\\"led\\":%d,"\n'
        '               "\\"internet\\":%d,\\"admin_user\\":", app_opt_get("Motion Tracking"), app_opt_get("Highlight Detection"),\n'
        '            cfg_pan_invert, cfg_tilt_invert, cfg_led, atoi(inet) != 0);',
        '    struct ax513_db_cfg dbc_led;\n'
        '    ax513_load_db_cfg(&dbc_led);\n'
        '    int eff_led = strcmp(dbc_led.front_led_mode, "off") != 0 ? 1 : 0;\n'
        '    bprintf(b, ",\\"tracking\\":%d,\\"highlight\\":%d,\\"pan_invert\\":%d,\\"tilt_invert\\":%d,\\"led\\":%d,"\n'
        '               "\\"internet\\":%d,\\"admin_user\\":", app_opt_get("Motion Tracking"), dbc_led.ai_boxes,\n'
        '            cfg_pan_invert, cfg_tilt_invert, eff_led, atoi(inet) != 0);',
        "config_json sync led and ai_boxes",
    )
    s = replace_once(
        s,
        '    if (form_get(f, "led", v, sizeof v) == 1) { cfg_led = atoi(v) != 0; conf_persist("led", cfg_led ? "1" : "0"); }',
        '    if (form_get(f, "led", v, sizeof v) == 1) {\n'
        '        cfg_led = atoi(v) != 0;\n'
        '        conf_persist("led", cfg_led ? "1" : "0");\n'
        '        struct ax513_db_cfg dbc;\n'
        '        ax513_load_db_cfg(&dbc);\n'
        '        snprintf(dbc.front_led_mode, sizeof dbc.front_led_mode, "%s", cfg_led ? "auto" : "off");\n'
        '        (void)ax513_save_db_cfg(&dbc);\n'
        '        char lcmd[64];\n'
        '        snprintf(lcmd, sizeof lcmd, "led %s %d %d", dbc.front_led_mode, dbc.front_led_red, dbc.front_led_blue);\n'
        '        ax513_send_dgram(ax513_wifid_sock_path(), lcmd);\n'
        '    }',
        "apply_settings wire led to XR806",
    )
    s = replace_once(
        s,
        '        if (!strcmp(mode, "static")) {\n'
        '            if (form_get(f, "ip", ip, sizeof ip) < 0',
        '        if (!strcmp(mode, "static")) {\n'
        '            if (!getenv("AX513_ENABLE_SWANN_STATIC_IP")) {\n'
        '                snprintf(err, en, "IP address is assigned via XR806 Wi-Fi DHCP; set a DHCP reservation on your router for a fixed IP");\n'
        '                return -1;\n'
        '            }\n'
        '            if (form_get(f, "ip", ip, sizeof ip) < 0',
        "reject dead static IP on XR806",
    )
    s = replace_once(
        s,
        '        if ((ar = apply_settings(body, err, sizeof err, &net)) != 0) {\n'
        '            json_err(fd, ar == -2 ? 500 : 400, err);\n'
        '            return;\n'
        '        }\n'
        '        if (net) net_request("reload", 1500);',
        '        if ((ar = apply_settings(body, err, sizeof err, &net)) != 0) {\n'
        '            json_err(fd, ar == -2 ? 500 : 400, err);\n'
        '            return;\n'
        '        }\n'
        '        persist_sync();\n'
        '        if (net) net_request("reload", 1500);',
        "POST /api/config persist_sync",
    )
    s = replace_once(
        s,
        '    if (vf_config_post(body, err, sizeof err) != 0) { json_err(fd, 400, err); return; }\n'
        '        bprintf(&out, "{\\"ok\\":true,\\"msg\\":\\"Saved vf settings\\"}");',
        '    if (vf_config_post(body, err, sizeof err) != 0) { json_err(fd, 400, err); return; }\n'
        '        persist_sync();\n'
        '        bprintf(&out, "{\\"ok\\":true,\\"msg\\":\\"Saved vf settings\\"}");',
        "POST /api/vf/config persist_sync",
    )
    # Fix platform identity & capabilities (no swann-se3kpt, ptz=false, ota=false, rawisp=false)
    s = replace_once(
        s,
        'bprintf(b, "{\\"model\\":\\"" MODEL "\\",\\"platform\\":\\"swann-se3kpt\\",\\"firmware\\":\\"" FIRMWARE "\\",\\"fw_version\\":");',
        'bprintf(b, "{\\"model\\":\\"" MODEL "\\",\\"platform\\":\\"ax513ce-doorbell\\",\\"firmware\\":\\"" FIRMWARE "\\",\\"fw_version\\":");',
        "adopt_info platform",
    )
    s = replace_once(
        s,
        '"\\"capabilities\\":{\\"ptz\\":true,\\"onvif\\":true,\\"audio_in\\":true,\\"audio_backchannel\\":true,"\n'
        '               "\\"events\\":true,\\"vf\\":%s,\\"mediad\\":%s,\\"https\\":%s,\\"ota\\":%s,\\"rawisp\\":%s}}",\n'
        '            cfg_pass[0] ? "true" : "false",\n'
        '            (access("/usr/bin/vf-capture", X_OK) == 0 || access("/usr/sbin/ax513-capture", X_OK) == 0) ? "true" : "false",\n'
        '            (access("/usr/sbin/cctv-mediad", X_OK) == 0 && med_on) ? "true" : "false",\n'
        '            access("/usr/sbin/cctv-tlsd", X_OK) == 0 ? "true" : "false",\n'
        '            access("/usr/sbin/cctv-ota", X_OK) == 0 ? "true" : "false",\n'
        '            access("/usr/libexec/cctv/cam-rawcap", X_OK) == 0 ? "true" : "false");',
        '"\\"capabilities\\":{\\"ptz\\":false,\\"onvif\\":true,\\"audio_in\\":true,\\"audio_backchannel\\":true,"\n'
        '               "\\"events\\":true,\\"vf\\":%s,\\"mediad\\":%s,\\"https\\":%s,\\"ota\\":false,\\"rawisp\\":false,"\n'
        '               "\\"doorbell\\":true,\\"npu_ai\\":true}}",\n'
        '            cfg_pass[0] ? "true" : "false",\n'
        '            (access("/usr/bin/vf-capture", X_OK) == 0 || access("/usr/sbin/ax513-capture", X_OK) == 0) ? "true" : "false",\n'
        '            (access("/usr/sbin/cctv-mediad", X_OK) == 0 && med_on) ? "true" : "false",\n'
        '            access("/usr/sbin/cctv-tlsd", X_OK) == 0 ? "true" : "false");',
        "adopt_info capabilities",
    )
    s = replace_once(
        s,
        '    bprintf(b, "{\\"ok\\":true,\\"ab_mode\\":false,\\"running_slot\\":\\"ram\\",\\"active_slot\\":\\"a\\",\\n"\n'
        '               "\\"inactive_slot\\":\\"\\",\\"try_slot\\":\\"\\",\\"try_left\\":0,\\"slot_bytes\\":3473408,"',
        '    bprintf(b, "{\\"ok\\":true,\\"ab_mode\\":false,\\"running_slot\\":\\"ram\\",\\"active_slot\\":\\"a\\",\\n"\n'
        '               "\\"inactive_slot\\":\\"\\",\\"try_slot\\":\\"\\",\\"try_left\\":0,\\"slot_bytes\\":3473408,"',
        "noop",
    ) if False else s
    s = replace_once(
        s,
        '"\\"platform\\":\\"swann-se3kpt\\",\\"ota_mode\\":\\"readonly\\",\\"max_ota_bytes\\":0,\\"fw_version\\":");',
        '"\\"platform\\":\\"ax513ce-doorbell\\",\\"ota_mode\\":\\"usb_sd_only\\",\\"max_ota_bytes\\":0,\\"fw_version\\":");',
        "ota_status platform",
    )
    # Hard-disable Swann OTA upload/switch/commit, Raw Open-ISP, Dropbear SSH, and Swann PTZ endpoints
    s = replace_once(
        s,
        'static void handle_ota_upload(int fd, const char *req_hdr, size_t hdr_len, size_t pre_body_len, size_t clen) {\n',
        'static void handle_ota_upload(int fd, const char *req_hdr, size_t hdr_len, size_t pre_body_len, size_t clen) {\n'
        '    if (!getenv("AX513_ENABLE_SWANN_OTA")) {\n'
        '        json_err(fd, 403, "Swann Wi-Fi OTA is disabled on AX513CE; flash via verified USB (ax513_usb.py) or microSD (S10sdflash)");\n'
        '        return;\n'
        '    }\n',
        "disable handle_ota_upload",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/ota/switch") || !strcmp(path, "/api/ota/commit")) {\n',
        '    } else if (!strcmp(path, "/api/ota/switch") || !strcmp(path, "/api/ota/commit")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_OTA")) {\n'
        '            json_err(fd, 403, "Swann A/B OTA is disabled on AX513CE; flash via verified USB (ax513_usb.py) or microSD (S10sdflash)");\n'
        '            return;\n'
        '        }\n',
        "disable ota switch/commit",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/rawisp")) {\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); free(out.p); return; }',
        '    } else if (!strcmp(path, "/api/rawisp")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_RAWISP")) {\n'
        '            json_err(fd, 403, "Raw Open-ISP is for Swann T31/MIS4001 only and is disabled on AX513CE");\n'
        '            free(out.p); return;\n'
        '        }\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); free(out.p); return; }',
        "disable GET /api/rawisp",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/rawisp")) {\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); return; }',
        '    } else if (!strcmp(path, "/api/rawisp")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_RAWISP")) {\n'
        '            json_err(fd, 403, "Raw Open-ISP is for Swann T31/MIS4001 only and is disabled on AX513CE");\n'
        '            return;\n'
        '        }\n'
        '        if (in_setup()) { json_err(fd, 403, "not available in setup mode"); return; }',
        "disable POST /api/rawisp",
    )
    s = replace_once(
        s,
        'static void ssh_post(int fd, const char *body) {\n',
        'static void ssh_post(int fd, const char *body) {\n'
        '    if (!getenv("AX513_ENABLE_SWANN_SSH")) {\n'
        '        json_err(fd, 403, "Dropbear SSH is not installed on AX513CE; use verified USB recovery (ax513_usb.py)");\n'
        '        return;\n'
        '    }\n',
        "disable POST /api/ssh",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/ptz")) {\n',
        '    } else if (!strcmp(path, "/api/ptz")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_PTZ")) {\n'
        '            json_err(fd, 403, "PTZ stepper motors are not present on fixed-lens AX513CE doorbell");\n'
        '            return;\n'
        '        }\n',
        "disable POST /api/ptz",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/ptz/presets")) {\n'
        '        char act[16] = "", tok[16] = "";\n',
        '    } else if (!strcmp(path, "/api/ptz/presets")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_PTZ")) {\n'
        '            json_err(fd, 403, "PTZ presets are not present on fixed-lens AX513CE doorbell");\n'
        '            return;\n'
        '        }\n'
        '        char act[16] = "", tok[16] = "";\n',
        "disable POST /api/ptz/presets",
    )
    s = replace_once(
        s,
        '    } else if (!strcmp(path, "/api/ptz/calibrate")) {\n',
        '    } else if (!strcmp(path, "/api/ptz/calibrate")) {\n'
        '        if (!getenv("AX513_ENABLE_SWANN_PTZ")) {\n'
        '            json_err(fd, 403, "PTZ calibration is not present on fixed-lens AX513CE doorbell");\n'
        '            return;\n'
        '        }\n',
        "disable POST /api/ptz/calibrate",
    )
    s = replace_once(
        s,
        '    else if (!strcmp(path, "/api/wifi/scan")) {\n'
        '        ms_t now = now_ms();\n'
        '        if (!in_setup() && (!scan_at || now - scan_at > 15000) && !scan_started) scan_start(now);\n'
        '        bprintf(&out, "{\\"scanning\\":%s,\\"age_s\\":%ld,\\"aps\\":", scan_started ? "true" : "false",\n'
        '                scan_at ? (long)((now - scan_at) / 1000) : -1L);\n'
        '        aps_json(&out);\n'
        '        bprintf(&out, "}");',
        '    else if (!strcmp(path, "/api/wifi/scan")) {\n'
        '        bprintf(&out, "{\\"scanning\\":false,\\"age_s\\":0,\\"aps\\":[],\\"note\\":\\"XR806 SPI Wi-Fi bridge does not expose Linux AP scanning; type your 2.4 GHz SSID below or scan a WIFI: QR code\\"}");',
        "honest GET /api/wifi/scan",
    )
    # Real AX513CE log paths in debug_json (secret-free)
    s = replace_once(
        s,
        '    bprintf(b, ",\\"ssh_log\\":");\n'
        '    tail_json_f(b, SSH_LOG, 15, 0);                     /* dropbear logs no secrets (no passwords exist) */\n'
        '    bprintf(b, ",\\"onvifd_log\\":");\n'
        '    tail_json(b, "/var/log/onvifd/current", 25);\n'
        '    bprintf(b, ",\\"app_log\\":");\n'
        '    tail_json(b, APP_LOG, 40);',
        '    bprintf(b, ",\\"ssh_log\\":");\n'
        '    tail_json_f(b, "/var/log/wifid.log", 25, 0);        /* XR806 Wi-Fi/MCU log (never logs passwords) */\n'
        '    bprintf(b, ",\\"onvifd_log\\":");\n'
        '    tail_json(b, "/var/log/onvifd.log", 25);\n'
        '    bprintf(b, ",\\"app_log\\":");\n'
        '    tail_json(b, "/var/log/capture.log", 40);',
        "debug_json real ax513 logs",
    )
    # Export / Import safe non-secret [doorbell.conf] section + O_NOFOLLOW 0600 on restored camera.conf
    s = replace_once(
        s,
        '    snprintf(extra, sizeof extra, "Content-Disposition: attachment; filename=\\"%s-settings.txt\\"\\r\\n", cam_name());',
        '    {\n'
        '        struct ax513_db_cfg dc;\n'
        '        ax513_load_db_cfg(&dc);\n'
        '        bprintf(&b, "\\n[doorbell.conf]\\n# webhook_token, webhook_secret, and ca_file are omitted from backups\\n"\n'
        '                    "webhook_url=%s\\nwebhook_format=%s\\nattach_jpeg=%d\\nrf433_enabled=%d\\nrf433_sn=%s\\n"\n'
        '                    "speaker_chime=%d\\nring_cooldown_s=%d\\npir_cooldown_s=%d\\nble_cooldown_s=%d\\n"\n'
        '                    "always_on=%d\\nnight_vision_mode=%s\\nir_cut=%d\\nir_led=%d\\ninsecure_tls=%d\\n"\n'
        '                    "ai_enabled=%d\\nai_boxes=%d\\nai_threshold=%d\\nai_fps=%d\\nai_cooldown_s=%d\\n"\n'
        '                    "pir_enabled=%d\\npir_sensitivity=%d\\nble_scan_enable=%d\\n"\n'
        '                    "front_led_mode=%s\\nfront_led_red=%d\\nfront_led_blue=%d\\nmic_gain=%d\\nspeak_ip_on_connect=%d\\n"\n'
        '                    "webhook_ring=%d\\nwebhook_pir=%d\\nwebhook_ai=%d\\nwebhook_ble=%d\\n",\n'
        '                dc.url, dc.fmt, dc.attach_jpeg, dc.rf433_en, dc.rf_sn,\n'
        '                dc.spk_chime, dc.ring_cd, dc.pir_cd, dc.ble_cd,\n'
        '                dc.always_on, dc.nv_mode, dc.ir_cut, dc.ir_led, dc.insecure,\n'
        '                dc.ai_enabled, dc.ai_boxes, dc.ai_thr, dc.ai_fps, dc.ai_cd,\n'
        '                dc.pir_enabled, dc.pir_sensitivity, dc.ble_scan_enable,\n'
        '                dc.front_led_mode, dc.front_led_red, dc.front_led_blue, dc.mic_gain, dc.speak_ip_on_connect,\n'
        '                dc.webhook_ring, dc.webhook_pir, dc.webhook_ai, dc.webhook_ble);\n'
        '    }\n'
        '    snprintf(extra, sizeof extra, "Content-Disposition: attachment; filename=\\"%s-settings.txt\\"\\r\\n", cam_name());',
        "export_reply doorbell.conf",
    )
    s = replace_once(
        s,
        '    int section = 0, n = 0, nkv = 0, nkeys = 0, have_keys = 0, keyline = 0, ssh_val = -1, has_pass = 0;',
        '    int section = 0, n = 0, nkv = 0, nkeys = 0, have_keys = 0, keyline = 0, ssh_val = -1, has_pass = 0, have_db = 0;\n'
        '    struct ax513_db_cfg dbc;\n'
        '    ax513_load_db_cfg(&dbc);',
        "import_settings dbc init",
    )
    s = replace_once(
        s,
        '        if (!strcmp(s, "[ssh/authorized_keys]")) { section = 3; have_keys = 1; continue; }',
        '        if (!strcmp(s, "[ssh/authorized_keys]")) { section = 3; have_keys = 1; continue; }\n'
        '        if (!strcmp(s, "[doorbell.conf]")) { section = 4; continue; }\n'
        '        if (section == 4 && s[0] && s[0] != \'#\') {\n'
        '            char *eq = strchr(s, \'=\');\n'
        '            if (!eq) continue;\n'
        '            *eq = 0;\n'
        '            const char *val = eq + 1;\n'
        '            if (!printable_ascii(val, 0) && strcmp(s, "webhook_url") != 0) continue;\n'
        '            if (!strcmp(s, "webhook_url") && valid_webhook_url(val)) { snprintf(dbc.url, sizeof dbc.url, "%s", val); have_db = 1; }\n'
        '            else if (!strcmp(s, "webhook_format") && (!strcmp(val, "json") || !strcmp(val, "ntfy"))) { snprintf(dbc.fmt, sizeof dbc.fmt, "%s", val); have_db = 1; }\n'
        '            else if (!strcmp(s, "attach_jpeg")) { dbc.attach_jpeg = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "rf433_enabled")) { dbc.rf433_en = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "rf433_sn") && val[0] && strlen(val) < sizeof dbc.rf_sn && strspn(val, "0123456789abcdefABCDEFxX") == strlen(val)) { snprintf(dbc.rf_sn, sizeof dbc.rf_sn, "%s", val); have_db = 1; }\n'
        '            else if (!strcmp(s, "speaker_chime")) { dbc.spk_chime = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "ring_cooldown_s")) { int x = atoi(val); dbc.ring_cd = x < 1 ? 1 : x > 300 ? 300 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "pir_cooldown_s")) { int x = atoi(val); dbc.pir_cd = x < 1 ? 1 : x > 600 ? 600 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "ble_cooldown_s")) { int x = atoi(val); dbc.ble_cd = x < 1 ? 1 : x > 600 ? 600 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "always_on")) { dbc.always_on = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "night_vision_mode") && (!strcmp(val, "auto") || !strcmp(val, "manual"))) { snprintf(dbc.nv_mode, sizeof dbc.nv_mode, "%s", val); have_db = 1; }\n'
        '            else if (!strcmp(s, "ir_cut")) { dbc.ir_cut = atoi(val) ? 1 : 0; dbc.night_mode = (!dbc.ir_cut && dbc.ir_led) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "ir_led")) { dbc.ir_led = atoi(val) ? 1 : 0; dbc.night_mode = (!dbc.ir_cut && dbc.ir_led) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "insecure_tls")) { dbc.insecure = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "ai_enabled")) { dbc.ai_enabled = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "ai_boxes")) { dbc.ai_boxes = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "ai_threshold")) { int x = atoi(val); dbc.ai_thr = x < 20 ? 20 : x > 95 ? 95 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "ai_fps")) { int x = atoi(val); dbc.ai_fps = x < 1 ? 1 : x > 5 ? 5 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "ai_cooldown_s")) { int x = atoi(val); dbc.ai_cd = x < 1 ? 1 : x > 300 ? 300 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "pir_enabled")) { dbc.pir_enabled = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "pir_sensitivity")) { int x = atoi(val); dbc.pir_sensitivity = x < 1 ? 1 : x > 3 ? 3 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "ble_scan_enable")) { dbc.ble_scan_enable = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "front_led_mode") && ax513_front_led_valid(val)) { snprintf(dbc.front_led_mode, sizeof dbc.front_led_mode, "%s", val); have_db = 1; }\n'
        '            else if (!strcmp(s, "front_led_red")) { int x = atoi(val); dbc.front_led_red = x < 0 ? 0 : x > 3 ? 3 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "front_led_blue")) { int x = atoi(val); dbc.front_led_blue = x < 0 ? 0 : x > 3 ? 3 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "mic_gain")) { int x = atoi(val); dbc.mic_gain = x < 0 ? 0 : x > 100 ? 100 : x; have_db = 1; }\n'
        '            else if (!strcmp(s, "speak_ip_on_connect")) { dbc.speak_ip_on_connect = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "webhook_ring")) { dbc.webhook_ring = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "webhook_pir")) { dbc.webhook_pir = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "webhook_ai")) { dbc.webhook_ai = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            else if (!strcmp(s, "webhook_ble")) { dbc.webhook_ble = atoi(val) ? 1 : 0; have_db = 1; }\n'
        '            continue;\n'
        '        }',
        "import_settings doorbell.conf parse",
    )
    s = replace_once(
        s,
        '    FILE *f = fopen(CONF_PATH ".new", "w");\n'
        '    if (!f) { snprintf(err, en, "cannot write settings"); free(conf.p); return -1; }\n'
        '    if (conf.n) fwrite(conf.p, 1, conf.n, f);\n'
        '    fflush(f);\n'
        '    fsync(fileno(f));\n'
        '    fclose(f);\n'
        '    chmod(CONF_PATH ".new", 0600);\n'
        '    rename(CONF_PATH ".new", CONF_PATH);\n'
        '    free(conf.p);\n'
        '    persist_sync();',
        '    unlink(CONF_PATH ".new");\n'
        '    int cfd = open(CONF_PATH ".new", O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);\n'
        '    if (cfd < 0) { snprintf(err, en, "cannot write settings"); free(conf.p); return -1; }\n'
        '    size_t coff = 0;\n'
        '    while (coff < conf.n) {\n'
        '        ssize_t w = write(cfd, conf.p + coff, conf.n - coff);\n'
        '        if (w <= 0) { if (w < 0 && errno == EINTR) continue; close(cfd); unlink(CONF_PATH ".new"); free(conf.p); snprintf(err, en, "write settings failed"); return -1; }\n'
        '        coff += (size_t)w;\n'
        '    }\n'
        '    (void)fchmod(cfd, 0600);\n'
        '    (void)fsync(cfd);\n'
        '    close(cfd);\n'
        '    rename(CONF_PATH ".new", CONF_PATH);\n'
        '    free(conf.p);\n'
        '    if (have_db) (void)ax513_save_db_cfg(&dbc);\n'
        '    persist_sync();',
        "import_settings 0600 + save doorbell.conf",
    )

    # 7b. Fix Video watermark/label read/save (read from camera.conf + cfg_label instead of Swann userconfig.json) + sync VF OSD
    s = replace_once(
        s,
        'static char cfg_name[33];                               /* "" = default cctv-<mac4> */',
        'static char cfg_name[33];                               /* "" = default cctv-<mac4> */\n'
        'static char cfg_label[33];                              /* AX513CE video watermark / OSD label */',
        "cfg_label decl",
    )
    s = replace_once(
        s,
        '    if (conf_get_str("name", s, sizeof s) && valid_name(s)) snprintf(cfg_name, sizeof cfg_name, "%s", s);',
        '    if (conf_get_str("name", s, sizeof s) && valid_name(s)) snprintf(cfg_name, sizeof cfg_name, "%s", s);\n'
        '    if (conf_get_str("label", s, sizeof s)) snprintf(cfg_label, sizeof cfg_label, "%.32s", s);',
        "cfg_label load",
    )
    s = replace_once(
        s,
        '    char label[64];\n'
        '    app_str_get("Name", label, sizeof label);',
        '    char label[64] = "";\n'
        '    if (!conf_get_str("label", label, sizeof label) || !label[0])\n'
        '        snprintf(label, sizeof label, "%s", cfg_label);',
        "GET /api/config label from camera.conf",
    )
    s = replace_once(
        s,
        '        char cur[64];\n'
        '        app_str_get("Name", cur, sizeof cur);\n'
        '        const char *want = ln ? v : "SWIFI SE3KPT";                  /* empty = the vendor default */\n'
        '        conf_persist("label", ln ? v : NULL);\n'
        '        if (strcmp(cur, want) && app_str_set("Name", want)) {\n'
        '            logmsg("video label \\"%s\\" - restarting the vendor app", want);\n'
        '            if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }\n'
        '        }',
        '        snprintf(cfg_label, sizeof cfg_label, "%.32s", ln ? v : "");\n'
        '        conf_persist("label", ln ? v : NULL);\n'
        '        logmsg("AX513CE video watermark label -> \\"%s\\"", ln ? v : "(none)");\n'
        '        { FILE *af = fopen(getenv("AX513_AID_PID") ? getenv("AX513_AID_PID") : "/run/ax513/aid.pid", "r");\n'
        '          long apid = 0; if (af) { if (fscanf(af, "%ld", &apid) == 1 && apid > 1) (void)kill((pid_t)apid, SIGHUP); fclose(af); } }',
        "POST /api/config label persist + SIGHUP aid",
    )
    s = replace_once(
        s,
        '    if (vf_merge(VF_PERSIST_CONF, val, set) != 0) { snprintf(err, en, "could not save vf.conf"); return -1; }\n'
        '    if (access("/run/vf", W_OK) == 0 && vf_merge(VF_LIVE_CONF, val, set) != 0) {\n'
        '        snprintf(err, en, "saved in vf.conf, but not applied now (capture.conf)");\n'
        '        return -1;\n'
        '    }\n'
        '    return 0;',
        '    if (vf_merge(VF_PERSIST_CONF, val, set) != 0) { snprintf(err, en, "could not save vf.conf"); return -1; }\n'
        '    if (access("/run/vf", W_OK) == 0 && vf_merge(VF_LIVE_CONF, val, set) != 0) {\n'
        '        snprintf(err, en, "saved in vf.conf, but not applied now (capture.conf)");\n'
        '        return -1;\n'
        '    }\n'
        '    for (int i = 0; i < VF_NRULES; i++) {\n'
        '        if (set[i] && !strcmp(VF_RULES[i].key, "osd.label")) {\n'
        '            snprintf(cfg_label, sizeof cfg_label, "%.32s", val[i]);\n'
        '            conf_persist("label", val[i][0] ? val[i] : NULL);\n'
        '        }\n'
        '    }\n'
        '    { FILE *af = fopen(getenv("AX513_AID_PID") ? getenv("AX513_AID_PID") : "/run/ax513/aid.pid", "r");\n'
        '      long apid = 0; if (af) { if (fscanf(af, "%ld", &apid) == 1 && apid > 1) (void)kill((pid_t)apid, SIGHUP); fclose(af); } }\n'
        '    return 0;',
        "vf_config_post sync osd.label + SIGHUP aid",
    )

    # 8. Allow AX513_SNAP_RING and AX513_MEDIA_SECRET env overrides for rootless E2E verification
    s = replace_once(
        s,
        'static void media_secret_rotate(void) {\n'
        '    media_secret_ok = 0;\n'
        '    if (random_bytes(media_secret, sizeof media_secret) != 0) return;\n'
        '    unlink(MEDIA_SECRET_PATH ".tmp");\n'
        '    int fd = open(MEDIA_SECRET_PATH ".tmp", O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);\n'
        '    if (fd < 0) return;\n'
        '    ssize_t w = write(fd, media_secret, sizeof media_secret);\n'
        '    close(fd);\n'
        '    if (w == (ssize_t)sizeof media_secret && rename(MEDIA_SECRET_PATH ".tmp", MEDIA_SECRET_PATH) == 0) media_secret_ok = 1;\n'
        '    else unlink(MEDIA_SECRET_PATH ".tmp");\n'
        '}\n'
        '\n'
        '/* onvifd start: keep this boot\'s secret (/run is RAM), so a restarted onvifd ends nobody\'s live view */\n'
        'static void media_secret_init(void) {\n'
        '    adopt_auth_hook = media_secret_rotate;\n'
        '    struct stat st;\n'
        '    int fd = open(MEDIA_SECRET_PATH, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);',
        'static const char *ax513_media_secret_path(void) {\n'
        '    const char *e = getenv("AX513_MEDIA_SECRET");\n'
        '    return (e && e[0]) ? e : MEDIA_SECRET_PATH;\n'
        '}\n'
        'static void media_secret_rotate(void) {\n'
        '    media_secret_ok = 0;\n'
        '    if (random_bytes(media_secret, sizeof media_secret) != 0) return;\n'
        '    const char *sp = ax513_media_secret_path();\n'
        '    char tmpp[280];\n'
        '    snprintf(tmpp, sizeof tmpp, "%s.tmp", sp);\n'
        '    unlink(tmpp);\n'
        '    int fd = open(tmpp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);\n'
        '    if (fd < 0) return;\n'
        '    ssize_t w = write(fd, media_secret, sizeof media_secret);\n'
        '    close(fd);\n'
        '    if (w == (ssize_t)sizeof media_secret && rename(tmpp, sp) == 0) media_secret_ok = 1;\n'
        '    else unlink(tmpp);\n'
        '}\n'
        '\n'
        '/* onvifd start: keep this boot\'s secret (/run is RAM), so a restarted onvifd ends nobody\'s live view */\n'
        'static void media_secret_init(void) {\n'
        '    adopt_auth_hook = media_secret_rotate;\n'
        '    struct stat st;\n'
        '    int fd = open(ax513_media_secret_path(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);',
        "ax513_media_secret_path",
    )
    s = replace_once(
        s,
        'static int vf_snap_available(void) { return access("/run/vf/ring/snap.jpg", R_OK) == 0; }',
        'static const char *vf_snap_ring_path(void) { const char *e = getenv("AX513_SNAP_RING"); return (e && e[0]) ? e : "/run/vf/ring/snap.jpg"; }\n'
        'static int vf_snap_available(void) { return access(vf_snap_ring_path(), R_OK) == 0; }',
        "vf_snap_ring_path",
    )
    s = replace_once(
        s,
        'int rfd = open(VF_SNAP_RING, O_RDONLY | O_CLOEXEC);',
        'int rfd = open(vf_snap_ring_path(), O_RDONLY | O_CLOEXEC);',
        "open vf_snap_ring_path",
    )

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print(f"Patched {path} cleanly for AX513CE-Doorbell")


def patch_index_html(path: str) -> None:
    with open(path, "r", encoding="utf-8") as f:
        s = f.read().replace("\r\n", "\n")

    s = replace_once(s, "<title>cctv-sd camera</title>", "<title>AX513CE Doorbell</title>", "html title")

    # 16:9 Live stage + AI bounding box overlay canvas + AX513CE native stream labels
    s = replace_once(
        s,
        '.stage{position:relative;width:100%;aspect-ratio:4/3;',
        '.stage{position:relative;width:100%;aspect-ratio:16/9;',
        "stage 16:9",
    )
    s = replace_once(
        s,
        '          <video id="lvid" width="960" height="720" autoplay muted playsinline></video>\n',
        '          <video id="lvid" width="640" height="360" autoplay muted playsinline></video>\n'
        '          <canvas id="ai_ov" style="position:absolute;inset:0;width:100%;height:100%;pointer-events:none;z-index:2"></canvas>\n',
        "live ai_ov canvas",
    )
    s = replace_once(
        s,
        '            <button id="msd" type="button" aria-pressed="true">View 960×720</button>\n'
        '            <button id="mhd" type="button" aria-pressed="false">Detail HD</button>',
        '            <button id="msd" type="button" aria-pressed="true">View 640×360</button>\n'
        '            <button id="mhd" type="button" aria-pressed="false">Detail 1080p</button>',
        "live quality buttons",
    )
    s = replace_once(
        s,
        '        <div class="wban" id="mwarn" hidden>',
        LIVE_NV_BAR_HTML + '        <div class="wban" id="mwarn" hidden>',
        "live night vision quick bar",
    )

    # Hide Swann PTZ sections/rows on fixed-lens AX513CE doorbell (keep DOM IDs intact for upstream JS)
    s = replace_once(
        s,
        '      <section>\n        <h2 class="hdr">Pan and tilt</h2>',
        '      <section hidden>\n        <h2 class="hdr">Pan and tilt</h2>',
        "hide ptz dpad",
    )
    s = replace_once(
        s,
        '      <section>\n        <h2 class="hdr">PTZ Presets (1–8) &amp; Absolute Move</h2>',
        '      <section hidden>\n        <h2 class="hdr">PTZ Presets (1–8) &amp; Absolute Move</h2>',
        "hide ptz presets",
    )
    s = replace_once(
        s,
        '          <div class="cell"><div class="grow"><p class="title">Viewing · 960 × 720</p>',
        '          <div class="cell"><div class="grow"><p class="title">Viewing · 640 × 360</p>',
        "rtsp view label",
    )
    s = replace_once(
        s,
        '          <div class="cell"><div class="grow"><p class="title">Detail · HD</p>',
        '          <div class="cell"><div class="grow"><p class="title">Detail · 1920 × 1080</p>',
        "rtsp hd label",
    )
    s = replace_once(
        s,
        '          <div class="cell"><div class="grow"><p class="title">Auto-tracking</p>',
        '          <div class="cell" hidden><div class="grow"><p class="title">Auto-tracking</p>',
        "hide auto-tracking",
    )
    s = replace_once(
        s,
        '        <p class="foot">Changing tracking or boxes restarts the video for about a minute. Fall and presence come from an external sensor, when one is connected.</p>',
        '        <p class="foot">Detection boxes draw directly via AX513CE hardware OSD on RTSP/snapshots and live view without restarting video.</p>',
        "detection boxes foot",
    )
    s = replace_once(
        s,
        '          <div class="cell"><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-swaph"/></svg></span><p class="title grow">Invert pan</p>',
        '          <div class="cell" hidden><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-swaph"/></svg></span><p class="title grow">Invert pan</p>',
        "hide invert pan",
    )
    s = replace_once(
        s,
        '          <div class="cell"><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-swapv"/></svg></span><p class="title grow">Invert tilt</p>',
        '          <div class="cell" hidden><span class="tile" style="background:#5E5CE6"><svg class="ic" aria-hidden="true"><use href="#i-swapv"/></svg></span><p class="title grow">Invert tilt</p>',
        "hide invert tilt",
    )
    s = replace_once(
        s,
        '          <div class="cell"><span class="tile" style="background:#3A3A3C"><svg class="ic" aria-hidden="true"><use href="#i-restart"/></svg></span><label class="lbl" for="ptz_calibrate">Boot PTZ calibration</label>',
        '          <div class="cell" hidden><span class="tile" style="background:#3A3A3C"><svg class="ic" aria-hidden="true"><use href="#i-restart"/></svg></span><label class="lbl" for="ptz_calibrate">Boot PTZ calibration</label>',
        "hide boot ptz calibrate",
    )
    s = replace_once(
        s,
        '              <option value="sd">View 960×720 (Recommended)</option>\n'
        '              <option value="hd">Detail HD (2304×1728)</option>',
        '              <option value="sd">View 640×360 (Recommended)</option>\n'
        '              <option value="hd">Detail HD (1920×1080)</option>',
        "fusscam stream labels",
    )

    # Allow Push-to-Talk without forcing password + ensure AudioContext resumes + clearer HTTP mic hint
    s = replace_once(
        s,
        "  if (!t.tokens[kind]) return { why: kind === 'talk' && !t.auth_required ? 'Set a camera password to talk (Settings, Password)' : 'Not allowed', off: true };",
        "  if (!t.tokens[kind]) return { why: kind === 'talk' ? 'Two-way talk unavailable' : 'Not allowed', off: true };",
        "mediaWs talk token msg",
    )
    s = replace_once(
        s,
        "  vNote('Connecting to ' + (sMode === 'hd' ? 'HD' : '960×720') + '…');",
        "  vNote('Connecting to ' + (sMode === 'hd' ? '1080p' : '640×360') + '…');",
        "startVid 640x360 label",
    )
    s = replace_once(
        s,
        "  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { $('mwarn').hidden = false; toast('The microphone needs https or localhost'); tLock = false; $('btlock').classList.remove('danger'); return; }",
        "  if (!navigator.mediaDevices || !navigator.mediaDevices.getUserMedia) { $('mwarn').hidden = false; $('tstat').textContent = 'Open HTTPS (:443) for mic'; toast('The microphone needs https or localhost'); tLock = false; $('btlock').classList.remove('danger'); return; }",
        "startTalk https hint",
    )
    s = replace_once(
        s,
        "    const AC = window.AudioContext || window.webkitAudioContext; tCtx = new AC();",
        "    const AC = window.AudioContext || window.webkitAudioContext; tCtx = new AC(); if (tCtx.state === 'suspended') tCtx.resume().catch(() => {});",
        "startTalk resume AudioContext",
    )
    s = replace_once(
        s,
        "  if (aCtx.state === 'suspended') aCtx.resume();",
        "  if (aCtx.state === 'suspended') { try { await aCtx.resume(); } catch (e) {} }",
        "startAud await AudioContext resume",
    )
    s = replace_once(
        s,
        "    const b = new Uint8Array(ev.data); if (!b.length) return;\n    const ab = aCtx.createBuffer(1, b.length, 8000), ch = ab.getChannelData(0);",
        "    const b = new Uint8Array(ev.data); if (!b.length) return;\n    if (aCtx.state === 'suspended') aCtx.resume().catch(() => {});\n    const ab = aCtx.createBuffer(1, b.length, 8000), ch = ab.getChannelData(0);",
        "startAud onmessage resume AudioContext",
    )

    # Prevent /api/status refresh() from overwriting AX513CE #highlight (ai_boxes) switch
    s = replace_once(
        s,
        "  if (!pending.highlight) setSwitch('highlight', s.highlight == 1);",
        "  /* AX513CE: #highlight is synced from /api/doorbell ai_boxes */",
        "stop refresh highlight overwrite",
    )

    # Honest hardware mapping on Non-Vendor / VF Controls panel + hide Swann Raw Open-ISP & 15 unwired keys
    s = replace_once(
        s,
        '      <section>\n        <h2 class="hdr">Zero-ISP Raw Open-ISP Mode (Port 9000)</h2>',
        '      <section hidden>\n        <h2 class="hdr">Zero-ISP Raw Open-ISP Mode (Port 9000)</h2>',
        "hide raw open-isp",
    )
    s = replace_once(
        s,
        "  $('vf_t').textContent = isVf ? 'Vendor-free stack (vf) ACTIVE' : 'Vendor app mode (controls apply in vf boots)';",
        "  $('vf_t').textContent = 'AX513CE Hardware OSD (2 wired VF controls: osd.label & osd.time → /dev/osd)';\n"
        "  $('vf_sub').textContent = 'Night Vision (IR-Cut/IR LED/Auto), Front Ring LED, Mic Gain, PIR, RF433 Chime, BLE & 0.5 TOPS AI live in Settings → Doorbell & Push.';",
        "vf_t ax513 honest hardware note",
    )
    s = replace_once(
        s,
        "  for (const [k, label, t, arg] of VF_FIELDS) {\n    if (defs[k] === undefined) continue;",
        "  const AX_VF = new Set(['osd.label', 'osd.time']);\n"
        "  for (const [k, label, t, arg] of VF_FIELDS) {\n    if (!AX_VF.has(k) || defs[k] === undefined) continue;",
        "filter VF_FIELDS to wired AX513 OSD controls",
    )
    s = replace_once(
        s,
        "  if (view === 'vf') { loadVf(); loadRawIsp(); }",
        "  if (view === 'vf') { loadVf(); }",
        "skip loadRawIsp on vf tab",
    )
    s = replace_once(
        s,
        "  if (view === 'system') loadOta();",
        "  /* AX513CE: Swann Wi-Fi OTA disabled */",
        "skip loadOta on system tab",
    )
    # Hide Swann SSH nav & panel + Swann Static IP controls + Swann OTA & Factory Reset cards; replace with AX513CE Recovery card
    s = replace_once(
        s,
        '      <a class="nav" href="#ssh" data-route="ssh">',
        '      <a class="nav" href="#ssh" data-route="ssh" hidden>',
        "hide ssh nav",
    )
    s = replace_once(
        s,
        '      <section id="p_ssh" aria-label="Remote access (SSH)">',
        '      <section id="p_ssh" aria-label="Remote access (SSH)" hidden>',
        "hide ssh panel",
    )
    s = replace_once(
        s,
        '        <p class="msg" id="msg_wifi" role="status"></p>\n      </section>',
        '        <h2 class="hdr" style="margin-top:22px">Voice IP Announcement &amp; Setup Mode</h2>\n'
        '        <div class="group icons">\n'
        '          <div class="cell">\n'
        '            <span class="tile" style="background:#0A7AFF"><svg class="ic" aria-hidden="true"><use href="#i-vol"/></svg></span>\n'
        '            <div class="grow"><p class="title">Speak IP Address on Wi-Fi Connect</p><p class="subt">Speaks the camera’s IPv4 address twice on every Wi-Fi connection until you turn this off</p></div>\n'
        '            <button type="button" class="sw" id="wifi_speak_ip" role="switch" aria-checked="true" aria-label="Speak IP Address on Wi-Fi Connect"></button>\n'
        '          </div>\n'
        '          <div class="cell" style="justify-content:flex-end;gap:8px;flex-wrap:wrap">\n'
        '            <button class="btn sm sec" id="wifi_speak_now" type="button">Speak IP Now</button>\n'
        '            <button class="btn sm sec" id="wifi_qr_btn" type="button">Scan Wi-Fi QR</button>\n'
        '            <button class="btn sm danger" id="wifi_reset_setup" type="button">Reset All &amp; Setup Mode</button>\n'
        '          </div>\n'
        '        </div>\n'
        '        <p class="foot">Setup Mode starts automatically when no Wi-Fi is saved, or when you short-press the front doorbell button during startup (within 30 seconds after the brief Purple boot-ready ring flash; holding the button ~3–4 seconds triggers an XR806 hardware restart, after which you can short-press once during startup). It clears all old settings and speaks “Setup mode. Looking for Wi-Fi QR code.” If saved Wi-Fi cannot connect within 1 minute after boot, the camera announces “No Wi-Fi. Please enter setup mode.” Setup methods: lens Wi-Fi QR, offline HTML BLE/QR helper, or USB-C.</p>\n'
        '        <p class="msg" id="msg_wifi" role="status"></p>\n      </section>',
        "p_wifi spoken IP and setup mode controls",
    )
    s = replace_once(
        s,
        '      <section id="p_ip" aria-label="IP address">\n'
        '        <h2 class="hdr">IP address</h2>\n'
        '        <div class="group">\n'
        '          <div class="cell" style="padding:10px 12px"><div class="seg" role="group"><button type="button" id="mode_dhcp" aria-pressed="true">Automatic (DHCP)</button><button type="button" id="mode_static" aria-pressed="false">Fixed</button></div></div>\n'
        '          <div id="static_box" hidden>',
        '      <section id="p_ip" aria-label="IP address">\n'
        '        <h2 class="hdr">IP address</h2>\n'
        '        <div class="group">\n'
        '          <div class="cell"><div class="grow"><p class="title">Automatic (XR806 Wi-Fi DHCP)</p><p class="subt">IPv4 address is assigned by your router over the XR806 Wi-Fi MCU. Configure a DHCP reservation on your router for a fixed IP.</p></div></div>\n'
        '          <div class="cell" hidden><div class="seg" role="group"><button type="button" id="mode_dhcp" aria-pressed="true">Automatic (DHCP)</button><button type="button" id="mode_static" aria-pressed="false">Fixed</button></div></div>\n'
        '          <div id="static_box" hidden>',
        "p_ip honest XR806 DHCP",
    )
    s = replace_once(
        s,
        '        <p class="foot">Pick a fixed address outside the router’s DHCP range. If the camera cannot reach the router with it for 3 minutes, it goes back to automatic.</p>\n'
        '        <button type="button" class="btn" id="save_net">Save</button><p class="msg" id="msg_net" role="status"></p>',
        '        <button type="button" class="btn" id="save_net" hidden>Save</button><p class="msg" id="msg_net" role="status"></p>',
        "hide dead save_net button",
    )
    s = replace_once(
        s,
        '      <section><h2 class="hdr">A/B read-only SquashFS &amp; Wi-Fi OTA</h2>',
        '      <section><h2 class="hdr">AX513CE Firmware &amp; Recovery</h2>'
        '<div class="card"><span class="badge"><svg class="ic" aria-hidden="true"><use href="#i-shield"/></svg></span>'
        '<div style="display:flex;flex-direction:column;gap:6px;font-size:14.5px">'
        '<p style="font-weight:600">Read-Only SPI NOR + Verified USB / microSD Updates</p>'
        '<p>Root filesystem runs 100% read-only SquashFS on <code>mtd2</code>; settings stay in RAM and commit atomically to read-only JFFS2 (<code>/mnt/flash</code>) only on change.</p>'
        '<p>Update firmware via verified SHA-256 USB recovery (<code>ax513_usb.py</code> over USB <code>18D1:0001</code>) or microSD (<code>ax513-rootfs.sqsh</code> + <code>.sha256</code>). Swann Wi-Fi OTA is disabled for flash safety.</p>'
        '</div></div></section>\n'
        '      <section hidden><h2 class="hdr">A/B read-only SquashFS &amp; Wi-Fi OTA</h2>',
        "replace Swann OTA with AX513CE firmware card",
    )
    s = replace_once(
        s,
        '      <section><h2 class="hdr">Factory reset</h2>',
        '      <section id="sys_reset_sec"><h2 class="hdr">Erase &amp; Reset All Settings</h2>'
        '<div class="group icons">'
        '<div class="cell"><span class="tile" style="background:#FF3B30"><svg class="ic" aria-hidden="true"><use href="#i-dot"/></svg></span>'
        '<div class="grow"><p class="title">Factory Reset Camera</p>'
        '<p class="subt">Erases Wi-Fi credentials, admin password, webhooks, TLS certificates, event history, and all preferences, then restores clean defaults and enters Setup Mode (QR + BLE).</p></div></div>'
        '<div class="cell" style="justify-content:flex-end">'
        '<button class="btn sm danger" id="sys_erase_all" type="button">Erase All Settings &amp; Reset</button>'
        '</div></div>'
        '<p class="foot">You can also reset at the camera anytime by short-pressing the front doorbell button during startup (within 30 seconds after the Purple boot-ready ring flash; holding the button ~3–4 seconds restarts the doorbell first).</p>'
        '<p class="msg" id="msg_sys_reset" role="status"></p></section>\n'
        '      <section hidden><h2 class="hdr">Factory reset</h2>',
        "replace Swann factory reset with AX513CE Erase All Settings card",
    )
    # Camera Status light + Watermark footer + Password copy + bsnap noopener + Glance Battery tile + Debug tab cleanup
    s = replace_once(
        s,
        '<div class="grow"><p class="title">Status light</p><p class="subt">Off keeps the camera dark at night</p></div>',
        '<div class="grow"><p class="title">Status light</p><p class="subt">Controls XR806 front Red/Blue ring LED (Off = dark · On = Auto; patterns in Doorbell &amp; Push)</p></div>',
        "camera status light subtitle",
    )
    s = replace_once(
        s,
        '<p class="foot">The name also works as <b id="name_local">name.local</b> and in the router’s device list (letters, digits and -). The label (up to 24 characters) shows at the bottom left of the video. Changing the label or the time zone restarts the video for about a minute.</p>',
        '<p class="foot">The name also works as <b id="name_local">name.local</b> (letters, digits and -). The watermark label (up to 24 characters) and time zone update live on AX513CE hardware <code>/dev/osd</code> without restarting video.</p>',
        "camera footer honest osd",
    )
    s = replace_once(
        s,
        "  say('msg_cam', await post('/api/config', d), d.label !== undefined || d.tz !== cfg.tz ? 'Saved. The video restarts in a moment.' : 'Saved');",
        "  say('msg_cam', await post('/api/config', d), 'Saved');",
        "save_cam msg no restart claim",
    )
    s = replace_once(
        s,
        "$('bsnap').onclick = () => { window.open('/api/snapshot.jpg?t=' + Date.now(), '_blank'); };",
        "$('bsnap').onclick = () => { window.open('/api/snapshot.jpg?t=' + Date.now(), '_blank', 'noopener,noreferrer'); };",
        "bsnap noopener noreferrer",
    )
    s = replace_once(
        s,
        "  $('auth_note').textContent = c.auth_enabled ? 'User “' + (c.admin_user || 'admin') + '”. This page, the API, ONVIF and live media ask for it.' : 'Anyone on this network can use this page. Talking into the room is off until a password is set.';",
        "  $('auth_note').textContent = c.auth_enabled ? 'User “' + (c.admin_user || 'admin') + '”. Protects this page, API, ONVIF, RTSP, Listen and Push-to-Talk.' : 'No password set — anyone on this LAN can open this page, watch RTSP, and use Push-to-Talk. Set a password to lock down all access.';",
        "auth_note ax513 honest copy",
    )
    s = replace_once(
        s,
        "  if (!await ask('Remove the password? Anyone on this network could then control the camera. Talking and SSH are turned off.', 'Remove Password')) return;",
        "  if (!await ask('Remove the password? Anyone on this LAN could then control the doorbell, watch RTSP, and use Push-to-Talk.', 'Remove Password')) return;",
        "clear_auth ax513 honest copy",
    )
    s = replace_once(
        s,
        '<p class="foot">Protects this page, the API, ONVIF and the live video, sound and talk on this page; your NVR then needs it too. The camera’s video app cannot protect the RTSP streams themselves (port 554): anyone on this network can still watch, listen and play sound there.</p>',
        '<p class="foot">Protects this Web UI, REST API, ONVIF, RTSP streams (port 554 Digest auth), browser live video/audio, and Push-to-Talk; your NVR will need the same credentials.</p>',
        "password foot honest rtsp protection",
    )
    s = replace_once(
        s,
        '<div class="stat"><p class="kk"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg>Router</p><p class="vv" id="g_ping">–</p><p class="subt" id="g_ping2"></p></div>',
        '<div class="stat"><p class="kk"><svg class="ic" aria-hidden="true"><use href="#i-pulse"/></svg>Battery</p><p class="vv" id="g_ping">–</p><p class="subt" id="g_ping2">XR806 telemetry</p></div>',
        "glance tile 2 Battery",
    )
    s = replace_once(
        s,
        "  $('g_ping').textContent = rp.sent ? (rp.last_ms !== null ? Math.round(rp.last_ms) + ' ms' : 'No reply') : '–';\n"
        "  $('g_ping').className = 'vv' + (rp.sent && rp.last_ms === null ? ' bad' : '');\n"
        "  $('g_ping2').textContent = rp.sent ? rp.lost + ' of ' + rp.sent + ' pings lost' : 'Measuring…';",
        "  /* AX513CE: #g_ping displays XR806 battery/link telemetry via updateLiveNvBar() */",
        "debug skip g_ping overwrite",
    )
    s = replace_once(
        s,
        '        <details class="log"><summary>Camera service log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="olog"></pre></details>\n'
        '        <details class="log"><summary>Video app log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="alog"></pre></details>\n'
        '        <details class="log"><summary>SSH log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="slog"></pre></details>',
        '        <details class="log"><summary>Web / ONVIF log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="olog"></pre></details>\n'
        '        <details class="log"><summary>Capture &amp; Audio log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="alog"></pre></details>\n'
        '        <details class="log"><summary>XR806 Wi-Fi &amp; MCU log<svg class="ic" aria-hidden="true"><use href="#i-next"/></svg></summary><pre id="slog"></pre></details>',
        "debug log titles ax513",
    )
    s = replace_once(
        s,
        "    ['Video app', pr.vendor_app ? okv(true, 'running (vendor)', '') : (pr.vf_capture || pr.vf_rtspd) ? okv(pr.vf_capture && pr.vf_rtspd, 'running (vf-capture + vf-rtspd)', (pr.vf_capture ? 'vf-capture up' : 'vf-capture stopped') + ' · ' + (pr.vf_rtspd ? 'vf-rtspd up' : 'vf-rtspd stopped')) : okv(false, '', 'NOT running')],\n"
        "    ['Wi-Fi / DHCP', okv(pr.wpa_supplicant, 'Wi-Fi running', 'Wi-Fi NOT running') + ' · ' + okv(pr.udhcpc, 'DHCP running', 'DHCP NOT running')],\n"
        "    ['SSH', esc(d.ssh || 'n/a')],\n"
        "    ['Pan / tilt motor', esc(d.stepper_pan) + ' / ' + esc(d.stepper_tilt)],\n"
        "    ['Pan / tilt calibration', (pc => (pc.state === 'failed' ? '<span class=bad>failed</span>' : esc(pc.state || '?')) + ' (' + esc(pc.mode || '?') + ')' + (pc.msg ? ' · ' + esc(pc.msg) : ''))(d.ptz_cal || {})],",
        "    ['Capture / RTSP', okv(pr.vf_capture && pr.vf_rtspd, 'running (ax513-capture + vf-rtspd)', (pr.vf_capture ? 'capture up' : 'capture stopped') + ' · ' + (pr.vf_rtspd ? 'rtspd up' : 'rtspd stopped'))],\n"
        "    ['XR806 Wi-Fi / MCU', okv(pr.wpa_supplicant, 'ax513-wifid running', 'ax513-wifid NOT running')],\n"
        "    ['Platform', 'AX513CE Doorbell (fixed lens · RO SquashFS + RAM overlay)'],",
        "debug health rows ax513",
    )
    s = replace_once(
        s,
        "$('slog').textContent = lines(d.ssh_log) || '(no SSH log yet)';",
        "$('slog').textContent = lines(d.ssh_log) || '(no XR806 log yet)';",
        "debug slog placeholder",
    )
    s = replace_once(
        s,
        "  $('aps').innerHTML = aps.map((a, i) => '<button class=\"net\" data-i=\"' + i + '\"><span class=\"chk\"></span><span class=\"nm\">' + esc(a.ssid) + '</span>' +\n"
        "      (a.security ? '<svg class=\"ic\" style=\"width:14px;height:14px;stroke-width:2.4;color:var(--sub)\" role=\"img\" aria-label=\"Password protected\"><use href=\"#i-lock\"/></svg>' : '') +\n"
        "      bars(a.signal) + '</button>').join('') || '<div class=\"cell\"><p class=\"subt\">No networks found. Type the name below.</p></div>';",
        "  $('aps').innerHTML = aps.map((a, i) => '<button class=\"net\" data-i=\"' + i + '\"><span class=\"chk\"></span><span class=\"nm\">' + esc(a.ssid) + '</span>' +\n"
        "      (a.security ? '<svg class=\"ic\" style=\"width:14px;height:14px;stroke-width:2.4;color:var(--sub)\" role=\"img\" aria-label=\"Password protected\"><use href=\"#i-lock\"/></svg>' : '') +\n"
        "      bars(a.signal) + '</button>').join('') || '<div class=\"cell\"><p class=\"subt\">' + esc((r && r.note) || 'No networks found. Type the name below.') + '</p></div>';",
        "wifi scan honest note",
    )

    # Debug tab Event List & Live QR Code Reader section
    s = replace_once(
        s,
        '    <section class="view" id="v_debug" aria-label="Debug" hidden>\n'
        '      <h1 class="large">Debug</h1>\n',
        '    <section class="view" id="v_debug" aria-label="Debug" hidden>\n'
        '      <h1 class="large">Debug</h1>\n' + DEBUG_EVENTS_HTML,
        "debug events & qr reader card",
    )
    s = replace_once(
        s,
        "  /* AX513CE: Swann Wi-Fi OTA disabled */",
        "  /* AX513CE: Swann Wi-Fi OTA disabled */\n"
        "  if (view === 'debug') { debug(); loadDebugEvents(); }",
        "route debug loadDebugEvents",
    )

    # Local-only build: replace Fuss-Cam Cloud nav & section directly with Doorbell & Push (ZERO fuss-server-plugin UI/JS!)
    s = replace_once(
        s,
        '      <a class="nav" href="#fusscam" data-route="fusscam"><span class="tile" style="background:#007AFF"><svg class="ic" aria-hidden="true"><use href="#i-cloud"/></svg></span>Fuss-Cam Cloud</a>\n',
        DOORBELL_NAV_HTML,
        "replace fusscam nav with doorbell nav",
    )
    fc_sec_start = s.index('      <section id="p_fusscam" aria-label="Fuss-Cam Cloud Proxy">')
    fc_sec_end = s.index('      </section>\n', fc_sec_start) + len('      </section>\n')
    s = s[:fc_sec_start] + DOORBELL_SECTION_HTML + '\n' + s[fc_sec_end:]

    s = replace_once(
        s,
        "const PANELS = { camera: 'Camera', fusscam: 'Fuss-Cam Cloud', wifi: 'Wi-Fi', ip: 'IP address', time: 'Time', password: 'Password', ssh: 'Remote access' };",
        "const PANELS = { camera: 'Camera', doorbell: 'Doorbell & Push', wifi: 'Wi-Fi', ip: 'IP address', time: 'Time', password: 'Password' };",
        "PANELS map (no fusscam)",
    )
    s = replace_once(
        s,
        "if (view === 'settings') { loadSsh(); loadFussCam(); }",
        "if (view === 'settings') { loadDoorbell(); }",
        "route loadDoorbell (no fusscam)",
    )
    fc_js_start = s.index('// ---- Fuss-Cam Cloud Proxy (GET/POST /api/fusscam)')
    fc_js_end = s.index('// ---- system & A/B OTA', fc_js_start)
    s = s[:fc_js_start] + s[fc_js_end:]
    s = replace_once(s, "const UI_VER = 'v0.10-fuss';", "const UI_VER = 'v1.2-open';", "UI_VER")

    s = replace_once(
        s,
        "const EV = { motion: 'Motion', person: 'Person', pet: 'Pet', vehicle: 'Vehicle', sound: 'Sound', fall: 'Fall', presence: 'Presence' };",
        "const EV = { doorbell: 'Doorbell', motion: 'Motion', person: 'Person', pet: 'Pet', vehicle: 'Vehicle', sound: 'Sound', fall: 'Fall', presence: 'Presence' };",
        "EV map",
    )
    s = replace_once(
        s,
        "route(); refresh(); loadConfig(); loadPresets(); debug();",
        DOORBELL_JS + "\nroute(); refresh(); loadConfig(); debug();",
        "inject doorbell js",
    )

    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(s)
    print(f"Patched {path} cleanly for AX513CE-Doorbell UI (local-only, zero fuss-server-plugin)")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: patch_ax513_onvifd.py <onvifd.c> <index.html>")
        sys.exit(2)
    patch_onvifd(sys.argv[1])
    patch_index_html(sys.argv[2])
