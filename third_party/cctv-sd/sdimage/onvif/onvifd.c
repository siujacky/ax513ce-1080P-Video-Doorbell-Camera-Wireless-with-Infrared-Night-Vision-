/*
 * onvifd - small ONVIF device for the cctv-sd camera image (vendor RTSP server on :554).
 *
 *  Device + Media : discovery data, profiles and stream URIs for NVRs / viewer apps
 *  PTZ            : pan/tilt on /dev/stepper1 (pan) and /dev/stepper0 (tilt):
 *                   ContinuousMove (with timeout), Stop, AbsoluteMove, RelativeMove,
 *                   GetStatus, Home, 8 presets, aux commands tracking|on/off, highlight|on/off;
 *                   end-stop calibration (the vendor app's sequence) once per boot and on
 *                   POST /api/ptz/calibrate, instead of the vendor app at each of its starts
 *  Events         : PullPoint subscriptions. The vendor app logs its AI detections
 *                   ("EVENT - HumanDetection" ...) to /var/log/main/current; these become
 *                   motion / person / pet / vehicle / sound events.
 *  WS-Discovery   : UDP 3702 / 239.255.255.250 (Probe -> ProbeMatches, Hello)
 *  mDNS           : <name>.local -> camera IPv4 (UDP 5353)
 *  Time           : SNTP to the configured server (default: the router), else the router's
 *                   HTTP Date header; browsers / ONVIF can set the clock too
 *  Web page + API : GET / (control + settings page), JSON REST API under /api/ (see api_*)
 *  SSH            : GET / POST /api/ssh - the switch and the public keys of the Dropbear
 *                   maintenance login that /etc/init.d/S95ssh runs (off by default; turning it
 *                   on needs a press of the camera's button within 2 minutes)
 *  Setup mode     : when S99network runs the setup hotspot (no Wi-Fi configured, i.e. after a
 *                   factory reset with the camera's button): DHCP server, captive-portal DNS
 *                   and the setup page on 192.168.4.1
 *  Button / light : hold the reset button 10 s -> factory reset (all settings erased, reboot
 *                   into setup mode); any shorter press confirms a pending SSH turn-on; the
 *                   status light shows setup mode / reset progress
 *  Auth (optional): when admin_pass is set - HTTP Digest/Basic for the web page + API,
 *                   WS-UsernameToken or HTTP Digest for ONVIF (RTSP is the vendor app's)
 *
 * Settings persist in /mnt/persist/cctv/camera.conf (config partition). Designed never to
 * exit: every error is handled and the init script respawns it anyway.
 *
 * Build: python -I web/embed.py, then zig cc -target arm-linux-musleabihf -mcpu=cortex_a7 -Os
 *        -static -o onvifd onvifd.c cctv_crypto.c cctv_auth.c dhcpd_min.c dnscap_min.c
 *        mdns_min.c wpactl_min.c gpio_min.c
 * Usage: onvifd [http_port]      env ONVIF_IFACE (default wlan0); tests only: CCTV_SSH_CONFIRM_MS
 *                                (a shorter SSH turn-on window, 1000..120000), CCTV_PTZ_CAL_GAP_MS
 *                                (a shorter pause between pan/tilt calibrations, 1000..60000)
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include <linux/watchdog.h>

#include "cctv_auth.h"
#include "cctv_crypto.h"
#include "dhcpd_min.h"
#include "dnscap_min.h"
#include "gpio_min.h"
#include "mdns_min.h"
#include "wpactl_min.h"
#include "web_assets.h"

/* monotonic milliseconds: 64-bit (long is 32-bit on the camera and would wrap after 24.8 days) */
typedef long long ms_t;

#define RTSP_PORT  554
#define MODEL      "SWIFI-SE3KPT"
#define FIRMWARE   "cctv-sd v0.8"
#define PERSIST    "/mnt/persist/cctv"
#define WPA_PATH   PERSIST "/wpa.conf"
#define WPA_TRY    PERSIST "/wpa.conf.try"
#define NET_REQ    "/tmp/net_request"      /* -> S99network: "try" | "reload" */
#define NET_MODE   "/tmp/net_mode"         /* <- S99network: station | connecting | scanning | setup */
#define NET_ERR    "/tmp/net_last_error"
#define SETUP_IP   "192.168.4.1"
#define SETUP_URL  "http://" SETUP_IP "/setup"
#define GPIO_BUTTON   16
#define GPIO_LED_RED  19
#define GPIO_LED_BLUE 21
#define RESET_HOLD_MS 10000L               /* hold the button this long for a factory reset */
#define REALM      "cctv-sd"
#define WIDTH      960
#define HEIGHT     720
#define FPS        20
#define BITRATE    1536
#define WSD_ADDR   "239.255.255.250"
#define WSD_PORT   3702
#define DEV_PAN    "/dev/stepper1"
#define DEV_TILT   "/dev/stepper0"
#define APP_LOG    "/var/log/main/current"
#define APP_CONFIG "/mnt/config/swann_config.dat"
#define CONF_PATH  "/mnt/persist/cctv/camera.conf"   /* config partition (JFFS2), our own folder */
#define EVENT_HOLD_MS   10000L
#define PTZ_TIMEOUT_MS  10000L
#define MAX_PULL_WAIT_MS 20000L
#define NPRESETS   8
#define NSUBS      8
#define NPULLS     8
#define RING       64

static int set_clock(time_t t, const char *source);
static int default_gateway(struct in_addr *gw);
static int  clock_synced;                               /* defined with the time code below */
static ms_t next_sync;
static char g_net_mode[16];                             /* from S99network (/tmp/net_mode) */
static char time_source[48];

static int  http_port = 80;
static const char *iface = "wlan0";
static char g_mac[18] = "00:00:00:00:00:00";
static char g_serial[13] = "000000000000";
static char g_uuid[48];
static ms_t reboot_at;                                  /* monotonic ms; 0 = no reboot pending */

/* ===================================================================== utils */
__attribute__((format(printf, 1, 0))) static void vlogmsg(const char *fmt, va_list ap) {
    char ts[32];
    time_t t = time(NULL);
    strftime(ts, sizeof ts, "%Y-%m-%d %H:%M:%S", gmtime(&t));
    fprintf(stderr, "%s onvifd: ", ts);
    vfprintf(stderr, fmt, ap);
    fputc('\n', stderr);
}

__attribute__((format(printf, 1, 2))) static void logmsg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vlogmsg(fmt, ap);
    va_end(ap);
}

void cctv_log(const char *fmt, ...) {                   /* used by the protocol modules */
    va_list ap;
    va_start(ap, fmt);
    vlogmsg(fmt, ap);
    va_end(ap);
}

static ms_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (ms_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void utc_str(time_t t, char *out, size_t n) {
    struct tm tm;
    gmtime_r(&t, &tm);
    strftime(out, n, "%Y-%m-%dT%H:%M:%SZ", &tm);
}

struct buf { char *p; size_t n, cap; };
static void json_str(struct buf *b, const char *s);

__attribute__((format(printf, 2, 3))) static void bprintf(struct buf *b, const char *fmt, ...) {
    va_list ap;
    for (;;) {
        size_t room = b->cap - b->n;
        va_start(ap, fmt);
        int w = vsnprintf(b->p ? b->p + b->n : NULL, b->p ? room : 0, fmt, ap);
        va_end(ap);
        if (w < 0) return;
        if (b->p && (size_t)w < room) { b->n += (size_t)w; return; }
        size_t ncap = (b->cap ? b->cap * 2 : 8192) + (size_t)w;
        char *np = realloc(b->p, ncap);
        if (!np) return;
        b->p = np;
        b->cap = ncap;
    }
}

/* flush the settings partition only (a global sync() can stall on other filesystems) */
static void persist_sync(void) {
    int fd = open("/mnt/persist", O_RDONLY | O_DIRECTORY);
    if (fd >= 0) { syncfs(fd); close(fd); }
}

static int read_file(const char *path, char *out, size_t n) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    ssize_t r = read(fd, out, n - 1);
    close(fd);
    if (r < 0) return -1;
    out[r] = 0;
    return (int)r;
}

/* ISO-8601 duration ("PT60S", "PT1M30S", "PT0.5S", "P1D") -> ms; -1 if not a duration */
static long iso_duration_ms(const char *s) {
    if (!s || *s != 'P') return -1;
    double ms = 0;
    int in_time = 0;
    s++;
    while (*s) {
        if (*s == 'T') { in_time = 1; s++; continue; }
        char *end;
        double v = strtod(s, &end);
        if (end == s) break;
        switch (*end) {
            case 'D': ms += v * 86400000.0; break;
            case 'H': ms += v * 3600000.0; break;
            case 'M': ms += in_time ? v * 60000.0 : v * 2592000000.0; break;
            case 'S': ms += v * 1000.0; break;
            default: return (long)ms;
        }
        s = end + 1;
    }
    return (long)ms;
}

/* ================================================================ identity */
static void load_identity(void) {
    char path[64];
    snprintf(path, sizeof path, "/sys/class/net/%s/address", iface);
    char mac[32];
    if (read_file(path, mac, sizeof mac) > 0) {
        mac[strcspn(mac, "\r\n")] = 0;
        snprintf(g_mac, sizeof g_mac, "%s", mac);
    }
    int j = 0;
    for (int i = 0; g_mac[i] && j < 12; i++)
        if (g_mac[i] != ':') g_serial[j++] = (char)(g_mac[i] >= 'a' && g_mac[i] <= 'f' ? g_mac[i] - 32 : g_mac[i]);
    g_serial[j] = 0;
    snprintf(g_uuid, sizeof g_uuid, "urn:uuid:5c7a1e00-cc7d-4b5d-9e6a-%s", g_serial);
}

static int iface_ip(char *out, size_t n) {
    int s = socket(AF_INET, SOCK_DGRAM, 0);
    if (s < 0) return 0;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof ifr);
    strncpy(ifr.ifr_name, iface, IFNAMSIZ - 1);
    int ok = ioctl(s, SIOCGIFADDR, &ifr) == 0;
    close(s);
    if (!ok) return 0;
    struct in_addr a = ((struct sockaddr_in *)&ifr.ifr_addr)->sin_addr;
    if (a.s_addr == 0) return 0;
    inet_ntop(AF_INET, &a, out, (socklen_t)n);
    return 1;
}

static void new_msgid(char *out, size_t n) {
    static unsigned seed;
    if (!seed) seed = (unsigned)time(NULL) ^ (unsigned)getpid() * 2654435761u;
    unsigned a = (unsigned)rand_r(&seed), b = (unsigned)rand_r(&seed), c = (unsigned)rand_r(&seed);
    unsigned d = (unsigned)rand_r(&seed), e = (unsigned)rand_r(&seed), f = (unsigned)rand_r(&seed);
    snprintf(out, n, "uuid:%08x-%04x-4%03x-a%03x-%08x%04x", a, b & 0xffff, c & 0xfff, d & 0xfff, e, f & 0xffff);
}

/* ============================================================== XML helpers */
static int xml_text(const char *xml, const char *name, char *out, size_t n) {
    size_t nl = strlen(name);
    for (const char *p = xml; (p = strstr(p, name)) != NULL; p += nl) {
        if (p == xml || (p[-1] != '<' && p[-1] != ':')) continue;
        if (p[nl] != '>' && p[nl] != ' ') continue;
        const char *lt = p;
        while (lt > xml && *lt != '<') lt--;
        if (lt[1] == '/') continue;
        const char *gt = strchr(p, '>');
        if (!gt || gt[-1] == '/') continue;
        const char *end = strchr(gt + 1, '<');
        if (!end) return 0;
        size_t len = (size_t)(end - gt - 1);
        if (len >= n) len = n - 1;
        memcpy(out, gt + 1, len);
        out[len] = 0;
        return 1;
    }
    return 0;
}

/* attribute `attr` of the first element whose local name is `elem`, searched after `from` */
static int xml_attr(const char *from, const char *elem, const char *attr, char *out, size_t n) {
    size_t el = strlen(elem);
    for (const char *p = from; p && (p = strstr(p, elem)) != NULL; p += el) {
        if (p[-1] != '<' && p[-1] != ':') continue;
        if (p[el] != ' ' && p[el] != '/' && p[el] != '>') continue;
        const char *gt = strchr(p, '>');
        if (!gt) return 0;
        char pat[40];
        snprintf(pat, sizeof pat, " %s=", attr);
        const char *a = strstr(p, pat);
        if (!a || a > gt) return 0;
        a += strlen(pat);
        char q = *a++;
        const char *e = strchr(a, q);
        if (!e || e > gt) return 0;
        size_t len = (size_t)(e - a);
        if (len >= n) len = n - 1;
        memcpy(out, a, len);
        out[len] = 0;
        return 1;
    }
    return 0;
}

/* local name of the first element inside <...:Body>, and the namespace URI its
 * prefix resolves to (clients often declare every ONVIF namespace on the
 * envelope, so the namespace must come from the action element's own prefix) */
static void soap_action(const char *xml, char *out, size_t n, char *ns, size_t nsn) {
    out[0] = 0;
    ns[0] = 0;
    const char *b = strstr(xml, ":Body");
    if (!b) b = strstr(xml, "<Body");
    if (!b) return;
    b = strchr(b, '>');
    if (!b) return;
    b = strchr(b, '<');
    if (!b || b[1] == '/') return;
    const char *tag = ++b;
    const char *e = b + strcspn(b, " />\r\n\t");
    const char *colon = memchr(b, ':', (size_t)(e - b));
    char prefix[32] = "";
    if (colon && (size_t)(colon - b) < sizeof prefix) {
        memcpy(prefix, b, (size_t)(colon - b));
        prefix[colon - b] = 0;
        b = colon + 1;
    }
    size_t len = (size_t)(e - b);
    if (len >= n) len = n - 1;
    memcpy(out, b, len);
    out[len] = 0;

    char decl[48];
    if (prefix[0]) snprintf(decl, sizeof decl, "xmlns:%s=", prefix);
    else snprintf(decl, sizeof decl, "xmlns=");
    const char *gt = strchr(tag, '>');
    const char *d = strstr(tag, decl);                  /* declared on the element itself? */
    if (!d || (gt && d > gt)) d = strstr(xml, decl);    /* else on an ancestor (envelope/body) */
    if (!d) return;
    d += strlen(decl);
    char q = *d++;
    const char *de = strchr(d, q);
    if (!de) return;
    len = (size_t)(de - d);
    if (len >= nsn) len = nsn - 1;
    memcpy(ns, d, len);
    ns[len] = 0;
}

/* ================================================================ settings */
static int  cfg_pan_invert, cfg_tilt_invert;
static long cfg_pan_range, cfg_tilt_range;          /* 0 = trust driver limits */
static double presets[NPRESETS][2];
static int  preset_used[NPRESETS];
static double home_pos[2];
static int  cfg_led;                                    /* status light during normal operation */
static char cfg_name[33];                               /* "" = default cctv-<mac4> */
static char cfg_user[33] = "admin", cfg_pass[65];       /* web/API/ONVIF login; empty pass = open */
static int  cfg_managed;                                /* 1 = adopted by an NVR */
static char cfg_nvr_host[65];                           /* managing NVR host name */
static char cfg_nvr_ip[INET_ADDRSTRLEN];                /* managing NVR IPv4 (ACL for /api/ & /onvif/) */
static char cfg_managed_since[32];                      /* UTC timestamp / epoch when adopted */
static char test_peer_ip[INET_ADDRSTRLEN];              /* unit-test peer IP (used only for non-AF_INET fds) */
static void (*adopt_auth_hook)(void);                   /* optional hook (e.g. media_secret_rotate in v0.9) */

static int conf_get_str(const char *key, char *out, size_t n);

/* All of camera.conf, NUL-terminated (malloc'd; NULL with *err = errno, ENOENT = no file yet).
 * onvifd reads the whole file, as S95ssh, cctv-ssh-confirm and the other init scripts do (sed): with
 * a fixed buffer the lines past its end were missed - a restored camera.conf over 4 KiB once had the
 * login off in onvifd's view while S95ssh still read ssh=1, and a rewrite cut the file there. A
 * restore keeps each key once (import_settings), so the file stays at about 3 KiB at most; CONF_MAX
 * only bounds a broken one (the config partition is 384 KiB). */
#define CONF_MAX (1024 * 1024)
static char *conf_read(int *err) {
    int fd = open(CONF_PATH, O_RDONLY);
    *err = 0;
    if (fd < 0) { *err = errno; return NULL; }
    size_t n = 0, cap = 4096;
    char *t = malloc(cap);
    for (;;) {
        if (!t) { *err = ENOMEM; break; }
        if (n + 1 >= cap) {
            char *nt = cap < CONF_MAX ? realloc(t, cap * 2) : NULL;
            if (!nt) { *err = cap < CONF_MAX ? ENOMEM : EFBIG; break; }
            t = nt;
            cap *= 2;
        }
        ssize_t r = read(fd, t + n, cap - 1 - n);
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) { *err = errno; break; }
        if (r == 0) { close(fd); t[n] = 0; return t; }
        n += (size_t)r;
    }
    close(fd);
    free(t);
    return NULL;
}

/* camera name: mDNS <name>.local, DHCP hostname, ONVIF hostname; default cctv-<last 4 of MAC> */
static const char *cam_name(void) {
    static char def[16];
    if (cfg_name[0]) return cfg_name;
    if (strlen(g_mac) >= 17)
        snprintf(def, sizeof def, "cctv-%c%c%c%c", g_mac[12], g_mac[13], g_mac[15], g_mac[16]);
    else
        snprintf(def, sizeof def, "cctv-sd");
    return def;
}

static int valid_name(const char *s) {                  /* DNS label: a-z 0-9 -, 1..32 */
    size_t n = strlen(s);
    if (n < 1 || n > 32 || s[0] == '-' || s[n - 1] == '-') return 0;
    return strspn(s, "abcdefghijklmnopqrstuvwxyz0123456789-") == n;
}

static int valid_nvr_host(const char *s) {              /* NVR hostname / label: 1..64 safe ASCII */
    size_t n = strlen(s);
    if (n < 1 || n > 64) return 0;
    return strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._:-") == n;
}

static int valid_nvr_ip(const char *s) {                /* strict IPv4 */
    struct in_addr a;
    return s[0] && strlen(s) < INET_ADDRSTRLEN && inet_pton(AF_INET, s, &a) == 1;
}

static int valid_managed_since(const char *s) {         /* ISO-8601 UTC or Unix epoch digits */
    size_t n = strlen(s);
    if (n < 1 || n > 31) return 0;
    return strspn(s, "0123456789T:Z+-") == n;
}

static void conf_load(void) {
    cfg_managed = 0;
    cfg_nvr_host[0] = 0;
    cfg_nvr_ip[0] = 0;
    cfg_managed_since[0] = 0;
    FILE *f = fopen(CONF_PATH, "r");
    if (!f) return;
    char line[160], k[64], v[64];
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, " %63[^=# \t] = %63s", k, v) != 2) continue;
        if (!strcmp(k, "pan_invert")) cfg_pan_invert = atoi(v) != 0;
        else if (!strcmp(k, "tilt_invert")) cfg_tilt_invert = atoi(v) != 0;
        else if (!strcmp(k, "pan_range")) cfg_pan_range = atol(v);
        else if (!strcmp(k, "tilt_range")) cfg_tilt_range = atol(v);
        else if (!strcmp(k, "led")) cfg_led = atoi(v) != 0;
        else if (!strcmp(k, "managed")) cfg_managed = atoi(v) != 0;
        else if (!strcmp(k, "home")) sscanf(v, "%lf,%lf", &home_pos[0], &home_pos[1]);
        else if (!strncmp(k, "preset", 6)) {
            int i = atoi(k + 6) - 1;
            if (i >= 0 && i < NPRESETS && sscanf(v, "%lf,%lf", &presets[i][0], &presets[i][1]) == 2)
                preset_used[i] = 1;
        }
    }
    fclose(f);
    char s[80];
    if (conf_get_str("name", s, sizeof s) && valid_name(s)) snprintf(cfg_name, sizeof cfg_name, "%s", s);
    if (conf_get_str("admin_user", s, sizeof s)) snprintf(cfg_user, sizeof cfg_user, "%s", s);
    if (conf_get_str("admin_pass", s, sizeof s)) snprintf(cfg_pass, sizeof cfg_pass, "%s", s);
    if (conf_get_str("nvr_host", s, sizeof s) && valid_nvr_host(s)) snprintf(cfg_nvr_host, sizeof cfg_nvr_host, "%s", s);
    if (conf_get_str("nvr_ip", s, sizeof s) && valid_nvr_ip(s)) snprintf(cfg_nvr_ip, sizeof cfg_nvr_ip, "%s", s);
    if (conf_get_str("managed_since", s, sizeof s) && valid_managed_since(s)) snprintf(cfg_managed_since, sizeof cfg_managed_since, "%s", s);
    if (cfg_managed && !valid_nvr_ip(cfg_nvr_ip)) {
        logmsg("WARNING: camera.conf has managed=1 without valid nvr_ip - ignoring managed mode");
        cfg_managed = 0;
    }
}

/* rewrite one key in camera.conf (write a temp file, then rename: never a torn file). A file that
 * exists but cannot be read is left alone: rewriting it as empty would drop every other setting,
 * the login password too (the API would be open). */
static void conf_persist(const char *key, const char *val) {
    int err;
    char *old = conf_read(&err), *save = NULL;
    if (!old && err != ENOENT) { logmsg("could not save %s: camera.conf unreadable (%s)", key, strerror(err)); return; }
    struct buf nb = { 0 };
    size_t kl = strlen(key);
    int done = 0;
    for (char *line = old ? strtok_r(old, "\n", &save) : NULL; line; line = strtok_r(NULL, "\n", &save)) {
        if (!strncmp(line, key, kl) && (line[kl] == '=' || line[kl] == ' ')) {
            if (val) bprintf(&nb, "%s=%s\n", key, val);
            done = 1;
        } else {
            bprintf(&nb, "%s\n", line);
        }
    }
    if (!done && val) bprintf(&nb, "%s=%s\n", key, val);
    FILE *f = fopen(CONF_PATH ".new", "w");
    if (f) {
        if (nb.n) fwrite(nb.p, 1, nb.n, f);
        fflush(f);
        fsync(fileno(f));
        fclose(f);
        if (rename(CONF_PATH ".new", CONF_PATH) != 0) logmsg("could not save %s: %s", key, strerror(errno));
    } else {
        logmsg("could not save %s: %s", key, strerror(errno));
    }
    free(nb.p);
    free(old);
}

/* Atomically update/remove multiple keys in camera.conf in one temp-file + fsync + rename.
 * Returns 0 on success, -1 if camera.conf could not be read or written (original file untouched). */
struct conf_kv { const char *key; const char *val; };
static int conf_persist_batch(const struct conf_kv *kvs, int nk, int mode0600) {
    int err;
    char *old = conf_read(&err), *save = NULL;
    if (!old && err != ENOENT) { logmsg("atomic conf update failed: camera.conf unreadable (%s)", strerror(err)); return -1; }
    struct buf nb = { 0 };
    int done[16] = { 0 };
    if (nk > 16) { free(old); return -1; }
    for (char *line = old ? strtok_r(old, "\n", &save) : NULL; line; line = strtok_r(NULL, "\n", &save)) {
        int matched = 0;
        for (int i = 0; i < nk; i++) {
            size_t kl = strlen(kvs[i].key);
            if (!strncmp(line, kvs[i].key, kl) && (line[kl] == '=' || line[kl] == ' ')) {
                if (!done[i] && kvs[i].val) bprintf(&nb, "%s=%s\n", kvs[i].key, kvs[i].val);
                done[i] = 1;
                matched = 1;
                break;
            }
        }
        if (!matched) bprintf(&nb, "%s\n", line);
    }
    for (int i = 0; i < nk; i++)
        if (!done[i] && kvs[i].val) bprintf(&nb, "%s=%s\n", kvs[i].key, kvs[i].val);
    int fd = open(CONF_PATH ".new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode0600 ? 0600 : 0644);
    int rc = -1;
    if (fd >= 0) {
        size_t off = 0;
        int wok = 1, closed = 0;
        while (off < nb.n) {
            ssize_t w = write(fd, nb.p + off, nb.n - off);
            if (w <= 0) { if (w < 0 && errno == EINTR) continue; wok = 0; break; }
            off += (size_t)w;
        }
        if (mode0600 && fchmod(fd, 0600) != 0) wok = 0;
        if (wok && fsync(fd) == 0) {
            closed = 1;
            if (close(fd) == 0 && rename(CONF_PATH ".new", CONF_PATH) == 0) rc = 0;
        }
        if (!closed) close(fd);
        if (rc != 0) {
            unlink(CONF_PATH ".new");
            logmsg("atomic conf update failed: %s", strerror(errno));
        }
    } else {
        logmsg("atomic conf update failed: %s", strerror(errno));
    }
    free(nb.p);
    free(old);
    return rc;
}

/* vendor-app options in its RAM config ("Motion Tracking", "Highlight Detection") */
static int app_opt_get(const char *key) {
    char cfg[8192], pat[80];
    if (read_file(APP_CONFIG, cfg, sizeof cfg) < 0) return -1;
    snprintf(pat, sizeof pat, "\"%s\":", key);
    char *p = strstr(cfg, pat);
    return p ? atoi(p + strlen(pat)) : -1;
}

static int app_opt_set(const char *key, int val) {
    char cfg[8192], pat[80];
    int n = read_file(APP_CONFIG, cfg, sizeof cfg);
    if (n < 0) return 0;
    snprintf(pat, sizeof pat, "\"%s\":", key);
    char *p = strstr(cfg, pat);
    if (!p) return 0;
    char *v = p + strlen(pat), *e = v;
    while (*e >= '0' && *e <= '9') e++;
    FILE *f = fopen(APP_CONFIG ".tmp", "w");
    if (!f) return 0;
    fwrite(cfg, 1, (size_t)(v - cfg), f);
    fprintf(f, "%d", val ? 1 : 0);
    fputs(e, f);
    fclose(f);
    return rename(APP_CONFIG ".tmp", APP_CONFIG) == 0;
}

/* replace a string value ("key":"...") in the app's RAM config; 1 = written */
static int app_str_set(const char *key, const char *val) {
    char cfg[8192], pat[80];
    int n = read_file(APP_CONFIG, cfg, sizeof cfg);
    if (n < 0) return 0;
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    char *p = strstr(cfg, pat);
    if (!p) return 0;
    char *v = p + strlen(pat), *e = v;
    while (*e && *e != '"') e += (*e == '\\' && e[1]) ? 2 : 1;
    if (*e != '"') return 0;
    FILE *f = fopen(APP_CONFIG ".tmp", "w");
    if (!f) return 0;
    fwrite(cfg, 1, (size_t)(v - cfg), f);
    fputs(val, f);
    fputs(e, f);
    fclose(f);
    return rename(APP_CONFIG ".tmp", APP_CONFIG) == 0;
}

/* the app's current string value for key ("" if absent) */
static void app_str_get(const char *key, char *out, size_t n) {
    char cfg[8192], pat[80];
    out[0] = 0;
    if (read_file(APP_CONFIG, cfg, sizeof cfg) < 0) return;
    snprintf(pat, sizeof pat, "\"%s\":\"", key);
    char *p = strstr(cfg, pat);
    if (p) { p += strlen(pat); snprintf(out, n, "%.*s", (int)strcspn(p, "\""), p); }
}

/* value of `key=` in camera.conf (last occurrence, read in full: exactly what S95ssh's sed reads) */
static int conf_get_str(const char *key, char *out, size_t n) {
    int err;
    char *conf = conf_read(&err), *save = NULL;
    out[0] = 0;
    if (!conf) return 0;
    size_t kl = strlen(key);
    for (char *line = strtok_r(conf, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
        if (!strncmp(line, key, kl) && line[kl] == '=') snprintf(out, n, "%s", line + kl + 1);
    free(conf);
    return out[0] != 0;
}

/* overlay timezone: a POSIX TZ rule (e.g. CST6CDT,M3.2.0,M11.1.0) handed to the
 * vendor app as $TZ by S99camera (the app renders the time overlay via localtime) */
static int set_tz(char *val) {                          /* val is already URL-decoded */
    if (!val[0] || strlen(val) > 64 || strspn(val, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
                                                   "0123456789<>+-,./:") != strlen(val)) return 0;
    char cur[80];
    if (conf_get_str("tz", cur, sizeof cur) && !strcmp(cur, val)) return 1;
    conf_persist("tz", val);
    setenv("TZ", val, 1);
    tzset();
    logmsg("timezone %s - restarting the vendor app", val);
    if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }
    return 1;
}

/* set an app option, restart the app so it takes effect, remember it in camera.conf */
static int set_feature(const char *what, int on) {
    const char *key = !strcmp(what, "tracking") ? "Motion Tracking" :
                      !strcmp(what, "highlight") ? "Highlight Detection" : NULL;
    if (!key) return 0;
    if (app_opt_get(key) == (on ? 1 : 0)) return 1;          /* already so: nothing to do */
    if (!app_opt_set(key, on)) { logmsg("cannot set %s", key); return 0; }
    conf_persist(what, on ? "1" : "0");
    logmsg("%s %s - restarting the vendor app", what, on ? "on" : "off");
    if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }
    return 1;
}

/* ===================================================================== PTZ */
/* total: the axis' range in steps, the vendor calibration's T (its limits are then -T/2..T/2) */
struct axis { const char *dev; int *invert; long *range_cfg; long total, pos, min, max; int moving; };
static struct axis g_pan = { DEV_PAN, &cfg_pan_invert, &cfg_pan_range, 4096, 0, 0, 0, 0 };
static struct axis g_tilt = { DEV_TILT, &cfg_tilt_invert, &cfg_tilt_range, 896, 0, 0, 0, 0 };
static ms_t ptz_deadline;                               /* 0 = no continuous move running */

static int axis_read(struct axis *a) {
    char b[256], st[16] = "";
    if (read_file(a->dev, b, sizeof b) <= 0) return 0;
    if (sscanf(b, "pos: %ld, status: %15[a-z], limits: [%ld, %ld]", &a->pos, st, &a->min, &a->max) < 2) return 0;
    a->moving = !strcmp(st, "moving");
    return 1;
}

static int axis_write(struct axis *a, const char *cmd) {
    int fd = open(a->dev, O_WRONLY);
    if (fd < 0) return 0;
    ssize_t w = write(fd, cmd, strlen(cmd));
    close(fd);
    return w == (ssize_t)strlen(cmd);
}

/* the driver has limits set (by a calibration). Without limits motor.ko reads back
 * [-2147483648, 2147483647]: the span is computed in 64 bits - in the camera's 32-bit long it
 * overflowed to -1, passed the check, and a move then went for INT_MAX steps */
static int axis_has_limits(const struct axis *a) {
    long long span = (long long)a->max - (long long)a->min;
    return span > 0 && span < 10000000LL;
}

static void axis_range(const struct axis *a, long *lo, long *hi) {
    if (*a->range_cfg > 0) { *lo = -*a->range_cfg / 2; *hi = *a->range_cfg / 2; return; }
    if (axis_has_limits(a)) { *lo = a->min; *hi = a->max; return; }
    long w = a->total / 2 < 1000 ? a->total / 2 : 1000; /* no limits known (the zero may be anywhere): */
    *lo = -w; *hi = w;                                   /* stay conservative - tilt +-448 (its half), pan +-1000 */
}

static unsigned speed_period(double v) {               /* step period in us; driver minimum 500 */
    v = fabs(v);
    if (v > 1) v = 1;
    return 500u + (unsigned)((1.0 - v) * 3500.0);
}

static void axis_goto_steps(struct axis *a, long target, unsigned period) {
    long lo, hi;
    axis_range(a, &lo, &hi);
    if (target < lo) target = lo;
    if (target > hi) target = hi;
    char c[48];
    snprintf(c, sizeof c, "2 %ld,%u", target - a->pos, period);  /* '2' = new move, overrides */
    axis_write(a, c);
}

static void axis_continuous(struct axis *a, double v) {
    if (fabs(v) < 0.01) { axis_write(a, "3"); return; }
    if (!axis_read(a)) return;
    long lo, hi;
    axis_range(a, &lo, &hi);
    int positive = (v > 0) ^ (*a->invert != 0);
    axis_goto_steps(a, positive ? hi : lo, speed_period(v));
}

static void axis_absolute(struct axis *a, double norm, double speed) {
    if (!axis_read(a)) return;
    if (norm < -1) norm = -1;
    if (norm > 1) norm = 1;
    if (*a->invert) norm = -norm;
    long lo, hi;
    axis_range(a, &lo, &hi);
    axis_goto_steps(a, lo + (long)((norm + 1.0) / 2.0 * (double)(hi - lo)), speed_period(speed));
}

static void axis_relative(struct axis *a, double delta, double speed) {
    if (!axis_read(a)) return;
    long lo, hi;
    axis_range(a, &lo, &hi);
    long steps = (long)(delta * (double)(hi - lo) / 2.0);
    if (*a->invert) steps = -steps;
    axis_goto_steps(a, a->pos + steps, speed_period(speed));
}

static double axis_norm(struct axis *a) {
    long lo, hi;
    axis_range(a, &lo, &hi);
    if (hi <= lo) return 0;
    double n = 2.0 * (double)(a->pos - lo) / (double)(hi - lo) - 1.0;
    if (*a->invert) n = -n;
    return n < -1 ? -1 : n > 1 ? 1 : n;
}

static void ptz_stop(void) {
    axis_write(&g_pan, "3");
    axis_write(&g_tilt, "3");
    ptz_deadline = 0;
}

static void ptz_goto(double x, double y, double speed) {
    axis_absolute(&g_pan, x, speed);
    axis_absolute(&g_tilt, y, speed);
}

static void ptz_continuous(double vx, double vy, long timeout_ms) {
    axis_continuous(&g_pan, vx);
    axis_continuous(&g_tilt, vy);
    ptz_deadline = (fabs(vx) < 0.01 && fabs(vy) < 0.01) ? 0 : now_ms() + (timeout_ms > 0 ? timeout_ms : PTZ_TIMEOUT_MS);
}

/* ---------------------------------------------- pan/tilt end-stop calibration */
/* The vendor app calibrates both axes when it starts - only if /tmp/booted is missing then
 * (swann_2505ac main() 0x15420: access("/tmp/booted") < 0 -> 0x188bc, which runs the thread
 * 0x17cbc and joins it). 0x17cbc calls 0x17b4c for axis 0 (tilt, /dev/stepper0), then axis 1
 * (pan, /dev/stepper1), with its table at 0x7aa51c (1500 us/step; 896 / 4096 steps). Per axis:
 *     "5 0"            no limits
 *     "0 T,1500"       T steps towards +: into the end stop (the stepper slips there)
 *     wait             msleep(500), then read "pos: N, status: ..." until not "moving" (0x17ac4)
 *     "0 -T/2,1500"    back to the middle
 *     wait
 *     "4"              position := 0
 *     "5 T"            limits -T/2 .. T/2
 * It would write /tmp/booted itself ("echo 123 > /tmp/booted" in init_normal_mode), but through
 * cmd_exe (TCP 127.0.0.1:9958, removed in cctv-sd): so it calibrated at EVERY start (tz, label,
 * tracking changes). With /tmp/booted made before the app starts (S98tuning) it never does;
 * onvifd does it instead, once per boot, as a non-blocking state machine in the main loop (the
 * loop feeds the hardware watchdog). The same commands, as '2' moves (motor.ko parses '0' and
 * '2' alike; '2' is its documented "new move, overrides"); every move must end exactly where it
 * should - a wrong position means another writer (the app's tracking): the axis is redone, at
 * most CAL_TRIES times; each move has a deadline (a motor that never reports idle); PTZ moves are
 * refused meanwhile (absolute targets wait for the end).
 * camera.conf ptz_calibrate: auto (default) = at start when /tmp/booted exists (the app's own
 * calibration is off), app = never at start (the vendor app calibrates: S98tuning then leaves
 * /tmp/booted away), off = nobody at start, so pan/tilt have no soft limits until a run is asked
 * for. POST /api/ptz/calibrate works in every mode.
 * Bounds - every run grinds the + end stops: onvifd starts at most CAL_AUTO_MAX runs by itself in
 * a boot, the one at start and, if that failed or did not finish, one more (CAL_GAP_MS after the
 * failure, or at the next onvifd start). Each is counted in CAL_STATE (tmpfs: this boot) before its
 * first motor command, so an onvifd that dies during its run again and again (S99onvif respawns
 * it, and each new one feeds the watchdog) cannot keep driving into the end stops. A run asked for
 * waits until CAL_GAP_MS after the end of the run before. CAL_STATE also hands the last result to
 * a respawned onvifd: "<state> <runs by itself> <auto|api> <time>\n<message>". */
#define CAL_STATE     "/tmp/cctv_ptz_cal"          /* S98tuning greps onvifd for this name: keep it */
#define APP_BOOTED    "/tmp/booted"                /* checked by the vendor app when it starts */
#define CAL_US        1500                         /* step period of the vendor calibration, us */
#define CAL_POLL_MS   250L                         /* status poll while a move runs (vendor: 500) */
#define CAL_SETTLE_MS 300L                         /* pause after a move ended (vendor: 0-500 ms) */
#define CAL_RETRY_MS  1000L                        /* pause before an axis is redone */
#define CAL_TRIES     3                            /* tries per axis in one run */
#define CAL_MAX_MS    180000L                      /* backstop for the whole run */
#define CAL_AUTO_MAX  2                            /* runs onvifd starts by itself in a boot */
#define CAL_GAP_MS    60000L                       /* end of a run -> the next one (asked for / its retry) */
#define CAL_MSG_N     400                          /* the longest message is about 320 */

enum { CAL_BEGIN, CAL_TO_STOP, CAL_TO_MID_GO, CAL_TO_MID };
static const char *const CAL_STEP[] = { "starting", "to the end stop", "at the end stop", "to the middle" };
static const struct { struct axis *a; const char *name; } cal_ax[2] = { { &g_tilt, "tilt" }, { &g_pan, "pan" } };
enum { CAL_R_NONE, CAL_R_OK, CAL_R_FAILED, CAL_R_ABORTED, CAL_R_RUNNING };   /* RUNNING: in CAL_STATE only */
static const char *const CAL_RES[] = { "none", "ok", "failed", "aborted", "running" };
static int  cal_running, cal_axis, cal_phase, cal_tries, cal_result;
static int  cal_by_api, cal_auto_n;                /* the last run was asked for / runs started by itself */
static int  cal_touched, cal_moved;                /* bit per axis: this run cleared its limits / moved it */
static long cal_expect, cal_prev_min[2], cal_prev_max[2];
static ms_t cal_next, cal_move_until, cal_started, cal_until, cal_last_ms, cal_end_ms, cal_retry_at;
static long cal_gap_ms = CAL_GAP_MS;               /* CCTV_PTZ_CAL_GAP_MS may shorten it (tests) */
static char cal_msg[CAL_MSG_N], cal_mode[8] = "auto", cal_at[32];
static int  cal_back_set, cal_queued;              /* afterwards: queued target, else back, else home */
static double cal_back[2], cal_q[3];

static void cal_mode_load(void) {
    char v[16];
    conf_get_str("ptz_calibrate", v, sizeof v);
    snprintf(cal_mode, sizeof cal_mode, "%s", !strcmp(v, "app") || !strcmp(v, "off") ? v : "auto");
}

static long cal_deadline_ms(long steps) {          /* motor.ko: ~1.6 ms per step at 1500 us; the */
    return labs(steps) * CAL_US * 22 / 10000 + 3000; /* other motor's move may run first: 2.2x + 3 s */
}

__attribute__((format(printf, 1, 2))) static void cal_note(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(cal_msg, sizeof cal_msg, fmt, ap);
    va_end(ap);
    logmsg("ptz: %s", cal_msg);
}

/* CAL_STATE, written whole (a new file renamed over the old one) */
static int cal_save(int state) {
    char b[CAL_MSG_N + 80];
    int n = snprintf(b, sizeof b, "%s %d %s %s\n%s\n", CAL_RES[state], cal_auto_n, cal_by_api ? "api" : "auto",
                     cal_at[0] ? cal_at : "-", cal_msg);
    if (n < 0) return 0;
    if ((size_t)n >= sizeof b) n = (int)sizeof b - 1;
    int fd = open(CAL_STATE ".new", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
    if (fd < 0) return 0;
    int ok = write(fd, b, (size_t)n) == (ssize_t)n;
    close(fd);
    if (ok && rename(CAL_STATE ".new", CAL_STATE) == 0) return 1;
    unlink(CAL_STATE ".new");
    logmsg("ptz: cannot write " CAL_STATE);
    return 0;
}

/* the last run of this boot as an earlier onvifd left it: CAL_R_* (NONE: no file), -1 unreadable */
static int cal_load(char *msg, size_t mn) {
    char b[CAL_MSG_N + 80], st[12], by[8], at[32];
    int n, r;
    msg[0] = 0;
    if (access(CAL_STATE, F_OK) != 0) return CAL_R_NONE;
    if (read_file(CAL_STATE, b, sizeof b) <= 0 || sscanf(b, "%11s %d %7s %31s", st, &n, by, at) != 4 ||
        n < 0 || n > 1000 || (strcmp(by, "auto") && strcmp(by, "api"))) return -1;
    for (r = CAL_R_OK; r <= CAL_R_RUNNING && strcmp(st, CAL_RES[r]); r++) {}
    if (r > CAL_R_RUNNING) return -1;
    cal_auto_n = n;
    cal_by_api = !strcmp(by, "api");
    snprintf(cal_at, sizeof cal_at, "%s", strcmp(at, "-") ? at : "");
    const char *m = strchr(b, '\n');
    if (m) snprintf(msg, mn, "%.*s", (int)strcspn(m + 1, "\n"), m + 1);
    return r;
}

/* why onvifd does not calibrate by itself (NULL: it does) */
static const char *cal_auto_block(void) {
    if (!strcmp(cal_mode, "app")) return "the vendor app calibrates at its start (ptz_calibrate=app)";
    if (!strcmp(cal_mode, "off"))
        return "ptz_calibrate=off - pan/tilt have no soft limits until Calibrate Pan/Tilt (web page) or "
               "POST /api/ptz/calibrate runs it";
    if (access(APP_BOOTED, F_OK) != 0) return "the vendor app calibrates at its start (" APP_BOOTED " is missing)";
    return NULL;
}

static int cal_start(ms_t now, const char *why, int by_api) {
    if (cal_running || (!by_api && cal_auto_n >= CAL_AUTO_MAX)) return 0;
    cal_retry_at = 0;                                /* (a run now replaces a waiting retry) */
    cal_by_api = by_api;
    if (!by_api) cal_auto_n++;
    utc_str(time(NULL), cal_at, sizeof cal_at);
    cal_note("calibrating (%s): tilt, then pan - each into its end stop and back to the middle", why);
    if (!cal_save(CAL_R_RUNNING) && !by_api) {       /* counted before the first motor command */
        cal_auto_n = CAL_AUTO_MAX;
        cal_result = CAL_R_FAILED;
        cal_note("not calibrating by itself: " CAL_STATE " cannot be written, so a restarted onvifd could not "
                 "count the runs - Calibrate Pan/Tilt (web page) or POST /api/ptz/calibrate runs it");
        return 0;
    }
    /* afterwards back to this view if the position is known now (both axes have limits) */
    cal_back_set = axis_read(&g_pan) && axis_read(&g_tilt) && axis_has_limits(&g_pan) && axis_has_limits(&g_tilt);
    if (cal_back_set) { cal_back[0] = axis_norm(&g_pan); cal_back[1] = axis_norm(&g_tilt); }
    cal_queued = 0;
    ptz_deadline = 0;
    axis_write(&g_pan, "3");                         /* none of our own moves keeps running */
    axis_write(&g_tilt, "3");
    cal_running = 1;
    cal_axis = 0;
    cal_phase = CAL_BEGIN;
    cal_tries = 1;
    cal_touched = cal_moved = 0;
    cal_started = cal_next = now;
    cal_until = now + CAL_MAX_MS;
    return 1;
}

static void cal_end(ms_t now, int result) {
    cal_running = 0;
    cal_result = result;
    cal_last_ms = now - cal_started;
    cal_end_ms = now;
    utc_str(time(NULL), cal_at, sizeof cal_at);
}

/* failed or aborted: stop the axis being calibrated. Its zero is lost once this run sent it a
 * move into the end stop; before that only "5 0" ran and its old limits go back. An axis whose
 * turn had not come was not touched. A failed run of its own is tried once more, later. */
static void cal_stop(ms_t now, int result, const char *why) {
    int i = cal_axis, bit = 1 << cal_axis;
    struct axis *a = cal_ax[i].a;
    const char *fate = "was not touched";
    if (cal_touched & bit) {
        axis_write(a, "3");
        fate = "has no limits until it is calibrated again";
        if (!(cal_moved & bit)) {
            long m = cal_prev_max[i];
            fate = "has no limits (it had none before)";
            if (m > 0 && cal_prev_min[i] == -m && m < 5000000L) {
                char c[32];
                snprintf(c, sizeof c, "5 %ld", 2 * m);
                fate = axis_write(a, c) ? "keeps its limits" : "has no limits (they could not be set back)";
            }
        }
    }
    cal_end(now, result);
    cal_queued = 0;
    char more[160] = "";
    int retry = 0;
    if (result == CAL_R_FAILED && !cal_by_api && !cal_auto_block()) {
        if (cal_auto_n < CAL_AUTO_MAX) retry = 1;
        else snprintf(more, sizeof more, " - %d runs by itself in this boot did not succeed: Calibrate Pan/Tilt "
                      "(web page) or POST /api/ptz/calibrate runs it", cal_auto_n);
    }
    cal_note("calibration %s after %.1f s: %s - %s %s%s", result == CAL_R_ABORTED ? "aborted" : "FAILED",
             (double)cal_last_ms / 1000.0, why, cal_ax[i].name, fate, more);
    cal_save(result);
    if (retry) {
        cal_retry_at = now + cal_gap_ms;
        logmsg("ptz: onvifd tries once more in %ld s", cal_gap_ms / 1000);
    }
}

__attribute__((format(printf, 2, 3))) static void cal_fail(ms_t now, const char *fmt, ...) {
    char why[200];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(why, sizeof why, fmt, ap);
    va_end(ap);
    cal_stop(now, CAL_R_FAILED, why);
}

/* a move ended in the wrong place, or zero/limits did not take: someone else wrote to the motor */
static void cal_retry(ms_t now, const char *what) {
    axis_write(cal_ax[cal_axis].a, "3");
    if (++cal_tries > CAL_TRIES) {
        cal_fail(now, "%s %s on each of %d tries (another program moving the motor?)", cal_ax[cal_axis].name, what, CAL_TRIES);
        return;
    }
    logmsg("ptz: %s %s - another program moved the motor? %s again (try %d of %d)", cal_ax[cal_axis].name, what,
           cal_ax[cal_axis].name, cal_tries, CAL_TRIES);
    cal_phase = CAL_BEGIN;
    cal_next = now + CAL_RETRY_MS;
}

static void cal_done(ms_t now) {
    cal_end(now, CAL_R_OK);
    double x = home_pos[0], y = home_pos[1];
    const char *to = "home";
    if (cal_queued) { x = cal_q[0]; y = cal_q[1]; to = "the position asked for meanwhile"; }
    else if (cal_back_set) { x = cal_back[0]; y = cal_back[1]; to = "the view from before"; }
    cal_note("calibrated in %.1f s (pan -2048..2048, tilt -448..448 steps) - now to %s (%.3f, %.3f)",
             (double)cal_last_ms / 1000.0, to, x, y);
    cal_save(CAL_R_OK);
    if (fabs(x) > 0.0005 || fabs(y) > 0.0005) ptz_goto(x, y, cal_queued ? cal_q[2] : 1);
    cal_queued = 0;
}

/* one step of the calibration (or the start of a retry that is due); called from the main loop,
 * never waits */
static void cal_service(ms_t now) {
    if (!cal_running) {
        if (cal_retry_at && now >= cal_retry_at) {
            cal_retry_at = 0;
            const char *no = cal_auto_block();       /* (the setting may have changed meanwhile) */
            if (no) logmsg("ptz: no second try: %s", no);
            else cal_start(now, "once more by itself: the run before failed", 0);
        }
        return;
    }
    if (now < cal_next) return;
    if (now > cal_until) { cal_fail(now, "not done after %ld s", CAL_MAX_MS / 1000); return; }
    int i = cal_axis, bit = 1 << cal_axis;
    struct axis *a = cal_ax[i].a;
    long T = a->total;
    const char *nm = cal_ax[i].name;
    char c[96];
    switch (cal_phase) {
    case CAL_BEGIN:
        if (!axis_read(a)) { cal_fail(now, "%s motor %s not available", nm, a->dev); return; }
        if (!(cal_touched & bit)) { cal_prev_min[i] = a->min; cal_prev_max[i] = a->max; }  /* before this run */
        cal_touched |= bit;
        snprintf(c, sizeof c, "2 %ld,%d", T, CAL_US);
        if (!axis_write(a, "5 0") || !axis_read(a)) { cal_fail(now, "%s motor %s: cannot clear its limits", nm, a->dev); return; }
        if (!axis_write(a, c)) { cal_fail(now, "%s motor %s: the move was not taken", nm, a->dev); return; }
        cal_moved |= bit;
        cal_expect = a->pos + T;
        cal_move_until = now + cal_deadline_ms(T);
        cal_phase = CAL_TO_STOP;
        cal_next = now + CAL_POLL_MS;
        return;
    case CAL_TO_MID_GO:
        snprintf(c, sizeof c, "2 %ld,%d", -T / 2, CAL_US);
        if (!axis_write(a, c)) { cal_fail(now, "%s motor %s: the move was not taken", nm, a->dev); return; }
        cal_expect -= T / 2;
        cal_move_until = now + cal_deadline_ms(T / 2);
        cal_phase = CAL_TO_MID;
        cal_next = now + CAL_POLL_MS;
        return;
    default:                                         /* CAL_TO_STOP, CAL_TO_MID: wait for the end */
        if (!axis_read(a)) { cal_fail(now, "%s motor %s: status not readable", nm, a->dev); return; }
        if (a->moving) {
            if (now > cal_move_until) {
                cal_fail(now, "%s still moving %ld s after the move %s began (motor stuck?)", nm,
                         (long)(cal_deadline_ms(cal_phase == CAL_TO_STOP ? T : T / 2) / 1000), CAL_STEP[cal_phase]);
                return;
            }
            cal_next = now + CAL_POLL_MS;
            return;
        }
        if (a->pos != cal_expect) {
            snprintf(c, sizeof c, "move %s ended at %ld, not %ld", CAL_STEP[cal_phase], a->pos, cal_expect);
            cal_retry(now, c);
            return;
        }
        if (cal_phase == CAL_TO_STOP) {
            cal_phase = CAL_TO_MID_GO;
            cal_next = now + CAL_SETTLE_MS;
            return;
        }
        /* in the middle: zero it and set the limits at once, as the vendor app does */
        snprintf(c, sizeof c, "5 %ld", T);
        if (!axis_write(a, "4") || !axis_write(a, c) || !axis_read(a) || a->pos != 0 || a->min != -T / 2 || a->max != T / 2) {
            cal_retry(now, "zero / limits did not take");
            return;
        }
        logmsg("ptz: %s calibrated: limits [%ld, %ld] steps, zero = the middle", nm, a->min, a->max);
        if (++cal_axis == 2) { cal_done(now); return; }
        cal_phase = CAL_BEGIN;
        cal_tries = 1;
        cal_next = now + CAL_SETTLE_MS;
        return;
    }
}

/* at start: by itself only when the vendor app's calibration is off, once per boot (twice if the
 * first run did not succeed); a respawned onvifd takes over the state of the last run */
static void cal_boot(ms_t now) {
    char prev[CAL_MSG_N], what[CAL_MSG_N], wn[96];
    cal_mode_load();
    int last = cal_load(prev, sizeof prev);
    const char *no = cal_auto_block();
    if (last < 0) {                                  /* cannot tell what ran: never by itself */
        cal_auto_n = CAL_AUTO_MAX;
        cal_result = CAL_R_FAILED;
        cal_note("not at start: " CAL_STATE " is unreadable, so what ran in this boot is unknown - Calibrate "
                 "Pan/Tilt (web page) or POST /api/ptz/calibrate runs it");
        return;
    }
    if (last == CAL_R_OK) {
        cal_result = CAL_R_OK;
        cal_note("calibrated earlier in this boot (%s) - not again", cal_at[0] ? cal_at : "time unknown");
        return;
    }
    if (last == CAL_R_NONE) {                        /* the first onvifd of this boot */
        if (no) cal_note("not at start: %s", no);
        else cal_start(now, "at start, the vendor app's calibration is off", 0);
        return;
    }
    /* the last run failed, was aborted, or did not finish (onvifd died during it) */
    cal_result = last == CAL_R_ABORTED ? CAL_R_ABORTED : CAL_R_FAILED;
    if (last == CAL_R_RUNNING)
        snprintf(what, sizeof what, "the calibration begun at %s did not finish (onvifd restarted during it)", cal_at);
    else
        snprintf(what, sizeof what, "earlier in this boot (%s): %s", cal_at, prev);
    snprintf(wn, sizeof wn, "%d runs by itself in this boot did not succeed", cal_auto_n);
    const char *why_not = last == CAL_R_ABORTED ? "it was stopped by request" :
                          cal_by_api ? "it was asked for (only runs onvifd started itself are repeated)" :
                          no ? no : cal_auto_n >= CAL_AUTO_MAX ? wn : NULL;
    if (!why_not) {
        logmsg("ptz: %s", what);
        cal_start(now, "at start, once more: the run before did not succeed", 0);
        return;
    }
    if (last == CAL_R_RUNNING) {                     /* its last move may still run into an end stop */
        axis_write(&g_pan, "3");
        axis_write(&g_tilt, "3");
    }
    cal_note("%s - not at start: %s%s", what, why_not, strstr(what, "/api/ptz/calibrate") ? "" :
             " - Calibrate Pan/Tilt (web page) or POST /api/ptz/calibrate runs it");
}

static void cal_json(struct buf *b) {
    char m[CAL_MSG_N + 64];
    ms_t now = now_ms();
    if (!cal_running && cal_retry_at)
        snprintf(m, sizeof m, "%s - onvifd tries once more in %ld s", cal_msg, (long)((cal_retry_at - now + 999) / 1000));
    else
        snprintf(m, sizeof m, "%s", cal_msg);
    bprintf(b, "{\"state\":\"%s\",\"mode\":\"%s\",\"msg\":", cal_running ? "running" : CAL_RES[cal_result], cal_mode);
    json_str(b, m);
    if (cal_running)
        bprintf(b, ",\"axis\":\"%s\",\"step\":\"%s\",\"try\":%d,\"elapsed_s\":%.1f", cal_ax[cal_axis].name,
                CAL_STEP[cal_phase], cal_tries, (double)(now - cal_started) / 1000.0);
    else
        bprintf(b, ",\"last_s\":%.1f", (double)cal_last_ms / 1000.0);
    if (!cal_running && cal_retry_at) bprintf(b, ",\"retry_in_s\":%ld", (long)((cal_retry_at - now + 999) / 1000));
    bprintf(b, ",\"auto_runs\":%d,\"queued\":%s,\"at\":", cal_auto_n, cal_queued ? "true" : "false");
    json_str(b, cal_at);
    bprintf(b, "}");
}

/* PTZ requests while the calibration runs: absolute targets wait for its end (the last one
 * wins), Stop drops a waiting one; everything else is refused (caller's reply) */
static void ptz_goto_req(double x, double y, double speed) {
    if (!cal_running) { ptz_goto(x, y, speed); return; }
    cal_queued = 1;
    cal_q[0] = x;
    cal_q[1] = y;
    cal_q[2] = speed;
    logmsg("ptz: move to (%.3f, %.3f) waits for the end of the calibration", x, y);
}

static void ptz_stop_req(void) {
    if (!cal_running) { ptz_stop(); return; }
    if (cal_queued) logmsg("ptz: stop - the move waiting for the end of the calibration is dropped");
    cal_queued = 0;
}

/* abort: a running calibration, else a waiting retry (then none by itself in this boot any more).
 * Returns 1 / 2 for these, 0 if nothing was waiting. */
static int cal_abort(ms_t now) {
    if (cal_running) {
        char why[80];
        snprintf(why, sizeof why, "stopped by request (%s, %s)", cal_ax[cal_axis].name, CAL_STEP[cal_phase]);
        cal_stop(now, CAL_R_ABORTED, why);
        return 1;
    }
    if (!cal_retry_at) return 0;
    cal_retry_at = 0;
    cal_auto_n = CAL_AUTO_MAX;
    size_t l = strlen(cal_msg);
    snprintf(cal_msg + l, sizeof cal_msg - l, " - its second try was cancelled by request");
    logmsg("ptz: the second try is cancelled by request");
    cal_save(cal_result);
    return 2;
}

/* ================================================================== events */
/* kind: 0 = video analytics (vendor NPU), 1 = audio, 2 = external sensor pushed in through
 * POST /api/event (e.g. a mmWave fall / presence radar) - published as ONVIF digital
 * inputs (tns1:Device/Trigger/DigitalInput, InputToken = rule), which NVRs and Home
 * Assistant already map to one binary sensor per input */
struct topic { const char *path, *item, *rule, *api; int kind, active; ms_t until; };
static struct topic topics[] = {
    { "tns1:RuleEngine/CellMotionDetector/Motion",   "IsMotion",        "MotionDetectorRule", "motion",   0, 0, 0 },
    { "tns1:RuleEngine/MyRuleDetector/PeopleDetect",  "State",           "PeopleDetectRule",   "person",   0, 0, 0 },
    { "tns1:RuleEngine/MyRuleDetector/DogCatDetect",  "State",           "DogCatDetectRule",   "pet",      0, 0, 0 },
    { "tns1:RuleEngine/MyRuleDetector/VehicleDetect", "State",           "VehicleDetectRule",  "vehicle",  0, 0, 0 },
    { "tns1:AudioAnalytics/Audio/DetectedSound",      "IsSoundDetected", "SoundDetectRule",    "sound",    1, 0, 0 },
    { "tns1:Device/Trigger/DigitalInput",             "LogicalState",    "fall",               "fall",     2, 0, 0 },
    { "tns1:Device/Trigger/DigitalInput",             "LogicalState",    "presence",           "presence", 2, 0, 0 },
};
#define NTOPICS ((int)(sizeof topics / sizeof *topics))

struct msg { unsigned seq; int topic, value; time_t utc; };
static struct msg ring[RING];
static unsigned seq_next = 1;

struct sub { int used, need_init; unsigned id, last_seq; ms_t expires; };
static struct sub subs[NSUBS];
static unsigned sub_id_next = 1;

struct pull { int fd, sub, limit; ms_t deadline; char ip[INET_ADDRSTRLEN]; };
static struct pull pulls[NPULLS];

static void emit(int t, int value) {
    struct msg *m = &ring[seq_next % RING];
    m->seq = seq_next++;
    m->topic = t;
    m->value = value;
    m->utc = time(NULL);
}

static void trigger(int t) {
    ms_t now = now_ms();
    if (!topics[t].active) { topics[t].active = 1; emit(t, 1); }
    topics[t].until = now + EVENT_HOLD_MS;
}

/* external sensor event: state 1 = active for hold_ms (renewed by repeats), 0 = clear now */
static int ext_event(const char *api, int state, long hold_ms) {
    for (int t = 0; t < NTOPICS; t++) {
        if (topics[t].kind != 2 || strcmp(topics[t].api, api)) continue;
        if (state) {
            if (!topics[t].active) { topics[t].active = 1; emit(t, 1); }
            topics[t].until = now_ms() + (hold_ms > 0 ? hold_ms : 60000L);
        } else if (topics[t].active) {
            topics[t].active = 0;
            emit(t, 0);
        }
        return 1;
    }
    return 0;
}

static void events_expire(void) {
    ms_t now = now_ms();
    for (int t = 0; t < NTOPICS; t++)
        if (topics[t].active && now > topics[t].until) { topics[t].active = 0; emit(t, 0); }
    for (int i = 0; i < NSUBS; i++)
        if (subs[i].used && now > subs[i].expires) subs[i].used = 0;
}

/* recent raw detection events, for the debug page */
struct hist { time_t t; char name[24]; };
static struct hist hist[20];
static int hist_n;

static void on_app_event(const char *name) {
    /* StreamOn / StreamOff are the vendor app's notes on RTSP clients coming and going - onvifd's own
     * health probe below included - not detections. Kept out of the 20-entry history: they used to arrive
     * every 30 s and pushed real person/motion events out of /api/debug within minutes. */
    if (!strncmp(name, "StreamOn", 8) || !strncmp(name, "StreamOff", 9)) return;
    struct hist *h = &hist[hist_n++ % 20];
    h->t = time(NULL);
    snprintf(h->name, sizeof h->name, "%.*s", (int)strcspn(name, " \r\n\x1b"), name);
    if (!strncmp(name, "HumanDetection", 14))      { trigger(1); trigger(0); }
    else if (!strncmp(name, "PetDetection", 12))   { trigger(2); trigger(0); }
    else if (!strncmp(name, "CarDetection", 12))   { trigger(3); trigger(0); }
    else if (!strncmp(name, "SoundDetection", 14)) { trigger(4); }
    else if (!strncmp(name, "MotionDetection", 15) || !strncmp(name, "PirDetection", 12)) trigger(0);
}

/* follow the vendor app's log (svlogd rotates "current": detect a new inode / shrink) */
static FILE *app_log_fp;
static ino_t log_ino;
static void log_follow(void) {
    struct stat st;
    if (stat(APP_LOG, &st) != 0) { if (app_log_fp) { fclose(app_log_fp); app_log_fp = NULL; } return; }
    if (app_log_fp && (st.st_ino != log_ino || st.st_size < ftell(app_log_fp))) { fclose(app_log_fp); app_log_fp = NULL; }
    if (!app_log_fp) {
        int first = log_ino == 0;
        app_log_fp = fopen(APP_LOG, "r");
        if (!app_log_fp) return;
        log_ino = st.st_ino;
        if (first) fseek(app_log_fp, 0, SEEK_END);                     /* skip history at start-up */
    }
    char line[512];
    while (fgets(line, sizeof line, app_log_fp)) {
        char *e = strstr(line, "EVENT - ");
        if (e) on_app_event(e + 8);
    }
    clearerr(app_log_fp);
}

static void notification_xml(struct buf *b, int t, int value, time_t utc, const char *op) {
    char ts[32];
    utc_str(utc, ts, sizeof ts);
    bprintf(b, "<wsnt:NotificationMessage><wsnt:Topic Dialect=\"http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet\">"
               "%s</wsnt:Topic><wsnt:Message><tt:Message UtcTime=\"%s\" PropertyOperation=\"%s\"><tt:Source>",
            topics[t].path, ts, op);
    if (topics[t].kind == 2) {
        bprintf(b, "<tt:SimpleItem Name=\"InputToken\" Value=\"%s\"/></tt:Source>", topics[t].rule);
    } else {
        if (topics[t].kind == 1)
            bprintf(b, "<tt:SimpleItem Name=\"AudioSourceConfigurationToken\" Value=\"ASC_1\"/>");
        else
            bprintf(b, "<tt:SimpleItem Name=\"VideoSourceConfigurationToken\" Value=\"VSC_1\"/>"
                       "<tt:SimpleItem Name=\"VideoAnalyticsConfigurationToken\" Value=\"VAC_1\"/>");
        bprintf(b, "<tt:SimpleItem Name=\"Rule\" Value=\"%s\"/></tt:Source>", topics[t].rule);
    }
    bprintf(b, "<tt:Data><tt:SimpleItem Name=\"%s\" Value=\"%s\"/></tt:Data></tt:Message></wsnt:Message>"
               "</wsnt:NotificationMessage>", topics[t].item, value ? "true" : "false");
}

static int sub_find(unsigned id) {
    for (int i = 0; i < NSUBS; i++) if (subs[i].used && subs[i].id == id) return i;
    int best = -1;                                      /* no id given: newest subscription */
    for (int i = 0; i < NSUBS; i++) if (subs[i].used && (best < 0 || subs[i].id > subs[best].id)) best = i;
    return id ? -1 : best;
}

static int sub_pending(int s) {
    return subs[s].need_init || subs[s].last_seq + 1 < seq_next;
}

static void pull_response(struct buf *b, int s, int limit) {
    char now[32], term[32];
    time_t t = time(NULL);
    utc_str(t, now, sizeof now);
    utc_str(t + (subs[s].expires - now_ms()) / 1000, term, sizeof term);
    bprintf(b, "<tev:PullMessagesResponse><tev:CurrentTime>%s</tev:CurrentTime><tev:TerminationTime>%s</tev:TerminationTime>",
            now, term);
    int n = 0;
    if (subs[s].need_init) {
        for (int i = 0; i < NTOPICS; i++) notification_xml(b, i, topics[i].active, t, "Initialized");
        subs[s].need_init = 0;
    }
    if (seq_next - subs[s].last_seq > RING) subs[s].last_seq = seq_next - RING;   /* overrun: skip oldest */
    while (subs[s].last_seq + 1 < seq_next && n < limit) {
        struct msg *m = &ring[(subs[s].last_seq + 1) % RING];
        notification_xml(b, m->topic, m->value, m->utc, "Changed");
        subs[s].last_seq++;
        n++;
    }
    bprintf(b, "</tev:PullMessagesResponse>");
}

/* ===================================================================== SOAP */
static const char *ENV_HEAD =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
    "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://www.w3.org/2003/05/soap-envelope\""
    " xmlns:xs=\"http://www.w3.org/2001/XMLSchema\""
    " xmlns:wsa5=\"http://www.w3.org/2005/08/addressing\""
    " xmlns:wsnt=\"http://docs.oasis-open.org/wsn/b-2\""
    " xmlns:wstop=\"http://docs.oasis-open.org/wsn/t-1\""
    " xmlns:tns1=\"http://www.onvif.org/ver10/topics\""
    " xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\""
    " xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\""
    " xmlns:tptz=\"http://www.onvif.org/ver20/ptz/wsdl\""
    " xmlns:tev=\"http://www.onvif.org/ver10/events/wsdl\""
    " xmlns:tt=\"http://www.onvif.org/ver10/schema\""
    " xmlns:ter=\"http://www.onvif.org/ver10/error\"><SOAP-ENV:Body>";
static const char *ENV_TAIL = "</SOAP-ENV:Body></SOAP-ENV:Envelope>";

static const char *MULTICAST =
    "<tt:Multicast><tt:Address><tt:Type>IPv4</tt:Type><tt:IPv4Address>0.0.0.0</tt:IPv4Address>"
    "</tt:Address><tt:Port>0</tt:Port><tt:TTL>1</tt:TTL><tt:AutoStart>false</tt:AutoStart></tt:Multicast>";

#define SP_POS   "http://www.onvif.org/ver10/tptz/PanTiltSpaces/PositionGenericSpace"
#define SP_TRANS "http://www.onvif.org/ver10/tptz/PanTiltSpaces/TranslationGenericSpace"
#define SP_VEL   "http://www.onvif.org/ver10/tptz/PanTiltSpaces/VelocityGenericSpace"
#define SP_SPEED "http://www.onvif.org/ver10/tptz/PanTiltSpaces/GenericSpeedSpace"
#define RANGE_XY "<tt:XRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:XRange><tt:YRange><tt:Min>-1</tt:Min><tt:Max>1</tt:Max></tt:YRange>"

static void datetime_xml(struct buf *b, const char *elem, const struct tm *t) {
    bprintf(b, "<tt:%s><tt:Time><tt:Hour>%d</tt:Hour><tt:Minute>%d</tt:Minute><tt:Second>%d</tt:Second></tt:Time>"
               "<tt:Date><tt:Year>%d</tt:Year><tt:Month>%d</tt:Month><tt:Day>%d</tt:Day></tt:Date></tt:%s>",
            elem, t->tm_hour, t->tm_min, t->tm_sec, t->tm_year + 1900, t->tm_mon + 1, t->tm_mday, elem);
}

static void vsc_xml(struct buf *b, const char *elem) {
    bprintf(b, "<%s token=\"VSC_1\"><tt:Name>VSC_1</tt:Name><tt:UseCount>2</tt:UseCount>"
               "<tt:SourceToken>VideoSource_1</tt:SourceToken>"
               "<tt:Bounds x=\"0\" y=\"0\" width=\"%d\" height=\"%d\"/></%s>", elem, WIDTH, HEIGHT, elem);
}

static void asc_xml(struct buf *b, const char *elem) {
    bprintf(b, "<%s token=\"ASC_1\"><tt:Name>ASC_1</tt:Name><tt:UseCount>2</tt:UseCount>"
               "<tt:SourceToken>AudioSource_1</tt:SourceToken></%s>", elem, elem);
}

static void vec_xml(struct buf *b, const char *elem, int idx) {
    bprintf(b, "<%s token=\"VEC_%d\"><tt:Name>VEC_%d</tt:Name><tt:UseCount>1</tt:UseCount>"
               "<tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height>"
               "</tt:Resolution><tt:Quality>4</tt:Quality><tt:RateControl><tt:FrameRateLimit>%d</tt:FrameRateLimit>"
               "<tt:EncodingInterval>1</tt:EncodingInterval><tt:BitrateLimit>%d</tt:BitrateLimit></tt:RateControl>"
               "<tt:H264><tt:GovLength>%d</tt:GovLength><tt:H264Profile>High</tt:H264Profile></tt:H264>"
               "%s<tt:SessionTimeout>PT60S</tt:SessionTimeout></%s>",
            elem, idx + 1, idx + 1, WIDTH, HEIGHT, FPS, BITRATE, FPS, MULTICAST, elem);
}

static void aec_xml(struct buf *b, const char *elem) {
    bprintf(b, "<%s token=\"AEC_1\"><tt:Name>AEC_1</tt:Name><tt:UseCount>2</tt:UseCount>"
               "<tt:Encoding>G711</tt:Encoding><tt:Bitrate>64</tt:Bitrate><tt:SampleRate>8</tt:SampleRate>"
               "%s<tt:SessionTimeout>PT60S</tt:SessionTimeout></%s>", elem, MULTICAST, elem);
}

static void ptzcfg_xml(struct buf *b, const char *elem) {
    bprintf(b, "<%s token=\"PTZConfig_1\"><tt:Name>PTZConfig_1</tt:Name><tt:UseCount>2</tt:UseCount>"
               "<tt:NodeToken>PTZNode_1</tt:NodeToken>"
               "<tt:DefaultAbsolutePantTiltPositionSpace>" SP_POS "</tt:DefaultAbsolutePantTiltPositionSpace>"
               "<tt:DefaultRelativePanTiltTranslationSpace>" SP_TRANS "</tt:DefaultRelativePanTiltTranslationSpace>"
               "<tt:DefaultContinuousPanTiltVelocitySpace>" SP_VEL "</tt:DefaultContinuousPanTiltVelocitySpace>"
               "<tt:DefaultPTZSpeed><tt:PanTilt x=\"1\" y=\"1\" space=\"" SP_SPEED "\"/></tt:DefaultPTZSpeed>"
               "<tt:DefaultPTZTimeout>PT10S</tt:DefaultPTZTimeout>"
               "<tt:PanTiltLimits><tt:Range><tt:URI>" SP_POS "</tt:URI>" RANGE_XY "</tt:Range></tt:PanTiltLimits>"
               "</%s>", elem, elem);
}

static void spaces_xml(struct buf *b) {
    bprintf(b, "<tt:AbsolutePanTiltPositionSpace><tt:URI>" SP_POS "</tt:URI>" RANGE_XY "</tt:AbsolutePanTiltPositionSpace>"
               "<tt:RelativePanTiltTranslationSpace><tt:URI>" SP_TRANS "</tt:URI>" RANGE_XY "</tt:RelativePanTiltTranslationSpace>"
               "<tt:ContinuousPanTiltVelocitySpace><tt:URI>" SP_VEL "</tt:URI>" RANGE_XY "</tt:ContinuousPanTiltVelocitySpace>"
               "<tt:PanTiltSpeedSpace><tt:URI>" SP_SPEED "</tt:URI><tt:XRange><tt:Min>0</tt:Min><tt:Max>1</tt:Max>"
               "</tt:XRange></tt:PanTiltSpeedSpace>");
}

static void profile_xml(struct buf *b, const char *elem, int idx) {
    bprintf(b, "<%s token=\"Profile_%d\" fixed=\"true\"><tt:Name>%s</tt:Name>", elem, idx + 1,
            idx == 0 ? "MainStream" : "SubStream");
    vsc_xml(b, "tt:VideoSourceConfiguration");
    asc_xml(b, "tt:AudioSourceConfiguration");
    vec_xml(b, "tt:VideoEncoderConfiguration", idx);
    aec_xml(b, "tt:AudioEncoderConfiguration");
    ptzcfg_xml(b, "tt:PTZConfiguration");
    bprintf(b, "</%s>", elem);
}

static int profile_index(const char *body) {
    char tok[64] = "";
    if (!xml_text(body, "ProfileToken", tok, sizeof tok)) xml_text(body, "ConfigurationToken", tok, sizeof tok);
    return strstr(tok, "2") != NULL ? 1 : 0;
}

static void fault(struct buf *b, const char *subcode, const char *text) {
    bprintf(b, "<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:Receiver</SOAP-ENV:Value>"
               "<SOAP-ENV:Subcode><SOAP-ENV:Value>%s</SOAP-ENV:Value></SOAP-ENV:Subcode></SOAP-ENV:Code>"
               "<SOAP-ENV:Reason><SOAP-ENV:Text xml:lang=\"en\">%s</SOAP-ENV:Text></SOAP-ENV:Reason>"
               "</SOAP-ENV:Fault>", subcode, text);
}

static int set_clock_from_body(const char *body) {
    char v[16];
    struct tm t;
    memset(&t, 0, sizeof t);
    const char *u = strstr(body, "UTCDateTime");
    if (!u) return 0;
    if (!xml_text(u, "Year", v, sizeof v)) return 0;
    t.tm_year = atoi(v) - 1900;
    if (!xml_text(u, "Month", v, sizeof v)) return 0;
    t.tm_mon = atoi(v) - 1;
    if (!xml_text(u, "Day", v, sizeof v)) return 0;
    t.tm_mday = atoi(v);
    if (!xml_text(u, "Hour", v, sizeof v)) return 0;
    t.tm_hour = atoi(v);
    if (!xml_text(u, "Minute", v, sizeof v)) return 0;
    t.tm_min = atoi(v);
    if (!xml_text(u, "Second", v, sizeof v)) return 0;
    t.tm_sec = atoi(v);
    struct timeval tv = { timegm(&t), 0 };
    return settimeofday(&tv, NULL) == 0;
}

static double attr_num(const char *body, const char *section, const char *elem, const char *attr, double dflt) {
    const char *s = section ? strstr(body, section) : body;
    char v[32];
    if (!s || !xml_attr(s, elem, attr, v, sizeof v)) return dflt;
    return atof(v);
}

static void device_response(const char *A, const char *body, const char *ip, struct buf *b, int *status) {
    time_t now = time(NULL);
    struct tm utc;
    gmtime_r(&now, &utc);
    if (!strcmp(A, "GetSystemDateAndTime")) {
        struct tm loc;
        localtime_r(&now, &loc);
        const char *tz = getenv("TZ");
        bprintf(b, "<tds:GetSystemDateAndTimeResponse><tds:SystemDateAndTime><tt:DateTimeType>NTP</tt:DateTimeType>"
                   "<tt:DaylightSavings>%s</tt:DaylightSavings><tt:TimeZone><tt:TZ>%s</tt:TZ></tt:TimeZone>",
                loc.tm_isdst > 0 ? "true" : "false", tz && *tz ? tz : "UTC0");
        datetime_xml(b, "UTCDateTime", &utc);
        datetime_xml(b, "LocalDateTime", &loc);
        bprintf(b, "</tds:SystemDateAndTime></tds:GetSystemDateAndTimeResponse>");
    } else if (!strcmp(A, "SetSystemDateAndTime")) {
        if (!set_clock_from_body(body)) { fault(b, "ter:InvalidArgVal", "Invalid date/time"); *status = 500; return; }
        bprintf(b, "<tds:SetSystemDateAndTimeResponse/>");
    } else if (!strcmp(A, "GetDeviceInformation")) {
        bprintf(b, "<tds:GetDeviceInformationResponse><tds:Manufacturer>cctv-sd</tds:Manufacturer>"
                   "<tds:Model>" MODEL "</tds:Model><tds:FirmwareVersion>" FIRMWARE "</tds:FirmwareVersion>"
                   "<tds:SerialNumber>%s</tds:SerialNumber><tds:HardwareId>ipro8500</tds:HardwareId>"
                   "</tds:GetDeviceInformationResponse>", g_serial);
    } else if (!strcmp(A, "GetCapabilities")) {
        bprintf(b, "<tds:GetCapabilitiesResponse><tds:Capabilities>"
                   "<tt:Device><tt:XAddr>http://%s:%d/onvif/device_service</tt:XAddr>"
                   "<tt:Network><tt:IPFilter>false</tt:IPFilter><tt:ZeroConfiguration>false</tt:ZeroConfiguration>"
                   "<tt:IPVersion6>false</tt:IPVersion6><tt:DynDNS>false</tt:DynDNS></tt:Network>"
                   "<tt:System><tt:DiscoveryResolve>false</tt:DiscoveryResolve><tt:DiscoveryBye>false</tt:DiscoveryBye>"
                   "<tt:RemoteDiscovery>false</tt:RemoteDiscovery><tt:SystemBackup>false</tt:SystemBackup>"
                   "<tt:SystemLogging>false</tt:SystemLogging><tt:FirmwareUpgrade>false</tt:FirmwareUpgrade>"
                   "<tt:SupportedVersions><tt:Major>2</tt:Major><tt:Minor>5</tt:Minor></tt:SupportedVersions></tt:System>"
                   "<tt:IO><tt:InputConnectors>0</tt:InputConnectors><tt:RelayOutputs>0</tt:RelayOutputs></tt:IO>"
                   "<tt:Security><tt:TLS1.1>false</tt:TLS1.1><tt:TLS1.2>false</tt:TLS1.2>"
                   "<tt:OnboardKeyGeneration>false</tt:OnboardKeyGeneration><tt:AccessPolicyConfig>false</tt:AccessPolicyConfig>"
                   "<tt:X.509Token>false</tt:X.509Token><tt:SAMLToken>false</tt:SAMLToken>"
                   "<tt:KerberosToken>false</tt:KerberosToken><tt:RELToken>false</tt:RELToken></tt:Security></tt:Device>"
                   "<tt:Events><tt:XAddr>http://%s:%d/onvif/events_service</tt:XAddr>"
                   "<tt:WSSubscriptionPolicySupport>false</tt:WSSubscriptionPolicySupport>"
                   "<tt:WSPullPointSupport>true</tt:WSPullPointSupport>"
                   "<tt:WSPausableSubscriptionManagerInterfaceSupport>false</tt:WSPausableSubscriptionManagerInterfaceSupport>"
                   "</tt:Events>"
                   "<tt:Media><tt:XAddr>http://%s:%d/onvif/media_service</tt:XAddr><tt:StreamingCapabilities>"
                   "<tt:RTPMulticast>false</tt:RTPMulticast><tt:RTP_TCP>true</tt:RTP_TCP>"
                   "<tt:RTP_RTSP_TCP>true</tt:RTP_RTSP_TCP></tt:StreamingCapabilities></tt:Media>"
                   "<tt:PTZ><tt:XAddr>http://%s:%d/onvif/ptz_service</tt:XAddr></tt:PTZ>"
                   "</tds:Capabilities></tds:GetCapabilitiesResponse>",
                ip, http_port, ip, http_port, ip, http_port, ip, http_port);
    } else if (!strcmp(A, "GetServices")) {
        static const char *svc[][2] = {
            { "http://www.onvif.org/ver10/device/wsdl", "device_service" },
            { "http://www.onvif.org/ver10/media/wsdl", "media_service" },
            { "http://www.onvif.org/ver20/ptz/wsdl", "ptz_service" },
            { "http://www.onvif.org/ver10/events/wsdl", "events_service" } };
        bprintf(b, "<tds:GetServicesResponse>");
        for (int i = 0; i < 4; i++)
            bprintf(b, "<tds:Service><tds:Namespace>%s</tds:Namespace><tds:XAddr>http://%s:%d/onvif/%s</tds:XAddr>"
                       "<tds:Version><tt:Major>2</tt:Major><tt:Minor>5</tt:Minor></tds:Version></tds:Service>",
                    svc[i][0], ip, http_port, svc[i][1]);
        bprintf(b, "</tds:GetServicesResponse>");
    } else if (!strcmp(A, "GetServiceCapabilities")) {
        bprintf(b, "<tds:GetServiceCapabilitiesResponse><tds:Capabilities>"
                   "<tds:Network IPFilter=\"false\" ZeroConfiguration=\"false\" IPVersion6=\"false\" DynDNS=\"false\""
                   " Dot11Configuration=\"false\" HostnameFromDHCP=\"false\" NTP=\"0\"/>"
                   "<tds:Security TLS1.0=\"false\" TLS1.1=\"false\" TLS1.2=\"false\" OnboardKeyGeneration=\"false\""
                   " AccessPolicyConfig=\"false\" DefaultAccessPolicy=\"false\" Dot1X=\"false\""
                   " RemoteUserHandling=\"false\" X.509Token=\"false\" SAMLToken=\"false\" KerberosToken=\"false\""
                   " UsernameToken=\"%s\" HttpDigest=\"%s\" RELToken=\"false\"/>"
                   "<tds:System DiscoveryResolve=\"false\" DiscoveryBye=\"false\" RemoteDiscovery=\"false\""
                   " SystemBackup=\"false\" SystemLogging=\"false\" FirmwareUpgrade=\"false\""
                   " HttpFirmwareUpgrade=\"false\" HttpSystemBackup=\"false\" HttpSystemLogging=\"false\""
                   " HttpSupportInformation=\"false\"/></tds:Capabilities></tds:GetServiceCapabilitiesResponse>",
                cfg_pass[0] ? "true" : "false", cfg_pass[0] ? "true" : "false");
    } else if (!strcmp(A, "GetScopes")) {
        static const char *scopes[] = {
            "onvif://www.onvif.org/type/video_encoder", "onvif://www.onvif.org/type/ptz",
            "onvif://www.onvif.org/Profile/Streaming",
            ("onvif://www.onvif.org/hardware/" MODEL), "onvif://www.onvif.org/location/home" };
        bprintf(b, "<tds:GetScopesResponse>");
        for (size_t i = 0; i < sizeof scopes / sizeof *scopes; i++)
            bprintf(b, "<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>%s</tt:ScopeItem></tds:Scopes>", scopes[i]);
        bprintf(b, "<tds:Scopes><tt:ScopeDef>Fixed</tt:ScopeDef><tt:ScopeItem>onvif://www.onvif.org/name/%s"
                   "</tt:ScopeItem></tds:Scopes></tds:GetScopesResponse>", cam_name());
    } else if (!strcmp(A, "GetHostname")) {
        bprintf(b, "<tds:GetHostnameResponse><tds:HostnameInformation><tt:FromDHCP>false</tt:FromDHCP>"
                   "<tt:Name>%s</tt:Name></tds:HostnameInformation></tds:GetHostnameResponse>", cam_name());
    } else if (!strcmp(A, "GetNetworkInterfaces")) {
        char mode[16] = "";
        int dhcp = !(conf_get_str("net_mode", mode, sizeof mode) && !strcmp(mode, "static"));
        bprintf(b, "<tds:GetNetworkInterfacesResponse><tds:NetworkInterfaces token=\"%s\"><tt:Enabled>true</tt:Enabled>"
                   "<tt:Info><tt:Name>%s</tt:Name><tt:HwAddress>%s</tt:HwAddress><tt:MTU>1500</tt:MTU></tt:Info>"
                   "<tt:IPv4><tt:Enabled>true</tt:Enabled><tt:Config><tt:%s><tt:Address>%s</tt:Address>"
                   "<tt:PrefixLength>24</tt:PrefixLength></tt:%s><tt:DHCP>%s</tt:DHCP></tt:Config></tt:IPv4>"
                   "</tds:NetworkInterfaces></tds:GetNetworkInterfacesResponse>", iface, iface, g_mac,
                dhcp ? "FromDHCP" : "Manual", ip, dhcp ? "FromDHCP" : "Manual", dhcp ? "true" : "false");
    } else if (!strcmp(A, "GetNetworkProtocols")) {
        bprintf(b, "<tds:GetNetworkProtocolsResponse><tds:NetworkProtocols><tt:Name>HTTP</tt:Name>"
                   "<tt:Enabled>true</tt:Enabled><tt:Port>%d</tt:Port></tds:NetworkProtocols><tds:NetworkProtocols>"
                   "<tt:Name>RTSP</tt:Name><tt:Enabled>true</tt:Enabled><tt:Port>%d</tt:Port></tds:NetworkProtocols>"
                   "</tds:GetNetworkProtocolsResponse>", http_port, RTSP_PORT);
    } else if (!strcmp(A, "GetDNS")) {
        bprintf(b, "<tds:GetDNSResponse><tds:DNSInformation><tt:FromDHCP>true</tt:FromDHCP></tds:DNSInformation>"
                   "</tds:GetDNSResponse>");
    } else if (!strcmp(A, "GetNTP")) {
        char ntp[80] = "", gw[32] = "";
        struct in_addr a;
        if (!conf_get_str("ntp", ntp, sizeof ntp) && read_file("/tmp/gateway", gw, sizeof gw) > 0) {
            gw[strcspn(gw, " \r\n")] = 0;
            snprintf(ntp, sizeof ntp, "%s", gw);
        }
        int v4 = inet_pton(AF_INET, ntp, &a) == 1;
        bprintf(b, "<tds:GetNTPResponse><tds:NTPInformation><tt:FromDHCP>false</tt:FromDHCP><tt:NTPManual>"
                   "<tt:Type>%s</tt:Type><tt:%s>%s</tt:%s></tt:NTPManual></tds:NTPInformation></tds:GetNTPResponse>",
                v4 ? "IPv4" : "DNS", v4 ? "IPv4Address" : "DNSname", ntp[0] ? ntp : "0.0.0.0",
                v4 ? "IPv4Address" : "DNSname");
    } else if (!strcmp(A, "GetDiscoveryMode")) {
        bprintf(b, "<tds:GetDiscoveryModeResponse><tds:DiscoveryMode>Discoverable</tds:DiscoveryMode>"
                   "</tds:GetDiscoveryModeResponse>");
    } else if (!strcmp(A, "SystemReboot")) {
        reboot_at = now_ms() + 1500;                    /* reply first, then reboot cleanly */
        bprintf(b, "<tds:SystemRebootResponse><tds:Message>Rebooting</tds:Message></tds:SystemRebootResponse>");
    } else if (!strcmp(A, "GetUsers")) {
        bprintf(b, "<tds:GetUsersResponse><tds:User><tt:Username>%s</tt:Username>"
                   "<tt:UserLevel>Administrator</tt:UserLevel></tds:User></tds:GetUsersResponse>", cfg_user);
    } else {
        *status = -1;
    }
}

static void media_response(const char *A, const char *body, const char *ip, struct buf *b, int *status) {
    if (!strcmp(A, "GetServiceCapabilities")) {
        bprintf(b, "<trt:GetServiceCapabilitiesResponse><trt:Capabilities SnapshotUri=\"false\" Rotation=\"false\""
                   " VideoSourceMode=\"false\" OSD=\"false\"><trt:ProfileCapabilities MaximumNumberOfProfiles=\"2\"/>"
                   "<trt:StreamingCapabilities RTPMulticast=\"false\" RTP_TCP=\"true\" RTP_RTSP_TCP=\"true\""
                   " NonAggregateControl=\"false\" NoRTSPStreaming=\"false\"/></trt:Capabilities>"
                   "</trt:GetServiceCapabilitiesResponse>");
    } else if (!strcmp(A, "GetVideoSources")) {
        bprintf(b, "<trt:GetVideoSourcesResponse><trt:VideoSources token=\"VideoSource_1\"><tt:Framerate>%d</tt:Framerate>"
                   "<tt:Resolution><tt:Width>%d</tt:Width><tt:Height>%d</tt:Height></tt:Resolution></trt:VideoSources>"
                   "</trt:GetVideoSourcesResponse>", FPS, WIDTH, HEIGHT);
    } else if (!strcmp(A, "GetAudioSources")) {
        bprintf(b, "<trt:GetAudioSourcesResponse><trt:AudioSources token=\"AudioSource_1\"><tt:Channels>1</tt:Channels>"
                   "</trt:AudioSources></trt:GetAudioSourcesResponse>");
    } else if (!strcmp(A, "GetProfiles")) {
        bprintf(b, "<trt:GetProfilesResponse>");
        profile_xml(b, "trt:Profiles", 0);
        profile_xml(b, "trt:Profiles", 1);
        bprintf(b, "</trt:GetProfilesResponse>");
    } else if (!strcmp(A, "GetProfile")) {
        bprintf(b, "<trt:GetProfileResponse>");
        profile_xml(b, "trt:Profile", profile_index(body));
        bprintf(b, "</trt:GetProfileResponse>");
    } else if (!strcmp(A, "GetStreamUri")) {
        bprintf(b, "<trt:GetStreamUriResponse><trt:MediaUri><tt:Uri>rtsp://%s:%d/live/profile.%d</tt:Uri>"
                   "<tt:InvalidAfterConnect>false</tt:InvalidAfterConnect><tt:InvalidAfterReboot>false</tt:InvalidAfterReboot>"
                   "<tt:Timeout>PT0S</tt:Timeout></trt:MediaUri></trt:GetStreamUriResponse>",
                ip, RTSP_PORT, profile_index(body));
    } else if (!strcmp(A, "GetVideoSourceConfigurations")) {
        bprintf(b, "<trt:GetVideoSourceConfigurationsResponse>");
        vsc_xml(b, "trt:Configurations");
        bprintf(b, "</trt:GetVideoSourceConfigurationsResponse>");
    } else if (!strcmp(A, "GetVideoSourceConfiguration")) {
        bprintf(b, "<trt:GetVideoSourceConfigurationResponse>");
        vsc_xml(b, "trt:Configuration");
        bprintf(b, "</trt:GetVideoSourceConfigurationResponse>");
    } else if (!strcmp(A, "GetVideoEncoderConfigurations")) {
        bprintf(b, "<trt:GetVideoEncoderConfigurationsResponse>");
        vec_xml(b, "trt:Configurations", 0);
        vec_xml(b, "trt:Configurations", 1);
        bprintf(b, "</trt:GetVideoEncoderConfigurationsResponse>");
    } else if (!strcmp(A, "GetVideoEncoderConfiguration")) {
        bprintf(b, "<trt:GetVideoEncoderConfigurationResponse>");
        vec_xml(b, "trt:Configuration", profile_index(body));
        bprintf(b, "</trt:GetVideoEncoderConfigurationResponse>");
    } else if (!strcmp(A, "GetAudioSourceConfigurations")) {
        bprintf(b, "<trt:GetAudioSourceConfigurationsResponse>");
        asc_xml(b, "trt:Configurations");
        bprintf(b, "</trt:GetAudioSourceConfigurationsResponse>");
    } else if (!strcmp(A, "GetAudioEncoderConfigurations")) {
        bprintf(b, "<trt:GetAudioEncoderConfigurationsResponse>");
        aec_xml(b, "trt:Configurations");
        bprintf(b, "</trt:GetAudioEncoderConfigurationsResponse>");
    } else if (!strcmp(A, "GetVideoEncoderConfigurationOptions")) {
        bprintf(b, "<trt:GetVideoEncoderConfigurationOptionsResponse><trt:Options><tt:QualityRange><tt:Min>0</tt:Min>"
                   "<tt:Max>5</tt:Max></tt:QualityRange><tt:H264><tt:ResolutionsAvailable><tt:Width>%d</tt:Width>"
                   "<tt:Height>%d</tt:Height></tt:ResolutionsAvailable><tt:GovLengthRange><tt:Min>%d</tt:Min>"
                   "<tt:Max>%d</tt:Max></tt:GovLengthRange><tt:FrameRateRange><tt:Min>%d</tt:Min><tt:Max>%d</tt:Max>"
                   "</tt:FrameRateRange><tt:EncodingIntervalRange><tt:Min>1</tt:Min><tt:Max>1</tt:Max>"
                   "</tt:EncodingIntervalRange><tt:H264ProfilesSupported>High</tt:H264ProfilesSupported></tt:H264>"
                   "</trt:Options></trt:GetVideoEncoderConfigurationOptionsResponse>",
                WIDTH, HEIGHT, FPS, FPS, FPS, FPS);
    } else if (!strcmp(A, "GetCompatibleVideoEncoderConfigurations")) {
        bprintf(b, "<trt:GetCompatibleVideoEncoderConfigurationsResponse>");
        vec_xml(b, "trt:Configurations", profile_index(body));
        bprintf(b, "</trt:GetCompatibleVideoEncoderConfigurationsResponse>");
    } else {
        *status = -1;
    }
}

static int aux_command(const char *cmd) {
    char c[64];
    snprintf(c, sizeof c, "%s", cmd);
    for (char *p = c; *p; p++) if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 32);
    char *bar = strchr(c, '|');
    if (!bar) return 0;
    *bar = 0;
    const char *what = strstr(c, "tracking") ? "tracking" : strstr(c, "highlight") ? "highlight" : NULL;
    if (!what) return 0;
    return set_feature(what, !strcmp(bar + 1, "on") || !strcmp(bar + 1, "1"));
}

static void ptz_response(const char *A, const char *body, struct buf *b, int *status) {
    char ts[32];
    utc_str(time(NULL), ts, sizeof ts);
    if (!strcmp(A, "GetServiceCapabilities")) {
        bprintf(b, "<tptz:GetServiceCapabilitiesResponse><tptz:Capabilities EFlip=\"false\" Reverse=\"false\""
                   " GetCompatibleConfigurations=\"false\" MoveStatus=\"true\" StatusPosition=\"true\"/>"
                   "</tptz:GetServiceCapabilitiesResponse>");
    } else if (!strcmp(A, "GetNodes") || !strcmp(A, "GetNode")) {
        int single = !strcmp(A, "GetNode");
        bprintf(b, single ? "<tptz:GetNodeResponse><tptz:PTZNode token=\"PTZNode_1\" FixedHomePosition=\"false\">"
                          : "<tptz:GetNodesResponse><tptz:PTZNode token=\"PTZNode_1\" FixedHomePosition=\"false\">");
        bprintf(b, "<tt:Name>PTZNode_1</tt:Name><tt:SupportedPTZSpaces>");
        spaces_xml(b);
        bprintf(b, "</tt:SupportedPTZSpaces><tt:MaximumNumberOfPresets>%d</tt:MaximumNumberOfPresets>"
                   "<tt:HomeSupported>true</tt:HomeSupported>"
                   "<tt:AuxiliaryCommands>tracking|on</tt:AuxiliaryCommands><tt:AuxiliaryCommands>tracking|off</tt:AuxiliaryCommands>"
                   "<tt:AuxiliaryCommands>highlight|on</tt:AuxiliaryCommands><tt:AuxiliaryCommands>highlight|off</tt:AuxiliaryCommands>"
                   "</tptz:PTZNode>%s", NPRESETS, single ? "</tptz:GetNodeResponse>" : "</tptz:GetNodesResponse>");
    } else if (!strcmp(A, "GetConfigurations")) {
        bprintf(b, "<tptz:GetConfigurationsResponse>");
        ptzcfg_xml(b, "tptz:PTZConfiguration");
        bprintf(b, "</tptz:GetConfigurationsResponse>");
    } else if (!strcmp(A, "GetConfiguration")) {
        bprintf(b, "<tptz:GetConfigurationResponse>");
        ptzcfg_xml(b, "tptz:PTZConfiguration");
        bprintf(b, "</tptz:GetConfigurationResponse>");
    } else if (!strcmp(A, "GetConfigurationOptions")) {
        bprintf(b, "<tptz:GetConfigurationOptionsResponse><tptz:PTZConfigurationOptions><tt:Spaces>");
        spaces_xml(b);
        bprintf(b, "</tt:Spaces><tt:PTZTimeout><tt:Min>PT1S</tt:Min><tt:Max>PT60S</tt:Max></tt:PTZTimeout>"
                   "</tptz:PTZConfigurationOptions></tptz:GetConfigurationOptionsResponse>");
    } else if (cal_running && (!strcmp(A, "ContinuousMove") || !strcmp(A, "RelativeMove") ||
                               !strcmp(A, "SetHomePosition") || !strcmp(A, "SetPreset"))) {
        /* the position is unknown until the calibration ends (absolute moves wait for it, below) */
        fault(b, "ter:Action", "Pan/tilt is calibrating (about 15 s) - try again when it is done");
        *status = 500;
    } else if (!strcmp(A, "ContinuousMove")) {
        char to[32] = "";
        xml_text(body, "Timeout", to, sizeof to);
        ptz_continuous(attr_num(body, "Velocity", "PanTilt", "x", 0), attr_num(body, "Velocity", "PanTilt", "y", 0),
                       iso_duration_ms(to[0] ? to : NULL));
        bprintf(b, "<tptz:ContinuousMoveResponse/>");
    } else if (!strcmp(A, "Stop")) {
        ptz_stop_req();
        bprintf(b, "<tptz:StopResponse/>");
    } else if (!strcmp(A, "AbsoluteMove")) {
        ptz_deadline = 0;
        ptz_goto_req(attr_num(body, "Position", "PanTilt", "x", 0), attr_num(body, "Position", "PanTilt", "y", 0),
                     attr_num(body, "Speed", "PanTilt", "x", 1));
        bprintf(b, "<tptz:AbsoluteMoveResponse/>");
    } else if (!strcmp(A, "RelativeMove")) {
        ptz_deadline = 0;
        double sp = attr_num(body, "Speed", "PanTilt", "x", 1);
        axis_relative(&g_pan, attr_num(body, "Translation", "PanTilt", "x", 0), sp);
        axis_relative(&g_tilt, attr_num(body, "Translation", "PanTilt", "y", 0), sp);
        bprintf(b, "<tptz:RelativeMoveResponse/>");
    } else if (!strcmp(A, "GetStatus")) {
        axis_read(&g_pan);
        axis_read(&g_tilt);
        bprintf(b, "<tptz:GetStatusResponse><tptz:PTZStatus><tt:Position><tt:PanTilt x=\"%.3f\" y=\"%.3f\" space=\"" SP_POS "\"/>"
                   "</tt:Position><tt:MoveStatus><tt:PanTilt>%s</tt:PanTilt></tt:MoveStatus><tt:UtcTime>%s</tt:UtcTime>"
                   "</tptz:PTZStatus></tptz:GetStatusResponse>", axis_norm(&g_pan), axis_norm(&g_tilt),
                (g_pan.moving || g_tilt.moving || cal_running) ? "MOVING" : "IDLE", ts);   /* calibrating = busy */
    } else if (!strcmp(A, "GotoHomePosition")) {
        ptz_deadline = 0;
        ptz_goto_req(home_pos[0], home_pos[1], attr_num(body, "Speed", "PanTilt", "x", 1));
        bprintf(b, "<tptz:GotoHomePositionResponse/>");
    } else if (!strcmp(A, "SetHomePosition")) {
        axis_read(&g_pan);
        axis_read(&g_tilt);
        home_pos[0] = axis_norm(&g_pan);
        home_pos[1] = axis_norm(&g_tilt);
        char v[48];
        snprintf(v, sizeof v, "%.3f,%.3f", home_pos[0], home_pos[1]);
        conf_persist("home", v);
        bprintf(b, "<tptz:SetHomePositionResponse/>");
    } else if (!strcmp(A, "GetPresets")) {
        bprintf(b, "<tptz:GetPresetsResponse>");
        for (int i = 0; i < NPRESETS; i++)
            if (preset_used[i])
                bprintf(b, "<tptz:Preset token=\"%d\"><tt:Name>Preset %d</tt:Name><tt:PTZPosition>"
                           "<tt:PanTilt x=\"%.3f\" y=\"%.3f\" space=\"" SP_POS "\"/></tt:PTZPosition></tptz:Preset>",
                        i + 1, i + 1, presets[i][0], presets[i][1]);
        bprintf(b, "</tptz:GetPresetsResponse>");
    } else if (!strcmp(A, "SetPreset")) {
        char tok[16] = "";
        int i = xml_text(body, "PresetToken", tok, sizeof tok) ? atoi(tok) - 1 : -1;
        if (i < 0 || i >= NPRESETS) for (i = 0; i < NPRESETS && preset_used[i]; i++) {}
        if (i >= NPRESETS) { fault(b, "ter:TooManyPresets", "All presets are in use"); *status = 500; return; }
        axis_read(&g_pan);
        axis_read(&g_tilt);
        presets[i][0] = axis_norm(&g_pan);
        presets[i][1] = axis_norm(&g_tilt);
        preset_used[i] = 1;
        char k[16], v[48];
        snprintf(k, sizeof k, "preset%d", i + 1);
        snprintf(v, sizeof v, "%.3f,%.3f", presets[i][0], presets[i][1]);
        conf_persist(k, v);
        bprintf(b, "<tptz:SetPresetResponse><tptz:PresetToken>%d</tptz:PresetToken></tptz:SetPresetResponse>", i + 1);
    } else if (!strcmp(A, "GotoPreset") || !strcmp(A, "RemovePreset")) {
        char tok[16] = "";
        int i = xml_text(body, "PresetToken", tok, sizeof tok) ? atoi(tok) - 1 : -1;
        if (i < 0 || i >= NPRESETS || !preset_used[i]) { fault(b, "ter:NoToken", "No such preset"); *status = 500; return; }
        if (!strcmp(A, "GotoPreset")) {
            ptz_deadline = 0;
            ptz_goto_req(presets[i][0], presets[i][1], attr_num(body, "Speed", "PanTilt", "x", 1));
            bprintf(b, "<tptz:GotoPresetResponse/>");
        } else {
            preset_used[i] = 0;
            char k[16];
            snprintf(k, sizeof k, "preset%d", i + 1);
            conf_persist(k, NULL);
            bprintf(b, "<tptz:RemovePresetResponse/>");
        }
    } else if (!strcmp(A, "SendAuxiliaryCommand")) {
        char cmd[64] = "";
        xml_text(body, "AuxiliaryData", cmd, sizeof cmd);
        if (!aux_command(cmd)) { fault(b, "ter:InvalidArgVal", "Unknown auxiliary command"); *status = 500; return; }
        bprintf(b, "<tptz:SendAuxiliaryCommandResponse><tptz:AuxiliaryResponse>%s</tptz:AuxiliaryResponse>"
                   "</tptz:SendAuxiliaryCommandResponse>", cmd);
    } else {
        *status = -1;
    }
}

static unsigned path_sub_id(const char *path) {
    const char *p = strstr(path, "sub_");
    return p ? (unsigned)strtoul(p + 4, NULL, 10) : 0;
}

/* returns 1 if the request was parked (PullMessages long-poll; fd stays open) */
static int events_response(const char *A, const char *body, const char *path, const char *ip, int fd,
                           struct buf *b, int *status) {
    char now[32], term[32], v[64];
    time_t t = time(NULL);
    utc_str(t, now, sizeof now);
    if (!strcmp(A, "GetServiceCapabilities")) {
        bprintf(b, "<tev:GetServiceCapabilitiesResponse><tev:Capabilities WSSubscriptionPolicySupport=\"false\""
                   " WSPullPointSupport=\"true\" WSPausableSubscriptionManagerInterfaceSupport=\"false\""
                   " MaxNotificationProducers=\"0\" MaxPullPoints=\"%d\" PersistentNotificationStorage=\"false\"/>"
                   "</tev:GetServiceCapabilitiesResponse>", NSUBS);
    } else if (!strcmp(A, "GetEventProperties")) {
        bprintf(b, "<tev:GetEventPropertiesResponse><tev:TopicNamespaceLocation>"
                   "http://www.onvif.org/onvif/ver10/topics/topicns.xml</tev:TopicNamespaceLocation>"
                   "<wsnt:FixedTopicSet>true</wsnt:FixedTopicSet><wstop:TopicSet>");
        static const char *VSRC = "<tt:Source><tt:SimpleItemDescription Name=\"VideoSourceConfigurationToken\" Type=\"tt:ReferenceToken\"/>"
                                  "<tt:SimpleItemDescription Name=\"VideoAnalyticsConfigurationToken\" Type=\"tt:ReferenceToken\"/>"
                                  "<tt:SimpleItemDescription Name=\"Rule\" Type=\"xs:string\"/></tt:Source>";
        bprintf(b, "<tns1:RuleEngine><CellMotionDetector><Motion wstop:topic=\"true\"><tt:MessageDescription IsProperty=\"true\">%s"
                   "<tt:Data><tt:SimpleItemDescription Name=\"IsMotion\" Type=\"xs:boolean\"/></tt:Data>"
                   "</tt:MessageDescription></Motion></CellMotionDetector><MyRuleDetector>", VSRC);
        static const char *rules[] = { "PeopleDetect", "DogCatDetect", "VehicleDetect" };
        for (int i = 0; i < 3; i++)
            bprintf(b, "<%s wstop:topic=\"true\"><tt:MessageDescription IsProperty=\"true\">%s<tt:Data>"
                       "<tt:SimpleItemDescription Name=\"State\" Type=\"xs:boolean\"/></tt:Data></tt:MessageDescription></%s>",
                    rules[i], VSRC, rules[i]);
        bprintf(b, "</MyRuleDetector></tns1:RuleEngine><tns1:AudioAnalytics><Audio><DetectedSound wstop:topic=\"true\">"
                   "<tt:MessageDescription IsProperty=\"true\"><tt:Source><tt:SimpleItemDescription"
                   " Name=\"AudioSourceConfigurationToken\" Type=\"tt:ReferenceToken\"/><tt:SimpleItemDescription"
                   " Name=\"Rule\" Type=\"xs:string\"/></tt:Source><tt:Data><tt:SimpleItemDescription"
                   " Name=\"IsSoundDetected\" Type=\"xs:boolean\"/></tt:Data></tt:MessageDescription></DetectedSound>"
                   "</Audio></tns1:AudioAnalytics>"
                   "<tns1:Device><Trigger><DigitalInput wstop:topic=\"true\"><tt:MessageDescription IsProperty=\"true\">"
                   "<tt:Source><tt:SimpleItemDescription Name=\"InputToken\" Type=\"tt:ReferenceToken\"/></tt:Source>"
                   "<tt:Data><tt:SimpleItemDescription Name=\"LogicalState\" Type=\"xs:boolean\"/></tt:Data>"
                   "</tt:MessageDescription></DigitalInput></Trigger></tns1:Device></wstop:TopicSet>"
                   "<wsnt:TopicExpressionDialect>http://www.onvif.org/ver10/tev/topicExpression/ConcreteSet</wsnt:TopicExpressionDialect>"
                   "<wsnt:TopicExpressionDialect>http://docs.oasis-open.org/wsn/t-1/TopicExpression/Concrete</wsnt:TopicExpressionDialect>"
                   "<tev:MessageContentFilterDialect>http://www.onvif.org/ver10/tev/messageContentFilter/ItemFilter</tev:MessageContentFilterDialect>"
                   "<tev:MessageContentSchemaLocation>http://www.onvif.org/onvif/ver10/schema/onvif.xsd</tev:MessageContentSchemaLocation>"
                   "</tev:GetEventPropertiesResponse>");
    } else if (!strcmp(A, "CreatePullPointSubscription")) {
        int s;
        for (s = 0; s < NSUBS && subs[s].used; s++) {}
        if (s == NSUBS) {                               /* full: recycle the oldest */
            s = 0;
            for (int i = 1; i < NSUBS; i++) if (subs[i].expires < subs[s].expires) s = i;
        }
        long term_ms = xml_text(body, "InitialTerminationTime", v, sizeof v) ? iso_duration_ms(v) : -1;
        if (term_ms < 60000) term_ms = 60000;
        if (term_ms > 3600000) term_ms = 3600000;
        subs[s] = (struct sub){ 1, 1, sub_id_next++, seq_next - 1, now_ms() + term_ms };
        utc_str(t + term_ms / 1000, term, sizeof term);
        bprintf(b, "<tev:CreatePullPointSubscriptionResponse><tev:SubscriptionReference><wsa5:Address>"
                   "http://%s:%d/onvif/events_service/sub_%u</wsa5:Address></tev:SubscriptionReference>"
                   "<wsnt:CurrentTime>%s</wsnt:CurrentTime><wsnt:TerminationTime>%s</wsnt:TerminationTime>"
                   "</tev:CreatePullPointSubscriptionResponse>", ip, http_port, subs[s].id, now, term);
    } else if (!strcmp(A, "PullMessages")) {
        int s = sub_find(path_sub_id(path));
        if (s < 0) { fault(b, "ter:InvalidArgVal", "Unknown subscription"); *status = 500; return 0; }
        long wait = xml_text(body, "Timeout", v, sizeof v) ? iso_duration_ms(v) : 0;
        int limit = xml_text(body, "MessageLimit", v, sizeof v) ? atoi(v) : 100;
        if (limit <= 0) limit = 100;
        if (wait > MAX_PULL_WAIT_MS) wait = MAX_PULL_WAIT_MS;
        subs[s].expires = now_ms() + 60000 > subs[s].expires ? now_ms() + 60000 : subs[s].expires;
        if (!sub_pending(s) && wait > 0) {
            for (int i = 0; i < NPULLS; i++)
                if (pulls[i].fd <= 0) {
                    pulls[i] = (struct pull){ fd, s, limit, now_ms() + wait, "" };
                    snprintf(pulls[i].ip, sizeof pulls[i].ip, "%s", ip);
                    return 1;
                }
        }
        pull_response(b, s, limit);
    } else if (!strcmp(A, "Renew")) {
        int s = sub_find(path_sub_id(path));
        if (s < 0) { fault(b, "ter:InvalidArgVal", "Unknown subscription"); *status = 500; return 0; }
        long term_ms = xml_text(body, "TerminationTime", v, sizeof v) ? iso_duration_ms(v) : -1;
        if (term_ms < 60000) term_ms = 60000;
        if (term_ms > 3600000) term_ms = 3600000;
        subs[s].expires = now_ms() + term_ms;
        utc_str(t + term_ms / 1000, term, sizeof term);
        bprintf(b, "<wsnt:RenewResponse><wsnt:TerminationTime>%s</wsnt:TerminationTime>"
                   "<wsnt:CurrentTime>%s</wsnt:CurrentTime></wsnt:RenewResponse>", term, now);
    } else if (!strcmp(A, "Unsubscribe")) {
        int s = sub_find(path_sub_id(path));
        if (s >= 0) subs[s].used = 0;
        bprintf(b, "<wsnt:UnsubscribeResponse/>");
    } else if (!strcmp(A, "SetSynchronizationPoint")) {
        int s = sub_find(path_sub_id(path));
        if (s >= 0) subs[s].need_init = 1;
        bprintf(b, "<tev:SetSynchronizationPointResponse/>");
    } else {
        *status = -1;
    }
    return 0;
}

/* ===================================================================== HTTP */
/* One HTTP client at a time, in the loop that also feeds the 60 s hardware watchdog: a client that
 * stops reading (a phone leaving the Wi-Fi mid-page) or sends its request a byte at a time must not
 * hold it. handle_http gives every connection 2 s SO_RCVTIMEO/SO_SNDTIMEO; these cap the whole
 * request and the whole reply. A 64 KB page needs well under a second even on a weak link
 * (tests/http_stall: before this, one client that never read the page stopped the server). */
#define HTTP_READ_MAX_MS 5000
#define HTTP_SEND_MAX_MS 6000
static void send_all(int fd, const char *p, size_t n) {
    ms_t until = now_ms() + HTTP_SEND_MAX_MS;
    while (n) {
        ssize_t w = send(fd, p, n, MSG_NOSIGNAL);
        if (w <= 0) return;                                  /* error, or 2 s without progress */
        p += w;
        n -= (size_t)w;
        if (n && now_ms() > until) return;                   /* a trickling reader: give up */
    }
}

static void http_reply(int fd, int status, const char *ctype, const struct buf *body) {
    char head[256];
    int hl = snprintf(head, sizeof head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                                         "Connection: close\r\nCache-Control: no-store\r\nServer: cctv-sd-onvifd\r\n\r\n",
                      status == 200 ? "200 OK" : status == 404 ? "404 Not Found" : "500 Internal Server Error",
                      ctype, body->n);
    send_all(fd, head, (size_t)hl);
    if (body->n) send_all(fd, body->p, body->n);
}

static void soap_reply(int fd, int status, struct buf *content) {
    struct buf out = { 0 };
    bprintf(&out, "%s", ENV_HEAD);
    if (content->n) bprintf(&out, "%.*s", (int)content->n, content->p);
    bprintf(&out, "%s", ENV_TAIL);
    http_reply(fd, status, "application/soap+xml; charset=utf-8", &out);
    free(out.p);
}

static void status_json(struct buf *b, const char *ip) {
    axis_read(&g_pan);
    axis_read(&g_tilt);
    bprintf(b, "{\"tracking\":%d,\"highlight\":%d,\"pan\":%.3f,\"tilt\":%.3f,\"moving\":%s,"
               "\"pan_steps\":%ld,\"tilt_steps\":%ld,\"pan_limits\":[%ld,%ld],\"tilt_limits\":[%ld,%ld],\"events\":{",
            app_opt_get("Motion Tracking"), app_opt_get("Highlight Detection"), axis_norm(&g_pan), axis_norm(&g_tilt),
            (g_pan.moving || g_tilt.moving || cal_running) ? "true" : "false", g_pan.pos, g_tilt.pos, g_pan.min, g_pan.max,
            g_tilt.min, g_tilt.max);
    for (int t = 0; t < NTOPICS; t++) bprintf(b, "%s\"%s\":%s", t ? "," : "", topics[t].api, topics[t].active ? "true" : "false");
    char tz[80];
    conf_get_str("tz", tz, sizeof tz);
    bprintf(b, "},\"tz\":");
    json_str(b, tz);
    bprintf(b, ",\"pan_invert\":%d,\"tilt_invert\":%d,\"rtsp\":\"rtsp://%s:%d/live/profile.0\",\"firmware\":\"" FIRMWARE "\","
               "\"name\":", cfg_pan_invert, cfg_tilt_invert, ip, RTSP_PORT);
    json_str(b, cam_name());
    bprintf(b, ",\"net_mode\":");
    json_str(b, g_net_mode);
    bprintf(b, ",\"auth\":%s,\"calibrating\":%s,\"ptz_calibrated\":%s,\"ptz_cal\":", cfg_pass[0] ? "true" : "false",
            cal_running ? "true" : "false", !cal_running && axis_has_limits(&g_pan) && axis_has_limits(&g_tilt) ? "true" : "false");
    cal_json(b);
    bprintf(b, "}");
}

/* ------------------------------------------------------------ debug data */
static void json_str(struct buf *b, const char *s) {    /* UTF-8 passes through; controls dropped */
    bprintf(b, "\"");
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') bprintf(b, "\\%c", c);
        else if (c == '\n') bprintf(b, "\\n");
        else if (c >= 0x20 && c != 0x7f) bprintf(b, "%c", c);
    }
    bprintf(b, "\"");
}

/* last `lines` lines of a file, ANSI colour codes stripped, secret-looking lines dropped
 * (filter = 0: kept - for logs that cannot hold secrets, e.g. dropbear's key fingerprints) */
static void tail_json_f(struct buf *b, const char *path, int lines, int filter) {
    char raw[12288], clean[12288];
    int fd = open(path, O_RDONLY);
    if (fd < 0) { json_str(b, "(no log)"); return; }
    off_t size = lseek(fd, 0, SEEK_END);
    off_t start = size > (off_t)sizeof raw - 1 ? size - (off_t)sizeof raw + 1 : 0;
    lseek(fd, start, SEEK_SET);
    ssize_t n = read(fd, raw, sizeof raw - 1);
    close(fd);
    if (n < 0) n = 0;
    raw[n] = 0;
    size_t o = 0;
    for (ssize_t i = 0; i < n && o < sizeof clean - 1; i++) {
        if (raw[i] == 0x1b) { while (i < n && raw[i] != 'm') i++; continue; }   /* ESC[..m */
        clean[o++] = raw[i];
    }
    clean[o] = 0;
    char *keep[64];
    int k = 0;
    for (char *ln = strtok(clean, "\n"); ln; ln = strtok(NULL, "\n")) {
        if (filter && (strcasestr(ln, "psk") || strcasestr(ln, "passw") || strcasestr(ln, "key") ||
                       strcasestr(ln, "token") || strcasestr(ln, "secret"))) continue;
        keep[k++ % 64] = ln;
    }
    struct buf t = { 0 };
    int first = k > lines ? k - lines : 0;
    for (int i = first; i < k; i++) bprintf(&t, "%s\n", keep[i % 64]);
    json_str(b, t.p ? t.p : "");
    free(t.p);
}

static void tail_json(struct buf *b, const char *path, int lines) { tail_json_f(b, path, lines, 1); }

static int proc_running(const char *name) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *e;
    int found = 0;
    while (!found && (e = readdir(d))) {
        if (e->d_name[0] < '0' || e->d_name[0] > '9') continue;
        char p[64], cmd[256];
        snprintf(p, sizeof p, "/proc/%s/cmdline", e->d_name);
        if (read_file(p, cmd, sizeof cmd) > 0 && strstr(cmd, name)) found = 1;
    }
    closedir(d);
    return found;
}

static int private_v4(unsigned long a) {                /* a: /proc/net hex, LE host order */
    unsigned long b0 = a & 0xff, b1 = (a >> 8) & 0xff;
    return a == 0 || b0 == 127 || b0 == 10 || (b0 == 172 && (b1 & 0xf0) == 16) ||
           (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254) || b0 >= 224;
}

/* call-home evidence: netguard counters, kernel no-route drops, routes, DNS, external TCP */
static void callhome_json(struct buf *b) {
    char ch[1600] = "", snmp[4096] = "", route[2048] = "", resolv[512] = "";
    bprintf(b, "\"callhome\":");
    if (read_file("/tmp/callhome.json", ch, sizeof ch) > 0 && ch[0] == '{') {
        ch[strcspn(ch, "\n")] = 0;
        bprintf(b, "%s", ch);
    } else {
        bprintf(b, "{\"blocked_connects\":0,\"blocked_dns\":0,\"hosts\":[],\"destinations\":[]}");
    }
    long noroutes = -1;
    if (read_file("/proc/net/snmp", snmp, sizeof snmp) > 0) {
        char *h = strstr(snmp, "Ip: "), *v = h ? strstr(h + 4, "Ip: ") : NULL;
        if (h && v) {
            int idx = -1, i = 0;
            char hdr[1024], val[1024];
            snprintf(hdr, sizeof hdr, "%.*s", (int)strcspn(h, "\n"), h);
            snprintf(val, sizeof val, "%.*s", (int)strcspn(v, "\n"), v);
            for (char *t = strtok(hdr, " "); t; t = strtok(NULL, " "), i++) if (!strcmp(t, "OutNoRoutes")) idx = i;
            i = 0;
            for (char *t = strtok(val, " "); t; t = strtok(NULL, " "), i++) if (i == idx) noroutes = atol(t);
        }
    }
    int defroute = 0;
    if (read_file("/proc/net/route", route, sizeof route) > 0)
        for (char *ln = strtok(route, "\n"); ln; ln = strtok(NULL, "\n")) {
            char ifn[32];
            unsigned long dst;
            if (sscanf(ln, "%31s %lx", ifn, &dst) == 2 && dst == 0) defroute = 1;
        }
    int dns = 0;
    if (read_file("/etc/resolv.conf", resolv, sizeof resolv) > 0)
        for (char *p = resolv; (p = strstr(p, "nameserver")); p += 10) dns++;
    bprintf(b, ",\"kernel_out_noroutes\":%ld,\"default_route\":%s,\"dns_servers\":%d,\"external_tcp\":[",
            noroutes, defroute ? "true" : "false", dns);
    FILE *f = fopen("/proc/net/tcp", "r");
    int n = 0;
    if (f) {
        char line[256];
        while (fgets(line, sizeof line, f)) {
            unsigned long rip, rport;
            unsigned int st;
            if (sscanf(line, " %*d: %*x:%*x %lx:%lx %x", &rip, &rport, &st) != 3) continue;
            if (st == 0x0A || private_v4(rip)) continue;
            bprintf(b, "%s\"%lu.%lu.%lu.%lu:%lu st=%02X\"", n++ ? "," : "", rip & 0xff, (rip >> 8) & 0xff,
                    (rip >> 16) & 0xff, rip >> 24, rport, st);
        }
        fclose(f);
    }
    bprintf(b, "]");
}

static char wdt_state[96] = "not set up";              /* shown in /api/debug; set by wdt_init/wdt_service */
static void ssh_debug(struct buf *b);                   /* SSH section below */
#define SSH_LOG "/var/log/ssh/current"

/* Wi-Fi signal for /api/debug. The "level" in /proc/net/wireless of the camera's vendor RTL8188FU
 * driver is a 0-100 strength, not dBm (still sent as "wifi_level_dbm", its old name, for existing
 * clients; the page shows it as a percentage). The RSSI in dBm (and the link speed) come from
 * wpa_supplicant: SIGNAL_POLL on its control socket. Asked at most every WIFI_SIG_EVERY_MS and
 * with a short timeout: the HTTP server is single-threaded and its loop feeds the watchdog, so a
 * wpa_supplicant that does not answer costs one /api/debug WIFI_SIG_WAIT_MS at most (none at all
 * when it is not running: no socket, the open fails at once). Station mode only: the setup
 * hotspot and the setup scan have no link to measure. */
#define WIFI_SIG_EVERY_MS 5000
#define WIFI_SIG_WAIT_MS  300
static int  wifi_rssi, wifi_speed, wifi_sig_ok;         /* the last SIGNAL_POLL; wifi_sig_ok 0 = none */
static ms_t wifi_sig_at;

static void wifi_signal_refresh(void) {
    ms_t now = now_ms();
    if (wifi_sig_at && now - wifi_sig_at < WIFI_SIG_EVERY_MS) return;
    wifi_sig_at = now ? now : 1;
    wifi_sig_ok = 0;
    if (strcmp(g_net_mode, "station")) return;
    static char r[WPACTL_REPLY_MAX + 1];
    int fd = wpactl_open("/var/run/wpa_supplicant", iface, "/tmp");
    if (fd < 0) return;
    int rssi = 0, speed = 0;
    /* RSSI 0 = the driver gave none (wpa_supplicant prints its zeroed field); real values are < 0 */
    if (wpactl_request(fd, "SIGNAL_POLL", r, sizeof r, WIFI_SIG_WAIT_MS) >= 0
        && wpactl_parse_signal(r, &rssi, &speed) == 0 && rssi < 0 && rssi >= -127) {
        wifi_rssi = rssi;
        wifi_speed = speed > 0 ? speed : 0;
        wifi_sig_ok = 1;
    }
    wpactl_close(fd);
}

static void debug_json(struct buf *b, const char *ip) {
    char up[64] = "", load[64] = "", mem[2048] = "", wl[512] = "", ts[32], s0[256] = "", s1[256] = "";
    read_file("/proc/uptime", up, sizeof up);
    read_file("/proc/loadavg", load, sizeof load);
    read_file("/proc/meminfo", mem, sizeof mem);
    read_file("/proc/net/wireless", wl, sizeof wl);
    read_file(DEV_PAN, s0, sizeof s0);
    read_file(DEV_TILT, s1, sizeof s1);
    utc_str(time(NULL), ts, sizeof ts);
    long memfree = 0, memavail = 0;
    char *m;
    if ((m = strstr(mem, "MemFree:"))) memfree = atol(m + 8);
    if ((m = strstr(mem, "MemAvailable:"))) memavail = atol(m + 13);
    int quality = 0, level = 0;                         /* the driver's 0-100 values (see above) */
    if ((m = strstr(wl, "wlan0:"))) sscanf(m + 6, "%*s %d. %d.", &quality, &level);
    wifi_signal_refresh();
    char rssi[16] = "null", speed[16] = "null";         /* JSON null: no RSSI from wpa_supplicant */
    if (wifi_sig_ok) {
        snprintf(rssi, sizeof rssi, "%d", wifi_rssi);
        if (wifi_speed) snprintf(speed, sizeof speed, "%d", wifi_speed);
    }
    load[strcspn(load, "\n")] = 0;
    s0[strcspn(s0, "\n")] = 0;
    s1[strcspn(s1, "\n")] = 0;
    bprintf(b, "{\"time_utc\":\"%s\",\"uptime_s\":%ld,\"load\":", ts, atol(up));
    json_str(b, load);
    bprintf(b, ",\"mem_free_kb\":%ld,\"mem_avail_kb\":%ld,\"ip\":\"%s\",\"mac\":\"%s\",\"wifi_quality\":%d,"
               "\"wifi_level_dbm\":%d,\"wifi_rssi_dbm\":%s,\"wifi_linkspeed_mbps\":%s,"
               "\"processes\":{\"vendor_app\":%s,\"wpa_supplicant\":%s,\"udhcpc\":%s},"
               "\"stepper_pan\":", memfree, memavail, ip, g_mac, quality, level, rssi, speed,
            proc_running("swann_2505ac") ? "true" : "false", proc_running("wpa_supplicant") ? "true" : "false",
            proc_running("udhcpc") ? "true" : "false");
    json_str(b, s0);
    bprintf(b, ",\"stepper_tilt\":");
    json_str(b, s1);
    bprintf(b, ",\"ptz_cal\":");
    cal_json(b);
    int active_subs = 0;
    for (int i = 0; i < NSUBS; i++) active_subs += subs[i].used;
    bprintf(b, ",\"subscriptions\":%d,\"recent_events\":[", active_subs);
    int n = hist_n < 20 ? hist_n : 20;
    for (int i = 0; i < n; i++) {
        struct hist *h = &hist[(hist_n - 1 - i) % 20];
        char t[32];
        utc_str(h->t, t, sizeof t);
        bprintf(b, "%s{\"t\":\"%s\",\"event\":", i ? "," : "", t);
        json_str(b, h->name);
        bprintf(b, "}");
    }
    bprintf(b, "],");
    callhome_json(b);
    char nerr[256] = "";
    read_file(NET_ERR, nerr, sizeof nerr);
    nerr[strcspn(nerr, "\r\n")] = 0;
    bprintf(b, ",\"firmware\":\"" FIRMWARE "\",\"name\":");
    json_str(b, cam_name());
    bprintf(b, ",\"net_mode\":");
    json_str(b, g_net_mode);
    bprintf(b, ",\"net_last_error\":");
    json_str(b, nerr);
    bprintf(b, ",\"time_source\":");
    json_str(b, time_source);
    bprintf(b, ",\"watchdog\":");
    json_str(b, wdt_state);
    char np[256] = "", gwp[INET_ADDRSTRLEN] = "", last[16] = "-";
    int sent = 0, lost = 0, fails = 0;
    if (read_file("/tmp/net_ping", np, sizeof np) > 0)
        sscanf(np, "gateway=%15s last_ms=%15s sent=%d lost=%d fails_in_row=%d", gwp, last, &sent, &lost, &fails);
    bprintf(b, ",\"router_ping\":{\"gateway\":");
    json_str(b, gwp);
    bprintf(b, ",\"last_ms\":%s,\"sent\":%d,\"lost\":%d,\"fails_in_row\":%d}",
            strspn(last, "0123456789.") == strlen(last) && last[0] ? last : "null", sent, lost, fails);
    bprintf(b, ",\"net_log\":");
    tail_json(b, "/tmp/net.log", 15);
    bprintf(b, ",\"settings\":");
    int cerr;
    char *conf = conf_read(&cerr), *save = NULL;
    struct buf shown = { 0 };                           /* the password is never shown */
    for (char *ln = conf ? strtok_r(conf, "\n", &save) : NULL; ln; ln = strtok_r(NULL, "\n", &save))
        bprintf(&shown, "%s\n", !strncmp(ln, "admin_pass=", 11) ? "admin_pass=(set)" : ln);
    free(conf);
    json_str(b, shown.p ? shown.p : "");
    free(shown.p);
    bprintf(b, ",\"ssh\":");
    ssh_debug(b);
    bprintf(b, ",\"ssh_log\":");
    tail_json_f(b, SSH_LOG, 15, 0);                     /* dropbear logs no secrets (no passwords exist) */
    bprintf(b, ",\"onvifd_log\":");
    tail_json(b, "/var/log/onvifd/current", 25);
    bprintf(b, ",\"app_log\":");
    tail_json(b, APP_LOG, 40);
    bprintf(b, "}");
}

/* ===================================================================== v0.6 */
/* --------------------------------------------------------- request helpers */
/* header value (case-insensitive name) from the request head: length, 0 = absent,
 * -1 = longer than the buffer (treated as invalid, never truncated) */
static int hdr_get(const char *req, const char *name, char *out, size_t n) {
    out[0] = 0;
    size_t nl = strlen(name);
    const char *end = strstr(req, "\r\n\r\n");
    for (const char *p = strstr(req, "\r\n"); p && (!end || p < end); p = strstr(p + 2, "\r\n")) {
        const char *h = p + 2;
        if (strncasecmp(h, name, nl) || h[nl] != ':') continue;
        h += nl + 1;
        while (*h == ' ' || *h == '\t') h++;
        size_t len = strcspn(h, "\r\n");
        if (len >= n) return -1;
        memcpy(out, h, len);
        out[len] = 0;
        return (int)len;
    }
    return 0;
}

/* value of `key` in an x-www-form-urlencoded string, URL-decoded: 1 found, 0 absent,
 * -1 too long for the buffer or containing a NUL byte */
static int form_get(const char *s, const char *key, char *out, size_t n) {
    size_t kl = strlen(key);
    out[0] = 0;
    for (const char *p = s; p && *p; ) {
        if (!strncmp(p, key, kl) && p[kl] == '=') {
            size_t o = 0;
            for (p += kl + 1; *p && *p != '&'; p++) {
                int c = (unsigned char)*p;
                if (c == '+') c = ' ';
                else if (c == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
                    char hx[3] = { p[1], p[2], 0 };
                    c = (int)strtol(hx, NULL, 16);
                    p += 2;
                }
                if (c == 0 || o + 1 >= n) return -1;
                out[o++] = (char)c;
            }
            out[o] = 0;
            return 1;
        }
        p = strchr(p, '&');
        if (p) p++;
    }
    return 0;
}

static int printable_ascii(const char *s, int allow_space) {
    for (; *s; s++)
        if ((unsigned char)*s < (allow_space ? 0x20 : 0x21) || (unsigned char)*s > 0x7e) return 0;
    return 1;
}

static void http_send(int fd, int status, const char *ctype, const char *extra, const char *body, size_t n) {
    const char *st = status == 200 ? "200 OK" : status == 302 ? "302 Found" : status == 400 ? "400 Bad Request" :
                     status == 401 ? "401 Unauthorized" : status == 403 ? "403 Forbidden" :
                     status == 404 ? "404 Not Found" : status == 405 ? "405 Method Not Allowed" :
                     status == 409 ? "409 Conflict" :
                     status == 429 ? "429 Too Many Requests" : "500 Internal Server Error";
    char head[1024];
    int hl = snprintf(head, sizeof head, "HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
                      "Connection: close\r\nCache-Control: no-store\r\nX-Frame-Options: DENY\r\n"
                      "Referrer-Policy: no-referrer\r\nServer: cctv-sd-onvifd\r\n%s\r\n",
                      st, ctype, n, extra ? extra : "");
    if (hl < 0 || (size_t)hl >= sizeof head) return;
    send_all(fd, head, (size_t)hl);
    if (n) send_all(fd, body, n);
}

/* 204 No Content, for GET /favicon.ico: the pages carry their icon inline (a data: URI), so a
 * browser that still asks gets an empty answer instead of a 404. A 204 has no body, so no
 * Content-Type and no Content-Length (RFC 9110 8.6, 15.3.5). */
static void http_no_content(int fd) {
    static const char head[] = "HTTP/1.1 204 No Content\r\nConnection: close\r\nCache-Control: max-age=86400\r\n"
                               "X-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\nServer: cctv-sd-onvifd\r\n\r\n";
    send_all(fd, head, sizeof head - 1);
}

static void json_reply(int fd, int status, struct buf *b) {
    http_send(fd, status, "application/json", NULL, b->p ? b->p : "", b->n);
}

static void json_err(int fd, int status, const char *msg) {
    struct buf b = { 0 };
    bprintf(&b, "{\"ok\":false,\"error\":");
    json_str(&b, msg);
    bprintf(&b, "}");
    json_reply(fd, status, &b);
    free(b.p);
}

static void redirect(int fd, const char *to) {
    char extra[256];
    snprintf(extra, sizeof extra, "Location: %s\r\n", to);
    http_send(fd, 302, "text/plain", extra, "", 0);
}

/* ------------------------------------------------------------ authentication */
/* Stateless HTTP Digest nonces, unique per challenge: 8 hex digits of monotonic seconds +
 * 8 hex digits of a challenge counter + 24 hex digits of HMAC-SHA1(secret, those 16).
 * Valid for 10 minutes; older ones get stale=true. */
static unsigned char auth_key[20];
static unsigned nonce_counter;
static ms_t auth_fail_window;
static long auth_fails;

static void auth_init(void) {
    if (random_bytes(auth_key, sizeof auth_key) != 0) {
        unsigned seed = (unsigned)time(NULL) ^ (unsigned)getpid();
        for (size_t i = 0; i < sizeof auth_key; i++) auth_key[i] = (unsigned char)rand_r(&seed);
    }
}

static void nonce_mac(const char head[16], char out[25]) {      /* head = ts(8) + counter(8) */
    uint8_t mac[20];
    char hx[41];
    hmac_sha1(auth_key, sizeof auth_key, head, 16, mac);
    hex_encode(mac, 20, hx);
    memcpy(out, hx, 24);
    out[24] = 0;
}

static void nonce_make(char out[41]) {
    char head[17], mac[25];
    snprintf(head, sizeof head, "%08lx%08x", (unsigned long)(now_ms() / 1000) & 0xffffffffUL, ++nonce_counter);
    nonce_mac(head, mac);
    snprintf(out, 41, "%s%s", head, mac);
}

static int nonce_ok(const char *nonce, int *stale) {
    char head[17], ts[9], mac[25];
    *stale = 0;
    if (strlen(nonce) != 40 || strspn(nonce, "0123456789abcdef") != 40) return 0;
    memcpy(head, nonce, 16);
    head[16] = 0;
    nonce_mac(head, mac);
    if (!ct_equal(mac, nonce + 16, 24)) return 0;
    memcpy(ts, nonce, 8);
    ts[8] = 0;
    unsigned long t = strtoul(ts, NULL, 16), now = (unsigned long)(now_ms() / 1000) & 0xffffffffUL;
    if (now - t > 600) { *stale = 1; return 0; }
    return 1;
}

/* value of one parameter (nonce=...) of an Authorization: Digest header */
static int digest_param(const char *h, const char *name, char *out, size_t n) {
    size_t nl = strlen(name);
    const char *p = h;
    if (!strncasecmp(p, "Digest", 6)) p += 6;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == ',') p++;
        const char *k = p;
        while (*p && *p != '=' && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t kl = (size_t)(p - k);
        while (*p == ' ' || *p == '\t') p++;
        if (*p != '=') { while (*p && *p != ',') p++; continue; }
        p++;
        while (*p == ' ' || *p == '\t') p++;
        const char *v = p;
        size_t vl;
        if (*p == '"') {
            v = ++p;
            while (*p && *p != '"') p += (*p == '\\' && p[1]) ? 2 : 1;
            vl = (size_t)(p - v);
            if (*p == '"') p++;
        } else {
            while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
            vl = (size_t)(p - v);
        }
        if (kl == nl && !strncasecmp(k, name, nl)) {
            if (vl >= n) return 0;
            memcpy(out, v, vl);
            out[vl] = 0;
            return 1;
        }
    }
    return 0;
}

static int auth_locked(void) {                      /* crude guard against password guessing */
    ms_t now = now_ms();
    if (now - auth_fail_window > 60000) { auth_fail_window = now; auth_fails = 0; }
    return auth_fails > 30;
}

static void auth_failed(void) { auth_fails++; }

/* Replay protection. Digest: the highest nonce count (nc) seen per nonce - a header can never be
 * used twice. WS-UsernameToken: nonces of accepted tokens are remembered for 10 minutes (and,
 * once the clock is synced, Created must be within 10 minutes). */
struct seen { char key[48]; unsigned long nc; ms_t at; };
static struct seen seen_digest[32], seen_wsse[64];

static int seen_fresh(struct seen *t, int n, const char *key, unsigned long nc) {
    ms_t now = now_ms();
    int oldest = 0;
    for (int i = 0; i < n; i++) {
        if (t[i].key[0] && now - t[i].at > 600000) t[i].key[0] = 0;          /* forget after 10 min */
        if (t[i].key[0] && !strcmp(t[i].key, key)) {
            if (nc <= t[i].nc) return 0;                                    /* replay */
            t[i].nc = nc;
            t[i].at = now;
            return 1;
        }
        if (!t[i].key[0] || t[i].at < t[oldest].at) oldest = i;
    }
    snprintf(t[oldest].key, sizeof t[oldest].key, "%s", key);
    t[oldest].nc = nc;
    t[oldest].at = now;
    return 1;
}

/* the Digest uri must be the request target (absolute "http://host/path" form accepted) */
static int digest_uri_ok(const char *authz, const char *target) {
    char u[300];
    if (!digest_param(authz, "uri", u, sizeof u)) return 0;
    const char *p = u;
    if (!strncasecmp(p, "http://", 7) && (p = strchr(p + 7, '/')) == NULL) p = "/";
    return !strcmp(p, target);
}

/* 1 = request may proceed */
static int http_authorized(const char *authz, const char *method, const char *target, int *stale) {
    *stale = 0;
    if (!cfg_pass[0]) return 1;
    if (!authz[0]) return 0;
    if (!strncasecmp(authz, "Basic ", 6)) return auth_basic_check(authz, cfg_user, cfg_pass) == 1;
    if (!strncasecmp(authz, "Digest ", 7)) {
        char nonce[64], nc[16] = "0";
        if (!digest_param(authz, "nonce", nonce, sizeof nonce) || !nonce_ok(nonce, stale)) return 0;
        if (!digest_uri_ok(authz, target)) return 0;
        if (auth_digest_check(authz, method, cfg_user, cfg_pass, REALM, nonce) != 1) return 0;
        digest_param(authz, "nc", nc, sizeof nc);
        if (!seen_fresh(seen_digest, 32, nonce, strtoul(nc, NULL, 16))) { logmsg("Digest replay refused"); return 0; }
        return 1;
    }
    return 0;
}

/* ONVIF WS-UsernameToken with replay protection */
static int wsse_authorized(const char *body) {
    if (auth_wsse_check(body, cfg_user, cfg_pass, (long)time(NULL), clock_synced ? 600 : 0) != 1) return 0;
    char nonce[48] = "";
    if (xml_text(body, "Nonce", nonce, sizeof nonce) && nonce[0] && !seen_fresh(seen_wsse, 64, nonce, 1)) {
        logmsg("WS-UsernameToken replay refused");
        return 0;
    }
    return 1;
}

static void send_challenge(int fd, int stale, int soap) {
    char nonce[41], chal[256], extra[384];
    nonce_make(nonce);
    auth_digest_challenge(chal, sizeof chal, REALM, nonce);
    snprintf(extra, sizeof extra, "WWW-Authenticate: %s%s\r\n", chal, stale ? ", stale=true" : "");
    if (soap) {
        struct buf b = { 0 };
        bprintf(&b, "%s<SOAP-ENV:Fault><SOAP-ENV:Code><SOAP-ENV:Value>SOAP-ENV:Sender</SOAP-ENV:Value>"
                    "<SOAP-ENV:Subcode><SOAP-ENV:Value>ter:NotAuthorized</SOAP-ENV:Value></SOAP-ENV:Subcode>"
                    "</SOAP-ENV:Code><SOAP-ENV:Reason><SOAP-ENV:Text xml:lang=\"en\">Sender not authorized"
                    "</SOAP-ENV:Text></SOAP-ENV:Reason></SOAP-ENV:Fault>%s", ENV_HEAD, ENV_TAIL);
        http_send(fd, 401, "application/soap+xml; charset=utf-8", extra, b.p, b.n);
        free(b.p);
    } else {
        static const char msg[] = "login required\n";
        http_send(fd, 401, "text/plain", extra, msg, sizeof msg - 1);
    }
}

/* ONVIF operations a client may call before authenticating (ONVIF Core: PRE_AUTH) */
static int onvif_pre_auth(const char *action) {
    static const char *ok[] = { "GetSystemDateAndTime", "GetCapabilities", "GetServices",
                                "GetServiceCapabilities", "GetHostname", "GetWsdlUrl", "GetEndpointReference" };
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++) if (!strcmp(action, ok[i])) return 1;
    return 0;
}

/* -------------------------------------------------- network manager interface */
static char g_net_mode[16];
static ms_t net_req_at;
static char net_req_val[16];
static char time_source[48] = "not set yet";

static void net_mode_refresh(void) {
    char m[16] = "";
    if (read_file(NET_MODE, m, sizeof m) > 0) m[strcspn(m, " \r\n")] = 0;
    snprintf(g_net_mode, sizeof g_net_mode, "%s", m);
}

static int in_setup(void) { return !strcmp(g_net_mode, "setup"); }

static void net_request(const char *what, long delay_ms) {   /* after the HTTP reply has gone out */
    snprintf(net_req_val, sizeof net_req_val, "%s", what);
    net_req_at = now_ms() + delay_ms;
}

static void net_request_service(ms_t now) {
    if (!net_req_at || now < net_req_at) return;
    net_req_at = 0;
    FILE *f = fopen(NET_REQ ".new", "w");
    if (f) { fprintf(f, "%s\n", net_req_val); fclose(f); rename(NET_REQ ".new", NET_REQ); }
    logmsg("network request: %s", net_req_val);
}

/* the home network's name from wpa.conf: our "#ssid=" line, else ssid="quoted" or ssid=<hex> */
static void wifi_ssid(char *out, size_t n) {
    char w[2048];
    out[0] = 0;
    if (read_file(WPA_PATH, w, sizeof w) <= 0) return;
    char *p = strstr(w, "#ssid=");
    if (p) { p += 6; snprintf(out, n, "%.*s", (int)strcspn(p, "\r\n"), p); return; }
    for (p = w; (p = strstr(p, "ssid=")); p += 5) {
        if (p > w && p[-1] != ' ' && p[-1] != '\t' && p[-1] != '\n') continue;   /* not "scan_ssid=" */
        const char *v = p + 5;
        if (*v == '"') { v++; snprintf(out, n, "%.*s", (int)strcspn(v, "\"\r\n"), v); return; }
        size_t hl = strspn(v, "0123456789abcdefABCDEF"), o = 0;
        for (size_t i = 0; i + 1 < hl && o + 1 < n && o < 32; i += 2) {
            char hx[3] = { v[i], v[i + 1], 0 };
            char c = (char)strtol(hx, NULL, 16);
            out[o++] = (unsigned char)c < 0x20 ? '?' : c;
        }
        out[o] = 0;
        return;
    }
}

static void setup_ssid(char *out, size_t n) {
    char m[5] = "0000";
    if (strlen(g_mac) >= 17) snprintf(m, sizeof m, "%c%c%c%c", g_mac[12], g_mac[13], g_mac[15], g_mac[16]);
    for (char *c = m; *c; c++) if (*c >= 'a' && *c <= 'f') *c = (char)(*c - 32);
    snprintf(out, n, "CCTV-Setup-%s", m);
}

/* Write the network to try (S99network keeps it if the camera joins, else drops it).
 * The passphrase is turned into the WPA PSK here and never stored. 0 = ok. */
static int write_wpa_try(const char *ssid, const char *pass, char *err, size_t en) {
    size_t sl = strlen(ssid), pl = strlen(pass);
    char hex_ssid[65], psk[65] = "";
    if (sl < 1 || sl > 32) { snprintf(err, en, "network name must be 1-32 bytes"); return -1; }
    if (pl) {
        if (pl == 64 && strspn(pass, "0123456789abcdefABCDEF") == 64) snprintf(psk, sizeof psk, "%s", pass);
        else if (pl < 8 || pl > 63 || !printable_ascii(pass, 1) ||
                 wpa_psk_hex(pass, (const uint8_t *)ssid, sl, psk) != 0) {
            snprintf(err, en, "Wi-Fi password must be 8-63 characters");
            return -1;
        }
    }
    hex_encode((const uint8_t *)ssid, sl, hex_ssid);
    char shown[33];
    snprintf(shown, sizeof shown, "%s", ssid);
    for (char *c = shown; *c; c++) if ((unsigned char)*c < 0x20 || *c == 0x7f) *c = '?';
    FILE *f = fopen(WPA_TRY ".new", "w");
    if (!f) { snprintf(err, en, "cannot write settings (%s)", strerror(errno)); return -1; }
    fprintf(f, "#ssid=%s\nnetwork={\n\tssid=%s\n\tscan_ssid=1\n", shown, hex_ssid);
    if (pl) fprintf(f, "\tkey_mgmt=WPA-PSK\n\tpsk=%s\n", psk);
    else fprintf(f, "\tkey_mgmt=NONE\n");
    fprintf(f, "}\n");
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    chmod(WPA_TRY ".new", 0600);
    if (rename(WPA_TRY ".new", WPA_TRY) != 0) { snprintf(err, en, "cannot save the network"); return -1; }
    return 0;
}

static int valid_ipv4(const char *s) {
    struct in_addr a;
    return s[0] && inet_pton(AF_INET, s, &a) == 1;
}

/* fixed-address settings: all four (dns optional) must be valid and ip/gw in one subnet */
static int check_static(const char *ip, const char *mask, const char *gw, const char *dns, char *err, size_t en) {
    struct in_addr a, m, g;
    if (!valid_ipv4(ip) || !valid_ipv4(mask) || !valid_ipv4(gw) || (dns[0] && !valid_ipv4(dns))) {
        snprintf(err, en, "enter address, netmask and router as numbers like 192.168.1.50");
        return -1;
    }
    inet_pton(AF_INET, ip, &a);
    inet_pton(AF_INET, mask, &m);
    inet_pton(AF_INET, gw, &g);
    uint32_t mm = ntohl(m.s_addr);
    if (mm == 0 || (~mm & (~mm + 1)) != 0) { snprintf(err, en, "netmask is not valid"); return -1; }
    if ((a.s_addr & m.s_addr) != (g.s_addr & m.s_addr) || a.s_addr == g.s_addr) {
        snprintf(err, en, "address and router must be different and in the same subnet");
        return -1;
    }
    return 0;
}

/* ------------------------------------------------------------- Wi-Fi scanning */
/* Station mode: SCAN through wpa_supplicant's control socket, results 4 s later.
 * Setup mode: S99network runs a short scan-only wpa_supplicant ("scanning") before it
 * opens the hotspot; we pick the results up and signal /tmp/scan_done. */
static struct wifi_ap scan_aps[32];
static int  scan_n;
static ms_t scan_at, scan_started;

static int wpa_cmd(const char *cmd, char *reply, size_t n) {
    int fd = wpactl_open("/var/run/wpa_supplicant", iface, "/tmp");
    if (fd < 0) return -1;
    int r = wpactl_request(fd, cmd, reply, n, 1500);
    wpactl_close(fd);
    return r;
}

static void scan_start(ms_t now) {
    char r[64];
    if (scan_started) return;
    if (wpa_cmd("SCAN", r, sizeof r) >= 0) scan_started = now ? now : 1;
}

static void scan_service(ms_t now) {
    if (!strcmp(g_net_mode, "scanning") && !scan_started && access("/tmp/scan_done", F_OK) != 0) scan_start(now);
    if (!scan_started || now - scan_started < 4000) return;
    static char res[WPACTL_REPLY_MAX + 1];
    if (wpa_cmd("SCAN_RESULTS", res, sizeof res) >= 0) {
        scan_n = wpactl_parse_scan_results(res, scan_aps, (int)(sizeof scan_aps / sizeof *scan_aps));
        scan_at = now;
        logmsg("Wi-Fi scan: %d networks", scan_n);
    }
    scan_started = 0;
    if (!strcmp(g_net_mode, "scanning")) {
        FILE *f = fopen("/tmp/scan_done", "w");
        if (f) fclose(f);
    }
}

static void aps_json(struct buf *b) {
    char s[WPACTL_SSID_JSON_MAX];
    bprintf(b, "[");
    for (int i = 0; i < scan_n; i++) {
        if (wpactl_json_escape_ssid(&scan_aps[i], s, sizeof s) < 0) continue;
        bprintf(b, "%s{\"ssid\":%s,\"signal\":%d,\"security\":%d,\"wpa3_only\":%s}", i ? "," : "", s,
                scan_aps[i].signal_dbm, scan_aps[i].security, scan_aps[i].sae_only ? "true" : "false");
    }
    bprintf(b, "]");
}

/* ---------------------------------------------- setup-mode DHCP + captive DNS */
static int setup_dhcp_fd = -1, setup_dns_fd = -1;
static ms_t setup_retry_at;

/* each service opened on its own; a failed one is retried every 10 s (never every loop pass,
 * and an open socket is never overwritten) */
static void setup_service(const char *ip, int up) {
    int want = in_setup() && up && !strcmp(ip, SETUP_IP);
    if (want && (setup_dhcp_fd < 0 || setup_dns_fd < 0) && now_ms() >= setup_retry_at) {
        struct in_addr sip;
        inet_pton(AF_INET, SETUP_IP, &sip);
        if (setup_dhcp_fd < 0) {
            struct dhcpd_cfg c;
            memset(&c, 0, sizeof c);
            snprintf(c.ifname, sizeof c.ifname, "%s", iface);
            c.server_ip = sip;
            inet_pton(AF_INET, "255.255.255.0", &c.netmask);
            inet_pton(AF_INET, "192.168.4.2", &c.pool_first);
            c.pool_size = 16;
            c.lease_secs = 600;
            snprintf(c.captive_url, sizeof c.captive_url, "%s", SETUP_URL);
            c.server_port = 67;
            c.client_port = 68;
            setup_dhcp_fd = dhcpd_open(&c);
        }
        if (setup_dns_fd < 0) setup_dns_fd = dnscap_open(sip, 53);
        logmsg("setup mode: DHCP %s, captive DNS %s", setup_dhcp_fd >= 0 ? "on" : "FAILED (retry in 10 s)",
               setup_dns_fd >= 0 ? "on" : "FAILED (retry in 10 s)");
        if (setup_dhcp_fd < 0 || setup_dns_fd < 0) setup_retry_at = now_ms() + 10000;
    } else if (!want && (setup_dhcp_fd >= 0 || setup_dns_fd >= 0)) {
        if (setup_dhcp_fd >= 0) dhcpd_close(setup_dhcp_fd);
        if (setup_dns_fd >= 0) dnscap_close(setup_dns_fd);
        setup_dhcp_fd = setup_dns_fd = -1;
        setup_retry_at = 0;
        logmsg("setup mode services stopped");
    }
}

/* ------------------------------------------------------------------- mDNS */
static int  mdns_fd = -1, mdns_announced;
static char mdns_ip[INET_ADDRSTRLEN];
static ms_t mdns_next, mdns_retry_at;

static void mdns_service(const char *ip, int up, ms_t now) {
    if (!up) {
        if (mdns_fd >= 0) { mdns_close(mdns_fd); mdns_fd = -1; }
        mdns_ip[0] = 0;
        return;
    }
    if (strcmp(ip, mdns_ip)) mdns_retry_at = 0;                /* new address: try at once */
    if ((mdns_fd < 0 && now >= mdns_retry_at) || strcmp(ip, mdns_ip)) {
        if (mdns_fd >= 0) mdns_close(mdns_fd);
        struct in_addr a;
        inet_pton(AF_INET, ip, &a);
        mdns_fd = mdns_open(iface, a, 5353, 0);
        if (mdns_fd < 0) {
            if (!mdns_retry_at) logmsg("mDNS unavailable on %s - retrying every 30 s", ip);
            mdns_retry_at = now + 30000;
        }
        snprintf(mdns_ip, sizeof mdns_ip, "%s", ip);
        mdns_announced = 0;
        mdns_next = now + 1000;
    }
    if (mdns_fd >= 0 && mdns_announced < 2 && now >= mdns_next) {
        struct in_addr a;
        inet_pton(AF_INET, mdns_ip, &a);
        mdns_announce(mdns_fd, cam_name(), a);
        mdns_announced++;
        mdns_next = now + 1000;
    }
}

/* ------------------------------------------------------- button + status light */
/* Button: hold RESET_HOLD_MS -> factory reset. Light: setup mode = slow blue blink,
 * held >= 2 s = fast blue blink, held >= RESET_HOLD_MS = fast red blink ("release now"),
 * normal = blue on if led=1 else off (dark at night).
 * While an SSH turn-on request waits (POST /api/ssh enabled=1, SSH section below), a shorter
 * press that began after the request confirms it: someone is at the camera. */
#define BUTTON_ACTIVE_LOW 1
#define LED_ACTIVE_LOW    0
static struct button g_btn;
static int  ui_ok, ui_held_stage = -1, factory_reset_begun;   /* begun: no SSH turn-on until the reboot */
static ms_t factory_reset_at, ui_down_at;               /* ui_down_at: loop time of the press's first pressed sample */
static char ui_mode[16];

static ms_t ssh_req_at;                                 /* the SSH turn-on window (SSH section below) */
static int  ssh_waiting(ms_t now);
static void ssh_window_end(const char *why);
static void ssh_confirm(ms_t now, const char *how);

static void ui_init(void) {
    if (gpio_init("/sys/class/gpio") != 0) { logmsg("GPIO sysfs not available - button/light disabled"); return; }
    /* export only: the pin is already an input with the vendor driver's IRQ on it
     * (S04gpio + gpio_driver.ko), so its direction is never written */
    if (gpio_export(GPIO_BUTTON) != 0) {
        logmsg("reset button GPIO %d not available", GPIO_BUTTON);
        return;
    }
    button_init(&g_btn, GPIO_BUTTON, BUTTON_ACTIVE_LOW);
    led_add(GPIO_LED_BLUE, LED_ACTIVE_LOW);
    led_add(GPIO_LED_RED, LED_ACTIVE_LOW);
    ui_ok = 1;
}

static void ui_lights(ms_t now, int force) {
    char want[16];
    snprintf(want, sizeof want, "%s%d", g_net_mode, cfg_led);
    if (!force && !strcmp(want, ui_mode)) return;
    snprintf(ui_mode, sizeof ui_mode, "%s", want);
    led_set(GPIO_LED_RED, LED_OFF, (long)now);
    led_set(GPIO_LED_BLUE, in_setup() ? LED_BLINK_SLOW : cfg_led ? LED_ON : LED_OFF, (long)now);
}

static void ui_tick(ms_t now) {
    if (!ui_ok) return;
    long held = 0;
    enum button_event e = button_poll(&g_btn, (long)now, &held);
    if (e == BUTTON_DOWN) { logmsg("reset button pressed"); ui_held_stage = 0; ui_down_at = now - held; }
    /* only while the latest sample still reads pressed: during a release's debounce gpio_min
     * keeps reporting HELD, and after a busy loop that hold already counts the late-seen release */
    if (e == BUTTON_HELD && g_btn.raw == g_btn.stable) {
        int stage = held >= RESET_HOLD_MS ? 2 : held >= 2000 ? 1 : 0;
        if (stage != ui_held_stage) {
            ui_held_stage = stage;
            led_set(GPIO_LED_BLUE, stage == 1 ? LED_BLINK_FAST : LED_OFF, (long)now);
            led_set(GPIO_LED_RED, stage == 2 ? LED_BLINK_FAST : LED_OFF, (long)now);
        }
    }
    if (e == BUTTON_UP) {
        /* Reset only if the red "release now" light came on while the button was still held.
         * The release time alone can overstate the hold by however long this loop was busy
         * (a slow HTTP client can hold it for 2 s), which could turn an 8 s press into a reset. */
        int armed = ui_held_stage == 2;
        /* An SSH turn-on request is confirmed only by a press made for it: begun (first pressed
         * sample) at or after the request - one already under way never counts - and released
         * before the red light, below RESET_HOLD_MS. A factory-reset press never confirms. */
        int win = ssh_waiting(now), confirm = win && !armed && held < RESET_HOLD_MS && ui_down_at >= ssh_req_at;
        logmsg("reset button released after %ld ms%s%s", held,
               !armed && held >= RESET_HOLD_MS ? " - red light was not shown yet, no reset" : "",
               !win || armed ? "" : confirm ? " - confirms the SSH turn-on request" :
               held >= RESET_HOLD_MS ? ", too long to confirm the SSH turn-on request" :
               " - pressed before the SSH turn-on request: not a confirmation");
        ui_held_stage = -1;
        if (armed && !factory_reset_at) {
            factory_reset_at = now + 300;
            led_set(GPIO_LED_RED, LED_ON, (long)now);
            led_set(GPIO_LED_BLUE, LED_OFF, (long)now);
            factory_reset_begun = 1;                    /* nothing may turn SSH on in the erased settings */
            ssh_window_end("factory reset - SSH turn-on request cancelled");
        } else {
            ui_lights(now, 1);
        }
        if (confirm) ssh_confirm(now, "with the camera button");
    }
    if (ui_held_stage < 0 && !factory_reset_at) ui_lights(now, 0);
    led_tick((long)now);
}

static void factory_reset_service(ms_t now) {
    if (!factory_reset_at || now < factory_reset_at) return;
    factory_reset_at = 0;
    logmsg("FACTORY RESET from the button: erasing all settings, rebooting into setup mode");
    if (system("/usr/sbin/cctv-factory-reset") != 0 &&                  /* + scrubs stock Wi-Fi creds */
        system("rm -rf " PERSIST " && mkdir -p " PERSIST) != 0) logmsg("erase reported an error");
    persist_sync();
    reboot_at = now + 500;
}

/* ------------------------------------------------------ hardware watchdog */
/* The SoC has a hardware watchdog (ratelvxx_wdt, /dev/watchdog0, max 60 s), unused by the stock
 * firmware. We feed it every 5 s from the main loop, so a frozen kernel or a hung onvifd resets
 * the camera within a minute. It is never closed with the magic 'V': if onvifd dies,
 * S99onvif restarts it well within the timeout. Not armed in maintenance boots
 * (console=ttyAMA0), so debugging cannot trigger resets.
 * Video health: if the vendor RTSP server stops answering for 10 minutes in normal operation,
 * we stop feeding so the camera restarts - at most 3 times in a row (counter in
 * PERSIST/wdt_resets, cleared after an hour of good video), so a broken sensor cannot cause
 * an endless reboot loop. */
#define WDT_TIMEOUT_S     60
#define WDT_KICK_MS       5000L
#define RTSP_DOWN_MS      (10 * 60000L)
/* every probe is a TCP connect that the vendor app logs as a client coming and going (about 5 log lines and a
 * StreamOn/StreamOff pair): every 2 min is plenty to notice 10 min of downtime */
#define RTSP_CHECK_MS     (2 * 60000L)
#define RTSP_MIN_UPTIME   (15 * 60000L)
#define WDT_MAX_RESETS    3
#define WDT_COUNT_FILE    PERSIST "/wdt_resets"
static int  wdt_fd = -1, wdt_starving, wdt_capped;
static ms_t wdt_last_kick, rtsp_check_at, rtsp_down_since, rtsp_up_since;

static void wdt_init(void) {
    char cmdline[1024] = "";
    read_file("/proc/cmdline", cmdline, sizeof cmdline);
    if (strstr(cmdline, "console=ttyAMA0")) {
        snprintf(wdt_state, sizeof wdt_state, "not armed (maintenance boot)");
        logmsg("maintenance boot: hardware watchdog not armed");
        return;
    }
    wdt_fd = open("/dev/watchdog0", O_WRONLY | O_CLOEXEC);
    if (wdt_fd < 0) {
        snprintf(wdt_state, sizeof wdt_state, "not available (%s)", strerror(errno));
        logmsg("hardware watchdog not available (%s)", strerror(errno));
        return;
    }
    int t = WDT_TIMEOUT_S;
    if (ioctl(wdt_fd, WDIOC_SETTIMEOUT, &t) != 0) t = -1;
    ioctl(wdt_fd, WDIOC_KEEPALIVE, 0);
    wdt_last_kick = now_ms();
    snprintf(wdt_state, sizeof wdt_state, "armed, %d s timeout, fed every %ld s", t, WDT_KICK_MS / 1000);
    logmsg("hardware watchdog armed (timeout %d s)", t);
}

static int rtsp_alive(void) {                           /* the vendor RTSP server accepts a connection */
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (s < 0) return 1;                                /* cannot tell: assume alive */
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(RTSP_PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int ok = connect(s, (struct sockaddr *)&a, sizeof a) == 0;
    if (!ok && errno == EINPROGRESS) {
        struct pollfd p = { s, POLLOUT, 0 };
        int err = 0;
        socklen_t el = sizeof err;
        ok = poll(&p, 1, 300) == 1 && getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el) == 0 && err == 0;
    }
    close(s);
    return ok;
}

static int wdt_count(int add) {
    char v[16] = "0";
    read_file(WDT_COUNT_FILE, v, sizeof v);
    int n = atoi(v) + add;
    if (add || n < 0) {
        FILE *f = fopen(WDT_COUNT_FILE, "w");
        if (f) { fprintf(f, "%d\n", n < 0 ? 0 : n); fflush(f); fsync(fileno(f)); fclose(f); }
    }
    return n;
}

static void wdt_service(ms_t now) {
    if (wdt_fd < 0) return;
    int normal = !in_setup() && access(WPA_PATH, F_OK) == 0 && now > RTSP_MIN_UPTIME;
    if (!normal) rtsp_down_since = 0;
    if (normal && now >= rtsp_check_at) {
        rtsp_check_at = now + RTSP_CHECK_MS;
        if (rtsp_alive()) {
            rtsp_down_since = 0;
            if (!rtsp_up_since) rtsp_up_since = now;
            if (now - rtsp_up_since > 3600000L && wdt_count(0) > 0) { unlink(WDT_COUNT_FILE); logmsg("video healthy for 1 h: watchdog restart counter cleared"); }
        } else {
            rtsp_up_since = 0;
            if (!rtsp_down_since) { rtsp_down_since = now; logmsg("vendor RTSP server not answering"); }
        }
    }
    if (rtsp_down_since && now - rtsp_down_since > RTSP_DOWN_MS && !wdt_starving && !wdt_capped) {
        if (wdt_count(0) >= WDT_MAX_RESETS) {
            wdt_capped = 1;
            snprintf(wdt_state, sizeof wdt_state, "armed; video down, but already restarted %d times", WDT_MAX_RESETS);
            logmsg("video still down, but the watchdog already restarted the camera %d times - not again", WDT_MAX_RESETS);
        } else {
            wdt_count(1);
            persist_sync();
            wdt_starving = 1;
            snprintf(wdt_state, sizeof wdt_state, "video down 10 min: restarting the camera");
            logmsg("video down for 10 min - letting the hardware watchdog restart the camera");
        }
    }
    if (!wdt_starving && now - wdt_last_kick >= WDT_KICK_MS) {
        ioctl(wdt_fd, WDIOC_KEEPALIVE, 0);
        wdt_last_kick = now;
    }
}

/* --------------------------------------------------------- time server (NTP) */
/* camera.conf ntp= : empty -> the router; an IPv4 address; or a name resolved once via
 * the DHCP/fixed DNS server (/tmp/dns). In LAN-only mode a host route to a server
 * outside the LAN is added for that one address, so time sync works without opening
 * a default route (the vendor app is still fenced by bindlocal.so). */
static int  dnsq_sock = -1;
static ms_t dnsq_deadline, dnsq_retry_at;
static unsigned short dnsq_id;
static struct in_addr ntp_resolved;
static char ntp_resolved_for[80], ntp_routed[INET_ADDRSTRLEN];

static void dnsq_start(const char *name) {
    char dns[64];
    struct in_addr srv;
    if (dnsq_sock >= 0 || now_ms() < dnsq_retry_at) return;
    if (read_file("/tmp/dns", dns, sizeof dns) <= 0) return;
    dns[strcspn(dns, " \r\n")] = 0;
    if (inet_pton(AF_INET, dns, &srv) != 1) return;
    unsigned char q[300];
    size_t o = 12, nl = strlen(name);
    if (nl == 0 || nl > 253) return;
    memset(q, 0, 12);
    dnsq_id = (unsigned short)(now_ms() ^ getpid());
    q[0] = (unsigned char)(dnsq_id >> 8); q[1] = (unsigned char)dnsq_id; q[2] = 0x01; q[5] = 1;  /* RD, QDCOUNT 1 */
    for (const char *p = name; *p; ) {
        size_t l = strcspn(p, ".");
        if (l == 0 || l > 63 || o + l + 2 > sizeof q - 5) return;
        q[o++] = (unsigned char)l;
        memcpy(q + o, p, l);
        o += l;
        p += l;
        if (*p == '.') p++;
    }
    q[o++] = 0;
    q[o++] = 0; q[o++] = 1; q[o++] = 0; q[o++] = 1;               /* type A, class IN */
    dnsq_sock = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (dnsq_sock < 0) return;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(53), .sin_addr = srv };
    sendto(dnsq_sock, q, o, 0, (struct sockaddr *)&a, sizeof a);
    dnsq_deadline = now_ms() + 3000;
    snprintf(ntp_resolved_for, sizeof ntp_resolved_for, "%s", name);
    ntp_resolved.s_addr = 0;
}

static void dnsq_done(int ok) {
    if (dnsq_sock >= 0) close(dnsq_sock);
    dnsq_sock = -1;
    if (!ok) { dnsq_retry_at = now_ms() + 60000; ntp_resolved_for[0] = 0; }
}

static void dnsq_readable(void) {
    unsigned char r[512];
    ssize_t n = recv(dnsq_sock, r, sizeof r, 0);
    if (n < 12 || ((r[0] << 8) | r[1]) != dnsq_id || !(r[2] & 0x80) || (r[3] & 0x0f)) { dnsq_done(0); return; }
    size_t o = 12, len = (size_t)n;
    int qd = (r[4] << 8) | r[5], an = (r[6] << 8) | r[7];
    for (int i = 0; i < qd; i++) {                                 /* skip questions */
        while (o < len && r[o] && (r[o] & 0xc0) != 0xc0) o += (size_t)r[o] + 1;
        o += (o < len && (r[o] & 0xc0) == 0xc0) ? 2 : 1;
        o += 4;
    }
    for (int i = 0; i < an && o + 12 <= len; i++) {
        while (o < len && r[o] && (r[o] & 0xc0) != 0xc0) o += (size_t)r[o] + 1;
        o += (o < len && (r[o] & 0xc0) == 0xc0) ? 2 : 1;
        if (o + 10 > len) break;
        int type = (r[o] << 8) | r[o + 1];
        size_t rdl = (size_t)((r[o + 8] << 8) | r[o + 9]);
        o += 10;
        if (o + rdl > len) break;
        if (type == 1 && rdl == 4) {
            memcpy(&ntp_resolved.s_addr, r + o, 4);
            logmsg("time server %s = %s", ntp_resolved_for, inet_ntoa(ntp_resolved));
            dnsq_done(1);
            return;
        }
        o += rdl;
    }
    dnsq_done(0);
}

/* in LAN-only mode: a host route through the router to an off-LAN time server */
static void ntp_route(struct in_addr srv) {
    char ip[INET_ADDRSTRLEN], internet[8] = "", cmd[160], gw[32];
    struct in_addr g;
    if (conf_get_str("internet", internet, sizeof internet) && !strcmp(internet, "1")) return;
    inet_ntop(AF_INET, &srv, ip, sizeof ip);
    if (!strcmp(ip, ntp_routed)) return;
    uint32_t a = ntohl(srv.s_addr);
    if ((a >> 24) == 10 || (a >> 20) == 0xac1 || (a >> 16) == 0xc0a8) return;   /* private: on the LAN */
    if (!default_gateway(&g)) return;
    inet_ntop(AF_INET, &g, gw, sizeof gw);
    snprintf(cmd, sizeof cmd, "busybox route add -host %s gw %s 2>/dev/null", ip, gw);
    if (system(cmd) == 0) logmsg("host route to time server %s via %s", ip, gw);
    snprintf(ntp_routed, sizeof ntp_routed, "%s", ip);
}

/* where to send SNTP: 1 = *srv set */
static int ntp_server(struct in_addr *srv) {
    char ntp[80];
    if (!conf_get_str("ntp", ntp, sizeof ntp)) return default_gateway(srv);
    if (inet_pton(AF_INET, ntp, srv) == 1) { ntp_route(*srv); return 1; }
    if (!strcmp(ntp, ntp_resolved_for) && ntp_resolved.s_addr) { *srv = ntp_resolved; ntp_route(*srv); return 1; }
    if (strcmp(ntp, ntp_resolved_for)) dnsq_start(ntp);
    return default_gateway(srv);                                   /* meanwhile: the router */
}

/* ------------------------------------------------------------------ JSON */
static void config_json(struct buf *b) {
    static const char *keys[] = { "tz", "net_mode", "ip", "mask", "gw", "dns", "ntp" };
    char v[96];
    bprintf(b, "{\"name\":");
    json_str(b, cam_name());
    for (size_t i = 0; i < sizeof keys / sizeof *keys; i++) {
        conf_get_str(keys[i], v, sizeof v);
        if (!strcmp(keys[i], "net_mode") && strcmp(v, "static")) snprintf(v, sizeof v, "dhcp");
        bprintf(b, ",\"%s\":", keys[i]);
        json_str(b, v);
    }
    char inet[8] = "";
    conf_get_str("internet", inet, sizeof inet);
    wifi_ssid(v, sizeof v);
    bprintf(b, ",\"tracking\":%d,\"highlight\":%d,\"pan_invert\":%d,\"tilt_invert\":%d,\"led\":%d,"
               "\"internet\":%d,\"admin_user\":", app_opt_get("Motion Tracking"), app_opt_get("Highlight Detection"),
            cfg_pan_invert, cfg_tilt_invert, cfg_led, atoi(inet) != 0);
    json_str(b, cfg_user);
    char label[64];
    app_str_get("Name", label, sizeof label);
    bprintf(b, ",\"label\":");
    json_str(b, label);
    bprintf(b, ",\"auth_enabled\":%s,\"wifi_ssid\":", cfg_pass[0] ? "true" : "false");
    json_str(b, v);
    setup_ssid(v, sizeof v);
    bprintf(b, ",\"setup_ssid\":");
    json_str(b, v);
    bprintf(b, ",\"managed\":%s,\"nvr_host\":", cfg_managed ? "true" : "false");
    json_str(b, cfg_nvr_host);
    bprintf(b, ",\"nvr_ip\":");
    json_str(b, cfg_nvr_ip);
    bprintf(b, ",\"managed_since\":");
    json_str(b, cfg_managed_since);
    bprintf(b, ",\"ptz_calibrate\":\"%s\",\"firmware\":\"" FIRMWARE "\"}", cal_mode);
}

/* --------------------------------------------------------- SSH (maintenance) */
/* /etc/init.d/S95ssh runs dropbear (root, public-key login only, no forwarding) while
 * camera.conf has ssh=1 AND authorized_keys holds a key; it makes the ed25519 host key on the
 * first start and writes its public line to hostkey_ed25519.pub. onvifd manages the switch and
 * the keys (GET / POST /api/ssh, backup / restore). Keys are checked strictly: one bare OpenSSH
 * public key line (no options prefix), a known type whose base64 blob decodes and names that
 * same type, RSA 2048..8192 bits, comment printable ASCII <= 64; at most 8 keys, no duplicates.
 * Turning SSH on or adding a key needs the camera's login password to be set (SSH is a root
 * shell) and is refused while the open setup hotspot is up (S95ssh does not run dropbear then
 * either); removing the password turns SSH off and stops dropbear before the reply. A factory
 * reset deletes the folder (keys + host key): every SSH access is revoked.
 * Turning SSH on also needs someone at the camera: POST enabled=1 only opens a 2-minute window,
 * and SSH turns on when a press of the camera's button (ui_tick: begun after the request, released
 * before the red light - any press under 10 s) or the console helper cctv-ssh-confirm confirms it.
 * On a camera without a password the API is open to the whole LAN (anyone can set a password, add
 * a key and ask for SSH): only the button tells the owner apart. */
#define SSH_DIR         PERSIST "/ssh"
#define SSH_KEYS        SSH_DIR "/authorized_keys"
#define SSH_HOSTPUB     SSH_DIR "/hostkey_ed25519.pub"
#define SSH_STATE       "/tmp/ssh_state"         /* S95ssh's last status line */
#define SSH_PORT        22
#define SSH_MAX_KEYS    8
#define SSH_LINE_MAX    2048                     /* an RSA-8192 key + a 64-character comment is ~1470 */
#define SSH_COMMENT_MAX 64
#define SSH_LIST_MAX    3000                     /* dropbear reads lines up to 3000: listing looks that far */
#define SSH_FILE_MAX    32768                    /* a larger authorized_keys (hand-made) is not edited */

struct ssh_key {
    char type[40], fp[52], comment[SSH_COMMENT_MAX + 1];
    int  bits, options;                          /* options: an options prefix (only hand-edited lines) */
};

static const char *const SSH_TYPES[] = { "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                                         "ecdsa-sha2-nistp521", "ssh-rsa", "sk-ssh-ed25519@openssh.com",
                                         "sk-ecdsa-sha2-nistp256@openssh.com" };

static int ssh_type_known(const char *t, size_t n) {
    for (size_t i = 0; i < sizeof SSH_TYPES / sizeof *SSH_TYPES; i++)
        if (strlen(SSH_TYPES[i]) == n && !memcmp(SSH_TYPES[i], t, n)) return 1;
    return 0;
}

/* SSH wire format (RFC 4251): uint32 length + bytes */
struct sshbuf { const uint8_t *p; size_t n; };

static int sb_string(struct sshbuf *b, const uint8_t **s, size_t *len) {
    if (b->n < 4) return -1;
    uint32_t l = ((uint32_t)b->p[0] << 24) | ((uint32_t)b->p[1] << 16) | ((uint32_t)b->p[2] << 8) | b->p[3];
    if (l > b->n - 4) return -1;
    *s = b->p + 4;
    *len = l;
    b->p += 4 + (size_t)l;
    b->n -= 4 + (size_t)l;
    return 0;
}

static int sb_is(struct sshbuf *b, const char *want) {           /* the next string is `want` */
    const uint8_t *s;
    size_t l;
    return sb_string(b, &s, &l) == 0 && l == strlen(want) && !memcmp(s, want, l);
}

static int sb_fixed(struct sshbuf *b, size_t want, int first) {  /* a string of `want` bytes (first byte) */
    const uint8_t *s;
    size_t l;
    return sb_string(b, &s, &l) == 0 && l == want && (first < 0 || s[0] == first);
}

static int sb_app(struct sshbuf *b) {                            /* FIDO key: application, e.g. "ssh:" */
    const uint8_t *s;
    size_t l;
    if (sb_string(b, &s, &l) != 0 || l < 1 || l > 255) return 0;
    for (size_t i = 0; i < l; i++) if (s[i] < 0x20 || s[i] > 0x7e) return 0;
    return 1;
}

/* a positive mpint in minimal form: its bit count (*odd = lowest bit), -1 if malformed */
static int sb_mpint(struct sshbuf *b, int *odd) {
    const uint8_t *s;
    size_t l;
    if (sb_string(b, &s, &l) != 0 || l == 0 || (s[0] & 0x80)) return -1;
    if (s[0] == 0) {                                             /* only in front of a high bit */
        if (l < 2 || !(s[1] & 0x80)) return -1;
        s++;
        l--;
    }
    if (l > 1100) return -1;
    *odd = s[l - 1] & 1;
    int bits = (int)l * 8;
    for (unsigned top = s[0]; bits > 0 && !(top & 0x80); top <<= 1) bits--;
    return bits;
}

/* One OpenSSH public key line -> *k and its canonical form "type base64[ comment]" (norm: at
 * least SSH_LINE_MAX + 1 bytes for strict). strict: the add_key / restore rules. !strict: reading
 * what is installed, as leniently as dropbear does (lines up to 3000 bytes, an options prefix from
 * a hand edit is skipped and reported, odd bytes become '?', a long comment is cut) - so a key that
 * can log in is never hidden from the web page. 0 = ok, else -1 with err. */
static int ssh_key_parse(const char *line, int strict, struct ssh_key *k, char *norm, size_t nn, char *err, size_t en) {
    static const char ws[] = " \t\r\n";
    char buf[SSH_LIST_MAX + 1], canon[SSH_LIST_MAX + 1];
    uint8_t blob[SSH_LIST_MAX];
    memset(k, 0, sizeof *k);
    err[0] = 0;
    size_t n = strlen(line), max = strict ? SSH_LINE_MAX : SSH_LIST_MAX;
    while (n && strchr(ws, line[n - 1])) n--;
    while (n && strchr(ws, line[0])) { line++; n--; }
    if (!n) { snprintf(err, en, "paste one public key line (ssh-ed25519 AAAA... comment)"); return -1; }
    if (n > max) { snprintf(err, en, "key line too long (at most %d characters)", (int)max); return -1; }
    memcpy(buf, line, n);
    buf[n] = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)buf[i];
        if ((c < 0x20 && c != '\t') || c > 0x7e) {
            if (!strict) { buf[i] = '?'; continue; }
            snprintf(err, en, "only one line of plain ASCII text: control characters and other bytes are not allowed");
            return -1;
        }
    }
    char *type = buf;
    size_t tl = strcspn(type, " \t");
    if (!ssh_type_known(type, tl)) {
        /* options ("command=..." etc.) end at the first blank outside quotes, then the key type. Quotes
         * are tracked exactly like dropbear's checkpubkey_line (where a backslash does not keep a '"'
         * from toggling), so the listing sees the same key dropbear would accept. */
        char *q = buf;
        for (int quoted = 0, esc = 0; *q && (quoted || (*q != ' ' && *q != '\t')); q++) {
            esc = !esc && *q == '\\';
            if (!esc && *q == '"') quoted = !quoted;
        }
        q += strspn(q, " \t");
        size_t ql = strcspn(q, " \t");
        if (*q && ssh_type_known(q, ql) && !strict) {
            k->options = 1;
            type = q;
            tl = ql;
        } else if (*q && ssh_type_known(q, ql)) {
            snprintf(err, en, "key options (command=, from=, no-pty ...) are not allowed: paste only the key line "
                              "starting with its type, e.g. ssh-ed25519");
            return -1;
        } else {
            snprintf(err, en, "unsupported key type \"%.*s\": use ssh-ed25519, ecdsa-sha2-nistp256/384/521, ssh-rsa "
                              "(at least 2048 bits) or a FIDO key (sk-ssh-ed25519@openssh.com, "
                              "sk-ecdsa-sha2-nistp256@openssh.com)", (int)(tl < 32 ? tl : 32), buf);
            return -1;
        }
    }
    char *b64 = type + tl;
    b64 += strspn(b64, " \t");
    size_t bl = strcspn(b64, " \t");
    char *cm = b64 + bl;
    cm += strspn(cm, " \t");
    type[tl] = 0;
    b64[bl] = 0;
    snprintf(k->type, sizeof k->type, "%s", type);
    if (!bl) { snprintf(err, en, "the key data (base64) is missing after %s", k->type); return -1; }
    int bn = base64_decode(b64, blob, sizeof blob);
    if (bn <= 0) { snprintf(err, en, "the key data is not valid base64"); return -1; }
    struct sshbuf sb = { blob, (size_t)bn };
    const uint8_t *s;
    size_t l;
    if (sb_string(&sb, &s, &l) != 0 || l != tl || memcmp(s, type, tl)) {
        size_t i = 0;
        if (sb_string(&(struct sshbuf){ blob, (size_t)bn }, &s, &l) == 0 && l < 40)
            for (i = 0; i < l && s[i] >= 0x21 && s[i] <= 0x7e; i++) {}
        if (i && i == l) snprintf(err, en, "the key data is a %.*s key, not %s", (int)l, (const char *)s, k->type);
        else snprintf(err, en, "the key data does not match its type %s", k->type);
        return -1;
    }
    int ok = 0, odd = 0;
    if (!strcmp(type, "ssh-ed25519")) {
        ok = sb_fixed(&sb, 32, -1);
        k->bits = 256;
    } else if (!strcmp(type, "sk-ssh-ed25519@openssh.com")) {
        ok = sb_fixed(&sb, 32, -1) && sb_app(&sb);
        k->bits = 256;
    } else if (!strcmp(type, "sk-ecdsa-sha2-nistp256@openssh.com")) {
        ok = sb_is(&sb, "nistp256") && sb_fixed(&sb, 65, 4) && sb_app(&sb);
        k->bits = 256;
    } else if (!strncmp(type, "ecdsa-sha2-nistp", 16)) {
        k->bits = atoi(type + 16);                               /* 256, 384, 521: point 0x04 || X || Y */
        ok = sb_is(&sb, type + 11) && sb_fixed(&sb, 1 + 2 * (size_t)((k->bits + 7) / 8), 4);
    } else {                                                     /* ssh-rsa: e, n */
        int eb = sb_mpint(&sb, &odd), e_odd = odd;
        int nb = eb > 0 ? sb_mpint(&sb, &odd) : -1;
        k->bits = nb;
        if (eb < 2 || eb > 64 || !e_odd || nb < 0) {
            snprintf(err, en, "the RSA key data is damaged");
            return -1;
        }
        if (nb < 2048) { snprintf(err, en, "RSA key too short: %d bits (at least 2048)", nb); return -1; }
        if (nb > 8192) { snprintf(err, en, "RSA key too large: %d bits (at most 8192)", nb); return -1; }
        ok = 1;
    }
    if (!ok || sb.n) { snprintf(err, en, "the key data is damaged (wrong length or extra bytes for %s)", k->type); return -1; }
    size_t cl = strlen(cm);
    if (strict && (cl > SSH_COMMENT_MAX || strchr(cm, '\t'))) {
        snprintf(err, en, "comment: printable ASCII, at most %d characters", SSH_COMMENT_MAX);
        return -1;
    }
    snprintf(k->comment, sizeof k->comment, "%s", cm);
    for (char *c = k->comment; *c; c++) if (*c == '\t') *c = ' ';
    uint8_t h[32];
    char h64[48];
    sha256(blob, (size_t)bn, h);                                 /* as ssh-keygen -l: SHA256, base64, no '=' */
    base64_encode(h, sizeof h, h64, sizeof h64);
    h64[strcspn(h64, "=")] = 0;
    snprintf(k->fp, sizeof k->fp, "SHA256:%s", h64);
    if (!base64_encode(blob, (size_t)bn, canon, sizeof canon)) { snprintf(err, en, "key too long"); return -1; }
    if (norm) snprintf(norm, nn, "%s %s%s%s", k->type, canon, k->comment[0] ? " " : "", k->comment);
    return 0;
}

/* authorized_keys into a malloc'd buffer, byte for byte (*len bytes, NUL-terminated after them; ""
 * if there is no file yet). NULL if it cannot be read or is SSH_FILE_MAX bytes or more - never a
 * cut-off copy, which an edit would write back without the keys at its end. */
static char *ssh_keys_read(size_t *len) {
    struct stat st;
    *len = 0;
    if (stat(SSH_KEYS, &st) != 0) return errno == ENOENT ? calloc(1, 1) : NULL;
    if (st.st_size >= SSH_FILE_MAX) return NULL;
    char *t = malloc(SSH_FILE_MAX);
    if (!t) return NULL;
    int r = read_file(SSH_KEYS, t, SSH_FILE_MAX);
    if (r < 0 || r >= SSH_FILE_MAX - 1) { free(t); return NULL; }
    *len = (size_t)r;
    return t;
}

/* the next line of authorized_keys text t[0..n) at *pos: like dropbear, '\n' and '\r' both end a
 * line ("\r\n" counts once). 0 at the end. */
static int ak_next(const char *t, size_t n, size_t *pos, const char **s, size_t *l) {
    if (*pos >= n) return 0;
    size_t e = *pos;
    while (e < n && t[e] != '\n' && t[e] != '\r') e++;
    *s = t + *pos;
    *l = e - *pos;
    if (e + 1 < n && t[e] == '\r' && t[e + 1] == '\n') e++;
    *pos = e < n ? e + 1 : e;
    return 1;
}

/* one authorized_keys line as dropbear would consider it: 1 = a key line, *k filled (lenient
 * parse). Lines over dropbear's 3000 bytes or with a NUL byte are skipped by dropbear, so here too. */
static int ak_key(const char *s, size_t l, struct ssh_key *k) {
    char line[SSH_LIST_MAX + 1], e[8];
    if (l > SSH_LIST_MAX || memchr(s, 0, l)) return 0;
    memcpy(line, s, l);
    line[l] = 0;
    const char *p = line + strspn(line, " \t");
    return *p && *p != '#' && ssh_key_parse(line, 0, k, NULL, 0, e, sizeof e) == 0;
}

/* the installed keys (lines that parse; up to max kept), the total count */
static int ssh_keys_list(const char *file, size_t len, struct ssh_key *keys, int max) {
    size_t pos = 0, l;
    const char *s;
    int n = 0;
    while (file && ak_next(file, len, &pos, &s, &l)) {
        struct ssh_key k;
        if (!ak_key(s, l, &k)) continue;
        if (n < max) keys[n] = k;
        n++;
    }
    return n;
}

/* append n raw bytes (NUL bytes included); 0 if memory ran out */
static int bput(struct buf *b, const void *p, size_t n) {
    if (b->cap - b->n <= n) {
        size_t ncap = (b->cap ? b->cap * 2 : 8192) + n;
        char *np = realloc(b->p, ncap);
        if (!np) return 0;
        b->p = np;
        b->cap = ncap;
    }
    memcpy(b->p + b->n, p, n);
    b->n += n;
    b->p[b->n] = 0;
    return 1;
}

/* write authorized_keys atomically (temp file + rename, 0600) in its 0700 folder */
static int ssh_keys_write(const char *data, size_t len, char *err, size_t en) {
    struct stat st;
    if (mkdir(SSH_DIR, 0700) != 0 && errno != EEXIST) { snprintf(err, en, "cannot create %s (%s)", SSH_DIR, strerror(errno)); return -1; }
    if (stat(SSH_DIR, &st) == 0 && (st.st_mode & 07777) != 0700) chmod(SSH_DIR, 0700);
    int fd = open(SSH_KEYS ".new", O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) { snprintf(err, en, "cannot save the keys (%s)", strerror(errno)); return -1; }
    int ok = fchmod(fd, 0600) == 0;
    for (size_t o = 0; ok && o < len; ) {
        ssize_t w = write(fd, data + o, len - o);
        if (w <= 0) ok = 0;
        else o += (size_t)w;
    }
    ok = ok && fsync(fd) == 0;
    if (close(fd) != 0) ok = 0;
    if (!ok || rename(SSH_KEYS ".new", SSH_KEYS) != 0) {
        snprintf(err, en, "cannot save the keys (%s)", strerror(errno));
        unlink(SSH_KEYS ".new");
        return -1;
    }
    persist_sync();
    return 0;
}

static int ssh_enabled(void) {
    char v[8];
    return conf_get_str("ssh", v, sizeof v) && !strcmp(v, "1");
}

/* SSH turned off by onvifd (enabled=0, the password removed, ssh=1 without a password at start):
 * end dropbear now - the listener, every connection (also one not logged in yet) and the commands
 * its sessions run - not at S95ssh's next pass, up to 5 s later. Once the password is removed the
 * API is open to the LAN, and in those seconds anyone could set a password of their own, add a key
 * and log in to the dropbear still listening. Called after ssh=0 is written. Found as S95ssh's
 * stop_dropbear finds them (every process with the dropbear binary as an argument of its command
 * line, so also under qemu in the tests) and ended with SIGKILL, the process group first (each
 * connection process leads one: setsid), then the process: when this returns, no dropbear process
 * can run another instruction, and onvifd (single-threaded) handles no request before that. S95ssh
 * re-checks camera.conf before it would start dropbear again. Returns the number of processes. */
#define SSH_BIN "/usr/sbin/dropbear"
static int ssh_stop_now(void) {
    DIR *d = opendir("/proc");
    if (!d) return 0;
    struct dirent *e;
    int n = 0, self = (int)getpid();
    while ((e = readdir(d))) {
        char p[64], cmd[1024];
        int pid = atoi(e->d_name), r, ours = 0;
        if (pid <= 1 || pid == self) continue;
        snprintf(p, sizeof p, "/proc/%d/cmdline", pid);
        if ((r = read_file(p, cmd, sizeof cmd)) <= 0) continue;         /* kernel thread, zombie, gone */
        for (int i = 0; i < r && !ours; i += (int)strlen(cmd + i) + 1) ours = !strcmp(cmd + i, SSH_BIN);
        if (!ours) continue;
        if (kill(-pid, SIGKILL) != 0) kill(pid, SIGKILL);                /* not a group leader: the listener */
        n++;
    }
    closedir(d);
    return n;
}

/* ---- the turn-on window: POST enabled=1 -> SSH_CONFIRM_MS to confirm it at the camera.
 * Kept in memory only (a restart of onvifd forgets it), on the monotonic clock of the main loop
 * (now_ms: CLOCK_MONOTONIC), so a clock step by NTP / the browser cannot stretch or skip it.
 * Confirmations: a button press begun after the request and released before the red light (any
 * press under RESET_HOLD_MS; ui_tick), or SSH_CONFIRM_FLAG appearing (cctv-ssh-confirm, for
 * someone at the serial console). It ends unconfirmed at the deadline, on enabled=0, clear_auth,
 * a restore, a factory reset or when the setup hotspot opens.
 * The flag is removed when a window opens and when it ends, so one made before the request never
 * counts; only a regular file counts (lstat: a symlink there is never followed, unlink() of one
 * removes just the link, and a directory - which unlink() cannot remove - is ignored). */
#define SSH_CONFIRM_MS   120000L
#define SSH_CONFIRM_FLAG "/tmp/cctv-ssh-confirm"
static ms_t ssh_req_until;                              /* deadline; 0 = no window (ssh_req_at: start) */
static long ssh_confirm_ms = SSH_CONFIRM_MS;            /* CCTV_SSH_CONFIRM_MS may shorten it (tests) */

static int ssh_waiting(ms_t now) { return ssh_req_until && now < ssh_req_until; }

static int ssh_left_s(ms_t now) {                       /* whole seconds left, rounded up; 0 = none */
    return ssh_waiting(now) ? (int)((ssh_req_until - now + 999) / 1000) : 0;
}

static void ssh_window_open(ms_t now) {
    unlink(SSH_CONFIRM_FLAG);                           /* a flag from before the request is no confirmation */
    ssh_req_at = now;
    ssh_req_until = now + ssh_confirm_ms;
}

static void ssh_window_end(const char *why) {           /* why: log line, NULL = none */
    if (!ssh_req_until) return;
    ssh_req_at = ssh_req_until = 0;
    unlink(SSH_CONFIRM_FLAG);
    if (why) logmsg("%s", why);
}

/* one of the two paths that write ssh=1 (see ssh_post). The password is checked in memory (the
 * login now) and in camera.conf (the settings that boot): right after a restore cfg_pass still holds
 * the old password until the reboot 2 s later, and SSH must never come up next to settings without
 * one - after the reboot anyone on the LAN could set a password, add a key and log in. */
static void ssh_confirm(ms_t now, const char *how) {
    long ago = (long)((now - ssh_req_at) / 1000);
    char pw[80];
    const char *why = factory_reset_begun ? "a factory reset is under way" : in_setup() ? "the setup hotspot is open" :
                      !cfg_pass[0] ? "no camera password is set" :
                      !conf_get_str("admin_pass", pw, sizeof pw) ? "the saved settings have no camera password" : NULL;
    if (why) {
        ssh_window_end(NULL);
        logmsg("SSH turn-on confirmed %s, but %s - SSH stays off", how, why);
        return;
    }
    conf_persist("ssh", "1");
    persist_sync();
    ssh_window_end(NULL);                               /* the flag goes last: cctv-ssh-confirm then reads ssh=1 */
    logmsg("SSH turned on: confirmed %s (requested %ld s ago)", how, ago);
}

/* main loop, every pass (a few syscalls only while a window is open) */
static void ssh_confirm_service(ms_t now) {
    struct stat st;
    if (!ssh_req_until) return;
    if (in_setup()) ssh_window_end("setup hotspot open - SSH turn-on request cancelled");
    else if (now >= ssh_req_until) ssh_window_end("SSH turn-on was not confirmed within 2 minutes - SSH stays off");
    else if (lstat(SSH_CONFIRM_FLAG, &st) == 0 && S_ISREG(st.st_mode)) ssh_confirm(now, "from the serial console");
}

static int tcp_listening(unsigned port) {                       /* a LISTEN socket on this local port */
    static const char *const files[] = { "/proc/net/tcp", "/proc/net/tcp6" };
    int found = 0;
    for (size_t i = 0; i < 2 && !found; i++) {
        FILE *f = fopen(files[i], "r");
        if (!f) continue;
        char line[256];
        while (!found && fgets(line, sizeof line, f)) {
            unsigned lp, st;
            if (sscanf(line, " %*u: %*[0-9A-Fa-f]:%x %*[0-9A-Fa-f]:%*x %x", &lp, &st) == 2 && lp == port && st == 0x0A)
                found = 1;
        }
        fclose(f);
    }
    return found;
}

static int ssh_hostkey(struct ssh_key *k, char *line, size_t n) { /* S95ssh's hostkey_ed25519.pub */
    char t[SSH_LINE_MAX + 1], e[8];
    if (read_file(SSH_HOSTPUB, t, sizeof t) <= 0) return 0;
    t[strcspn(t, "\n")] = 0;
    return ssh_key_parse(t, 0, k, line, n, e, sizeof e) == 0;
}

#define SSH_KEYS_UNREADABLE "authorized_keys cannot be read or is 32 KiB or larger: fix it over SSH or the serial console"

static void ssh_json(struct buf *b, int with_ok, const char *msg) {
    struct ssh_key keys[16], hk;
    size_t flen;
    char *file = ssh_keys_read(&flen), hline[SSH_LINE_MAX + 1];
    int n = ssh_keys_list(file, flen, keys, 16), host = ssh_hostkey(&hk, hline, sizeof hline), unreadable = !file;
    free(file);
    bprintf(b, "{%s\"enabled\":%s,\"running\":%s,\"confirm_s\":%d,\"port\":%d,\"host_fingerprint\":",
            with_ok ? "\"ok\":true," : "", ssh_enabled() ? "true" : "false", tcp_listening(SSH_PORT) ? "true" : "false",
            ssh_left_s(now_ms()), SSH_PORT);
    if (host) json_str(b, hk.fp);
    else bprintf(b, "null");
    bprintf(b, ",\"host_key\":");
    if (host) json_str(b, hline);
    else bprintf(b, "null");
    bprintf(b, ",\"password_set\":%s,\"max_keys\":%d,\"keys\":[", cfg_pass[0] ? "true" : "false", SSH_MAX_KEYS);
    for (int i = 0; i < n && i < 16; i++) {
        bprintf(b, "%s{\"type\":", i ? "," : "");
        json_str(b, keys[i].type);
        bprintf(b, ",\"fingerprint\":");
        json_str(b, keys[i].fp);
        bprintf(b, ",\"comment\":");
        json_str(b, keys[i].comment);
        bprintf(b, ",\"bits\":%d,\"options\":%s}", keys[i].bits, keys[i].options ? "true" : "false");
    }
    bprintf(b, "],\"keys_error\":");
    if (unreadable) json_str(b, SSH_KEYS_UNREADABLE);
    else bprintf(b, "null");
    if (msg) {
        bprintf(b, ",\"msg\":");
        json_str(b, msg);
    }
    bprintf(b, "}");
}

/* /api/debug: "off" | "off, waiting for a button press ..." | "running on :22, 2 keys" | "enabled, no key: not running" ... */
static void ssh_debug(struct buf *b) {
    size_t flen;
    char *file = ssh_keys_read(&flen), st[160] = "", s[256];
    int n = ssh_keys_list(file, flen, NULL, 0), on = ssh_enabled(), run = tcp_listening(SSH_PORT), bad = !file;
    int left = ssh_left_s(now_ms());
    free(file);
    read_file(SSH_STATE, st, sizeof st);
    st[strcspn(st, "\r\n")] = 0;
    if (run) snprintf(s, sizeof s, "running on :%d, %d key%s%s%s", SSH_PORT, n, n == 1 ? "" : "s",
                      bad ? " (authorized_keys unreadable)" : "", on ? "" : " (turned off: stopping)");
    else if (!on && left) snprintf(s, sizeof s, "off, waiting for a button press to turn on (%d s left)", left);
    else if (!on) snprintf(s, sizeof s, "off");
    else if (in_setup()) snprintf(s, sizeof s, "enabled, not running while the setup hotspot is open");
    else if (bad) snprintf(s, sizeof s, "enabled, authorized_keys unreadable");
    else if (!n) snprintf(s, sizeof s, "enabled, no key: not running");
    else snprintf(s, sizeof s, "enabled, %d key%s, not running (%s)", n, n == 1 ? "" : "s",
                  !st[0] || !strncmp(st, "off", 3) || !strncmp(st, "running", 7) ? "starting" : st);
    json_str(b, s);
}

/* POST /api/ssh: enabled=0|1, add_key=<one public key line>, remove_key=<SHA256:... fingerprint>.
 * The key edits apply first (remove_key, add_key), then enabled. enabled=1 never writes ssh=1: it
 * opens the turn-on window (a new one if one is waiting), or changes nothing while SSH is on.
 * enabled=0 writes ssh=0, cancels a waiting request and stops dropbear at once (ssh_stop_now).
 *
 * INVARIANT: ssh=1 reaches camera.conf on two paths only -
 *  1. ssh_confirm(): a waiting request confirmed at the camera (button press / console flag),
 *     re-checked there: no factory reset under way, setup hotspot closed, a password set - in
 *     memory and in camera.conf;
 *  2. import_settings(): a restore keeps ssh=1 only while SSH is on already (backup with a
 *     password, outside setup mode) - it can keep SSH on, never turn it on.
 * No other writer can make an ssh= line. conf_persist() is called with fixed keys only ("ssh" only
 * with "0": here, clear_auth and the start-up check in main) and validated values without control
 * characters, so none can smuggle in a "\nssh=1" line: apply_settings (POST /api/config,
 * /api/setup), set_tz, set_feature, the ONVIF home position / presets. The restore copies allowed
 * keys with printable values, each key once, and writes the ssh= line itself; the factory reset
 * deletes the file. onvifd and S95ssh read all of camera.conf the same way (the last ssh= line,
 * value "1"; conf_read). Turning SSH off (enabled=0, the password removed) stops dropbear before
 * the reply, so a running dropbear never outlives the login it needs. */
static void ssh_post(int fd, const char *body) {
    static char add[2 * SSH_LINE_MAX + 2];
    char en[8], rm[80], err[300], norm[SSH_LINE_MAX + 1], msg[160] = "";
    struct ssh_key k;
    ms_t now = now_ms();
    int r_en = form_get(body, "enabled", en, sizeof en), r_add = form_get(body, "add_key", add, sizeof add);
    int r_rm = form_get(body, "remove_key", rm, sizeof rm);
    if (!r_en && !r_add && !r_rm) { json_err(fd, 400, "send enabled=0|1, add_key=<public key line> or remove_key=<fingerprint>"); return; }
    if (r_en < 0 || (r_en && strcmp(en, "0") && strcmp(en, "1"))) { json_err(fd, 400, "enabled: 0 or 1"); return; }
    if (r_add < 0) { json_err(fd, 400, "key line too long (at most 2048 characters) or with a NUL byte"); return; }
    if (r_rm < 0) { json_err(fd, 400, "remove_key: the key's fingerprint, SHA256:..."); return; }
    if (((r_en && en[0] == '1') || r_add) && in_setup()) {   /* the setup hotspot is open to anyone nearby */
        json_err(fd, 403, "not while the setup hotspot is open: finish the setup, then turn SSH on from the home network");
        return;
    }
    if (((r_en && en[0] == '1') || r_add) && !cfg_pass[0]) {
        json_err(fd, 403, "set a camera password first: SSH gives a root shell, so it is only available with the web login");
        return;
    }
    if (r_add && ssh_key_parse(add, 1, &k, norm, sizeof norm, err, sizeof err) != 0) { json_err(fd, 400, err); return; }
    if (r_add || r_rm) {
        size_t flen, pos = 0, l;
        const char *s;
        char *file = ssh_keys_read(&flen);
        if (!file) { json_err(fd, 500, SSH_KEYS_UNREADABLE); return; }
        struct buf nb = { 0 };
        int removed = 0, count = 0, mem = 1;
        if (r_rm) {                                              /* '+' may arrive as ' ' (unencoded form) */
            size_t rl = strlen(rm);
            for (char *c = rm; *c; c++) if (*c == ' ') *c = '+';
            if (rl > 60) { free(file); json_err(fd, 400, "remove_key: the key's fingerprint, SHA256:..."); return; }
            if (strncmp(rm, "SHA256:", 7)) { memmove(rm + 7, rm, rl + 1); memcpy(rm, "SHA256:", 7); }
        }
        while (ak_next(file, flen, &pos, &s, &l)) {              /* keep every other line byte for byte */
            struct ssh_key o;
            int parsed = ak_key(s, l, &o);
            if (parsed && r_rm && !strcmp(o.fp, rm)) {
                removed++;
                continue;
            }
            mem = mem && bput(&nb, s, l) && bput(&nb, "\n", 1);
            if (!parsed) continue;
            count++;
            if (r_add && !strcmp(o.fp, k.fp)) {
                free(file);
                free(nb.p);
                snprintf(err, sizeof err, "this key is already installed (%s)", k.fp);
                json_err(fd, 400, err);
                return;
            }
        }
        free(file);
        if (r_rm && !removed) {
            free(nb.p);
            snprintf(err, sizeof err, "no installed key has the fingerprint %.60s", rm);
            json_err(fd, 404, err);
            return;
        }
        if (r_add && count >= SSH_MAX_KEYS) {
            free(nb.p);
            snprintf(err, sizeof err, "at most %d keys: remove one first", SSH_MAX_KEYS);
            json_err(fd, 400, err);
            return;
        }
        if (r_add) mem = mem && bput(&nb, norm, strlen(norm)) && bput(&nb, "\n", 1);
        if (!mem) { free(nb.p); json_err(fd, 500, "out of memory - nothing changed"); return; }
        if (ssh_keys_write(nb.p ? nb.p : "", nb.n, err, sizeof err) != 0) { free(nb.p); json_err(fd, 500, err); return; }
        free(nb.p);
        if (r_rm) { logmsg("SSH key removed: %s", rm); snprintf(msg, sizeof msg, "Key removed - open SSH sessions are closed"); }
        if (r_add) { logmsg("SSH key added: %s %s %s", k.type, k.fp, k.comment); snprintf(msg, sizeof msg, "Key added"); }
    }
    if (r_en && en[0] == '0') {
        int waiting = ssh_waiting(now), stopped;
        if (waiting) ssh_window_end(NULL);
        conf_persist("ssh", "0");
        persist_sync();
        stopped = ssh_stop_now();                                /* off means off: no dropbear from here on */
        logmsg("%s%s", waiting ? "SSH turn-on request cancelled - SSH stays off" : "SSH disabled",
               stopped ? " (dropbear stopped)" : "");
        snprintf(msg, sizeof msg, "%s", waiting ? "SSH stays off - the turn-on request was cancelled" :
                 "SSH is off - open sessions are closed within a few seconds");
    } else if (r_en && ssh_enabled()) {
        snprintf(msg, sizeof msg, "SSH is already on");
    } else if (r_en) {                                           /* needs someone at the camera */
        int again = ssh_waiting(now);
        ssh_window_open(now);
        logmsg("SSH turn-on %s: waiting %ld s for a short press of the camera's button (or cctv-ssh-confirm)",
               again ? "requested again" : "requested", ssh_confirm_ms / 1000);
        snprintf(msg, sizeof msg, "Press the camera's button once within 2 minutes to turn SSH on");
    }
    struct buf out = { 0 };
    ssh_json(&out, 1, msg[0] ? msg : NULL);
    json_reply(fd, 200, &out);
    free(out.p);
}

/* -------------------------------------------------------- settings changes */
static int ssh_auto_off;                                /* clear_auth turned SSH off (for the reply) */
static const char *TZ_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789<>+-,./:";

/* apply camera settings from a form body; shared by POST /api/config and /api/setup.
 * Returns 0 ok, -1 with err set. *net_changed = IP settings changed (network reload). */
static int apply_settings(const char *f, char *err, size_t en, int *net_changed) {
    char v[96], ip[64] = "", mask[64] = "", gw[64] = "", dns[64] = "", mode[16] = "";
    int r;
    *net_changed = 0;
    if ((r = form_get(f, "name", v, sizeof v)) != 0) {
        if (r < 0 || (v[0] && !valid_name(v))) { snprintf(err, en, "name: use 1-32 of a-z 0-9 - (no - at the ends)"); return -1; }
        snprintf(cfg_name, sizeof cfg_name, "%s", v);
        conf_persist("name", v[0] ? v : NULL);
        if (sethostname(cam_name(), strlen(cam_name())) != 0) { /* not fatal */ }
        mdns_announced = 0;
    }
    if ((r = form_get(f, "tz", v, sizeof v)) != 0) {
        if (r < 0 || strspn(v, TZ_CHARS) != strlen(v) || !set_tz(v)) { snprintf(err, en, "timezone not valid"); return -1; }
    }
    for (int i = 0; i < 2; i++) {
        const char *k = i ? "highlight" : "tracking";
        if (form_get(f, k, v, sizeof v) == 1 && !set_feature(k, atoi(v) != 0)) {
            snprintf(err, en, "could not change %s", k);
            return -1;
        }
    }
    if ((r = form_get(f, "label", v, sizeof v)) != 0) {        /* text in the bottom-left of the video */
        size_t ln = strlen(v);
        if (r < 0 || ln > 24 || strspn(v, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789 ._:#()-") != ln ||
            (ln && v[0] == ' ')) {
            snprintf(err, en, "video label: up to 24 letters, digits, spaces and . - _ : # ( )");
            return -1;
        }
        char cur[64];
        app_str_get("Name", cur, sizeof cur);
        const char *want = ln ? v : "SWIFI SE3KPT";                  /* empty = the vendor default */
        conf_persist("label", ln ? v : NULL);
        if (strcmp(cur, want) && app_str_set("Name", want)) {
            logmsg("video label \"%s\" - restarting the vendor app", want);
            if (system("killall swann_2505ac 2>/dev/null") != 0) { /* respawned by S99camera */ }
        }
    }
    if (form_get(f, "pan_invert", v, sizeof v) == 1) { cfg_pan_invert = atoi(v) != 0; conf_persist("pan_invert", cfg_pan_invert ? "1" : "0"); }
    if (form_get(f, "tilt_invert", v, sizeof v) == 1) { cfg_tilt_invert = atoi(v) != 0; conf_persist("tilt_invert", cfg_tilt_invert ? "1" : "0"); }
    if (form_get(f, "led", v, sizeof v) == 1) { cfg_led = atoi(v) != 0; conf_persist("led", cfg_led ? "1" : "0"); }
    if ((r = form_get(f, "ptz_calibrate", v, sizeof v)) != 0) {   /* who calibrates pan/tilt at boot */
        if (r < 0 || (strcmp(v, "auto") && strcmp(v, "app") && strcmp(v, "off"))) {
            snprintf(err, en, "ptz_calibrate: auto, app or off");
            return -1;
        }
        conf_persist("ptz_calibrate", strcmp(v, "auto") ? v : NULL);   /* auto = the default: no line */
        cal_mode_load();                                 /* (S98tuning applies it at the next boot) */
    }
    if (form_get(f, "net_mode", mode, sizeof mode) == 1) {
        if (!strcmp(mode, "static")) {
            if (form_get(f, "ip", ip, sizeof ip) < 0 || form_get(f, "mask", mask, sizeof mask) < 0 ||
                form_get(f, "gw", gw, sizeof gw) < 0 || form_get(f, "dns", dns, sizeof dns) < 0 ||
                check_static(ip, mask, gw, dns, err, en) != 0) {
                if (!err[0]) snprintf(err, en, "fixed address settings not valid");
                return -1;
            }
            conf_persist("ip", ip);
            conf_persist("mask", mask);
            conf_persist("gw", gw);
            conf_persist("dns", dns[0] ? dns : gw);
            conf_persist("net_mode", "static");
        } else {
            conf_persist("net_mode", "dhcp");
        }
        *net_changed = 1;
    }
    if ((r = form_get(f, "ntp", v, sizeof v)) != 0) {
        if (r < 0 || strlen(v) > 79 || strspn(v, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != strlen(v)) {
            snprintf(err, en, "time server: a name like pool.ntp.org or an address");
            return -1;
        }
        conf_persist("ntp", v[0] ? v : NULL);
        ntp_resolved_for[0] = 0;
        next_sync = 0;                                       /* sync again now */
    }
    if (form_get(f, "internet", v, sizeof v) == 1) { conf_persist("internet", atoi(v) ? "1" : "0"); *net_changed = 1; }
    if (form_get(f, "clear_auth", v, sizeof v) == 1 && atoi(v)) {
        cfg_pass[0] = 0;
        conf_persist("admin_pass", NULL);
        ssh_window_end("login password removed - SSH turn-on request cancelled");
        int was_on = ssh_enabled();
        if (was_on) {                                        /* SSH (a root shell) needs the login */
            conf_persist("ssh", "0");
            ssh_auto_off = 1;
        }
        persist_sync();
        /* the API is open to the LAN from this request on: dropbear goes now, before the reply -
         * not at S95ssh's next pass, when a stranger's password + key could already be in place */
        int stopped = ssh_stop_now();
        if (was_on || stopped) logmsg("login password removed - SSH turned off%s", stopped ? " (dropbear stopped)" : "");
    }
    if ((r = form_get(f, "admin_pass", v, sizeof v)) != 0 && v[0]) {
        char u[40] = "admin";
        if (form_get(f, "admin_user", u, sizeof u) < 0 || !u[0]) snprintf(u, sizeof u, "admin");
        if (r < 0 || strlen(v) < 8 || strlen(v) > 64 || !printable_ascii(v, 0)) {
            snprintf(err, en, "password: 8-64 characters, no spaces");
            return -1;
        }
        if (strlen(u) > 32 || strspn(u, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(u)) {
            snprintf(err, en, "user name: letters, digits . _ -");
            return -1;
        }
        snprintf(cfg_user, sizeof cfg_user, "%s", u);
        snprintf(cfg_pass, sizeof cfg_pass, "%s", v);
        conf_persist("admin_user", u);
        conf_persist("admin_pass", v);
        chmod(CONF_PATH, 0600);
    }
    return 0;
}

/* ------------------------------------------------------ backup / restore */
static int conf_key_allowed(const char *k) {
    static const char *ok[] = { "tracking", "highlight", "tz", "pan_invert", "tilt_invert", "home", "internet", "label",
                                "name", "led", "net_mode", "ip", "mask", "gw", "dns", "ntp", "admin_user",
                                "admin_pass", "pan_range", "tilt_range", "ssh", "ptz_calibrate",
                                "managed", "nvr_host", "nvr_ip", "managed_since" };
    for (size_t i = 0; i < sizeof ok / sizeof *ok; i++) if (!strcmp(k, ok[i])) return 1;
    return !strncmp(k, "preset", 6) && k[6] >= '1' && k[6] <= '8' && !k[7];
}

static void export_reply(int fd) {
    struct buf b = { 0 };
    char t[32], wpa[2048] = "", extra[160];
    int cerr;
    char *cf = conf_read(&cerr);                         /* all of it (see conf_read) */
    const char *conf = cf ? cf : "";
    utc_str(time(NULL), t, sizeof t);
    read_file(WPA_PATH, wpa, sizeof wpa);
    bprintf(&b, "# cctv-sd settings backup - camera %s (%s), %s, %s\n# contains the Wi-Fi key, the camera "
                "password and the SSH public keys: keep it private\n[camera.conf]\n%s%s[wpa.conf]\n%s",
            cam_name(), g_mac, FIRMWARE, t, conf,
            conf[0] && conf[strlen(conf) - 1] != '\n' ? "\n" : "", wpa);
    free(cf);
    /* the SSH public keys, never the host key. Only lines that pass the add_key rules, each key
     * once, at most SSH_MAX_KEYS: a restore applies exactly these rules, so the backup always
     * restores. If the keys cannot be read, the section is left out (a restore keeps the keys). */
    size_t klen, pos = 0, l;
    const char *s;
    char *keys = ssh_keys_read(&klen), fps[SSH_MAX_KEYS][52];
    int nk = 0, left_out = 0;
    const char *nl = wpa[0] && wpa[strlen(wpa) - 1] != '\n' ? "\n" : "";
    if (!keys) bprintf(&b, "%s# SSH keys not included: %s\n", nl, SSH_KEYS_UNREADABLE);
    else bprintf(&b, "%s[ssh/authorized_keys]\n", nl);
    while (keys && ak_next(keys, klen, &pos, &s, &l)) {
        char line[SSH_LINE_MAX + 1], norm[SSH_LINE_MAX + 1], e[160];
        struct ssh_key k;
        if (!ak_key(s, l, &k)) continue;                         /* comments, blank or broken lines */
        int ok = l <= SSH_LINE_MAX, dup = 0;
        if (ok) {
            memcpy(line, s, l);
            line[l] = 0;
            ok = ssh_key_parse(line, 1, &k, norm, sizeof norm, e, sizeof e) == 0;
        }
        for (int i = 0; ok && i < nk; i++) dup |= !strcmp(fps[i], k.fp);
        if (dup) continue;                                       /* the same key twice: once is enough */
        if (!ok || nk >= SSH_MAX_KEYS) { left_out++; continue; }
        snprintf(fps[nk++], sizeof fps[0], "%s", k.fp);
        bprintf(&b, "%s\n", norm);
    }
    if (left_out)
        bprintf(&b, "# %d more installed key line%s left out: not within the add_key rules (e.g. options from a "
                "hand edit) or over the %d-key limit\n", left_out, left_out == 1 ? "" : "s", SSH_MAX_KEYS);
    free(keys);
    snprintf(extra, sizeof extra, "Content-Disposition: attachment; filename=\"%s-settings.txt\"\r\n", cam_name());
    http_send(fd, 200, "text/plain; charset=utf-8", extra, b.p, b.n);
    free(b.p);
}

/* rebuild camera.conf + wpa.conf from a backup: known keys only, wpa.conf regenerated
 * from its network name + key (no other wpa_supplicant options can be injected).
 * [ssh/authorized_keys], if present, replaces the SSH keys: every line must pass the add_key
 * rules (else nothing at all is restored). A restore never turns SSH on (that needs someone at
 * the camera, see ssh_post): ssh=1 is kept only while SSH is on already, with a login password
 * now and in the backup, outside setup mode; else ssh=0 (*ssh_off = 1 outside setup mode).
 * Each key is written once, with the value of its last line in the backup (the line every reader
 * uses: conf_get_str, conf_load, S95ssh's sed): a backup that repeats keys cannot make camera.conf
 * larger than the 29 known keys (about 3 KiB) or bury the password behind filler lines. */
static int import_settings(const char *data, char *err, size_t en, int *ssh_off) {
    struct buf conf = { 0 }, keys = { 0 };
    char ssid_hex[80] = "", psk[80] = "", shown[40] = "", keymgmt[24] = "", line[SSH_LINE_MAX + 2];
    char fps[SSH_MAX_KEYS][52];
    struct { char k[16], v[97]; } kv[32];                   /* camera.conf keys in first-seen order */
    int section = 0, n = 0, nkv = 0, nkeys = 0, have_keys = 0, keyline = 0, ssh_val = -1, has_pass = 0;
    *ssh_off = 0;
    for (const char *p = data; *p; ) {
        size_t l = strcspn(p, "\r\n");
        snprintf(line, sizeof line, "%.*s", (int)(l < sizeof line ? l : sizeof line - 1), p);
        p += l;
        while (*p == '\r' || *p == '\n') p++;
        char *s = line + strspn(line, " \t");
        if (!strcmp(s, "[camera.conf]")) { section = 1; continue; }
        if (!strcmp(s, "[wpa.conf]")) { section = 2; continue; }
        if (!strcmp(s, "[ssh/authorized_keys]")) { section = 3; have_keys = 1; continue; }
        if (section == 3) {                                  /* SSH keys: the add_key rules */
            struct ssh_key k;
            char norm[SSH_LINE_MAX + 1], e[300] = "";
            keyline++;
            if (!s[0] || s[0] == '#') continue;
            if (l > SSH_LINE_MAX) snprintf(e, sizeof e, "key line too long (at most %d characters)", SSH_LINE_MAX);
            else if (ssh_key_parse(s, 1, &k, norm, sizeof norm, e, sizeof e) == 0) {
                for (int i = 0; i < nkeys && !e[0]; i++)
                    if (!strcmp(fps[i], k.fp)) snprintf(e, sizeof e, "the same key twice (%s)", k.fp);
                if (!e[0] && nkeys >= SSH_MAX_KEYS) snprintf(e, sizeof e, "more than %d keys", SSH_MAX_KEYS);
            }
            if (e[0]) {
                snprintf(err, en, "backup: SSH key line %d: %s", keyline, e);
                free(conf.p);
                free(keys.p);
                return -1;
            }
            snprintf(fps[nkeys++], sizeof fps[0], "%s", k.fp);
            bprintf(&keys, "%s\n", norm);
            continue;
        }
        if (section == 1 && s[0] != '#') {
            char *eq = strchr(s, '=');
            if (!eq) continue;
            *eq = 0;
            if (!conf_key_allowed(s) || !printable_ascii(eq + 1, 1) || strlen(eq + 1) > 96) continue;
            if (!strcmp(s, "admin_pass")) has_pass = eq[1] != 0;      /* the last line counts, as in conf_get_str */
            if (!strcmp(s, "ssh")) { ssh_val = !strcmp(eq + 1, "1"); continue; }  /* written below */
            int i = 0;
            while (i < nkv && strcmp(kv[i].k, s)) i++;
            if (i == nkv) {
                if (nkv == (int)(sizeof kv / sizeof *kv) || strlen(s) >= sizeof kv[0].k) continue;  /* (29 known keys) */
                snprintf(kv[nkv++].k, sizeof kv[0].k, "%s", s);
            }
            snprintf(kv[i].v, sizeof kv[0].v, "%s", eq + 1);         /* a later line replaces the value */
        } else if (section == 2) {
            if (!strncmp(s, "#ssid=", 6)) snprintf(shown, sizeof shown, "%.32s", s + 6);
            else if (!strncmp(s, "ssid=", 5)) snprintf(ssid_hex, sizeof ssid_hex, "%.70s", s + 5);
            else if (!strncmp(s, "psk=", 4)) snprintf(psk, sizeof psk, "%.70s", s + 4);
            else if (!strncmp(s, "key_mgmt=", 9)) snprintf(keymgmt, sizeof keymgmt, "%.20s", s + 9);
        }
    }
    int hex_ok = ssid_hex[0] && strspn(ssid_hex, "0123456789abcdefABCDEF") == strlen(ssid_hex) && strlen(ssid_hex) % 2 == 0;
    int quoted = ssid_hex[0] == '"';
    int psk_ok = strlen(psk) == 64 && strspn(psk, "0123456789abcdefABCDEF") == 64;
    int open_net = !strcmp(keymgmt, "NONE");
    for (int i = 0; i < nkv; i++) bprintf(&conf, "%s=%s\n", kv[i].k, kv[i].v);
    n = nkv + (ssh_val >= 0);                                   /* settings restored (each key once) */
    if (!n && !hex_ok && !quoted) { snprintf(err, en, "not a cctv-sd settings backup"); free(conf.p); free(keys.p); return -1; }
    /* SSH (a root shell): never from the setup hotspot (open to anyone nearby), only with a login,
     * and never turned on by a restore: a backup's ssh=1 only keeps an SSH that is on right now */
    int setup = in_setup(), was_on = ssh_enabled();
    ssh_window_end("settings restored - SSH turn-on request cancelled");   /* nothing may turn it on before the reboot */
    if (have_keys && !setup && ssh_keys_write(keys.p ? keys.p : "", keys.n, err, en) != 0) {
        free(conf.p);
        free(keys.p);
        return -1;
    }
    free(keys.p);
    if (ssh_val >= 0) {
        int keep = ssh_val && was_on && cfg_pass[0] && has_pass && !setup;
        if (ssh_val && setup) logmsg("restore from the setup hotspot - SSH stays off (turn it on from the home network)");
        else if (ssh_val && !keep) {
            logmsg("backup has ssh=1 - SSH stays off: turn it on from the web page (it needs a button press%s)",
                   has_pass ? "" : " and a camera password");
            *ssh_off = 1;
        }
        bprintf(&conf, "ssh=%d\n", keep);
    }
    if ((hex_ok || quoted) && (psk_ok || open_net)) {
        FILE *f = fopen(WPA_PATH ".new", "w");
        if (f) {
            if (quoted) {
                char *q = strchr(ssid_hex + 1, '"');
                if (q) *q = 0;
                char hx[65];
                size_t sl = strlen(ssid_hex + 1);
                hex_encode((const uint8_t *)(ssid_hex + 1), sl > 32 ? 32 : sl, hx);
                if (!shown[0]) snprintf(shown, sizeof shown, "%.32s", ssid_hex + 1);
                snprintf(ssid_hex, sizeof ssid_hex, "%s", hx);
            }
            fprintf(f, "#ssid=%s\nnetwork={\n\tssid=%s\n\tscan_ssid=1\n", shown, ssid_hex);
            if (open_net) fprintf(f, "\tkey_mgmt=NONE\n");
            else fprintf(f, "\tkey_mgmt=WPA-PSK\n\tpsk=%s\n", psk);
            fprintf(f, "}\n");
            fflush(f);
            fsync(fileno(f));
            fclose(f);
            chmod(WPA_PATH ".new", 0600);
            rename(WPA_PATH ".new", WPA_PATH);
        }
    }
    FILE *f = fopen(CONF_PATH ".new", "w");
    if (!f) { snprintf(err, en, "cannot write settings"); free(conf.p); return -1; }
    if (conf.n) fwrite(conf.p, 1, conf.n, f);
    fflush(f);
    fsync(fileno(f));
    fclose(f);
    chmod(CONF_PATH ".new", 0600);
    rename(CONF_PATH ".new", CONF_PATH);
    free(conf.p);
    persist_sync();
    logmsg("settings restored from a backup (%d settings, %s) - rebooting", n,
           !have_keys ? "SSH keys kept" : setup ? "SSH keys not restored in setup mode" :
           nkeys ? "SSH keys replaced" : "SSH keys removed");
    return 0;
}

/* ----------------------------------------------------- NVR-managed adoption */
static const char WEB_ADOPTED_HTML[] =
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
    "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1,viewport-fit=cover\">"
    "<meta name=\"color-scheme\" content=\"light dark\"><title>Managed Camera</title>"
    "<link rel=\"icon\" href=\"data:image/svg+xml,%%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='-3 -3 30 30'%%3E"
    "%%3Crect x='-3' y='-3' width='30' height='30' rx='7' fill='%%231C1C1E'/%%3E"
    "%%3Cg fill='none' stroke='%%23fff' stroke-width='1.9' stroke-linecap='round' stroke-linejoin='round'%%3E"
    "%%3Crect x='2.5' y='6.5' width='13' height='11' rx='2.5'/%%3E%%3Cpath d='M15.5 10.5l5-3v9l-5-3z'/%%3E%%3C/g%%3E%%3C/svg%%3E\">"
    "<style>:root{color-scheme:light dark;--bg:#F2F2F7;--card:#FFF;--text:#1C1C1E;--sub:#6E6E73;--sep:rgba(60,60,67,.18);--acc:#0071E3}"
    "@media(prefers-color-scheme:dark){:root{--bg:#000;--card:#1C1C1E;--text:#F5F5F7;--sub:#98989F;--sep:rgba(84,84,88,.55)}}"
    "*{box-sizing:border-box}body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;"
    "background:var(--bg);color:var(--text);font:16px/1.45 -apple-system,BlinkMacSystemFont,'SF Pro Text','Segoe UI',system-ui,sans-serif}"
    ".card{width:100%%;max-width:440px;background:var(--card);border-radius:18px;padding:28px 24px;text-align:center;"
    "box-shadow:0 8px 30px rgba(0,0,0,.08)}.ico{width:56px;height:56px;margin:0 auto 14px;border-radius:14px;background:var(--acc);"
    "color:#fff;display:flex;align-items:center;justify-content:center}h1{margin:0 0 10px;font-size:22px;line-height:28px}"
    "p{margin:0 0 14px;color:var(--sub);font-size:15px}.meta{margin-top:18px;padding-top:14px;border-top:1px solid var(--sep);"
    "font:12.5px/1.6 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:var(--sub)}</style></head>"
    "<body><main class=\"card\"><div class=\"ico\"><svg width=\"28\" height=\"28\" viewBox=\"0 0 24 24\" fill=\"none\" "
    "stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\">"
    "<rect x=\"5\" y=\"10.5\" width=\"14\" height=\"10\" rx=\"2.5\"/><path d=\"M8 10.5V8a4 4 0 0 1 8 0v2.5\"/></svg></div>"
    "<h1>Managed by NVR</h1>"
    "<p>Adopted by <b>%s</b> &mdash; please use the NVR to configure (hold Reset 10 s to factory reset).</p>"
    "<div class=\"meta\">%s &middot; %s &middot; " FIRMWARE "%s%s</div></main></body></html>\n";

static void html_esc_str(const char *s, char *out, size_t on) {
    size_t j = 0;
    for (; s && *s && j + 6 < on; s++) {
        const char *rep = *s == '&' ? "&amp;" : *s == '<' ? "&lt;" : *s == '>' ? "&gt;" :
                          *s == '"' ? "&quot;" : *s == '\'' ? "&#39;" : NULL;
        if (rep) { size_t rl = strlen(rep); memcpy(out + j, rep, rl); j += rl; }
        else out[j++] = *s;
    }
    out[j] = 0;
}

static void peer_ip_of(int fd, char out[INET_ADDRSTRLEN]) {
    out[0] = 0;
    struct sockaddr_in pa;
    socklen_t pl = sizeof pa;
    if (getpeername(fd, (struct sockaddr *)&pa, &pl) == 0 && pa.sin_family == AF_INET) {
        inet_ntop(AF_INET, &pa.sin_addr, out, INET_ADDRSTRLEN);
        return;
    }
    if (test_peer_ip[0]) snprintf(out, INET_ADDRSTRLEN, "%s", test_peer_ip);
}

static void send_adopted_splash(int fd) {
    char host_e[192], name_e[128], since_e[96], page[3072];
    html_esc_str(cfg_nvr_host[0] ? cfg_nvr_host : cfg_nvr_ip, host_e, sizeof host_e);
    html_esc_str(cam_name(), name_e, sizeof name_e);
    html_esc_str(cfg_managed_since, since_e, sizeof since_e);
    int n = snprintf(page, sizeof page, WEB_ADOPTED_HTML, host_e, name_e, g_mac,
                     since_e[0] ? " &middot; since " : "", since_e);
    if (n < 0 || (size_t)n >= sizeof page) n = (int)strlen(page);
    http_send(fd, 200, "text/html; charset=utf-8", NULL, page, (size_t)n);
}

static void adopt_info_json(struct buf *b) {
    char mv[8] = "";
    int med_on = !(conf_get_str("mediad", mv, sizeof mv) && !strcmp(mv, "0")) && access("/run/cctv-mediad.off", F_OK) != 0;
    bprintf(b, "{\"model\":\"" MODEL "\",\"firmware\":\"" FIRMWARE "\",\"mac\":\"%s\",\"name\":", g_mac);
    json_str(b, cam_name());
    bprintf(b, ",\"managed\":%s,\"nvr_host\":", cfg_managed ? "true" : "false");
    json_str(b, cfg_nvr_host);
    bprintf(b, ",\"managed_since\":");
    json_str(b, cfg_managed_since);
    bprintf(b, ",\"password_set\":%s,\"rtsp_hd\":\"/live/HD\",\"rtsp_sd\":\"/live/profile.0\","
               "\"capabilities\":{\"ptz\":true,\"onvif\":true,\"audio_in\":true,\"audio_backchannel\":true,"
               "\"events\":true,\"vf\":%s,\"mediad\":%s,\"https\":%s,\"ota\":%s,\"rawisp\":%s}}",
            cfg_pass[0] ? "true" : "false",
            access("/usr/bin/vf-capture", X_OK) == 0 ? "true" : "false",
            (access("/usr/sbin/cctv-mediad", X_OK) == 0 && med_on) ? "true" : "false",
            access("/usr/sbin/cctv-tlsd", X_OK) == 0 ? "true" : "false",
            access("/usr/sbin/cctv-ota", X_OK) == 0 ? "true" : "false",
            access("/usr/libexec/cctv/cam-rawcap", X_OK) == 0 ? "true" : "false");
}

static void api_adopt_post(int fd, const char *body, const char *peer_ip) {
    if (in_setup()) { json_err(fd, 403, "cannot adopt while in setup hotspot mode"); return; }
    if (cfg_managed) {
        char e[128];
        snprintf(e, sizeof e, "already adopted by %s", cfg_nvr_host[0] ? cfg_nvr_host : cfg_nvr_ip);
        json_err(fd, 409, e);
        return;
    }
    char nvr_host[72] = "", nvr_ip[32] = "", since[40] = "";
    char user[40] = "", pass[72] = "", name[40] = "", ntp[96] = "", tz[80] = "", med[8] = "";
    int r;
    if (form_get(body, "nvr_host", nvr_host, sizeof nvr_host) != 1 || !valid_nvr_host(nvr_host)) {
        json_err(fd, 400, "nvr_host required (1-64 of A-Za-z0-9._:-)");
        return;
    }
    if ((r = form_get(body, "nvr_ip", nvr_ip, sizeof nvr_ip)) < 0) { json_err(fd, 400, "nvr_ip too long"); return; }
    if (!nvr_ip[0]) snprintf(nvr_ip, sizeof nvr_ip, "%s", peer_ip);
    if (!valid_nvr_ip(nvr_ip)) { json_err(fd, 400, "nvr_ip must be a valid IPv4 address"); return; }

    if ((r = form_get(body, "managed_since", since, sizeof since)) < 0) { json_err(fd, 400, "managed_since too long"); return; }
    if (!since[0]) utc_str(time(NULL), since, sizeof since);
    if (!valid_managed_since(since)) { json_err(fd, 400, "managed_since not valid"); return; }

    int has_user = form_get(body, "admin_user", user, sizeof user);
    int has_pass = form_get(body, "admin_pass", pass, sizeof pass);
    if (has_user < 0 || has_pass < 0) { json_err(fd, 400, "admin_user or admin_pass too long"); return; }
    if (!user[0]) snprintf(user, sizeof user, "%s", cfg_user[0] ? cfg_user : "admin");
    if (strlen(user) > 32 || strspn(user, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-") != strlen(user)) {
        json_err(fd, 400, "admin_user: letters, digits . _ -");
        return;
    }
    if (pass[0]) {
        if (strlen(pass) < 8 || strlen(pass) > 64 || !printable_ascii(pass, 0)) {
            json_err(fd, 400, "admin_pass: 8-64 printable ASCII, no spaces");
            return;
        }
    } else if (!cfg_pass[0]) {
        json_err(fd, 400, "admin_pass required (8-64 characters)");
        return;
    }

    int has_name = form_get(body, "name", name, sizeof name);
    if (has_name < 0 || (has_name == 1 && name[0] && !valid_name(name))) {
        json_err(fd, 400, "name: 1-32 of a-z 0-9 -");
        return;
    }
    int has_ntp = form_get(body, "ntp", ntp, sizeof ntp);
    if (has_ntp < 0 || (has_ntp == 1 && (strlen(ntp) > 79 || strspn(ntp, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-") != strlen(ntp)))) {
        json_err(fd, 400, "ntp: valid hostname or IPv4");
        return;
    }
    int has_tz = form_get(body, "tz", tz, sizeof tz);
    if (has_tz < 0 || (has_tz == 1 && (!tz[0] || strlen(tz) > 64 || strspn(tz, TZ_CHARS) != strlen(tz)))) {
        json_err(fd, 400, "tz: invalid POSIX timezone");
        return;
    }
    int has_med = form_get(body, "mediad", med, sizeof med);
    if (has_med < 0 || (has_med == 1 && strcmp(med, "0") && strcmp(med, "1"))) {
        json_err(fd, 400, "mediad: 0 or 1");
        return;
    }

    /* Build single atomic camera.conf transaction */
    struct conf_kv kvs[12];
    int nk = 0;
    kvs[nk++] = (struct conf_kv){ "managed", "1" };
    kvs[nk++] = (struct conf_kv){ "nvr_host", nvr_host };
    kvs[nk++] = (struct conf_kv){ "nvr_ip", nvr_ip };
    kvs[nk++] = (struct conf_kv){ "managed_since", since };
    kvs[nk++] = (struct conf_kv){ "admin_user", user };
    if (pass[0]) kvs[nk++] = (struct conf_kv){ "admin_pass", pass };
    if (has_name == 1) kvs[nk++] = (struct conf_kv){ "name", name[0] ? name : NULL };
    if (has_ntp == 1) kvs[nk++] = (struct conf_kv){ "ntp", ntp[0] ? ntp : NULL };
    if (has_tz == 1) kvs[nk++] = (struct conf_kv){ "tz", tz };
    if (has_med == 1) kvs[nk++] = (struct conf_kv){ "mediad", med[0] == '0' ? "0" : NULL };

    if (conf_persist_batch(kvs, nk, 1) != 0) {
        json_err(fd, 500, "could not persist adoption settings to flash");
        return;
    }
    persist_sync();

    /* Commit in-memory state + runtime effects only after atomic flash write succeeded */
    cfg_managed = 1;
    snprintf(cfg_nvr_host, sizeof cfg_nvr_host, "%s", nvr_host);
    snprintf(cfg_nvr_ip, sizeof cfg_nvr_ip, "%s", nvr_ip);
    snprintf(cfg_managed_since, sizeof cfg_managed_since, "%s", since);
    snprintf(cfg_user, sizeof cfg_user, "%s", user);
    if (pass[0]) {
        snprintf(cfg_pass, sizeof cfg_pass, "%s", pass);
        if (adopt_auth_hook) adopt_auth_hook();
    }
    if (has_name == 1) {
        snprintf(cfg_name, sizeof cfg_name, "%s", name);
        if (sethostname(cam_name(), strlen(cam_name())) != 0) {}
        mdns_announced = 0;
    }
    if (has_ntp == 1) { ntp_resolved_for[0] = 0; next_sync = 0; }
    if (has_tz == 1) {
        setenv("TZ", tz, 1);
        tzset();
        if (system("killall swann_2505ac 2>/dev/null") != 0) {}
    }
    if (has_med == 1) {
        if (med[0] == '0') {
            int ofd = open("/run/cctv-mediad.off", O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
            if (ofd >= 0) close(ofd);
        } else {
            unlink("/run/cctv-mediad.off");
        }
    }
    logmsg("adopted by NVR %s (%s)", cfg_nvr_host, cfg_nvr_ip);
    struct buf out = { 0 };
    bprintf(&out, "{\"ok\":true,\"managed\":true,\"nvr_host\":");
    json_str(&out, cfg_nvr_host);
    bprintf(&out, ",\"nvr_ip\":\"%s\",\"managed_since\":", cfg_nvr_ip);
    json_str(&out, cfg_managed_since);
    bprintf(&out, ",\"name\":");
    json_str(&out, cam_name());
    bprintf(&out, "}");
    json_reply(fd, 200, &out);
    free(out.p);
}

static void api_unadopt_post(int fd, const char *body, const char *peer_ip) {
    if (!cfg_managed) { json_err(fd, 409, "camera is not in managed mode"); return; }
    if (strcmp(peer_ip, cfg_nvr_ip) != 0) { json_err(fd, 403, "unadopt allowed only from managing NVR IP"); return; }
    char v[16] = "";
    int clear_auth = form_get(body, "clear_auth", v, sizeof v) == 1 && atoi(v) != 0;
    int ssh_was_on = clear_auth && ssh_enabled();

    struct conf_kv kvs[8];
    int nk = 0;
    kvs[nk++] = (struct conf_kv){ "managed", NULL };
    kvs[nk++] = (struct conf_kv){ "nvr_host", NULL };
    kvs[nk++] = (struct conf_kv){ "nvr_ip", NULL };
    kvs[nk++] = (struct conf_kv){ "managed_since", NULL };
    if (clear_auth) kvs[nk++] = (struct conf_kv){ "admin_pass", NULL };
    if (ssh_was_on) kvs[nk++] = (struct conf_kv){ "ssh", "0" };

    if (conf_persist_batch(kvs, nk, cfg_pass[0] && !clear_auth) != 0) {
        json_err(fd, 500, "could not persist unadopt state to flash");
        return;
    }
    persist_sync();

    char prev_host[65];
    snprintf(prev_host, sizeof prev_host, "%s", cfg_nvr_host);
    cfg_managed = 0;
    cfg_nvr_host[0] = 0;
    cfg_nvr_ip[0] = 0;
    cfg_managed_since[0] = 0;
    if (clear_auth) {
        cfg_pass[0] = 0;
        ssh_window_end("login password removed during unadopt");
        (void)ssh_stop_now();
        if (adopt_auth_hook) adopt_auth_hook();
    }
    logmsg("unadopted by NVR %s (%s)%s", prev_host, peer_ip, clear_auth ? " (auth cleared)" : "");
    struct buf out = { 0 };
    bprintf(&out, "{\"ok\":true,\"managed\":false,\"auth_cleared\":%s}", clear_auth ? "true" : "false");
    json_reply(fd, 200, &out);
    free(out.p);
}

/* ------------------------------------------------------------ the web API */
static void api_get(int fd, const char *path, const char *ip) {
    struct buf out = { 0 };
    if (!strcmp(path, "/api/status")) status_json(&out, ip);
    else if (!strcmp(path, "/api/debug")) debug_json(&out, ip);
    else if (!strcmp(path, "/api/config")) config_json(&out);
    else if (!strcmp(path, "/api/ssh")) ssh_json(&out, 0, NULL);
    else if (!strcmp(path, "/api/wifi/scan")) {
        ms_t now = now_ms();
        if (!in_setup() && (!scan_at || now - scan_at > 15000) && !scan_started) scan_start(now);
        bprintf(&out, "{\"scanning\":%s,\"age_s\":%ld,\"aps\":", scan_started ? "true" : "false",
                scan_at ? (long)((now - scan_at) / 1000) : -1L);
        aps_json(&out);
        bprintf(&out, "}");
    } else if (!strcmp(path, "/api/events")) {
        bprintf(&out, "{\"active\":{");
        for (int t = 0; t < NTOPICS; t++) bprintf(&out, "%s\"%s\":%s", t ? "," : "", topics[t].api, topics[t].active ? "true" : "false");
        bprintf(&out, "},\"recent\":[");
        int n = hist_n < 20 ? hist_n : 20;
        for (int i = 0; i < n; i++) {
            struct hist *h = &hist[(hist_n - 1 - i) % 20];
            char t[32];
            utc_str(h->t, t, sizeof t);
            bprintf(&out, "%s{\"t\":\"%s\",\"event\":", i ? "," : "", t);
            json_str(&out, h->name);
            bprintf(&out, "}");
        }
        bprintf(&out, "]}");
    } else if (!strcmp(path, "/api/export")) {
        free(out.p);
        export_reply(fd);
        return;
    } else if (!strcmp(path, "/api/setup/info") && in_setup()) {
        char s[48], e[256] = "";
        read_file(NET_ERR, e, sizeof e);
        e[strcspn(e, "\r\n")] = 0;
        setup_ssid(s, sizeof s);
        bprintf(&out, "{\"name\":");
        json_str(&out, cam_name());
        bprintf(&out, ",\"mac\":\"%s\",\"firmware\":\"" FIRMWARE "\",\"setup_ssid\":", g_mac);
        json_str(&out, s);
        bprintf(&out, ",\"last_error\":");
        json_str(&out, e);
        bprintf(&out, ",\"aps\":");
        aps_json(&out);
        bprintf(&out, "}");
    } else {
        json_err(fd, 404, "not found");
        free(out.p);
        return;
    }
    json_reply(fd, 200, &out);
    free(out.p);
}

static void api_post(int fd, const char *path, const char *body, const char *ip) {
    char err[320] = "", v[96];
    struct buf out = { 0 };
    ms_t now = now_ms();
    (void)ip;
    if (!strcmp(path, "/api/config")) {
        int net = 0;
        ssh_auto_off = 0;
        if (apply_settings(body, err, sizeof err, &net) != 0) { json_err(fd, 400, err); return; }
        if (net) net_request("reload", 1500);
        bprintf(&out, "{\"ok\":true");
        if (net || ssh_auto_off)
            bprintf(&out, ",\"msg\":\"%s\"", !ssh_auto_off ? "Saved - the network restarts in a moment" :
                    net ? "Saved - the network restarts in a moment; SSH was turned off (it needs the login)" :
                    "Password removed - SSH was turned off (it needs the login)");
        bprintf(&out, "}");
    } else if (!strcmp(path, "/api/wifi")) {
        char ssid[40], pass[72];
        if (form_get(body, "ssid", ssid, sizeof ssid) != 1 || form_get(body, "password", pass, sizeof pass) < 0) {
            json_err(fd, 400, "network name / password missing or too long");
            return;
        }
        if (write_wpa_try(ssid, pass, err, sizeof err) != 0) { json_err(fd, 400, err); return; }
        net_request("try", 1500);
        logmsg("new Wi-Fi network requested from the web page");
        bprintf(&out, "{\"ok\":true,\"msg\":\"Switching networks - if the camera cannot join, it returns to the current one\"}");
    } else if (!strcmp(path, "/api/time")) {
        if (form_get(body, "epoch", v, sizeof v) != 1 || !set_clock((time_t)atol(v), "web browser")) {
            json_err(fd, 400, "invalid time");
            return;
        }
        bprintf(&out, "{\"ok\":true}");
    } else if (!strcmp(path, "/api/ptz")) {
        char m[16] = "";
        double sp = form_get(body, "speed", v, sizeof v) == 1 ? atof(v) : 0.6;
        if (!(sp > 0 && sp <= 1)) sp = 0.6;
        form_get(body, "move", m, sizeof m);
        int arrow = !strcmp(m, "left") || !strcmp(m, "right") || !strcmp(m, "up") || !strcmp(m, "down");
        if (arrow && cal_running) {                      /* position unknown until it is done */
            json_err(fd, 409, "pan/tilt is calibrating (about 15 s) - try again when it is done");
            return;
        }
        if (!strcmp(m, "left")) ptz_continuous(-sp, 0, 0);
        else if (!strcmp(m, "right")) ptz_continuous(sp, 0, 0);
        else if (!strcmp(m, "up")) ptz_continuous(0, sp, 0);
        else if (!strcmp(m, "down")) ptz_continuous(0, -sp, 0);
        else if (!strcmp(m, "home")) { ptz_deadline = 0; ptz_goto_req(home_pos[0], home_pos[1], 1); }
        else ptz_stop_req();
        bprintf(&out, "{\"ok\":true%s}", cal_running && !strcmp(m, "home") ? ",\"queued\":true,\"msg\":\"Goes home when "
                "the calibration is done\"" : "");
    } else if (!strcmp(path, "/api/ptz/calibrate")) {
        char act[16];
        int ar = form_get(body, "action", act, sizeof act);  /* (clears act when absent) */
        if (ar == 0) snprintf(act, sizeof act, "start");
        if (ar < 0 || (strcmp(act, "start") && strcmp(act, "abort"))) {
            json_err(fd, 400, "action: start (default) or abort");
            return;
        }
        const char *msg;
        if (!strcmp(act, "abort")) {                     /* always taken */
            int r = cal_abort(now);
            msg = r == 1 ? "Calibration stopped" : r == 2 ? "The second try is cancelled" : "No calibration running";
        } else if (cal_running) {
            msg = "Calibration already running";
        } else if (cal_end_ms > 0 && now - cal_end_ms < cal_gap_ms) {   /* each run grinds the end stops */
            char e[128];
            snprintf(e, sizeof e, "The last calibration ended %ld s ago - try again in %ld s", (long)((now - cal_end_ms) / 1000),
                     (long)((cal_end_ms + cal_gap_ms - now + 999) / 1000));
            json_err(fd, 429, e);
            return;
        } else {
            msg = "Calibrating pan and tilt - about 15 s";
            cal_start(now, "requested over the API", 1);
        }
        bprintf(&out, "{\"ok\":true,\"msg\":\"%s\",\"ptz_cal\":", msg);
        cal_json(&out);
        bprintf(&out, "}");
    } else if (!strcmp(path, "/api/reboot")) {
        reboot_at = now + 1500;
        bprintf(&out, "{\"ok\":true,\"rebooting\":true}");
    } else if (!strcmp(path, "/api/event")) {
        char type[16] = "", st[8] = "1";
        if (form_get(body, "type", type, sizeof type) != 1) { json_err(fd, 400, "type missing (fall | presence)"); return; }
        form_get(body, "state", st, sizeof st);
        long hold = form_get(body, "hold", v, sizeof v) == 1 ? atol(v) * 1000L : 60000L;
        if (hold < 1000 || hold > 3600000L) hold = 60000L;
        int on = !strcmp(st, "1") || !strcasecmp(st, "true") || !strcasecmp(st, "on");
        if (!ext_event(type, on, hold)) { json_err(fd, 400, "unknown type (fall | presence)"); return; }
        struct hist *h = &hist[hist_n++ % 20];
        h->t = time(NULL);
        snprintf(h->name, sizeof h->name, "ext:%s=%d", type, on);
        bprintf(&out, "{\"ok\":true}");
    } else if (!strcmp(path, "/api/import")) {
        static char data[20480];                         /* 8 RSA-8192 SSH keys are ~12 KiB */
        int ssh_off = 0;
        if (form_get(body, "data", data, sizeof data) != 1) { json_err(fd, 400, "no backup data (max 20 KiB)"); return; }
        if (import_settings(data, err, sizeof err, &ssh_off) != 0) { json_err(fd, 400, err); return; }
        reboot_at = now + 2000;
        bprintf(&out, "{\"ok\":true,\"msg\":\"%s\"}", ssh_off ? "Restored - restarting. SSH stays off until it is turned on "
                "again (button press)" : "Restored - restarting");
    } else if (!strcmp(path, "/api/ssh")) {
        ssh_post(fd, body);                              /* replies itself */
        return;
    } else if (!strcmp(path, "/api/setup") && in_setup()) {
        char ssid[40], pass[72];
        int net = 0;
        if (form_get(body, "ssid", ssid, sizeof ssid) != 1 || form_get(body, "password", pass, sizeof pass) < 0) {
            json_err(fd, 400, "network name / password missing or too long");
            return;
        }
        if (form_get(body, "epoch", v, sizeof v) == 1 && !clock_synced) set_clock((time_t)atol(v), "setup page (phone)");
        if (apply_settings(body, err, sizeof err, &net) != 0) { json_err(fd, 400, err); return; }
        if (write_wpa_try(ssid, pass, err, sizeof err) != 0) { json_err(fd, 400, err); return; }
        unlink(NET_ERR);
        net_request("try", 2500);
        logmsg("setup page: network entered, leaving setup mode");
        bprintf(&out, "{\"ok\":true,\"name\":");
        json_str(&out, cam_name());
        bprintf(&out, "}");
    } else {
        json_err(fd, 404, "not found");
        return;
    }
    json_reply(fd, 200, &out);
    free(out.p);
}

/* returns 1 if fd was parked */
static int handle_http(int fd) {
    static char req[65536];
    size_t got = 0, need = 0;
    char *body = NULL;
    struct timeval tv = { 2, 0 };                       /* single-threaded: never wait long */
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    ms_t until = now_ms() + HTTP_READ_MAX_MS;
    while (got < sizeof req - 1) {
        if (now_ms() > until) break;                         /* a byte-at-a-time client */
        ssize_t r = recv(fd, req + got, sizeof req - 1 - got, 0);
        if (r <= 0) break;
        got += (size_t)r;
        req[got] = 0;
        if (!body) {
            char *e = strstr(req, "\r\n\r\n");
            if (!e) continue;
            body = e + 4;
            char *cl = strcasestr(req, "\r\nContent-Length:");
            size_t clen = cl && cl < e ? (size_t)strtoul(cl + 17, NULL, 10) : 0;
            need = (size_t)(body - req) + clen;
            if (need > sizeof req - 1) need = sizeof req - 1;
        }
        if (body && got >= need) break;
    }
    req[got] = 0;
    if (!body) return 0;
    if (got < need) {                                        /* never act on half a form (a cut password...) */
        http_send(fd, 400, "text/plain", NULL, "request incomplete\n", 19);
        return 0;
    }

    char method[8] = "", path[256] = "", host[96] = "", authz[1024] = "", csrf[8] = "";
    sscanf(req, "%7s %255s", method, path);
    hdr_get(req, "Host", host, sizeof host);
    host[strcspn(host, ":")] = 0;
    if (hdr_get(req, "Authorization", authz, sizeof authz) < 0) authz[0] = 0;
    hdr_get(req, "X-CCTV-Request", csrf, sizeof csrf);
    struct sockaddr_in la;
    socklen_t ll = sizeof la;
    char ip[INET_ADDRSTRLEN] = "0.0.0.0", peer_ip[INET_ADDRSTRLEN] = "";
    if (getsockname(fd, (struct sockaddr *)&la, &ll) == 0) inet_ntop(AF_INET, &la.sin_addr, ip, sizeof ip);
    peer_ip_of(fd, peer_ip);
    char target[256];                                   /* the request target as sent (Digest uri check) */
    snprintf(target, sizeof target, "%s", path);
    path[strcspn(path, "?")] = 0;                       /* the API takes form bodies, not queries */
    int get =!strcmp(method, "GET") || !strcmp(method, "HEAD");
    int setup = in_setup();

    /* setup hotspot: send every foreign host name (phone captive-portal probes) to the page */
    if (setup && get) {
        char local[48];
        snprintf(local, sizeof local, "%s.local", cam_name());
        if (strcmp(host, SETUP_IP) && strcasecmp(host, local) && strcasecmp(host, cam_name())) { redirect(fd, SETUP_URL); return 0; }
        if (!strcmp(path, "/") || !strcmp(path, "/index.html")) { redirect(fd, "/setup"); return 0; }
    }
    if (get && !strcmp(path, "/setup")) {
        if (!setup) { redirect(fd, "/"); return 0; }
        http_send(fd, 200, "text/html; charset=utf-8", NULL, WEB_SETUP, sizeof WEB_SETUP - 1);
        return 0;
    }
    /* Unauthenticated read-only NVR discovery endpoint (always allowed, even when managed=1) */
    if (get && !strcmp(path, "/api/adopt/info")) {
        struct buf out = { 0 };
        adopt_info_json(&out);
        json_reply(fd, 200, &out);
        free(out.p);
        return 0;
    }
    int is_api = !strncmp(path, "/api/", 5);
    int is_page = get && (!strcmp(path, "/") || !strcmp(path, "/index.html"));
    int is_onvif = !strncmp(path, "/onvif/", 7) || (!get && !is_api);

    /* NVR-managed mode: static splash page on / and /index.html; restrict /api/ & /onvif/ to nvr_ip */
    if (cfg_managed && is_page) { send_adopted_splash(fd); return 0; }
    if (cfg_managed && (is_api || is_onvif) && strcmp(peer_ip, cfg_nvr_ip) != 0) {
        if (is_api) json_err(fd, 403, "camera is managed by NVR - access restricted to NVR IP");
        else http_send(fd, 403, "text/plain", NULL, "forbidden: camera is managed by NVR\n", 36);
        return 0;
    }

    if (is_api || is_page) {
        int is_unadopt = !strcmp(path, "/api/unadopt");
        int is_adopt   = !strcmp(path, "/api/adopt");
        /* no password set (always the case right after a factory reset): open;
         * POST /api/unadopt strictly requires Digest auth (rejects Basic or empty auth). */
        int stale = 0;
        if (cfg_pass[0] && auth_locked()) { json_err(fd, 429, "too many failed logins - wait a minute"); return 0; }
        if (is_unadopt) {
            if (strcmp(method, "POST")) { json_err(fd, 405, "use POST"); return 0; }
            if (!cfg_pass[0] || strncasecmp(authz, "Digest ", 7) != 0 ||
                !http_authorized(authz, method, target, &stale)) {
                if (authz[0]) auth_failed();
                send_challenge(fd, stale, 0);
                return 0;
            }
            if (strcmp(csrf, "1")) { json_err(fd, 403, "missing X-CCTV-Request: 1 header"); return 0; }
            api_unadopt_post(fd, body, peer_ip);
            return 0;
        }
        if (!http_authorized(authz, method, target, &stale)) {
            if (authz[0]) auth_failed();
            send_challenge(fd, stale, 0);
            return 0;
        }
        if (is_page) { http_send(fd, 200, "text/html; charset=utf-8", NULL, WEB_INDEX, sizeof WEB_INDEX - 1); return 0; }
        if (get) { api_get(fd, path, ip); return 0; }
        if (strcmp(method, "POST")) { json_err(fd, 405, "use GET or POST"); return 0; }
        if (strcmp(csrf, "1")) { json_err(fd, 403, "missing X-CCTV-Request: 1 header"); return 0; }
        if (is_adopt) { api_adopt_post(fd, body, peer_ip); return 0; }
        api_post(fd, path, body, ip);
        return 0;
    }
    if (get && !strcmp(path, "/favicon.ico")) { http_no_content(fd); return 0; }   /* no login: it is empty */
    if (get) {
        static const char nf[] = "not found\n";
        http_send(fd, 404, "text/plain", NULL, nf, sizeof nf - 1);
        return 0;
    }

    /* SOAP: route by the namespace of the action element */
    struct buf out = { 0 };
    char action[96], ns[160];
    soap_action(body, action, sizeof action, ns, sizeof ns);
    if (cfg_pass[0] && !onvif_pre_auth(action)) {
        int stale = 0;
        if (auth_locked()) { send_challenge(fd, 0, 1); return 0; }
        if (!wsse_authorized(body) && !http_authorized(authz, method, target, &stale)) {
            auth_failed();
            logmsg("ONVIF %s rejected: not authorized", action[0] ? action : "(none)");
            send_challenge(fd, stale, 1);
            return 0;
        }
    }
    int status = 200, parked = 0;
    if (strstr(ns, "ver20/ptz")) ptz_response(action, body, &out, &status);
    else if (strstr(ns, "ver10/events") || strstr(ns, "wsn/b-2"))
        parked = events_response(action, body, path, ip, fd, &out, &status);
    else if (strstr(ns, "ver10/media")) media_response(action, body, ip, &out, &status);
    else {
        device_response(action, body, ip, &out, &status);
        if (status == -1 && !ns[0]) { status = 200; media_response(action, body, ip, &out, &status); }
    }
    if (parked) { free(out.p); return 1; }
    if (status == -1) {
        char msg[160];
        snprintf(msg, sizeof msg, "Action %s is not supported", action[0] ? action : "(none)");
        logmsg("unsupported action: %s", action[0] ? action : "(none)");
        out.n = 0;
        fault(&out, "ter:ActionNotSupported", msg);
        status = 500;
    }
    soap_reply(fd, status, &out);
    free(out.p);
    return 0;
}

static void pulls_service(void) {
    ms_t now = now_ms();
    for (int i = 0; i < NPULLS; i++) {
        struct pull *p = &pulls[i];
        if (p->fd <= 0) continue;
        int alive = subs[p->sub].used;
        if (alive && !sub_pending(p->sub) && now < p->deadline) continue;
        struct buf out = { 0 };
        if (alive) pull_response(&out, p->sub, p->limit);
        else fault(&out, "ter:InvalidArgVal", "Subscription expired");
        soap_reply(p->fd, alive ? 200 : 500, &out);
        free(out.p);
        close(p->fd);
        p->fd = 0;
    }
}

/* ============================================================ WS-Discovery */
static int wsd_sock = -1, wsd_joined = 0;

static void wsd_open(void) {
    wsd_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (wsd_sock < 0) return;
    int one = 1;
    setsockopt(wsd_sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(WSD_PORT), .sin_addr.s_addr = htonl(INADDR_ANY) };
    if (bind(wsd_sock, (struct sockaddr *)&a, sizeof a) < 0) {
        logmsg("ws-discovery bind failed: %s", strerror(errno));
        close(wsd_sock);
        wsd_sock = -1;
    }
}

static void wsd_join(void) {
    if (wsd_sock < 0 || wsd_joined) return;
    struct ip_mreq m;
    inet_pton(AF_INET, WSD_ADDR, &m.imr_multiaddr);
    m.imr_interface.s_addr = htonl(INADDR_ANY);
    if (setsockopt(wsd_sock, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) == 0) {
        wsd_joined = 1;
        logmsg("ws-discovery: joined %s:%d", WSD_ADDR, WSD_PORT);
    }
}

static void wsd_message(struct buf *b, const char *action, const char *relates, const char *ip) {
    char mid[64];
    new_msgid(mid, sizeof mid);
    bprintf(b, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
               "<SOAP-ENV:Envelope xmlns:SOAP-ENV=\"http://www.w3.org/2003/05/soap-envelope\""
               " xmlns:wsa=\"http://schemas.xmlsoap.org/ws/2004/08/addressing\""
               " xmlns:d=\"http://schemas.xmlsoap.org/ws/2005/04/discovery\""
               " xmlns:dn=\"http://www.onvif.org/ver10/network/wsdl\""
               " xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><SOAP-ENV:Header>"
               "<wsa:MessageID>%s</wsa:MessageID>", mid);
    if (relates) bprintf(b, "<wsa:RelatesTo>%s</wsa:RelatesTo>", relates);
    bprintf(b, "<wsa:To>%s</wsa:To><wsa:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/%s</wsa:Action>"
               "</SOAP-ENV:Header><SOAP-ENV:Body>",
            relates ? "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
                    : "urn:schemas-xmlsoap-org:ws:2005:04:discovery", action);
    int match = !strcmp(action, "ProbeMatches");
    bprintf(b, match ? "<d:ProbeMatches><d:ProbeMatch>" : "<d:Hello>");
    bprintf(b, "<wsa:EndpointReference><wsa:Address>%s</wsa:Address></wsa:EndpointReference>"
               "<d:Types>dn:NetworkVideoTransmitter tds:Device</d:Types>"
               "<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/type/ptz"
               " onvif://www.onvif.org/Profile/Streaming onvif://www.onvif.org/name/cctv-sd"
               " onvif://www.onvif.org/hardware/" MODEL "</d:Scopes>"
               "<d:XAddrs>http://%s:%d/onvif/device_service</d:XAddrs><d:MetadataVersion>1</d:MetadataVersion>",
            g_uuid, ip, http_port);
    bprintf(b, match ? "</d:ProbeMatch></d:ProbeMatches>" : "</d:Hello>");
    bprintf(b, "</SOAP-ENV:Body></SOAP-ENV:Envelope>");
}

static void wsd_handle(void) {
    char pkt[8192];
    struct sockaddr_in from;
    socklen_t fl = sizeof from;
    ssize_t n = recvfrom(wsd_sock, pkt, sizeof pkt - 1, 0, (struct sockaddr *)&from, &fl);
    if (n <= 0) return;
    pkt[n] = 0;
    if (!strstr(pkt, "Probe") || strstr(pkt, "ProbeMatches")) return;
    char types[256] = "";
    if (xml_text(pkt, "Types", types, sizeof types) && types[0] &&
        !strstr(types, "NetworkVideoTransmitter") && !strstr(types, "Device"))
        return;
    char mid[160] = "";
    xml_text(pkt, "MessageID", mid, sizeof mid);
    char ip[INET_ADDRSTRLEN];
    if (!iface_ip(ip, sizeof ip)) return;
    struct buf b = { 0 };
    wsd_message(&b, "ProbeMatches", mid[0] ? mid : NULL, ip);
    sendto(wsd_sock, b.p, b.n, 0, (struct sockaddr *)&from, fl);
    free(b.p);
}

static void wsd_hello(void) {
    char ip[INET_ADDRSTRLEN];
    if (wsd_sock < 0 || !iface_ip(ip, sizeof ip)) return;
    struct buf b = { 0 };
    wsd_message(&b, "Hello", NULL, ip);
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(WSD_PORT) };
    inet_pton(AF_INET, WSD_ADDR, &to.sin_addr);
    sendto(wsd_sock, b.p, b.n, 0, (struct sockaddr *)&to, sizeof to);
    free(b.p);
    logmsg("ws-discovery: Hello sent (%s)", ip);
}

/* ===================================================================== time */
/* the LAN router: default route if there is one, else the DHCP "router" option that
 * our udhcpc script saves to /tmp/gateway (LAN-only mode installs no default route) */
static int default_gateway(struct in_addr *gw) {
    FILE *f = fopen("/proc/net/route", "r");
    int found = 0;
    if (f) {
        char line[256], ifn[32];
        unsigned long dst, g;
        while (fgets(line, sizeof line, f))
            if (sscanf(line, "%31s %lx %lx", ifn, &dst, &g) == 3 && dst == 0 && g != 0) {
                gw->s_addr = (in_addr_t)g;
                found = 1;
                break;
            }
        fclose(f);
    }
    if (!found) {
        char txt[32];
        if (read_file("/tmp/gateway", txt, sizeof txt) > 0) {
            txt[strcspn(txt, " \r\n")] = 0;
            found = inet_pton(AF_INET, txt, gw) == 1;
        }
    }
    return found;
}

/* ---- time sync that never blocks the server for long ----
 * 1) SNTP to the configured time server (camera.conf ntp=, default the LAN router),
 *    asynchronous (socket handled in the main poll loop; names resolved once, see ntp_server)
 * 2) else the "Date:" header of the router's web page (strict 0.8 s timeouts)
 * Failures back off up to an hour. Browsers (web page) and ONVIF clients can also set it. */
static int  sntp_sock = -1, clock_synced;
static ms_t sntp_deadline, next_sync;
static long sync_backoff = 60000;
static char sntp_target[INET_ADDRSTRLEN];

static void sntp_start(void) {
    struct in_addr srv;
    if (sntp_sock >= 0 || !ntp_server(&srv)) return;
    sntp_sock = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK, 0);
    if (sntp_sock < 0) return;
    unsigned char pkt[48] = { 0x23 };
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(123), .sin_addr = srv };
    sendto(sntp_sock, pkt, sizeof pkt, 0, (struct sockaddr *)&a, sizeof a);
    inet_ntop(AF_INET, &srv, sntp_target, sizeof sntp_target);
    sntp_deadline = now_ms() + 1500;
}

static int set_clock(time_t t, const char *source) {
    struct timeval tv = { t, 0 };
    if (t < 1700000000 || settimeofday(&tv, NULL) != 0) return 0;
    clock_synced = 1;
    snprintf(time_source, sizeof time_source, "%s", source);
    logmsg("clock set from %s", source);
    return 1;
}

static int http_date_from_gateway(void) {
    struct in_addr gw;
    if (!default_gateway(&gw)) return 0;
    int s = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (s < 0) return 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(80), .sin_addr = gw };
    int ok = 0;
    connect(s, (struct sockaddr *)&a, sizeof a);
    struct pollfd p = { s, POLLOUT, 0 };
    if (poll(&p, 1, 800) == 1 && (p.revents & POLLOUT)) {
        int err = 0;
        socklen_t el = sizeof err;
        getsockopt(s, SOL_SOCKET, SO_ERROR, &err, &el);
        static const char req[] = "HEAD / HTTP/1.0\r\n\r\n";
        if (!err && send(s, req, sizeof req - 1, MSG_NOSIGNAL) > 0) {
            char resp[2048];
            size_t got = 0;
            p.events = POLLIN;
            while (got < sizeof resp - 1 && poll(&p, 1, 800) == 1) {
                ssize_t r = recv(s, resp + got, sizeof resp - 1 - got, 0);
                if (r <= 0) break;
                got += (size_t)r;
                resp[got] = 0;
                if (strstr(resp, "\r\n\r\n")) break;
            }
            resp[got] = 0;
            char *d = strcasestr(resp, "\r\nDate:");
            struct tm tm;
            memset(&tm, 0, sizeof tm);
            if (d && strptime(d + 7 + strspn(d + 7, " "), "%a, %d %b %Y %H:%M:%S", &tm))
                ok = set_clock(timegm(&tm), "router web server Date header");
        }
    }
    close(s);
    return ok;
}

static void sntp_failed(void) {                         /* SNTP gave nothing: try HTTP Date */
    ms_t now = now_ms();
    if (sntp_sock >= 0) { close(sntp_sock); sntp_sock = -1; }
    if (http_date_from_gateway()) { next_sync = now + 6L * 3600 * 1000; sync_backoff = 60000; }
    else { next_sync = now + sync_backoff; if (sync_backoff < 3600000) sync_backoff *= 2; }
}

static void time_sync_tick(int up) {
    ms_t now = now_ms();
    if (sntp_sock >= 0 && now > sntp_deadline) sntp_failed();
    if (up && sntp_sock < 0 && now >= next_sync) sntp_start();
}

static void sntp_readable(void) {
    unsigned char pkt[48];
    ssize_t n = recv(sntp_sock, pkt, sizeof pkt, 0);
    if (n == sizeof pkt && (pkt[0] & 0x07) == 4 && pkt[1] != 0) {
        unsigned long secs = ((unsigned long)pkt[40] << 24) | ((unsigned long)pkt[41] << 16) |
                             ((unsigned long)pkt[42] << 8) | pkt[43];
        char src[64];
        snprintf(src, sizeof src, "SNTP %s", sntp_target);
        if (set_clock((time_t)(secs - 2208988800UL), src)) {
            close(sntp_sock);
            sntp_sock = -1;
            next_sync = now_ms() + 6L * 3600 * 1000;
            sync_backoff = 60000;
            return;
        }
    }
    sntp_failed();
}

/* ===================================================================== main */
int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    if (argc > 1) http_port = atoi(argv[1]);
    if (getenv("ONVIF_IFACE")) iface = getenv("ONVIF_IFACE");
    const char *cm = getenv("CCTV_SSH_CONFIRM_MS");      /* tests only (no init script sets it): it can only shorten */
    if (cm) {                                           /* the SSH turn-on window, never skip the confirmation */
        char *end;
        long v = strtol(cm, &end, 10);
        int ok = end != cm && !*end && v >= 1000 && v <= SSH_CONFIRM_MS;
        if (ok) ssh_confirm_ms = v;
        logmsg("CCTV_SSH_CONFIRM_MS=%.16s: SSH turn-on window %ld ms%s", cm, ssh_confirm_ms,
               ok ? " (test setting)" : " (ignored: 1000..120000 only)");
    }
    const char *cg = getenv("CCTV_PTZ_CAL_GAP_MS");     /* tests only (no init script sets it): it can only */
    if (cg) {                                           /* shorten the pause between calibration runs */
        char *end;
        long v = strtol(cg, &end, 10);
        int ok = end != cg && !*end && v >= 1000 && v <= CAL_GAP_MS;
        if (ok) cal_gap_ms = v;
        logmsg("CCTV_PTZ_CAL_GAP_MS=%.16s: pause between pan/tilt calibrations %ld ms%s", cg, cal_gap_ms,
               ok ? " (test setting)" : " (ignored: 1000..60000 only)");
    }
    load_identity();
    conf_load();
    char tzs[80];
    if (conf_get_str("tz", tzs, sizeof tzs)) { setenv("TZ", tzs, 1); tzset(); }
    if (!cfg_pass[0] && ssh_enabled()) {                /* SSH (a root shell) only with the login: never */
        conf_persist("ssh", "0");                        /* on without it (else anyone on the LAN could set */
        persist_sync();                                  /* a password, add a key and log in) - before the API */
        int stopped = ssh_stop_now();                    /* opens; S95ssh may have started dropbear already */
        logmsg("camera.conf has ssh=1 but no camera password - SSH turned off%s", stopped ? " (dropbear stopped)" : "");
    }

    int hs = -1;
    while (hs < 0) {                                    /* never give up: retry until we can listen */
        hs = socket(AF_INET, SOCK_STREAM, 0);
        int one = 1;
        setsockopt(hs, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
        struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons((unsigned short)http_port),
                                 .sin_addr.s_addr = htonl(INADDR_ANY) };
        if (bind(hs, (struct sockaddr *)&a, sizeof a) < 0 || listen(hs, 16) < 0) {
            logmsg("cannot listen on :%d (%s) - retrying", http_port, strerror(errno));
            close(hs);
            hs = -1;
            sleep(5);
        }
    }
    wsd_open();
    auth_init();
    ui_init();
    wdt_init();
    if (sethostname(cam_name(), strlen(cam_name())) != 0) { /* S99network sets it too */ }
    logmsg("started " FIRMWARE ": http :%d, iface %s, mac %s, name %s, login %s", http_port, iface, g_mac,
           cam_name(), cfg_pass[0] ? "required" : "off");
    cal_boot(now_ms());                                 /* pan/tilt calibration: runs from the main loop */

    ms_t next_join = 0;
    int hello_sent = 0;
    for (;;) {
        ms_t now = now_ms();
        char ip[INET_ADDRSTRLEN] = "";
        int up = iface_ip(ip, sizeof ip);
        net_mode_refresh();
        if (wsd_sock < 0 && now >= next_join) wsd_open();
        if (!wsd_joined && now >= next_join) { wsd_join(); next_join = now + 10000; }
        if (wsd_joined && up && !hello_sent) { wsd_hello(); hello_sent = 1; }
        if (!up) hello_sent = 0;
        time_sync_tick(up && !in_setup());
        if (dnsq_sock >= 0 && now > dnsq_deadline) dnsq_done(0);
        if (ptz_deadline && now > ptz_deadline) ptz_stop();   /* ContinuousMove timeout */
        cal_service(now);                                     /* one non-blocking calibration step */
        if (reboot_at && now > reboot_at) {
            reboot_at = 0;
            logmsg("reboot requested - rebooting");
            persist_sync();                             /* BusyBox reboot syncs everything itself */
            if (system("reboot") != 0) logmsg("reboot command failed");
        }
        log_follow();
        events_expire();
        pulls_service();
        setup_service(ip, up);
        mdns_service(ip, up, now);
        scan_service(now);
        net_request_service(now);
        factory_reset_service(now);
        ui_tick(now);
        ssh_confirm_service(now);
        wdt_service(now);

        long timeout = 250, lt = led_next_ms((long)now_ms());
        if (lt > 0 && lt < timeout) timeout = lt;
        /* while an SSH turn-on request waits, sample the button every 50 ms: a quick press (from
         * ~0.1 s) must not fall between two samples (gpio_min needs two, 40 ms apart) */
        if (ssh_req_until && timeout > 50) timeout = 50;
        if (cal_running) {                                    /* wake up for the next calibration step */
            ms_t ct = cal_next - now_ms();
            if (ct < timeout) timeout = ct > 0 ? (long)ct : 0;
        }
        struct pollfd p[7] = { { hs, POLLIN, 0 }, { wsd_sock, POLLIN, 0 }, { sntp_sock, POLLIN, 0 },
                               { setup_dhcp_fd, POLLIN, 0 }, { setup_dns_fd, POLLIN, 0 },
                               { mdns_fd, POLLIN, 0 }, { dnsq_sock, POLLIN, 0 } };
        if (poll(p, 7, (int)timeout) <= 0) continue;   /* negative fds are ignored by poll() */
        if (p[0].revents & POLLIN) {
            int c = accept(hs, NULL, NULL);
            if (c >= 0 && !handle_http(c)) close(c);
        }
        if (wsd_sock >= 0 && (p[1].revents & POLLIN)) wsd_handle();
        if (sntp_sock >= 0 && (p[2].revents & POLLIN)) sntp_readable();
        if (setup_dhcp_fd >= 0 && (p[3].revents & POLLIN)) dhcpd_handle(setup_dhcp_fd, (long)now_ms());
        if (setup_dns_fd >= 0 && (p[4].revents & POLLIN)) {
            struct in_addr a;
            inet_pton(AF_INET, SETUP_IP, &a);
            dnscap_handle(setup_dns_fd, a);
        }
        if (mdns_fd >= 0 && (p[5].revents & POLLIN)) {
            struct in_addr a;
            inet_pton(AF_INET, mdns_ip, &a);
            mdns_handle(mdns_fd, cam_name(), a);
        }
        if (dnsq_sock >= 0 && (p[6].revents & POLLIN)) dnsq_readable();
    }
}
