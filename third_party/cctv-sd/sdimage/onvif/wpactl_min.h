/*
 * wpactl_min - small client for wpa_supplicant's control socket (the camera has no wpa_cli).
 *
 * wpa_supplicant (ctrl_interface=/var/run/wpa_supplicant) listens on one AF_UNIX datagram
 * socket per interface, /var/run/wpa_supplicant/wlan0. The client binds a socket file of
 * its own (wpa_supplicant replies to it), sends one command per datagram and gets one reply
 * datagram back, in order, without request ids.
 *
 * Setup page use:
 *     int fd = wpactl_open("/var/run/wpa_supplicant", "wlan0", "/var/run");
 *     wpactl_request(fd, "SCAN", r, sizeof r, 1000);          // "OK\n" or "FAIL-BUSY\n"
 *     ... about 3 s later (scan events only go to ATTACHed clients) ...
 *     wpactl_request(fd, "SCAN_RESULTS", r, sizeof r, 1000);
 *     n = wpactl_parse_scan_results(r, aps, 32);
 *
 * Requests block for at most timeout_ms. A request reconnects by itself when wpa_supplicant
 * was restarted, which gives it a new socket (S99network restarts it when it switches networks).
 * Single-threaded use only: the module keeps a few static variables.
 */
#ifndef WPACTL_MIN_H
#define WPACTL_MIN_H

#include <stddef.h>

#define WPACTL_REPLY_MAX     4096   /* largest reply wpa_supplicant sends; use a buffer of this + 1 */
#define WPACTL_TIMEOUT_MS    1000   /* wait used by wpactl_status() and wpactl_signal() */
#define WPACTL_SSID_JSON_MAX 195    /* worst case of wpactl_json_escape_ssid(): 32 x "\u00XX", quotes, NUL */
#define WPACTL_MAX_OPEN      4      /* handles open at the same time */

void cctv_log(const char *fmt, ...);

struct wifi_ap {
    char ssid[33];              /* raw SSID bytes, NUL-terminated (never contains a NUL) */
    unsigned char ssid_len;     /* 1..32 */
    char bssid[18];             /* "aa:bb:cc:dd:ee:ff", lowercase */
    int freq;                   /* MHz */
    int signal_dbm;
    int security;               /* 0 open, 1 personal (WPA/WPA2/WPA3-PSK/SAE, WEP), 2 enterprise (EAP);
                                   OWE (Enhanced Open) counts as 0 but needs key_mgmt=OWE */
    int sae_only;               /* 1: WPA3-Personal only, on every BSS seen with this SSID */
};

/* AF_UNIX datagram socket bound to local_dir/wpactl-<pid>-<counter> (use an absolute path on
 * a tmpfs such as /var/run) and connected to ctrl_dir/ifname. Returns the fd (non-blocking,
 * close-on-exec), or -1 with errno: EINVAL, ENAMETOOLONG (path > 107 bytes), EMFILE (more
 * than WPACTL_MAX_OPEN handles), ENOENT/ECONNREFUSED (wpa_supplicant not running), ...
 * A handle is that one fd: request deadlines use CLOCK_MONOTONIC and poll() (no timerfd,
 * which the camera's kernel lacks). */
int  wpactl_open(const char *ctrl_dir, const char *ifname, const char *local_dir);

/* Sends cmd and waits up to timeout_ms for the reply. Unsolicited event messages
 * ("<3>CTRL-EVENT-...", "IFNAME=wlan0 <3>...") and stale datagrams queued before the request
 * are skipped. The reply is NUL-terminated in reply[n]. Returns its length, or -1 with errno:
 * ETIMEDOUT, EMSGSIZE (reply did not fit in n - 1 bytes, dropped), EBADF (fd not from
 * wpactl_open), EINVAL (empty cmd or longer than WPACTL_REPLY_MAX), ENOENT/ECONNREFUSED
 * (wpa_supplicant not running). After a timeout the fd is moved to a new socket file under
 * the same fd number, so a late reply cannot be taken as the answer to the next request. */
int  wpactl_request(int fd, const char *cmd, char *reply, size_t n, int timeout_ms);

/* Closes the handle and removes its socket file. Ignores fds not from wpactl_open. */
void wpactl_close(int fd);

/* SCAN_RESULTS text -> networks: one per SSID (strongest BSS), strongest first, at most max
 * (the strongest max). Hidden SSIDs, SSIDs containing a NUL byte and malformed lines are
 * skipped. Returns the count. */
int  wpactl_parse_scan_results(const char *text, struct wifi_ap *aps, int max);

/* STATUS: wpa_state (e.g. "COMPLETED", "SCANNING", "DISCONNECTED"; 24 bytes are enough),
 * ssid (raw bytes, 33 bytes), bssid (18 bytes) and freq (MHz). Missing or malformed fields
 * come back as "" / 0, and so does a string that does not fit its buffer. Any output pointer
 * may be NULL. Returns 0, or -1 (request failed, or no wpa_state in the reply: EPROTO). */
int  wpactl_status(int fd, char *wpa_state, size_t n1, char *ssid, size_t n2,
                   char *bssid, size_t n3, int *freq);

/* SIGNAL_POLL: RSSI (dBm) and link speed (Mbps; 0 if not given). Returns 0, or -1 (request
 * failed, or not associated: wpa_supplicant answers "FAIL", errno EPROTO). */
int  wpactl_signal(int fd, int *rssi_dbm, int *linkspeed_mbps);

/* SSID as a JSON string literal with quotes. Valid UTF-8 is kept, except U+2028/U+2029;
 * '"' and '\' get a backslash; control bytes, '<', '>', '&' (safe inside HTML) and bytes of
 * invalid UTF-8 become \u00XX (the byte read as Latin-1). Returns the length, or -1 if it
 * does not fit in n (out is then ""). WPACTL_SSID_JSON_MAX bytes always suffice. */
int  wpactl_json_escape_ssid(const struct wifi_ap *ap, char *out, size_t n);

/* The parsers behind wpactl_status() and wpactl_signal(), for a reply text fetched some
 * other way (e.g. with an asynchronous request). Same outputs; 0 ok, -1 if not found. */
int  wpactl_parse_status(const char *text, char *wpa_state, size_t n1, char *ssid, size_t n2,
                         char *bssid, size_t n3, int *freq);
int  wpactl_parse_signal(const char *text, int *rssi_dbm, int *linkspeed_mbps);

#endif
