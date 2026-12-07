/*
 * dhcpd_min - minimal DHCPv4 server for the camera's own setup access point
 * (e.g. 192.168.4.1/24 on wlan0). One instance, leases in RAM, no relays, no BOOTP.
 * Replies go to 255.255.255.255:client_port, except an ACK for a client that already
 * holds its address (renewing, INFORM), which is unicast to it (RFC 2131 4.1).
 *
 * Integration (onvifd poll loop):
 *     int fd = dhcpd_open(&cfg);                    // -1 on error (already logged)
 *     struct pollfd p = { fd, POLLIN, 0 };          // poll() ignores fd < 0
 *     ... if (p.revents & POLLIN) dhcpd_handle(fd, now_ms());
 *     dhcpd_leases_json(buf, sizeof buf, now_ms()); // for the REST API / setup page
 *     dhcpd_close(fd);                              // leaving setup mode
 */
#ifndef DHCPD_MIN_H
#define DHCPD_MIN_H

#include <netinet/in.h>
#include <stddef.h>

struct dhcpd_cfg {
    char ifname[16];            /* "wlan0" - SO_BINDTODEVICE unless test_mode (required then) */
    struct in_addr server_ip;   /* 192.168.4.1 (router + DNS + server identifier) */
    struct in_addr netmask;     /* 255.255.255.0 (contiguous, /30 or wider) */
    struct in_addr pool_first;  /* 192.168.4.2 (pool must be inside the subnet, without server_ip) */
    int  pool_size;             /* 1..32 */
    unsigned lease_secs;        /* e.g. 3600; 0 = 3600, clamped to 60 s .. 7 days */
    char captive_url[128];      /* RFC 8910 option 114, e.g. "http://192.168.4.1/setup"; "" = omit */
    char domain[32];            /* option 15, "" = omit */
    unsigned short server_port; /* 67 (tests use a high port; 0 = any free port) */
    unsigned short client_port; /* 68 */
    int test_mode;              /* 1 = bind 127.0.0.1, no SO_BINDTODEVICE, reply unicast to the sender */
};

void cctv_log(const char *fmt, ...);    /* implemented by onvifd */

/* non-blocking UDP socket (SO_REUSEADDR, SO_BROADCAST, close-on-exec) bound to
 * server_port, lease table reset; returns the fd, or -1 (bad config, already open,
 * socket error) */
int  dhcpd_open(const struct dhcpd_cfg *cfg);

/* drain the queued requests and answer them (at most 256 per call: poll() is
 * level-triggered, so anything left is reported again).
 * now_ms (here and below): the caller's monotonic ms clock. It may wrap; a reading up to
 * an hour behind the newest one seen (a cached value) is ignored. */
void dhcpd_handle(int fd, long now_ms);

/* close the socket and forget all leases */
void dhcpd_close(int fd);

/* bound, unexpired leases as
 *   [{"mac":"aa:bb:cc:dd:ee:ff","ip":"192.168.4.2","expires_s":3500}]
 * Always valid JSON: entries that do not fit in n are left out. Returns the length
 * (excluding the NUL), or -1 if n < 3. */
int  dhcpd_leases_json(char *out, size_t n, long now_ms);

#endif
