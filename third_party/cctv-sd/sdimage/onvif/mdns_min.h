/*
 * mdns_min - minimal mDNS responder (RFC 6762): answers "<hostname>.local" with the
 * camera's IPv4 address. One socket per interface, driven by the caller's poll() loop:
 *
 *   int fd = mdns_open("wlan0", ip, 5353, 0);   once the interface has its address
 *   mdns_announce(fd, "cctv-1a2b", ip);         twice, 1 s apart: after start, after an IP change
 *   if (revents & POLLIN) mdns_handle(fd, "cctv-1a2b", ip);
 *   mdns_close(fd);                             and re-open when the interface is re-created
 *                                               (driver reload, AP <-> station switch)
 */
#ifndef MDNS_MIN_H
#define MDNS_MIN_H

#include <netinet/in.h>

void cctv_log(const char *fmt, ...) __attribute__((format(printf, 1, 2)));   /* from onvifd */

/* Non-blocking UDP socket on port (0 = 5353) joined to 224.0.0.251 on ifname (if_ip when
 * ifname is NULL/""). test_mode: bound to 127.0.0.1:port, no multicast; answers meant for
 * the group go to 127.0.0.1:port+1 instead. Returns the fd to poll() for POLLIN, or -1 if
 * the socket cannot be created, bound or joined to the group (other options are best
 * effort: a failing IP_MULTICAST_IF, e.g. under qemu-user, is logged, not fatal). */
int  mdns_open(const char *ifname, struct in_addr if_ip, unsigned short port, int test_mode);

/* Answers queued queries for <hostname>.local (hostname without ".local") with ip.
 * Reads until the socket is empty, at most 256 datagrams per call; never blocks. */
void mdns_handle(int fd, const char *hostname, struct in_addr ip);

/* Unsolicited multicast response carrying the A record (RFC 6762 8.3). */
void mdns_announce(int fd, const char *hostname, struct in_addr ip);

void mdns_close(int fd);

#endif
