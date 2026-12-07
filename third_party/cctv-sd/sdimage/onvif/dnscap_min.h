/*
 * dnscap_min - captive-portal DNS responder, used ONLY in setup mode.
 *
 * While the camera is its own access point (192.168.4.1/24, our DHCP hands out
 * 192.168.4.1 as DNS server) every A/ANY query is answered with the camera's address,
 * so a phone's connectivity check (captive.apple.com, connectivitycheck.gstatic.com,
 * ...) reaches our web server and the setup page pops up. AAAA, HTTPS, SVCB and every
 * other type get NOERROR with no answer (NODATA), so clients fall back to IPv4.
 *
 * UDP only, no state besides the socket, no allocation; replies are at most 287 bytes.
 * Integration (onvifd poll loop):
 *     int fd = dnscap_open(ap_ip, 53);            -1 = failed (already logged)
 *     poll fd for POLLIN -> dnscap_handle(fd, ap_ip);
 *     leaving setup mode  -> dnscap_close(fd);
 */
#ifndef DNSCAP_MIN_H
#define DNSCAP_MIN_H

#include <netinet/in.h>

void cctv_log(const char *fmt, ...);               /* implemented by onvifd */

/* Non-blocking UDP socket bound to bind_ip:port (port in host order; 53 needs root).
 * IP_FREEBIND is set, so it may be opened before the AP address is configured.
 * Returns the fd to poll for POLLIN, or -1. */
int  dnscap_open(struct in_addr bind_ip, unsigned short port);

/* Answer the queued queries: every A/ANY answer is answer_ip (TTL 10 s). Reads at most
 * 256 datagrams per call so a flood cannot stall the caller; poll() reports any rest. */
void dnscap_handle(int fd, struct in_addr answer_ip);

void dnscap_close(int fd);                         /* ignores fd < 0 */

#endif
