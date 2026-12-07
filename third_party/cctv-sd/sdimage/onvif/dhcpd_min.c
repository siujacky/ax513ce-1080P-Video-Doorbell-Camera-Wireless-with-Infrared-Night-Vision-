/*
 * dhcpd_min - minimal DHCPv4 server (RFC 2131 / 2132) for the camera's setup access point.
 *
 *  - one pool of up to 32 addresses; leases in RAM, table slot i <-> pool_first + i
 *  - Ethernet clients only (htype 1, hlen 6), no relays (giaddr must be 0), no BOOTP
 *  - DISCOVER -> OFFER, REQUEST -> ACK / NAK, INFORM -> ACK, RELEASE, DECLINE
 *  - replies name us as router and DNS server and carry the captive-portal URL
 *    (option 114, RFC 8910), so phones open the setup page by themselves
 *  - replies go to 255.255.255.255:68, which a client without an address can receive;
 *    an ACK for a client that already uses its address (ciaddr set: RENEWING, REBINDING,
 *    INFORM) is unicast to that address as RFC 2131 4.1 asks
 *
 * Requests are untrusted: fixed buffers, every field bounds-checked, options walked once,
 * an option running past the datagram drops the packet, oversized datagrams are dropped
 * whole. Single instance; the caller's monotonic millisecond clock may wrap (clock_ms).
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dhcpd_min.h"

#include <arpa/inet.h>
#include <errno.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef __GNUC__
#define PRINTF_LIKE(f, a) __attribute__((format(printf, f, a)))
#else
#define PRINTF_LIKE(f, a)
#endif
void cctv_log(const char *fmt, ...) PRINTF_LIKE(1, 2);     /* check our formats */

#define DHCP_OPTS     240           /* fixed BOOTP header (236 bytes) + magic cookie */
#define DHCP_MAGIC    0x63825363u
#define REQ_MAX       1500          /* largest request accepted (one Ethernet MTU) */
#define REPLY_MIN     300           /* BOOTP minimum: some clients drop shorter replies */
#define REPLY_MAX     548           /* fits a 576-byte IP datagram, which every client accepts */
#define POOL_MAX      32
#define MAX_BATCH     256           /* datagrams per dhcpd_handle() call */
#define OFFER_HOLD_MS 60000L        /* an OFFER reserves its address this long */
#define DECLINE_MS    600000L       /* an address a client found in use is skipped 10 min */
#define STALE_MS      3600000L      /* clock readings up to 1 h behind the newest: stale */
#define LOG_EVERY_MS  6000L         /* packet-driven log lines: one per 6 s ... */
#define LOG_BURST     10            /* ... after a burst of 10 */

enum { DHCPDISCOVER = 1, DHCPOFFER, DHCPREQUEST, DHCPDECLINE, DHCPACK, DHCPNAK,
       DHCPRELEASE, DHCPINFORM };
enum { S_FREE, S_OFFERED, S_BOUND, S_DECLINED };

struct slot {
    unsigned char state, mac[6];
    uint64_t expires;               /* private clock: end of the offer hold, lease or block */
};

struct req {                        /* what we use from a request's options */
    int type;                       /* 53 */
    int has_ip, has_sid;
    uint32_t ip, sid;               /* 50 requested address, 54 server identifier */
    const unsigned char *prl;       /* 55 parameter request list (points into the packet) */
    size_t prl_len;
};

static struct {
    int fd;                         /* -1 = closed */
    struct dhcpd_cfg cfg;
    uint32_t server, mask, first;   /* host byte order */
    unsigned lease_s;
    int exhausted_logged, send_err_logged;   /* once per episode, and rate-limited (plog) */
    int clock_set;
    long last_ms;                   /* newest reading of the caller's clock */
    uint64_t now;                   /* private clock: ms since the first reading */
    uint64_t log_tat;               /* plog() schedule */
    unsigned log_dropped;
    struct slot pool[POOL_MAX];
} st = { .fd = -1 };

/* longest reply: 53, 54, six 4-byte options, domain (15), portal URL (114), end */
_Static_assert(DHCP_OPTS + 3 + 6 + 6 * 6 + 2 + sizeof st.cfg.domain - 1 +
               2 + sizeof st.cfg.captive_url - 1 + 1 <= REPLY_MAX, "reply buffer too small");

/* ------------------------------------------------------------------ helpers */
/* Time. The caller's clock is a long: 32 bits on the target, where it wraps every 49.7
 * days and readings compare correctly only while under 24.8 days apart (a lease that ended
 * longer ago would look live again). So each reading advances a private 64-bit clock by
 * its step from the newest earlier reading, and all times are kept on that clock. A reading
 * up to STALE_MS behind the newest (a cached value) is ignored; a bigger step back (on the
 * target: over 24.8 days without a call) counts as no time, so live leases then just run
 * for what they had left. */
static uint64_t clock_ms(long now_ms)
{
    long step = (long)((unsigned long)now_ms - (unsigned long)st.last_ms);  /* mod 2^bits */
    if (st.clock_set && step < 0 && step > -STALE_MS) return st.now;
    if (st.clock_set && step > 0) st.now += (unsigned long)step;
    st.clock_set = 1;
    st.last_ms = now_ms;
    return st.now;
}

static uint32_t get32(const unsigned char *b)
{
    return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static void put32(unsigned char *b, uint32_t v)
{
    b[0] = (unsigned char)(v >> 24);
    b[1] = (unsigned char)(v >> 16);
    b[2] = (unsigned char)(v >> 8);
    b[3] = (unsigned char)v;
}

static const char *ip_str(uint32_t ip, char b[16])
{
    snprintf(b, 16, "%u.%u.%u.%u", ip >> 24, (ip >> 16) & 255, (ip >> 8) & 255, ip & 255);
    return b;
}

static const char *mac_str(const unsigned char *m, char b[18])
{
    snprintf(b, 18, "%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5]);
    return b;
}

/* log lines caused by requests: bursts of LOG_BURST, then one per LOG_EVERY_MS (GCRA),
 * so a flood of requests cannot flood the log; the next line counts what was dropped */
static void plog(uint64_t now, const char *fmt, ...) PRINTF_LIKE(2, 3);
static void plog(uint64_t now, const char *fmt, ...)
{
    char msg[160];
    va_list ap;
    if (st.log_tat < now) st.log_tat = now;           /* idle: a full burst again */
    if (st.log_tat - now > (LOG_BURST - 1) * LOG_EVERY_MS) {
        st.log_dropped++;
        return;
    }
    st.log_tat += LOG_EVERY_MS;
    va_start(ap, fmt);
    vsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    if (st.log_dropped) cctv_log("dhcpd: %s (%u lines dropped)", msg, st.log_dropped);
    else cctv_log("dhcpd: %s", msg);
    st.log_dropped = 0;
}

/* a host address of our subnet other than ours (not the network or broadcast address) */
static int host_ok(uint32_t ip)
{
    uint32_t host = ip & ~st.mask;
    return (ip & st.mask) == (st.server & st.mask) && host != 0 && host != ~st.mask &&
           ip != st.server;
}

/* --------------------------------------------------------------- lease table */
static uint32_t slot_ip(const struct slot *s) { return st.first + (uint32_t)(s - st.pool); }
static void slot_clear(struct slot *s) { memset(s, 0, sizeof *s); }

static struct slot *pool_slot(uint32_t ip)            /* NULL outside the pool */
{
    uint32_t i = ip - st.first;                       /* below the pool: wraps to huge */
    return i < (uint32_t)st.cfg.pool_size ? &st.pool[i] : NULL;
}

static struct slot *find_mac(const unsigned char *mac)  /* this client's offer or lease */
{
    for (int i = 0; i < st.cfg.pool_size; i++) {
        struct slot *s = &st.pool[i];
        if ((s->state == S_OFFERED || s->state == S_BOUND) && !memcmp(s->mac, mac, 6))
            return s;
    }
    return NULL;
}

static int slot_free(const struct slot *s, uint64_t now)
{
    return s->state == S_FREE || (s->state == S_DECLINED && now >= s->expires);
}

/* address for a DISCOVER: the client's own, else the requested one if free, else the
 * first free one, else the offer/lease that expired longest ago; NULL = pool exhausted */
static struct slot *pick_slot(const unsigned char *mac, const struct req *r, uint64_t now)
{
    struct slot *s = find_mac(mac), *old = NULL;
    if (s) return s;
    s = r->has_ip ? pool_slot(r->ip) : NULL;
    if (s && slot_free(s, now)) return s;
    for (int i = 0; i < st.cfg.pool_size; i++)
        if (slot_free(&st.pool[i], now)) return &st.pool[i];
    for (int i = 0; i < st.cfg.pool_size; i++) {
        s = &st.pool[i];
        if (s->state != S_DECLINED && now >= s->expires && (!old || s->expires < old->expires))
            old = s;
    }
    return old;
}

/* ------------------------------------------------------------------ parsing */
/* walk the options field once; 0 = malformed or no message type. Repeated options:
 * the first one counts. sname/file are never parsed, so overload (52) is ignored. */
static int parse_options(const unsigned char *p, size_t n, struct req *r)
{
    memset(r, 0, sizeof *r);
    size_t i = DHCP_OPTS;
    while (i < n) {                                   /* each step consumes >= 1 byte */
        unsigned code = p[i++];
        if (code == 0) continue;                      /* pad */
        if (code == 255) break;                       /* end */
        if (i >= n) return 0;                         /* no length byte */
        size_t len = p[i++];
        if (len > n - i) return 0;                    /* option runs past the datagram */
        const unsigned char *v = p + i;
        i += len;
        if (code == 53 && !r->type) {
            if (len != 1 || v[0] == 0) return 0;
            r->type = v[0];
        } else if ((code == 50 && !r->has_ip) || (code == 54 && !r->has_sid)) {
            if (len != 4) return 0;
            if (code == 50) { r->ip = get32(v); r->has_ip = 1; }
            else { r->sid = get32(v); r->has_sid = 1; }
        } else if (code == 55 && !r->prl) {
            r->prl = v;
            r->prl_len = len;
        }
    }
    return r->type != 0;
}

/* ------------------------------------------------------------------ replies */
/* options after 53/54 in default order: lease times (not for INFORM), mask, router,
 * DNS, then domain and portal URL when configured */
static const unsigned char core_opts[] = { 51, 58, 59, 1, 3, 6, 15, 114 };

static int opt_wanted(unsigned code, int lease)
{
    switch (code) {
    case 51: case 58: case 59: return lease;
    case 1: case 3: case 6:    return 1;
    case 15:                   return st.cfg.domain[0] != 0;
    case 114:                  return st.cfg.captive_url[0] != 0;
    }
    return 0;
}

static size_t put_opt(unsigned char *o, size_t i, unsigned code)
{
    const char *s = NULL;
    uint32_t v = 0;
    switch (code) {
    case 51:  v = st.lease_s; break;
    case 58:  v = st.lease_s / 2; break;              /* T1: renew */
    case 59:  v = st.lease_s * 7 / 8; break;          /* T2: rebind */
    case 1:   v = st.mask; break;
    case 3:
    case 6:   v = st.server; break;                   /* router and DNS: ourselves */
    case 15:  s = st.cfg.domain; break;
    case 114: s = st.cfg.captive_url; break;
    }
    o[i] = (unsigned char)code;
    if (s) {                                          /* DHCP strings carry no NUL */
        size_t len = strlen(s);                       /* < 128: see the static assert */
        o[i + 1] = (unsigned char)len;
        memcpy(o + i + 2, s, len);
        return i + 2 + len;
    }
    o[i + 1] = 4;
    put32(o + i + 2, v);
    return i + 6;
}

/* append option c unless it is not ours to send or already there; the subnet mask
 * always goes before the router (RFC 2132 3.3) */
static size_t add_opt(unsigned char *o, size_t i, unsigned c, int lease,
                      unsigned char *done, size_t *ndone)
{
    const unsigned pair[2] = { 1, c };
    for (int k = c == 3 ? 0 : 1; k < 2; k++)
        if (opt_wanted(pair[k], lease) && !memchr(done, (int)pair[k], *ndone)) {
            done[(*ndone)++] = (unsigned char)pair[k];
            i = put_opt(o, i, pair[k]);
        }
    return i;
}

/* o: REPLY_MAX bytes. Returns the reply length. */
static size_t build_reply(unsigned char *o, const unsigned char *in, int type,
                          uint32_t ciaddr, uint32_t yiaddr, int lease, const struct req *r)
{
    unsigned char done[sizeof core_opts] = { 0 };
    size_t ndone = 0, i = DHCP_OPTS;
    memset(o, 0, REPLY_MAX);
    o[0] = 2;                                         /* BOOTREPLY */
    o[1] = 1;                                         /* Ethernet */
    o[2] = 6;
    memcpy(o + 4, in + 4, 4);                         /* xid */
    memcpy(o + 10, in + 10, 2);                       /* flags (broadcast bit) */
    put32(o + 12, ciaddr);
    put32(o + 16, yiaddr);
    memcpy(o + 28, in + 28, 16);                      /* chaddr */
    put32(o + 236, DHCP_MAGIC);
    o[i++] = 53; o[i++] = 1; o[i++] = (unsigned char)type;
    o[i++] = 54; o[i++] = 4; put32(o + i, st.server); i += 4;
    /* the client's option 55 order first (only what we offer), then the rest of the set;
     * a NAK carries nothing else */
    for (size_t j = 0; type != DHCPNAK && j < r->prl_len + sizeof core_opts; j++)
        i = add_opt(o, i, j < r->prl_len ? r->prl[j] : core_opts[j - r->prl_len], lease,
                    done, &ndone);
    o[i++] = 255;
    return i < REPLY_MIN ? REPLY_MIN : i;
}

/* one request -> reply length (0 = stay silent). *ucast: client address (host order)
 * when the reply should be unicast, 0 = broadcast. */
static size_t handle_packet(const unsigned char *p, size_t n, uint64_t now,
                            unsigned char *out, uint32_t *ucast)
{
    static const unsigned char no_mac[6];
    struct req r;
    char a[16], m[18];
    *ucast = 0;
    if (n < DHCP_OPTS || p[0] != 1 || p[1] != 1 || p[2] != 6 ||   /* BOOTREQUEST, Ethernet */
        get32(p + 236) != DHCP_MAGIC || get32(p + 24) != 0)       /* giaddr set: relayed */
        return 0;
    const unsigned char *mac = p + 28;
    if ((mac[0] & 1) || !memcmp(mac, no_mac, 6) || !parse_options(p, n, &r))
        return 0;
    uint32_t ciaddr = get32(p + 12);
    int foreign = r.has_sid && r.sid != st.server;              /* meant for another server */
    struct slot *s = find_mac(mac);

    switch (r.type) {
    case DHCPDISCOVER:
        if (!(s = pick_slot(mac, &r, now))) {
            if (!st.exhausted_logged)
                plog(now, "address pool exhausted, ignoring %s", mac_str(mac, m));
            st.exhausted_logged = 1;
            return 0;
        }
        st.exhausted_logged = 0;
        if (s->state != S_BOUND || now >= s->expires) {         /* live lease: as is */
            s->state = S_OFFERED;
            memcpy(s->mac, mac, 6);
            s->expires = now + OFFER_HOLD_MS;
        }
        return build_reply(out, p, DHCPOFFER, 0, slot_ip(s), 1, &r);

    case DHCPREQUEST: {
        if (foreign) {                                /* the client took another offer */
            if (s && s->state == S_OFFERED) slot_clear(s);
            return 0;
        }
        uint32_t want = r.has_ip ? r.ip : ciaddr;     /* SELECTING / INIT-REBOOT : RENEWING */
        if (!s || want != slot_ip(s))                 /* not ours to give: make it restart */
            return build_reply(out, p, DHCPNAK, 0, 0, 0, &r);
        if (s->state != S_BOUND)
            plog(now, "%s leased to %s", ip_str(want, a), mac_str(mac, m));
        s->state = S_BOUND;
        s->expires = now + (uint64_t)st.lease_s * 1000;
        if (ciaddr == want) *ucast = ciaddr;          /* the client already uses it */
        return build_reply(out, p, DHCPACK, ciaddr, want, 1, &r);
    }

    case DHCPDECLINE:                                 /* the client found it in use (ARP) */
        s = r.has_ip ? pool_slot(r.ip) : NULL;
        if (foreign || !s || (s->state != S_OFFERED && s->state != S_BOUND) ||
            memcmp(s->mac, mac, 6))
            return 0;
        plog(now, "%s declined by %s (in use?), skipped for 10 min",
             ip_str(r.ip, a), mac_str(mac, m));
        slot_clear(s);
        s->state = S_DECLINED;
        s->expires = now + DECLINE_MS;
        return 0;

    case DHCPRELEASE:
        if (foreign || !s || slot_ip(s) != ciaddr) return 0;
        plog(now, "%s released by %s", ip_str(ciaddr, a), mac_str(mac, m));
        slot_clear(s);
        return 0;

    case DHCPINFORM:                                  /* configured by hand: options only */
        if (host_ok(ciaddr)) *ucast = ciaddr;
        return build_reply(out, p, DHCPACK, ciaddr, 0, 0, &r);
    }
    return 0;                                         /* server-side or unknown types */
}

/* where a reply goes: tests -> the sender; else the client's own address or broadcast */
static struct sockaddr_in reply_to(const struct sockaddr_in *from, uint32_t ucast)
{
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(st.cfg.client_port),
                              .sin_addr.s_addr = htonl(ucast ? ucast : INADDR_BROADCAST) };
    return st.cfg.test_mode ? *from : to;
}

/* ------------------------------------------------------------------- config */
static int setup_cfg(const struct dhcpd_cfg *cfg)
{
    memset(&st, 0, sizeof st);
    st.fd = -1;
    if (!cfg) return 0;
    st.cfg = *cfg;
    st.cfg.ifname[sizeof st.cfg.ifname - 1] = 0;      /* strings may come unterminated */
    st.cfg.captive_url[sizeof st.cfg.captive_url - 1] = 0;
    st.cfg.domain[sizeof st.cfg.domain - 1] = 0;
    st.server = ntohl(cfg->server_ip.s_addr);
    st.mask = ntohl(cfg->netmask.s_addr);
    st.first = ntohl(cfg->pool_first.s_addr);
    st.lease_s = cfg->lease_secs ? cfg->lease_secs : 3600;
    if (st.lease_s < 60) st.lease_s = 60;
    if (st.lease_s > 7 * 86400) st.lease_s = 7 * 86400;  /* lease in ms fits a 32-bit long */
    uint32_t host = ~st.mask, last = st.first + (uint32_t)cfg->pool_size - 1;
    int ok = cfg->pool_size >= 1 && cfg->pool_size <= POOL_MAX &&
             (host & (host + 1)) == 0 && host >= 3 && host != ~0u &&  /* contiguous, /1../30 */
             (st.server & host) != 0 && (st.server & host) != host &&
             host_ok(st.first) && host_ok(last) && last >= st.first &&
             (st.server < st.first || st.server > last) &&
             (cfg->test_mode || (st.cfg.ifname[0] && cfg->client_port));
    if (!ok) {
        cctv_log("dhcpd: invalid configuration (pool, netmask, interface or port)");
        memset(&st, 0, sizeof st);
        st.fd = -1;
    }
    return ok;
}

/* ------------------------------------------------------------------- public */
int dhcpd_open(const struct dhcpd_cfg *cfg)
{
    char a[16], b[16];
    if (st.fd >= 0) {
        cctv_log("dhcpd: already running");
        return -1;
    }
    if (!setup_cfg(cfg)) return -1;
    int one = 1, fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    /* INADDR_ANY: clients without an address send from 0.0.0.0 to 255.255.255.255;
     * SO_BINDTODEVICE keeps us off every other interface (never serve the home LAN) */
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_port = htons(st.cfg.server_port),
                              .sin_addr.s_addr = htonl(st.cfg.test_mode ? INADDR_LOOPBACK
                                                                        : INADDR_ANY) };
    if (fd < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &one, sizeof one) < 0 ||
        (!st.cfg.test_mode && setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, st.cfg.ifname,
                                         (socklen_t)strlen(st.cfg.ifname) + 1) < 0) ||
        bind(fd, (struct sockaddr *)&sa, sizeof sa) < 0) {
        cctv_log("dhcpd: cannot listen on %s port %u: %s",
                 st.cfg.test_mode ? "127.0.0.1" : st.cfg.ifname,
                 (unsigned)st.cfg.server_port, strerror(errno));
        if (fd >= 0) close(fd);
        memset(&st, 0, sizeof st);
        st.fd = -1;
        return -1;
    }
    st.fd = fd;
    cctv_log("dhcpd: serving %s-%s on %s, lease %u s", ip_str(st.first, a),
             ip_str(st.first + (uint32_t)st.cfg.pool_size - 1, b),
             st.cfg.test_mode ? "127.0.0.1 (test mode)" : st.cfg.ifname, st.lease_s);
    return fd;
}

void dhcpd_handle(int fd, long now_ms)
{
    unsigned char in[REQ_MAX], out[REPLY_MAX];
    if (fd < 0 || fd != st.fd) return;
    uint64_t now = clock_ms(now_ms);
    for (int k = 0; k < MAX_BATCH; k++) {
        struct sockaddr_in from, to;
        socklen_t fl = sizeof from;
        uint32_t ucast = 0;
        /* MSG_TRUNC: Linux returns the real size, so oversized datagrams are dropped */
        ssize_t n = recvfrom(fd, in, sizeof in, MSG_TRUNC, (struct sockaddr *)&from, &fl);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;                                   /* EAGAIN: drained */
        }
        size_t len = (size_t)n <= sizeof in ? handle_packet(in, (size_t)n, now, out, &ucast) : 0;
        if (!len) continue;
        to = reply_to(&from, ucast);
        if (sendto(fd, out, len, 0, (struct sockaddr *)&to, sizeof to) >= 0) {
            st.send_err_logged = 0;
        } else if (!st.send_err_logged) {             /* once per episode */
            st.send_err_logged = 1;
            plog(now, "sending a reply failed: %s", strerror(errno));
        }
    }
}

void dhcpd_close(int fd)
{
    if (fd < 0 || fd != st.fd) return;
    close(fd);
    memset(&st, 0, sizeof st);
    st.fd = -1;
    cctv_log("dhcpd: stopped");
}

int dhcpd_leases_json(char *out, size_t n, long now_ms)
{
    char ip[16], mac[18], e[96];
    size_t len = 1;
    if (!out || n < 3) {
        if (out && n) out[0] = 0;
        return -1;
    }
    uint64_t now = clock_ms(now_ms);
    out[0] = '[';
    for (int i = 0; i < st.cfg.pool_size; i++) {
        const struct slot *s = &st.pool[i];
        if (s->state != S_BOUND || now >= s->expires) continue;
        long left = (long)(s->expires - now);         /* at most 7 days: fits a long */
        int w = snprintf(e, sizeof e, "%s{\"mac\":\"%s\",\"ip\":\"%s\",\"expires_s\":%ld}",
                         len > 1 ? "," : "", mac_str(s->mac, mac), ip_str(slot_ip(s), ip),
                         left / 1000);
        if (w < 0 || (size_t)w >= sizeof e || (size_t)w >= n - len - 1) break;  /* "]" + NUL */
        memcpy(out + len, e, (size_t)w);
        len += (size_t)w;
    }
    out[len++] = ']';
    out[len] = 0;
    return (int)len;
}
