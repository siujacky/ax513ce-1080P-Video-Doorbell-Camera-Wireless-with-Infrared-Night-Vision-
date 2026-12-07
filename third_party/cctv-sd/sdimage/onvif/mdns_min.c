/*
 * mdns_min - minimal mDNS responder (RFC 6762) for the cctv-sd camera: answers
 * "<hostname>.local" with the camera's IPv4 address, on the home network and on the
 * setup access point. No heap, no timers, no per-socket state.
 *
 *  - standard queries only (QR=0, opcode 0, rcode 0). Every question is parsed; names may
 *    use compression pointers (backwards only, not into the header, at most 16 jumps,
 *    expanded name <= 255 bytes). A malformed datagram is ignored as a whole.
 *  - a question for <hostname>.local (ASCII case-insensitive), type A or ANY, class IN
 *    (QU bit aside) is answered with one A record, TTL 120, cache-flush bit:
 *      source port != 5353        "legacy unicast" (6.7): plain DNS reply to the sender,
 *                                 same ID, question echoed, TTL 10, no cache-flush bit
 *      all such questions are QU  unicast to the sender's port 5353, ID echoed (5.4, 18.1)
 *      otherwise                  multicast to 224.0.0.251:5353, ID 0, no questions (6)
 *  - known-answer suppression (7.1): silent when the query already lists our A record
 *    with at least half our TTL
 *  - one multicast answer per mdns_handle() call at most: a burst of queries gets a single
 *    answer, which every querier sees
 *  - mdns_open() fails only when the socket cannot be created, bound or joined to the group.
 *    SO_BINDTODEVICE and IP_MULTICAST_IF are best effort (logged): each one alone keeps
 *    group answers on the interface, and unicast answers need neither
 *
 * Not implemented (minimal by design):
 *  - probing and conflict resolution (8.1, 9): the name must be unique on the network
 *  - IPv6: AAAA and other types for our name get no answer and no NSEC (6.1); a client
 *    that also asks for AAAA gives up on it after its own timeout
 *  - the 1 s multicast rate limit (6) and the QU "multicast if not sent recently" rule
 *    (5.4) need timers; the per-call limit above stands in
 *  - TC bit / multi-packet known-answer lists (7.2): answers go out at once
 *  - direct unicast queries from port 5353 (5.5) get the multicast answer, and unicast
 *    replies go to any source (no on-link check, 11): keep 5353 off the internet
 *  - goodbye packets (TTL 0) when closing
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mdns_min.h"

#include <errno.h>
#include <net/if.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifndef IP_MULTICAST_ALL
#define IP_MULTICAST_ALL 49                     /* Linux >= 2.6.31 */
#endif

#define MDNS_PORT   5353
#define MDNS_GROUP  0xE00000FBu                 /* 224.0.0.251 */
#define TTL_MDNS    120                         /* seconds, our A record */
#define TTL_LEGACY  10                          /* 6.7: at most 10 s towards legacy resolvers */
#define NAME_LEN    255                         /* wire name: length bytes, labels, root byte */
#define MAX_JUMPS   16
#define PKT_MAX     1500                        /* bigger datagrams cannot be queries for us */
#define REPLY_MAX   (12 + NAME_LEN + 4 + 2 + 14)
#define BATCH       256                         /* datagrams per mdns_handle() call */

/* ================================================================ wire helpers */
static unsigned get16(const unsigned char *p) {
    return (unsigned)p[0] << 8 | p[1];
}

static uint32_t get32(const unsigned char *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put16(unsigned char *p, unsigned v) {
    p[0] = (unsigned char)(v >> 8);
    p[1] = (unsigned char)v;
}

static unsigned char lower(unsigned char c) {
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 32) : c;
}

/* names in wire form; length bytes are < 64, never letters, so a byte-wise
   ASCII-case-insensitive compare is a label-wise one (RFC 6762 16) */
static int same_name(const unsigned char *a, size_t alen, const unsigned char *b, size_t blen) {
    if (alen != blen) return 0;
    for (size_t i = 0; i < alen; i++)
        if (lower(a[i]) != lower(b[i])) return 0;
    return 1;
}

/* "<host>.local" in wire form ("x.local" is taken as "x"). Returns its length, or 0 if
   host is unusable: NULL, empty, an empty or > 63-byte label, more than 255 bytes. */
static size_t make_name(const char *host, unsigned char *out) {
    if (!host) return 0;
    size_t hl = strnlen(host, NAME_LEN + 1), n = 0, start = 0;
    if (hl > 6 && same_name((const unsigned char *)host + hl - 6, 6, (const unsigned char *)".local", 6))
        hl -= 6;
    if (!hl || hl + 8 > NAME_LEN) return 0;         /* + first length byte, "\5local", root */
    for (size_t i = 0; i <= hl; i++) {
        if (i < hl && host[i] != '.') continue;
        size_t l = i - start;
        if (!l || l > 63) return 0;
        out[n++] = (unsigned char)l;
        memcpy(out + n, host + start, l);
        n += l;
        start = i + 1;
    }
    memcpy(out + n, "\5local", 7);                  /* 7 bytes: includes the root */
    return n + 7;
}

/* Expands the name at *off into out (wire form, NAME_LEN bytes) and moves *off past it.
   A pointer (top bits 11) holds a 14-bit offset; it must point backwards and past the
   header, so every jump goes to an earlier byte; with the 16-jump and 255-byte limits
   this always terminates. Returns the expanded length (>= 1), or 0 if malformed. */
static size_t read_name(const unsigned char *pkt, size_t len, size_t *off, unsigned char *out) {
    size_t pos = *off, n = 0, next = 0;
    int jumps = 0;
    for (;;) {
        if (pos >= len) return 0;
        unsigned c = pkt[pos];
        if ((c & 0xC0) == 0xC0) {
            if (pos + 1 >= len) return 0;
            size_t to = ((size_t)(c & 0x3F) << 8) | pkt[pos + 1];
            if (to < 12 || to >= pos || ++jumps > MAX_JUMPS) return 0;
            if (!next) next = pos + 2;              /* the name ends at the first pointer */
            pos = to;
            continue;
        }
        if (c & 0xC0) return 0;                     /* 01/10: extended / reserved label types */
        if (n + 1 + c > NAME_LEN || pos + 1 + c > len) return 0;
        memcpy(out + n, pkt + pos, 1 + c);
        n += 1 + c;
        if (!c) {
            *off = next ? next : pos + 1;
            return n;
        }
        pos += 1 + c;
    }
}

static void put_header(unsigned char *p, unsigned id, unsigned flags, unsigned qdcount) {
    put16(p, id);
    put16(p + 2, flags);
    put16(p + 4, qdcount);
    put16(p + 6, 1);                                /* one answer, nothing else */
    put16(p + 8, 0);
    put16(p + 10, 0);
}

/* our A record after its name. Legacy replies: TTL 10 and no cache-flush bit (6.7, 10.2);
   everything sent to port 5353 carries the cache-flush bit - the name is ours alone. */
static size_t put_a(unsigned char *p, struct in_addr ip, int legacy) {
    put16(p, 1);                                    /* type A */
    put16(p + 2, legacy ? 0x0001 : 0x8001);         /* class IN (+ cache-flush) */
    put16(p + 4, 0);                                /* TTL: 32 bits, < 65536 here */
    put16(p + 6, legacy ? TTL_LEGACY : TTL_MDNS);
    put16(p + 8, 4);
    memcpy(p + 10, &ip.s_addr, 4);
    return 14;
}

/* The reply to one datagram, built in out (REPLY_MAX bytes). Returns its length, 0 for
   none; *group tells whether it goes to the multicast group or back to the sender. */
static size_t answer(const unsigned char *pkt, size_t len, int legacy, const unsigned char *name,
                     size_t nlen, struct in_addr ip, unsigned char *out, int *group) {
    unsigned char nm[NAME_LEN], q[NAME_LEN];
    size_t off = 12, qlen = 0, l, n = 12;
    unsigned qtype = 0, qclass = 0, flags, i;
    int all_qu = 1;

    if (len < 12) return 0;
    flags = get16(pkt + 2);
    if (flags & 0xF80F) return 0;                   /* QR (a response), opcode or rcode set */
    for (i = get16(pkt + 4); i > 0; i--) {          /* questions: name, type, class */
        if (!(l = read_name(pkt, len, &off, nm)) || len - off < 4) return 0;
        unsigned t = get16(pkt + off), c = get16(pkt + off + 2);
        off += 4;
        if ((t == 1 || t == 255) && (c & 0x7FFF) == 1 && same_name(nm, l, name, nlen)) {
            if (!qlen) { memcpy(q, nm, l); qlen = l; qtype = t; qclass = c; }
            if (!(c & 0x8000)) all_qu = 0;          /* top class bit = QU: unicast wanted */
        }
    }
    if (!qlen) return 0;
    for (i = get16(pkt + 6); i > 0; i--) {          /* known answers: name, type, class, ttl, rdata */
        if (!(l = read_name(pkt, len, &off, nm)) || len - off < 10) return 0;
        unsigned t = get16(pkt + off), c = get16(pkt + off + 2), rdlen = get16(pkt + off + 8);
        uint32_t ttl = get32(pkt + off + 4);
        off += 10;
        if (rdlen > len - off) return 0;
        if (t == 1 && (c & 0x7FFF) == 1 && rdlen == 4 && !memcmp(pkt + off, &ip.s_addr, 4) &&
            ttl >= TTL_MDNS / 2 && ttl < 0x80000000u && same_name(nm, l, name, nlen))
            return 0;                               /* the querier already has it (TTL >= 2^31 means 0) */
        off += rdlen;
    }
    *group = !legacy && !all_qu;
    /* QR + AA (18.4); a legacy reply also copies RD, as plain DNS does */
    put_header(out, *group ? 0 : get16(pkt), 0x8400 | (legacy ? (flags & 0x0100) : 0), legacy ? 1 : 0);
    if (legacy) {                                   /* echo the question as received (case too) */
        memcpy(out + n, q, qlen);
        n += qlen;
        put16(out + n, qtype);
        put16(out + n + 2, qclass);
        put16(out + n + 4, 0xC000 | 12);            /* answer name: pointer to the question */
        n += 6;
    } else {
        memcpy(out + n, name, nlen);
        n += nlen;
    }
    return n + put_a(out + n, ip, legacy);
}

/* to 224.0.0.251:5353 - or, from a test-mode socket (bound to 127.0.0.1), to
   127.0.0.1:<its port + 1>; recognising that from the socket keeps the module stateless */
static void send_group(int fd, const unsigned char *p, size_t n) {
    struct sockaddr_in to = { .sin_family = AF_INET, .sin_port = htons(MDNS_PORT),
                              .sin_addr.s_addr = htonl(MDNS_GROUP) }, me;
    socklen_t ml = sizeof me;
    if (getsockname(fd, (struct sockaddr *)&me, &ml) == 0 && ml == sizeof me &&
        me.sin_family == AF_INET && me.sin_addr.s_addr == htonl(INADDR_LOOPBACK)) {
        to.sin_addr = me.sin_addr;
        to.sin_port = htons((unsigned short)(ntohs(me.sin_port) + 1));
    }
    sendto(fd, p, n, 0, (struct sockaddr *)&to, sizeof to);
}

/* ================================================================== public API */
int mdns_open(const char *ifname, struct in_addr if_ip, unsigned short port, int test_mode) {
    int one = 1, zero = 0, ttl = 255, bound = 0;
    const char *what = "socket";
    unsigned ifindex = 0;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port ? port : MDNS_PORT),
                             .sin_addr.s_addr = htonl(test_mode ? INADDR_LOOPBACK : INADDR_ANY) };

    if (!ifname) ifname = "";
    if (!test_mode && *ifname && !(ifindex = if_nametoindex(ifname))) {
        cctv_log("mdns: no interface %s", ifname);
        return -1;
    }
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) goto fail;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
    setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
    setsockopt(fd, IPPROTO_IP, IP_TTL, &ttl, sizeof ttl);  /* RFC 6762 11: unicast replies, TTL 255 */
    if (!test_mode) {
        /* only this interface's packets (an AP and a station interface each get their own
           socket and answer with their own address); best effort, needs Linux >= 5.7 or root */
        if (ifindex) {
            bound = setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, ifname, (socklen_t)strlen(ifname) + 1) == 0;
            if (!bound) cctv_log("mdns: SO_BINDTODEVICE %s: %s", ifname, strerror(errno));
        }
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_ALL, &zero, sizeof zero);  /* only groups joined here */
    }
    what = "bind";
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) goto fail;
    if (!test_mode) {
        /* by interface index when known, so the membership and the multicast source
           address follow the interface through address changes */
        struct ip_mreqn m = { .imr_multiaddr.s_addr = htonl(MDNS_GROUP), .imr_address = if_ip,
                              .imr_ifindex = (int)ifindex };
        what = "join 224.0.0.251";
        if (setsockopt(fd, IPPROTO_IP, IP_ADD_MEMBERSHIP, &m, sizeof m) < 0) goto fail;
        if (ifindex) m.imr_address.s_addr = 0;
        /* not fatal: receiving needs only the membership above, legacy and QU answers are
           unicast, and a device-bound socket sends to 224.0.0.x out of its device whatever
           IP_MULTICAST_IF says (it only counts without SO_BINDTODEVICE; unset, the routing
           table decides). qemu-user, for one, does not implement it (ENOPROTOOPT). */
        if (setsockopt(fd, IPPROTO_IP, IP_MULTICAST_IF, &m, sizeof m) < 0)
            cctv_log("mdns: IP_MULTICAST_IF %s: %s - continuing, group answers leave by the %s",
                     *ifname ? ifname : "-", strerror(errno), bound ? "bound device" : "routing table");
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_TTL, &ttl, sizeof ttl);
        setsockopt(fd, IPPROTO_IP, IP_MULTICAST_LOOP, &zero, sizeof zero);
    }
    const unsigned char *b = (const unsigned char *)&if_ip.s_addr;
    if (test_mode)
        cctv_log("mdns: test mode on 127.0.0.1 port %u", (unsigned)ntohs(a.sin_port));
    else
        cctv_log("mdns: listening on %s (%u.%u.%u.%u) port %u", *ifname ? ifname : "-", b[0], b[1], b[2], b[3],
                 (unsigned)ntohs(a.sin_port));
    return fd;
fail:
    cctv_log("mdns: %s failed on %s: %s", what, *ifname ? ifname : "-", strerror(errno));
    if (fd >= 0) close(fd);
    return -1;
}

void mdns_handle(int fd, const char *hostname, struct in_addr ip) {
    unsigned char name[NAME_LEN], pkt[PKT_MAX], out[REPLY_MAX];
    size_t nlen = make_name(hostname, name);
    int group_sent = 0;
    if (fd < 0) return;
    for (int i = 0; i < BATCH; i++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        /* MSG_TRUNC: the real length even when the datagram did not fit */
        ssize_t r = recvfrom(fd, pkt, sizeof pkt, MSG_DONTWAIT | MSG_TRUNC, (struct sockaddr *)&from, &fl);
        if (r < 0) {
            if (errno == EINTR) continue;
            return;                                 /* EAGAIN: the queue is empty */
        }
        /* still read when there is nothing to answer with, so the queue drains */
        if (!nlen || !ip.s_addr || (size_t)r > sizeof pkt || fl != sizeof from || from.sin_family != AF_INET)
            continue;
        int group = 0;
        size_t n = answer(pkt, (size_t)r, ntohs(from.sin_port) != MDNS_PORT, name, nlen, ip, out, &group);
        if (!n) continue;
        if (!group) {
            sendto(fd, out, n, 0, (struct sockaddr *)&from, sizeof from);
        } else if (!group_sent) {
            send_group(fd, out, n);
            group_sent = 1;
        }
    }
}

void mdns_announce(int fd, const char *hostname, struct in_addr ip) {
    static unsigned char logged[NAME_LEN];          /* last announcement logged: log changes only */
    static size_t logged_len;
    static in_addr_t logged_ip;
    unsigned char name[NAME_LEN], out[REPLY_MAX];
    size_t nlen = make_name(hostname, name);
    if (fd < 0 || !ip.s_addr) return;
    if (!nlen) {
        cctv_log("mdns: unusable hostname, not announcing");
        return;
    }
    put_header(out, 0, 0x8400, 0);
    memcpy(out + 12, name, nlen);
    send_group(fd, out, 12 + nlen + put_a(out + 12 + nlen, ip, 0));
    if (nlen != logged_len || memcmp(name, logged, nlen) || ip.s_addr != logged_ip) {
        const unsigned char *b = (const unsigned char *)&ip.s_addr;
        memcpy(logged, name, nlen);
        logged_len = nlen;
        logged_ip = ip.s_addr;
        cctv_log("mdns: announcing %.*s.local = %u.%u.%u.%u", (int)(nlen - 8), hostname, b[0], b[1], b[2], b[3]);
    }
}

void mdns_close(int fd) {
    if (fd >= 0) close(fd);
}
