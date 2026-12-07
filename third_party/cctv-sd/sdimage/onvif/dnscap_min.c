/*
 * dnscap_min - captive-portal DNS for setup mode: every name resolves to the camera.
 *
 * Message (RFC 1035 4.1): 12-byte header, then the questions, answers, ...
 *   header  ID(2) FLAGS(2) QDCOUNT ANCOUNT NSCOUNT ARCOUNT (2 bytes each, big endian)
 *   byte 2  QR | OPCODE(4) | AA | TC | RD        byte 3  RA | Z | AD | CD | RCODE(4)
 *   QNAME   labels: length byte (1..63) + text, ended by a zero byte, 255 bytes at most
 *           in all (RFC 1035 3.1); a length byte 11xxxxxx is a compression pointer,
 *           01xxxxxx / 10xxxxxx are extended / reserved label types.
 *   then    QTYPE(2) QCLASS(2)
 * Only the first question is looked at; anything after it (more questions, an EDNS
 * OPT record) is ignored and never copied into the reply.
 *
 *   shorter than the header, or QR=1 (a response)     drop: never answer a response
 *   OPCODE != 0                                       NOTIMP, question echoed if clean
 *   QDCOUNT 0, bad label, runs past the end, > 255    drop
 *   compression pointer in the question               FORMERR, no question echoed
 *   QCLASS not IN/ANY (mDNS "QU" top bit masked off)  drop
 *   QTYPE A or ANY                                    one A record: answer_ip, TTL 10
 *   any other QTYPE (AAAA, HTTPS, SVCB, ...)          NOERROR, no answer (NODATA)
 *
 * Replies: same ID, QR=1, opcode copied, AA=1, RD copied, RA=Z=AD=CD=0, QDCOUNT 1 (0 if
 * the question is not echoed), no authority / additional records.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "dnscap_min.h"

#include <arpa/inet.h>
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define DNS_HDR    12
#define NAME_MAX_WIRE 255           /* label bytes + length bytes + the root byte */
#define UDP_MAX    512              /* classic DNS-over-UDP limit: never send more */
#define A_RR_LEN   16               /* name ptr 2, type 2, class 2, TTL 4, rdlength 2, addr 4 */
#define A_TTL      10
#define BATCH      256              /* datagrams per dnscap_handle() call */

enum { RC_NOERROR = 0, RC_FORMERR = 1, RC_NOTIMP = 4 };
enum { Q_OK, Q_BAD, Q_PTR };

_Static_assert(DNS_HDR + NAME_MAX_WIRE + 4 + A_RR_LEN <= UDP_MAX, "reply must fit 512 bytes");

/* Walk the first question, right after the header. Q_OK sets *end just past QCLASS.
 * Bounded: each step consumes >= 2 bytes and the name is capped at 255 bytes. */
static int parse_question(const unsigned char *q, size_t n, size_t *end) {
    size_t p = DNS_HDR;
    for (;;) {
        if (p >= n) return Q_BAD;                      /* name runs past the packet */
        unsigned len = q[p];
        if (len == 0) break;                           /* root: end of the name */
        if ((len & 0xc0) == 0xc0) return Q_PTR;
        if (len > 63 || p + 1 + len > n) return Q_BAD;
        p += 1 + len;
        if (p - DNS_HDR >= NAME_MAX_WIRE) return Q_BAD; /* no room left for the root byte */
    }
    p++;
    if (p + 4 > n) return Q_BAD;                       /* QTYPE / QCLASS missing */
    *end = p + 4;
    return Q_OK;
}

/* Reply to the query q[0..n) in r (UDP_MAX bytes). Returns its length, 0 = no reply. */
static size_t build_reply(const unsigned char *q, size_t n, unsigned char *r, struct in_addr ip) {
    if (n < DNS_HDR || (q[2] & 0x80)) return 0;
    unsigned opcode = (q[2] >> 3) & 0x0f;
    size_t end = 0;                                    /* question to echo: q[12..end) */
    int st = (q[4] | q[5]) ? parse_question(q, n, &end) : Q_BAD;
    unsigned rcode = RC_NOERROR, answer = 0;

    if (opcode != 0) {
        rcode = RC_NOTIMP;                             /* end is set only if it parsed */
    } else if (st == Q_PTR) {
        rcode = RC_FORMERR;                            /* nothing precedes the question, */
    } else if (st != Q_OK) {                           /* so a pointer there is bogus   */
        return 0;
    } else {
        unsigned qtype = (unsigned)q[end - 4] << 8 | q[end - 3];
        unsigned qclass = ((unsigned)q[end - 2] << 8 | q[end - 1]) & 0x7fff;
        if (qclass != 1 && qclass != 255) return 0;    /* IN, ANY */
        answer = qtype == 1 || qtype == 255;           /* A, ANY */
    }

    memset(r, 0, DNS_HDR);
    r[0] = q[0];                                       /* ID */
    r[1] = q[1];
    r[2] = (unsigned char)(0x80 | (q[2] & 0x79) | 0x04); /* QR, opcode + RD copied, AA */
    r[3] = (unsigned char)rcode;                       /* RA = Z = AD = CD = 0 */
    size_t len = DNS_HDR;
    if (end) {
        r[5] = 1;                                      /* QDCOUNT */
        memcpy(r + DNS_HDR, q + DNS_HDR, end - DNS_HDR); /* byte-exact: keeps 0x20 case */
        len = end;
    }
    if (answer) {
        static const unsigned char rr[A_RR_LEN - 4] = {
            0xc0, 0x0c,                                /* name: pointer to the QNAME */
            0, 1, 0, 1,                                /* type A, class IN */
            0, 0, 0, A_TTL,
            0, 4 };                                    /* rdlength */
        r[7] = 1;                                      /* ANCOUNT */
        memcpy(r + len, rr, sizeof rr);
        memcpy(r + len + sizeof rr, &ip.s_addr, 4);    /* already network order */
        len += A_RR_LEN;
    }
    return len;
}

int dnscap_open(struct in_addr bind_ip, unsigned short port) {
    char ip[INET_ADDRSTRLEN] = "?";
    inet_ntop(AF_INET, &bind_ip, ip, sizeof ip);
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        cctv_log("dnscap: socket: %s", strerror(errno));
        return -1;
    }
    int one = 1;                                       /* bind before the AP address exists */
    setsockopt(fd, IPPROTO_IP, IP_FREEBIND, &one, sizeof one);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr = bind_ip };
    if (bind(fd, (struct sockaddr *)&a, sizeof a) < 0) {
        cctv_log("dnscap: bind %s:%u: %s", ip, (unsigned)port, strerror(errno));
        close(fd);
        return -1;
    }
    cctv_log("dnscap: captive DNS on %s:%u", ip, (unsigned)port);
    return fd;
}

void dnscap_handle(int fd, struct in_addr answer_ip) {
    unsigned char q[UDP_MAX], r[UDP_MAX];
    for (int i = 0; i < BATCH; i++) {
        struct sockaddr_in from;
        socklen_t fl = sizeof from;
        /* longer datagrams are cut to 512 bytes: a valid question ends by byte 271 */
        ssize_t n = recvfrom(fd, q, sizeof q, MSG_DONTWAIT, (struct sockaddr *)&from, &fl);
        if (n < 0) {
            if (errno == EINTR) continue;
            return;                                    /* EAGAIN: queue drained */
        }
        size_t len = build_reply(q, (size_t)n, r, answer_ip);
        if (len) sendto(fd, r, len, MSG_DONTWAIT, (struct sockaddr *)&from, fl);
    }
}

void dnscap_close(int fd) {
    if (fd < 0) return;
    close(fd);
    cctv_log("dnscap: stopped");
}
