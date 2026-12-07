/* SPDX-License-Identifier: MIT */
/*
 * cctv-tlsd: tiny single-threaded TLS 1.2 front-end for cctv-sd cameras.
 *  - Auto-generates a persistent ECDSA P-256 Root CA + 800-day SAN leaf cert (IP + <name>.local + localhost).
 *  - Re-signs the leaf cert automatically (with the same trusted Root CA) if the LAN IP or hostname changes.
 *  - Serves GET /ca.crt directly (and mirrors the public CA cert to --pub-ca for HTTP :80 download).
 *  - Multiplexes HTTPS (all normal paths -> 127.0.0.1:80) and WSS (/ws/... -> 127.0.0.1:8081) on ONE port (:443),
 *    so browsers grant Secure Context microphone access (Hold-to-Talk) with a single cert trust/click.
 *  - Drops privileges to --uid/--gid (e.g. 65534 nobody) immediately after binding :443 and loading certs.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <ifaddrs.h>
#include <linux/capability.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#include "mbedtls/asn1write.h"
#include "mbedtls/ctr_drbg.h"
#include "mbedtls/ecdsa.h"
#include "mbedtls/ecp.h"
#include "mbedtls/entropy.h"
#include "mbedtls/md.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509.h"
#include "mbedtls/x509_crt.h"

#define MAX_CONNS      12
#define BUF_SZ         8192
#define PEER_HDR_PAD   256
#define HANDSHAKE_MS   10000
#define HTTP_IDLE_MS   60000
#define WS_IDLE_MS     3600000

static volatile sig_atomic_t g_stop = 0;
static volatile sig_atomic_t g_reload = 0;

static void on_sig(int s) {
    if (s == SIGHUP) g_reload = 1;
    else g_stop = 1;
}

static void tlog(const char *fmt, ...) {
    va_list ap;
    fprintf(stderr, "cctv-tlsd: ");
    va_start(ap, fmt);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    fflush(stderr);
}

static int64_t now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int urandom_poll(void *data, unsigned char *output, size_t len, size_t *olen) {
    (void)data;
    size_t got = 0;
    while (got < len) {
#ifdef SYS_getrandom
        long r = syscall(SYS_getrandom, output + got, len - got, 0);
        if (r > 0) {
            got += (size_t)r;
            continue;
        }
        if (r < 0 && errno == EINTR) continue;
        if (r < 0 && errno != ENOSYS) return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
#endif
        int fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (fd < 0) return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
        while (got < len) {
            ssize_t ur = read(fd, output + got, len - got);
            if (ur <= 0) {
                if (ur < 0 && errno == EINTR) continue;
                close(fd);
                return MBEDTLS_ERR_ENTROPY_SOURCE_FAILED;
            }
            got += (size_t)ur;
        }
        close(fd);
        break;
    }
    *olen = got;
    return 0;
}

static int write_file_atomic(const char *path, const void *buf, size_t len, mode_t mode) {
    static unsigned seq = 0;
    unsigned char rnd[4] = { 0 };
    size_t rlen = 0;
    (void)urandom_poll(NULL, rnd, sizeof rnd, &rlen);
    uint32_t tag = ((uint32_t)rnd[0] << 24) | ((uint32_t)rnd[1] << 16) | ((uint32_t)rnd[2] << 8) | rnd[3];
    char tmp[512];
    if (snprintf(tmp, sizeof tmp, "%s.tmp.%d.%u.%08x", path, (int)getpid(), ++seq, tag) >= (int)sizeof tmp) return -1;
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    const uint8_t *p = buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            close(fd); unlink(tmp); return -1;
        }
        off += (size_t)w;
    }
    (void)fchmod(fd, mode);
    (void)fsync(fd);
    if (close(fd) != 0) { unlink(tmp); return -1; }
    if (rename(tmp, path) != 0) { unlink(tmp); return -1; }
    return 0;
}

static char *read_file_str(const char *path, size_t *out_len) {
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0 || st.st_size > 65536) { close(fd); return NULL; }
    char *buf = malloc((size_t)st.st_size + 1);
    if (!buf) { close(fd); return NULL; }
    size_t got = 0;
    while (got < (size_t)st.st_size) {
        ssize_t r = read(fd, buf + got, (size_t)st.st_size - got);
        if (r <= 0) {
            if (r < 0 && errno == EINTR) continue;
            free(buf); close(fd); return NULL;
        }
        got += (size_t)r;
    }
    close(fd);
    buf[got] = 0;
    if (out_len) *out_len = got;
    return buf;
}

static void mkdir_p(const char *dir) {
    char tmp[512];
    snprintf(tmp, sizeof tmp, "%s", dir);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = 0;
            (void)mkdir(tmp, 0755);
            *p = '/';
        }
    }
    (void)mkdir(tmp, 0755);
}

static void detect_lan_ip(char *out, size_t n) {
    out[0] = 0;
    struct ifaddrs *ifa = NULL;
    if (getifaddrs(&ifa) != 0) return;
    for (struct ifaddrs *p = ifa; p; p = p->ifa_next) {
        if (!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if (!(p->ifa_flags & IFF_UP) || (p->ifa_flags & IFF_LOOPBACK)) continue;
        struct sockaddr_in *sa = (struct sockaddr_in *)p->ifa_addr;
        char ip[32];
        if (!inet_ntop(AF_INET, &sa->sin_addr, ip, sizeof ip)) continue;
        if (!strcmp(ip, "192.168.4.1") && out[0]) continue;
        snprintf(out, n, "%s", ip);
        if (strcmp(ip, "192.168.4.1") != 0) break;
    }
    freeifaddrs(ifa);
}

static void fmt_utc(time_t t, char out[16]) {
    struct tm tm;
    gmtime_r(&t, &tm);
    snprintf(out, 16, "%04d%02d%02d%02d%02d%02d",
             tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/* Build ASN.1 DER SubjectAltName extension value (SEQUENCE OF GeneralName).
 * GeneralName tags: dNSName = [2] (0x82), iPAddress = [7] (0x87). */
static int build_san_der(unsigned char *buf, size_t buflen,
                         const char *const *dns, int ndns,
                         const char *const *ips, int nips,
                         unsigned char **out_start, size_t *out_len) {
    unsigned char *p = buf + buflen;
    size_t total = 0;
    int ret;
    for (int i = nips - 1; i >= 0; i--) {
        struct in_addr a;
        if (!ips[i] || !ips[i][0] || inet_pton(AF_INET, ips[i], &a) != 1) continue;
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_raw_buffer(&p, buf, (const unsigned char *)&a, 4));
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_len(&p, buf, 4));
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 7));
    }
    for (int i = ndns - 1; i >= 0; i--) {
        if (!dns[i] || !dns[i][0]) continue;
        size_t sl = strlen(dns[i]);
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_raw_buffer(&p, buf, (const unsigned char *)dns[i], sl));
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_len(&p, buf, sl));
        MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2));
    }
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_len(&p, buf, total));
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
    *out_start = p;
    *out_len = total;
    return 0;
}

/* Build RFC 5280 NameConstraints extension value:
 *   NameConstraints ::= SEQUENCE { permittedSubtrees [0] IMPLICIT SEQUENCE OF GeneralSubtree }
 * Restricts CA strictly to .local, localhost, RFC1918 (10/8, 172.16/12, 192.168/16), and loopback 127/8. */
static int build_name_constraints_der(unsigned char *buf, size_t buflen,
                                      unsigned char **out_start, size_t *out_len) {
    static const unsigned char ip_ranges[4][8] = {
        { 10,  0,  0, 0, 255,   0,   0, 0 }, /* 10.0.0.0/8 */
        { 172, 16, 0, 0, 255, 240,   0, 0 }, /* 172.16.0.0/12 */
        { 192, 168, 0, 0, 255, 255,  0, 0 }, /* 192.168.0.0/16 */
        { 127, 0,  0, 0, 255,   0,   0, 0 }, /* 127.0.0.0/8 */
    };
    static const char *const dns_names[2] = { ".local", "localhost" };
    unsigned char *p = buf + buflen;
    size_t perm_len = 0;
    int ret;

    for (int i = 3; i >= 0; i--) {
        size_t sub = 0;
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_raw_buffer(&p, buf, ip_ranges[i], 8));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_len(&p, buf, 8));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 7));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_len(&p, buf, sub));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
        perm_len += sub;
    }
    for (int i = 1; i >= 0; i--) {
        size_t sl = strlen(dns_names[i]);
        size_t sub = 0;
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_raw_buffer(&p, buf, (const unsigned char *)dns_names[i], sl));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_len(&p, buf, sl));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | 2));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_len(&p, buf, sub));
        MBEDTLS_ASN1_CHK_ADD(sub, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
        perm_len += sub;
    }
    size_t total = perm_len;
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_len(&p, buf, perm_len));
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONTEXT_SPECIFIC | MBEDTLS_ASN1_CONSTRUCTED | 0));
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_len(&p, buf, total));
    MBEDTLS_ASN1_CHK_ADD(total, mbedtls_asn1_write_tag(&p, buf, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE));
    *out_start = p;
    *out_len = total;
    return 0;
}

static int gen_ec_key(mbedtls_pk_context *pk, mbedtls_ctr_drbg_context *drbg) {
    int ret = mbedtls_pk_setup(pk, mbedtls_pk_info_from_type(MBEDTLS_PK_ECKEY));
    if (ret != 0) return ret;
    return mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_SECP256R1, mbedtls_pk_ec(*pk), mbedtls_ctr_drbg_random, drbg);
}

static int write_pk_pem(mbedtls_pk_context *pk, const char *path) {
    unsigned char pem[2048];
    int ret = mbedtls_pk_write_key_pem(pk, pem, sizeof pem);
    if (ret == 0) ret = write_file_atomic(path, pem, strlen((char *)pem), 0600);
    mbedtls_platform_zeroize(pem, sizeof pem);
    return ret;
}

static int ensure_pki(const char *cert_dir, const char *pub_ca, const char *host, const char *lan_ip,
                      mbedtls_ctr_drbg_context *drbg) {
    char ca_key_p[512], ca_crt_p[512], srv_key_p[512], srv_crt_p[512], san_p[512];
    snprintf(ca_key_p, sizeof ca_key_p, "%s/ca.key", cert_dir);
    snprintf(ca_crt_p, sizeof ca_crt_p, "%s/ca.crt", cert_dir);
    snprintf(srv_key_p, sizeof srv_key_p, "%s/server.key", cert_dir);
    snprintf(srv_crt_p, sizeof srv_crt_p, "%s/server.crt", cert_dir);
    snprintf(san_p, sizeof san_p, "%s/san.txt", cert_dir);
    mkdir_p(cert_dir);

    char want_san[256];
    snprintf(want_san, sizeof want_san, "host=%s ip=%s\n", host, lan_ip[0] ? lan_ip : "none");

    mbedtls_pk_context ca_key, srv_key;
    mbedtls_x509_crt ca_crt;
    mbedtls_pk_init(&ca_key);
    mbedtls_pk_init(&srv_key);
    mbedtls_x509_crt_init(&ca_crt);

    int ret = 0;
    int need_ca = 0, need_leaf = 0;

    if (mbedtls_pk_parse_keyfile(&ca_key, ca_key_p, NULL, mbedtls_ctr_drbg_random, drbg) != 0 ||
        mbedtls_x509_crt_parse_file(&ca_crt, ca_crt_p) != 0) {
        need_ca = 1;
        need_leaf = 1;
        mbedtls_pk_free(&ca_key); mbedtls_pk_init(&ca_key);
        mbedtls_x509_crt_free(&ca_crt); mbedtls_x509_crt_init(&ca_crt);
    }

    char ca_subj[256];
    snprintf(ca_subj, sizeof ca_subj, "CN=%s Camera Local CA,O=cctv-sd", host);

    if (need_ca) {
        tlog("generating persistent ECDSA P-256 Root CA for %s", host);
        if ((ret = gen_ec_key(&ca_key, drbg)) != 0) { tlog("CA keygen failed: -0x%x", -ret); goto out; }
        mbedtls_x509write_cert crt;
        mbedtls_x509write_crt_init(&crt);
        mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&crt, &ca_key);
        mbedtls_x509write_crt_set_issuer_key(&crt, &ca_key);
        mbedtls_x509write_crt_set_subject_name(&crt, ca_subj);
        mbedtls_x509write_crt_set_issuer_name(&crt, ca_subj);
        unsigned char ser[8];
        mbedtls_ctr_drbg_random(drbg, ser, sizeof ser);
        ser[0] &= 0x7f; ser[0] |= 0x01;
        mbedtls_x509write_crt_set_serial_raw(&crt, ser, sizeof ser);
        /* Broad validity so CA works before & after NTP sync */
        mbedtls_x509write_crt_set_validity(&crt, "20200101000000", "20361231235959");
        mbedtls_x509write_crt_set_basic_constraints(&crt, 1, 0);
        mbedtls_x509write_crt_set_subject_key_identifier(&crt);
        mbedtls_x509write_crt_set_authority_key_identifier(&crt);
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_KEY_CERT_SIGN | MBEDTLS_X509_KU_CRL_SIGN);
        /* C-3: Restrict local Root CA via X.509 NameConstraints (.local, localhost, RFC1918, 127/8) */
        unsigned char nc_buf[256], *nc_start = NULL;
        size_t nc_len = 0;
        static const char oid_nc[] = "\x55\x1d\x1e"; /* id-ce-nameConstraints 2.5.29.30 */
        if ((ret = build_name_constraints_der(nc_buf, sizeof nc_buf, &nc_start, &nc_len)) != 0 ||
            (ret = mbedtls_x509write_crt_set_extension(&crt, oid_nc, sizeof oid_nc - 1, 0, nc_start, nc_len)) != 0) {
            mbedtls_x509write_crt_free(&crt);
            tlog("CA NameConstraints build failed: -0x%x", -ret);
            goto out;
        }
        unsigned char pem[4096];
        ret = mbedtls_x509write_crt_pem(&crt, pem, sizeof pem, mbedtls_ctr_drbg_random, drbg);
        mbedtls_x509write_crt_free(&crt);
        if (ret != 0) { tlog("CA cert write failed: -0x%x", -ret); goto out; }
        if (write_pk_pem(&ca_key, ca_key_p) != 0 ||
            write_file_atomic(ca_crt_p, pem, strlen((char *)pem), 0644) != 0) {
            tlog("failed saving CA to %s", cert_dir);
            ret = -1; goto out;
        }
        if ((ret = mbedtls_x509_crt_parse(&ca_crt, pem, strlen((char *)pem) + 1)) != 0) goto out;
    } else {
        /* Preserve exact issuer DN from existing CA cert when signing a refreshed leaf */
        char dn[256];
        if (mbedtls_x509_dn_gets(dn, sizeof dn, &ca_crt.subject) > 0)
            snprintf(ca_subj, sizeof ca_subj, "%s", dn);
    }

    if (!need_leaf) {
        char *cur_san = read_file_str(san_p, NULL);
        mbedtls_x509_crt tmp_srv;
        mbedtls_x509_crt_init(&tmp_srv);
        if (!cur_san || strcmp(cur_san, want_san) != 0 ||
            mbedtls_pk_parse_keyfile(&srv_key, srv_key_p, NULL, mbedtls_ctr_drbg_random, drbg) != 0 ||
            mbedtls_x509_crt_parse_file(&tmp_srv, srv_crt_p) != 0) {
            need_leaf = 1;
        }
        mbedtls_x509_crt_free(&tmp_srv);
        free(cur_san);
        mbedtls_pk_free(&srv_key); mbedtls_pk_init(&srv_key);
    }

    if (need_leaf) {
        tlog("generating ECDSA P-256 server cert (host=%s.local ip=%s)", host, lan_ip[0] ? lan_ip : "none");
        if ((ret = gen_ec_key(&srv_key, drbg)) != 0) { tlog("leaf keygen failed: -0x%x", -ret); goto out; }
        mbedtls_x509write_cert crt;
        mbedtls_x509write_crt_init(&crt);
        mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
        mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
        mbedtls_x509write_crt_set_subject_key(&crt, &srv_key);
        mbedtls_x509write_crt_set_issuer_key(&crt, &ca_key);

        char srv_subj[160], host_local[96];
        snprintf(host_local, sizeof host_local, "%s.local", host);
        snprintf(srv_subj, sizeof srv_subj, "CN=%s,O=cctv-sd", host_local);
        mbedtls_x509write_crt_set_subject_name(&crt, srv_subj);
        mbedtls_x509write_crt_set_issuer_name(&crt, ca_subj);

        unsigned char ser[8];
        mbedtls_ctr_drbg_random(drbg, ser, sizeof ser);
        ser[0] &= 0x7f; ser[0] |= 0x01;
        mbedtls_x509write_crt_set_serial_raw(&crt, ser, sizeof ser);

        /* <= 800 days leaf validity (meets iOS/macOS 825-day requirement) */
        time_t now = time(NULL);
        if (now < 1735689600) now = 1767225600; /* floor to 2026-01-01 if pre-NTP */
        char nb[16], na[16];
        fmt_utc(now - 86400, nb);
        fmt_utc(now + 800 * 86400LL, na);
        mbedtls_x509write_crt_set_validity(&crt, nb, na);

        mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1);
        mbedtls_x509write_crt_set_subject_key_identifier(&crt);
        mbedtls_x509write_crt_set_authority_key_identifier(&crt);
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE);

        /* EKU: id-kp-serverAuth (1.3.6.1.5.5.7.3.1) */
        mbedtls_asn1_sequence eku;
        memset(&eku, 0, sizeof eku);
        eku.buf.tag = MBEDTLS_ASN1_OID;
        eku.buf.p = (unsigned char *)MBEDTLS_OID_SERVER_AUTH;
        eku.buf.len = MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH);
        mbedtls_x509write_crt_set_ext_key_usage(&crt, &eku);

        /* SANs: <host>.local, localhost, <lan_ip>, 192.168.4.1, 127.0.0.1 (all within CA NameConstraints) */
        const char *dns_list[2] = { host_local, "localhost" };
        const char *ip_list[3] = { lan_ip[0] ? lan_ip : NULL, "192.168.4.1", "127.0.0.1" };
        unsigned char san_buf[512], *san_start = NULL;
        size_t san_len = 0;
        if ((ret = build_san_der(san_buf, sizeof san_buf, dns_list, 2, ip_list, 3, &san_start, &san_len)) != 0 ||
            (ret = mbedtls_x509write_crt_set_extension(&crt, MBEDTLS_OID_SUBJECT_ALT_NAME,
                                                      MBEDTLS_OID_SIZE(MBEDTLS_OID_SUBJECT_ALT_NAME),
                                                      0, san_start, san_len)) != 0) {
            mbedtls_x509write_crt_free(&crt);
            tlog("SAN build failed: -0x%x", -ret);
            goto out;
        }
        unsigned char pem[4096];
        ret = mbedtls_x509write_crt_pem(&crt, pem, sizeof pem, mbedtls_ctr_drbg_random, drbg);
        mbedtls_x509write_crt_free(&crt);
        if (ret != 0) { tlog("leaf cert write failed: -0x%x", -ret); goto out; }
        if (write_pk_pem(&srv_key, srv_key_p) != 0 ||
            write_file_atomic(srv_crt_p, pem, strlen((char *)pem), 0644) != 0 ||
            write_file_atomic(san_p, want_san, strlen(want_san), 0644) != 0) {
            tlog("failed saving leaf cert to %s", cert_dir);
            ret = -1; goto out;
        }
    }

    if (pub_ca && pub_ca[0]) {
        size_t clen = 0;
        char *pem = read_file_str(ca_crt_p, &clen);
        if (pem) {
            (void)write_file_atomic(pub_ca, pem, clen, 0644);
            free(pem);
        }
    }
    ret = 0;
out:
    mbedtls_x509_crt_free(&ca_crt);
    mbedtls_pk_free(&srv_key);
    mbedtls_pk_free(&ca_key);
    return ret;
}

/* ------------------------------------------------------------------ Non-blocking TLS BIO */
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t w = send(fd, buf, len, MSG_NOSIGNAL | MSG_DONTWAIT);
    if (w < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_WRITE;
        return -1;
    }
    return (int)w;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    int fd = *(int *)ctx;
    ssize_t r = recv(fd, buf, len, MSG_DONTWAIT);
    if (r < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) return MBEDTLS_ERR_SSL_WANT_READ;
        return -1;
    }
    if (r == 0) return MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY;
    return (int)r;
}

/* ------------------------------------------------------------------ Ref-counted TLS config & peer HMAC */
struct tls_cfg {
    int refs;
    mbedtls_x509_crt chain;
    mbedtls_pk_context pk;
    mbedtls_ssl_config conf;
};

static struct tls_cfg *tls_cfg_load(const char *srv_crt_p, const char *ca_crt_p,
                                    const char *srv_key_p, mbedtls_ctr_drbg_context *drbg) {
    struct tls_cfg *tc = calloc(1, sizeof *tc);
    if (!tc) return NULL;
    tc->refs = 1;
    mbedtls_x509_crt_init(&tc->chain);
    mbedtls_pk_init(&tc->pk);
    mbedtls_ssl_config_init(&tc->conf);
    if (mbedtls_x509_crt_parse_file(&tc->chain, srv_crt_p) != 0 ||
        mbedtls_x509_crt_parse_file(&tc->chain, ca_crt_p) != 0 ||
        mbedtls_pk_parse_keyfile(&tc->pk, srv_key_p, NULL, mbedtls_ctr_drbg_random, drbg) != 0 ||
        mbedtls_ssl_config_defaults(&tc->conf, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT) != 0 ||
        mbedtls_ssl_conf_own_cert(&tc->conf, &tc->chain, &tc->pk) != 0) {
        mbedtls_ssl_config_free(&tc->conf);
        mbedtls_pk_free(&tc->pk);
        mbedtls_x509_crt_free(&tc->chain);
        free(tc);
        return NULL;
    }
    mbedtls_ssl_conf_rng(&tc->conf, mbedtls_ctr_drbg_random, drbg);
    mbedtls_ssl_conf_min_tls_version(&tc->conf, MBEDTLS_SSL_VERSION_TLS1_2);
    return tc;
}

static void tls_cfg_unref(struct tls_cfg *tc) {
    if (!tc) return;
    if (--tc->refs <= 0) {
        mbedtls_ssl_config_free(&tc->conf);
        mbedtls_pk_free(&tc->pk);
        mbedtls_x509_crt_free(&tc->chain);
        free(tc);
    }
}

static char    g_peer_key_path[256] = "/run/cctv_peer.key";
static uint8_t g_peer_key[32];
static int     g_peer_key_ok = 0;
static int64_t g_peer_key_chk_ms = 0;

static void peer_key_refresh(int force) {
    int64_t now = now_ms();
    if (!force && g_peer_key_chk_ms && now - g_peer_key_chk_ms < 1000) return;
    g_peer_key_chk_ms = now;
    int fd = open(g_peer_key_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) { g_peer_key_ok = 0; return; }
    struct stat st;
    uint8_t k[32];
    int ok = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && !(st.st_mode & 077) &&
              st.st_size == 32 && read(fd, k, sizeof k) == (ssize_t)sizeof k);
    close(fd);
    if (ok) {
        memcpy(g_peer_key, k, sizeof g_peer_key);
        g_peer_key_ok = 1;
    } else {
        g_peer_key_ok = 0;
    }
    mbedtls_platform_zeroize(k, sizeof k);
}

static size_t sign_peer_header(const char *peer_ip, char *out, size_t outsz) {
    if (!peer_ip || !peer_ip[0]) return 0;
    peer_key_refresh(0);
    if (!g_peer_key_ok) return 0;
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (!md) return 0;
    long long ts = (long long)(now_ms() / 1000);
    char msg[96];
    int mn = snprintf(msg, sizeof msg, "peer:%s:%lld", peer_ip, ts);
    if (mn <= 0 || (size_t)mn >= sizeof msg) return 0;
    unsigned char mac[32];
    if (mbedtls_md_hmac(md, g_peer_key, sizeof g_peer_key,
                        (const unsigned char *)msg, (size_t)mn, mac) != 0)
        return 0;
    static const char hx[] = "0123456789abcdef";
    char hex[65];
    for (int i = 0; i < 32; i++) {
        hex[i * 2]     = hx[mac[i] >> 4];
        hex[i * 2 + 1] = hx[mac[i] & 0xf];
    }
    hex[64] = 0;
    mbedtls_platform_zeroize(mac, sizeof mac);
    int wn = snprintf(out, outsz, "X-CCTV-Peer: %s %lld %s\r\n", peer_ip, ts, hex);
    return (wn > 0 && (size_t)wn < outsz) ? (size_t)wn : 0;
}

static int hdr_name_is(const uint8_t *line, size_t len, const char *name) {
    size_t nl = strlen(name);
    if (len <= nl || strncasecmp((const char *)line, name, nl) != 0) return 0;
    size_t i = nl;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    return i < len && line[i] == ':';
}

/* ------------------------------------------------------------------ Connection multiplexer */
enum cstate { ST_FREE = 0, ST_HS, ST_PEEK, ST_LOCAL_RESP, ST_PROXY };

struct conn {
    enum cstate st;
    int cfd;
    int bfd;
    int is_ws;
    int ws_upgraded;
    int be_checked;
    int ssl_want; /* 1=read, 2=write */
    int be_eof;
    int cl_eof;
    int64_t last_ms;
    char peer_ip[INET_ADDRSTRLEN];
    struct tls_cfg *cfg;
    mbedtls_ssl_context ssl;
    uint8_t c2b[BUF_SZ + PEER_HDR_PAD];
    size_t c2b_n;
    uint8_t b2c[BUF_SZ];
    size_t b2c_n;
    char *local_resp;
    size_t local_len, local_off;
};

static struct conn g_conns[MAX_CONNS];
static struct tls_cfg *g_cfg = NULL;
static char g_http_host[64] = "127.0.0.1";
static int  g_http_port = 80;
static char g_ws_host[64]   = "127.0.0.1";
static int  g_ws_port   = 8081;
static char *g_ca_pem   = NULL;
static size_t g_ca_len  = 0;
static char g_host[64]  = "cctv";

static void set_nonblock(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl >= 0) (void)fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static int connect_backend(const char *ip, int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    set_nonblock(fd);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, ip, &sa.sin_addr) != 1) { close(fd); return -1; }
    if (connect(fd, (struct sockaddr *)&sa, sizeof sa) != 0 && errno != EINPROGRESS) {
        close(fd); return -1;
    }
    return fd;
}

static void conn_close(struct conn *c) {
    if (c->st == ST_FREE) return;
    mbedtls_ssl_free(&c->ssl);
    tls_cfg_unref(c->cfg);
    if (c->cfd >= 0) close(c->cfd);
    if (c->bfd >= 0) close(c->bfd);
    free(c->local_resp);
    memset(c, 0, sizeof *c);
    c->cfd = c->bfd = -1;
}

static int parse_hostport(const char *s, char *h, size_t hn, int *port) {
    const char *col = strrchr(s, ':');
    if (!col || col == s || !col[1]) return -1;
    size_t len = (size_t)(col - s);
    if (len >= hn) return -1;
    memcpy(h, s, len); h[len] = 0;
    int p = atoi(col + 1);
    if (p < 1 || p > 65535) return -1;
    *port = p;
    return 0;
}

/* Strip any client-supplied X-CCTV-Peer / X-CCTV-Internal headers and inject our signed X-CCTV-Peer. */
static int rewrite_http_peer_headers(struct conn *c) {
    uint8_t *hdr_end = memmem(c->c2b, c->c2b_n, "\r\n\r\n", 4);
    if (!hdr_end) return -1;
    uint8_t *first_crlf = memmem(c->c2b, (size_t)(hdr_end - c->c2b) + 2, "\r\n", 2);
    if (!first_crlf) return -1;

    char peer_hdr[192];
    size_t ph_len = sign_peer_header(c->peer_ip, peer_hdr, sizeof peer_hdr);

    uint8_t out[BUF_SZ + PEER_HDR_PAD];
    size_t o = 0;
    size_t reqline_len = (size_t)(first_crlf - c->c2b) + 2;
    if (reqline_len + ph_len >= sizeof out) return -1;
    memcpy(out, c->c2b, reqline_len);
    o += reqline_len;
    if (ph_len) {
        memcpy(out + o, peer_hdr, ph_len);
        o += ph_len;
    }

    if (hdr_end > first_crlf) {
        const uint8_t *p = first_crlf + 2;
        const uint8_t *lim = hdr_end + 2; /* end of last header line's \r\n */
        while (p < lim) {
            const uint8_t *nl = memmem(p, (size_t)(lim - p), "\r\n", 2);
            if (!nl) break;
            size_t l = (size_t)(nl - p) + 2;
            if (!hdr_name_is(p, l, "X-CCTV-Peer") && !hdr_name_is(p, l, "X-CCTV-Internal")) {
                if (o + l > sizeof out) return -1;
                memcpy(out + o, p, l);
                o += l;
            }
            p = nl + 2;
        }
    }

    const uint8_t *tail = hdr_end + 2; /* final \r\n plus any buffered body */
    size_t tail_len = (size_t)(c->c2b + c->c2b_n - tail);
    if (o + tail_len > sizeof out) return -1;
    memcpy(out + o, tail, tail_len);
    o += tail_len;

    memcpy(c->c2b, out, o);
    c->c2b_n = o;
    return 0;
}

static void route_peeked(struct conn *c) {
    /* Look at request line: "GET /ca.crt HTTP/..." or "GET /ws/..." */
    if (c->c2b_n >= 12 && !memcmp(c->c2b, "GET /ca.crt ", 12) && g_ca_pem) {
        char hdr[512];
        int hn = snprintf(hdr, sizeof hdr,
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/x-x509-ca-cert\r\n"
            "Content-Disposition: attachment; filename=\"%s-ca.crt\"\r\n"
            "Content-Length: %zu\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Cross-Origin-Resource-Policy: same-origin\r\n"
            "Cache-Control: no-store\r\n"
            "Connection: close\r\n\r\n", g_host, g_ca_len);
        c->local_len = (size_t)hn + g_ca_len;
        c->local_resp = malloc(c->local_len);
        if (!c->local_resp) { conn_close(c); return; }
        memcpy(c->local_resp, hdr, (size_t)hn);
        memcpy(c->local_resp + hn, g_ca_pem, g_ca_len);
        c->local_off = 0;
        c->c2b_n = 0;
        c->st = ST_LOCAL_RESP;
        return;
    }
    c->is_ws = (c->c2b_n >= 8 && !memcmp(c->c2b, "GET /ws/", 8));
    if (!c->is_ws) {
        if (rewrite_http_peer_headers(c) != 0) { conn_close(c); return; }
    }
    c->bfd = connect_backend(c->is_ws ? g_ws_host : g_http_host, c->is_ws ? g_ws_port : g_http_port);
    if (c->bfd < 0) { conn_close(c); return; }
    c->st = ST_PROXY;
}

static void conn_step(struct conn *c, int64_t now) {
    c->ssl_want = 0;
    if (c->st == ST_HS) {
        int r = mbedtls_ssl_handshake(&c->ssl);
        if (r == 0) {
            c->st = ST_PEEK;
            c->last_ms = now;
        } else if (r == MBEDTLS_ERR_SSL_WANT_READ) { c->ssl_want = 1; return; }
        else if (r == MBEDTLS_ERR_SSL_WANT_WRITE) { c->ssl_want = 2; return; }
        else { conn_close(c); return; }
    }

    if (c->st == ST_PEEK) {
        while (c->c2b_n < BUF_SZ) {
            int r = mbedtls_ssl_read(&c->ssl, c->c2b + c->c2b_n, BUF_SZ - c->c2b_n);
            if (r > 0) {
                c->c2b_n += (size_t)r;
                c->last_ms = now;
                int fast_route = (c->c2b_n >= 12 && !memcmp(c->c2b, "GET /ca.crt ", 12)) ||
                                 (c->c2b_n >= 8 && !memcmp(c->c2b, "GET /ws/", 8));
                if (fast_route || memmem(c->c2b, c->c2b_n, "\r\n\r\n", 4) != NULL) {
                    route_peeked(c);
                    break;
                }
            } else if (r == MBEDTLS_ERR_SSL_WANT_READ) { c->ssl_want = 1; return; }
            else if (r == MBEDTLS_ERR_SSL_WANT_WRITE) { c->ssl_want = 2; return; }
            else { conn_close(c); return; }
        }
        if (c->st == ST_PEEK) route_peeked(c);
    }

    if (c->st == ST_LOCAL_RESP) {
        while (c->local_off < c->local_len) {
            int r = mbedtls_ssl_write(&c->ssl, (const unsigned char *)c->local_resp + c->local_off,
                                      c->local_len - c->local_off);
            if (r > 0) { c->local_off += (size_t)r; c->last_ms = now; }
            else if (r == MBEDTLS_ERR_SSL_WANT_WRITE) { c->ssl_want = 2; return; }
            else if (r == MBEDTLS_ERR_SSL_WANT_READ) { c->ssl_want = 1; return; }
            else { conn_close(c); return; }
        }
        (void)mbedtls_ssl_close_notify(&c->ssl);
        conn_close(c);
        return;
    }

    if (c->st == ST_PROXY) {
        /* 1. Client TLS -> c2b */
        if (!c->cl_eof && c->c2b_n < sizeof c->c2b) {
            do {
                int r = mbedtls_ssl_read(&c->ssl, c->c2b + c->c2b_n, sizeof c->c2b - c->c2b_n);
                if (r > 0) { c->c2b_n += (size_t)r; c->last_ms = now; }
                else if (r == MBEDTLS_ERR_SSL_WANT_READ) { c->ssl_want |= 1; break; }
                else if (r == MBEDTLS_ERR_SSL_WANT_WRITE) { c->ssl_want |= 2; break; }
                else { c->cl_eof = 1; break; }
            } while (c->c2b_n < sizeof c->c2b && mbedtls_ssl_get_bytes_avail(&c->ssl) > 0);
        }
        /* 2. c2b -> Backend TCP */
        if (c->c2b_n > 0 && c->bfd >= 0) {
            ssize_t w = send(c->bfd, c->c2b, c->c2b_n, MSG_NOSIGNAL | MSG_DONTWAIT);
            if (w > 0) {
                c->c2b_n -= (size_t)w;
                memmove(c->c2b, c->c2b + w, c->c2b_n);
                c->last_ms = now;
            } else if (w < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                conn_close(c); return;
            }
        }
        if (c->cl_eof && c->c2b_n == 0 && c->bfd >= 0) {
            (void)shutdown(c->bfd, SHUT_WR);
        }
        /* 3. Backend TCP -> b2c */
        if (!c->be_eof && c->bfd >= 0 && c->b2c_n < sizeof c->b2c) {
            ssize_t r = recv(c->bfd, c->b2c + c->b2c_n, sizeof c->b2c - c->b2c_n, MSG_DONTWAIT);
            if (r > 0) {
                c->b2c_n += (size_t)r;
                c->last_ms = now;
                if (c->is_ws && !c->be_checked && c->b2c_n >= 12) {
                    c->be_checked = 1;
                    if (!memcmp(c->b2c, "HTTP/1.1 101", 12)) c->ws_upgraded = 1;
                }
            } else if (r == 0) { c->be_eof = 1; }
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) { c->be_eof = 1; }
        }
        /* 4. b2c -> Client TLS */
        while (c->b2c_n > 0) {
            int w = mbedtls_ssl_write(&c->ssl, c->b2c, c->b2c_n);
            if (w > 0) {
                c->b2c_n -= (size_t)w;
                memmove(c->b2c, c->b2c + w, c->b2c_n);
                c->last_ms = now;
            } else if (w == MBEDTLS_ERR_SSL_WANT_WRITE) { c->ssl_want |= 2; break; }
            else if (w == MBEDTLS_ERR_SSL_WANT_READ) { c->ssl_want |= 1; break; }
            else { conn_close(c); return; }
        }
        if ((c->be_eof && c->b2c_n == 0) || (c->cl_eof && c->c2b_n == 0 && c->be_eof)) {
            (void)mbedtls_ssl_close_notify(&c->ssl);
            conn_close(c);
        }
    }
}

static int drop_root_read_only(int uid) {
    struct __user_cap_header_struct h;
    struct __user_cap_data_struct d[2];
    memset(&h, 0, sizeof h);
    memset(d, 0, sizeof d);
    h.version = _LINUX_CAPABILITY_VERSION_3;
    d[0].permitted = d[0].effective = (1u << CAP_DAC_READ_SEARCH);
    if (prctl(PR_SET_KEEPCAPS, 1, 0, 0, 0) != 0) return -1;
    if (setgroups(0, NULL) != 0) return -1;
    if (setresgid((gid_t)uid, (gid_t)uid, (gid_t)uid) != 0) return -1;
    if (setresuid((uid_t)uid, (uid_t)uid, (uid_t)uid) != 0) return -1;
    if (syscall(SYS_capset, &h, d) != 0) return -1;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return -1;
    if (setuid(0) == 0 || getuid() != (uid_t)uid || geteuid() != (uid_t)uid) return -1;
    return 0;
}

int main(int argc, char **argv) {
    const char *cert_dir = "/mnt/persist/cctv/tls";
    const char *pub_ca   = "/tmp/cctv-ca.crt";
    char listen_ip[64]   = "0.0.0.0";
    int  listen_port     = 443;
    char lan_ip[64]      = "";
    int  drop_uid        = -1;
    int  gen_only        = 0;

    const char *env_pk = getenv("CCTV_PEER_KEY_PATH");
    if (env_pk && env_pk[0]) snprintf(g_peer_key_path, sizeof g_peer_key_path, "%s", env_pk);

    if (gethostname(g_host, sizeof g_host - 1) != 0 || !g_host[0]) strcpy(g_host, "cctv");
    g_host[sizeof g_host - 1] = 0;

    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--cert-dir") && i + 1 < argc) cert_dir = argv[++i];
        else if (!strcmp(argv[i], "--pub-ca") && i + 1 < argc) pub_ca = argv[++i];
        else if (!strcmp(argv[i], "--peer-key") && i + 1 < argc) snprintf(g_peer_key_path, sizeof g_peer_key_path, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--listen") && i + 1 < argc) {
            if (parse_hostport(argv[++i], listen_ip, sizeof listen_ip, &listen_port) != 0) return 2;
        } else if (!strcmp(argv[i], "--http-backend") && i + 1 < argc) {
            if (parse_hostport(argv[++i], g_http_host, sizeof g_http_host, &g_http_port) != 0) return 2;
        } else if (!strcmp(argv[i], "--ws-backend") && i + 1 < argc) {
            if (parse_hostport(argv[++i], g_ws_host, sizeof g_ws_host, &g_ws_port) != 0) return 2;
        } else if (!strcmp(argv[i], "--name") && i + 1 < argc) snprintf(g_host, sizeof g_host, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--ip") && i + 1 < argc) snprintf(lan_ip, sizeof lan_ip, "%s", argv[++i]);
        else if (!strcmp(argv[i], "--uid") && i + 1 < argc) drop_uid = atoi(argv[++i]);
        else if (!strcmp(argv[i], "--gen-only")) gen_only = 1;
        else { fprintf(stderr, "usage: cctv-tlsd [--cert-dir DIR] [--pub-ca PATH] [--peer-key PATH] [--listen IP:PORT] [--http-backend IP:PORT] [--ws-backend IP:PORT] [--name HOST] [--ip IP] [--uid UID] [--gen-only]\n"); return 2; }
    }

    signal(SIGPIPE, SIG_IGN);
    signal(SIGTERM, on_sig);
    signal(SIGINT, on_sig);
    signal(SIGHUP, on_sig);

    if (!lan_ip[0]) detect_lan_ip(lan_ip, sizeof lan_ip);

    mbedtls_entropy_context entropy;
    mbedtls_ctr_drbg_context drbg;
    mbedtls_entropy_init(&entropy);
    mbedtls_ctr_drbg_init(&drbg);
    mbedtls_entropy_add_source(&entropy, urandom_poll, NULL, 32, MBEDTLS_ENTROPY_SOURCE_STRONG);
    if (mbedtls_ctr_drbg_seed(&drbg, mbedtls_entropy_func, &entropy,
                              (const unsigned char *)"cctv-tlsd", 9) != 0) {
        tlog("DRBG seed failed");
        return 1;
    }

    if (ensure_pki(cert_dir, pub_ca, g_host, lan_ip, &drbg) != 0) return 1;
    if (gen_only) {
        tlog("PKI ready in %s (host=%s.local ip=%s)", cert_dir, g_host, lan_ip[0] ? lan_ip : "none");
        mbedtls_ctr_drbg_free(&drbg);
        mbedtls_entropy_free(&entropy);
        return 0;
    }

    char srv_crt_p[512], srv_key_p[512], ca_crt_p[512];
    snprintf(srv_crt_p, sizeof srv_crt_p, "%s/server.crt", cert_dir);
    snprintf(srv_key_p, sizeof srv_key_p, "%s/server.key", cert_dir);
    snprintf(ca_crt_p, sizeof ca_crt_p, "%s/ca.crt", cert_dir);

    g_cfg = tls_cfg_load(srv_crt_p, ca_crt_p, srv_key_p, &drbg);
    if (!g_cfg) {
        tlog("failed loading server cert/key from %s", cert_dir);
        return 1;
    }
    g_ca_pem = read_file_str(ca_crt_p, &g_ca_len);
    peer_key_refresh(1);

    int lfd = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (lfd < 0) { perror("socket"); return 1; }
    int one = 1;
    (void)setsockopt(lfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof lsa);
    lsa.sin_family = AF_INET;
    lsa.sin_port = htons((uint16_t)listen_port);
    if (inet_pton(AF_INET, listen_ip, &lsa.sin_addr) != 1 ||
        bind(lfd, (struct sockaddr *)&lsa, sizeof lsa) != 0 ||
        listen(lfd, 16) != 0) {
        tlog("bind/listen %s:%d failed: %s", listen_ip, listen_port, strerror(errno));
        close(lfd);
        return 1;
    }

    if (drop_uid > 0 && geteuid() == 0) {
        if (drop_root_read_only(drop_uid) != 0) {
            tlog("privilege drop to uid %d failed", drop_uid);
            close(lfd);
            return 1;
        }
    }

    for (int i = 0; i < MAX_CONNS; i++) { g_conns[i].cfd = g_conns[i].bfd = -1; }
    tlog("listening https/wss on %s:%d (http->%s:%d ws->%s:%d host=%s.local ip=%s uid=%d)",
         listen_ip, listen_port, g_http_host, g_http_port, g_ws_host, g_ws_port,
         g_host, lan_ip[0] ? lan_ip : "none", (int)geteuid());

    while (!g_stop) {
        if (g_reload) {
            g_reload = 0;
            peer_key_refresh(1);
            struct tls_cfg *nc = tls_cfg_load(srv_crt_p, ca_crt_p, srv_key_p, &drbg);
            if (nc) {
                struct tls_cfg *old = g_cfg;
                g_cfg = nc;
                tls_cfg_unref(old);
                size_t new_ca_len = 0;
                char *new_ca = read_file_str(ca_crt_p, &new_ca_len);
                if (new_ca) {
                    free(g_ca_pem);
                    g_ca_pem = new_ca;
                    g_ca_len = new_ca_len;
                }
                tlog("reloaded TLS certificate/key on SIGHUP");
            } else {
                tlog("SIGHUP reload failed; keeping previous TLS certificate/key");
            }
        }

        struct pollfd pfds[1 + MAX_CONNS * 2];
        int pmap[1 + MAX_CONNS * 2]; /* idx = conn index, bit 8 = backend */
        nfds_t nf = 0;
        pfds[nf].fd = lfd; pfds[nf].events = POLLIN; pmap[nf] = -1; nf++;

        int64_t now = now_ms();
        int any_ssl_avail = 0;
        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &g_conns[i];
            if (c->st == ST_FREE) continue;
            int64_t lim = c->st == ST_HS ? HANDSHAKE_MS : c->ws_upgraded ? WS_IDLE_MS : HTTP_IDLE_MS;
            if (now - c->last_ms > lim) { conn_close(c); continue; }

            if ((c->st == ST_PEEK || (c->st == ST_PROXY && !c->cl_eof && c->c2b_n < sizeof c->c2b)) &&
                mbedtls_ssl_get_bytes_avail(&c->ssl) > 0) {
                any_ssl_avail = 1;
            }

            short ce = 0;
            if (c->st == ST_HS || c->st == ST_PEEK || c->st == ST_LOCAL_RESP) {
                ce = (c->ssl_want == 2) ? POLLOUT : POLLIN;
                if (c->st == ST_LOCAL_RESP && !c->ssl_want) ce = POLLOUT;
            } else {
                if (!c->cl_eof && c->c2b_n < sizeof c->c2b) ce |= POLLIN;
                if (c->b2c_n > 0) ce |= POLLOUT;
                if (c->ssl_want & 1) ce |= POLLIN;
                if (c->ssl_want & 2) ce |= POLLOUT;
            }
            if (ce) { pfds[nf].fd = c->cfd; pfds[nf].events = ce; pmap[nf] = i; nf++; }

            if (c->st == ST_PROXY && c->bfd >= 0) {
                short be = 0;
                if (!c->be_eof && c->b2c_n < sizeof c->b2c) be |= POLLIN;
                if (c->c2b_n > 0) be |= POLLOUT;
                if (be) { pfds[nf].fd = c->bfd; pfds[nf].events = be; pmap[nf] = i | 0x100; nf++; }
            }
        }

        int pr = poll(pfds, nf, any_ssl_avail ? 0 : 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        now = now_ms();
        if (pfds[0].revents & POLLIN) {
            for (;;) {
                struct sockaddr_in pa;
                socklen_t pl = sizeof pa;
                int cfd = accept4(lfd, (struct sockaddr *)&pa, &pl, SOCK_NONBLOCK | SOCK_CLOEXEC);
                if (cfd < 0) break;
                int slot = -1;
                for (int i = 0; i < MAX_CONNS; i++) if (g_conns[i].st == ST_FREE) { slot = i; break; }
                if (slot < 0) { close(cfd); continue; }
                set_nonblock(cfd);
                struct conn *c = &g_conns[slot];
                memset(c, 0, sizeof *c);
                c->st = ST_HS;
                c->cfd = cfd;
                c->bfd = -1;
                c->last_ms = now;
                if (pa.sin_family == AF_INET)
                    (void)inet_ntop(AF_INET, &pa.sin_addr, c->peer_ip, sizeof c->peer_ip);
                mbedtls_ssl_init(&c->ssl);
                c->cfg = g_cfg;
                c->cfg->refs++;
                if (mbedtls_ssl_setup(&c->ssl, &c->cfg->conf) != 0) { conn_close(c); continue; }
                mbedtls_ssl_set_bio(&c->ssl, &c->cfd, bio_send, bio_recv, NULL);
                conn_step(c, now);
            }
        }
        int stepped[MAX_CONNS];
        memset(stepped, 0, sizeof stepped);
        for (nfds_t k = 1; k < nf; k++) {
            if (!pfds[k].revents) continue;
            int idx = pmap[k] & 0xff;
            if (stepped[idx]) continue;
            stepped[idx] = 1;
            if (g_conns[idx].st != ST_FREE) conn_step(&g_conns[idx], now);
        }
        /* H-6: Step connections that still have buffered decrypted TLS plaintext so large POSTs never stall */
        for (int i = 0; i < MAX_CONNS; i++) {
            struct conn *c = &g_conns[i];
            if (stepped[i] || c->st == ST_FREE) continue;
            if ((c->st == ST_PEEK || (c->st == ST_PROXY && !c->cl_eof && c->c2b_n < sizeof c->c2b)) &&
                mbedtls_ssl_get_bytes_avail(&c->ssl) > 0) {
                conn_step(c, now);
            }
        }
    }

    for (int i = 0; i < MAX_CONNS; i++) conn_close(&g_conns[i]);
    close(lfd);
    free(g_ca_pem);
    tls_cfg_unref(g_cfg);
    mbedtls_platform_zeroize(g_peer_key, sizeof g_peer_key);
    mbedtls_ctr_drbg_free(&drbg);
    mbedtls_entropy_free(&entropy);
    return 0;
}
