/*
 * bindlocal.so ("netguard") - LD_PRELOAD shim for the vendor camera app (swann_2505ac).
 *
 *  1. bind():   the app's internal TCP services (2018, 8686, REST 85) are moved from
 *               INADDR_ANY to 127.0.0.1 - from the LAN only RTSP (554) stays reachable.
 *  2. connect() / sendto() / sendmsg():  any destination outside loopback, private LAN
 *               ranges (10/8, 172.16/12, 192.168/16), link-local, multicast/broadcast is
 *               refused with ENETUNREACH - a call-home block that does not depend on
 *               routing. Global IPv6 (2000::/3) is refused too.
 *  3. getaddrinfo() / gethostbyname():  every host-name lookup is refused (the camera
 *               has no DNS anyway); numeric addresses still work.
 *  4. ioctl() on /dev/gpio (vendor gpio_driver.ko, raw commands 0..6 with a struct
 *               {group, pin, val, both, rising}):  the app's "send me button signals"
 *               request (cmd 5) and every write to the status-light pins 19/21 (cmds 1/2/6)
 *               are swallowed. onvifd owns the reset button and the lights (sysfs); the app
 *               would otherwise start its own "discoverable" / factory-reset handling on a
 *               long press - whose reboot needs the removed cmd_exe, which leaves its event
 *               loop stuck (no more detections) until a power cycle.
 *  The app's UDP 9954 "OTA discover" listener is also kept on loopback (bind, as 1.).
 *  5. kill():   the app finds processes with `ps | grep <name>` and kills them in-process.
 *               It may not signal process groups / init (pid <= 1: all cctv-sd daemons share
 *               rcS's process group) or our network and control processes (wpa_supplicant,
 *               udhcpc, onvifd, svlogd, init scripts) - EPERM instead.
 *
 * Evidence: /tmp/callhome.json  {"blocked_connects":N,"blocked_dns":N,"hosts":[...],
 * "destinations":[...]} - rewritten only when something new is seen (bounded).
 *
 * Built without a C library: libc symbols resolve at load time from the camera's uClibc
 * (soft-float EABI, like the vendor userland):
 *   zig cc -target arm-linux-musleabi -mcpu=cortex_a7 -shared -fPIC -nostdlib -Os \
 *          -fno-unwind-tables -fno-asynchronous-unwind-tables -o bindlocal.so bindlocal.c
 */
typedef unsigned int socklen_t;
typedef unsigned int size_t;
typedef int ssize_t;
struct sockaddr { unsigned short sa_family; char sa_data[14]; };
struct sockaddr_in { unsigned short sin_family; unsigned short sin_port; unsigned int sin_addr; unsigned char pad[8]; };
struct sockaddr_in6 { unsigned short sin6_family; unsigned short sin6_port; unsigned int flow;
                      unsigned char addr[16]; unsigned int scope; };
struct msghdr { void *msg_name; socklen_t msg_namelen; /* rest unused */ };
struct addrinfo;
struct hostent;

#define AF_INET     2
#define AF_INET6    10
#define ENETUNREACH 101
#define EAI_NONAME  (-2)
#define O_WRONLY    01
#define O_CREAT     0100
#define O_TRUNC     01000
#define RTLD_NEXT   ((void *)-1L)

extern void *dlsym(void *handle, const char *name);
extern int *__errno_location(void);
extern int open(const char *path, int flags, ...);
extern ssize_t write(int fd, const void *buf, size_t n);
extern int close(int fd);
extern int rename(const char *from, const char *to);
extern ssize_t readlink(const char *path, char *buf, size_t n);
extern ssize_t read(int fd, void *buf, size_t n);
#define EPERM 1
#define O_RDONLY 0

/* ------------------------------------------------------------ policy */
static unsigned short swap16(unsigned short v) { return (unsigned short)((v >> 8) | (v << 8)); }

static int local_only_port(unsigned short port_be) {
    unsigned short p = swap16(port_be);
    return p == 2018 || p == 8686 || p == 85 || p == 9954;
}

/* "/proc/<n>/<leaf>" into path (no libc formatting in this shim) */
static void proc_path(char *path, unsigned int v, const char *leaf) {
    const char *pre = "/proc/";
    char t[12];
    int n = 0, i = 0;
    while (pre[n]) { path[n] = pre[n]; n++; }
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v && i < 11);
    while (i) path[n++] = t[--i];
    path[n++] = '/';
    while (*leaf) path[n++] = *leaf++;
    path[n] = 0;
}

static int contains(const char *hay, int n, const char *needle) {
    int m = 0;
    while (needle[m]) m++;
    for (int i = 0; i + m <= n; i++) {
        int j = 0;
        while (j < m && hay[i + j] == needle[j]) j++;
        if (j == m) return 1;
    }
    return 0;
}

/* may the app signal this pid? not groups/init, not our network / control processes */
static int protected_pid(int pid) {
    static const char *keep[] = { "wpa_supplicant", "udhcpc", "onvifd", "svlogd", "/etc/init.d/" };
    if (pid <= 1) return 1;
    char path[40], cmd[256];
    proc_path(path, (unsigned int)pid, "cmdline");
    int fd = open(path, O_RDONLY);
    if (fd < 0) return 0;                                   /* gone: nothing to protect */
    ssize_t r = read(fd, cmd, sizeof cmd);
    close(fd);
    if (r <= 0) return 0;                                   /* kernel thread / zombie */
    for (unsigned int i = 0; i < sizeof keep / sizeof *keep; i++)
        if (contains(cmd, (int)r, keep[i])) return 1;
    return 0;
}

/* is fd the vendor GPIO device? (readlink /proc/self/fd/N == "/dev/gpio") */
static int is_gpio_fd(int fd) {
    char path[32] = "/proc/self/fd/", t[12], link[16];
    int i = 0, n = 14;
    if (fd < 0) return 0;
    unsigned int v = (unsigned int)fd;
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v && i < 11);
    while (i) path[n++] = t[--i];
    path[n] = 0;
    ssize_t r = readlink(path, link, sizeof link);
    if (r != 9) return 0;
    const char *want = "/dev/gpio";
    for (int k = 0; k < 9; k++) if (link[k] != want[k]) return 0;
    return 1;
}

static int allowed_v4(unsigned int a) {                    /* a: network byte order, LE host */
    unsigned int b0 = a & 0xff, b1 = (a >> 8) & 0xff;
    return a == 0 || b0 == 127 || b0 == 10 || (b0 == 172 && (b1 & 0xf0) == 16) ||
           (b0 == 192 && b1 == 168) || (b0 == 169 && b1 == 254) || b0 >= 224;
}

static int allowed_addr(const struct sockaddr *sa, socklen_t len) {
    if (!sa) return 1;
    if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in))
        return allowed_v4(((const struct sockaddr_in *)sa)->sin_addr);
    if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const unsigned char *x = ((const struct sockaddr_in6 *)sa)->addr;
        int mapped = 1;                                     /* ::ffff:a.b.c.d */
        for (int i = 0; i < 10; i++) if (x[i]) mapped = 0;
        if (mapped && x[10] == 0xff && x[11] == 0xff)
            return allowed_v4((unsigned int)x[12] | (unsigned int)x[13] << 8 |
                              (unsigned int)x[14] << 16 | (unsigned int)x[15] << 24);
        return (x[0] & 0xe0) != 0x20;                      /* refuse global unicast 2000::/3 */
    }
    return 1;                                              /* AF_UNIX etc. */
}

/* ------------------------------------------------------------ evidence */
static volatile int lock;
static unsigned int n_conn, n_dns;
static char hosts[8][64];
static int nhosts;
static unsigned int dst_ip[8];
static unsigned short dst_port[8];
static int ndst;

struct out { char b[1400]; int n; };
static void put(struct out *o, const char *s) { while (*s && o->n < (int)sizeof o->b - 1) o->b[o->n++] = *s++; }
static void put_uint(struct out *o, unsigned int v) {
    char t[12];
    int i = 0;
    do { t[i++] = (char)('0' + v % 10); v /= 10; } while (v && i < 11);
    while (i && o->n < (int)sizeof o->b - 1) o->b[o->n++] = t[--i];
}

static void save(void) {
    struct out o;
    o.n = 0;
    put(&o, "{\"blocked_connects\":");
    put_uint(&o, n_conn);
    put(&o, ",\"blocked_dns\":");
    put_uint(&o, n_dns);
    put(&o, ",\"hosts\":[");
    for (int i = 0; i < nhosts; i++) { put(&o, i ? ",\"" : "\""); put(&o, hosts[i]); put(&o, "\""); }
    put(&o, "],\"destinations\":[");
    for (int i = 0; i < ndst; i++) {
        unsigned int a = dst_ip[i];
        put(&o, i ? ",\"" : "\"");
        put_uint(&o, a & 0xff); put(&o, ".");
        put_uint(&o, (a >> 8) & 0xff); put(&o, ".");
        put_uint(&o, (a >> 16) & 0xff); put(&o, ".");
        put_uint(&o, a >> 24); put(&o, ":");
        put_uint(&o, swap16(dst_port[i]));
        put(&o, "\"");
    }
    put(&o, "]}\n");
    int fd = open("/tmp/callhome.json.tmp", O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd >= 0) {
        write(fd, o.b, (size_t)o.n);
        close(fd);
        rename("/tmp/callhome.json.tmp", "/tmp/callhome.json");
    }
}

static int is_pow2(unsigned int v) { return v && !(v & (v - 1)); }

static void record_dest(const struct sockaddr *sa) {
    while (__sync_lock_test_and_set(&lock, 1)) {}
    unsigned int c = ++n_conn;
    int changed = is_pow2(c);
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)sa;
        int seen = 0;
        for (int i = 0; i < ndst; i++) if (dst_ip[i] == in->sin_addr && dst_port[i] == in->sin_port) seen = 1;
        if (!seen && ndst < 8) { dst_ip[ndst] = in->sin_addr; dst_port[ndst] = in->sin_port; ndst++; changed = 1; }
    }
    if (changed) save();
    __sync_lock_release(&lock);
}

static void record_host(const char *name) {
    while (__sync_lock_test_and_set(&lock, 1)) {}
    unsigned int c = ++n_dns;
    int changed = is_pow2(c);
    char clean[64];
    int k = 0;
    for (const char *p = name; *p && k < 63; p++) {
        char ch = *p;
        if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') ||
            ch == '.' || ch == '-' || ch == '_') clean[k++] = ch;
    }
    clean[k] = 0;
    int seen = 0;
    for (int i = 0; i < nhosts && !seen; i++) {
        int j = 0;
        while (hosts[i][j] && hosts[i][j] == clean[j]) j++;
        if (hosts[i][j] == 0 && clean[j] == 0) seen = 1;
    }
    if (!seen && nhosts < 8) {
        for (int j = 0; j <= k; j++) hosts[nhosts][j] = clean[j];
        nhosts++;
        changed = 1;
    }
    if (changed) save();
    __sync_lock_release(&lock);
}

static int is_hostname(const char *n) {                   /* letters => a name, not a literal */
    if (!n) return 0;
    const char *l = "localhost";
    int j = 0;
    while (n[j] && n[j] == l[j]) j++;
    if (!n[j] && !l[j]) return 0;
    for (; *n; n++) if ((*n >= 'a' && *n <= 'z') || (*n >= 'A' && *n <= 'Z')) return 1;
    return 0;
}

/* ------------------------------------------------------------ wrappers */
typedef int (*fn_bind)(int, const struct sockaddr *, socklen_t);
typedef int (*fn_connect)(int, const struct sockaddr *, socklen_t);
typedef ssize_t (*fn_sendto)(int, const void *, size_t, int, const struct sockaddr *, socklen_t);
typedef ssize_t (*fn_sendmsg)(int, const struct msghdr *, int);
typedef int (*fn_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
typedef struct hostent *(*fn_gethostbyname)(const char *);
typedef int (*fn_ioctl)(int, unsigned long, void *);
typedef int (*fn_kill)(int, int);
#define REAL(name) static fn_##name real_##name; if (!real_##name) real_##name = (fn_##name)dlsym(RTLD_NEXT, #name)

__attribute__((visibility("default")))
int bind(int fd, const struct sockaddr *addr, socklen_t len) {
    REAL(bind);
    if (!real_bind) return -1;
    if (addr && len >= sizeof(struct sockaddr_in) && addr->sa_family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)addr;
        if (in->sin_addr == 0 && local_only_port(in->sin_port)) {
            struct sockaddr_in lo;
            lo.sin_family = in->sin_family;
            lo.sin_port = in->sin_port;
            lo.sin_addr = 0x0100007fu;                      /* 127.0.0.1 */
            for (int i = 0; i < 8; i++) lo.pad[i] = 0;
            return real_bind(fd, (const struct sockaddr *)&lo, sizeof lo);
        }
    }
    return real_bind(fd, addr, len);
}

__attribute__((visibility("default")))
int connect(int fd, const struct sockaddr *addr, socklen_t len) {
    REAL(connect);
    if (!real_connect) return -1;
    if (!allowed_addr(addr, len)) { record_dest(addr); *__errno_location() = ENETUNREACH; return -1; }
    return real_connect(fd, addr, len);
}

__attribute__((visibility("default")))
ssize_t sendto(int fd, const void *buf, size_t n, int flags, const struct sockaddr *addr, socklen_t len) {
    REAL(sendto);
    if (!real_sendto) return -1;
    if (addr && !allowed_addr(addr, len)) { record_dest(addr); *__errno_location() = ENETUNREACH; return -1; }
    return real_sendto(fd, buf, n, flags, addr, len);
}

__attribute__((visibility("default")))
ssize_t sendmsg(int fd, const struct msghdr *msg, int flags) {
    REAL(sendmsg);
    if (!real_sendmsg) return -1;
    if (msg && msg->msg_name && !allowed_addr((const struct sockaddr *)msg->msg_name, msg->msg_namelen)) {
        record_dest((const struct sockaddr *)msg->msg_name);
        *__errno_location() = ENETUNREACH;
        return -1;
    }
    return real_sendmsg(fd, msg, flags);
}

__attribute__((visibility("default")))
int getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    REAL(getaddrinfo);
    if (is_hostname(node)) { record_host(node); return EAI_NONAME; }
    return real_getaddrinfo ? real_getaddrinfo(node, service, hints, res) : EAI_NONAME;
}

__attribute__((visibility("default")))
struct hostent *gethostbyname(const char *name) {
    REAL(gethostbyname);
    if (is_hostname(name)) { record_host(name); return 0; }
    return real_gethostbyname ? real_gethostbyname(name) : 0;
}

/* ioctl(fd, req, arg): ARM EABI passes the variadic third argument like a normal one */
__attribute__((visibility("default")))
int ioctl(int fd, unsigned long req, void *arg) {
    REAL(ioctl);
    if (!real_ioctl) return -1;
    if ((req == 5 || req == 1 || req == 2 || req == 6) && is_gpio_fd(fd)) {
        if (req == 5) return 0;                             /* no button signals for the app */
        unsigned int pin = arg ? ((const unsigned int *)arg)[1] : 0;
        if (pin == 19 || pin == 21) return 0;               /* status lights belong to onvifd */
    }
    return real_ioctl(fd, req, arg);
}

__attribute__((visibility("default")))
int kill(int pid, int sig) {
    REAL(kill);
    if (!real_kill) return -1;
    if (sig != 0 && protected_pid(pid)) { *__errno_location() = EPERM; return -1; }
    return real_kill(pid, sig);
}
