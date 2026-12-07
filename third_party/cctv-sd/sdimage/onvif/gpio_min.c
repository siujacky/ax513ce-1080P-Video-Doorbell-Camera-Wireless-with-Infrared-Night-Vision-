/*
 * gpio_min - sysfs GPIO, debounced button, LED patterns. See gpio_min.h.
 *
 * sysfs details relied on:
 *  - gpioN/value regenerates its text ("0\n" / "1\n") on every read at offset 0, so the fd
 *    is kept open and re-read with pread(.., 0); writes ignore the offset, pwrite(.., 0)
 *    keeps a plain file (tests) in step.
 *  - writing "high"/"low" to gpioN/direction switches to output already driving that
 *    level; plain "out" drives low first, glitching a pin that is high (e.g. a power enable).
 *  - export of a pin that is already requested fails with EBUSY.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "gpio_min.h"

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PATH_LEN 192            /* root (< 128) + "/gpio65535/direction" always fits */

static char g_root[128] = "/sys/class/gpio";

static struct pin {
    int gpio, fd;
    int last;                   /* level last written successfully, -1 = unknown */
    int logged;                 /* an I/O error was logged (once per pin) */
} pins[GPIO_MIN_PINS];
static int npins;

static struct led {
    int gpio, active_low, pattern;
    int shown;                  /* lit (1) or dark (0): the level led_drive() last drove */
    unsigned long start;        /* now_ms at pattern start; unsigned so it wraps cleanly */
} leds[GPIO_MIN_LEDS];
static int nleds;

/* now - then, correct across wrap-around of the millisecond counter */
static long ms_since(long now, long then) {
    unsigned long d = (unsigned long)now - (unsigned long)then;
    return d <= (unsigned long)LONG_MAX ? (long)d : -(long)(~d) - 1;
}

static void log_errno(int gpio, const char *what) {
    int e = errno;
    cctv_log("gpio%d: %s failed: %s", gpio, what, strerror(e));
    errno = e;
}

static void close_keep_errno(int fd) {
    int e = errno;
    close(fd);
    errno = e;
}

/* <root>/gpioN<leaf>; checks n */
static int gpio_path(char *out, int n, const char *leaf) {
    if (n < 0 || n > GPIO_MIN_MAX_NUM) { errno = EINVAL; return -1; }
    int w = snprintf(out, PATH_LEN, "%s/gpio%d%s", g_root, n, leaf);
    if (w < 0 || w >= PATH_LEN) { errno = ENAMETOOLONG; return -1; }
    return 0;
}

/* write a short string to a sysfs attribute with a single write(); O_TRUNC is ignored by
 * sysfs (as for "echo in > direction") and keeps a plain file exact */
static int write_attr(const char *path, const char *s) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t len = strlen(s);
    ssize_t w = write(fd, s, len);
    if (w >= 0 && (size_t)w != len) errno = EIO;
    close_keep_errno(fd);
    return w >= 0 && (size_t)w == len ? 0 : -1;
}

/* ================================================================= pins */
static struct pin *pin_find(int n) {
    for (int i = 0; i < npins; i++)
        if (pins[i].gpio == n) return &pins[i];
    return NULL;
}

static struct pin *pin_get(int n) {
    if (n < 0 || n > GPIO_MIN_MAX_NUM) { errno = EINVAL; return NULL; }
    struct pin *p = pin_find(n);
    if (p) return p;
    if (npins == GPIO_MIN_PINS) { errno = ENOSPC; return NULL; }
    p = &pins[npins++];
    *p = (struct pin){ .gpio = n, .fd = -1, .last = -1 };
    return p;
}

static int pin_open(struct pin *p) {
    char path[PATH_LEN];
    if (gpio_path(path, p->gpio, "/value") < 0) return -1;
    p->fd = open(path, O_RDWR | O_CLOEXEC);
    if (p->fd < 0 && (errno == EACCES || errno == EPERM || errno == EROFS))
        p->fd = open(path, O_RDONLY | O_CLOEXEC);          /* reading still works */
    return p->fd < 0 ? -1 : 0;
}

static void pin_close(struct pin *p) {
    if (p->fd >= 0) close_keep_errno(p->fd);
    p->fd = -1;
}

static void pin_failed(struct pin *p, const char *what) {   /* logs the first error only */
    if (p->logged) return;
    p->logged = 1;
    log_errno(p->gpio, what);
}

int gpio_init(const char *sysfs_root) {
    size_t len = sysfs_root ? strnlen(sysfs_root, sizeof g_root) : 0;
    if (len == sizeof g_root) { errno = ENAMETOOLONG; return -1; }
    while (len > 1 && sysfs_root[len - 1] == '/') len--;   /* "/sys/class/gpio/" */
    if (len == 0) { errno = EINVAL; return -1; }
    for (int i = 0; i < npins; i++) pin_close(&pins[i]);
    npins = nleds = 0;
    memcpy(g_root, sysfs_root, len);
    g_root[len] = 0;
    struct stat st;
    if (stat(g_root, &st) == 0) {
        if (S_ISDIR(st.st_mode)) return 0;
        errno = ENOTDIR;
    }
    int e = errno;
    cctv_log("gpio: %s: %s", g_root, strerror(e));
    errno = e;
    return -1;
}

int gpio_export(int n) {
    char dir[PATH_LEN], path[PATH_LEN], num[12];
    if (gpio_path(dir, n, "") < 0) return -1;
    if (access(dir, F_OK) == 0) return 0;                  /* already exported */
    snprintf(path, sizeof path, "%s/export", g_root);
    snprintf(num, sizeof num, "%d", n);
    if (write_attr(path, num) == 0) return 0;
    int e = errno;
    if (e == EBUSY && access(dir, F_OK) == 0) return 0;    /* exported meanwhile */
    errno = e;
    return -1;
}

int gpio_set_dir(int n, int out, int initial) {
    char path[PATH_LEN];
    if (gpio_path(path, n, "/direction") < 0) return -1;
    if (write_attr(path, !out ? "in" : initial ? "high" : "low") < 0) return -1;
    struct pin *p = pin_find(n);
    if (p) p->last = -1;                                   /* level changed under the cache */
    return out ? gpio_write(n, initial) : 0;
}

int gpio_read(int n) {
    struct pin *p = pin_get(n);
    if (!p) return -1;
    for (int attempt = 0; attempt < 2; attempt++) {        /* the retry uses a fresh fd */
        if (p->fd < 0 && pin_open(p) < 0) break;
        char b[4];
        ssize_t r = pread(p->fd, b, sizeof b, 0);
        if (r >= 1 && (b[0] == '0' || b[0] == '1') && (r == 1 || b[1] == '\n'))
            return b[0] - '0';
        if (r >= 0) errno = EIO;                           /* empty, or not "0"/"1" */
        pin_close(p);
    }
    pin_failed(p, "read");
    return -1;
}

int gpio_write(int n, int v) {
    struct pin *p = pin_get(n);
    if (!p) return -1;
    v = v != 0;
    if (p->last == v) return 0;                            /* unchanged: no sysfs write */
    for (int attempt = 0; attempt < 2; attempt++) {
        if (p->fd < 0 && pin_open(p) < 0) break;
        ssize_t w = pwrite(p->fd, v ? "1" : "0", 1, 0);
        if (w == 1) { p->last = v; return 0; }
        if (w >= 0) errno = EIO;
        pin_close(p);
    }
    p->last = -1;
    pin_failed(p, "write");
    return -1;
}

/* =============================================================== button */
/* 1 if gpioN/direction reads "in" (the kernel shows "in\n" or "out\n") */
static int dir_is_input(int n) {
    char path[PATH_LEN], b[4];
    if (gpio_path(path, n, "/direction") < 0) return 0;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    ssize_t r = read(fd, b, sizeof b);
    close(fd);
    return r >= 2 && b[0] == 'i' && b[1] == 'n' && (r == 2 || b[2] == '\n');
}

void button_init(struct button *b, int gpio, int active_low) {
    if (!b) return;
    memset(b, 0, sizeof *b);
    b->gpio = gpio;
    b->active_low = active_low != 0;
    b->stable = b->raw = -1;                               /* unknown until the first poll */
    /* a pin that already is an input is not written at all: the camera's button is one
     * (S04gpio) with the vendor gpio_driver.ko's IRQ on it */
    if (gpio_export(gpio) < 0 || (!dir_is_input(gpio) && gpio_set_dir(gpio, 0, 0) < 0))
        log_errno(gpio, "button setup");
}

enum button_event button_poll(struct button *b, long now_ms, long *held_ms) {
    long dummy;
    if (!held_ms) held_ms = &dummy;
    *held_ms = 0;
    if (!b) return BUTTON_NONE;
    int v = gpio_read(b->gpio);
    int level = v < 0 ? 0 : v ^ b->active_low;             /* read error = not pressed */
    if (b->stable < 0) {                                   /* first poll */
        b->stable = b->raw = level;
        b->changed_ms = now_ms;
        b->held = level ? -1 : 0;                          /* pressed at boot: ignore it */
        return BUTTON_NONE;
    }
    if (level != b->raw) { b->raw = level; b->changed_ms = now_ms; }
    if (b->raw != b->stable && ms_since(now_ms, b->changed_ms) >= BUTTON_DEBOUNCE_MS) {
        b->stable = b->raw;
        if (b->held < 0) {                                 /* the boot-time press */
            if (!b->stable) b->held = 0;                   /* released: armed from now on */
            return BUTTON_NONE;
        }
        if (b->stable) {
            b->held = 1;
            b->pressed_ms = b->changed_ms;                 /* first pressed sample */
            *held_ms = ms_since(now_ms, b->pressed_ms);
            return BUTTON_DOWN;
        }
        b->held = 0;
        *held_ms = ms_since(b->changed_ms, b->pressed_ms); /* up to the first released sample */
        return BUTTON_UP;
    }
    if (b->held > 0) {
        /* while a release is being debounced the clock stops at its first sample, so the
         * value never decreases and BUTTON_UP reports at least the last BUTTON_HELD value */
        *held_ms = ms_since(b->raw != b->stable ? b->changed_ms : now_ms, b->pressed_ms);
        return BUTTON_HELD;
    }
    return BUTTON_NONE;
}

/* ================================================================= LEDs */
/* blink patterns: lit at the start of the cycle, toggling at each listed time (ms);
 * the last entry is the cycle length. LED_OFF / LED_ON rows stay empty. */
static const unsigned short led_edges[][4] = {
    [LED_BLINK_SLOW] = { 500, 1000 },
    [LED_BLINK_FAST] = { 125, 250 },
    [LED_HEARTBEAT]  = { 100, 2000 },
    [LED_DOUBLE]     = { 100, 200, 300, 2000 },
};

/* 1 if l is lit at now_ms; *next = ms until that changes, -1 if steady */
static int led_level(struct led *l, long now_ms, long *next) {
    const unsigned short *e = led_edges[l->pattern];
    *next = -1;
    if (l->pattern == LED_ON) return 1;
    if (!e[0]) return 0;
    int n = 1;
    while (n < 4 && e[n]) n++;
    unsigned long period = e[n - 1];
    unsigned long t = (unsigned long)now_ms - l->start;
    if (t > (unsigned long)LONG_MAX) {                     /* now_ms before the start */
        t = 0;
    } else if (t >= period) {
        /* move the start forward by whole cycles: t stays small, so the phase is still
         * right after the (32-bit on the camera) millisecond counter wraps */
        l->start += t - t % period;
        t %= period;
    }
    int on = 1;
    for (int i = 0; i < n; i++) {
        if (t < e[i]) { *next = (long)(e[i] - t); break; }
        on = !on;
    }
    return on;
}

static struct led *led_find(int gpio) {
    for (int i = 0; i < nleds; i++)
        if (leds[i].gpio == gpio) return &leds[i];
    return NULL;
}

static void led_drive(struct led *l, long now_ms) {
    long next;
    l->shown = led_level(l, now_ms, &next);    /* set even if the write fails: a failing pin
                                                  is retried by led_tick(), not by a 1 ms loop */
    gpio_write(l->gpio, l->shown ^ l->active_low);
}

int led_add(int gpio, int active_low) {
    struct led *l = led_find(gpio);
    active_low = active_low != 0;
    if (!l && nleds == GPIO_MIN_LEDS) {
        errno = ENOSPC;
    } else if (gpio_export(gpio) == 0 && gpio_set_dir(gpio, 1, active_low) == 0) {
        if (!l) l = &leds[nleds++];
        *l = (struct led){ .gpio = gpio, .active_low = active_low, .pattern = LED_OFF };
        return 0;
    }
    log_errno(gpio, "LED setup");
    return -1;
}

void led_set(int gpio, enum led_pattern p, long now_ms) {
    struct led *l = led_find(gpio);
    if (!l) return;
    int pat = (unsigned)p <= LED_DOUBLE ? (int)p : LED_OFF;
    if (pat == l->pattern) return;                         /* same pattern: keep the phase */
    l->pattern = pat;
    l->start = (unsigned long)now_ms;
    led_drive(l, now_ms);
}

void led_tick(long now_ms) {
    for (int i = 0; i < nleds; i++) led_drive(&leds[i], now_ms);
}

/* An edge between the last led_tick() and now_ms (onvifd ticks with the time taken at the
 * top of its loop, then asks with a fresher one) is a change that is already due: 1, so the
 * caller wakes up at once and ticks. Counting from now_ms instead would skip that edge and
 * leave the LED wrong until the edge after it (a whole 125 ms phase of LED_BLINK_FAST). */
long led_next_ms(long now_ms) {
    long best = -1;
    for (int i = 0; i < nleds; i++) {
        long next;
        if (led_level(&leds[i], now_ms, &next) != leds[i].shown) return 1;
        if (next >= 0 && (best < 0 || next < best)) best = next;
    }
    return best;
}
