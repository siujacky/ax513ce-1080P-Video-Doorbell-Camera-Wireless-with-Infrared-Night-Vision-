/*
 * gpio_min - sysfs GPIO pins, a debounced push button with long-press timing, and LED
 * blink patterns (cctv-sd camera: button GPIO 16, red LED GPIO 19, blue LED GPIO 21).
 *
 * Single-threaded and malloc-free. Nothing reads a clock: the caller passes monotonic
 * milliseconds (now_ms) and calls button_poll()/led_tick() from its poll() loop. Elapsed
 * times are computed modulo the width of long, so a 32-bit millisecond counter that wraps
 * (every 24.8 days on the camera) is handled.
 *
 * Pins use the kernel's legacy sysfs interface: <root>/export and <root>/gpioN/{direction,value}.
 * The value file of every pin used stays open (one fd per pin, at most GPIO_MIN_PINS pins).
 * Functions returning int give -1 with errno set on failure; the first I/O error of each
 * pin and every setup failure is logged once through cctv_log().
 *
 * Typical loop:
 *     button_init(&btn, 16, active_low);  led_add(19, 0);  led_add(21, 0);
 *     for (;;) {
 *         long now = now_ms(), held;
 *         enum button_event ev = button_poll(&btn, now, &held);
 *         if (ev == BUTTON_HELD && held >= 5000) led_set(21, LED_BLINK_FAST, now);
 *         if (ev == BUTTON_UP) { act on held: < 5000 / >= 5000 / >= 15000 ... }
 *         led_tick(now);
 *         long to = led_next_ms(now);                 // -1: nothing blinking
 *         poll(fds, nfds, to >= 0 && to < 100 ? (int)to : 100);
 *     }
 */
#ifndef GPIO_MIN_H
#define GPIO_MIN_H

#define GPIO_MIN_PINS      16       /* distinct pins with a cached value fd (reset by gpio_init) */
#define GPIO_MIN_LEDS      4        /* LEDs led_add() accepts */
#define GPIO_MIN_MAX_NUM   65535    /* highest GPIO number accepted */
#define BUTTON_DEBOUNCE_MS 40

#if defined(__GNUC__)
__attribute__((format(printf, 1, 2)))
#endif
void cctv_log(const char *fmt, ...);            /* implemented by the daemon */

/* ---------------------------------------------------------------- raw pins
 * Levels are the raw sysfs values (0/1); polarity is handled by the button/LED layer. */

/* Set the sysfs directory ("/sys/class/gpio", which is also the default) and reset the
 * module: closes all cached fds and forgets all LEDs. -1 (nothing changed) for NULL, ""
 * or 128+ characters; -1 if it is not a directory (the path is still kept, so later calls
 * simply fail, or start working if it appears). Trailing slashes are ignored. */
int  gpio_init(const char *sysfs_root);

/* Export pin n. 0 if gpioN already exists, the export write succeeded, or the write failed
 * with EBUSY because the pin got exported meanwhile. EBUSY without a gpioN directory (pin
 * claimed by a kernel driver) is an error. */
int  gpio_export(int n);

/* out == 0: input. out != 0: output driving `initial` (written as "high"/"low", which is
 * glitch-free, then the value file is written so the write cache knows the level). */
int  gpio_set_dir(int n, int out, int initial);

/* Current level 0/1, -1 on error. A failed read is retried once on a reopened fd. */
int  gpio_read(int n);

/* Drive level v (non-zero = 1). Skips the write if v is the level last written
 * successfully (the cache does not notice other programs writing the pin). */
int  gpio_write(int n, int v);

/* ------------------------------------------------------------- push button
 * Fields are internal state (read-only for the caller): stable = debounced level
 * (1 = pressed, -1 = not polled yet), raw = last sample, held = 1 while a press is being
 * reported, -1 while ignoring a press that was already there at the first poll. */
struct button { int gpio, active_low, stable, raw, held; long changed_ms, pressed_ms; };
enum button_event { BUTTON_NONE = 0, BUTTON_DOWN, BUTTON_HELD, BUTTON_UP };

/* Also exports the pin and makes it an input; a pin whose direction already reads "in"
 * gets no sysfs write at all. A failure is logged; the button then reads as not pressed. */
void button_init(struct button *b, int gpio, int active_low);

/* Call every ~50-100 ms (at most 250 ms: a tap shorter than the poll interval can be
 * missed). A level must persist BUTTON_DEBOUNCE_MS (two samples at least) to count.
 * BUTTON_DOWN once per press, BUTTON_HELD on every later poll while pressed, BUTTON_UP
 * once on release. *held_ms (may be NULL) = time held so far / in total, measured from
 * the first pressed sample to the first released sample; it never decreases during a
 * press and UP reports at least the last HELD value. Read errors count as not pressed.
 * A button already pressed at the first poll yields BUTTON_NONE until it was released. */
enum button_event button_poll(struct button *b, long now_ms, long *held_ms);

/* --------------------------------------------------------------------- LEDs */
enum led_pattern {
    LED_OFF = 0,
    LED_ON,
    LED_BLINK_SLOW,     /* 1 Hz, 50 % */
    LED_BLINK_FAST,     /* 4 Hz, 50 % */
    LED_HEARTBEAT,      /* 100 ms on every 2 s */
    LED_DOUBLE          /* two 100 ms blinks (100 ms apart) every 2 s */
};

/* Register an LED (up to GPIO_MIN_LEDS; again for the same pin just re-initialises it):
 * exports the pin and makes it an output, off, pattern LED_OFF. */
int  led_add(int gpio, int active_low);

/* Change the pattern; a blink pattern starts lit at now_ms and the LED is updated at
 * once. Setting the pattern the LED already has changes nothing (keeps the phase), so
 * this may be called on every loop iteration; set LED_OFF first to restart a pattern.
 * Unknown pattern values mean LED_OFF. */
void led_set(int gpio, enum led_pattern p, long now_ms);

/* Drive all LEDs for now_ms; only level changes reach sysfs. */
void led_tick(long now_ms);

/* ms until the next LED level change (>= 1), -1 if no LED is blinking: cap the poll()
 * timeout with it and call led_tick() after poll() to get accurate blink timing. now_ms
 * may be later than the last led_tick(): a change that fell in between is due already and
 * gives 1 (the levels on the pins are the ones of the last led_tick()/led_set()). */
long led_next_ms(long now_ms);

#endif
