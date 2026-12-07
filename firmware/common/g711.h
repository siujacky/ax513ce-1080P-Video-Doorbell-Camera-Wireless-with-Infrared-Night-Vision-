/* SPDX-License-Identifier: MIT */
/*
 * g711.h - ITU-T G.711 mu-law (PCMU) <-> linear 16-bit PCM codec (header-only).
 */
#ifndef AX513_G711_H
#define AX513_G711_H

#include <stddef.h>
#include <stdint.h>

static inline uint8_t ax513_pcm16_to_ulaw(int16_t sample) {
    static const int16_t seg_end[8] = {
        0x00FF, 0x01FF, 0x03FF, 0x07FF, 0x0FFF, 0x1FFF, 0x3FFF, 0x7FFF
    };
    int32_t pcm = sample;
    uint8_t mask;
    if (pcm < 0) {
        pcm = -pcm;
        mask = 0x7Fu;
    } else {
        mask = 0xFFu;
    }
    if (pcm > 32635) pcm = 32635;
    pcm += 0x84; /* bias = 132 */
    int seg = 0;
    while (seg < 8 && pcm > seg_end[seg]) seg++;
    if (seg >= 8) return (uint8_t)(0x7Fu ^ mask);
    uint8_t uval = (uint8_t)((seg << 4) | ((pcm >> (seg + 3)) & 0x0F));
    return (uint8_t)(uval ^ mask);
}

static inline int16_t ax513_ulaw_to_pcm16(uint8_t uval) {
    uval = (uint8_t)~uval;
    int t = ((uval & 0x0F) << 3) + 0x84;
    t <<= ((unsigned)(uval & 0x70) >> 4);
    return (int16_t)((uval & 0x80) ? (0x84 - t) : (t - 0x84));
}

static inline void ax513_pcm16_to_ulaw_buf(const int16_t *in, uint8_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = ax513_pcm16_to_ulaw(in[i]);
}

static inline void ax513_ulaw_to_pcm16_buf(const uint8_t *in, int16_t *out, size_t n) {
    for (size_t i = 0; i < n; i++) out[i] = ax513_ulaw_to_pcm16(in[i]);
}

#endif /* AX513_G711_H */
