/* SPDX-License-Identifier: MIT */
/*
 * xr806_rf433_ev1527.c - EV1527 / HS1527 433.92 MHz OOK/ASK pulse-train encoder.
 *
 * Frame layout (24 bits MSB-first: 20-bit address + 4-bit key, followed by sync pulse):
 *   - Bit '0' : HIGH for 1*T, LOW for 3*T
 *   - Bit '1' : HIGH for 3*T, LOW for 1*T
 *   - Sync    : HIGH for 1*T, LOW for 31*T
 * Typical T = 350 us (valid 200..600 us); repeats = 6..12.
 */
#include "xr806_eonet_proto.h"

int xr806_rf433_ev1527_tx(const xr806_rf433_tx_t *req, xr806_rf433_emit_fn emit, void *ctx) {
    if (!req || !emit) return -1;
    uint32_t T = req->pulse_us;
    if (T < 150u || T > 1000u) T = 350u;
    uint8_t reps = req->repeats;
    if (reps == 0u) reps = 8u;
    if (reps > 32u) reps = 32u;

    uint32_t code = req->code24 & 0x00FFFFFFu;
    for (uint8_t r = 0; r < reps; r++) {
        for (int bit = 23; bit >= 0; bit--) {
            if ((code >> bit) & 1u) {
                emit(1, 3u * T, ctx);
                emit(0, 1u * T, ctx);
            } else {
                emit(1, 1u * T, ctx);
                emit(0, 3u * T, ctx);
            }
        }
        /* Trailing sync pulse: 1T HIGH + 31T LOW */
        emit(1, 1u * T, ctx);
        emit(0, 31u * T, ctx);
    }
    emit(0, 0u, ctx); /* Guarantee RF TX carrier OFF at idle */
    return (int)reps;
}
