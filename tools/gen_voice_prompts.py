#!/usr/bin/env python3
"""Generate silky-smooth 16 kHz mono G.711 mu-law (.ulaw, "AX16" header) voice prompts for AX513CE.

Uses Windows SAPI5 natural female voice (Microsoft Zira Desktop) at 16 kHz wideband, mastered
through a clean biquad DSP chain (140 Hz Butterworth HPF + 6.2 kHz Butterworth LPF + gentle
soft-knee limiter + 20 ms raised-cosine fades) for smooth, warm, click-free micro-speaker output.
"""
from __future__ import annotations

import math
import struct
import subprocess
import tempfile
import wave
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "firmware" / "voice"
SR = 16000
FRAME_SMP = 320  # 20 ms @ 16 kHz
AX16_MAGIC = b"AX16"

VOICE_PROMPTS = [
    ("power_up.ulaw",      "Doorbell ready.",                                      False),
    ("setup_mode.ulaw",    "Setup mode. Looking for Wi-Fi Q R code.",              False),
    ("no_wifi_setup.ulaw", "No Wi-Fi. Please enter setup mode.",                   False),
    ("looking_qr.ulaw",    "Looking for Q R code.",                                False),
    ("qr_received.ulaw",   "Wi-Fi settings received. Connecting.",                 False),
    ("connected.ulaw",     "Wi-Fi connected. Setup complete.",                     False),
    ("wifi_failed.ulaw",   "Wi-Fi connection failed. Please try again.",           False),
    ("ip_prefix.ulaw",     "Wi-Fi connected. I P address is",                      True),
    ("ip_repeat.ulaw",     "Repeat. I P address is",                               True),
    ("ip_addr.ulaw",       "I P address is",                                       True),
    ("dot.ulaw",           "dot",                                                  True),
    ("d0.ulaw",            "zero",                                                 True),
    ("d1.ulaw",            "one",                                                  True),
    ("d2.ulaw",            "two",                                                  True),
    ("d3.ulaw",            "three",                                                True),
    ("d4.ulaw",            "four",                                                 True),
    ("d5.ulaw",            "five",                                                 True),
    ("d6.ulaw",            "six",                                                  True),
    ("d7.ulaw",            "seven",                                                True),
    ("d8.ulaw",            "eight",                                                True),
    ("d9.ulaw",            "nine",                                                 True),
]


def ulaw_encode(sample: int) -> int:
    bias = 0x84
    clip = 32635
    sign = 0x80 if sample < 0 else 0
    s = -sample if sample < 0 else sample
    if s > clip:
        s = clip
    s += bias
    exp = 7
    mask = 0x4000
    while (s & mask) == 0 and exp > 0:
        exp -= 1
        mask >>= 1
    mant = (s >> (exp + 3)) & 0x0F
    return (~(sign | (exp << 4) | mant)) & 0xFF


def biquad_filter(samples: list[float], b0: float, b1: float, b2: float, a1: float, a2: float) -> list[float]:
    out = [0.0] * len(samples)
    x1 = x2 = y1 = y2 = 0.0
    for i, x0 in enumerate(samples):
        y0 = b0 * x0 + b1 * x1 + b2 * x2 - a1 * y1 - a2 * y2
        out[i] = y0
        x2, x1 = x1, x0
        y2, y1 = y1, y0
    return out


def butterworth_hpf(samples: list[float], fc: float, fs: float) -> list[float]:
    w0 = 2.0 * math.pi * fc / fs
    alpha = math.sin(w0) / math.sqrt(2.0)
    cosw = math.cos(w0)
    a0 = 1.0 + alpha
    b0 = ((1.0 + cosw) / 2.0) / a0
    b1 = (-(1.0 + cosw)) / a0
    b2 = ((1.0 + cosw) / 2.0) / a0
    a1 = (-2.0 * cosw) / a0
    a2 = (1.0 - alpha) / a0
    return biquad_filter(samples, b0, b1, b2, a1, a2)


def butterworth_lpf(samples: list[float], fc: float, fs: float) -> list[float]:
    w0 = 2.0 * math.pi * fc / fs
    alpha = math.sin(w0) / math.sqrt(2.0)
    cosw = math.cos(w0)
    a0 = 1.0 + alpha
    b0 = ((1.0 - cosw) / 2.0) / a0
    b1 = (1.0 - cosw) / a0
    b2 = ((1.0 - cosw) / 2.0) / a0
    a1 = (-2.0 * cosw) / a0
    a2 = (1.0 - alpha) / a0
    return biquad_filter(samples, b0, b1, b2, a1, a2)


def master_voice_pcm(samples: list[int], tight: bool = False) -> list[int]:
    # Trim excess silence; tight mode leaves minimal lead/tail so concatenated IP digits flow smoothly
    thresh = 260 if tight else 220
    first = next((i for i, v in enumerate(samples) if abs(v) > thresh), 0)
    last = len(samples) - 1 - next((i for i, v in enumerate(reversed(samples)) if abs(v) > thresh), 0)
    if tight:
        first = max(0, first - 320)       # 20 ms lead-in
        last = min(len(samples), last + 480)  # 30 ms tail
    else:
        first = max(0, first - 800)       # 50 ms lead-in
        last = min(len(samples), last + 1280) # 80 ms tail
    sig = [float(v) / 32768.0 for v in samples[first:last]]

    # 1. Remove sub-bass boom (<140 Hz) and harsh sibilance (>6.2 kHz)
    sig = butterworth_hpf(sig, 140.0, float(SR))
    sig = butterworth_lpf(sig, 6200.0, float(SR))

    # 2. Gentle soft-knee loudness normalization (warm, loud, zero digital clipping)
    rms = math.sqrt(sum(x * x for x in sig) / max(len(sig), 1))
    gain = min(4.0, 0.22 / max(rms, 1e-4))
    sig = [0.85 * math.tanh(x * gain / 0.85) for x in sig]

    # 3. Raised-cosine fade-in & fade-out + clean silence bookends (zero PA pop)
    fade_n = min(160 if tight else 320, len(sig) // 4)
    for i in range(fade_n):
        w = 0.5 * (1.0 - math.cos(math.pi * i / fade_n))
        sig[i] *= w
        sig[-(i + 1)] *= w

    pad = [0.0] * (160 if tight else 640)
    sig = pad + sig + pad
    return [max(-32000, min(32000, int(round(x * 32767.0)))) for x in sig]


def synth_wav_windows(text: str, wav_path: Path, rate: int = -1) -> None:
    ps = (
        "Add-Type -AssemblyName System.Speech; "
        "$s = New-Object System.Speech.Synthesis.SpeechSynthesizer; "
        "try { $s.SelectVoice('Microsoft Zira Desktop') } catch {} "
        f"$s.Rate = {rate}; $s.Volume = 100; "
        "$fmt = New-Object System.Speech.AudioFormat.SpeechAudioFormatInfo("
        f"{SR}, [System.Speech.AudioFormat.AudioBitsPerSample]::Sixteen, "
        "[System.Speech.AudioFormat.AudioChannel]::Mono); "
        f"$s.SetOutputToWaveFile('{wav_path}', $fmt); "
        f"$s.Speak('{text}'); "
        "$s.Dispose();"
    )
    subprocess.run(["powershell", "-NoProfile", "-Command", ps], check=True)


def pcm16_to_ulaw16(samples: list[int], out_path: Path) -> None:
    rem = len(samples) % FRAME_SMP
    if rem:
        samples = samples + [0] * (FRAME_SMP - rem)
    ulaw = AX16_MAGIC + bytes(ulaw_encode(v) for v in samples)
    out_path.write_bytes(ulaw)
    rms = math.sqrt(sum(v * v for v in samples) / max(len(samples), 1))
    print(f"  {out_path.name:18s} {len(ulaw):6d} B  ({len(samples) / SR:.2f} s @ 16 kHz wideband, rms={rms:.0f})")


def wav_to_ulaw16(wav_path: Path, out_path: Path, tight: bool = False) -> None:
    with wave.open(str(wav_path), "rb") as w:
        assert w.getnchannels() == 1 and w.getsampwidth() == 2 and w.getframerate() == SR
        raw = w.readframes(w.getnframes())
    samples = list(struct.unpack(f"<{len(raw) // 2}h", raw))
    mastered = master_voice_pcm(samples, tight=tight)
    pcm16_to_ulaw16(mastered, out_path)


def synth_scan_beep(out_path: Path) -> None:
    """Warm harmonic 2-note ascending confirmation chime (880 Hz -> 1318.5 Hz, 260 ms @ 16 kHz)."""
    samples: list[int] = [0] * 320
    for freq in (880.0, 1318.5):
        n = 2080  # 130 ms @ 16 kHz
        for i in range(n):
            t = i / float(SR)
            attack = 0.5 * (1.0 - math.cos(math.pi * min(1.0, i / 160.0)))
            decay = math.exp(-t * 11.0)
            tone = (0.78 * math.sin(2.0 * math.pi * freq * t) +
                    0.18 * math.sin(2.0 * math.pi * freq * 2.0 * t) +
                    0.04 * math.sin(2.0 * math.pi * freq * 3.0 * t))
            val = int(round(20000.0 * attack * decay * tone))
            samples.append(max(-32000, min(32000, val)))
    samples.extend([0] * 320)
    pcm16_to_ulaw16(samples, out_path)


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating AX513CE 16 kHz wideband mastered voice prompts in {OUT_DIR}:")
    with tempfile.TemporaryDirectory() as td:
        for fname, text, tight in VOICE_PROMPTS:
            wp = Path(td) / (fname + ".wav")
            synth_wav_windows(text, wp, rate=-2 if (tight and len(text) <= 5) else -1)
            wav_to_ulaw16(wp, OUT_DIR / fname, tight=tight)
    synth_scan_beep(OUT_DIR / "scan_beep.ulaw")


if __name__ == "__main__":
    main()
