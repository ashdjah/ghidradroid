#!/usr/bin/env python3
"""Generates android/app/src/main/res/raw/touch_drop.wav.

The touch sound is an original, procedurally synthesized water-drop "bloop"
(rising bubble resonance + octave shimmer + short impact tick). It contains no
samples from Samsung TouchWiz or any other third-party sound pack.
"""
from __future__ import annotations

import math
import struct
import wave
from pathlib import Path

SAMPLE_RATE = 44100
DURATION_S = 0.18
OUT_PATH = Path(__file__).resolve().parent.parent / "android/app/src/main/res/raw/touch_drop.wav"


def render_sample(t: float) -> float:
    # Bubble body: pitch rises quickly as the bubble shrinks, envelope decays.
    phase = 2.0 * math.pi * (700.0 * t + 700.0 * 1.5143 * (t + 0.045 * (math.exp(-t / 0.045) - 1.0)))
    body_env = (1.0 - math.exp(-t / 0.0015)) * math.exp(-t / 0.038)
    body = math.sin(phase) * body_env
    # Octave partial (same phase integral scaled by 2) for the wet shimmer.
    shimmer = math.sin(2.0 * phase) * body_env * 0.16
    # Surface tick at the impact.
    tick = math.sin(2.0 * math.pi * 3400.0 * t) * math.exp(-t / 0.0035) * 0.14
    return 0.72 * (body + shimmer) + tick


def main() -> None:
    frames = int(SAMPLE_RATE * DURATION_S)
    samples: list[float] = [render_sample(i / SAMPLE_RATE) for i in range(frames)]
    peak = max(abs(s) for s in samples) or 1.0
    gain = 0.85 / peak
    # 8 ms fade-out so the tail never clicks.
    fade = int(SAMPLE_RATE * 0.008)
    pcm = bytearray()
    for i, value in enumerate(samples):
        env = 1.0
        if i >= frames - fade:
            env = (frames - 1 - i) / fade
        pcm += struct.pack("<h", int(max(-1.0, min(1.0, value * gain * env)) * 32767))

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with wave.open(str(OUT_PATH), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(SAMPLE_RATE)
        wav.writeframes(bytes(pcm))
    print(f"wrote {OUT_PATH} ({OUT_PATH.stat().st_size} bytes, {DURATION_S:.2f}s, peak gain {gain:.3f})")


if __name__ == "__main__":
    main()
