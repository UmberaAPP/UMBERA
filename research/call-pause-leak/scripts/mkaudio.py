#!/usr/bin/env python3
"""mkaudio.py <phrases_dir> <out_dir> : speech with known pauses, 48 kHz mono s16, plus 20 ms speech/silence labels."""
import sys, wave, glob, json, numpy as np
R = 48000
src, out = sys.argv[1], sys.argv[2]
phr = []
for f in sorted(glob.glob(src + "/p*.wav")):
    with wave.open(f) as w:
        assert w.getframerate() == R and w.getnchannels() == 1
        x = np.frombuffer(w.readframes(w.getnframes()), np.int16).astype(np.float64)
    nz = np.flatnonzero(np.abs(x) > 200)
    phr.append(x[max(0, nz[0] - 480): nz[-1] + 480])
for k, name in enumerate(sys.argv[3] if len(sys.argv) > 3 else "ABCD"):
    rng = np.random.default_rng(1312 + ord(name) - 65)
    parts, t, order = [np.zeros(int(4 * R))], 4.0, rng.permutation(len(phr))
    i = 0
    while t < 56:
        s = phr[order[i % len(phr)]]; i += 1
        g = np.zeros(int(rng.uniform(1.0, 5.0) * R))
        parts += [s, g]; t += (len(s) + len(g)) / R
    x = np.concatenate(parts)[:60 * R]
    x = np.pad(x, (0, 60 * R - len(x)))
    fr = x.reshape(-1, R // 50)
    lab = (20 * np.log10(np.sqrt((fr ** 2).mean(1)) / 32768 + 1e-9) > -45).astype(int)
    # gaps shorter than 200 ms inside speech are not pauses
    idx = np.flatnonzero(lab)
    for a, b in zip(idx[:-1], idx[1:]):
        if 1 < b - a <= 10: lab[a:b] = 1
    noisy = x + rng.normal(0, 32768 * 10 ** (-65 / 20), len(x))
    with wave.open(f"{out}/speech{name}.wav", "wb") as w:
        w.setnchannels(1); w.setsampwidth(2); w.setframerate(R)
        w.writeframes(np.clip(noisy, -32768, 32767).astype(np.int16).tobytes())
    json.dump({"step_s": 0.02, "speech": lab.tolist()}, open(f"{out}/speech{name}.labels.json", "w"))
    print(name, "speech share %.2f" % lab.mean())
