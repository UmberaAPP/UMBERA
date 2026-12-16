#!/usr/bin/env python3
"""video.py <out.mp4> <audio_dir> <screen.mp4> <screen_offset_s> <run_base> <train_base>... -- "<title>"

One timeline: the recorded speech with its known pauses, the running call, the captured packets of the speaker
and what a classifier trained on the other runs says about them.
"""
import sys, os, subprocess, wave, json
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze as A
from pcapread import kind, rtp

args = sys.argv[1:]
title = args[-1]; args = args[:args.index("--")]
out, audio, screen, offset, test, *train = args
test_r, (meta, fl) = A.prepare(test)
train_r = [A.prepare(b)[0] for b in train]
y = test_r["y"]
t0 = meta["start"]
T = A.DUR

res = {}
for key in ("traffic", "level"):
    if test_r[key] is None or any(r[key] is None for r in train_r): continue
    lag = A.best_lag(train_r, key)
    X = np.vstack([A.cut(r[key], r["lo"], lag) for r in train_r]); Y = np.concatenate([r["y"] for r in train_r])
    m = A.model("rf").fit(X, Y)
    p = m.predict_proba(A.cut(test_r[key], test_r["lo"], lag))[:, 1]
    res[key] = (p, A.balanced_accuracy_score(y, p > 0.5), lag, A.balanced_accuracy_score(y[80:], p[80:] > 0.5))

with wave.open(f"{audio}/speech{meta['wav']}.wav") as w:
    x = np.frombuffer(w.readframes(w.getnframes()), np.int16).astype(float) / 32768
hop = 480
env = np.abs(x[:len(x) // hop * hop].reshape(-1, hop)).max(1)
tt = np.arange(len(env)) * hop / 48000
lab = np.array(meta["labels"]); tl = np.arange(len(lab)) * 0.02

pk_t, pk_n, lv_t, lv = [], [], [], []
for t, n, q in fl["fwd"]:
    if kind(q) != "rtp" or not 0 <= t - t0 < T: continue
    pk_t.append(t - t0); pk_n.append(n)
    e = rtp(q)["ext"].get(A.LEVEL_ID)
    if e is not None and len(e) == 1: lv_t.append(t - t0); lv.append(e[0] & 127)

W, H, DPI = 1360, 900, 100
fig, ax = plt.subplots(4, 1, figsize=(W / DPI, H / DPI), dpi=DPI, sharex=True)
fig.subplots_adjust(left=0.07, right=0.985, top=0.9, bottom=0.07, hspace=0.45)
fig.suptitle(title, fontsize=15, x=0.07, ha="left")
def shade(a):
    a.fill_between(tl, 0, 1, where=lab > 0, transform=a.get_xaxis_transform(), color="#f2c14e", alpha=0.25, step="post", lw=0)
ax[0].fill_between(tt, -env, env, color="#333333", lw=0); shade(ax[0])
ax[0].set_title("Speech fed into the microphone (shaded: speech, white: known pauses)", loc="left", fontsize=11)
ax[0].set_yticks([])
ax[1].plot(pk_t, pk_n, ".", ms=2, color="#1f6f8b"); shade(ax[1]); ax[1].set_ylim(0, 340)
ax[1].set_title("Captured packets of the speaker: size in bytes (nothing is decrypted)", loc="left", fontsize=11)
if lv:
    ax[2].plot(lv_t, -np.array(lv), ".", ms=2, color="#b23a48"); ax[2].set_ylim(-130, 0)
    ax[2].set_title("Unencrypted volume byte in each packet header (RFC 6464), dBov", loc="left", fontsize=11)
else:
    ax[2].text(0.5, 0.5, "no volume field in any packet header", ha="center", va="center", transform=ax[2].transAxes, fontsize=13)
    ax[2].set_title("Unencrypted volume byte in each packet header (RFC 6464)", loc="left", fontsize=11); ax[2].set_yticks([])
shade(ax[2])
tg = np.arange(A.N) * A.WIN
names = {"traffic": ("sizes and timing only", "#1f6f8b"), "level": ("header volume byte", "#b23a48")}
for k, (p, acc, lag, acc8) in res.items():
    ax[3].plot(tg, p, lw=1.3, color=names[k][1],
               label=f"{names[k][0]}: {acc * 100:.0f}% balanced accuracy, {acc8 * 100:.0f}% without the first 8 s (guessing = 50%)")
shade(ax[3]); ax[3].set_ylim(0, 1.45); ax[3].set_yticks([0, 0.5, 1])
ax[3].legend(loc="upper left", fontsize=10, ncol=1, frameon=False)
ax[3].set_title("Analysis output from the capture: probability of \"speaking now\"", loc="left", fontsize=11)
ax[3].set_xlim(0, T); ax[3].set_xlabel("seconds from the start of the recording")
fig.canvas.draw()
box = ax[0].get_position(); low = ax[3].get_position()
x0, x1 = box.x0 * W, box.x1 * W
ytop, ybot = int((1 - box.y1) * H), int((1 - low.y0) * H)
png = out + ".png"
fig.savefig(png, dpi=DPI)

PW = 414
flt = (f"[0:v]scale={PW}:{H}:force_original_aspect_ratio=decrease,pad={PW}:{H}:(ow-iw)/2:(oh-ih)/2:color=black,"
       # the call screen shows the peer's test nickname and picture: covered for the whole recording
       f"drawbox=x=0:y={int(H * 0.14)}:w={PW}:h={int(H * 0.29)}:color=0xf2efe9:t=fill,fps=15[phone];"
       f"[1:v]fps=15[chart];[2:v]fps=15[cur];[chart][cur]overlay=x='{x0}+t*{(x1 - x0) / T}':y={ytop}:shortest=1[c];"
       f"[phone][c]hstack=inputs=2[v]")
cmd = ["nice", "-n", "15", "ffmpeg", "-nostdin", "-loglevel", "error", "-y", "-ss", str(offset), "-i", screen,
       "-loop", "1", "-i", png, "-f", "lavfi", "-i", f"color=c=black:s=3x{ybot - ytop}:r=15",
       "-i", f"{audio}/speech{meta['wav']}.wav", "-filter_complex", flt, "-map", "[v]", "-map", "3:a", "-t", str(T),
       "-c:v", "libx264", "-preset", "veryfast", "-crf", "24", "-pix_fmt", "yuv420p", "-threads", "3", "-c:a", "aac", "-b:a", "96k", out]
subprocess.run(cmd, check=True)
print(out, {k: round(v[1], 3) for k, v in res.items()})
