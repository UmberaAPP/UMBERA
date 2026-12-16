#!/usr/bin/env python3
"""chart.py <out.png> <run_base> "<title>" : speech, packet sizes and header volume byte of one capture."""
import sys, os, wave
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze as A
from pcapread import kind, rtp

out, base, title = sys.argv[1:4]
meta, fl = A.load(base)
t0, T = meta["start"], A.DUR
with wave.open(f"{A.AUDIO}/speech{meta['wav']}.wav") as w:
    x = np.frombuffer(w.readframes(w.getnframes()), np.int16).astype(float) / 32768
env = np.abs(x[:len(x) // 480 * 480].reshape(-1, 480)).max(1)
tt = np.arange(len(env)) * 480 / 48000
lab = np.array(meta["labels"]); tl = np.arange(len(lab)) * 0.02
pt, pn, lt, lv = [], [], [], []
for t, n, q in fl["fwd"]:
    if kind(q) != "rtp" or not 0 <= t - t0 < T: continue
    pt.append(t - t0); pn.append(n)
    e = rtp(q)["ext"].get(A.LEVEL_ID)
    if e is not None and len(e) == 1: lt.append(t - t0); lv.append(e[0] & 127)
fig, ax = plt.subplots(3, 1, figsize=(13.6, 7), dpi=110, sharex=True)
fig.suptitle(title, x=0.07, ha="left", fontsize=14)
ax[0].fill_between(tt, -env, env, color="#333333", lw=0); ax[0].set_yticks([])
ax[0].set_title("Speech fed into the microphone (shaded: speech)", loc="left", fontsize=11)
ax[1].plot(pt, pn, ".", ms=2, color="#1f6f8b"); ax[1].set_ylim(0, 340)
ax[1].set_title("Captured packet size, bytes (nothing is decrypted)", loc="left", fontsize=11)
if lv:
    ax[2].plot(lt, -np.array(lv), ".", ms=2, color="#b23a48"); ax[2].set_ylim(-130, 0)
    ax[2].set_title("Unencrypted volume byte in each RTP header (RFC 6464), dBov", loc="left", fontsize=11)
else:
    ax[2].text(0.5, 0.5, "no volume field in any packet header", ha="center", va="center", transform=ax[2].transAxes, fontsize=13)
    ax[2].set_yticks([])
for a in ax:
    a.fill_between(tl, 0, 1, where=lab > 0, transform=a.get_xaxis_transform(), color="#f2c14e", alpha=0.25, step="post", lw=0)
ax[2].set_xlim(0, T); ax[2].set_xlabel("seconds")
fig.tight_layout()
fig.savefig(out)
