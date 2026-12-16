#!/usr/bin/env python3
"""analyze.py <pcap_dir> <out.json> <label-glob> : can speech/silence be recovered from the captured packets alone?

Runs are grouped by the file name <config>_<path>_<wav>. Within a group a classifier is trained on the other runs
(other pause schedules) and tested on the held-out run. Metric: balanced accuracy over 100 ms windows (0.5 = guessing).
"""
import sys, os, json, glob, collections
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import balanced_accuracy_score, roc_auc_score
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapread import udp_packets, unwrap, kind, rtp

WIN, DUR = 0.1, 60.0
N = int(DUR / WIN)
LAGS = [round(x, 2) for x in np.arange(0.0, 0.81, 0.1)]
LEVEL_ID = 1
TURN_PORT = 3681
AUDIO = os.environ.get("AUDIO_DIR", os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "audio"))


def load(base):
    """Packets of the two media directions as seen by an observer next to the speaker."""
    meta = json.load(open(base + ".json"))
    if "flows" in meta:                      # sanitized capture: directions are already named
        out = {"fwd": [], "rev": []}
        for t, s, d, p in udp_packets(base + ".pcap"):
            out["fwd" if s[0] == "10.0.0.1" else "rev"].append((t, len(p), unwrap(p)[0]))
        return meta, out
    lab = json.load(open(f"{AUDIO}/speech{meta['wav']}.labels.json"))
    pk = []
    for i in ("lo0", "en0"):
        for t, s, d, p in udp_packets(f"{base}.{i}.pcap"):
            q, wrapped = unwrap(p)
            pk.append((i, t, s, d, len(p), q))
    cnt = collections.Counter((i, s, d) for i, t, s, d, n, q in pk if kind(q) == "rtp")
    turn = lambda f: TURN_PORT in (f[1][1], f[2][1])
    relay = any(turn(f) for f, c in cnt.items() if c > 500)
    # relayed calls: only the legs between a device and the relay are what an observer of that device sees
    flows = [f for f, c in cnt.most_common() if c > 500 and turn(f) == relay]
    socks = meta.get("sockets", {})
    want, other = meta["speaker_name"], meta["listener_name"]
    def side(f):
        i, s, d = f
        if relay:
            me = s if d[1] == TURN_PORT else d
            up = d[1] == TURN_PORT
            return socks.get(str(me[1])), up
        return socks.get(str(s[1])), True
    # the speaker's own socket, wherever it sends (one side of a call may be relayed and the other not)
    fwd = [f for f, c in cnt.most_common() if c > 500 and socks.get(str(f[1][1])) == want]
    if len(fwd) == 1:
        relay = turn(fwd[0])
    else:
        fwd = [f for f in flows if side(f) == (want, True)]
    if not fwd:
        fwd = [f for f in flows if side(f)[1] and side(f)[0] != other and socks.get(str(f[1][1])) != other] if relay else \
              [f for f in flows if socks.get(str(f[1][1])) != want and socks.get(str(f[2][1])) != want and socks.get(str(f[1][1])) != other]
    if len(fwd) != 1:
        raise RuntimeError(f"{base}: cannot tell the speaker direction: {flows} {socks}")
    i, s, d = fwd[0]
    meta["path"] = "relay" if relay else "direct"
    meta["labels"] = lab["speech"]
    out = {"fwd": [], "rev": []}
    for j, t, a, b, n, q in pk:
        if j == i and (a, b) == (s, d): out["fwd"].append((t, n, q))
        elif j == i and (a, b) == (d, s): out["rev"].append((t, n, q))
    return meta, out


def windows(meta, flows):
    """Per 100 ms window of the sender's timeline: traffic statistics, and separately the cleartext level byte."""
    t0 = meta["start"]
    lo, hi = -2, N + 12                      # margin for the pipeline lag
    W = hi - lo
    acc = {k: [[] for _ in range(W)] for k in ("sz", "iat", "rtcp", "stun", "rsz", "rrtcp", "lvl", "mark")}
    prev = None
    for t, n, q in flows["fwd"]:
        k = kind(q); b = int((t - t0) // WIN) - lo
        if k == "rtp":
            iat = t - prev if prev else 0.02; prev = t
        if not 0 <= b < W: continue
        if k == "rtp":
            h = rtp(q)
            acc["sz"][b].append(n); acc["iat"][b].append(iat); acc["mark"][b].append(h["m"])
            e = h["ext"].get(LEVEL_ID)
            if e is not None and len(e) == 1: acc["lvl"][b].append(e[0] & 127)
        elif k == "rtcp": acc["rtcp"][b].append(n)
        else: acc["stun"][b].append(n)
    for t, n, q in flows["rev"]:
        b = int((t - t0) // WIN) - lo
        if not 0 <= b < W: continue
        if kind(q) == "rtp": acc["rsz"][b].append(n)
        elif kind(q) == "rtcp": acc["rrtcp"][b].append(n)
    f = lambda v, fn, d=0.0: fn(v) if v else d
    base = np.array([[f(acc["sz"][b], np.mean), f(acc["sz"][b], np.std), f(acc["sz"][b], min), f(acc["sz"][b], max),
                      len(acc["sz"][b]), sum(acc["sz"][b]), f(acc["iat"][b], np.mean), f(acc["iat"][b], np.std),
                      f(acc["iat"][b], max), sum(acc["mark"][b]), len(acc["rtcp"][b]), sum(acc["rtcp"][b]),
                      len(acc["stun"][b]), f(acc["rsz"][b], np.mean), len(acc["rrtcp"][b]), sum(acc["rrtcp"][b])]
                     for b in range(W)], float)
    have = any(acc["lvl"])
    lvl = np.array([[f(v, np.mean, 127.0), f(v, min, 127.0)] for v in acc["lvl"]], float) if have else None
    return base, lvl, lo


def context(m, cols):
    out = [m]
    for k in (3, 7, 15, 31):
        pad = np.pad(m[:, cols], ((k // 2, k // 2), (0, 0)), mode="edge")
        v = np.lib.stride_tricks.sliding_window_view(pad, k, axis=0)
        out += [v.mean(-1), v.std(-1), v.max(-1), v.min(-1)]
    for s in (-5, -2, -1, 1, 2, 5):
        out.append(np.roll(m[:, cols], s, axis=0))
    return np.hstack(out)


def labels(meta):
    a = np.array(meta["labels"][:int(DUR / 0.02)])
    return (a.reshape(N, -1).mean(1) > 0.5).astype(int)[FIRST:]


SKIP_S = float(os.environ.get("SKIP_S", "0"))     # leave out the start of each call (connection set-up transient)
FIRST = int(SKIP_S / WIN)


def cut(x, lo, lag):
    a = int(round(lag / WIN)) - lo
    return x[a + FIRST:a + N]


def model(name):
    if name == "rf": return RandomForestClassifier(n_estimators=120, min_samples_leaf=5, class_weight="balanced", random_state=1, n_jobs=1)
    return make_pipeline(StandardScaler(), LogisticRegression(C=0.3, class_weight="balanced", max_iter=2000))


def best_lag(train, key):
    def score(lag):
        s = 0
        for r in train:
            sig = cut(r[key], r["lo"], lag)[:, 0]
            y = r["y"]
            if sig.std() > 0: s += abs(np.corrcoef(sig, y)[0, 1])
        return s
    return max(LAGS, key=score)


def loo(runs, key, name, lag=None, ys=None):
    res = []
    for i, test in enumerate(runs):
        train = [r for j, r in enumerate(runs) if j != i]
        L = best_lag(train, key) if lag is None else lag
        X = np.vstack([cut(r[key], r["lo"], L) for r in train])
        y = np.concatenate([(ys[j] if ys else r["y"]) for j, r in enumerate(runs) if j != i])
        m = model(name).fit(X, y)
        p = m.predict_proba(cut(test[key], test["lo"], L))[:, 1]
        yt = ys[i] if ys else test["y"]
        res.append((balanced_accuracy_score(yt, p > 0.5), roc_auc_score(yt, p), L, p))
    return res


def otsu(x):
    c = np.sort(np.unique(x))
    if len(c) < 2: return None
    best, thr = -1, None
    for t in (c[:-1] + c[1:]) / 2:
        a, b = x[x <= t], x[x > t]
        v = len(a) * len(b) * (a.mean() - b.mean()) ** 2
        if v > best: best, thr = v, t
    return thr


def unsupervised(runs, key, louder_is_low):
    """No training at all: smooth the signal over 0.5 s and split it in two with Otsu's threshold."""
    res = []
    for r in runs:
        best = []
        for lag in LAGS:
            x = cut(r[key], r["lo"], lag)[:, 0]
            x = np.convolve(np.pad(x, 2, mode="edge"), np.ones(5) / 5, "valid")
            t = otsu(x)
            if t is None: best.append(0.5); continue
            pred = (x <= t) if louder_is_low else (x > t)
            best.append(balanced_accuracy_score(r["y"], pred))
        res.append(best)
    res = np.array(res)
    li = int(np.argmax(res.mean(0)))         # one lag for the whole group
    return res[:, li]


def summary(v):
    v = np.asarray(v, float)
    return {"mean": round(float(v.mean()), 3), "std": round(float(v.std()), 3), "min": round(float(v.min()), 3),
            "max": round(float(v.max()), 3), "runs": [round(float(x), 3) for x in v]}


def analyze_group(runs, shifts=20):
    out = {"runs": len(runs), "speech_share": round(float(np.mean([r["y"].mean() for r in runs])), 3)}
    keys = [("traffic", "traffic")] + ([("level", "level")] if all(r["level"] is not None for r in runs) else [])
    for label, key in keys:
        o = {}
        for name in ("logreg", "rf"):
            res = loo(runs, key, name)
            o[name] = {"bal_acc": summary([x[0] for x in res]), "auc": summary([x[1] for x in res]), "lag_s": [x[2] for x in res]}
        # upper bound for the attacker: the lag that looks best on the test runs themselves
        o["rf_best_lag_bal_acc"] = round(float(max(np.mean([x[0] for x in loo(runs, key, "rf", lag=L)]) for L in LAGS)), 3)
        o["unsupervised_bal_acc"] = summary(unsupervised(runs, key, key == "level"))
        out[label] = o
    # chance level measured on the same data: speech labels rotated by a random offset of at least 5 s
    rng = np.random.default_rng(7)
    null = []
    for _ in range(shifts):
        ys = [np.roll(r["y"], int(rng.integers(50, len(r["y"]) - 50))) for r in runs]
        null.append(np.mean([x[0] for x in loo(runs, "traffic", "rf", lag=0.2, ys=ys)]))
    out["chance"] = {"mean": round(float(np.mean(null)), 3), "p95": round(float(np.percentile(null, 95)), 3)}
    return out


def signals(runs_raw):
    """What else is visible in cleartext."""
    sizes, ids, pts, rtcp = collections.Counter(), collections.Counter(), collections.Counter(), collections.Counter()
    kbps, pps = [], []
    for meta, fl in runs_raw:
        t0 = meta["start"]; b = n = 0
        for t, ln, q in fl["fwd"]:
            if not t0 <= t < t0 + DUR: continue
            b += ln + 28; n += 1
            if kind(q) == "rtp":
                h = rtp(q); sizes[ln] += 1; pts[h["pt"]] += 1
                for e, v in h["ext"].items():
                    if e != "profile": ids["id%s/%dB" % (e, len(v))] += 1
            elif kind(q) == "rtcp": rtcp["type%d/%dB" % (q[1], ln)] += 1
        kbps.append(b * 8 / DUR / 1000); pps.append(n / DUR)
    return {"rtp_sizes_top": sizes.most_common(6), "rtp_size_distinct": len(sizes), "header_extensions": sorted(ids.items()),
            "payload_types": sorted(pts.items()), "rtcp_top": rtcp.most_common(6),
            "kbit_s_one_direction_with_ip_udp": round(float(np.mean(kbps)), 1), "packets_s": round(float(np.mean(pps)), 1)}


def prepare(base):
    meta, fl = load(base)
    tr, lvl, lo = windows(meta, fl)
    r = {"base": base, "meta": meta, "lo": lo, "y": labels(meta),
         "traffic": context(tr, [0, 3, 5, 7, 11, 13, 15]),
         "level": context(lvl, [0, 1]) if lvl is not None else None}
    return r, (meta, fl)


if __name__ == "__main__":
    d, outp, pat = sys.argv[1], sys.argv[2], sys.argv[3]
    groups = collections.defaultdict(list)
    for j in sorted(glob.glob(f"{d}/{pat}.json")):
        base = j[:-5]
        meta = json.load(open(j))
        key = os.path.basename(base).rsplit("_", 1)[0]
        try:
            groups[key].append(prepare(base))
        except Exception as e:
            print("SKIP", base, e, file=sys.stderr)
    result = json.load(open(outp)) if os.path.exists(outp) else {}
    for key, items in sorted(groups.items()):
        runs = [a for a, b in items]
        if len(runs) < 2: print("too few runs", key); continue
        paths = {r["meta"].get("path") for r in runs}
        res = analyze_group(runs)
        res["path"] = "/".join(sorted(map(str, paths)))
        res["visible"] = signals([b for a, b in items])
        result[key] = res
        lv = res.get("level", {}).get("rf", {}).get("bal_acc", {}).get("mean", "-")
        print(f"{key:24s} {res['path']:6s} runs={len(runs)} traffic rf={res['traffic']['rf']['bal_acc']['mean']} "
              f"logreg={res['traffic']['logreg']['bal_acc']['mean']} best-lag={res['traffic']['rf_best_lag_bal_acc']} "
              f"nothing-trained={res['traffic']['unsupervised_bal_acc']['mean']} chance={res['chance']['mean']}/p95 {res['chance']['p95']} level={lv}", flush=True)
        json.dump(result, open(outp, "w"), indent=1)
