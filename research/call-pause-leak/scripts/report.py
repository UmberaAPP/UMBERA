#!/usr/bin/env python3
"""report.py <results.json> <results_skip8.json> : markdown table; every number comes from these two files."""
import json, sys

full = json.load(open(sys.argv[1]))
skip = json.load(open(sys.argv[2])) if len(sys.argv) > 2 else {}
PAIR = {"a2i": "Android -> iPhone", "i2a": "iPhone -> Android", "i2i": "iPhone -> iPhone", "a2a": "Android -> Android"}
VER = {"ctl": "control: switch off", "demofix": "with the protection", "democtl": "control: switch off", "fix": "with the protection",
       "before": "older build", "after": "constant bitrate only"}
f = lambda x: "%.1f" % (100 * x)


def cell(v):
    if not v: return ["-"] * 4
    t = v["traffic"]
    return [f(t["rf"]["bal_acc"]["mean"]), f(t["logreg"]["bal_acc"]["mean"]), f(t["unsupervised_bal_acc"]["mean"]), f(v["chance"]["p95"])]


def verdict(v):
    t = v["traffic"]
    worst = max(t["rf"]["bal_acc"]["mean"], t["logreg"]["bal_acc"]["mean"])
    return "above chance" if worst > v["chance"]["p95"] else "within chance"


print("Balanced accuracy, % (50 = guessing). Sizes and timing: random forest / logistic regression / no training; p95 = 95th percentile of chance.")
print("\n| group | pair | route | version | runs | forest | logreg | untrained | chance p95 | verdict | volume byte | without first 8 s: forest / logreg / p95 | kbit/s one way |")
print("|---|---|---|---|---|---|---|---|---|---|---|---|---|")
order = list(VER)
for key in sorted(full, key=lambda k: (k.split("-")[1], order.index(k.split("-")[0]))):
    ver, rest = key.split("-", 1)
    pair, route = rest.split("_")
    v = full[key]
    a = cell(v)
    lv = v.get("level")
    level = f(lv["rf"]["bal_acc"]["mean"]) if lv else "no field"
    s = skip.get(key)
    sk = "%s / %s / %s" % (cell(s)[0], cell(s)[1], cell(s)[3]) if s else "-"
    print(f"| {key} | {PAIR[pair]} | {route} | {VER[ver]} | {v['runs']} | {a[0]} | {a[1]} | {a[2]} | {a[3]} | {verdict(v)} | {level} | {sk} | "
          f"{v['visible']['kbit_s_one_direction_with_ip_udp']} |")
