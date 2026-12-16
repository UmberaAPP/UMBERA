#!/usr/bin/env python3
"""ablate.py <capture_dir> <group> : which feature family carries whatever is above chance."""
import sys, glob, os
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import analyze as A
FAMILIES = {"packet size": [0, 1, 2, 3], "packet count and bytes": [4, 5, 9], "arrival times": [6, 7, 8],
            "control packets": [10, 11, 12], "opposite direction": [13, 14, 15]}
runs, tables = [], {}
for j in sorted(glob.glob(f"{sys.argv[1]}/{sys.argv[2]}_?.json")):
    try:
        r = A.prepare(j[:-5])[0]; tables[r["base"]] = A.windows(*A.load(r["base"]))[0]; runs.append(r)
    except RuntimeError: pass
for name, cols in FAMILIES.items():
    for r in runs: r["x"] = A.context(tables[r["base"]][:, cols], list(range(len(cols))))
    res = [x[0] for x in A.loo(runs, "x", "rf", lag=0.1)]
    print(f"{sys.argv[2]:18s} {name:24s} {np.mean(res):.3f} runs={np.round(res, 3).tolist()}", flush=True)
