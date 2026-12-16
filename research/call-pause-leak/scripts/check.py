#!/usr/bin/env python3
"""check.py <capture.pcap> : does your own call show when you speak?

Prints, second by second, the loudness byte and the packet sizes of every RTP stream in the capture.
Nothing is decrypted. Capture only your own calls.
"""
import sys, os, collections
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapread import udp_packets, unwrap, kind, rtp

streams = collections.defaultdict(list)
for t, src, dst, payload in udp_packets(sys.argv[1]):
    q = unwrap(payload)[0]
    if kind(q) == "rtp":
        streams[(src, dst, q[8:12])].append((t, len(payload), rtp(q)["ext"]))
if not streams:
    sys.exit("no RTP packets found (capture the UDP traffic of the call itself)")
for (src, dst, ssrc), pk in sorted(streams.items(), key=lambda s: -len(s[1])):
    if len(pk) < 200:
        continue
    print(f"\nstream {src[0]}:{src[1]} -> {dst[0]}:{dst[1]} ssrc {ssrc.hex()}, {len(pk)} packets")
    seconds = collections.defaultdict(list)
    for t, n, ext in pk:
        seconds[int(t - pk[0][0])].append((n, ext.get(1)))
    seen = False
    for s in sorted(seconds):
        sizes = [n for n, _ in seconds[s]]
        levels = [e[0] & 127 for _, e in seconds[s] if e is not None and len(e) == 1]
        line = f"{s:4d}s  size {sum(sizes) / len(sizes):6.0f} B"
        if levels:
            seen = True
            db = -sum(levels) / len(levels)
            line += f"  loudness {db:5.0f} dBov  " + "#" * max(0, int((db + 90) / 3))
        print(line)
    print("loudness byte: PRESENT, readable by anyone on the path" if seen else
          "loudness byte (header extension id 1): not found. Now look at how the sizes move with your speech.")
