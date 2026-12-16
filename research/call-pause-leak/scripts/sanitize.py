#!/usr/bin/env python3
"""sanitize.py <capture_dir> <out_dir> <label-glob> : publishable copies of the captures.

Kept: time (relative), on-wire UDP payload length, direction, cleartext RTP header and extensions, encrypted media bytes.
Removed: IP and MAC addresses, ports, STUN attribute values (they carry addresses and credentials), DTLS records
(certificates), DNS and any other traffic of the machine, host names, process information.
"""
import sys, os, json, glob, struct, socket, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapread import unwrap, kind
from analyze import load

T0 = 1_000_000.0


def clean_stun(p):
    out = bytearray(p[:20]); out[8:20] = bytes(12)
    i = 20
    while i + 4 <= len(p):
        t, n = struct.unpack("!HH", p[i:i + 4]); end = i + 4 + n + (-n % 4)
        out += p[i:i + 4]
        out += p[i + 4:end] if t == 0x0013 else bytes(end - i - 4)
        i = end
    return bytes(out) + bytes(len(p) - len(out))


def ip_udp(src, dst, payload):
    udp = struct.pack("!HHHH", src[1], dst[1], 8 + len(payload), 0) + payload
    hdr = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 0, 0, 64, 17, 0,
                                socket.inet_aton(src[0]), socket.inet_aton(dst[0])))
    s = sum(struct.unpack("!10H", bytes(hdr))); s = (s & 0xFFFF) + (s >> 16); s = (s & 0xFFFF) + (s >> 16)
    hdr[10:12] = struct.pack("!H", ~s & 0xFFFF)
    return bytes(hdr) + udp


def main(src, dst, pat):
    os.makedirs(dst, exist_ok=True)
    a, b = ("10.0.0.1", 10000), ("10.0.0.2", 20000)
    for j in sorted(glob.glob(f"{src}/{pat}.json")):
        base = j[:-5]; name = os.path.basename(base)
        meta, fl = load(base)
        rows = []
        for d, pk in fl.items():
            for t, n, q in pk:
                if not meta["start"] - 2 <= t <= meta["start"] + 62: continue
                k = kind(q)
                if k in ("dtls", "other"): continue
                if k == "stun": q = clean_stun(q)
                # TURN relay captures keep the 4-byte ChannelData header so that sizes stay as on the wire
                if meta["path"] == "relay" and n - len(q) >= 4: q = struct.pack("!HH", 0x4000, len(q)) + q + bytes(n - len(q) - 4)
                rows.append((t - meta["start"] + T0, d, q))
        rows.sort(key=lambda r: r[0])
        with open(f"{dst}/{name}.pcap", "wb") as f:
            f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
            for t, d, q in rows:
                pkt = ip_udp(a, b, q) if d == "fwd" else ip_udp(b, a, q)
                f.write(struct.pack("<IIII", int(t), int(round((t % 1) * 1e6)) % 1000000, len(pkt), len(pkt)) + pkt)
        out = {"flows": True, "start": T0, "wav": meta["wav"], "path": meta["path"], "labels": meta["labels"],
               "speaker": {"a": "Android emulator", "i": "iOS simulator"}[meta["speaker"]],
               "listener": {"a": "Android emulator", "i": "iOS simulator"}[meta["listener"]]}
        json.dump(out, open(f"{dst}/{name}.json", "w"))
    with open(f"{dst}/SHA256SUMS", "w") as f:
        for p in sorted(glob.glob(f"{dst}/*.pcap") + glob.glob(f"{dst}/*.json")):
            f.write(f"{hashlib.sha256(open(p, 'rb').read()).hexdigest()}  {os.path.basename(p)}\n")


if __name__ == "__main__":
    main(*sys.argv[1:4])
