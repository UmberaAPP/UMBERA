"""Minimal pcap reader for call captures: UDP datagrams, TURN unwrapping, RTP/RTCP/STUN/DTLS classification."""
import struct, socket

def udp_packets(path):
    with open(path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24: return
        magic = hdr[:4]
        end = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        frac = 1e-9 if magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d") else 1e-6
        link = struct.unpack(end + "I", hdr[20:24])[0]
        while True:
            h = f.read(16)
            if len(h) < 16: return
            sec, sub, cap, _ = struct.unpack(end + "IIII", h)
            d = f.read(cap)
            if len(d) < cap: return                  # capture still being written
            if link == 0: d = d[4:]
            elif link == 1:
                if d[12:14] not in (b"\x08\x00", b"\x86\xdd"): continue
                d = d[14:]
            elif link not in (101, 228): raise ValueError("link %d" % link)
            if not d: continue
            v = d[0] >> 4
            if v == 4:
                ihl = (d[0] & 15) * 4
                if d[9] != 17 or struct.unpack("!H", d[6:8])[0] & 0x1FFF: continue
                src, dst, u = socket.inet_ntoa(d[12:16]), socket.inet_ntoa(d[16:20]), d[ihl:]
            elif v == 6:
                if d[6] != 17: continue
                src, dst, u = socket.inet_ntop(socket.AF_INET6, d[8:24]), socket.inet_ntop(socket.AF_INET6, d[24:40]), d[40:]
            else: continue
            if len(u) < 8: continue
            sp, dp, ulen = struct.unpack("!HHH", u[:6])
            yield sec + sub * frac, (src, sp), (dst, dp), u[8:ulen]

def unwrap(p):
    """TURN ChannelData or Send/Data indication -> (inner payload, True)."""
    if len(p) >= 4 and 0x40 <= p[0] <= 0x7F:
        n = struct.unpack("!H", p[2:4])[0]
        if n <= len(p) - 4: return p[4:4 + n], True
    if len(p) >= 20 and p[4:8] == b"\x21\x12\xa4\x42" and struct.unpack("!H", p[:2])[0] in (0x0016, 0x0017):
        i = 20
        while i + 4 <= len(p):
            t, n = struct.unpack("!HH", p[i:i + 4])
            if t == 0x0013: return p[i + 4:i + 4 + n], True
            i += 4 + n + (-n % 4)
    return p, False

def kind(p):
    if not p: return "other"
    if p[0] < 4: return "stun"
    if 20 <= p[0] <= 63: return "dtls"
    if 128 <= p[0] <= 191 and len(p) >= 8:
        return "rtcp" if 192 <= p[1] <= 223 else "rtp"
    return "other"

def rtp(p):
    """Cleartext part of an SRTP packet: payload type, marker, sequence, SSRC, header extensions."""
    if len(p) < 12: return {"pt": -1, "m": 0, "seq": 0, "ts": 0, "ssrc": 0, "ext": {}}
    cc, x = p[0] & 15, p[0] & 16
    m, pt = p[1] >> 7, p[1] & 127
    seq, ts, ssrc = struct.unpack("!HII", p[2:12])
    ext, i = {}, 12 + 4 * cc
    if x:
        prof, words = struct.unpack("!HH", p[i:i + 4]); i += 4
        body = p[i:i + 4 * words]; j = 0
        two = (prof & 0xFFF0) == 0x1000
        while j < len(body):
            if body[j] == 0: j += 1; continue
            if two: eid, n = body[j], body[j + 1]; j += 2
            elif prof == 0xBEDE: eid, n = body[j] >> 4, (body[j] & 15) + 1; j += 1
            else: break
            ext[eid] = body[j:j + n]; j += n
        ext["profile"] = prof
    return {"pt": pt, "m": m, "seq": seq, "ts": ts, "ssrc": ssrc, "ext": ext}
