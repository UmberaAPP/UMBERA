#!/usr/bin/env python3
"""Anonymous meeting passes: the blind signature used by Umbera, runnable offline.

Standard library only. A throwaway RSA key is generated on every run; the real
private key never leaves the server and is not needed to check the construction.
"""
import hashlib
import math
import secrets
import time

DOMAIN = "UMBERA-MEET-PREMIUM-v1"


def is_prime(n, rounds=40):
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


def meet_exponent(epoch):
    """The denomination of a week: first prime >= 65537 + 512*epoch + 256."""
    c = 65537 + 512 * epoch + 256
    while not is_prime(c):
        c += 1
    return c


def fdh(n, key_id, nonce, epoch):
    k = (n.bit_length() + 7) // 8
    domain = f"{DOMAIN}:{epoch}".encode()
    out, counter = b"", 0
    while len(out) < k + 32:
        out += hashlib.sha256(
            domain + b"\0" + key_id.encode() + b"\0" + nonce + counter.to_bytes(4, "big")
        ).digest()
        counter += 1
    return int.from_bytes(out[: k + 32], "big") % n


def new_key(e, bits=2048):
    def prime():
        while True:
            p = secrets.randbits(bits // 2) | (3 << (bits // 2 - 2)) | 1
            if is_prime(p) and math.gcd(e, p - 1) == 1:
                return p

    p, q = prime(), prime()
    n = p * q
    return n, pow(e, -1, (p - 1) * (q - 1))


def main():
    epoch = int(time.time()) // 604800
    e = meet_exponent(epoch)
    n, d = new_key(e)
    k = (n.bit_length() + 7) // 8
    key_id = hashlib.sha256(n.to_bytes(k, "big")).hexdigest()[:16]

    print("1. Phone: picks 16 random nonces and blinds them")
    pending = []
    for _ in range(16):
        nonce = secrets.token_bytes(32)
        while True:
            r = int.from_bytes(secrets.token_bytes(k + 32), "big") % n
            if r > 1 and math.gcd(r, n) == 1:
                break
        pending.append((nonce, r, fdh(n, key_id, nonce, epoch) * pow(r, e, n) % n))

    print("2. Server: checks Premium and signs numbers it cannot read")
    issued_view = [blinded for _, _, blinded in pending]
    blind_sigs = [pow(b, d, n) for b in issued_view]

    print("3. Phone: removes the blinding")
    passes = [(nonce, s * pow(r, -1, n) % n) for (nonce, r, _), s in zip(pending, blind_sigs)]

    print("4. Later, with no account token, one pass is spent on a room")
    nonce, sig = secrets.choice(passes)
    valid = pow(sig, e, n) == fdh(n, key_id, nonce, epoch)
    print("   server accepts the pass:", valid)

    print("\nWhat the server saw at issue (first 3 of 16):")
    for b in issued_view[:3]:
        print("  ", hex(b)[:66] + "...")
    print("What the server sees when the pass is spent:")
    print("   nonce    ", nonce.hex())
    print("   signature", hex(sig)[:66] + "...")
    print("The spent values appear in the issue log:", sig in issued_view or sig in blind_sigs)

    # For ANY issued number there is a blinding factor that would turn it into
    # this very pass, so the server has no way to tell which one it was.
    fits = 0
    for blinded, blind_sig in zip(issued_view, blind_sigs):
        r = blind_sig * pow(sig, -1, n) % n
        fits += fdh(n, key_id, nonce, epoch) * pow(r, e, n) % n == blinded
    print(f"Issue records consistent with this pass: {fits} of {len(issued_view)}")
    print("Changed nonce accepted:", pow(sig, e, n) == fdh(n, key_id, nonce[:-1] + bytes([nonce[-1] ^ 1]), epoch))


if __name__ == "__main__":
    main()
