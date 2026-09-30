"""Cryptographic constants, derived from their mathematical definitions rather than typed by hand.

Deriving them removes the risk of a typo silently breaking detection; tests pin a few
well-known values from the specs to prove the derivations are right.
"""

import math
from functools import lru_cache


# ---------------------------------------------------------------- helpers

def _primes(count):
    out, n = [], 2
    while len(out) < count:
        if all(n % p for p in out if p * p <= n):
            out.append(n)
        n += 1
    return out


def _iroot(n, k):
    """Largest integer r with r**k <= n."""
    lo, hi = 0, 1 << (n.bit_length() // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _rotl8(x, n):
    return ((x << n) | (x >> (8 - n))) & 0xFF


def _xtime(x):
    return ((x << 1) ^ (0x1B if x & 0x80 else 0)) & 0xFF


# ---------------------------------------------------------------- AES

@lru_cache(None)
def aes_sbox():
    """FIPS 197 S-box: multiplicative inverse in GF(2^8) followed by the affine transform."""
    sbox = [0] * 256
    p = q = 1
    while True:
        p = p ^ _xtime(p)  # p *= 3
        q ^= q << 1        # q /= 3
        q ^= q << 2
        q ^= q << 4
        q &= 0xFF
        if q & 0x80:
            q ^= 0x09
        sbox[p] = q ^ _rotl8(q, 1) ^ _rotl8(q, 2) ^ _rotl8(q, 3) ^ _rotl8(q, 4) ^ 0x63
        if p == 1:
            break
    sbox[0] = 0x63
    return bytes(sbox)


@lru_cache(None)
def aes_inv_sbox():
    inv = [0] * 256
    for i, s in enumerate(aes_sbox()):
        inv[s] = i
    return bytes(inv)


@lru_cache(None)
def aes_te0():
    """First encryption T-table used by table-driven AES (OpenSSL, many embedded libs)."""
    return [(_xtime(s) << 24) | (s << 16) | (s << 8) | (_xtime(s) ^ s) for s in aes_sbox()]


# ---------------------------------------------------------------- SHA-2 (FIPS 180-4)

@lru_cache(None)
def sha256_k():
    """Fractional parts of the cube roots of the first 64 primes."""
    return [_iroot(p << 96, 3) & 0xFFFFFFFF for p in _primes(64)]


@lru_cache(None)
def sha256_h():
    """Fractional parts of the square roots of the first 8 primes."""
    return [math.isqrt(p << 64) & 0xFFFFFFFF for p in _primes(8)]


@lru_cache(None)
def sha512_k():
    return [_iroot(p << 192, 3) & 0xFFFFFFFFFFFFFFFF for p in _primes(80)]


@lru_cache(None)
def sha512_h():
    return [math.isqrt(p << 128) & 0xFFFFFFFFFFFFFFFF for p in _primes(8)]


# ---------------------------------------------------------------- SHA-1 / MD5

SHA1_H = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
SHA1_K = [0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6]


@lru_cache(None)
def md5_t():
    """RFC 1321: T[i] = floor(2^32 * |sin(i + 1)|)."""
    return [int(abs(math.sin(i + 1)) * 2 ** 32) & 0xFFFFFFFF for i in range(64)]


# ---------------------------------------------------------------- SHA-3 / Keccak (FIPS 202)

def _keccak_rc_bit(t):
    if t % 255 == 0:
        return 1
    r = 1
    for _ in range(t % 255):
        r <<= 1
        if r & 0x100:
            r ^= 0x171
    return r & 1


@lru_cache(None)
def keccak_rc():
    out = []
    for ir in range(24):
        rc = 0
        for j in range(7):
            if _keccak_rc_bit(j + 7 * ir):
                rc |= 1 << ((1 << j) - 1)
        out.append(rc)
    return out


# ---------------------------------------------------------------- Blowfish (hex digits of pi)

BLOWFISH_P = [0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344, 0xA4093822, 0x299F31D0]


# ---------------------------------------------------------------- elliptic curves

P256_P = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
P256_GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
P256_GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

P384_P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1

SECP256K1_P = 2 ** 256 - 2 ** 32 - 977
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8

CURVE25519_P = 2 ** 255 - 19
ED25519_D = (-121665 * pow(121666, -1, CURVE25519_P)) % CURVE25519_P
ED25519_BY = (4 * pow(5, -1, CURVE25519_P)) % CURVE25519_P


# ---------------------------------------------------------------- byte helpers

def words_le(words, width):
    return b"".join(w.to_bytes(width, "little") for w in words)


def words_be(words, width):
    return b"".join(w.to_bytes(width, "big") for w in words)


def int_both(n, size):
    """Big number as big-endian (DER, tables) and little-endian (limb arrays) bytes."""
    return [n.to_bytes(size, "big"), n.to_bytes(size, "little")]


def int_all(n, size):
    """Every byte layout a bignum constant takes in real binaries.

    Besides plain big- and little-endian, bignum libraries (OpenSSL BN, mbed TLS MPI) store
    numbers as arrays of 32/64-bit limbs, least significant limb first, each limb in the CPU's
    native order. On big-endian CPUs (MIPS routers, PowerPC) that gives a "mixed" layout.
    """
    layouts = int_both(n, size)
    for width in (4, 8):
        limbs = [(n >> (8 * width * k)) & ((1 << (8 * width)) - 1) for k in range(size // width)]
        layouts.append(b"".join(limb.to_bytes(width, "big") for limb in limbs))
    return list(dict.fromkeys(layouts))


def der_oid(dotted):
    """DER encoding of an OBJECT IDENTIFIER, including tag and length."""
    arcs = [int(a) for a in dotted.split(".")]
    body = bytearray([40 * arcs[0] + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append(0x80 | (arc & 0x7F))
            arc >>= 7
        body.extend(reversed(chunk))
    return bytes([0x06, len(body)]) + bytes(body)
