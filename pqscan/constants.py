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


# ---------------------------------------------------------------- DES (FIPS 46-3)

# The S-boxes and the permutation P are tables in the standard rather than formulas; the tests check
# them with known-answer vectors. Everything implementations store is derived from these two.
DES_SBOX = (
    (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8,
     4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5,
     0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1,
     13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9,
     10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6,
     4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8,
     9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6,
     1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2,
     7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
)
DES_P = (16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19, 13, 30, 6,
         22, 11, 4, 25)


def des_sbox(box, x):
    """S-box `box` (0-7) for the 6-bit input x = b1..b6, b1 most significant: row b1b6, column b2..b5."""
    return DES_SBOX[box][((x >> 4) & 2 | x & 1) * 16 + ((x >> 1) & 0xF)]


def _rotl32(x, n):
    n %= 32
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF if n else x


def _reverse(x, bits):
    return int(f"{x:0{bits}b}"[::-1], 2)


@lru_cache(None)
def des_sp():
    """SP tables: each S-box output already moved by P, as 32-bit words in the standard's bit order."""
    def permute(word):
        return sum(1 << (31 - i) for i, src in enumerate(DES_P) if word >> (32 - src) & 1)
    return [[permute(des_sbox(box, x) << (28 - 4 * box)) for x in range(64)] for box in range(8)]


@lru_cache(None)
def des_sp_d3des():
    """SP tables as D3DES-derived code stores them (mbed TLS, the Linux kernel): rotated left by one."""
    return [[_rotl32(v, 1) for v in table] for table in des_sp()]


@lru_cache(None)
def des_sp_ssleay():
    """DES_SPtrans as SSLeay-derived code stores it (OpenSSL, LibreSSL, BoringSSL, pppd): bit order reversed,
    rotated left by three, and indexed with the six input bits in reverse order."""
    return [[_rotl32(_reverse(table[_reverse(x, 6)], 32), 3) for x in range(64)] for table in des_sp()]


# ---------------------------------------------------------------- ML-KEM / ML-DSA (FIPS 203 / FIPS 204)

MLKEM_Q, MLKEM_ZETA = 3329, 17       # 17 is a primitive 256th root of unity mod 3329
MLDSA_Q, MLDSA_ZETA = 8380417, 1753  # 1753 is a primitive 512th root of unity mod 8380417


@lru_cache(None)
def mlkem_zetas():
    """FIPS 203 Appendix A: zeta^BitRev7(i) mod q, the roots the NTT steps through."""
    return [pow(MLKEM_ZETA, _reverse(i, 7), MLKEM_Q) for i in range(128)]


@lru_cache(None)
def mlkem_gammas():
    """FIPS 203 Appendix A: zeta^(2 BitRev7(i) + 1) mod q, the roots of the base-case multiplication."""
    return [pow(MLKEM_ZETA, 2 * _reverse(i, 7) + 1, MLKEM_Q) for i in range(128)]


@lru_cache(None)
def mldsa_zetas():
    """FIPS 204 Appendix B: zeta^BitRev8(k) mod q."""
    return [pow(MLDSA_ZETA, _reverse(k, 8), MLDSA_Q) for k in range(256)]


def montgomery(values, q, bits):
    """Values times 2^bits mod q: how implementations with Montgomery multiplication store constants."""
    return [v * (1 << bits) % q for v in values]


def centered(values, q):
    """Values moved into (-q/2, q/2], as reference implementations keep them in signed integers."""
    return [v - q if v > q // 2 else v for v in values]


# ---------------------------------------------------------------- GOST (Russian national standards)

# GOST R 34.12-2015 (RFC 7801): the S-box pi of the Kuznyechik cipher, which the Streebog hash
# (GOST R 34.11-2012, RFC 6986) uses too, and the coefficients of Kuznyechik's linear transformation.
# Like DES these are tables, not formulas; the tests check them with the standards' test vectors.
GOST_PI = (
    252, 238, 221, 17, 207, 110, 49, 22, 251, 196, 250, 218, 35, 197, 4, 77, 233, 119, 240, 219, 147, 46, 153, 186,
    23, 54, 241, 187, 20, 205, 95, 193, 249, 24, 101, 90, 226, 92, 239, 33, 129, 28, 60, 66, 139, 1, 142, 79, 5, 132,
    2, 174, 227, 106, 143, 160, 6, 11, 237, 152, 127, 212, 211, 31, 235, 52, 44, 81, 234, 200, 72, 171, 242, 42, 104,
    162, 253, 58, 206, 204, 181, 112, 14, 86, 8, 12, 118, 18, 191, 114, 19, 71, 156, 183, 93, 135, 21, 161, 150, 41,
    16, 123, 154, 199, 243, 145, 120, 111, 157, 158, 178, 177, 50, 117, 25, 61, 255, 53, 138, 126, 109, 84, 198, 128,
    195, 189, 13, 87, 223, 245, 36, 169, 62, 168, 67, 201, 215, 121, 214, 246, 124, 34, 185, 3, 224, 15, 236, 222, 122,
    148, 176, 188, 220, 232, 40, 80, 78, 51, 10, 74, 167, 151, 96, 115, 30, 0, 98, 68, 26, 184, 56, 130, 100, 159, 38,
    65, 173, 69, 70, 146, 39, 94, 85, 47, 140, 163, 165, 125, 105, 213, 149, 59, 7, 88, 179, 64, 134, 172, 29, 247, 48,
    55, 107, 228, 136, 217, 231, 137, 225, 27, 131, 73, 76, 63, 248, 254, 141, 83, 170, 144, 202, 216, 133, 97, 32,
    113, 103, 164, 45, 43, 9, 91, 203, 155, 37, 208, 190, 229, 108, 82, 89, 166, 116, 210, 230, 244, 180, 192, 209,
    102, 175, 194, 57, 75, 99, 182)
KUZNYECHIK_L = (148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1)
# GOST R 34.12-2015 (RFC 8891): the S-boxes pi0..pi7 of the Magma cipher (id-tc26-gost-28147-param-Z)
MAGMA_SBOX = (
    (12, 4, 6, 2, 10, 5, 11, 9, 14, 8, 13, 7, 0, 3, 15, 1), (6, 8, 2, 3, 9, 10, 5, 12, 1, 14, 4, 7, 11, 13, 0, 15),
    (11, 3, 5, 8, 2, 15, 10, 13, 14, 1, 7, 4, 12, 9, 6, 0), (12, 8, 2, 1, 13, 4, 15, 6, 7, 0, 10, 5, 3, 14, 9, 11),
    (7, 15, 5, 10, 8, 1, 6, 13, 0, 9, 3, 14, 11, 4, 2, 12), (5, 13, 15, 6, 9, 2, 12, 10, 11, 7, 8, 1, 4, 3, 14, 0),
    (8, 14, 2, 5, 6, 9, 1, 12, 15, 4, 11, 0, 13, 10, 3, 7), (1, 7, 14, 13, 0, 5, 8, 3, 4, 15, 10, 6, 9, 12, 11, 2))
# GOST R 34.10 curve id-GostR3410-2001-CryptoPro-A-ParamSet (RFC 4357): y^2 = x^3 - 3x + 166 mod 2^256 - 617,
# generator (1, y); also used with GOST R 34.10-2012
GOST_CPA_P = 2 ** 256 - 617
GOST_CPA_Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF6C611070995AD10045841B09B761B893
GOST_CPA_GY = 0x8D91E471E0989CDA27DF505A453F2B7635294F2DDF23E3B122ACC99C9E9F1E14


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
    mask = (1 << 8 * width) - 1  # negative values as two's complement
    return b"".join((w & mask).to_bytes(width, "little") for w in words)


def words_be(words, width):
    mask = (1 << 8 * width) - 1
    return b"".join((w & mask).to_bytes(width, "big") for w in words)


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


def int_hex(n, size):
    """The number as hexadecimal text, as libraries that parse curve parameters at run time keep it
    (OpenSSL's GOST engine with BN_hex2bn, Bouncy Castle with BigInteger), in upper and lower case."""
    text = f"{n:0{2 * size}X}"
    return [text.encode(), text.lower().encode()]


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
