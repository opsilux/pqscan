"""Pin derived constants to values published in the standards."""

import hashlib
import unittest

from pqscan import constants as c


def _ec_mul(k, point, a, p):
    """Affine double-and-add on y^2 = x^3 + ax + b; returns None for the point at infinity."""
    def add(P, Q):
        if P is None:
            return Q
        if Q is None:
            return P
        if P[0] == Q[0] and (P[1] + Q[1]) % p == 0:
            return None
        if P == Q:
            lam = (3 * P[0] * P[0] + a) * pow(2 * P[1], -1, p) % p
        else:
            lam = (Q[1] - P[1]) * pow(Q[0] - P[0], -1, p) % p
        x = (lam * lam - P[0] - Q[0]) % p
        return x, (lam * (P[0] - x) - P[1]) % p

    result = None
    while k:
        if k & 1:
            result = add(result, point)
        point = add(point, point)
        k >>= 1
    return result


# FIPS 46-3 tables that only the known-answer test needs (bits numbered from 1 = most significant)
DES_IP = (58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
          64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3,
          61, 53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7)
DES_FP = tuple(DES_IP.index(i) + 1 for i in range(1, 65))
DES_E = (32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17,
         16, 17, 18, 19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1)
DES_PC1 = (57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60, 52, 44, 36,
           63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29, 21, 13, 5, 28, 20, 12, 4)
DES_PC2 = (14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2,
           41, 52, 31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32)
DES_SHIFTS = (1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1)


def _permute(value, table, width):
    out = 0
    for src in table:
        out = (out << 1) | (value >> (width - src) & 1)
    return out


def _des_encrypt(key, block):
    """Textbook DES with the scanner's S-boxes and P: a wrong entry breaks the known answers."""
    k = _permute(key, DES_PC1, 64)
    left, right = k >> 28, k & 0xFFFFFFF
    subkeys = []
    for s in DES_SHIFTS:
        left = ((left << s) | (left >> (28 - s))) & 0xFFFFFFF
        right = ((right << s) | (right >> (28 - s))) & 0xFFFFFFF
        subkeys.append(_permute((left << 28) | right, DES_PC2, 56))
    b = _permute(block, DES_IP, 64)
    l, r = b >> 32, b & 0xFFFFFFFF
    for subkey in subkeys:
        x = _permute(r, DES_E, 32) ^ subkey
        f = 0
        for box in range(8):
            f = (f << 4) | c.des_sbox(box, (x >> (42 - 6 * box)) & 0x3F)
        l, r = r, l ^ _permute(f, c.DES_P, 32)
    return _permute((r << 32) | l, DES_FP, 64)


def _gf_mul(a, b):
    """Multiplication in GF(2^8) modulo x^8 + x^7 + x^6 + x + 1 (GOST R 34.12-2015)."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a = ((a << 1) ^ (0x1C3 if a & 0x80 else 0)) & 0xFF
        b >>= 1
    return r


def _kuznyechik_encrypt(key, block):
    """Kuznyechik (RFC 7801) with the scanner's pi and linear coefficients."""
    def lin(x):
        for _ in range(16):
            x = [_xor_all(_gf_mul(k, b) for k, b in zip(c.KUZNYECHIK_L, x))] + x[:15]
        return x

    def lsx(k, x):
        return lin([c.GOST_PI[a ^ b] for a, b in zip(k, x)])

    consts = [lin([0] * 15 + [i]) for i in range(1, 33)]
    keys = [list(key[:16]), list(key[16:])]
    for i in range(4):
        a1, a0 = keys[-2], keys[-1]
        for const in consts[8 * i:8 * i + 8]:
            a1, a0 = [x ^ y for x, y in zip(lsx(const, a1), a0)], a1
        keys += [a1, a0]
    x = list(block)
    for k in keys[:9]:
        x = lsx(k, x)
    return bytes(a ^ b for a, b in zip(x, keys[9]))


def _xor_all(values):
    out = 0
    for v in values:
        out ^= v
    return out


def _magma_encrypt(key, block):
    """Magma (RFC 8891) with the scanner's S-boxes."""
    k = [int.from_bytes(key[4 * i:4 * i + 4], "big") for i in range(8)]
    order = k * 3 + k[::-1]

    def g(word, subkey):
        x = (word + subkey) & 0xFFFFFFFF
        y = sum(c.MAGMA_SBOX[i][(x >> 4 * i) & 0xF] << 4 * i for i in range(8))
        return ((y << 11) | (y >> 21)) & 0xFFFFFFFF

    a1, a0 = int.from_bytes(block[:4], "big"), int.from_bytes(block[4:], "big")
    for subkey in order[:31]:
        a1, a0 = a0, g(a0, subkey) ^ a1
    return ((g(a0, order[31]) ^ a1) << 32 | a0).to_bytes(8, "big")


class TestConstants(unittest.TestCase):
    def test_aes(self):
        sbox = c.aes_sbox()
        self.assertEqual((sbox[0x00], sbox[0x01], sbox[0x53], sbox[0xFF]), (0x63, 0x7C, 0xED, 0x16))
        self.assertEqual(len(set(sbox)), 256)
        self.assertEqual(c.aes_inv_sbox()[0x63], 0x00)
        self.assertEqual(c.aes_te0()[0], 0xC66363A5)

    def test_sha2(self):
        self.assertEqual(c.sha256_k()[0], 0x428A2F98)
        self.assertEqual(c.sha256_k()[63], 0xC67178F2)
        self.assertEqual(c.sha256_h(), [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                                        0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19])
        self.assertEqual(c.sha512_k()[0], 0x428A2F98D728AE22)
        self.assertEqual(c.sha512_k()[79], 0x6C44198C4A475817)
        self.assertEqual(c.sha512_h()[0], 0x6A09E667F3BCC908)

    def test_md5_keccak(self):
        self.assertEqual(c.md5_t()[0], 0xD76AA478)
        self.assertEqual(c.md5_t()[63], 0xEB86D391)
        rc = c.keccak_rc()
        self.assertEqual((rc[0], rc[1], rc[2], rc[23]), (0x1, 0x8082, 0x800000000000808A, 0x8000000080008008))

    def test_p256(self):
        self.assertEqual(c.P256_P, 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF)
        g = (c.P256_GX, c.P256_GY)
        self.assertEqual((g[1] ** 2 - (g[0] ** 3 - 3 * g[0] + c.P256_B)) % c.P256_P, 0)
        self.assertIsNone(_ec_mul(c.P256_N, g, -3, c.P256_P))

    def test_secp256k1(self):
        g = (c.SECP256K1_GX, c.SECP256K1_GY)
        self.assertEqual((g[1] ** 2 - (g[0] ** 3 + 7)) % c.SECP256K1_P, 0)
        self.assertIsNone(_ec_mul(c.SECP256K1_N, g, 0, c.SECP256K1_P))

    def test_ed25519(self):
        self.assertEqual(c.ED25519_D,
                         37095705934669439343138083508754565189542113879843219016388785533085940283555)

    def test_des(self):
        # known answers: J. Orlin Grabbe's worked example and the FIPS 81 "Now is t" block
        self.assertEqual(_des_encrypt(0x133457799BBCDFF1, 0x0123456789ABCDEF), 0x85E813540F0AB405)
        self.assertEqual(_des_encrypt(0x0123456789ABCDEF, int.from_bytes(b"Now is t", "big")), 0x3FA40E8A984D4815)
        # the known answers touch only some S-box entries: every row must also be a permutation of 0..15
        for box in c.DES_SBOX:
            for row in range(4):
                self.assertEqual(sorted(box[16 * row:16 * row + 16]), list(range(16)))
        # all 512 words of the layouts real code ships, against the tables published in mbed TLS 3.6.0
        # (SB1..SB8, library/des.c) and OpenSSL 3.0.0 (DES_SPtrans, crypto/des/spr.h): SHA-256 of the words big-endian
        def digest(tables):
            return hashlib.sha256(b"".join(c.words_be(t, 4) for t in tables)).hexdigest()
        self.assertEqual(digest(c.des_sp_d3des()), "24bd555e36bb703b89567a2928e899e338cc32dffa5dbb37d5b848be663633a6")
        self.assertEqual(digest(c.des_sp_ssleay()), "69b0bd90b1b0bcfdb9450dae0c58dd831ac7ce5e4e8c2932b90d2c8b0d99f7c7")
        self.assertEqual(c.des_sp_ssleay()[1][:4], [0x40108010, 0x00000000, 0x00108000, 0x40100000])

    def test_ml_kem_ml_dsa(self):
        # FIPS 203 Appendix A
        self.assertEqual(c.mlkem_zetas()[:8], [1, 1729, 2580, 3289, 2642, 630, 1897, 848])
        self.assertEqual(c.mlkem_gammas()[:6], [17, 3312, 2761, 568, 583, 2746])  # 17, -17, 2761, -2761, ...
        # pq-crystals reference implementation (Montgomery form, centred)
        kem_mont = c.centered(c.montgomery(c.mlkem_zetas(), c.MLKEM_Q, 16), c.MLKEM_Q)
        self.assertEqual(kem_mont[:8], [-1044, -758, -359, -1517, 1493, 1422, 287, 202])
        # FIPS 204 Appendix B; pq-crystals reference; BoringSSL / OpenSSL (Montgomery form, not centred)
        self.assertEqual(c.mldsa_zetas()[1:6], [4808194, 3765607, 3761513, 5178923, 5496691])
        dsa_mont = c.montgomery(c.mldsa_zetas(), c.MLDSA_Q, 32)
        self.assertEqual(c.centered(dsa_mont, c.MLDSA_Q)[1:8], [25847, -2608894, -518909, 237124, -777960, -876248, 466468])
        self.assertEqual(dsa_mont[:6], [4193792, 25847, 5771523, 7861508, 237124, 7602457])

    def test_gost(self):
        self.assertEqual(sorted(c.GOST_PI), list(range(256)))
        # RFC 7801 and GOST R 34.13-2015 Appendix A (ECB)
        key = bytes.fromhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
        for plain, cipher in (("1122334455667700ffeeddccbbaa9988", "7f679d90bebc24305a468d42b9d4edcd"),
                              ("00112233445566778899aabbcceeff0a", "b429912c6e0032f9285452d76718d08b"),
                              ("112233445566778899aabbcceeff0a00", "f0ca33549d247ceef3f5a5313bd4b157"),
                              ("2233445566778899aabbcceeff0a0011", "d0b09ccde830b9eb3a02c4c5aa8ada98")):
            self.assertEqual(_kuznyechik_encrypt(key, bytes.fromhex(plain)).hex(), cipher)
        # RFC 8891 and GOST R 34.13-2015 Appendix A (ECB)
        key = bytes.fromhex("ffeeddccbbaa99887766554433221100f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
        for plain, cipher in (("fedcba9876543210", "4ee901e5c2d8ca3d"), ("92def06b3c130a59", "2b073f0494f372a0"),
                              ("db54c704f8189d20", "de70e715d3556e48"), ("4a98fb2e67a8024c", "11d8d9e9eacfbc1e"),
                              ("8912409b17b57e41", "7c68260996c67efb")):
            self.assertEqual(_magma_encrypt(key, bytes.fromhex(plain)).hex(), cipher)
        # CryptoPro-A (RFC 4357): the generator (1, y) lies on y^2 = x^3 - 3x + 166 and has order q
        g = (1, c.GOST_CPA_GY)
        self.assertEqual((g[1] ** 2 - (1 - 3 + 166)) % c.GOST_CPA_P, 0)
        self.assertIsNone(_ec_mul(c.GOST_CPA_Q, g, -3, c.GOST_CPA_P))

    def test_der_oid(self):
        self.assertEqual(c.der_oid("1.2.840.113549.1.1.1").hex(), "06092a864886f70d010101")
        self.assertEqual(c.der_oid("1.3.101.112").hex(), "06032b6570")


if __name__ == "__main__":
    unittest.main()
