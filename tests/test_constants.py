"""Pin derived constants to values published in the standards."""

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

    def test_der_oid(self):
        self.assertEqual(c.der_oid("1.2.840.113549.1.1.1").hex(), "06092a864886f70d010101")
        self.assertEqual(c.der_oid("1.3.101.112").hex(), "06032b6570")


if __name__ == "__main__":
    unittest.main()
