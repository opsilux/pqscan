"""Compliance lenses: the EU ACM v2 catalogue applied to what a scan found."""

import datetime
import unittest

from pqscan import policy
from pqscan import signatures as sig


class TestAcm(unittest.TestCase):
    def test_every_algorithm_is_covered(self):
        # certificates, keys and library hints are context, not mechanisms the catalogue rates
        uncovered = [a.name for a in sig.ALGORITHMS.values()
                     if a.risk != sig.INFO and a.name not in policy.ACM_V2.rules and a.name != "Embedded private key"]
        self.assertEqual(uncovered, [])

    def test_verdicts_from_the_catalogue(self):
        acm, day = policy.ACM_V2, datetime.date(2026, 10, 2)
        self.assertEqual(acm.verdict("MD5", day)[0], policy.NOT_AGREED)
        self.assertEqual(acm.verdict("X25519", day)[0], policy.NOT_AGREED)  # Curve25519 is not in ACM v2
        self.assertEqual(acm.verdict("AES-256", day)[0], policy.RECOMMENDED)
        self.assertEqual(acm.verdict("RSA", day)[0], policy.DEPENDS)
        self.assertIn("hybrid", acm.verdict("ML-KEM (Kyber)", day)[1])

    def test_legacy_acceptance_expires(self):
        # Triple-DES is legacy until the end of 2027
        self.assertEqual(policy.ACM_V2.verdict("DES/3DES", datetime.date(2027, 12, 31))[0], policy.LEGACY)
        self.assertEqual(policy.ACM_V2.verdict("DES/3DES", datetime.date(2028, 1, 1))[0], policy.EXPIRED)

    def test_summary_puts_the_worst_first(self):
        groups = policy.summarise(policy.ACM_V2, {"AES": 4, "MD5": 2, "SHA-1": 7, "X.509 certificate": 1},
                                  datetime.date(2026, 10, 2))
        self.assertEqual([status for status, _ in groups], [policy.NOT_AGREED, policy.RECOMMENDED])
        self.assertEqual([name for name, _, _ in groups[0][1]], ["SHA-1", "MD5"])  # most items first


if __name__ == "__main__":
    unittest.main()
