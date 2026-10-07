"""Compliance lenses: what a rulebook says about the algorithms a scan found.

ACM v2: the ECCG "Agreed Cryptographic Mechanisms" version 2.0 (April 2025), the catalogue European
cybersecurity certification (EUCC) accepts and the reference for the Cyber Resilience Act's "state of the
art" cryptography. R = recommended; L[year] = legacy, accepted until the end of that year; mechanisms the
catalogue does not list are not agreed.
"""

import datetime
from dataclasses import dataclass, field

NOT_AGREED = "not agreed"
EXPIRED = "legacy, expired"
DEPENDS = "depends on key size"
LEGACY = "legacy"
RECOMMENDED = "recommended"
ORDER = [NOT_AGREED, EXPIRED, DEPENDS, LEGACY, RECOMMENDED]


@dataclass(frozen=True)
class Rule:
    status: str           # NOT_AGREED, DEPENDS, LEGACY or RECOMMENDED
    until: int = None     # last year a legacy mechanism is accepted
    note: str = ""


@dataclass(frozen=True)
class Size:
    at_least: int         # bits
    status: str
    until: int = None     # last year a legacy size is accepted
    note: str = ""


@dataclass(frozen=True)
class Policy:
    key: str
    title: str
    rules: dict           # algorithm name (signatures.ALGORITHMS) -> Rule
    sizes: dict = field(default_factory=dict)    # algorithm name -> [Size], largest first: judged by key size
    curves: dict = field(default_factory=dict)   # curve name -> status, for keys on curves without their own name

    def verdict(self, algorithm, today=None):
        """(status, note) for an algorithm, with legacy acceptance checked against today's date."""
        rule = self.rules.get(algorithm)
        if rule is None:
            return None
        return _dated(rule.status, rule.until, rule.note, today)

    def key_verdict(self, key, today=None):
        """(status, note) for a key or certificate whose size is known (keys.Key); None if the rulebook is silent.

        A key has one size, so RSA-2048 gets a definite answer where RSA found in code can only "depend on key size".
        """
        if key.size and key.algorithm in self.sizes:
            for size in self.sizes[key.algorithm]:
                if key.size >= size.at_least:
                    return _dated(size.status, size.until, size.note, today)
        if key.detail and key.algorithm == "ECC (generic)" and self.curves:
            return (self.curves[key.detail], "") if key.detail in self.curves else (NOT_AGREED, "curve not listed")
        return self.verdict(key.algorithm, today)


def _dated(status, until, note, today):
    today = today or datetime.date.today()
    if status == LEGACY and until is not None and today.year > until:
        return EXPIRED, note or f"accepted until the end of {until}"
    return status, note


_CURVES = "on the agreed curves (NIST P-256/384/521, Brainpool, FRP256v1)"
ACM_V2 = Policy("acm", "EU ACM v2.0 (ECCG Agreed Cryptographic Mechanisms, April 2025)", {
    "AES": Rule(RECOMMENDED), "AES-128": Rule(RECOMMENDED), "AES-256": Rule(RECOMMENDED),
    "DES/3DES": Rule(LEGACY, 2027,
                     "only Triple-DES with 168-bit keys, until the end of 2027; single DES is not agreed"),
    "Blowfish": Rule(NOT_AGREED), "RC4": Rule(NOT_AGREED),
    "Salsa20/ChaCha20": Rule(NOT_AGREED), "Salsa20/ChaCha20 (128-bit key)": Rule(NOT_AGREED),
    "MD5": Rule(NOT_AGREED),
    "SHA-1": Rule(NOT_AGREED, note="only HMAC-SHA-1 is accepted, as legacy until 2030"),
    "SHA-256": Rule(RECOMMENDED, note="SHA-224 was legacy until 2025"),
    "SHA-512": Rule(RECOMMENDED), "SHA-3/Keccak": Rule(RECOMMENDED),
    "RSA": Rule(DEPENDS, note="recommended from 3000 bits; 1900-2999 bits (RSA-2048) was legacy until 31 Dec 2025"),
    "Code signature (RSA)": Rule(DEPENDS, note="recommended from 3000 bits; RSA-2048 was legacy until 31 Dec 2025"),
    "DH": Rule(DEPENDS, note="recommended from 3072-bit groups; 2048-bit groups were legacy until 2025"),
    "DSA": Rule(DEPENDS, note="recommended with agreed parameter sizes"),
    "ECDSA": Rule(RECOMMENDED, note=_CURVES), "ECDH": Rule(RECOMMENDED, note=_CURVES),
    "ECC (generic)": Rule(RECOMMENDED, note=_CURVES), "Code signature (ECDSA)": Rule(RECOMMENDED, note=_CURVES),
    "ECC P-256": Rule(RECOMMENDED), "ECC P-384": Rule(RECOMMENDED), "ECC P-521": Rule(RECOMMENDED),
    "ECC secp256k1": Rule(NOT_AGREED),
    "Ed25519": Rule(NOT_AGREED), "X25519": Rule(NOT_AGREED), "Curve25519": Rule(NOT_AGREED),
    "ML-KEM (Kyber)": Rule(RECOMMENDED, note="only in a hybrid with a classical key exchange"),
    "ML-DSA (Dilithium)": Rule(RECOMMENDED, note="only in a hybrid with a classical signature"),
    "SLH-DSA (SPHINCS+)": Rule(RECOMMENDED), "LMS / XMSS": Rule(RECOMMENDED),
    "HQC / FrodoKEM / McEliece": Rule(DEPENDS, note="FrodoKEM is recommended (in a hybrid); HQC and Classic "
                                                     "McEliece are not agreed"),
    "Falcon (FN-DSA)": Rule(NOT_AGREED), "NTRU Prime (sntrup761)": Rule(NOT_AGREED),
    "GOST R 34.10 (ECC)": Rule(NOT_AGREED), "Kuznyechik/Streebog (GOST)": Rule(NOT_AGREED),
    "Magma (GOST 28147-89)": Rule(NOT_AGREED),
}, sizes={
    "RSA": [Size(3000, RECOMMENDED), Size(1900, LEGACY, 2025, "1900-2999 bits (RSA-2048): legacy until 31 Dec 2025"),
            Size(0, NOT_AGREED, note="under 1900 bits")],
    "DH": [Size(3072, RECOMMENDED), Size(2048, LEGACY, 2025, "2048-bit groups: legacy until the end of 2025"),
           Size(0, NOT_AGREED, note="groups under 2048 bits")],
}, curves={"brainpoolP256r1": RECOMMENDED, "brainpoolP384r1": RECOMMENDED, "brainpoolP512r1": RECOMMENDED,
           "FRP256v1": RECOMMENDED})

POLICIES = {ACM_V2.key: ACM_V2}


def summarise(policy, counts, today=None):
    """Group algorithms by status: [(status, [(algorithm, items, note), ...])] in ORDER, skipping empty groups.
    `counts` maps algorithm names to how many items use them; names the policy does not cover are left out."""
    groups = {}
    for name, n in counts.items():
        verdict = policy.verdict(name, today)
        if verdict:
            status, note = verdict
            groups.setdefault(status, []).append((name, n, note))
    return [(status, sorted(groups[status], key=lambda g: (-g[1], g[0]))) for status in ORDER if status in groups]


def summarise_keys(policy, keys, today=None):
    """Like summarise(), for keys and certificates judged by their size: `keys` maps a label ('RSA-2048')
    to (a keys.Key with that label, how many there are)."""
    groups = {}
    for label, (key, n) in keys.items():
        verdict = policy.key_verdict(key, today)
        if verdict:
            status, note = verdict
            groups.setdefault(status, []).append((label, n, note))
    return [(status, sorted(groups[status], key=lambda g: (-g[1], g[0]))) for status in ORDER if status in groups]
