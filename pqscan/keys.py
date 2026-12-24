"""Key sizes from the keys and certificates in a scanned file: RSA modulus bits, elliptic curves, group sizes.

Decoded PEM blocks and whole DER files are read with a small ASN.1 reader. The bytes come from untrusted
firmware: every length is checked against the buffer, indefinite lengths are refused, and anything malformed
yields no key rather than an exception. Private keys are read only for their size; nothing else of them is kept.
"""

import hashlib
from dataclasses import dataclass, replace

CERTIFICATE, PUBLIC, PRIVATE, PARAMETERS = "certificate", "public key", "private key", "parameters"
# A private key a library publishes in its own source and compiles in for its self-tests. Every copy of the
# library carries it, so it is not a key of the device or of its maker.
TEST_KEY = "published test key"

# SHA-256 of the DER of each known test key. GnuTLS: lib/crypto-selftests-pk.c (rsa_2048_privkey,
# dsa_2048_privkey, ecdsa_secp256r1/192r1/224r1/384r1/521r1_privkey, gost01/gost12_256/gost12_512_privkey,
# eddsa_ed25519/ed448_privkey). The ten that GnuTLS 3.8 compiles into libgnutls.so.30 match byte for byte.
_PUBLISHED_TEST_KEYS = {
    "2859ff03b44c8f0e4f96604b8cced325ef4d01ca935422b2041d88d8809f8fa1",  # RSA-2048
    "09f1c1a4680df80b9e8e6e587d3a787de7402a919e366426ad807a1c0f8c98c1",  # DSA-2048
    "458022ddcb5598b39253bc027eb02c4f3dba00e2bdbaef239a35bc91c9bd4f3a",  # ECC P-256
    "7e38af7715bbb425a6aa8060b7c0af60aeb81d39975c55e83edcb9eae7a5e9f8",  # ECC P-192
    "09416ba3e0782523c56225fb168cd58cda7796e938db1b53f79b6abbaed2bbc7",  # ECC P-224
    "995b8d5b08ac126a74f39d812fc8cce270d026093d810f366de923bb0fe47f60",  # ECC P-384
    "60c323abe4854b03743005874156ef6e0343bc9c05c09a2a43335cdda19342b3",  # ECC P-521
    "0294b4406902e33bb02f89eaf4c691328790d7a9cd01b873d68edac994f310a1",  # GOST R 34.10-2001
    "d245e52c341a76645e1b0e56c58dc964cd4f3ecaea64a9c6d6db9897d4948a8a",  # GOST R 34.10-2012 (256)
    "87e288dc7dbc29a24241b596ec8c84f949d9f09f34fc0cf69242481fb2274770",  # GOST R 34.10-2012 (512)
    "323a1e2a6917c0615aa5e0144ba9ea0b18553c671284f2b75ca5dde1308c477b",  # Ed25519
    "803fc9d7eb40ea13dc82723b2d99780ac1e0335ba0b65d660e66994c613ed422",  # Ed448
}

_RSA = {"1.2.840.113549.1.1.1", "1.2.840.113549.1.1.10"}   # rsaEncryption, RSASSA-PSS
_EC = "1.2.840.10045.2.1"                                  # id-ecPublicKey
_DSA = "1.2.840.10040.4.1"
_DH = {"1.2.840.10046.2.1", "1.2.840.113549.1.3.1"}        # X9.42 dhpublicnumber, PKCS#3 dhKeyAgreement

# algorithm OID -> (algorithm name in signatures.ALGORITHMS, size in bits or None, parameter set)
_FIXED = {
    "1.3.101.112": ("Ed25519", 256, ""),
    "1.3.101.110": ("X25519", 256, ""),
    "1.3.101.113": ("ECC (generic)", 448, "Ed448"),
    "1.3.101.111": ("ECC (generic)", 448, "X448"),
    "2.16.840.1.101.3.4.4.1": ("ML-KEM (Kyber)", None, "ML-KEM-512"),
    "2.16.840.1.101.3.4.4.2": ("ML-KEM (Kyber)", None, "ML-KEM-768"),
    "2.16.840.1.101.3.4.4.3": ("ML-KEM (Kyber)", None, "ML-KEM-1024"),
    "2.16.840.1.101.3.4.3.17": ("ML-DSA (Dilithium)", None, "ML-DSA-44"),
    "2.16.840.1.101.3.4.3.18": ("ML-DSA (Dilithium)", None, "ML-DSA-65"),
    "2.16.840.1.101.3.4.3.19": ("ML-DSA (Dilithium)", None, "ML-DSA-87"),
    "1.2.643.2.2.19": ("GOST R 34.10 (ECC)", 256, "GOST R 34.10-2001"),
    "1.2.643.7.1.1.1.1": ("GOST R 34.10 (ECC)", 256, "GOST R 34.10-2012 (256)"),
    "1.2.643.7.1.1.1.2": ("GOST R 34.10 (ECC)", 512, "GOST R 34.10-2012 (512)"),
}
for _n, _set in enumerate(("SHA2-128s", "SHA2-128f", "SHA2-192s", "SHA2-192f", "SHA2-256s", "SHA2-256f",
                           "SHAKE-128s", "SHAKE-128f", "SHAKE-192s", "SHAKE-192f", "SHAKE-256s", "SHAKE-256f")):
    _FIXED[f"2.16.840.1.101.3.4.3.{20 + _n}"] = ("SLH-DSA (SPHINCS+)", None, f"SLH-DSA-{_set}")  # FIPS 205

# named curve OID -> (algorithm name, size in bits, curve name when the algorithm name does not carry it)
_CURVES = {
    "1.2.840.10045.3.1.7": ("ECC P-256", 256, ""),
    "1.3.132.0.34": ("ECC P-384", 384, ""),
    "1.3.132.0.35": ("ECC P-521", 521, ""),
    "1.3.132.0.10": ("ECC secp256k1", 256, ""),
    "1.2.840.10045.3.1.1": ("ECC (generic)", 192, "P-192"),
    "1.3.132.0.33": ("ECC (generic)", 224, "P-224"),
    "1.3.36.3.3.2.8.1.1.7": ("ECC (generic)", 256, "brainpoolP256r1"),
    "1.3.36.3.3.2.8.1.1.11": ("ECC (generic)", 384, "brainpoolP384r1"),
    "1.3.36.3.3.2.8.1.1.13": ("ECC (generic)", 512, "brainpoolP512r1"),
    "1.2.250.1.223.101.256.1": ("ECC (generic)", 256, "FRP256v1"),
}
_NAMED_BY_DETAIL = ("ML-KEM (Kyber)", "ML-DSA (Dilithium)", "SLH-DSA (SPHINCS+)", "GOST R 34.10 (ECC)")


@dataclass(frozen=True)
class Key:
    kind: str          # CERTIFICATE, PUBLIC, PRIVATE, TEST_KEY or PARAMETERS
    algorithm: str     # a name from signatures.ALGORITHMS
    size: int = None   # modulus, group or curve size in bits; None when the key does not say
    detail: str = ""   # curve or parameter set, when the algorithm name does not carry it

    @property
    def label(self):
        """'RSA-2048', 'DH-3072', 'ECC P-256', 'ECC brainpoolP256r1', 'Ed25519', 'ML-KEM-768'."""
        if self.detail and self.algorithm in _NAMED_BY_DETAIL:
            return self.detail
        if self.detail:
            return f"ECC {self.detail}"
        if self.size and self.algorithm in ("RSA", "DSA", "DH"):
            return f"{self.algorithm}-{self.size}"
        return self.algorithm


class _Malformed(Exception):
    pass


_MAX_ITEMS = 64  # elements read inside one constructed value; keys and certificates need far fewer


def _read(buf, pos, end):
    """(tag, start, end) of the element at `pos`; refuses anything that does not fit inside [pos, end)."""
    if end - pos < 2:
        raise _Malformed
    tag, n = buf[pos], buf[pos + 1]
    if tag & 0x1F == 0x1F:
        raise _Malformed  # multi-byte tags do not occur in keys
    pos += 2
    if n & 0x80:
        width = n & 0x7F
        if not 1 <= width <= 4 or end - pos < width:
            raise _Malformed  # indefinite (not DER) or absurd lengths
        n = int.from_bytes(buf[pos:pos + width], "big")
        pos += width
    if n > end - pos:
        raise _Malformed
    return tag, pos, pos + n


def _items(buf, item, tag=0x30):
    """The elements inside a constructed value with the given tag."""
    t, pos, end = item
    if t != tag:
        raise _Malformed
    out = []
    while pos < end:
        if len(out) == _MAX_ITEMS:
            raise _Malformed
        out.append(_read(buf, pos, end))
        pos = out[-1][2]
    return out


def _bits(buf, item):
    """Bit length of a non-negative INTEGER."""
    t, s, e = item
    if t != 0x02:
        raise _Malformed
    while s < e and buf[s] == 0:
        s += 1
    return (e - s - 1) * 8 + buf[s].bit_length() if s < e else 0


def _oid(buf, item):
    t, s, e = item
    if t != 0x06 or not 1 <= e - s <= 64 or buf[e - 1] & 0x80:
        raise _Malformed
    arcs, value = [], 0
    for b in bytes(buf[s:e]):
        value = (value << 7) | (b & 0x7F)
        if not b & 0x80:
            arcs.append(value)
            value = 0
    top = min(arcs[0] // 40, 2)
    return ".".join(map(str, [top, arcs[0] - 40 * top] + arcs[1:]))


def _algorithm(buf, item):
    """AlgorithmIdentifier -> (OID, parameters element or None)."""
    parts = _items(buf, item)
    if not parts:
        raise _Malformed
    return _oid(buf, parts[0]), (parts[1] if len(parts) > 1 else None)


def _group_bits(buf, params):
    """Size of p in DSA or DH domain parameters."""
    if params is None or params[0] != 0x30:
        return None
    fields = _items(buf, params)
    return _bits(buf, fields[0]) if fields else None


def _curve(buf, params):
    if params is not None and params[0] == 0x06:
        return _CURVES.get(_oid(buf, params))
    if params is not None and params[0] == 0x30:
        return ("ECC (generic)", None, "explicit parameters")
    return None


def _from_algorithm(kind, buf, oid, params, modulus=None):
    """A key from its algorithm identifier; `modulus()` reads RSA's size from the key itself."""
    if oid in _RSA:
        try:
            size = modulus() if modulus else None
        except (_Malformed, IndexError):
            size = None
        return Key(kind, "RSA", size)
    if oid == _EC:
        curve = _curve(buf, params)
        return Key(kind, *curve) if curve else Key(kind, "ECC (generic)")
    if oid == _DSA:
        return Key(kind, "DSA", _group_bits(buf, params))
    if oid in _DH:
        return Key(kind, "DH", _group_bits(buf, params))
    if oid in _FIXED:
        return Key(kind, *_FIXED[oid])
    return None


def _rsa_public_bits(buf, item):
    """RSAPublicKey {modulus, publicExponent} -> size of the modulus."""
    fields = _items(buf, item)
    if len(fields) != 2:
        raise _Malformed
    return _bits(buf, fields[0])


def _spki(kind, buf, item):
    """SubjectPublicKeyInfo {algorithm, subjectPublicKey BIT STRING}."""
    parts = _items(buf, item)
    if len(parts) != 2 or parts[1][0] != 0x03:
        raise _Malformed
    oid, params = _algorithm(buf, parts[0])
    _, s, e = parts[1]
    if s >= e or buf[s] != 0:
        raise _Malformed  # a key is a whole number of bytes
    return _from_algorithm(kind, buf, oid, params, lambda: _rsa_public_bits(buf, _read(buf, s + 1, e)))


def _certificate(buf, item):
    """Certificate {tbsCertificate, signatureAlgorithm, signature}; the key is in tbsCertificate."""
    outer = _items(buf, item)
    if len(outer) != 3:
        raise _Malformed
    tbs = _items(buf, outer[0])
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0  # explicit version
    # serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if len(tbs) < i + 6 or tbs[i][0] != 0x02:
        raise _Malformed
    return _spki(CERTIFICATE, buf, tbs[i + 5])


def _rsa_public(buf, item):
    return Key(PUBLIC, "RSA", _rsa_public_bits(buf, item))


def _rsa_private(buf, item):
    """RSAPrivateKey {version, modulus, publicExponent, privateExponent, primes, exponents, coefficient}."""
    fields = _items(buf, item)
    if len(fields) < 9 or fields[0][0] != 0x02:
        raise _Malformed
    return Key(PRIVATE, "RSA", _bits(buf, fields[1]))


def _ec_private(buf, item):
    """ECPrivateKey {version, privateKey, [0] parameters, [1] publicKey} (SEC 1)."""
    fields = _items(buf, item)
    if len(fields) < 2 or fields[0][0] != 0x02 or fields[1][0] != 0x04:
        raise _Malformed
    for t, s, e in fields[2:]:
        if t == 0xA0:
            curve = _curve(buf, _read(buf, s, e))
            if curve:
                return Key(PRIVATE, *curve)
    return Key(PRIVATE, "ECC (generic)")


def _pkcs8(buf, item):
    """PrivateKeyInfo {version, privateKeyAlgorithm, privateKey OCTET STRING, ...} (PKCS #8)."""
    fields = _items(buf, item)
    if len(fields) < 3 or fields[0][0] != 0x02 or fields[2][0] != 0x04:
        raise _Malformed
    oid, params = _algorithm(buf, fields[1])
    _, s, e = fields[2]
    key = _from_algorithm(PRIVATE, buf, oid, params, lambda: _bits(buf, _items(buf, _read(buf, s, e))[1]))
    if key and oid == _EC and not key.size:
        try:
            inner = _ec_private(buf, _read(buf, s, e))  # the curve may sit in the inner key instead
        except (_Malformed, IndexError):
            inner = None
        key = inner if inner and inner.size else key
    return key


def _dsa_private(buf, item):
    """OpenSSL's DSA private key {version, p, q, g, y, x}."""
    fields = _items(buf, item)
    if len(fields) != 6:
        raise _Malformed
    return Key(PRIVATE, "DSA", _bits(buf, fields[1]))


def _dh_parameters(buf, item):
    """PKCS #3 DHParameter {p, g, [l]} or X9.42 {p, g, q, ...}."""
    fields = _items(buf, item)
    if len(fields) < 2:
        raise _Malformed
    return Key(PARAMETERS, "DH", _bits(buf, fields[0]))


def _dsa_parameters(buf, item):
    fields = _items(buf, item)
    if len(fields) != 3:
        raise _Malformed
    return Key(PARAMETERS, "DSA", _bits(buf, fields[0]))


def _ec_parameters(buf, item):
    curve = _curve(buf, item)
    return Key(PARAMETERS, *curve) if curve else None


_BY_PEM_TYPE = {
    "CERTIFICATE": _certificate, "X509 CERTIFICATE": _certificate, "TRUSTED CERTIFICATE": _certificate,
    "PUBLIC KEY": lambda buf, item: _spki(PUBLIC, buf, item),
    "RSA PUBLIC KEY": _rsa_public, "RSA PRIVATE KEY": _rsa_private, "EC PRIVATE KEY": _ec_private,
    "PRIVATE KEY": _pkcs8, "DSA PRIVATE KEY": _dsa_private,
    "DH PARAMETERS": _dh_parameters, "X9.42 DH PARAMETERS": _dh_parameters,
    "DSA PARAMETERS": _dsa_parameters, "EC PARAMETERS": _ec_parameters,
}
_DER_FILE = (_certificate, lambda buf, item: _spki(PUBLIC, buf, item))  # the forms that name their algorithm
MAX_DER_FILE = 1024 * 1024


def describe(der, pem_type=None):
    """The key in one decoded PEM block of `pem_type`, or in a whole DER file when `pem_type` is None.

    Returns a list with at most one Key: empty for encrypted keys, unknown forms and malformed data.
    """
    parsers = (_BY_PEM_TYPE[pem_type],) if pem_type in _BY_PEM_TYPE else () if pem_type else _DER_FILE
    if not parsers or len(der) < 4:
        return []
    try:
        item = _read(der, 0, len(der))
    except _Malformed:
        return []
    if pem_type is None and item[2] != len(der):
        return []  # a DER file is exactly one element; anything else is some other binary
    for parse in parsers:
        try:
            key = parse(der, item)
        except (_Malformed, IndexError, ValueError):
            continue
        if key:
            if key.kind == PRIVATE and hashlib.sha256(der).hexdigest() in _PUBLISHED_TEST_KEYS:
                key = replace(key, kind=TEST_KEY)
            return [key]
    return []


def is_der_file(data):
    """Cheap check before describe(): one DER SEQUENCE with a long-form length, the size of a key or certificate."""
    return 64 <= len(data) <= MAX_DER_FILE and data[0] == 0x30 and data[1] in (0x81, 0x82, 0x83)
