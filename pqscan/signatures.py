"""Detection signatures and per-algorithm risk metadata."""

from dataclasses import dataclass

from . import constants as c

# Risk categories, ordered from worst to best.
QUANTUM_VULNERABLE = "quantum-vulnerable"  # broken by Shor's algorithm
CLASSICALLY_WEAK = "classically-weak"      # already broken or deprecated today
REVIEW = "review"                          # symmetric/hash: security depends on key/output size (Grover)
QUANTUM_RESISTANT = "quantum-resistant"
INFO = "info"                              # libraries, certificates: context, not a verdict

RISK_ORDER = [QUANTUM_VULNERABLE, CLASSICALLY_WEAK, REVIEW, QUANTUM_RESISTANT, INFO]
CONFIDENCE_ORDER = ["low", "medium", "high"]


@dataclass(frozen=True)
class Algorithm:
    name: str
    primitive: str          # CycloneDX 1.6 primitive enum
    risk: str
    nist_level: int = None  # CycloneDX nistQuantumSecurityLevel, 0 = no quantum security
    asset_type: str = "algorithm"
    note: str = ""
    signing: bool = False   # describes how the file is signed, not what the program does


_A = Algorithm
ALGORITHMS = {a.name: a for a in [
    _A("RSA", "pke", QUANTUM_VULNERABLE, 0, note="Replace with ML-KEM (encryption) / ML-DSA (signatures)"),
    _A("ECDSA", "signature", QUANTUM_VULNERABLE, 0, note="Replace with ML-DSA or SLH-DSA"),
    _A("ECDH", "key-agree", QUANTUM_VULNERABLE, 0, note="Replace with ML-KEM or hybrid X25519MLKEM768"),
    _A("ECC P-256", "other", QUANTUM_VULNERABLE, 0, note="Elliptic curve: usable for ECDSA/ECDH"),
    _A("ECC P-384", "other", QUANTUM_VULNERABLE, 0, note="Elliptic curve: usable for ECDSA/ECDH"),
    _A("ECC P-521", "other", QUANTUM_VULNERABLE, 0, note="Elliptic curve: usable for ECDSA/ECDH"),
    _A("ECC secp256k1", "other", QUANTUM_VULNERABLE, 0, note="Bitcoin/Ethereum curve"),
    _A("ECC (generic)", "other", QUANTUM_VULNERABLE, 0, note="Elliptic-curve API in use"),
    _A("Ed25519", "signature", QUANTUM_VULNERABLE, 0, note="Replace with ML-DSA or SLH-DSA"),
    _A("X25519", "key-agree", QUANTUM_VULNERABLE, 0, note="Use hybrid X25519MLKEM768"),
    _A("Curve25519", "other", QUANTUM_VULNERABLE, 0, note="Used by X25519/Ed25519"),
    _A("DH", "key-agree", QUANTUM_VULNERABLE, 0, note="Replace with ML-KEM"),
    _A("DSA", "signature", QUANTUM_VULNERABLE, 0, note="Deprecated even classically"),
    _A("MD5", "hash", CLASSICALLY_WEAK, 0, note="Collisions are practical today"),
    _A("SHA-1", "hash", CLASSICALLY_WEAK, 0, note="Collisions are practical today"),
    _A("Blowfish", "block-cipher", CLASSICALLY_WEAK, note="64-bit block (Sweet32)"),
    _A("DES/3DES", "block-cipher", CLASSICALLY_WEAK, 0, note="Deprecated"),
    _A("RC4", "stream-cipher", CLASSICALLY_WEAK, 0, note="Broken"),
    _A("AES", "block-cipher", REVIEW, note="Key size unknown: AES-256 is quantum-safe, AES-128 is weakened by Grover"),
    _A("AES-128", "block-cipher", REVIEW, 1, note="Consider AES-256 for long-lived secrets"),
    _A("AES-256", "block-cipher", QUANTUM_RESISTANT, 5),
    _A("Salsa20/ChaCha20 (128-bit key)", "stream-cipher", REVIEW, 1),
    _A("Salsa20/ChaCha20", "stream-cipher", QUANTUM_RESISTANT, 5),
    _A("SHA-256", "hash", QUANTUM_RESISTANT, 2),
    _A("SHA-512", "hash", QUANTUM_RESISTANT, 4),
    _A("SHA-3/Keccak", "hash", QUANTUM_RESISTANT),
    _A("ML-KEM (Kyber)", "kem", QUANTUM_RESISTANT, note="Post-quantum KEM (FIPS 203)"),
    _A("ML-DSA (Dilithium)", "signature", QUANTUM_RESISTANT, note="Post-quantum signature (FIPS 204)"),
    _A("SLH-DSA (SPHINCS+)", "signature", QUANTUM_RESISTANT, note="Post-quantum signature (FIPS 205)"),
    _A("Falcon (FN-DSA)", "signature", QUANTUM_RESISTANT, note="Post-quantum signature"),
    _A("NTRU Prime (sntrup761)", "kem", QUANTUM_RESISTANT,
       note="Post-quantum KEM, hybrid with X25519 in SSH; not NIST-standardised (ML-KEM hybrids are the "
            "compliance target)"),
    _A("HQC / FrodoKEM / McEliece", "kem", QUANTUM_RESISTANT, note="Post-quantum KEM (alternative candidates)"),
    _A("LMS / XMSS", "signature", QUANTUM_RESISTANT,
       note="Stateful hash-based signature (NIST SP 800-208); CNSA 2.0 choice for firmware signing"),
    _A("GOST R 34.10 (ECC)", "signature", QUANTUM_VULNERABLE, 0,
       note="Russian elliptic-curve signature (GOST R 34.10-2012/2001): no quantum resistance"),
    _A("Kuznyechik/Streebog (GOST)", "other", QUANTUM_RESISTANT,
       note="GOST R 34.12-2015 block cipher and GOST R 34.11-2012 hash, which share the S-box pi"),
    _A("Magma (GOST 28147-89)", "block-cipher", CLASSICALLY_WEAK,
       note="64-bit block (Sweet32), like 3DES and Blowfish"),
    _A("Embedded private key", "other", QUANTUM_VULNERABLE, asset_type="related-crypto-material",
       note="Private key shipped with the software, the same in every copy: a security issue on its own"),
    _A("Embedded public key", "other", INFO, asset_type="related-crypto-material"),
    _A("X.509 certificate", "other", INFO, asset_type="certificate"),
    _A("Windows CNG", "other", INFO, note="Algorithm chosen at runtime: see CNG identifiers"),
    _A("Code signature (RSA)", "signature", QUANTUM_VULNERABLE, 0, signing=True,
       note="CNSA 2.0: software/firmware signing must be quantum-safe by 2030"),
    _A("Code signature (ECDSA)", "signature", QUANTUM_VULNERABLE, 0, signing=True,
       note="CNSA 2.0: software/firmware signing must be quantum-safe by 2030"),
    _A("Code signature (other)", "signature", INFO, signing=True,
       note="Signed, but the signature algorithm was not recognised"),
]}

# OIDs inside a PE Authenticode blob describe how the file is signed, not what the program does.
CODE_SIGNATURE_OIDS = [
    ("Code signature (RSA)", c.der_oid("1.2.840.113549.1.1.1")),
    ("Code signature (RSA)", c.der_oid("1.2.840.113549.1.1.11")),
    ("Code signature (RSA)", c.der_oid("1.2.840.113549.1.1.12")),
    ("Code signature (ECDSA)", c.der_oid("1.2.840.10045.2.1")),
    ("Code signature (ECDSA)", c.der_oid("1.2.840.10045.4.3.2")),
    ("Code signature (ECDSA)", c.der_oid("1.2.840.10045.4.3.3")),
]


# ---------------------------------------------------------------- signature types

@dataclass(frozen=True)
class BytePattern:
    """Exact byte sequences (tables, curve parameters, OIDs)."""
    algorithm: str
    label: str
    patterns: tuple
    confidence: str
    kind: str = "constant"


@dataclass(frozen=True)
class ConstantSet:
    """Individual words that may be scattered as immediates in unrolled code."""
    algorithm: str
    label: str
    words: tuple
    width: int
    min_hits: int
    confidence: str = "medium"
    kind: str = "constant"


@dataclass(frozen=True)
class StringToken:
    """API names, library identifiers, protocol names, PEM markers."""
    algorithm: str
    token: str
    confidence: str
    kind: str = "string"
    whole_word: bool = False  # require non-alphanumeric neighbours (for short tokens)
    wide: bool = False        # search as UTF-16LE instead of ASCII (Windows CNG identifiers)
    requires: str = None      # only count when this other token is present too (case-insensitive)
    label: str = None         # shown instead of the raw token when the token alone is cryptic

    @property
    def shown(self):
        return self.label or (self.token.rstrip("\0") + (" (UTF-16)" if self.wide else ""))


def _table(words, width, n=8):
    head = words[:n]
    return (c.words_le(head, width), c.words_be(head, width))


def _number(n, size):
    """A big number in every binary layout (constants.int_all) and as hexadecimal text."""
    return tuple(c.int_all(n, size) + c.int_hex(n, size))


def _ntt(values, widths):
    """Entries 1-16 of an NTT table (entry 0 is often a placeholder) at each element width, both byte orders."""
    return tuple(p for width in widths for p in _table(values[1:17], width, 16))


_MLKEM_MONT = c.montgomery(c.mlkem_zetas(), c.MLKEM_Q, 16)
_MLDSA_MONT = c.montgomery(c.mldsa_zetas(), c.MLDSA_Q, 32)


BYTE_PATTERNS = [
    BytePattern("AES", "AES S-box", (c.aes_sbox(),), "high"),
    BytePattern("AES", "AES inverse S-box", (c.aes_inv_sbox(),), "high"),
    BytePattern("AES", "AES T-table (Te0)", _table(c.aes_te0(), 4), "high"),
    BytePattern("SHA-256", "SHA-256 round constants", _table(c.sha256_k(), 4), "high"),
    BytePattern("SHA-256", "SHA-256 initial hash", _table(c.sha256_h(), 4), "high"),
    BytePattern("SHA-512", "SHA-512 round constants", _table(c.sha512_k(), 8, 4), "high"),
    BytePattern("SHA-512", "SHA-512 initial hash", _table(c.sha512_h(), 8, 4), "high"),
    BytePattern("SHA-1", "SHA-1 initial hash (5 words)", _table(c.SHA1_H, 4, 5), "high"),
    BytePattern("MD5", "MD5 sine table", _table(c.md5_t(), 4), "high"),
    BytePattern("SHA-3/Keccak", "Keccak round constants", _table(c.keccak_rc(), 8, 4), "high"),
    BytePattern("Blowfish", "Blowfish P-array (pi)", _table(c.BLOWFISH_P, 4, 6), "high"),
    # DES: S-boxes merged with the permutation P, in the layouts real code ships (first S-box, both byte orders)
    BytePattern("DES/3DES", "DES SP tables (D3DES layout: mbed TLS, Linux)", _table(c.des_sp_d3des()[0], 4), "high"),
    BytePattern("DES/3DES", "DES SP tables (SSLeay layout: OpenSSL, LibreSSL, pppd)", _table(c.des_sp_ssleay()[0], 4),
                "high"),
    BytePattern("DES/3DES", "DES SP tables", _table(c.des_sp()[0], 4), "high"),
    BytePattern("DES/3DES", "DES S-boxes",
                (bytes(c.DES_SBOX[0]), bytes(c.des_sbox(0, x) for x in range(64)), *_table(c.DES_SBOX[0], 4, 16)),
                "high"),
    BytePattern("DES/3DES", "DES permutation P",
                (bytes(c.DES_P), bytes(p - 1 for p in c.DES_P), *_table(c.DES_P, 4, 16),
                 *_table([p - 1 for p in c.DES_P], 4, 16)), "high"),
    # Post-quantum lattice schemes: their NTT tables give them away even in stripped, statically linked code.
    # The FIPS tables as printed (BoringSSL, OpenSSL 3.5, Go), Montgomery form centred (pq-crystals reference,
    # liboqs, PQClean) or not (OpenSSL's ML-DSA, Bouncy Castle).
    BytePattern("ML-KEM (Kyber)", "ML-KEM NTT roots (FIPS 203 table)", _ntt(c.mlkem_zetas(), (2, 4)), "high"),
    BytePattern("ML-KEM (Kyber)", "ML-KEM multiplication roots (FIPS 203 table)", _ntt(c.mlkem_gammas(), (2, 4)),
                "high"),
    BytePattern("ML-KEM (Kyber)", "ML-KEM NTT roots (Montgomery form)",
                _ntt(c.centered(_MLKEM_MONT, c.MLKEM_Q), (2, 4)) + _ntt(_MLKEM_MONT, (2,)), "high"),
    # GOST: the S-box pi (and its inverse for decryption), Kuznyechik's linear map, Magma's S-boxes in the order of
    # the standard (pi0 first) and of OpenSSL's GOST engine (k8 = pi7 first), the CryptoPro-A curve
    BytePattern("Kuznyechik/Streebog (GOST)", "GOST S-box pi",
                (bytes(c.GOST_PI[:32]), bytes(sorted(range(256), key=c.GOST_PI.__getitem__)[:32])), "high"),
    BytePattern("Kuznyechik/Streebog (GOST)", "Kuznyechik linear transformation",
                (bytes(c.KUZNYECHIK_L), bytes(reversed(c.KUZNYECHIK_L))), "high"),
    BytePattern("Magma (GOST 28147-89)", "Magma S-boxes (GOST R 34.12-2015)",
                (bytes(v for box in c.MAGMA_SBOX for v in box)[:32],
                 bytes(v for box in reversed(c.MAGMA_SBOX) for v in box)[:32]), "high"),
    BytePattern("GOST R 34.10 (ECC)", "GOST R 34.10 CryptoPro-A group order", _number(c.GOST_CPA_Q, 32),
                "high"),
    BytePattern("GOST R 34.10 (ECC)", "GOST R 34.10 CryptoPro-A generator y", _number(c.GOST_CPA_GY, 32),
                "high"),
    BytePattern("GOST R 34.10 (ECC)", "OID GOST R 34.10-2012/2001 public key",
                tuple(c.der_oid(o) for o in ("1.2.643.7.1.1.1.1", "1.2.643.7.1.1.1.2", "1.2.643.2.2.19")), "medium",
                "oid"),
    BytePattern("GOST R 34.10 (ECC)", "OID GOST R 34.10-2012 signature with Streebog",
                tuple(c.der_oid(o) for o in ("1.2.643.7.1.1.3.2", "1.2.643.7.1.1.3.3")), "medium", "oid"),
    BytePattern("Kuznyechik/Streebog (GOST)", "OID Streebog / Kuznyechik",
                tuple(c.der_oid(o) for o in ("1.2.643.7.1.1.2.2", "1.2.643.7.1.1.2.3", "1.2.643.7.1.1.5.2")), "medium",
                "oid"),
    BytePattern("Magma (GOST 28147-89)", "OID Magma", (c.der_oid("1.2.643.7.1.1.5.1"),), "medium", "oid"),
    BytePattern("ML-DSA (Dilithium)", "ML-DSA NTT roots (FIPS 204 table)", _ntt(c.mldsa_zetas(), (4,)), "high"),
    BytePattern("ML-DSA (Dilithium)", "ML-DSA NTT roots (Montgomery form)",
                _ntt(c.centered(_MLDSA_MONT, c.MLDSA_Q), (4,)) + _ntt(_MLDSA_MONT, (4,)), "high"),
    BytePattern("Salsa20/ChaCha20", "sigma 'expand 32-byte k'", (b"expand 32-byte k",), "high"),
    BytePattern("Salsa20/ChaCha20 (128-bit key)", "tau 'expand 16-byte k'", (b"expand 16-byte k",), "high"),

    BytePattern("ECC P-256", "P-256 field prime", _number(c.P256_P, 32), "high"),
    BytePattern("ECC P-256", "P-256 group order", _number(c.P256_N, 32), "high"),
    BytePattern("ECC P-256", "P-256 generator x", _number(c.P256_GX, 32), "high"),
    BytePattern("ECC P-256", "P-256 coefficient b", _number(c.P256_B, 32), "high"),
    BytePattern("ECC P-384", "P-384 field prime", _number(c.P384_P, 48), "high"),
    BytePattern("ECC secp256k1", "secp256k1 field prime", _number(c.SECP256K1_P, 32), "high"),
    BytePattern("ECC secp256k1", "secp256k1 group order", _number(c.SECP256K1_N, 32), "high"),
    BytePattern("ECC secp256k1", "secp256k1 generator x", _number(c.SECP256K1_GX, 32), "high"),
    BytePattern("Curve25519", "Curve25519 field prime", _number(c.CURVE25519_P, 32), "high"),
    BytePattern("Ed25519", "Ed25519 constant d", _number(c.ED25519_D, 32), "high"),
    BytePattern("Ed25519", "Ed25519 base point y", _number(c.ED25519_BY, 32), "high"),
    # P-521's prime (2^521 - 1) is a run of 0xFF bytes, which matches erased flash: detect via OID only.

    BytePattern("RSA", "OID rsaEncryption", (c.der_oid("1.2.840.113549.1.1.1"),), "medium", "oid"),
    BytePattern("RSA", "OID sha256WithRSAEncryption", (c.der_oid("1.2.840.113549.1.1.11"),), "medium", "oid"),
    BytePattern("RSA", "OID RSASSA-PSS", (c.der_oid("1.2.840.113549.1.1.10"),), "medium", "oid"),
    BytePattern("ECC (generic)", "OID id-ecPublicKey", (c.der_oid("1.2.840.10045.2.1"),), "medium", "oid"),
    BytePattern("ECDSA", "OID ecdsa-with-SHA256", (c.der_oid("1.2.840.10045.4.3.2"),), "medium", "oid"),
    BytePattern("ECDSA", "OID ecdsa-with-SHA384", (c.der_oid("1.2.840.10045.4.3.3"),), "medium", "oid"),
    BytePattern("ECC P-256", "OID prime256v1", (c.der_oid("1.2.840.10045.3.1.7"),), "medium", "oid"),
    BytePattern("ECC P-384", "OID secp384r1", (c.der_oid("1.3.132.0.34"),), "medium", "oid"),
    BytePattern("ECC P-521", "OID secp521r1", (c.der_oid("1.3.132.0.35"),), "medium", "oid"),
    BytePattern("ECC secp256k1", "OID secp256k1", (c.der_oid("1.3.132.0.10"),), "medium", "oid"),
    BytePattern("DH", "OID dhpublicnumber", (c.der_oid("1.2.840.10046.2.1"),), "medium", "oid"),
    BytePattern("DSA", "OID id-dsa", (c.der_oid("1.2.840.10040.4.1"),), "medium", "oid"),
    BytePattern("Ed25519", "OID id-Ed25519", (c.der_oid("1.3.101.112"),), "medium", "oid"),
    BytePattern("X25519", "OID id-X25519", (c.der_oid("1.3.101.110"),), "medium", "oid"),
    BytePattern("ML-KEM (Kyber)", "OID ML-KEM-512/768/1024",
                tuple(c.der_oid(f"2.16.840.1.101.3.4.4.{i}") for i in (1, 2, 3)), "medium", "oid"),
    BytePattern("ML-DSA (Dilithium)", "OID ML-DSA-44/65/87",
                tuple(c.der_oid(f"2.16.840.1.101.3.4.3.{i}") for i in (17, 18, 19)), "medium", "oid"),
]

CONSTANT_SETS = [
    ConstantSet("SHA-256", "SHA-256 constants as immediates", tuple(c.sha256_k()), 4, 16),
    ConstantSet("MD5", "MD5 constants as immediates", tuple(c.md5_t()), 4, 16),
    ConstantSet("SHA-1", "SHA-1 round constants as immediates", tuple(c.SHA1_K), 4, 4),
    ConstantSet("SHA-512", "SHA-512 constants as immediates", tuple(c.sha512_k()), 8, 16),
]


def _halves(words):
    """64-bit constants as the two 32-bit values that 32-bit code builds them from, upper half first."""
    return tuple(half for w in words for half in (w >> 32, w & 0xFFFFFFFF))


def _ascii_words(text):
    return tuple(int.from_bytes(text[i:i + 4], "little") for i in range(0, len(text), 4))


# Constants that machine code builds with instruction pairs (MIPS lui/ori, ARM movw/movt, ...: see isa.py).
# Order matters: a set that matches claims one occurrence of each value it used, so SHA-512, whose upper
# halves are the SHA-256 constants, is decided first; min_hits then needs some of SHA-512's lower halves.
# Initial values are shared with other hashes (BLAKE2s/BLAKE2b IVs, RIPEMD-160), hence low confidence.
CODE_CONSTANT_SETS = [
    ConstantSet("SHA-512", "SHA-512 round constants", _halves(c.sha512_k()), 4, 80, "high"),
    ConstantSet("SHA-512", "SHA-512/BLAKE2b initial values", _halves(c.sha512_h()), 4, 12, "low"),
    ConstantSet("SHA-256", "SHA-256 round constants", tuple(c.sha256_k()), 4, 16, "high"),
    ConstantSet("SHA-256", "SHA-256/BLAKE2s initial values", tuple(c.sha256_h()), 4, 8, "low"),
    ConstantSet("SHA-1", "SHA-1 round constants", tuple(c.SHA1_K), 4, 4, "medium"),
    ConstantSet("SHA-1", "SHA-1/RIPEMD-160 initial values", tuple(c.SHA1_H), 4, 5, "low"),
    ConstantSet("MD5", "MD5 sine constants", tuple(c.md5_t()), 4, 16, "high"),
    ConstantSet("Salsa20/ChaCha20", "sigma 'expand 32-byte k'", _ascii_words(b"expand 32-byte k"), 4, 4, "high"),
    ConstantSet("Salsa20/ChaCha20 (128-bit key)", "tau 'expand 16-byte k'", _ascii_words(b"expand 16-byte k"), 4, 4,
                "high"),
]


def _tokens(algorithm, confidence, *tokens, **kw):
    return [StringToken(algorithm, t, confidence, **kw) for t in tokens]


_PEM = "key-material"
STRING_TOKENS = [
    # RSA
    *_tokens("RSA", "high", "RSA_public_encrypt", "RSA_private_decrypt", "RSA_generate_key_ex",
             "RSA_sign", "RSA_verify", "PEM_read_bio_RSAPrivateKey", "mbedtls_rsa_", "wc_RsaPublicEncrypt",
             "wc_RsaSSL_Sign", "RSACryptoServiceProvider", "RSA/ECB/", "SHA256withRSA", "crypto/rsa",
             "ssh-rsa", "rsa-sha2-256"),
    # ECDSA / ECDH / generic EC
    *_tokens("ECDSA", "high", "ECDSA_sign", "ECDSA_verify", "ECDSA_do_sign", "mbedtls_ecdsa_",
             "wc_ecc_sign_hash", "SHA256withECDSA", "crypto/ecdsa", "ecdsa-sha2-nistp256", "ECDsaCng"),
    *_tokens("ECDH", "high", "ECDH_compute_key", "mbedtls_ecdh_", "wc_ecc_shared_secret", "crypto/ecdh",
             "ecdh-sha2-nistp256"),
    *_tokens("ECC (generic)", "high", "EC_KEY_new_by_curve_name", "EC_POINT_mul", "crypto/elliptic",
             "mbedtls_ecp_mul", "wc_ecc_make_key"),
    # Linux kernel crypto API algorithm names (module signing, keyrings, IPsec, WireGuard)
    *_tokens("RSA", "high", "rsa-generic", "pkcs1pad(rsa"),
    *_tokens("DH", "high", "dh-generic", whole_word=True),
    *_tokens("ECDH", "high", "ecdh-nist-p256", "ecdh-nist-p384"),
    *_tokens("ECDSA", "high", "ecdsa-nist-p256", "ecdsa-nist-p384"),
    *_tokens("X25519", "high", "curve25519-generic"),
    *_tokens("MD5", "high", "md5-generic"),
    *_tokens("SHA-1", "high", "sha1-generic"),
    *_tokens("SHA-256", "high", "sha224-generic", "sha256-generic"),
    *_tokens("SHA-512", "high", "sha384-generic", "sha512-generic"),
    *_tokens("SHA-3/Keccak", "high", "sha3-224-generic", "sha3-256-generic", "sha3-384-generic", "sha3-512-generic"),
    *_tokens("DES/3DES", "high", "des-generic", "des3_ede-generic"),
    *_tokens("AES", "high", "aes-generic"),
    *_tokens("Salsa20/ChaCha20", "high", "chacha20-generic", "xchacha20-generic"),
    *_tokens("Blowfish", "high", "blowfish-generic"),
    *_tokens("RC4", "high", "arc4-generic"),
    # kernel crypto API template names as drivers register them, e.g. a hardware engine's
    # "authenc(hmac(md5),cbc(des3_ede))": what the device offers to IPsec and other users
    *_tokens("MD5", "medium", "hmac(md5"),
    *_tokens("SHA-1", "medium", "hmac(sha1"),
    *_tokens("SHA-256", "medium", "hmac(sha224", "hmac(sha256"),
    *_tokens("SHA-512", "medium", "hmac(sha384", "hmac(sha512"),
    *_tokens("DES/3DES", "medium", "cbc(des", "ecb(des"),
    *_tokens("AES", "medium", "cbc(aes", "ctr(aes", "ecb(aes", "gcm(aes", "ccm(aes", "xts(aes"),
    *_tokens("ECC P-256", "medium", "prime256v1", "secp256r1", "nistp256"),
    *_tokens("ECC P-384", "medium", "secp384r1", "nistp384"),
    *_tokens("ECC P-521", "medium", "secp521r1", "nistp521"),
    *_tokens("ECC secp256k1", "medium", "secp256k1"),
    # 25519 family
    *_tokens("Ed25519", "high", "ssh-ed25519", "crypto_sign_ed25519", "ED25519_sign", "crypto/ed25519"),
    *_tokens("X25519", "high", "crypto_scalarmult_curve25519", "crypto_box_keypair", "curve25519-sha256"),
    *_tokens("X25519", "medium", "X25519", whole_word=True),
    # DH / DSA: whole_word so "ECDH_compute_key" / "ECDSA_do_sign" don't count as DH / DSA
    *_tokens("DH", "high", "DH_generate_key", "DH_compute_key", whole_word=True),
    *_tokens("DH", "high", "mbedtls_dhm_", "diffie-hellman-group"),
    # exact SSH key-exchange names (RFC 4253, 4419, 8268): let a diff show which groups a release dropped
    *_tokens("DH", "high", "diffie-hellman-group1-sha1", "diffie-hellman-group14-sha1",
             "diffie-hellman-group14-sha256", "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
             "diffie-hellman-group-exchange-sha1", "diffie-hellman-group-exchange-sha256"),
    *_tokens("DSA", "high", "DSA_generate_key", "DSA_do_sign", whole_word=True),
    *_tokens("DSA", "high", "ssh-dss"),
    # classically weak
    *_tokens("MD5", "medium", "MD5_Init", "MD5_Update", "EVP_md5"),
    *_tokens("SHA-1", "medium", "SHA1_Init", "SHA1_Update", "EVP_sha1"),
    *_tokens("DES/3DES", "medium", "DES_set_key", "DES_ecb_encrypt", "EVP_des_ede3", "DES-EDE3", "TripleDES"),
    *_tokens("RC4", "medium", "RC4_set_key", "EVP_rc4"),
    # symmetric with known key size
    *_tokens("AES-128", "medium", "EVP_aes_128_", "aes-128-", "AES128-"),
    *_tokens("AES-256", "medium", "EVP_aes_256_", "aes-256-", "AES256-"),
    # post-quantum: parameter sets, hybrid group names (TLS CamelCase, SSH lower case) and APIs name an
    # implementation; a bare family name is only a mention - wolfSSL ships "Wrong key size for Dilithium."
    # in its error strings whether or not Dilithium is built in
    *_tokens("ML-KEM (Kyber)", "high", "ML-KEM-512", "ML-KEM-768", "ML-KEM-1024", "X25519MLKEM768",
             "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "mlkem768x25519-sha256", "mlkem512", "mlkem768", "mlkem1024",
             "Kyber512", "Kyber768", "Kyber1024", "kyber512", "kyber768", "kyber1024", "OQS_KEM_"),
    *_tokens("ML-DSA (Dilithium)", "high", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "mldsa44", "mldsa65", "mldsa87",
             "Dilithium2", "Dilithium3", "Dilithium5", "dilithium2", "dilithium3", "dilithium5", "OQS_SIG_"),
    *_tokens("SLH-DSA (SPHINCS+)", "high", "SLH-DSA-SHA2-", "SLH-DSA-SHAKE-", "sphincssha2", "sphincsshake"),
    *_tokens("Falcon (FN-DSA)", "high", "Falcon-512", "Falcon-1024", "falcon512", "falcon1024"),
    *_tokens("ML-KEM (Kyber)", "low", "ML-KEM", "MLKEM", "Kyber"),
    *_tokens("ML-DSA (Dilithium)", "low", "ML-DSA", "Dilithium", "dilithium"),
    *_tokens("SLH-DSA (SPHINCS+)", "low", "SLH-DSA", "SPHINCS", "sphincs"),
    *_tokens("Falcon (FN-DSA)", "low", "FN-DSA"),
    *_tokens("NTRU Prime (sntrup761)", "high", "sntrup761", "sntrup761x25519-sha512"),
    *_tokens("HQC / FrodoKEM / McEliece", "high", "HQC-128", "HQC-192", "HQC-256", "FrodoKEM", "frodokem",
             "mceliece348864", "mceliece460896", "mceliece6688128", "mceliece8192128"),
    *_tokens("LMS / XMSS", "high", "LMS_SHA256_M32", "XMSS_SHA2", "XMSSMT_SHA2", "xmss_sign", "lms_sign"),
    # GOST: the kernel's driver names and the GOST engine's own cipher names exist only where the code is built.
    # The standard names are OID names: OpenSSL's libcrypto, Python's cryptography and others carry them in
    # their object tables without implementing GOST, so alone they are mentions. Implementations show up by
    # their tables and curve parameters (BYTE_PATTERNS).
    *_tokens("GOST R 34.10 (ECC)", "high", "ecrdsa-generic"),
    *_tokens("Kuznyechik/Streebog (GOST)", "high", "grasshopper-", "streebog256-generic", "streebog512-generic"),
    *_tokens("GOST R 34.10 (ECC)", "low", "GOST R 34.10-2012", "GOST R 34.10-2001", "gost2012_256", "gost2012_512",
             "id-GostR3410-2001", "id-tc26-gost3410", "gost2001"),
    # the kernel's table of hash names (hash_info) lists streebog256 even when the hash is not built in
    *_tokens("Kuznyechik/Streebog (GOST)", "low", "kuznyechik", "md_gost12_", "GOST R 34.11-2012", "streebog"),
    *_tokens("Magma (GOST 28147-89)", "low", "GOST 28147-89", "magma-ctr", "magma-cbc", "magma-ecb", "gost89-"),
    # Embedded keys and certificates are detected from complete PEM blocks (scanner.scan_pem):
    # a lone "-----BEGIN ... KEY-----" is usually just the header constant of a PEM parser.
    # signify / OpenWrt usign / minisign keys and signatures are always Ed25519
    StringToken("Ed25519", "untrusted comment:", "high", kind=_PEM, label="signify/usign key or signature"),
    # Windows CNG: the DLL tells us CNG is used; the wide algorithm IDs tell us which algorithms.
    *_tokens("Windows CNG", "high", "BCryptOpenAlgorithmProvider", "NCryptCreatePersistedKey"),
    *[StringToken(alg, ident + "\0", "medium", whole_word=True, wide=True, requires="bcrypt.dll")
      for alg, ident in [("RSA", "RSA"), ("ECDSA", "ECDSA_P256"), ("ECDSA", "ECDSA_P384"),
                         ("ECDH", "ECDH_P256"), ("ECDH", "ECDH_P384"), ("DH", "DH"), ("DSA", "DSA"),
                         ("ECDSA", "ECDSA"), ("ECDH", "ECDH")]],
]

# Key types named inside decoded OpenSSH key blobs (not DER, so the OID patterns don't apply).
SSH_KEY_TYPES = [
    ("RSA", b"ssh-rsa"), ("Ed25519", b"ssh-ed25519"), ("ECDSA", b"ecdsa-sha2-nistp"), ("DSA", b"ssh-dss"),
]

# Library -> [(anchor, regex)], tried in order. The regex only runs when its plain-bytes anchor is
# present (a cheap check), and the first match becomes the reported description: a version banner
# when the library is compiled in, or the file name when it is dynamically linked.
_LIBCRYPTO_FILE = rb"(?i:libcrypto[-\w.]*\.(?:dll|dylib|so(?:\.[\d.]+)?))"
LIBRARY_PATTERNS = {
    "OpenSSL": [(b"OpenSSL ", rb"OpenSSL \d+\.\d+\.\d+[a-z]*(?:-\w+)? +\d{1,2} [A-Z][a-z]{2} \d{4}"),
                (b"ibcrypto", _LIBCRYPTO_FILE), (b"IBCRYPTO", _LIBCRYPTO_FILE)],
    "LibreSSL": [(b"LibreSSL", rb"LibreSSL \d+\.\d+\.\d+")],
    "BoringSSL": [(b"BoringSSL", rb"BoringSSL")],
    "mbed TLS": [(b"bed TLS", rb"[Mm]bed TLS \d+\.\d+\.\d+"), (b"libmbed", rb"libmbed(?:crypto|tls|x509)\.so[\d.]*"),
                 (b"mbedtls_ssl_", rb"mbedtls_ssl_")],
    "wolfSSL": [(b"libwolfssl", rb"libwolfssl[-\w.]*\.so[\d.]*"), (b"wolfSSL", rb"wolfSSL")],
    "Dropbear SSH": [(b"SSH-2.0-dropbear", rb"SSH-2\.0-dropbear(?:_\d{4}\.\d+)?")],
    "libgcrypt": [(b"libgcrypt", rb"libgcrypt[-\w.]*")],
    "libsodium": [(b"libsodium", rb"libsodium[-\w.]*"), (b"sodium_init", rb"sodium_init")],
    "Bouncy Castle": [(b"bouncycastle", rb"org/bouncycastle"), (b"BouncyCastle", rb"Org\.BouncyCastle")],
    "liboqs": [(b"liboqs", rb"liboqs[-\w.]*"), (b"OQS_init", rb"OQS_init")],
}


# ---------------------------------------------------------------- what imported functions are for (linkage.py)

# API families: functions that take their algorithm from a key, a cipher suite or a stored hash at run time.
# Importing one tells which library service a program uses, not which algorithm.
PUBLIC_KEY_API = "public-key API"
CIPHER_API = "cipher API"
HASH_API = "hash and MAC API"
TLS_API = "TLS"
X509_API = "X.509 certificates"
PASSWORD_API = "password hashing (crypt)"
API_FAMILIES = {
    PUBLIC_KEY_API: "signatures and key exchange: the algorithm comes from the key",
    CIPHER_API: "the cipher is chosen at run time",
    HASH_API: "the hash is chosen at run time",
    TLS_API: "algorithms are negotiated with the other side",
    X509_API: "certificates are parsed, signed and checked",
    PASSWORD_API: "the scheme comes from the stored hash: $1$ MD5, $5$/$6$ SHA-2, $2b$ bcrypt, or DES",
}


def _api(target, *prefixes):
    return [(prefix, target) for prefix in prefixes]


def _prefix_table(entries):
    """{prefix: target}, refusing a prefix listed twice for different targets."""
    table = {}
    for prefix, target in entries:
        if table.setdefault(prefix, target) != target:
            raise ValueError(f"API prefix {prefix!r} is listed for both {table[prefix]} and {target}")
    return table


# Imported function name -> algorithm (a key of ALGORITHMS) or API family. The longest prefix that matches
# decides, so "mbedtls_ecdsa_sign" is ECDSA and "EVP_PKEY_get1_RSA" is RSA while "EVP_PKEY_sign" is the
# public-key API. Prefixes stay specific: a library-neutral name such as "EC_" would catch unrelated code.
API_PREFIXES = _prefix_table([
    # OpenSSL, LibreSSL, BoringSSL (libcrypto, libssl)
    *_api("RSA", "RSA_", "RSAPublicKey_", "RSAPrivateKey_", "d2i_RSA", "i2d_RSA", "PEM_read_RSA", "PEM_write_RSA",
          "PEM_read_bio_RSA", "PEM_write_bio_RSA", "EVP_PKEY_get0_RSA", "EVP_PKEY_get1_RSA", "EVP_PKEY_set1_RSA",
          "EVP_PKEY_CTX_set_rsa_", "EVP_PKEY_CTX_set0_rsa_"),
    *_api("ECDSA", "ECDSA_", "d2i_ECDSA_SIG", "i2d_ECDSA_SIG"),
    *_api("ECDH", "ECDH_", "EVP_PKEY_CTX_set_ecdh_"),
    *_api("ECC (generic)", "EC_KEY_", "EC_GROUP_", "EC_POINT_", "EC_POINTs_", "EC_curve_", "EC_get_builtin_curves",
          "d2i_EC", "i2d_EC", "o2i_ECPublicKey", "i2o_ECPublicKey", "PEM_read_bio_EC", "PEM_write_bio_EC",
          "EVP_PKEY_get0_EC_KEY", "EVP_PKEY_get1_EC_KEY", "EVP_PKEY_set1_EC_KEY", "EVP_PKEY_CTX_set_ec_"),
    *_api("DH", "DH_", "DHparams_", "d2i_DH", "i2d_DH", "PEM_read_bio_DH", "PEM_write_bio_DH", "EVP_PKEY_get0_DH",
          "EVP_PKEY_get1_DH", "EVP_PKEY_set1_DH", "EVP_PKEY_CTX_set_dh_"),
    *_api("DSA", "DSA_", "DSAparams_", "d2i_DSA", "i2d_DSA", "PEM_read_bio_DSA", "PEM_write_bio_DSA",
          "EVP_PKEY_get0_DSA", "EVP_PKEY_get1_DSA", "EVP_PKEY_set1_DSA", "EVP_PKEY_CTX_set_dsa_"),
    *_api("Ed25519", "ED25519_"),
    *_api("X25519", "X25519"),
    *_api("MD5", "MD5", "EVP_md5"),
    *_api("SHA-1", "SHA1", "EVP_sha1"),
    *_api("SHA-256", "SHA224", "SHA256", "EVP_sha224", "EVP_sha256"),
    *_api("SHA-512", "SHA384", "SHA512", "EVP_sha384", "EVP_sha512"),
    *_api("SHA-3/Keccak", "SHA3_", "EVP_sha3_", "EVP_shake"),
    *_api("AES", "AES_", "EVP_aes_"),
    *_api("AES-128", "EVP_aes_128_"),
    *_api("AES-256", "EVP_aes_256_"),
    *_api("DES/3DES", "DES_", "EVP_des_"),
    *_api("RC4", "RC4", "EVP_rc4"),
    *_api("Blowfish", "BF_set_key", "BF_encrypt", "BF_decrypt", "BF_ecb_encrypt", "BF_cbc_encrypt", "BF_cfb64_encrypt",
          "BF_ofb64_encrypt", "EVP_bf_"),
    *_api("Salsa20/ChaCha20", "EVP_chacha20", "CRYPTO_chacha_20"),
    *_api(PUBLIC_KEY_API, "EVP_PKEY_", "EVP_Sign", "EVP_Verify", "EVP_DigestSign", "EVP_DigestVerify", "EVP_Seal",
          "EVP_Open", "d2i_PrivateKey", "d2i_AutoPrivateKey", "d2i_PUBKEY", "i2d_PrivateKey", "i2d_PUBKEY",
          "PEM_read_PrivateKey", "PEM_read_PUBKEY", "PEM_read_bio_PrivateKey", "PEM_read_bio_PUBKEY",
          "PEM_write_bio_PrivateKey", "PEM_write_bio_PUBKEY"),
    *_api(CIPHER_API, "EVP_Cipher", "EVP_CIPHER_", "EVP_Encrypt", "EVP_Decrypt", "EVP_get_cipherby"),
    *_api(HASH_API, "EVP_Digest", "EVP_MD_", "EVP_MAC_", "EVP_get_digestby", "HMAC", "PKCS5_PBKDF2_HMAC"),
    *_api(TLS_API, "SSL_", "SSLv23_", "SSLv3_", "TLS_", "TLSv1", "DTLS_", "DTLSv1", "OPENSSL_init_ssl"),
    *_api(X509_API, "X509", "d2i_X509", "i2d_X509", "PEM_read_X509", "PEM_read_bio_X509", "PEM_write_X509",
          "PEM_write_bio_X509", "PKCS7_", "d2i_PKCS7", "i2d_PKCS7", "CMS_", "OCSP_"),
    *_api(PUBLIC_KEY_API, "PKCS12_", "OSSL_DECODER_CTX_new_for_pkey"),
    # mbed TLS (libmbedcrypto, libmbedx509, libmbedtls) and its PSA crypto API
    *_api("RSA", "mbedtls_rsa_"),
    *_api("ECDSA", "mbedtls_ecdsa_"),
    *_api("ECDH", "mbedtls_ecdh_"),
    *_api("ECC (generic)", "mbedtls_ecp_", "mbedtls_ecjpake_"),
    *_api("DH", "mbedtls_dhm_"),
    *_api("MD5", "mbedtls_md5"),
    *_api("SHA-1", "mbedtls_sha1"),
    *_api("SHA-256", "mbedtls_sha256"),
    *_api("SHA-512", "mbedtls_sha512"),
    *_api("SHA-3/Keccak", "mbedtls_sha3_"),
    *_api("AES", "mbedtls_aes_"),
    *_api("DES/3DES", "mbedtls_des"),
    *_api("RC4", "mbedtls_arc4_"),
    *_api("Blowfish", "mbedtls_blowfish_"),
    *_api("Salsa20/ChaCha20", "mbedtls_chacha20_", "mbedtls_chachapoly_"),
    *_api(PUBLIC_KEY_API, "mbedtls_pk_", "psa_sign_", "psa_verify_", "psa_asymmetric_", "psa_raw_key_agreement",
          "psa_key_agreement"),
    *_api(CIPHER_API, "mbedtls_cipher_", "mbedtls_gcm_", "mbedtls_ccm_", "psa_cipher_", "psa_aead_"),
    *_api(HASH_API, "mbedtls_md", "mbedtls_hkdf", "mbedtls_pkcs5_pbkdf2_", "psa_hash_", "psa_mac_"),
    *_api(TLS_API, "mbedtls_ssl_"),
    *_api(X509_API, "mbedtls_x509"),
    # wolfSSL (wolfCrypt's wc_ functions, the TLS API and its OpenSSL compatibility layer)
    *_api("RSA", "wc_Rsa", "wc_InitRsa", "wc_FreeRsa", "wc_MakeRsaKey", "wolfSSL_RSA_"),
    *_api("ECDSA", "wc_ecc_sign_", "wc_ecc_verify_", "wolfSSL_ECDSA_"),
    *_api("ECDH", "wc_ecc_shared_secret", "wolfSSL_ECDH_"),
    *_api("ECC (generic)", "wc_ecc_", "wolfSSL_EC_"),
    *_api("Ed25519", "wc_ed25519"),
    *_api("X25519", "wc_curve25519"),
    *_api("DH", "wc_Dh", "wc_InitDhKey", "wc_FreeDhKey", "wolfSSL_DH_"),
    *_api("DSA", "wc_Dsa", "wc_InitDsaKey", "wc_FreeDsaKey", "wc_MakeDsaKey", "wolfSSL_DSA_"),
    *_api("MD5", "wc_Md5", "wc_InitMd5"),
    *_api("SHA-1", "wc_Sha", "wc_InitSha"),
    *_api("SHA-256", "wc_Sha224", "wc_InitSha224", "wc_Sha256", "wc_InitSha256"),
    *_api("SHA-512", "wc_Sha384", "wc_InitSha384", "wc_Sha512", "wc_InitSha512"),
    *_api("SHA-3/Keccak", "wc_Sha3_", "wc_InitSha3_", "wc_Shake"),
    *_api("AES", "wc_Aes"),
    *_api("DES/3DES", "wc_Des"),
    *_api("RC4", "wc_Arc4"),
    *_api("Salsa20/ChaCha20", "wc_Chacha", "wc_ChaCha20Poly1305"),
    *_api("ML-KEM (Kyber)", "wc_MlKem", "wc_KyberKey_"),
    *_api("ML-DSA (Dilithium)", "wc_dilithium_", "wc_MlDsa"),
    *_api("Falcon (FN-DSA)", "wc_falcon_"),
    *_api("SLH-DSA (SPHINCS+)", "wc_sphincs_", "wc_SlhDsa"),
    *_api("LMS / XMSS", "wc_LmsKey_", "wc_XmssKey_"),
    *_api(PUBLIC_KEY_API, "wc_Signature", "wolfSSL_EVP_PKEY_"),
    *_api(CIPHER_API, "wolfSSL_EVP_Cipher", "wolfSSL_EVP_CIPHER_", "wolfSSL_EVP_Encrypt", "wolfSSL_EVP_Decrypt"),
    *_api(HASH_API, "wc_Hash", "wc_Hmac", "wolfSSL_EVP_Digest", "wolfSSL_EVP_MD_"),
    *_api(TLS_API, "wolfSSL_", "wolfSSLv23_", "wolfTLS"),
    *_api(X509_API, "wolfSSL_X509", "wc_ParseCert", "wc_InitDecodedCert"),
    # GnuTLS, Nettle (libnettle, libhogweed) and libgcrypt
    *_api(TLS_API, "gnutls_"),
    *_api(PUBLIC_KEY_API, "gnutls_pubkey_", "gnutls_privkey_", "gcry_pk_"),
    *_api(CIPHER_API, "gnutls_cipher_", "gnutls_aead_cipher_", "gcry_cipher_", "nettle_gcm_"),
    *_api(HASH_API, "gnutls_hash", "gnutls_hmac", "gcry_md_", "gcry_mac_", "nettle_hmac_"),
    *_api(X509_API, "gnutls_x509_", "gnutls_pkcs7_", "gnutls_ocsp_"),
    *_api("RSA", "nettle_rsa_"),
    *_api("ECDSA", "nettle_ecdsa_"),
    *_api("ECC (generic)", "nettle_ecc_", "gcry_ecc_", "gcry_mpi_ec_"),
    *_api("Ed25519", "nettle_ed25519_"),
    *_api("X25519", "nettle_curve25519_"),
    *_api("DSA", "nettle_dsa_"),
    *_api("MD5", "nettle_md5_"),
    *_api("SHA-1", "nettle_sha1_"),
    *_api("SHA-256", "nettle_sha224_", "nettle_sha256_"),
    *_api("SHA-512", "nettle_sha384_", "nettle_sha512_"),
    *_api("SHA-3/Keccak", "nettle_sha3_"),
    *_api("AES", "nettle_aes"),
    *_api("AES-128", "nettle_aes128_"),
    *_api("AES-256", "nettle_aes256_"),
    *_api("DES/3DES", "nettle_des"),
    *_api("RC4", "nettle_arcfour"),
    *_api("Blowfish", "nettle_blowfish"),
    *_api("Salsa20/ChaCha20", "nettle_chacha", "nettle_salsa20"),
    # libsodium and NaCl: crypto_sign is Ed25519, crypto_box X25519, crypto_hash SHA-512, crypto_auth HMAC-SHA-512
    *_api("Ed25519", "crypto_sign", "crypto_scalarmult_ed25519", "crypto_core_ed25519"),
    *_api("X25519", "crypto_box", "crypto_scalarmult", "crypto_kx_"),
    *_api("Salsa20/ChaCha20", "crypto_aead_chacha20poly1305", "crypto_aead_xchacha20poly1305", "crypto_secretbox",
          "crypto_secretstream_", "crypto_stream"),
    *_api("AES-256", "crypto_aead_aes256gcm"),
    *_api("SHA-256", "crypto_hash_sha256", "crypto_auth_hmacsha256"),
    *_api("SHA-512", "crypto_hash", "crypto_auth"),
    # liboqs: the scheme is in the function name; OQS_KEM_new and OQS_SIG_new take it as a string at run time
    *_api("ML-KEM (Kyber)", "OQS_KEM_ml_kem_", "OQS_KEM_kyber_"),
    *_api("ML-DSA (Dilithium)", "OQS_SIG_ml_dsa_", "OQS_SIG_dilithium_"),
    *_api("SLH-DSA (SPHINCS+)", "OQS_SIG_slh_dsa_", "OQS_SIG_sphincs_"),
    *_api("Falcon (FN-DSA)", "OQS_SIG_falcon_"),
    *_api("HQC / FrodoKEM / McEliece", "OQS_KEM_frodokem_", "OQS_KEM_hqc_", "OQS_KEM_classic_mceliece_"),
    *_api("NTRU Prime (sntrup761)", "OQS_KEM_ntruprime_"),
    *_api(PUBLIC_KEY_API, "OQS_KEM_", "OQS_SIG_"),
    # hash-based signature reference code
    *_api("LMS / XMSS", "xmss_sign", "xmssmt_sign", "lms_sign"),
])

# Whole names only: "crypt_init" belongs to cryptsetup, not to password hashing
API_NAMES = {name: PASSWORD_API for name in (
    "crypt", "crypt_r", "crypt_rn", "crypt_ra", "crypt_gensalt", "crypt_gensalt_r", "crypt_gensalt_rn",
    "crypt_gensalt_ra", "crypt_checksalt", "crypt_preferred_method")}

# Words that name an algorithm inside a function name the table above does not know: vendor wrappers such as
# "ac_gen_rsa_private_key" or "AES256_Environ", C++ classes such as RsaPrivateKey. A weaker sign than a listed
# API, so medium confidence. Ambiguous words stay out: "dsa" is also Linux's switch architecture, "dh" and "ec"
# are too short to mean anything on their own.
API_WORDS = {
    "rsa": "RSA", "ecdsa": "ECDSA", "ecdh": "ECDH", "ed25519": "Ed25519", "x25519": "X25519", "curve25519": "X25519",
    "md5": "MD5", "sha1": "SHA-1", "sha224": "SHA-256", "sha256": "SHA-256", "sha384": "SHA-512", "sha512": "SHA-512",
    "sha3": "SHA-3/Keccak", "aes": "AES", "aes128": "AES-128", "aes192": "AES", "aes256": "AES-256",
    "rijndael": "AES", "des": "DES/3DES", "des3": "DES/3DES", "tdes": "DES/3DES", "tripledes": "DES/3DES",
    "rc4": "RC4", "arc4": "RC4", "arcfour": "RC4", "blowfish": "Blowfish", "chacha": "Salsa20/ChaCha20",
    "chacha20": "Salsa20/ChaCha20", "salsa20": "Salsa20/ChaCha20", "mlkem": "ML-KEM (Kyber)",
    "kyber": "ML-KEM (Kyber)", "mldsa": "ML-DSA (Dilithium)", "dilithium": "ML-DSA (Dilithium)",
    "sphincs": "SLH-DSA (SPHINCS+)",
}
# Longer words that contain one of them: a SerDes (serialiser/deserialiser) is a chip's high-speed link, and
# arc4random() and its locks belong to a random number generator, whatever cipher once gave it its name.
API_WORD_EXCEPTIONS = ("serdes", "arc4random", "arc4_lock", "arc4_unlock")


# crypt() password-hashing schemes, by the "$id$" prefix that starts their hashes. When a binary carries the
# prefix as a C string, it says why the algorithm is there (bcrypt is Blowfish, MD5-crypt is MD5): context
# for the reader, not extra evidence.
_BCRYPT = ("Blowfish", "bcrypt password hashing ($2a$/$2b$): the 64-bit block size does not matter here")
CRYPT_SCHEMES = {
    b"1": ("MD5", "MD5-crypt password hashing ($1$)"),
    b"2a": _BCRYPT, b"2b": _BCRYPT, b"2y": _BCRYPT,
    b"5": ("SHA-256", "SHA-256-crypt password hashing ($5$)"),
    b"6": ("SHA-512", "SHA-512-crypt password hashing ($6$)"),
}
