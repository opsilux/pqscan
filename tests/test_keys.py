"""Key sizes: RSA modulus bits, curves and group sizes read from keys and certificates, never a crash on bad DER."""

import base64
import contextlib
import datetime
import io
import os
import random
import tempfile
import unittest

from pqscan import cbom, htmlreport, keys, policy, report
from pqscan import constants as c
from pqscan.cli import main
from pqscan.scanner import scan_path

RSA, EC, DSA, DH = "1.2.840.113549.1.1.1", "1.2.840.10045.2.1", "1.2.840.10040.4.1", "1.2.840.10046.2.1"
P256, P384, P521 = "1.2.840.10045.3.1.7", "1.3.132.0.34", "1.3.132.0.35"
SHA256_RSA = "1.2.840.113549.1.1.11"
NULL = b"\x05\x00"
TODAY = datetime.date(2026, 10, 7)


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        head = bytes([tag, n])
    elif n < 0x100:
        head = bytes([tag, 0x81, n])
    else:
        head = bytes([tag, 0x82]) + n.to_bytes(2, "big")
    return head + body


def seq(*parts):
    return tlv(0x30, b"".join(parts))


def integer(value):
    return tlv(0x02, value.to_bytes(value.bit_length() // 8 + 1, "big"))  # a leading zero keeps it positive


def oid(dotted):
    return c.der_oid(dotted)


def bitstring(body):
    return tlv(0x03, b"\x00" + body)


def octets(body):
    return tlv(0x04, body)


def explicit(n, body):
    return tlv(0xA0 + n, body)


def modulus(bits):
    return (1 << (bits - 1)) | 1


def rsa_spki(bits):
    return seq(seq(oid(RSA), NULL), bitstring(seq(integer(modulus(bits)), integer(65537))))


def ec_spki(curve):
    return seq(seq(oid(EC), oid(curve)), bitstring(b"\x04" + bytes(64)))


def fixed_spki(algorithm):
    return seq(seq(oid(algorithm)), bitstring(bytes(32)))


def certificate(spki, version=True):
    tbs = seq(*([explicit(0, integer(2))] if version else []), integer(12345), seq(oid(SHA256_RSA), NULL),
              seq(), seq(), seq(), spki)
    return seq(tbs, seq(oid(SHA256_RSA), NULL), bitstring(bytes(16)))


def rsa_private(bits):
    return seq(integer(0), integer(modulus(bits)), integer(65537), *[integer(3)] * 6)


def pem(kind, der):
    body = base64.b64encode(der).decode()
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {kind}-----\n{lines}\n-----END {kind}-----\n".encode()


def one(der, pem_type):
    found = keys.describe(der, pem_type)
    return found[0] if found else None


class TestDescribe(unittest.TestCase):
    def test_rsa_certificates(self):
        for bits in (1024, 2048, 3072, 4096):
            self.assertEqual(one(certificate(rsa_spki(bits)), "CERTIFICATE"), keys.Key(keys.CERTIFICATE, "RSA", bits))
        self.assertEqual(one(certificate(rsa_spki(2048), version=False), "CERTIFICATE").size, 2048)  # v1 certificate

    def test_rsa_public_and_private_forms(self):
        self.assertEqual(one(rsa_spki(3072), "PUBLIC KEY"), keys.Key(keys.PUBLIC, "RSA", 3072))
        self.assertEqual(one(seq(integer(modulus(2048)), integer(65537)), "RSA PUBLIC KEY").size, 2048)
        self.assertEqual(one(rsa_private(2048), "RSA PRIVATE KEY"), keys.Key(keys.PRIVATE, "RSA", 2048))
        self.assertEqual(one(seq(integer(0), seq(oid(RSA), NULL), octets(rsa_private(4096))), "PRIVATE KEY"),
                         keys.Key(keys.PRIVATE, "RSA", 4096))

    def test_curves(self):
        expected = {P256: ("ECC P-256", 256), P384: ("ECC P-384", 384), P521: ("ECC P-521", 521),
                    "1.3.132.0.10": ("ECC secp256k1", 256), "1.3.36.3.3.2.8.1.1.7": ("ECC brainpoolP256r1", 256),
                    "1.2.250.1.223.101.256.1": ("ECC FRP256v1", 256), "1.3.132.0.33": ("ECC P-224", 224)}
        for curve, (label, size) in expected.items():
            key = one(ec_spki(curve), "PUBLIC KEY")
            self.assertEqual((key.label, key.size), (label, size), curve)
        explicit_params = seq(seq(oid(EC), seq(integer(1))), bitstring(b"\x04" + bytes(64)))
        self.assertEqual(one(explicit_params, "PUBLIC KEY").label, "ECC explicit parameters")

    def test_ec_private_keys(self):
        self.assertEqual(one(seq(integer(1), octets(bytes(32)), explicit(0, oid(P256))), "EC PRIVATE KEY"),
                         keys.Key(keys.PRIVATE, "ECC P-256", 256))
        in_algorithm = seq(integer(0), seq(oid(EC), oid(P384)), octets(seq(integer(1), octets(bytes(48)))))
        self.assertEqual(one(in_algorithm, "PRIVATE KEY").label, "ECC P-384")
        in_inner_key = seq(integer(0), seq(oid(EC)), octets(seq(integer(1), octets(bytes(66)), explicit(0, oid(P521)))))
        self.assertEqual(one(in_inner_key, "PRIVATE KEY").label, "ECC P-521")

    def test_fixed_size_and_post_quantum_keys(self):
        cases = {"1.3.101.112": ("Ed25519", 256), "1.3.101.110": ("X25519", 256), "1.3.101.113": ("ECC Ed448", 448),
                 "2.16.840.1.101.3.4.4.2": ("ML-KEM-768", None), "2.16.840.1.101.3.4.3.18": ("ML-DSA-65", None),
                 "2.16.840.1.101.3.4.3.20": ("SLH-DSA-SHA2-128s", None),
                 "1.2.643.7.1.1.1.2": ("GOST R 34.10-2012 (512)", 512)}
        for algorithm, (label, size) in cases.items():
            key = one(fixed_spki(algorithm), "PUBLIC KEY")
            self.assertEqual((key.label, key.size), (label, size), algorithm)

    def test_group_sizes(self):
        self.assertEqual(one(seq(integer(modulus(2048)), integer(2)), "DH PARAMETERS"),
                         keys.Key(keys.PARAMETERS, "DH", 2048))
        dsa_params = seq(integer(modulus(3072)), integer(modulus(256)), integer(2))
        self.assertEqual(one(dsa_params, "DSA PARAMETERS").label, "DSA-3072")
        self.assertEqual(one(seq(seq(oid(DSA), dsa_params), bitstring(integer(5))), "PUBLIC KEY").label, "DSA-3072")
        dh_params = seq(integer(modulus(4096)), integer(2), integer(modulus(256)))
        self.assertEqual(one(seq(seq(oid(DH), dh_params), bitstring(integer(5))), "PUBLIC KEY").label, "DH-4096")
        dsa_private = seq(integer(0), integer(modulus(2048)), integer(modulus(224)), integer(2), integer(5), integer(7))
        self.assertEqual(one(dsa_private, "DSA PRIVATE KEY"), keys.Key(keys.PRIVATE, "DSA", 2048))

    def test_der_files(self):
        cert = certificate(rsa_spki(2048))
        self.assertEqual(one(cert, None), keys.Key(keys.CERTIFICATE, "RSA", 2048))
        self.assertEqual(one(ec_spki(P256), None), keys.Key(keys.PUBLIC, "ECC P-256", 256))
        self.assertIsNone(one(cert + b"\0", None))                       # a DER file is exactly one element
        self.assertIsNone(one(seq(integer(1), integer(2)), None))        # DER, but no key
        self.assertTrue(keys.is_der_file(cert))
        self.assertFalse(keys.is_der_file(b"\x30\x05" + bytes(100)))

    def test_encrypted_and_unknown_blocks_have_no_size(self):
        self.assertEqual(keys.describe(seq(seq(oid("1.2.840.113549.1.5.13")), octets(bytes(64))),
                                       "ENCRYPTED PRIVATE KEY"), [])
        self.assertEqual(keys.describe(rsa_spki(2048), "SOMETHING ELSE"), [])

    def test_malformed_input_never_raises(self):
        rng = random.Random(1)
        kinds = [None, *keys._BY_PEM_TYPE]
        for _ in range(400):
            blob = bytes(rng.getrandbits(8) for _ in range(rng.randrange(0, 300)))
            for kind in kinds:
                keys.describe(blob, kind)
        cert = certificate(rsa_spki(2048))
        for cut in range(len(cert)):
            self.assertEqual(keys.describe(cert[:cut], "CERTIFICATE"), [], cut)
        for blob in (b"\x30\x84\xff\xff\xff\xff" + bytes(16),     # length far past the end
                     b"\x30\x80" + rsa_spki(2048) + b"\0\0",       # indefinite length is not DER
                     b"\x30\x82\x01\x00" + b"\x30\x82\x00\xfc" * 70,
                     seq(seq(oid(RSA), NULL), tlv(0x03, b"\x07" + seq(integer(modulus(2048)), integer(3))))):
            for kind in kinds:
                found = keys.describe(blob, kind)
                self.assertTrue(found == [] or found[0].size is None, (blob[:8], kind))


class TestPolicyBySize(unittest.TestCase):
    def verdict(self, *key, today=TODAY):
        return policy.ACM_V2.key_verdict(keys.Key(keys.CERTIFICATE, *key), today)[0]

    def test_eu_catalogue(self):
        self.assertEqual(self.verdict("RSA", 4096), policy.RECOMMENDED)
        self.assertEqual(self.verdict("RSA", 3072), policy.RECOMMENDED)
        self.assertEqual(self.verdict("RSA", 2048), policy.EXPIRED)                    # legacy until the end of 2025
        self.assertEqual(self.verdict("RSA", 2048, today=datetime.date(2025, 6, 1)), policy.LEGACY)
        self.assertEqual(self.verdict("RSA", 1024), policy.NOT_AGREED)
        self.assertEqual(self.verdict("RSA", None), policy.DEPENDS)                    # size unknown
        self.assertEqual(self.verdict("DH", 2048), policy.EXPIRED)
        self.assertEqual(self.verdict("DH", 3072), policy.RECOMMENDED)
        self.assertEqual(self.verdict("ECC P-256", 256), policy.RECOMMENDED)
        self.assertEqual(self.verdict("ECC (generic)", 256, "brainpoolP256r1"), policy.RECOMMENDED)
        self.assertEqual(self.verdict("ECC (generic)", 224, "P-224"), policy.NOT_AGREED)
        self.assertEqual(self.verdict("Ed25519", 256), policy.NOT_AGREED)


class TestScanWithKeys(unittest.TestCase):
    def write(self, data, suffix):
        fd, path = tempfile.mkstemp(suffix=suffix)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        self.addCleanup(os.remove, path)
        return path

    def bundle(self):
        return self.write(pem("CERTIFICATE", certificate(rsa_spki(2048))) + pem("CERTIFICATE", certificate(rsa_spki(4096)))
                          + pem("CERTIFICATE", certificate(rsa_spki(2048))) + pem("PUBLIC KEY", ec_spki(P256))
                          + pem("RSA PRIVATE KEY", rsa_private(2048)), ".pem")

    def test_pem_file(self):
        r = scan_path(self.bundle())[0]
        found = {(k.kind, k.label): n for k, (n, _) in r.keys.items()}
        self.assertEqual(found, {("certificate", "RSA-2048"): 2, ("certificate", "RSA-4096"): 1,
                                 ("public key", "ECC P-256"): 1, ("private key", "RSA-2048"): 1})
        labels = {e.label for e in r.findings["RSA"].evidence}
        self.assertIn("certificate: RSA-2048", labels)
        self.assertIn("private key: RSA-2048", labels)

    def test_reports(self):
        scans = [scan_path(self.bundle())]
        data = report.to_json(scans, "medium", policy.ACM_V2)
        self.assertEqual(data["summary"]["keys"]["RSA-2048"], 3)
        statuses = {k["key"]: g["status"] for g in data["summary"]["policy"]["keys"] for k in g["keys"]}
        self.assertEqual(statuses["RSA-4096"], policy.RECOMMENDED)
        self.assertIn(statuses["RSA-2048"], (policy.EXPIRED, policy.LEGACY))
        page = htmlreport.to_html(data)
        self.assertIn("Keys and certificates, by size", page)
        self.assertIn('<i class="m qv"></i>RSA-4096', page)
        bom = cbom.build_cbom(scans, "medium")
        sized = {c["name"]: c["cryptoProperties"] for c in bom["components"] if "-key-" in c["bom-ref"]}
        self.assertEqual(sized["RSA-2048 private key"]["relatedCryptoMaterialProperties"],
                         {"type": "private-key", "size": 2048})
        self.assertEqual(sized["RSA-4096 certificate"]["assetType"], "certificate")

    # ecdsa_secp256r1_privkey from GnuTLS lib/crypto-selftests-pk.c: compiled into every libgnutls for its self-tests
    GNUTLS_TEST_KEY = (b"-----BEGIN EC PRIVATE KEY-----\n"
                       b"MHcCAQEEIPAKWV7+pZe9c5EubMNfAEKWRQtP/MvlO9HehwHmJssNoAoGCCqGSM49\n"
                       b"AwEHoUQDQgAE2CNONRio3ciuXtoomJKs3MdbzLbd44VPhtzJN30VLFm5gvnfiCj2\n"
                       b"zzz7pl9Cv0ECHl6yedNI8QEKdcwCDgEmkQ==\n"
                       b"-----END EC PRIVATE KEY-----\n")

    def test_published_test_keys_are_not_the_device_keys(self):
        lib = (b"\x7fELF" + bytes(500) + self.GNUTLS_TEST_KEY + bytes(100)
               + pem("RSA PRIVATE KEY", rsa_private(2048)) + bytes(100))
        scans = [scan_path(self.write(lib, ".so"))]
        found = {(k.kind, k.label) for k in scans[0][0].keys}
        self.assertEqual(found, {(keys.TEST_KEY, "ECC P-256"), (keys.PRIVATE, "RSA-2048")})
        self.assertIn("published test key: ECC P-256", {e.label for e in scans[0][0].findings["ECC P-256"].evidence})
        # only the device's own key is an embedded private key; the test key is not counted as one
        self.assertEqual([e.label for e in scans[0][0].findings["Embedded private key"].evidence],
                         ["RSA PRIVATE KEY (PEM block)"])
        only_test_key = scan_path(self.write(b"\x7fELF" + bytes(500) + self.GNUTLS_TEST_KEY + bytes(100), ".so"))
        self.assertNotIn("Embedded private key", only_test_key[0].findings)
        # the same key as a file of its own (say /etc/ssl/server.key) is somebody's real key that anyone can read
        server_key = scan_path(self.write(self.GNUTLS_TEST_KEY, ".key"))[0]
        self.assertIn("Embedded private key", server_key.findings)
        self.assertEqual({k.kind for k in server_key.keys}, {keys.PRIVATE})
        data = report.to_json(scans, "medium")
        self.assertEqual(data["summary"]["keys"], {"RSA-2048": 1})  # the test key is not one of the device's keys
        bom = cbom.build_cbom(scans, "medium")
        names = {c["name"] for c in bom["components"] if "-key-" in c["bom-ref"]}
        self.assertEqual(names, {"ECC P-256 published test key", "RSA-2048 private key"})
        # one byte changed and it is somebody's own key
        changed = self.GNUTLS_TEST_KEY.replace(b"MHcCAQEEIPAKWV7", b"MHcCAQEEIPAKWV8")
        der = base64.b64decode(b"".join(changed.splitlines()[1:-1]))
        self.assertEqual(one(der, "EC PRIVATE KEY").kind, keys.PRIVATE)

    def test_text_output(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([self.bundle(), "--policy", "acm"])
        self.assertIn("RSA-2048 certificate x2", out.getvalue())
        self.assertIn("keys and certificates (by size): RSA-2048 x3", out.getvalue())
        self.assertIn("KEYS AND CERTIFICATES, BY SIZE", out.getvalue())

    def test_der_certificate_file(self):
        r = scan_path(self.write(certificate(ec_spki(P384)), ".der"))[0]
        self.assertEqual(list(r.keys), [keys.Key(keys.CERTIFICATE, "ECC P-384", 384)])
        self.assertIn("DER certificate", [e.label for e in r.findings["X.509 certificate"].evidence])


SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples",
                      "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")


@unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt sample not downloaded (see docs/tested-on.md)")
class TestRealCertificates(unittest.TestCase):
    def test_openwrt_root_certificates(self):
        # 121 root certificates: 82 RSA and 39 EC, as the OIDs count them; sizes checked against `cryptography`
        results = scan_path(SAMPLE)
        bundle = next(r for r in results if r.inner.endswith("/etc/ssl/certs/ca-certificates.crt"))
        found = {k.label: n for k, (n, _) in bundle.keys.items()}
        self.assertEqual(found, {"RSA-4096": 58, "RSA-2048": 24, "ECC P-384": 35, "ECC P-256": 3, "ECC P-521": 1})
        apk = next(r for r in results if r.inner.endswith("/etc/apk/keys/openwrt-25.12.pem"))
        self.assertEqual(list(apk.keys), [keys.Key(keys.PUBLIC, "ECC P-256", 256)])


try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
except ImportError:
    x509 = None


@unittest.skipUnless(x509, "the cryptography package is not installed (a reference, not a dependency)")
class TestAgainstCryptography(unittest.TestCase):
    """Keys made by an independent implementation must read back with the sizes it gave them."""

    def check(self, private_key, label):
        public = private_key.public_key()
        der = public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.assertEqual(one(der, "PUBLIC KEY").label, label)
        p8 = private_key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption())
        self.assertEqual(one(p8, "PRIVATE KEY").label, label)
        return der

    def test_generated_keys(self):
        for bits in (2048, 3072):
            key = rsa.generate_private_key(65537, bits)
            self.check(key, f"RSA-{bits}")
            traditional = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                                            serialization.NoEncryption())
            self.assertEqual(one(traditional, "RSA PRIVATE KEY").label, f"RSA-{bits}")
        for curve, label in ((ec.SECP256R1(), "ECC P-256"), (ec.SECP384R1(), "ECC P-384"),
                             (ec.SECP521R1(), "ECC P-521"), (ec.SECP256K1(), "ECC secp256k1"),
                             (ec.BrainpoolP256R1(), "ECC brainpoolP256r1")):
            key = ec.generate_private_key(curve)
            self.check(key, label)
            sec1 = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.TraditionalOpenSSL,
                                     serialization.NoEncryption())
            self.assertEqual(one(sec1, "EC PRIVATE KEY").label, label)
        self.check(ed25519.Ed25519PrivateKey.generate(), "Ed25519")
        self.check(x25519.X25519PrivateKey.generate(), "X25519")

    def test_generated_certificate(self):
        key = rsa.generate_private_key(65537, 3072)
        name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "pqscan test")])
        now = datetime.datetime(2026, 1, 1)
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
                .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
                .sign(key, hashes.SHA256()))
        self.assertEqual(one(cert.public_bytes(serialization.Encoding.DER), "CERTIFICATE"),
                         keys.Key(keys.CERTIFICATE, "RSA", 3072))


if __name__ == "__main__":
    unittest.main()
