"""End-to-end detection on synthetic binaries: what must be found, and what must not."""

import base64
import io
import os
import random
import tempfile
import unittest
import zipfile

from pqscan import cbom
from pqscan import constants as c
from pqscan import signatures as sig
from pqscan.scanner import scan_file, scan_path


def _noise(n, seed):
    return random.Random(seed).randbytes(n)


class ScanCase(unittest.TestCase):
    def scan(self, payload):
        fd, path = tempfile.mkstemp(suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
        self.addCleanup(os.remove, path)
        return scan_file(path)

    def assertFound(self, result, algorithm, min_confidence="medium"):
        names = {f.algorithm.name for f in result.filtered(min_confidence)}
        self.assertIn(algorithm, names)

    def assertNotFound(self, result, algorithm):
        self.assertNotIn(algorithm, result.findings)


class TestProgress(unittest.TestCase):
    """What a front end needs to show a scan moving: every item numbered once, in order, and a total
    that only grows as nested containers announce their members."""

    def test_events(self):
        from tests.fixtures import crypto_payload, make_squashfs
        blob = _noise(4096, 1) + make_squashfs({f"/usr/lib/lib{i}.so": crypto_payload(i) for i in range(5)})
        fd, path = tempfile.mkstemp(suffix=".bin")
        with os.fdopen(fd, "wb") as fh:
            fh.write(blob + _noise(100, 2))
        self.addCleanup(os.remove, path)
        events = []
        results = scan_path(path, progress=events.append)
        self.assertEqual(events[0], {"event": "start", "path": path, "size": len(blob) + 100})
        self.assertEqual(events[-2:], [{"event": "linking"}, {"event": "done", "items": len(results), "error": None}])
        items = [e for e in events if e["event"] == "item"]
        self.assertEqual([e["number"] for e in items], list(range(1, len(results) + 1)))
        self.assertEqual([e["inner"] for e in items], [r.inner for r in results])
        totals = [e["total"] for e in items]
        self.assertEqual(totals, sorted(totals))
        self.assertTrue(all(e["total"] >= e["number"] for e in items))
        self.assertTrue(any(e["event"] == "container" and e["label"].startswith("squashfs") and e["members"] == 5
                            for e in events))

    def test_unreadable_input(self):
        events = []
        results = scan_path(os.path.join("no", "such", "file.bin"), progress=events.append)
        self.assertEqual(events, [{"event": "done", "items": 1, "error": results[0].error}])
        self.assertTrue(results[0].error)


class TestDetection(ScanCase):
    def test_constant_tables(self):
        blob = b"".join([
            _noise(50_000, 1), c.aes_sbox(),
            _noise(50_000, 2), c.words_le(c.sha256_k(), 4),
            _noise(50_000, 3), c.P256_P.to_bytes(32, "big"),
            _noise(50_000, 4), c.SECP256K1_N.to_bytes(32, "little"),
            _noise(50_000, 5), c.words_be(c.keccak_rc(), 8),
            _noise(50_000, 6),
        ])
        r = self.scan(blob)
        for alg in ("AES", "SHA-256", "ECC P-256", "ECC secp256k1", "SHA-3/Keccak"):
            self.assertFound(r, alg, "high")
        self.assertEqual(r.worst_risk(), sig.QUANTUM_VULNERABLE)

    def test_des_tables_in_every_layout(self):
        # mbed TLS on big-endian MIPS stores D3DES tables big-endian; pppd copies OpenSSL's DES_SPtrans
        layouts = [(c.des_sp_d3des(), "big", "D3DES"), (c.des_sp_ssleay(), "little", "SSLeay"),
                   (c.des_sp(), "little", "DES SP tables")]
        for tables, order, label in layouts:
            with self.subTest(label=label, order=order):
                blob = _noise(3000, 21) + b"".join(c.words_be(t, 4) if order == "big" else c.words_le(t, 4)
                                                   for t in tables) + _noise(3000, 22)
                r = self.scan(blob)
                self.assertFound(r, "DES/3DES", "high")
                self.assertTrue(any(label in e.label for e in r.findings["DES/3DES"].evidence))

    def test_post_quantum_by_constants(self):
        # stripped code: no names, no OIDs, only the NTT tables
        kem_mont = c.centered(c.montgomery(c.mlkem_zetas(), c.MLKEM_Q, 16), c.MLKEM_Q)
        dsa_mont = c.montgomery(c.mldsa_zetas(), c.MLDSA_Q, 32)
        layouts = {
            "OpenSSL 3.5 on a big-endian CPU": c.words_be(c.mlkem_zetas(), 2) + c.words_be(dsa_mont, 4),
            "pq-crystals reference": c.words_le(kem_mont, 2) + c.words_le(c.centered(dsa_mont, c.MLDSA_Q), 4),
        }
        for name, tables in layouts.items():
            with self.subTest(layout=name):
                r = self.scan(_noise(4000, 23) + tables + _noise(4000, 24))
                self.assertFound(r, "ML-KEM (Kyber)", "high")
                self.assertFound(r, "ML-DSA (Dilithium)", "high")
                self.assertTrue(all(e.kind == "constant" for e in r.findings["ML-KEM (Kyber)"].evidence))

    def test_gost(self):
        # tables in binary form; curve parameters as the hex text OpenSSL's GOST engine parses at run time
        r = self.scan(_noise(3000, 25) + bytes(c.GOST_PI) + _noise(500, 26) + bytes(c.KUZNYECHIK_L)
                      + bytes(v for box in reversed(c.MAGMA_SBOX) for v in box)
                      + f"{c.GOST_CPA_Q:064X}".encode() + b"\0" + _noise(3000, 27))
        for alg in ("Kuznyechik/Streebog (GOST)", "Magma (GOST 28147-89)", "GOST R 34.10 (ECC)"):
            self.assertFound(r, alg, "high")

    def test_gost_oid_names_are_mentions(self):
        # OpenSSL's object table names GOST algorithms that only the external GOST engine implements
        names = b"\0".join([b"GOST R 34.10-2012 with 256 bit modulus", b"gost2012_256", b"kuznyechik-ctr",
                            b"magma-ctr", b"GOST 28147-89", b"md_gost12_256", b"id-GostR3410-2001"])
        r = self.scan(_noise(1000, 44) + names + _noise(1000, 45))
        gost = ("GOST R 34.10 (ECC)", "Kuznyechik/Streebog (GOST)", "Magma (GOST 28147-89)")
        self.assertEqual([f.algorithm.name for f in r.filtered("medium") if f.algorithm.name in gost], [])
        self.assertFound(r, "GOST R 34.10 (ECC)", "low")

    def test_curve_parameters_as_hex_text(self):
        # Bouncy Castle and BN_hex2bn-style code keep curve parameters as text
        r = self.scan(_noise(1000, 28) + f"{c.P256_N:064X}".encode() + b"\0" + _noise(1000, 29))
        self.assertFound(r, "ECC P-256", "high")

    def test_scattered_immediates(self):
        # Unrolled code: constants appear individually, interleaved with instructions.
        parts = []
        for i, k in enumerate(c.sha256_k()):
            parts += [_noise(37, i), b"\x81\xc0", k.to_bytes(4, "little")]
        self.assertFound(self.scan(b"".join(parts)), "SHA-256")

    def test_oid_and_pem(self):
        # Shaped like an EC private key: SEQUENCE { version, key, [0] prime256v1, [1] public key }
        der = (b"\x30\x77\x02\x01\x01\x04\x20" + bytes(32) + b"\xa0\x0a" + c.der_oid("1.2.840.10045.3.1.7")
               + b"\xa1\x44\x03\x42\x00\x04" + bytes(64))
        body = base64.encodebytes(der)
        blob = (_noise(10_000, 7) + c.der_oid("1.2.840.113549.1.1.1") + _noise(10_000, 8)
                + b"-----BEGIN EC PRIVATE KEY-----\n" + body + b"-----END EC PRIVATE KEY-----\n")
        r = self.scan(blob)
        self.assertFound(r, "RSA")
        self.assertFound(r, "Embedded private key", "high")
        self.assertFound(r, "ECC P-256", "high")  # read from inside the decoded key

    def test_pem_parser_constants_are_not_keys(self):
        # How PEM parsers (mbed TLS, OpenSSL) store their header strings: markers without a body.
        r = self.scan(_noise(1000, 1) + b"-----BEGIN RSA PRIVATE KEY-----\0-----END RSA PRIVATE KEY-----\0"
                      + b"-----BEGIN CERTIFICATE-----\0" + _noise(1000, 2))
        self.assertNotFound(r, "Embedded private key")
        self.assertNotFound(r, "X.509 certificate")

    def test_mentions_in_text_files_are_low_confidence(self):
        script = b"// supported key types\nconst types = ['ssh-rsa', 'ssh-dss', 'ecdsa-sha2-nistp256'];\n" * 20
        r = self.scan(script)
        self.assertEqual(r.filtered("medium"), [])
        self.assertFound(r, "DSA", "low")

    def test_api_names_respect_word_boundaries(self):
        r = self.scan(_noise(1000, 9) + b"\0ECDH_compute_key\0ECDSA_do_sign\0" + _noise(1000, 10))
        self.assertFound(r, "ECDH")
        self.assertFound(r, "ECDSA")
        self.assertNotFound(r, "DH")
        self.assertNotFound(r, "DSA")

    def test_post_quantum(self):
        r = self.scan(_noise(1000, 11) + b"\0X25519MLKEM768\0ML-DSA-65\0")
        self.assertFound(r, "ML-KEM (Kyber)")
        self.assertFound(r, "ML-DSA (Dilithium)")
        self.assertNotFound(r, "X25519")  # hybrid group name is not bare X25519

    def test_crypt_schemes_explain_findings(self):
        blowfish = c.words_be(c.BLOWFISH_P, 4)
        md5 = c.words_be(c.md5_t(), 4)
        r = self.scan(_noise(800, 40) + blowfish + md5 + b"\0$2b$\0$1$abcd0123$\0" + _noise(800, 41))
        self.assertIn("bcrypt", " ".join(r.findings["Blowfish"].contexts))
        self.assertEqual(r.findings["MD5"].contexts, ["MD5-crypt password hashing ($1$)"])
        data = cbom.build_cbom([[r]])
        props = [p["value"] for comp in data["components"] for p in comp.get("properties", [])]
        self.assertIn("MD5-crypt password hashing ($1$)", props)
        # the same bytes inside machine code, or not ending as a printable C string, explain nothing
        for code in (b"\x02$1$\x84(\x8c", b"\0$1$(F\x93\xf6", b"\0$2b$"):
            r = self.scan(_noise(800, 42) + blowfish + md5 + code + _noise(800, 43))
            self.assertEqual(r.findings["MD5"].contexts + r.findings["Blowfish"].contexts, [])

    def test_usign_keys_without_comment_line(self):
        # OpenWrt 18.06 ships its release key as a bare first line plus the base64 key
        key = b"RWQQNaxzzE5Z41cVmEh2rilAPKLsyfPKm+S4BJWA1Yv+LP1hKebmGtXi"
        r = self.scan(b"OpenWrt 18.06 release signature\n" + key)
        self.assertFound(r, "Ed25519", "high")
        self.assertFound(r, "Embedded public key", "high")
        signature = base64.b64encode(b"Ed" + bytes(range(8)) + bytes(range(64)))
        self.assertFound(self.scan(_noise(500, 32) + b"\n" + signature + b"\n"), "Ed25519", "high")
        # an "ED" public key does not exist, and a slice of a longer base64 run is not a key
        for blob in (b"RUQ" + b"A" * 53, b"QUJD" + key, key + b"QUJD"):
            self.assertNotFound(self.scan(blob), "Ed25519")

    def test_post_quantum_family_names_are_mentions(self):
        # wolfSSL's error strings name Dilithium and Falcon whether or not they are built in
        r = self.scan(_noise(1000, 30) + b"Wrong key size for Falcon.\0Wrong key size for Dilithium.\0" + _noise(1000, 31))
        self.assertEqual([f.algorithm.name for f in r.filtered("medium")], [])
        self.assertFound(r, "ML-DSA (Dilithium)", "low")

    def test_windows_cng_identifiers_need_bcrypt(self):
        ids = "ECDSA_P256\0ECDSA\0".encode("utf-16-le")
        with_cng = self.scan(b"BCRYPT.dll\0" + _noise(500, 12) + ids)
        self.assertFound(with_cng, "ECDSA")
        self.assertNotFound(with_cng, "DSA")  # "ECDSA" must not also count as "DSA"
        self.assertNotFound(self.scan(_noise(500, 12) + ids), "ECDSA")

    def test_library_version(self):
        r = self.scan(_noise(1000, 13) + b"OpenSSL 3.0.13 30 Jan 2024\0" + _noise(1000, 14))
        self.assertEqual(r.libraries["OpenSSL"], "OpenSSL 3.0.13 30 Jan 2024")

    def test_library_names_in_text_files_are_not_uses(self):
        package_list = b"/usr/lib/libmbedtls.so.14\n/usr/lib/libmbedcrypto.so.7\n/usr/sbin/px5g\n" * 20
        self.assertEqual(self.scan(package_list).libraries, {})

    def test_library_versions_in_python_bytecode_are_not_uses(self):
        # pyca/cryptography's backend.pyc quotes an old OpenSSL release string; the image runs another OpenSSL
        import importlib.util
        import marshal
        code = compile('OLD = "OpenSSL 1.1.1d  10 Sep 2019"\nLIB = "libcrypto.dylib"\n', "backend.py", "exec")
        pyc = importlib.util.MAGIC_NUMBER + b"\0" * 12 + marshal.dumps(code)
        r = self.scan(pyc)
        self.assertEqual(r.file_type, "Python bytecode")
        self.assertEqual(r.libraries, {})
        # Python 2.7 bytecode has its own magic number
        self.assertEqual(self.scan((62211).to_bytes(2, "little") + b"\r\n" + b"\0" * 4 + marshal.dumps(code)).file_type,
                         "Python bytecode")
        # the same string in a binary still names the library
        self.assertEqual(self.scan(_noise(1000, 13) + b"OpenSSL 1.1.1d  10 Sep 2019\0").libraries["OpenSSL"],
                         "OpenSSL 1.1.1d  10 Sep 2019")
        # ... also when the binary happens to have CR LF at bytes 2-3, without the header of a code object
        blob = b"\x10\x60\r\n" + _noise(1000, 13) + b"OpenSSL 1.1.1d  10 Sep 2019\0"
        self.assertNotEqual(self.scan(blob).file_type, "Python bytecode")
        self.assertEqual(self.scan(blob).libraries["OpenSSL"], "OpenSSL 1.1.1d  10 Sep 2019")
        # and a Windows text file whose first line is two letters is not bytecode
        self.assertNotEqual(self.scan(b"no\r\n" + b"plain text line\r\n" * 10).file_type, "Python bytecode")

    def test_kernel_crypto_driver_names(self):
        # what a kernel module such as sha1_generic.ko or sha3_generic.ko registers with the crypto API
        r = self.scan(_noise(500, 17) + b"alias=crypto-sha1-generic\0sha3-256-generic\0des3_ede-generic\0"
                      + _noise(500, 18))
        for alg in ("SHA-1", "SHA-3/Keccak", "DES/3DES"):
            self.assertFound(r, alg, "high")
        self.assertNotIn("SHA-256", r.findings)  # "sha3-256-generic" is not "sha256-generic"
        # a hardware engine driver registering IPsec algorithm templates
        r = self.scan(_noise(500, 19) + b"authenc(hmac(md5-eip93),cbc(des3_ede-eip93))\0rfc3686(ctr(aes))\0"
                      + _noise(500, 20))
        for alg in ("MD5", "DES/3DES", "AES"):
            self.assertFound(r, alg)

    def test_ssh_key_exchange_names(self):
        r = self.scan(_noise(500, 15) + b"curve25519-sha256\0diffie-hellman-group14-sha256\0" + _noise(500, 16))
        labels = {e.label for e in r.findings["DH"].evidence}
        self.assertIn("diffie-hellman-group14-sha256", labels)
        self.assertNotIn("diffie-hellman-group14-sha1", labels)
        self.assertNotIn("diffie-hellman-group1-sha1", labels)


PQC_SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "pqc", "libssl3t64_3.5.7-1~deb13u2_s390x.deb")
GOST_SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples", "pqc", "libengine-gost-openssl_3.0.1-2_s390x.deb")


@unittest.skipUnless(os.path.exists(GOST_SAMPLE), "GOST engine sample not downloaded (see docs/tested-on.md)")
class TestRealGost(unittest.TestCase):
    def test_gost_engine_big_endian(self):
        engine = next(r for r in scan_path(GOST_SAMPLE) if r.inner.endswith("/gost.so"))
        for alg in ("Kuznyechik/Streebog (GOST)", "Magma (GOST 28147-89)", "GOST R 34.10 (ECC)"):
            self.assertIn(alg, engine.findings)
        self.assertIn("GOST S-box pi", [e.label for e in engine.findings["Kuznyechik/Streebog (GOST)"].evidence])


@unittest.skipUnless(os.path.exists(PQC_SAMPLE), "OpenSSL 3.5 sample not downloaded (see docs/tested-on.md)")
class TestRealPostQuantum(unittest.TestCase):
    def test_openssl_3_5_big_endian(self):
        # Debian 13's OpenSSL 3.5.7 for s390x: ML-KEM and ML-DSA recognised by their NTT tables, big-endian
        libcrypto = next(r for r in scan_path(PQC_SAMPLE) if r.inner.endswith("libcrypto.so.3"))
        for alg, label in (("ML-KEM (Kyber)", "ML-KEM NTT roots (FIPS 203 table)"),
                           ("ML-DSA (Dilithium)", "ML-DSA NTT roots (Montgomery form)")):
            self.assertIn(label, [e.label for e in libcrypto.findings[alg].evidence])


class TestNoFalsePositives(ScanCase):
    def test_random_data(self):
        r = self.scan(_noise(4 * 1024 * 1024, 42))
        self.assertEqual(r.filtered("medium"), [])

    def test_erased_flash(self):
        r = self.scan(b"\xff" * 1024 * 1024 + b"\x00" * 1024 * 1024)
        self.assertEqual(r.filtered("low"), [])


class TestCbom(ScanCase):
    def test_structure(self):
        r = self.scan(_noise(1000, 15) + c.aes_sbox() + b"\0RSA_public_encrypt\0")
        bom = cbom.build_cbom([[r]])
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        by_name = {comp["name"]: comp for comp in bom["components"]}
        rsa = by_name["RSA"]
        self.assertEqual(rsa["type"], "cryptographic-asset")
        self.assertEqual(rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"], 0)
        self.assertTrue(rsa["evidence"]["occurrences"])
        file_ref = next(comp["bom-ref"] for comp in bom["components"] if comp["type"] == "file")
        self.assertIn(rsa["bom-ref"], bom["dependencies"][0]["dependsOn"])
        self.assertEqual(bom["dependencies"][0]["ref"], file_ref)

    def test_container_members_and_unique_refs(self):
        payload = _noise(1000, 16) + c.aes_sbox() + b"\0RSA_public_encrypt\0"
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("a/libcrypto.so", payload)
            zf.writestr("b/libcrypto.so", payload)  # same content: must still get its own refs
            zf.writestr("readme.txt", "no crypto here")
        fd, path = tempfile.mkstemp(suffix=".zip")
        with os.fdopen(fd, "wb") as fh:
            fh.write(buf.getvalue())
        self.addCleanup(os.remove, path)
        bom = cbom.build_cbom([scan_path(path)])
        refs = [comp["bom-ref"] for comp in bom["components"]]
        self.assertEqual(len(refs), len(set(refs)))
        members = [comp for comp in bom["components"] if comp["type"] == "file" and comp["bom-ref"] != "file-0"]
        self.assertEqual(len(members), 2)  # readme.txt has no crypto, so it is left out
        top = next(d for d in bom["dependencies"] if d["ref"] == "file-0")
        self.assertEqual(set(top["dependsOn"]), {m["bom-ref"] for m in members})


if __name__ == "__main__":
    unittest.main()
