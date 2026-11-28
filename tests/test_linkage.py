"""Who uses the cryptography: ELF imports and exports, the API table, and links between the files of an image."""

import contextlib
import io
import os
import random
import re
import struct
import tarfile
import tempfile
import unittest

from pqscan import cbom, elfdyn, htmlreport, linkage, policy, report
from pqscan import constants as c
from pqscan import signatures as sig
from pqscan.cli import main
from pqscan.scanner import scan_path
from tests.fixtures import make_dynamic_elf

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    ELFFile = None

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "samples",
                      "openwrt-25.12.5-ath79-generic-tplink_archer-c7-v2-squashfs-sysupgrade.bin")


def write(data, suffix=""):
    fd, path = tempfile.mkstemp(suffix=suffix)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)
    return path


def make_tar(files, links=()):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        for name, content in files.items():
            info = tarfile.TarInfo(name)
            info.size = len(content)
            tf.addfile(info, io.BytesIO(content))
        for name, target in links:
            info = tarfile.TarInfo(name)
            info.type, info.linkname = tarfile.SYMTYPE, target
            tf.addfile(info)
    return buf.getvalue()


class TestParse(unittest.TestCase):
    def test_every_layout(self):
        for bits in (32, 64):
            for order in ("little", "big"):
                for hash_table in ("sysv", "gnu", "none"):
                    with self.subTest(bits=bits, order=order, hash=hash_table):
                        d = elfdyn.parse(make_dynamic_elf(
                            needed=("libcrypto.so.3", "libc.so"), soname="libtool.so.1", imports=("RSA_new", "crypt"),
                            exports=("tool_init", "tool_sign"), bits=bits, order=order, hash_table=hash_table,
                            program=False))
                        self.assertEqual((d.needed, d.soname, d.program, d.static),
                                         (("libcrypto.so.3", "libc.so"), "libtool.so.1", False, False))
                        self.assertEqual(set(d.imports), {"RSA_new", "crypt"})
                        self.assertEqual(d.exports, {"tool_init", "tool_sign"})

    def test_programs_libraries_and_static_files(self):
        self.assertTrue(elfdyn.parse(make_dynamic_elf()).program)            # ET_EXEC with an interpreter
        self.assertTrue(elfdyn.parse(make_dynamic_elf(pie=True)).program)    # ET_DYN with an interpreter
        self.assertFalse(elfdyn.parse(make_dynamic_elf(program=False)).program)
        static = elfdyn.parse(make_dynamic_elf(dynamic=False))
        self.assertEqual((static.static, static.program, static.needed, static.imports), (True, True, (), {}))

    def test_import_offsets_point_at_names(self):
        blob = make_dynamic_elf(imports=("mbedtls_rsa_gen_key",))
        offset = elfdyn.parse(blob).imports["mbedtls_rsa_gen_key"]
        self.assertEqual(blob[offset:offset + 19], b"mbedtls_rsa_gen_key")

    def test_other_files(self):
        for data in (b"", b"\x7fELF", os.urandom(4096), b"\x7fELF" + bytes(100)):
            self.assertIsNone(elfdyn.parse(data))
        relocatable = bytearray(make_dynamic_elf())
        relocatable[16] = 1  # ET_REL: a kernel module or object file
        self.assertIsNone(elfdyn.parse(bytes(relocatable)))

    def test_library_names(self):
        data = b"junk\0libustream-ssl.so\0/usr/lib/uhttpd_lua.so\0libfoo.so.1.2\0%s.so\0not-a-lib.sox\0"
        self.assertEqual(elfdyn.library_names(data), ("libustream-ssl.so", "uhttpd_lua.so", "libfoo.so.1.2"))

    def test_hostile_files_never_raise(self):
        good = make_dynamic_elf(needed=("libcrypto.so.3",), soname="libx.so", imports=("RSA_new", "SHA256"),
                                exports=("x_init",) * 3, hash_table="gnu", data=b"\0libplugin.so\0")
        for n in range(0, len(good), 3):
            elfdyn.parse(good[:n])
        rng = random.Random(7)
        for _ in range(1500):
            bad = bytearray(good)
            for _ in range(rng.randint(1, 8)):
                bad[rng.randrange(16, len(bad))] = rng.randrange(256)
            d = elfdyn.parse(bytes(bad))
            self.assertTrue(d is None or isinstance(d, elfdyn.Dynamic))

    def test_hostile_counts_are_capped(self):
        good = make_dynamic_elf(imports=("RSA_new",), exports=("x_init",), hash_table="gnu")
        d = elfdyn.parse(good)
        gnu = good.index(struct.pack("<IIII", 1, 2, 1, 6))
        for patch in (struct.pack("<I", 0xFFFFFFFF),        # nbuckets
                      struct.pack("<II", 1, 0x7FFFFFFF),    # symoffset
                      struct.pack("<III", 1, 2, 0x10000000)):  # bloom size
            bad = good[:gnu] + patch + good[gnu + len(patch):]
            self.assertIn(type(elfdyn.parse(bad)), (type(None), elfdyn.Dynamic))
        endless = bytearray(good)
        chain = good.index(struct.pack("<I", (_gnu("x_init") & ~1) | 1))
        endless[chain:chain + 4] = struct.pack("<I", 0x2468ACE0)  # lowest bit clear: the chain never ends
        self.assertIn(type(elfdyn.parse(bytes(endless))), (type(None), elfdyn.Dynamic))
        self.assertEqual(set(d.imports), {"RSA_new"})


def _gnu(name):
    h = 5381
    for byte in name.encode():
        h = (h * 33 + byte) & 0xFFFFFFFF
    return h


class TestClassify(unittest.TestCase):
    def test_listed_apis_longest_prefix(self):
        for name, api in [("mbedtls_rsa_gen_key", "RSA"), ("mbedtls_ecdsa_sign", "ECDSA"), ("mbedtls_ecp_mul", "ECC (generic)"),
                          ("mbedtls_md5_starts", "MD5"), ("mbedtls_md_setup", sig.HASH_API),
                          ("EVP_PKEY_get1_RSA", "RSA"), ("EVP_PKEY_sign", sig.PUBLIC_KEY_API),
                          ("EVP_DigestSignInit", sig.PUBLIC_KEY_API), ("EVP_DigestInit_ex", sig.HASH_API),
                          ("EVP_aes_256_gcm", "AES-256"), ("EVP_aes_192_cbc", "AES"), ("ECDH_compute_key", "ECDH"),
                          ("DH_free", "DH"), ("SSL_CTX_new", sig.TLS_API), ("X509_free", sig.X509_API),
                          ("wc_Sha256Update", "SHA-256"), ("wc_ShaUpdate", "SHA-1"), ("wc_Shake128_Update", "SHA-3/Keccak"),
                          ("crypto_sign_ed25519_open", "Ed25519"), ("crypto_box_seal", "X25519"),
                          ("crypto_hash_sha256", "SHA-256"), ("OQS_KEM_ml_kem_768_keypair", "ML-KEM (Kyber)"),
                          ("OQS_KEM_new", sig.PUBLIC_KEY_API), ("crypt", sig.PASSWORD_API), ("crypt_r", sig.PASSWORD_API)]:
            with self.subTest(name=name):
                self.assertEqual(linkage.classify(name)[0], api)
                self.assertEqual(linkage.classify(name)[2], "high")

    def test_algorithm_words_in_vendor_names(self):
        for name, api in [("ac_gen_rsa_private_key", "RSA"), ("AES256_Environ", "AES-256"), ("des_ecb_encrypt", "DES/3DES"),
                          ("rijndael_blockEncrypt", "AES"), ("md5_begin", "MD5"), ("md5sum", "MD5"),
                          ("_ZNK13RsaPrivateKey10signHashedE6HashIDN4asn14blobE", "RSA"), ("_ZN6AES128C1EPKh", "AES-128"),
                          ("_ZN3RC47encryptEPKhPhj", "RC4"), ("_ZN10MLKEMDecap5decapEN4asn14blobE", "ML-KEM (Kyber)"),
                          ("sec_arc4_process_data", "RC4"), ("psRsaEncryptPub", "RSA"), ("DesEncrypt", "DES/3DES")]:
            with self.subTest(name=name):
                self.assertEqual(linkage.classify(name)[0], api)
                self.assertEqual(linkage.classify(name)[2], "medium")

    def test_not_cryptography(self):
        for name in ("crypt_init", "crypt_load", "arc4random", "arc4random_buf", "arc4random_uniform", "_ARC4_LOCK",
                     "ESOS_ResetSerDes", "MxLWare_ODIN_API_CfgSerDesUsLoopback", "dsa_port_setup", "__tls_get_addr",
                     "pthread_mutex_destroy", "csock_describe", "dhcp_init", "EC_dummy", "_ZN4HMAC6updateEPKvj",
                     "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_assignERKS4_", "memcpy", "printf"):
            with self.subTest(name=name):
                self.assertIsNone(linkage.classify(name))

    def test_every_target_is_known(self):
        targets = list(sig.API_PREFIXES.values()) + list(sig.API_NAMES.values()) + list(sig.API_WORDS.values())
        self.assertEqual([t for t in targets if t not in sig.ALGORITHMS and t not in sig.API_FAMILIES], [])

    def test_api_names_in_the_signatures_classify_the_same(self):
        # API names the byte scanner looks for must mean the same algorithm when a program imports them
        not_functions = {"OQS_KEM_", "OQS_SIG_", "LMS_SHA256_M32", "XMSS_SHA2", "XMSSMT_SHA2"}
        for t in sig.STRING_TOKENS:
            if (t.kind == "string" and t.confidence != "low" and not t.wide and t.token not in not_functions
                    and re.fullmatch(r"[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]*", t.token)):
                with self.subTest(token=t.token):
                    self.assertEqual(linkage.classify(t.token)[0], t.algorithm)


class TestImage(unittest.TestCase):
    """A small image: a program, an OpenSSL-like pair of libraries, libc, a plug-in loaded by name, own code."""

    @classmethod
    def setUpClass(cls):
        libcrypto = make_dynamic_elf(soname="libcrypto.so.3", needed=("libc.so",), program=False,
                                     exports=("RSA_new", "RSA_sign", "EVP_PKEY_sign", "DES_ecb_encrypt", "EVP_md5"),
                                     data=c.aes_sbox())
        files = {
            "usr/lib/libcrypto.so.3": libcrypto,
            "opt/copy/libcrypto.so.3": libcrypto,  # the same content again: credited to the first copy
            "usr/lib/libssl.so.3": make_dynamic_elf(soname="libssl.so.3", needed=("libcrypto.so.3", "libc.so"),
                                                    program=False, imports=("EVP_PKEY_sign",),
                                                    exports=("SSL_new", "SSL_read")),
            "lib/libc.so": make_dynamic_elf(program=False, exports=("crypt", "memcpy", "dlopen"),
                                            data=bytes(c.DES_SBOX[0])),
            "usr/bin/tool": make_dynamic_elf(needed=("libssl.so.3", "libc.so"), hash_table="gnu",
                                             imports=("RSA_new", "SSL_new", "crypt", "EVP_PKEY_sign", "memcpy")),
            "usr/sbin/server": make_dynamic_elf(needed=("libc.so",), imports=("dlopen",), bits=64,
                                                data=b"\0libplugin.so\0"),
            "usr/lib/libplugin.so": make_dynamic_elf(soname="libplugin.so", needed=("libcrypto.so.3",),
                                                     program=False, imports=("RSA_sign",), exports=("plugin_init",)),
            "usr/bin/ownssh": make_dynamic_elf(needed=("libc.so",), imports=("memcpy",),
                                               data=b"\0ssh-rsa\0" + c.words_le(c.sha256_k(), 4)),
            "usr/bin/orphan": make_dynamic_elf(needed=("libmissing.so.1",), imports=("AES_encrypt",)),
            "usr/bin/static": make_dynamic_elf(dynamic=False, data=b"\0ssh-ed25519\0"),
        }
        cls.path = write(make_tar(files, links=[("usr/lib/libcrypto.so", "libcrypto.so.3")]), ".tar")
        cls.results = scan_path(cls.path)
        cls.by = {linkage.where(r)[1]: r for r in cls.results if r.inner}

    @classmethod
    def tearDownClass(cls):
        os.remove(cls.path)

    def uses(self, name):
        return {(link.name, link.api, link.functions, link.library is not None) for link in self.by[name].uses}

    def test_imports_resolved_breadth_first(self):
        # RSA_new comes from libcrypto, which the program only reaches through libssl's own needs
        self.assertEqual(self.uses("/usr/bin/tool"), {
            ("libcrypto.so.3", "RSA", ("RSA_new",), True),
            ("libcrypto.so.3", sig.PUBLIC_KEY_API, ("EVP_PKEY_sign",), True),
            ("libssl.so.3", sig.TLS_API, ("SSL_new",), True),
            ("libc.so", sig.PASSWORD_API, ("crypt",), True)})
        crypto = self.by["/usr/lib/libcrypto.so.3"]
        self.assertEqual(sorted((linkage.where(link.user)[1], link.api) for link in crypto.used_by), [
            ("/usr/bin/tool", "RSA"), ("/usr/bin/tool", sig.PUBLIC_KEY_API), ("/usr/lib/libplugin.so", "RSA"),
            ("/usr/lib/libssl.so.3", sig.PUBLIC_KEY_API)])
        self.assertEqual(self.by["/opt/copy/libcrypto.so.3"].used_by, [])
        self.assertNotIn("/usr/lib/libcrypto.so", self.by)  # the symbolic link is not a file of its own

    def test_import_evidence(self):
        evidence = [(e.label, e.kind, e.confidence) for e in self.by["/usr/bin/tool"].findings["RSA"].evidence]
        self.assertIn(("imports RSA_*", "import", "high"), evidence)
        self.assertNotIn(sig.PASSWORD_API, self.by["/usr/bin/tool"].findings)  # an API family, not an algorithm

    def test_library_opened_by_name(self):
        self.assertEqual(self.uses("/usr/sbin/server"), {("libplugin.so", linkage.LOADS, ("libplugin.so",), True)})
        loads = {(linkage.where(load.program)[1], tuple(linkage.where(t)[1] for t in load.through), load.at_run_time)
                 for load in self.by["/usr/lib/libcrypto.so.3"].loaded_by}
        self.assertEqual(loads, {("/usr/bin/tool", ("/usr/lib/libssl.so.3",), False),
                                 ("/usr/sbin/server", ("/usr/lib/libplugin.so",), True)})

    def test_missing_library(self):
        self.assertEqual(self.uses("/usr/bin/orphan"), {("libmissing.so.1", "AES", ("AES_encrypt",), False)})

    def test_offers_and_own_code(self):
        self.assertEqual(self.by["/usr/lib/libcrypto.so.3"].linking.offers,
                         ["DES/3DES", "MD5", "RSA", sig.PUBLIC_KEY_API])
        self.assertTrue(self.by["/usr/bin/static"].linking.static)
        self.assertEqual(self.by["/usr/bin/ownssh"].uses, [])
        self.assertIn("RSA", self.by["/usr/bin/ownssh"].findings)

    def test_linking_again_gives_the_same_links(self):
        before = self.uses("/usr/bin/tool")
        linkage.link(self.results)
        self.assertEqual(self.uses("/usr/bin/tool"), before)
        self.assertEqual(len(self.by["/usr/lib/libcrypto.so.3"].used_by), 4)

    def test_json(self):
        data = report.to_json([self.results], "medium", policy.ACM_V2)
        files = {f["path"].split("/", 1)[1]: f for f in data["inputs"][0]["files"]}
        tool = files["usr/bin/tool"]
        self.assertEqual(tool["linking"]["needed"], ["libssl.so.3", "libc.so"])
        rsa = next(x for x in tool["findings"] if x["algorithm"] == "RSA")
        self.assertEqual(rsa["imported_from"], ["tar@0x0/usr/lib/libcrypto.so.3"])
        crypto = files["usr/lib/libcrypto.so.3"]
        rsa = next(x for x in crypto["findings"] if x["algorithm"] == "RSA")
        self.assertEqual(rsa["imported_by"], ["tar@0x0/usr/bin/tool", "tar@0x0/usr/lib/libplugin.so"])
        self.assertEqual({u["kind"] for u in crypto["linking"]["used_by"]}, {"algorithm", "api"})
        self.assertIn("usr/sbin/server", files)  # no cryptography of its own, but it opens a library that has some
        self.assertIsNone(files["usr/bin/ownssh"]["linking"]["soname"])

    def test_html(self):
        page = htmlreport.to_html(report.to_json([self.results], "medium"))
        self.assertIn("Who uses the cryptography", page)
        self.assertIn("Their own cryptography", page)
        self.assertIn("Not imported directly", page)
        self.assertIn("libmissing.so.1", page)
        self.assertIn("Statically linked.", page)
        self.assertIn("Imports from libcrypto.so.3: RSA, public-key API", page)
        section = page[page.index("Who uses the cryptography"):page.index("Their own cryptography")]
        self.assertIn("/<wbr>usr/<wbr>bin/<wbr>tool", section)
        self.assertNotIn("<script", page)

    def test_cbom_dependencies(self):
        bom = cbom.build_cbom([self.results], "medium")
        names = {comp["bom-ref"]: comp["name"] for comp in bom["components"]}
        depends = {names[d["ref"]].rsplit("/", 1)[-1]: {names[r].rsplit("/", 1)[-1] for r in d["dependsOn"]}
                   for d in bom["dependencies"] if names[d["ref"]].endswith(("/tool", "/server"))}
        self.assertTrue({"libcrypto.so.3", "libssl.so.3", "libc.so"} <= depends["tool"])
        self.assertIn("libplugin.so", depends["server"])
        refs = [d["ref"] for d in bom["dependencies"]]
        self.assertEqual(len(refs), len(set(refs)))
        self.assertTrue(all(r in names for d in bom["dependencies"] for r in d["dependsOn"]))
        rsa = next(comp for comp in bom["components"] if comp["name"] == "RSA" and comp["evidence"]["occurrences"][0]
                   ["location"].endswith("/usr/lib/libcrypto.so.3"))
        self.assertIn({"name": "pqscan:imported-by", "value": "tar@0x0/usr/bin/tool"}, rsa["properties"])

    def test_text_output(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            main([self.path, "--details"])
        text = out.getvalue()
        self.assertIn(">  WHO USES THE CRYPTOGRAPHY", text)
        self.assertRegex(text, r"RSA +libplugin\.so, tool")
        self.assertIn("libmissing.so.1 (not in the image)", text)
        self.assertIn(">  IMPORTS: libssl.so.3: TLS; libc.so: password hashing (crypt); libcrypto.so.3: RSA, public-key API",
                      text)
        self.assertIn("own code only: ownssh (RSA)", text)
        self.assertIn("static [static] (Ed25519)", text)


class TestFolderScan(unittest.TestCase):
    def test_files_of_a_folder_link_to_each_other(self):
        with tempfile.TemporaryDirectory() as folder:
            os.makedirs(os.path.join(folder, "usr", "lib"))
            os.makedirs(os.path.join(folder, "usr", "bin"))
            with open(os.path.join(folder, "usr", "lib", "libmbedcrypto.so.3.6.6"), "wb") as fh:
                fh.write(make_dynamic_elf(soname="libmbedcrypto.so.16", program=False,
                                          exports=("mbedtls_rsa_gen_key", "mbedtls_pk_sign")))
            with open(os.path.join(folder, "usr", "bin", "px5g"), "wb") as fh:
                fh.write(make_dynamic_elf(needed=("libmbedcrypto.so.16",), imports=("mbedtls_rsa_gen_key",)))
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                main([folder])
        text = out.getvalue()
        self.assertIn(">  WHO USES THE CRYPTOGRAPHY", text)
        self.assertRegex(text, r"libmbedcrypto\.so\.3\.6\.6\n +RSA +px5g")


@unittest.skipUnless(os.path.exists(SAMPLE), "OpenWrt sample not downloaded (see docs/tested-on.md)")
class TestRealFirmware(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = scan_path(SAMPLE)
        cls.by = {linkage.where(r)[1]: r for r in cls.results if r.inner}

    def users(self, library, api):
        return sorted(linkage.where(link.user)[1].rsplit("/", 1)[-1] for link in self.by[library].used_by
                      if link.api == api)

    def test_who_uses_mbed_tls(self):
        # OpenWrt 25.12.5 on the Archer C7: px5g makes the web interface's key and certificate, wpad runs WPA
        crypto = "/usr/lib/libmbedcrypto.so.3.6.6"
        self.assertEqual(self.by[crypto].linking.soname, "libmbedcrypto.so.16")
        self.assertEqual(self.users(crypto, "RSA"), ["px5g", "wpad"])
        self.assertEqual(self.users(crypto, "AES"), ["wpad"])
        self.assertEqual(self.users(crypto, "DH"), ["libmbedtls.so.3.6.6"])
        self.assertIn("apk", self.users(crypto, sig.PUBLIC_KEY_API))
        self.assertEqual(self.users("/usr/lib/libmbedtls.so.3.6.6", sig.TLS_API), ["libustream-ssl.so"])
        self.assertIn("DES/3DES", self.by[crypto].linking.offers)
        self.assertEqual(self.users(crypto, "DES/3DES"), [])

    def test_web_server_opens_tls_by_name(self):
        self.assertEqual(self.users("/lib/libustream-ssl.so", linkage.LOADS), ["libuclient.so", "uhttpd"])
        late = {linkage.where(load.program)[1] for load in self.by["/usr/lib/libmbedcrypto.so.3.6.6"].loaded_by
                if load.at_run_time}
        self.assertEqual(late, {"/usr/sbin/uhttpd", "/bin/uclient-fetch"})

    def test_own_cryptography(self):
        dropbear = self.by["/usr/sbin/dropbear"]
        self.assertEqual({link.api for link in dropbear.uses}, {sig.PASSWORD_API})
        self.assertIn("X25519", dropbear.findings)
        self.assertEqual(self.by["/usr/bin/usign"].uses, [])
        self.assertIn("busybox", self.users("/lib/libc.so", sig.PASSWORD_API))


@unittest.skipUnless(ELFFile and os.path.exists(SAMPLE), "pyelftools (a reference, not a dependency) or sample missing")
class TestAgainstPyelftools(unittest.TestCase):
    def test_every_program_and_library_of_the_image(self):
        from pqscan.unpack import Budget, find_regions
        with open(SAMPLE, "rb") as fh:
            data = fh.read()
        checked = 0
        for region in find_regions(data, Budget(1 << 31))[0]:
            for member in region.members:
                if member.data[:4] != b"\x7fELF":
                    continue
                elf = ELFFile(io.BytesIO(member.data))
                segment = next((s for s in elf.iter_segments() if s.header.p_type == "PT_DYNAMIC"), None)
                mine = elfdyn.parse(member.data)
                if segment is None or elf.header.e_type not in ("ET_EXEC", "ET_DYN"):
                    self.assertTrue(mine is None or mine.static, member.name)
                    continue
                symbols = [s for s in segment.iter_symbols() if s.name
                           and s["st_info"]["bind"] in ("STB_GLOBAL", "STB_WEAK", "STB_LOOS")]
                expected = ([t.needed for t in segment.iter_tags() if t.entry.d_tag == "DT_NEEDED"],
                            {s.name for s in symbols if s["st_shndx"] == "SHN_UNDEF"},
                            {s.name for s in symbols if s["st_shndx"] != "SHN_UNDEF"
                             and s["st_info"]["type"] not in ("STT_SECTION", "STT_FILE")})
                self.assertEqual((list(mine.needed), set(mine.imports), set(mine.exports)), expected, member.name)
                checked += 1
        self.assertGreater(checked, 90)


if __name__ == "__main__":
    unittest.main()
