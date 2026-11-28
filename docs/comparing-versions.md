# Comparing two versions

`pqscan diff OLD NEW` shows how the cryptography changed between two releases of the same firmware image, program or folder:

```
python -m pqscan diff old-firmware.bin new-firmware.bin
python -m pqscan diff old-folder new-folder --json diff.json   # also save the comparison as JSON
python -m pqscan diff OLD NEW --pdf diff.pdf --html diff.html  # the comparison as a report, set like the scan report
python -m pqscan diff OLD NEW --fail-on-new-vulnerable         # exit code 2 if NEW adds a quantum-vulnerable algorithm (for CI)
python -m pqscan diff old.json new.json                        # compare results saved with --json, without scanning again
```

Saved results compare in a fraction of a second. With `--all-files` the answer is exactly that of a new scan. Without it, only the items with cryptography were saved, so a file that gained or lost all its cryptography shows as new or gone instead of changed, and the comparison says so. Results saved at one `--min-confidence` cannot be compared at a lower one.

The comparison report opens with the verdict as one sentence, then the figures behind it. Its parts: algorithms before and after, who imports them, files whose cryptography changed, libraries, the versions compared, and how to read it. It is self-contained and escaped like the scan report, and `--pdf` prints it the same way.

Files are matched by their path inside the image. Container offsets, which move between releases, are ignored. Files renamed together with their version (`libmbedcrypto.so.2.28.9` → `libmbedcrypto.so.3.6.6`) and a kernel repacked into another container are matched too. For every file the report lists added and removed algorithms. For algorithms both versions use, it also lists added and removed protocol names, OIDs and keys, for example an SSH key exchange that was dropped. Constant tables are compared per algorithm only, because they shift with compiler settings. The report ends with a post-quantum readiness verdict: progress, regression, mixed or no change.

OpenWrt 23.05.5 → 25.12.5 on the TP-Link Archer C7 v2 (abridged):

```
  changed  /usr/sbin/dropbear
             + NTRU Prime (sntrup761)         quantum-resistant
             - SHA-1                          classically-weak
             - DH: diffie-hellman-group14-sha1
  renamed  /usr/lib/libmbedcrypto.so.2.28.9 -> /usr/lib/libmbedcrypto.so.3.6.6
             + AES-128                        review
             + AES-256                        quantum-resistant
             - Blowfish                       classically-weak
  new      /etc/apk/keys/openwrt-25.12.pem
             + ECC (generic)                  quantum-vulnerable
             + ECC P-256                      quantum-vulnerable
             + Embedded public key            info
  changed  lzma [Linux kernel 5.15.167 -> Linux kernel 6.12.94]
             + SHA-256                        quantum-resistant

POST-QUANTUM READINESS: progress; still quantum-vulnerable
   + post-quantum algorithms added: NTRU Prime (sntrup761)
   items using quantum-vulnerable crypto: 8 -> 9
```

The comparison also covers who uses the cryptography. For every algorithm it lists the files that import it in each version and what changed: a program stopped or started importing it, a file was removed or is new, or the library it comes from changed (libraries are compared without their version numbers). If no file imports a quantum-vulnerable algorithm any more, the readiness verdict counts it as progress, even when a library still carries the code. A first import of one counts as regression. The same OpenWrt releases:

```
WHO IMPORTS IT (files importing each algorithm: old -> new)
  !! QUANTUM-VULNERABLE
     ECC (generic)                    3 -> 2
                                              - /usr/lib/libmbedtls.so.3.6.6  (stopped importing it)
     RSA                              2 -> 2
  !  CLASSICALLY WEAK
   - RC4                              1 -> 0    no file imports it any more
                                              - /usr/sbin/wpad  (stopped importing it)
   - SHA-1                            2 -> 0    no file imports it any more; still in the code of 5 files
```

In the JSON these are `imports`, plus `vulnerable_no_longer_imported` and `vulnerable_newly_imported` under `readiness`.

[← Back to the README](../README.md)
