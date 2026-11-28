# EU compliance lens

`--policy acm` adds a section that groups the algorithms found by the ECCG **Agreed Cryptographic Mechanisms** v2.0 (April 2025): the catalogue European cybersecurity certification (EUCC) accepts, and the reference for the Cyber Resilience Act's "state of the art" cryptography. Radio equipment already has to document "best practice cryptography" under EN 18031 (the RED delegated act, since August 2025).

| Group | Examples |
|---|---|
| not agreed | MD5, SHA-1 (only HMAC-SHA-1 is legacy), single DES, Blowfish, RC4, ChaCha20, X25519, Ed25519, secp256k1, NTRU Prime |
| legacy, expired | a legacy mechanism past its acceptance date |
| depends on key size | RSA (recommended from 3000 bits; RSA-2048 was legacy until the end of 2025), finite-field DH (from 3072-bit groups) |
| legacy | Triple-DES, until the end of 2027 |
| recommended | AES, SHA-2, SHA-3, ECDSA/ECDH on NIST and Brainpool curves, ML-KEM and ML-DSA (in a hybrid), SLH-DSA, LMS/XMSS |

On the OpenWrt 25.12.5 image for the TP-Link Archer C7, SSH (X25519, Ed25519, ChaCha20), package signing (Ed25519), MD5 and SHA-1 all fall into "not agreed".

Keys and certificates are judged by their size, so they get a definite answer: RSA from 3000 bits is recommended, RSA-2048 is legacy and expired since the end of 2025, RSA under 1900 bits is not agreed; DH groups the same way from 3072 and 2048 bits; curves without a name of their own are recommended only on Brainpool and FRP256v1. RSA or DH found in a library's code keeps "depends on key size": code has no single size. On the same image, 24 of the 121 root certificates are RSA-2048: "legacy, expired".

## Risk categories

- **!! quantum-vulnerable**: RSA, ECDSA, ECDH, DH, DSA, Ed25519/X25519, all elliptic curves. Broken by Shor's algorithm.
- **! classically-weak**: MD5, SHA-1, DES/3DES, RC4, Blowfish. Weak already today.
- **~ review**: AES with unknown key size, AES-128. Grover's algorithm halves their security.
- **ok quantum-resistant**: AES-256, SHA-256/512, SHA-3, ChaCha20 and post-quantum algorithms.

**Context.** When a binary also carries a crypt() password-hashing prefix as a C string (`$1$`, `$2b$`, `$5$`, `$6$`), the finding says what the algorithm is used for. Blowfish in musl libc is bcrypt password hashing, so its 64-bit block does not matter; MD5 there is MD5-crypt. The context appears in the text report, JSON, HTML and CBOM (`pqscan:context`). In machine code the same bytes are not a string and are ignored.

[← Back to the README](../README.md)
