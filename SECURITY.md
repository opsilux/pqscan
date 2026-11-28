# Security policy

pqscan reads untrusted firmware, so a file that makes it crash, hang, use unbounded memory or write outside its output files is a security bug.

## Reporting a vulnerability in pqscan

Please report it privately through GitHub: **Security → Report a vulnerability** on this repository. Include the pqscan version, the command, and a way to reproduce it (a small crafted file is ideal). You will get an answer within a week.

## Findings in other vendors' firmware

pqscan reports what it finds in a firmware image; it does not verify that a finding is exploitable. If pqscan shows something in a vendor's firmware that looks like a vulnerability (for example a private key shipped in every download), report it to that vendor through their own security contact, not here.

## Supported versions

Only the latest release receives fixes.
