"""Until when the publisher fixed (or will fix) a branch of a cryptographic library.

A firmware image names its libraries by a version banner ("OpenSSL 1.0.1c 10 May 2012") or only by a
file name ("libcrypto.so.1.0.0"). Both are matched against the release branches below. The dates are the
publishers' own, checked on 2026-11-10:

  OpenSSL   0.9.8 to 1.1.0: "out of support since ..." on openssl-library.org/news/vulnerabilities-<branch>/
            (the last day of support is the day before); branches supported now, with their end dates:
            openssl-library.org/policies/releasestrat/; 1.1.1 and 3.0 to 3.6: the end dates the project
            announced for each release (non-LTS: two years, 3.6: thirteen months; LTS: five years), as
            collected on endoflife.date/openssl and consistent with the policy page.
  mbed TLS  BRANCHES.md in the source tree: 2.16 "maintained until at least the end of 2021" (as of v3.0.0),
            2.28 "maintained until the end of 2024" (as of v2.28.9; one more release, 2.28.10, followed),
            3.6 "maintained until March 2027", 4.1 "maintained until March 2029" (current file).

A library without an entry gets no verdict: nothing is guessed.
"""

import re
from collections import namedtuple
from datetime import date

Support = namedtuple("Support", "library version branch released end ended exact text")
#   version   as the image states it, e.g. "1.0.1c", or None when only a file name was found
#   branch    the release branch, e.g. "1.0.1"; for a file name the range it can belong to, e.g. "1.0.0 to 1.0.2"
#   released  when this version was released (date or year), when the banner or version says so
#   end       last day of support for the branch (for a range: of its last branch)
#   ended     True when `end` is before the day of the scan
#   exact     False when the branch is only known as a range

OPENSSL = {
    "0.9.8": date(2015, 12, 31), "1.0.0": date(2015, 12, 31), "1.0.1": date(2016, 12, 31),
    "1.0.2": date(2019, 12, 31), "1.1.0": date(2019, 9, 11), "1.1.1": date(2023, 9, 11),
    "3.0": date(2026, 9, 7), "3.1": date(2025, 3, 14), "3.2": date(2025, 11, 23), "3.3": date(2026, 4, 9),
    "3.4": date(2026, 10, 22), "3.5": date(2030, 4, 8), "3.6": date(2026, 11, 1),
    "4.0": date(2027, 5, 14), "4.1": date(2027, 11, 23),
}
# Shared-object names say less than a banner: one name served several branches.
OPENSSL_FILES = {"0.9.8": ("0.9.8", "0.9.8"), "1.0.0": ("1.0.0 to 1.0.2", "1.0.2"), "1.1": ("1.1.0 to 1.1.1", "1.1.1")}
MBEDTLS = {"2.16": date(2021, 12, 31), "2.28": date(2024, 12, 31), "3.6": date(2027, 3, 31), "4.1": date(2029, 3, 31)}

_OPENSSL_BANNER = re.compile(r"OpenSSL (\d+)\.(\d+)\.(\d+)([a-z]*)(?:-\w+)? +(\d{1,2}) ([A-Z][a-z]{2}) (\d{4})")
_OPENSSL_FILE = re.compile(r"(?i)libcrypto[-\w]*\.so\.(\d+(?:\.\d+)*)")
_MBEDTLS_BANNER = re.compile(r"(?i)mbed TLS (\d+)\.(\d+)\.(\d+)")
_DROPBEAR = re.compile(r"dropbear_(\d{4})\.(\d+)")
_MONTHS = {name: n for n, name in enumerate("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), 1)}


def _verdict(library, version, branch, released, end, today, exact=True):
    ended = end is not None and end < today
    name = f"{library} {branch}"
    if end is None:
        text = f"{library} {version}: released in {released}" if released else None
    elif ended:
        text = f"{name}: support ended {end.isoformat()}" + ("" if exact else " at the latest")
    else:
        text = f"{name}: supported until {end.isoformat()}"
    return Support(library, version, branch, released, end, ended, exact, text)


def support(library, description, today=None):
    """What is known about the support of `library` as an image describes it (FileResult.libraries), or None."""
    today = today or date.today()
    description = description or ""
    if library == "OpenSSL":
        m = _OPENSSL_BANNER.search(description)
        if m:
            major, minor, patch = int(m.group(1)), int(m.group(2)), int(m.group(3))
            branch = f"{major}.{minor}.{patch}" if major < 3 else f"{major}.{minor}"
            try:
                released = date(int(m.group(7)), _MONTHS[m.group(6)], int(m.group(5)))
            except (KeyError, ValueError):
                released = None
            if branch not in OPENSSL:
                return None
            version = f"{major}.{minor}.{patch}{m.group(4)}"
            return _verdict(library, version, branch, released, OPENSSL[branch], today)
        m = _OPENSSL_FILE.search(description)
        if m and m.group(1) in OPENSSL_FILES:
            label, last = OPENSSL_FILES[m.group(1)]
            return _verdict(library, None, label, None, OPENSSL[last], today, exact=" to " not in label)
    elif library == "mbed TLS":
        m = _MBEDTLS_BANNER.search(description)
        if m:
            branch = f"{m.group(1)}.{m.group(2)}"
            if branch in MBEDTLS:
                return _verdict(library, ".".join(m.groups()), branch, None, MBEDTLS[branch], today)
    elif library == "Dropbear SSH":
        m = _DROPBEAR.search(description)
        if m and 2003 <= int(m.group(1)) <= today.year:
            # Dropbear numbers its releases by year; it has no supported branches, only the newest release.
            return _verdict("Dropbear", f"{m.group(1)}.{m.group(2)}", m.group(1), int(m.group(1)), None, today)
    return None


def as_dict(found):
    return {"version": found.version, "branch": found.branch, "branch_exact": found.exact,
            "released": found.released.isoformat() if isinstance(found.released, date) else found.released,
            "end_of_support": found.end.isoformat() if found.end else None,
            "out_of_support": found.ended, "summary": found.text}


def for_libraries(libraries, today=None):
    """{library: Support} for the entries of a FileResult.libraries dict that have a verdict."""
    out = {}
    for library, description in libraries.items():
        found = support(library, description, today)
        if found:
            out[library] = found
    return out
