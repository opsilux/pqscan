"""Who uses the cryptography: which programs and libraries import cryptographic functions, and from which file.

The scanner reads each ELF file's dynamic section (elfdyn.py). An imported function is named by what it is for
(signatures.API_PREFIXES), and the files of one filesystem are linked the way the loader links them: the
libraries a file needs are looked up by SONAME or file name, breadth-first, and each imported function is
credited to the first of them that exports it.

An import shows that a program means to call a function, not that the call ever runs. Not seen: static linking
(the code is then part of the program, so its findings are its own), plug-ins found by listing a directory,
interpreted code (Lua, shell, ucode) and the kernel's own crypto API.
"""

import posixpath
import re
from collections import deque
from dataclasses import dataclass
from functools import lru_cache

from . import elfdyn
from . import signatures as sig

LOADS = "loaded at run time"  # the api of a link made by dlopen(): the program names the library file
MAX_LIBRARIES = 512           # libraries followed from one file
_DLOPEN = frozenset(("dlopen", "dlmopen"))
_STANDARD = ("/lib", "/usr/lib", "/lib64", "/usr/lib64", "/usr/local/lib")
_LENGTHS = sorted({len(p) for p in sig.API_PREFIXES}, reverse=True)
_STARTS = frozenset(p[:2] for p in sig.API_PREFIXES)
_ANY_WORD = re.compile("|".join(sorted(sig.API_WORDS, key=len, reverse=True)))
_EXCEPTIONS = re.compile("|".join(sig.API_WORD_EXCEPTIONS), re.IGNORECASE)
# The words of an identifier: ac_gen_rsa_private_key, AES256_Environ, RsaPrivateKey, SHA256Update, md5sum
_WORD = re.compile(r"[A-Z]{2,}[0-9]*(?=[A-Z][a-z])|[A-Z]?[a-z]+[0-9]*|[A-Z]+[0-9]*|[0-9]+")


def _parts(name):
    """The identifiers of a symbol's own name; for C++, its class and function (_ZNK13RsaPrivateKey10signHashedE...)."""
    if not name.startswith("_Z"):
        return [name]
    nested = name.startswith("_ZN")
    i = 3 if nested else 2
    while nested and i < len(name) and name[i] in "KVr":
        i += 1
    if nested and name.startswith("St", i):
        i += 2
    parts = []
    while i < len(name) and name[i].isdigit() and len(parts) < 8:
        j = i
        while j < len(name) and name[j].isdigit():
            j += 1
        size = int(name[i:j])
        parts.append(name[j:j + size])
        i = j + size
        if not nested:
            break
    return parts


def _named_after(name):
    """(algorithm, the word) when one of the words of a function name is an algorithm's name."""
    for part in _parts(name):
        for word in _WORD.findall(_EXCEPTIONS.sub("_", part)):
            word = word.lower()
            api = sig.API_WORDS.get(word) or sig.API_WORDS.get(word.rstrip("0123456789"))
            if api:
                return api, word
    return None


@lru_cache(maxsize=1 << 16)
def classify(name):
    """(algorithm or API family, the pattern it matched as shown in evidence, confidence) for a function, or None."""
    if name in sig.API_NAMES:
        return sig.API_NAMES[name], name, "high"
    if name[:2] in _STARTS:
        for n in _LENGTHS:
            api = sig.API_PREFIXES.get(name[:n]) if n <= len(name) else None
            if api:
                return api, name[:n] + "*", "high"
    if _ANY_WORD.search(name.lower()):
        found = _named_after(name)
        if found:
            return found[0], f"*{found[1]}*", "medium"
    return None


@dataclass(frozen=True)
class Linking:
    """What one ELF file asks of other files and offers them, reduced to the cryptography."""
    program: bool         # an executable, not a library or plug-in
    soname: str
    needed: tuple
    calls: dict           # imported cryptographic function -> algorithm or API family
    provides: frozenset   # exported cryptographic functions
    loads: tuple          # library file names it carries as strings, when it imports dlopen()
    static: bool = False  # statically linked: whatever cryptography it has is its own code

    @property
    def offers(self):
        """The algorithms and API families whose functions the file exports."""
        return sorted({classify(name)[0] for name in self.provides})


@dataclass(eq=False)
class Link:
    user: object        # the FileResult that imports
    library: object     # the FileResult that provides, or None when no file of the scan does
    name: str           # the library as the user names it (DT_NEEDED or the dlopen string); "" when unknown
    api: str            # an algorithm, an API family, or LOADS
    functions: tuple    # the imported functions; for LOADS, the file name the user carries


@dataclass(eq=False)
class Load:
    program: object     # a FileResult whose process ends up with the library
    through: tuple = () # the libraries in between, nearest to the program first
    at_run_time: bool = False  # one step of the way is dlopen()


def describe(data):
    """(Linking, import evidence) of an ELF program or library; (None, []) for other files.

    The evidence is (algorithm, label, confidence, offsets of the names, count): an imported function that
    belongs to one algorithm is evidence of that algorithm in the file, whatever its strings and tables show.
    """
    dynamic = elfdyn.parse(data)
    if dynamic is None:
        return None, []
    calls, groups = {}, {}
    for name, offset in dynamic.imports.items():
        match = classify(name)
        if match:
            calls[name] = match[0]
            if match[0] in sig.ALGORITHMS:
                groups.setdefault(match, []).append(offset)
    evidence = [(api, f"imports {pattern}", confidence, sorted(offsets)[:3], len(offsets))
                for (api, pattern, confidence), offsets in sorted(groups.items())]
    provides = frozenset(name for name in dynamic.exports if classify(name))
    loads = elfdyn.library_names(data) if _DLOPEN & dynamic.imports.keys() else ()
    return Linking(dynamic.program, dynamic.soname, dynamic.needed, calls, provides, loads, dynamic.static), evidence


# ---------------------------------------------------------------- linking the files of a scan

def where(result):
    """(root filesystem, path inside it): files only link to files of the same root."""
    if not result.inner:
        return "", result.path.replace("\\", "/")  # files given directly, or found in a folder, link to each other
    head, _, tail = result.path.rpartition("!")
    fs, _, rest = tail.partition("/")
    return f"{head}!{fs}", posixpath.normpath("/" + rest) if rest else ""


def _rank(path):
    """Libraries in the loader's standard directories first, then the shallowest path."""
    folder = posixpath.dirname(path)
    return (not any(folder == d or folder.endswith(d) for d in _STANDARD), path.count("/"), path)


def _index(results):
    """(root, SONAME or file name) -> files that answer to it, best first; duplicates mapped to the file scanned."""
    first, found = {}, {}
    for r in results:
        if r.sha256:
            first.setdefault(r.sha256, r)
    for r in results:
        if r.linking is None:
            continue
        root, path = where(r)
        target = first.get(r.sha256, r)
        for name in {r.linking.soname, posixpath.basename(path)} - {""}:
            found.setdefault((root, name), []).append((_rank(path), target))
    return {key: [t for _, t in sorted(entries, key=lambda e: e[0])] for key, entries in found.items()}


def _find(index, root, name, user):
    return next((lib for lib in index.get((root, name), ()) if lib is not user), None)


def _load_order(index, root, user):
    """The libraries the loader would bring in for `user`, breadth-first, and the names it would not find."""
    order, missing, seen, queue = [], [], set(), deque(user.linking.needed)
    added = {id(user)}
    while queue and len(seen) < MAX_LIBRARIES:
        name = queue.popleft()
        if name in seen:
            continue
        seen.add(name)
        lib = _find(index, root, name, user)
        if lib is None:
            missing.append(name)
        elif id(lib) not in added:
            added.add(id(lib))
            order.append((lib, name))
            queue.extend(lib.linking.needed)
    return order, missing


def _has_crypto(result):
    return bool(result.linking.calls or result.linking.provides
                or any(f.algorithm.risk != sig.INFO for f in result.findings.values()))


def link(results):
    """Fill in `uses`, `used_by` and `loaded_by` of the scanned files from their imports. Safe to call again."""
    for r in results:
        r.uses, r.used_by, r.loaded_by = [], [], []
    index = _index(results)
    users = [r for r in results if r.linking is not None and not r.duplicate_of]
    runtime = {}  # id(user) -> libraries it names and may load with dlopen()

    def add(link_):
        link_.user.uses.append(link_)
        if link_.library is not None:
            link_.library.used_by.append(link_)

    for user in users:
        root, _ = where(user)
        order, missing = _load_order(index, root, user)
        groups = {}
        for function, api in sorted(user.linking.calls.items()):
            position = next((i for i, (lib, _) in enumerate(order) if function in lib.linking.provides), len(order))
            groups.setdefault((position, api), []).append(function)
        for (position, api), functions in sorted(groups.items()):  # in the loader's order, missing ones last
            lib, name = order[position] if position < len(order) else (None, ", ".join(missing))
            add(Link(user, lib, name, api, tuple(functions)))
        named = ((_find(index, root, name, user), name) for name in user.linking.loads
                 if name not in user.linking.needed)
        runtime[id(user)] = [(lib, name) for lib, name in named if lib is not None]
        for lib, name in runtime[id(user)]:
            if _has_crypto(lib):
                add(Link(user, lib, name, LOADS, (name,)))

    for program in (u for u in users if u.linking.program):
        root, _ = where(program)
        reached, queue = {id(program)}, deque([(program, (), False)])
        while queue and len(reached) <= MAX_LIBRARIES:
            current, through, late = queue.popleft()
            steps = [(_find(index, root, name, current), False) for name in current.linking.needed]
            steps += [(lib, True) for lib, _ in runtime.get(id(current), ())]
            for lib, by_name in steps:
                if lib is None or id(lib) in reached:
                    continue
                reached.add(id(lib))
                lib.loaded_by.append(Load(program, through, late or by_name))
                queue.append((lib, through + (lib,), late or by_name))
