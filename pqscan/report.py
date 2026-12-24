"""Scan results as plain JSON: one record per input with the files that carry cryptography.

CycloneDX (cbom.py) is the interchange format; this is the flat, script-friendly view that batch
studies and integrations read.
"""

from collections import Counter
from datetime import datetime, timezone

from . import __version__, keys, linkage, policy, support
from . import signatures as sig


def path_of(result):
    """Where a file is, as every record names it: its place inside the input, or the input itself."""
    return result.inner or result.path


def _imported_from(link):
    return path_of(link.library) if link.library is not None else link.name


def _finding(f, min_confidence, r=None):
    floor = sig.CONFIDENCE_ORDER.index(min_confidence)
    alg = f.algorithm
    uses, users = (r.uses, r.used_by) if r is not None else ((), ())
    return {
        "algorithm": alg.name,
        "risk": alg.risk,
        "confidence": f.confidence,
        "primitive": alg.primitive,
        "nist_quantum_security_level": alg.nist_level,
        "code_signature": alg.signing,
        "recommendation": alg.note or None,
        "context": "; ".join(f.contexts) or None,
        "evidence": [{"label": e.label, "kind": e.kind, "confidence": e.confidence, "offsets": e.offsets,
                      "count": e.count}
                     for e in f.evidence if sig.CONFIDENCE_ORDER.index(e.confidence) >= floor],
        "imported_from": sorted({_imported_from(link) for link in uses if link.api == alg.name}),
        "imported_by": sorted({path_of(link.user) for link in users if link.api == alg.name}),
    }


def _kind(api):
    return "algorithm" if api in sig.ALGORITHMS else "loads" if api == linkage.LOADS else "api"


def _linking(r):
    """What an ELF file imports and who imports from it, or None for other files."""
    if r.linking is None:
        return None
    return {
        "program": r.linking.program,
        "static": r.linking.static,
        "soname": r.linking.soname or None,
        "needed": list(r.linking.needed),
        "offers": r.linking.offers,
        "uses": [{"library": path_of(link.library) if link.library is not None else None, "name": link.name,
                  "api": link.api, "kind": _kind(link.api), "functions": list(link.functions)} for link in r.uses],
        "used_by": [{"file": path_of(link.user), "api": link.api, "kind": _kind(link.api),
                     "functions": list(link.functions)} for link in r.used_by],
        "loaded_by": [{"program": path_of(load.program), "through": [path_of(t) for t in load.through],
                       "at_run_time": load.at_run_time} for load in r.loaded_by],
    }


def _keys(found):
    """keys.Key -> [count, offset] as JSON, largest groups first."""
    return [{"kind": k.kind, "algorithm": k.algorithm, "size": k.size, "parameters": k.detail or None,
             "label": k.label, "count": n, "offset": offset}
            for k, (n, offset) in sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0].label, kv[0].kind))]


def key_counts(scans):
    """Label ('RSA-2048') -> (a Key with that label, how many keys and certificates have it), over all inputs.

    Published test keys are left out: every copy of the library carries them, and they say nothing about the
    sizes of the device's own keys."""
    counts = {}
    for results in scans:
        for r in results:
            if r.duplicate_of:
                continue  # the same file content counted once
            for key, (n, _) in r.keys.items():
                if key.kind == keys.TEST_KEY:
                    continue
                entry = counts.setdefault(key.label, [key, 0])
                entry[1] += n
    return {label: (key, n) for label, (key, n) in counts.items()}


def _file(r, min_confidence):
    return {
        "path": path_of(r),
        "recognised_as": r.label,
        "file_type": r.file_type,
        "size": r.size,
        "sha256": r.sha256,
        "duplicate_of": r.duplicate_of,
        "libraries": dict(r.libraries),
        "library_support": {name: support.as_dict(found) for name, found in support.for_libraries(r.libraries).items()},
        "keys": _keys(r.keys),
        "linking": _linking(r),
        "findings": [_finding(f, min_confidence, r)
                     for f in sorted(r.filtered(min_confidence), key=lambda f: (sig.RISK_ORDER.index(f.algorithm.risk),
                                                                                f.algorithm.name))],
    }


def library_support(results, today=None):
    """[(Support, number of files)] for every library branch with a known end of support, ended ones first,
    then the longest out of support."""
    counts = Counter(found for r in results for found in support.for_libraries(r.libraries, today).values())
    return sorted(counts.items(), key=lambda kv: (not kv[0].ended, kv[0].end is None, str(kv[0].end), kv[0].text))


def algorithm_counts(scans, min_confidence):
    """Algorithm name -> number of items using it (code signatures left out)."""
    return Counter(f.algorithm.name for results in scans for r in results
                   for f in r.filtered(min_confidence, signing=False))


def to_json(scans, min_confidence="medium", rulebook=None, all_files=False):
    """`scans`: one list per input, as scanner.scan_path returns it; `rulebook`: a policy.Policy or None.
    `files` lists the items with cryptography, or with `all_files` every item (for tools that show the
    whole tree, and for an exact `pqscan diff` of saved results)."""
    inputs = []
    for results in scans:
        top = results[0]
        with_crypto = [r for r in results if r.filtered(min_confidence) or r.libraries or r.uses or r.used_by]
        inputs.append({
            "path": top.path,
            "error": top.error,
            "firmware": top.firmware,
            "file_type": top.file_type,
            "size": top.size,
            "sha256": top.sha256,
            "items": len(results),
            "items_with_crypto": len(with_crypto),
            "all_files": all_files,
            "unpacked": top.unpacked,
            "notes": [n for r in results for n in r.notes],
            "files": [_file(r, min_confidence) for r in (results if all_files else with_crypto)],
        })
    counts = algorithm_counts(scans, min_confidence)
    sized = key_counts(scans)
    everything = [r for results in scans for r in results]
    summary = {
        "inputs": len(scans),
        "items": len(everything),
        "items_using_quantum_vulnerable_crypto": sum(
            1 for r in everything if r.worst_risk(min_confidence) == sig.QUANTUM_VULNERABLE),
        "algorithms": dict(counts.most_common()),
        "keys": {label: n for label, (_, n) in sorted(sized.items(), key=lambda kv: (-kv[1][1], kv[0]))},
        "library_support": [dict(support.as_dict(found), library=found.library, files=n)
                            for found, n in library_support(everything)],
    }
    if rulebook:
        summary["policy"] = {
            "name": rulebook.title,
            "groups": [{"status": status, "algorithms": [{"algorithm": name, "items": n, "note": note}
                                                         for name, n, note in entries]}
                       for status, entries in policy.summarise(rulebook, counts)],
            "keys": [{"status": status, "keys": [{"key": label, "count": n, "note": note}
                                                 for label, n, note in entries]}
                     for status, entries in policy.summarise_keys(rulebook, sized)],
        }
    return {
        "tool": {"name": "pqscan", "version": __version__},
        "generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "min_confidence": min_confidence,
        "inputs": inputs,
        "summary": summary,
    }
