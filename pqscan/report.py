"""Scan results as plain JSON: one record per input with the files that carry cryptography.

CycloneDX (cbom.py) is the interchange format; this is the flat, script-friendly view that batch
studies and integrations read.
"""

from collections import Counter
from datetime import datetime, timezone

from . import __version__, policy
from . import signatures as sig


def _finding(f, min_confidence):
    floor = sig.CONFIDENCE_ORDER.index(min_confidence)
    alg = f.algorithm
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
    }


def _keys(found):
    """keys.Key -> [count, offset] as JSON, largest groups first."""
    return [{"kind": k.kind, "algorithm": k.algorithm, "size": k.size, "parameters": k.detail or None,
             "label": k.label, "count": n, "offset": offset}
            for k, (n, offset) in sorted(found.items(), key=lambda kv: (-kv[1][0], kv[0].label, kv[0].kind))]


def key_counts(scans):
    """Label ('RSA-2048') -> (a Key with that label, how many keys and certificates have it), over all inputs."""
    counts = {}
    for results in scans:
        for r in results:
            if r.duplicate_of:
                continue  # the same file content counted once
            for key, (n, _) in r.keys.items():
                entry = counts.setdefault(key.label, [key, 0])
                entry[1] += n
    return {label: (key, n) for label, (key, n) in counts.items()}


def _file(r, min_confidence):
    return {
        "path": r.inner or r.path,
        "recognised_as": r.label,
        "file_type": r.file_type,
        "size": r.size,
        "sha256": r.sha256,
        "duplicate_of": r.duplicate_of,
        "libraries": dict(r.libraries),
        "keys": _keys(r.keys),
        "findings": [_finding(f, min_confidence)
                     for f in sorted(r.filtered(min_confidence), key=lambda f: (sig.RISK_ORDER.index(f.algorithm.risk),
                                                                                f.algorithm.name))],
    }


def algorithm_counts(scans, min_confidence):
    """Algorithm name -> number of items using it (code signatures left out)."""
    return Counter(f.algorithm.name for results in scans for r in results
                   for f in r.filtered(min_confidence, signing=False))


def to_json(scans, min_confidence="medium", rulebook=None):
    """`scans`: one list per input, as scanner.scan_path returns it; `rulebook`: a policy.Policy or None."""
    inputs = []
    for results in scans:
        top = results[0]
        with_crypto = [r for r in results if r.filtered(min_confidence) or r.libraries]
        inputs.append({
            "path": top.path,
            "error": top.error,
            "firmware": top.firmware,
            "file_type": top.file_type,
            "size": top.size,
            "sha256": top.sha256,
            "items": len(results),
            "items_with_crypto": len(with_crypto),
            "unpacked": top.unpacked,
            "notes": [n for r in results for n in r.notes],
            "files": [_file(r, min_confidence) for r in with_crypto],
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
