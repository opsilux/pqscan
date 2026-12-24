"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) output."""

import os
import uuid
from datetime import datetime, timezone

from . import __version__, keys


def _crypto_component(ref, finding, path, links=()):
    alg = finding.algorithm
    if alg.asset_type == "algorithm":
        props = {"primitive": alg.primitive}
        if alg.nist_level is not None:
            props["nistQuantumSecurityLevel"] = alg.nist_level
        crypto = {"assetType": "algorithm", "algorithmProperties": props}
    elif alg.asset_type == "certificate":
        crypto = {"assetType": "certificate"}
    else:
        kind = {"Embedded private key": "private-key", "Embedded public key": "public-key"}.get(alg.name, "other")
        crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": {"type": kind}}

    occurrences = [
        {"location": path, "offset": off, "additionalContext": f"{e.kind}: {e.label}"}
        for e in finding.evidence for off in e.offsets
    ]
    return {
        "type": "cryptographic-asset",
        "bom-ref": ref,
        "name": alg.name,
        "cryptoProperties": crypto,
        "evidence": {"occurrences": occurrences},
        "properties": [
            {"name": "pqscan:risk", "value": alg.risk},
            {"name": "pqscan:confidence", "value": finding.confidence},
            *([{"name": "pqscan:recommendation", "value": alg.note}] if alg.note else []),
            *[{"name": "pqscan:context", "value": context} for context in finding.contexts],
            *[{"name": name, "value": value} for name, value in links],
        ],
    }


def _where(result):
    return result.inner or result.path


def _links(r, algorithm):
    """Which libraries a file imports `algorithm` from, and which files import it from this one."""
    found = [("pqscan:imported-from", _where(link.library) if link.library is not None else link.name)
             for link in r.uses if link.api == algorithm]
    found += [("pqscan:imported-by", _where(link.user)) for link in r.used_by if link.api == algorithm]
    return list(dict.fromkeys(found))


_MATERIAL = {keys.PUBLIC: "public-key", keys.PRIVATE: "private-key", keys.TEST_KEY: "private-key",
             keys.PARAMETERS: "other"}


def _key_component(ref, key, count, offset, path):
    """A key or certificate whose size was read: 'RSA-2048 certificate', 'ECC P-256 public key'."""
    if key.kind == keys.CERTIFICATE:
        crypto = {"assetType": "certificate", "certificateProperties": {"certificateFormat": "X.509"}}
    else:
        material = {"type": _MATERIAL[key.kind]}
        if key.size:
            material["size"] = key.size
        crypto = {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": material}
    props = [{"name": "pqscan:key-algorithm", "value": key.algorithm}, {"name": "pqscan:count", "value": str(count)}]
    if key.size:
        props.append({"name": "pqscan:key-size", "value": str(key.size)})
    if key.detail:
        props.append({"name": "pqscan:key-parameters", "value": key.detail})
    component = {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{key.label} {key.kind}",
                 "cryptoProperties": crypto, "evidence": {"occurrences": [{"location": path, "offset": offset}]},
                 "properties": props}
    if key.kind == keys.TEST_KEY:
        # a tool counting private keys must be able to tell these from the device's own
        props.append({"name": "pqscan:published-test-key", "value": "true"})
        component["description"] = ("A private key the library publishes in its own source for its self-tests: "
                                    "every copy of the library carries it, so it is not a key of the device.")
    return component


def _file_component(ref, r):
    props = [{"name": "pqscan:file-type", "value": r.file_type}]
    if r.label:
        props.append({"name": "pqscan:recognised-as", "value": r.label})
    if r.firmware:
        props.append({"name": "pqscan:firmware", "value": r.firmware})
    return {"type": "file", "bom-ref": ref, "name": r.path,
            "hashes": [{"alg": "SHA-256", "content": r.sha256}], "properties": props}


def build_cbom(scans, min_confidence="low"):
    """`scans`: one list per input file, as returned by scanner.scan_path (input first, then members).

    Every input becomes a file component; unpacked members only when crypto or a library was found
    in them, or when they import cryptography from another file or provide it, so a 1,000-file firmware
    yields a CBOM of the files that matter. A file that imports cryptography depends on the library file.
    """
    components, dependencies = [], []
    file_refs = {}  # id(FileResult) -> bom-ref of its file component
    for results in scans:
        top = results[0]
        if top.error or not top.sha256:
            continue
        for r in results:
            if r is top or r.filtered(min_confidence) or r.libraries or r.uses or r.used_by:
                file_refs[id(r)] = f"file-{len(file_refs)}"
    for results in scans:
        top = results[0]
        if id(top) not in file_refs:
            continue
        top_ref = file_refs[id(top)]
        components.append(_file_component(top_ref, top))
        top_depends = []
        for r in results:
            file_ref = file_refs.get(id(r))
            if file_ref is None:
                continue
            findings = r.filtered(min_confidence)
            if r is top:
                refs = top_depends
            else:
                refs = []
                components.append(_file_component(file_ref, r))
                top_depends.append(file_ref)
                dependencies.append({"ref": file_ref, "dependsOn": refs})
            for k, finding in enumerate(findings):
                ref = f"{file_ref}-crypto-{k}"
                components.append(_crypto_component(ref, finding, r.path, _links(r, finding.algorithm.name)))
                refs.append(ref)
            for k, (key, (count, offset)) in enumerate(sorted(r.keys.items(), key=lambda kv: (-kv[1][0], kv[0].label))):
                ref = f"{file_ref}-key-{k}"
                components.append(_key_component(ref, key, count, offset, r.path))
                refs.append(ref)
            for k, (lib, version) in enumerate(r.libraries.items()):
                ref = f"{file_ref}-lib-{k}"
                components.append({"type": "library", "bom-ref": ref, "name": lib, "description": version})
                refs.append(ref)
            for link in r.uses:
                library = file_refs.get(id(link.library)) if link.library is not None else None
                if library and library not in refs:
                    refs.append(library)
        dependencies.append({"ref": top_ref, "dependsOn": top_depends})

    metadata = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
    }
    tops = [results[0] for results in scans if id(results[0]) in file_refs]
    if len(tops) == 1:  # what this CBOM describes: the one input, by name and hash
        top = tops[0]
        metadata["component"] = {"type": "firmware" if top.firmware else "file",
                                 "name": os.path.basename(top.path) or top.path,
                                 "hashes": [{"alg": "SHA-256", "content": top.sha256}]}
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": metadata,
        "components": components,
        "dependencies": dependencies,
    }
