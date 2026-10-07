"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) output."""

import uuid
from datetime import datetime, timezone

from . import __version__, keys


def _crypto_component(ref, finding, path):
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
        ],
    }


_MATERIAL = {keys.PUBLIC: "public-key", keys.PRIVATE: "private-key", keys.PARAMETERS: "other"}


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
    return {"type": "cryptographic-asset", "bom-ref": ref, "name": f"{key.label} {key.kind}",
            "cryptoProperties": crypto, "evidence": {"occurrences": [{"location": path, "offset": offset}]},
            "properties": props}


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
    in them, so a 1,000-file firmware yields a CBOM of the files that matter.
    """
    components, dependencies = [], []
    n = 0
    for results in scans:
        top = results[0]
        if top.error or not top.sha256:
            continue
        top_ref = f"file-{n}"
        n += 1
        components.append(_file_component(top_ref, top))
        top_depends = []
        for r in results:
            findings = r.filtered(min_confidence)
            if r is top:
                file_ref, refs = top_ref, top_depends
            elif findings or r.libraries:
                file_ref, refs = f"file-{n}", []
                n += 1
                components.append(_file_component(file_ref, r))
                top_depends.append(file_ref)
                dependencies.append({"ref": file_ref, "dependsOn": refs})
            else:
                continue
            for k, finding in enumerate(findings):
                ref = f"{file_ref}-crypto-{k}"
                components.append(_crypto_component(ref, finding, r.path))
                refs.append(ref)
            for k, (key, (count, offset)) in enumerate(sorted(r.keys.items(), key=lambda kv: (-kv[1][0], kv[0].label))):
                ref = f"{file_ref}-key-{k}"
                components.append(_key_component(ref, key, count, offset, r.path))
                refs.append(ref)
            for k, (lib, version) in enumerate(r.libraries.items()):
                ref = f"{file_ref}-lib-{k}"
                components.append({"type": "library", "bom-ref": ref, "name": lib, "description": version})
                refs.append(ref)
        dependencies.append({"ref": top_ref, "dependsOn": top_depends})

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "tools": {"components": [{"type": "application", "name": "pqscan", "version": __version__}]},
        },
        "components": components,
        "dependencies": dependencies,
    }
