"""CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) output."""

import uuid
from datetime import datetime, timezone

from . import __version__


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
