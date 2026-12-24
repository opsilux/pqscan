"""A self-contained HTML report for people who do not read JSON: the verdict first, then what to replace and where.

Built from report.to_json(). The Archivo typeface travels inside the page, black on white, with colour only
where it marks risk. It reads the same on screen and on paper: every finding, hash and piece of evidence is
printed, none of it hidden behind a click.

Every string that comes from a scanned file is escaped, and the page carries a Content-Security-Policy that allows
no scripts and no external resources (only its own embedded font), so a hostile firmware image cannot turn the
report into an attack on whoever opens it.
"""

import base64
import html
import os
import re
from datetime import datetime
from functools import lru_cache

from . import diff, linkage
from . import signatures as sig

_RISKS = [
    (sig.QUANTUM_VULNERABLE, "qv", "Quantum-vulnerable",
     "A large quantum computer breaks these (Shor's algorithm). Plan their replacement."),
    (sig.CLASSICALLY_WEAK, "weak", "Classically weak", "Weak or deprecated today, quantum computer or not."),
    (sig.REVIEW, "review", "Review", "Symmetric or hash: safe with long enough keys and outputs."),
    (sig.QUANTUM_RESISTANT, "ok", "Quantum-resistant", "No known quantum attack beyond Grover's square-root speed-up."),
    (sig.INFO, "info", "Context", "Keys, certificates and libraries: context for the findings above."),
]
_RISK_CLASS = {risk: css for risk, css, _, _ in _RISKS}
_POLICY_CLASS = {"not agreed": "qv", "legacy, expired": "qv", "depends on key size": "review", "legacy": "weak",
                 "recommended": "ok"}
_WHERE = 4  # files listed per algorithm before "and N more"
_MONTHS = ("January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
           "November", "December")
_ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")

# Tokens: ink #0A0A0A on white paper, Archivo at 112% width for headings, a monospace for
# paths and evidence. The risk colours are functional, never decoration, and each passes WCAG AA on white.
_CSS = """
:root{--ink:#0A0A0A;--paper:#FFFFFF;--text:#2A2A2A;--muted:#5A5A5A;--hair:#DCDCDC;
--qv:#B42318;--weak:#B54708;--review:#7A6400;--ok:#067647;
--mono:ui-monospace,"SFMono-Regular",Consolas,"Liberation Mono",monospace;--gutter:72px}
*{box-sizing:border-box}
html{background:var(--ink)}
body{margin:0;padding:48px 24px;background:var(--ink);color:var(--text);
font:15px/1.55 "Archivo",system-ui,sans-serif;font-stretch:100%;-webkit-font-smoothing:antialiased}
.sheet{max-width:1180px;margin:0 auto;padding:36px 56px 56px;background:var(--paper)}
.masthead{display:flex;align-items:center;justify-content:space-between;gap:24px;margin:0 0 56px}
.logo{display:block;height:24px;width:auto;color:var(--ink)}
.wordmark{font-weight:600;font-stretch:112%;font-size:22px;color:var(--ink)}
.product{font-weight:600;font-stretch:112%;font-size:17px;color:var(--ink)}
.product span{margin-left:8px;font:12px/1 var(--mono);font-stretch:100%;color:var(--muted)}
.doc{margin-left:var(--gutter)}
.meta{display:grid;grid-template-columns:repeat(3,minmax(0,auto)) minmax(0,1fr);margin:0 0 40px;
border-top:1px solid var(--ink);border-bottom:1px solid var(--hair)}
.meta div{min-width:0;padding:9px 24px 9px 0}
.meta div+div{padding-left:24px;border-left:1px solid var(--hair)}
.meta .image{grid-column:1/-1;padding-left:0;border-left:0;border-top:1px solid var(--hair)}
.meta dt,.facts dt,th{font:11px/1.4 var(--mono);color:var(--muted)}
.meta dd{margin:2px 0 0;font:13px/1.4 var(--mono);color:var(--ink);overflow-wrap:anywhere}
h1{margin:0;max-width:24em;font-weight:600;font-stretch:112%;font-size:clamp(26px,3.2vw,40px);line-height:1.08;
letter-spacing:-.012em;color:var(--ink);text-wrap:balance}
.abstract{max-width:42em;margin:22px 0 0;font-size:17px;line-height:1.55;color:var(--text)}
.part{margin-top:64px}
h2{position:relative;margin:0 0 20px;padding-top:14px;border-top:1px solid var(--ink);font-weight:600;
font-stretch:112%;font-size:22px;line-height:1.2;letter-spacing:-.005em;color:var(--ink)}
h2 .num{position:absolute;left:calc(-1 * var(--gutter));top:21px;font:12px/1 var(--mono);color:var(--muted)}
h3{margin:32px 0 2px;font-size:15px;font-weight:600;color:var(--ink)}
.lede{margin:0 0 10px;font-size:14px;color:var(--muted)}
p{margin:0 0 12px}
.m{display:inline-block;width:0;height:0;margin-right:8px;border:4.5px solid currentColor;vertical-align:0}
.m.qv{color:var(--qv)}.m.weak{color:var(--weak)}.m.review{color:var(--review)}.m.ok{color:var(--ok)}
.m.info{width:9px;height:9px;border:1px solid var(--ink)}
.alg{display:inline-block;margin:0 14px 2px 0;padding-left:17px;text-indent:-17px;color:var(--ink)}
.status{white-space:nowrap}
.wrap{overflow-x:auto}
table{width:100%;border-collapse:collapse;table-layout:fixed;font-size:14px}
th{padding:8px 16px 6px 0;font-weight:400;text-align:left;vertical-align:bottom;border-bottom:1px solid var(--ink)}
td{padding:9px 16px 9px 0;vertical-align:top;color:var(--ink);border-bottom:1px solid var(--hair)}
th:last-child,td:last-child{padding-right:0}
tr.group td{padding-top:22px}
.num{text-align:right;white-space:nowrap;font-variant-numeric:tabular-nums}
code,.mono{font-family:var(--mono);font-size:12.5px;overflow-wrap:anywhere}
.paths code{display:block}
.more,.aside{color:var(--muted)}
.aside{display:block;margin-top:3px;font-size:13px}
.ev{margin:8px 0 0;padding:0;list-style:none;font:11px/1.55 var(--mono);color:var(--muted);overflow-wrap:anywhere}
.ev b{font-weight:400;color:var(--ink)}
.facts{display:grid;grid-template-columns:150px minmax(0,1fr);margin:0 0 28px;border-top:1px solid var(--hair)}
.facts dt{padding:10px 16px 9px 0;border-bottom:1px solid var(--hair)}
.facts dd{margin:0;padding:8px 0;color:var(--ink);border-bottom:1px solid var(--hair);overflow-wrap:anywhere}
.hash{font:12.5px/1.5 var(--mono);word-break:break-all}
.notes{margin:0;padding-left:1.1em}
.error{color:var(--qv)}
.method p{max-width:46em;color:var(--text)}
.sign{margin-top:56px;padding-top:14px;border-top:1px solid var(--hair);font-size:13px;color:var(--muted)}
.sign b{font-weight:600;font-stretch:112%;color:var(--ink)}
@media screen and (max-width:760px){
body{padding:0}.sheet{padding:24px 20px 40px}.masthead{margin-bottom:36px}.doc{margin-left:0}
h2 .num{position:static;margin-right:12px}.facts{grid-template-columns:1fr}
.facts dt{padding-bottom:0;border-bottom:0}table{min-width:620px}
.meta{grid-template-columns:1fr}.meta div,.meta div+div{padding:8px 0;border-left:0}
.meta div+div{border-top:1px solid var(--hair)}}
@page{size:A4;margin:16mm 15mm 18mm;
@bottom-left{content:"pqscan";font:7.5pt "Archivo",sans-serif;color:#5A5A5A}
@bottom-right{content:counter(page) " / " counter(pages);font:7.5pt "Archivo",sans-serif;color:#5A5A5A}}
@media print{
html,body{background:#fff}body{padding:0;font-size:9.5pt}
.sheet{max-width:none;padding:0}.masthead{margin-bottom:9mm}.logo{height:6mm}.doc{margin-left:0}
h1{font-size:19pt}.abstract{font-size:10.5pt}h2{font-size:14pt}h2 .num{position:static;margin-right:10px}
.part{margin-top:10mm}table{font-size:8.5pt}code,.mono,.hash{font-size:8pt}.ev{font-size:7pt}
.aside{font-size:8pt}.lede{font-size:9pt}.meta dt,.facts dt,th{font-size:7pt}.meta dd{font-size:8pt}
.facts dd{font-size:9pt}
.wrap{overflow:visible}thead{display:table-header-group}
tr,.facts dt,.facts dd{break-inside:avoid}h2,h3,.lede,tr.group{break-after:avoid}
.m{-webkit-print-color-adjust:exact;print-color-adjust:exact}}
"""


@lru_cache(None)
def _asset(name):
    """The bytes of a file shipped in pqscan/assets, or None when it is missing (the report still builds)."""
    try:
        with open(os.path.join(_ASSETS, name), "rb") as fh:
            return fh.read()
    except OSError:
        return None


def _font_face():
    font = _asset("archivo-var.woff2")
    if font is None:
        return ""
    # Archivo, SIL Open Font License 1.1 (assets/Archivo-OFL.txt), embedded so the report needs no network
    return ('@font-face{font-family:"Archivo";src:url(data:font/woff2;base64,'
            + base64.b64encode(font).decode("ascii")
            + ') format("woff2");font-weight:100 900;font-stretch:62% 125%}')


def _masthead(tool):
    return (f'<header class="masthead"><span class="wordmark">{_e(tool["name"])}</span>'
            f'<span class="product"><span>{_e(tool["version"])}</span></span></header>')


def _e(value):
    return html.escape("" if value is None else str(value), quote=True)


def _short(path):
    """'squashfs@0x29d928/usr/sbin/dropbear' -> '/usr/sbin/dropbear'; region names alone stay as they are."""
    shown = re.sub(r"[a-z0-9_]+@0x[0-9a-f]+", "", path or "")
    return shown if shown.strip("/!") else (path or "")


def _path(path):
    """A path for display: shortened, escaped, with a line-break opportunity after every slash."""
    return _e(_short(path)).replace("/", "/<wbr>")


def _join(names):
    """['a'] -> 'a'; ['a', 'b', 'c'] -> 'a, b and c'."""
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def _size(n):
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024


def _notes_fact(notes):
    """(label, list) for the notes of one input, each distinct note once with how often it came up: an image with
    hundreds of zstd frames must not fill pages with the same line."""
    counts = {}
    for n in notes:
        counts[n] = counts.get(n, 0) + 1
    items = "".join(f"<li>{_e(n)}" + (f' <span class="more">({c:,} times)</span>' if c > 1 else "") + "</li>"
                    for n, c in counts.items())
    return f"{len(counts)} {_plural(len(counts), 'note')}", f'<ul class="notes">{items}</ul>'


def _plural(n, noun):
    return noun if n == 1 else noun + "s"


def _date(stamp):
    """'2026-10-06T17:23:14+00:00' -> '6 October 2026, 17:23 UTC'; anything unexpected is shown as it is."""
    try:
        when = datetime.fromisoformat(stamp)
    except (TypeError, ValueError):
        return stamp
    offset = when.utcoffset()
    zone = "UTC" if offset is not None and not offset.total_seconds() else when.strftime("%z") or "local time"
    return f"{when.day} {_MONTHS[when.month - 1]} {when.year}, {when:%H:%M} {zone}"


def _marker(css):
    return f'<i class="m {css}"></i>'


def _alg(name, risk):
    css = _RISK_CLASS.get(risk, "info")
    if name in diff.POST_QUANTUM:
        css += " pq"
    return f'<span class="alg">{_marker(css)}{_e(name)}</span>'


def _algorithms(data):
    """Algorithm name -> risk, recommendation, signing flag and the files that use it."""
    index = {}
    for item in data["inputs"]:
        for f in item["files"]:
            for finding in f["findings"]:
                a = index.setdefault(finding["algorithm"], {
                    "risk": finding["risk"], "note": finding.get("recommendation") or "",
                    "signing": finding["code_signature"], "files": []})
                a["files"].append(f["path"])
    return index


def _verdict(data, algos):
    s = data["summary"]
    items, vulnerable = s["items"], s["items_using_quantum_vulnerable_crypto"]
    floor = data["min_confidence"]
    post_quantum = sorted(n for n in algos if n in diff.POST_QUANTUM)
    if post_quantum and vulnerable:
        return "mixed", (f"Post-quantum algorithms are present ({_join(post_quantum)}), but {vulnerable:,} of "
                         f"{items:,} items still use quantum-vulnerable cryptography.")
    if post_quantum:
        return "good", (f"Post-quantum cryptography found: {_join(post_quantum)}. No quantum-vulnerable algorithm "
                        f"was found at {floor} confidence or higher.")
    if vulnerable:
        return "bad", (f"{vulnerable:,} of {items:,} items use quantum-vulnerable cryptography. No post-quantum "
                       f"algorithm was found at {floor} confidence or higher.")
    return "good", f"No quantum-vulnerable cryptography found at {floor} confidence or higher."


def _abstract(data, algos):
    """The figures behind the verdict, as one paragraph rather than a row of tiles."""
    s = data["summary"]
    with_crypto = sum(i["items_with_crypto"] for i in data["inputs"])
    vulnerable = s["items_using_quantum_vulnerable_crypto"]
    weak = sorted(n for n, a in algos.items() if a["risk"] == sig.CLASSICALLY_WEAK and not a["signing"])
    post_quantum = sorted(n for n in algos if n in diff.POST_QUANTUM)
    text = (f"pqscan read {s['items']:,} {_plural(s['items'], 'item')} in {s['inputs']} "
            f"{_plural(s['inputs'], 'input')}. {with_crypto:,} of them contain or use cryptography")
    text += (f", and {vulnerable:,} use cryptography that a quantum computer would break." if vulnerable else
             ", and none uses cryptography that a quantum computer would break.")
    if weak:
        text += f" Weak today: {_join(weak)}."
    if post_quantum:
        text += f" Post-quantum: {_join(post_quantum)}."
    return f'<p class="abstract">{_e(text)}</p>'


def _where(files):
    unique = sorted(set(files), key=_short)
    shown = "".join(f'<code title="{_e(p)}">{_path(p)}</code>' for p in unique[:_WHERE])
    more = f'<span class="more">and {len(unique) - _WHERE} more</span>' if len(unique) > _WHERE else ""
    return f'<div class="paths">{shown}{more}</div>'


def _table(columns, rows):
    """`columns`: (name, width in %); a name starting with '>' is a right-aligned number column."""
    cols = "".join(f'<col style="width:{width}%">' for _, width in columns)
    head = "".join(f'<th class="num">{_e(name[1:])}</th>' if name.startswith(">") else f"<th>{_e(name)}</th>"
                   for name, _ in columns)
    return (f'<div class="wrap"><table><colgroup>{cols}</colgroup><thead><tr>{head}</tr></thead><tbody>'
            + "".join(rows) + "</tbody></table></div>")


def _risk_tables(algos):
    out = []
    for risk, css, title, explanation in _RISKS:
        rows = sorted((n, a) for n, a in algos.items() if a["risk"] == risk and not a["signing"])
        if not rows:
            continue
        out.append(f'<h3>{_marker(css)}{_e(title)}</h3><p class="lede">{_e(explanation)}</p>')
        out.append(_table([("Algorithm", 22), (">Items", 8), ("Where", 38), ("Recommendation", 32)], [
            f'<tr><td>{_alg(name, risk)}</td><td class="num">{len(set(a["files"]))}</td>'
            f'<td>{_where(a["files"])}</td><td>{_e(a["note"])}</td></tr>' for name, a in rows]))
    signing = sorted((n, a) for n, a in algos.items() if a["signing"])
    if signing:
        out.append("<h3>How the files are signed</h3>")
        out.append(_table([("Signature", 22), (">Items", 8), ("Where", 70)], [
            f'<tr><td>{_alg(name, a["risk"])}</td><td class="num">{len(set(a["files"]))}</td>'
            f'<td>{_where(a["files"])}</td></tr>' for name, a in signing]))
    return "\n".join(out)


def _policy(data):
    rulebook = data["summary"].get("policy")
    if not rulebook["groups"] and not rulebook.get("keys"):
        return '<p class="lede">No algorithm the rulebook covers was found.</p>'
    rows, key_rows = [], []
    for group in rulebook["groups"]:
        css = _POLICY_CLASS.get(group["status"], "info")
        for a in group["algorithms"]:
            rows.append(f'<tr><td class="status">{_marker(css)}{_e(group["status"])}</td>'
                        f'<td>{_e(a["algorithm"])}</td><td class="num">{a["items"]}</td><td>{_e(a["note"])}</td></tr>')
    for group in rulebook.get("keys", []):
        css = _POLICY_CLASS.get(group["status"], "info")
        for k in group["keys"]:
            key_rows.append(f'<tr><td class="status">{_marker(css)}{_e(group["status"])}</td>'
                            f'<td>{_e(k["key"])}</td><td class="num">{k["count"]}</td><td>{_e(k["note"])}</td></tr>')
    columns = [("Status", 20), ("Algorithm", 22), (">Items", 8), ("Note", 50)]
    out = [_table(columns, rows)] if rows else []
    if key_rows:
        out.append('<h3>Keys and certificates, by size</h3><p class="lede">A key has one size, so it gets a definite '
                   'answer where the same algorithm in code can only depend on the key it is given.</p>')
        out.append(_table([("Status", 20), ("Key", 22), (">Count", 8), ("Note", 50)], key_rows))
    return "\n".join(out)


def _keys_found(data):
    """(label, kind) -> algorithm, count and the files, over every input."""
    found = {}
    for item in data["inputs"]:
        for f in item["files"]:
            if f.get("duplicate_of"):
                continue
            for k in f.get("keys", []):
                entry = found.setdefault((k["label"], k["kind"]), {"algorithm": k["algorithm"], "count": 0,
                                                                  "files": []})
                entry["count"] += k["count"]
                entry["files"].append(f["path"])
    return found


def _key_table(data):
    found = _keys_found(data)
    if not found:
        return ""
    rows = []
    for (label, kind), k in sorted(found.items(), key=lambda kv: (-kv[1]["count"], kv[0])):
        risk = sig.ALGORITHMS[k["algorithm"]].risk if k["algorithm"] in sig.ALGORITHMS else sig.INFO
        rows.append(f'<tr><td>{_alg(label, risk)}</td><td>{_e(kind)}</td><td class="num">{k["count"]}</td>'
                    f'<td>{_where(k["files"])}</td></tr>')
    return ('<h3>Keys and certificates, by size</h3><p class="lede">Read from the keys and certificates themselves. '
            'Code that implements an algorithm has no single key size.</p>'
            + _table([("Key", 22), ("Kind", 16), (">Count", 8), ("Where", 54)], rows))


def _api_order(api):
    """Algorithms first, worst risk first; then the API families; loading at run time last."""
    if api in sig.ALGORITHMS:
        return 0, sig.RISK_ORDER.index(sig.ALGORITHMS[api].risk), api
    return (2 if api == linkage.LOADS else 1), 0, api


def _api(api):
    """An algorithm with its risk marker, or an API family with what it means."""
    if api in sig.ALGORITHMS:
        return _alg(api, sig.ALGORITHMS[api].risk)
    note = sig.API_FAMILIES.get(api, "the program names the library file and opens it with dlopen()")
    return f'<span class="alg">{_marker("info")}{_e(api)}</span><span class="aside">{_e(note)}</span>'


def _apis(names):
    return "".join(_api(name) if name in sig.ALGORITHMS else f'<span class="alg">{_e(name)}</span>'
                   for name in sorted(names, key=_api_order))


# A C function name of a crypto library (EC_KEY_new_by_curve_name, PEM_read_bio_RSAPrivateKey, EVP_sha1): a
# program that carries it calls the library, perhaps loaded by name at run time; it does not implement it.
_API_SYMBOL = re.compile(r"^(?:EVP|EC|ECDSA|ECDH|PEM|RSA|DSA|DH|X509|SSL|BN|HMAC|CRYPTO|OPENSSL|d2i|i2d)_\w+$")


def _implemented(finding, linking, libraries):
    """Whether a finding shows the algorithm's own code, not only a name passed to a library: its constants, or a
    reliable name in a file that neither links nor names a crypto library ('nistp256' in sshd is a curve sshd
    asks libcrypto for)."""
    kinds = {(e["kind"], e["confidence"]) for e in finding["evidence"]}
    if any(kind == "constant" for kind, _ in kinds):
        return True
    if linking["uses"] or libraries:
        return False
    return any(e["confidence"] == "high" and e["kind"] != "import" and not _API_SYMBOL.match(e["label"])
               for e in finding["evidence"])


def _own(f):
    """Quantum-vulnerable and weak algorithms in a file's own code: not imported, for a library not offered, and
    shown by the code itself rather than by a name handed to a library."""
    linking = f.get("linking")
    if not linking or f.get("duplicate_of"):
        return []
    offered = set() if linking["program"] else set(linking["offers"])
    return sorted({x["algorithm"] for x in f["findings"]
                   if x["risk"] in (sig.QUANTUM_VULNERABLE, sig.CLASSICALLY_WEAK) and not x["code_signature"]
                   and not x.get("imported_from") and x["algorithm"] not in offered
                   and _implemented(x, linking, f.get("libraries"))}, key=_api_order)


def _loaded(linking):
    loads = linking["loaded_by"]
    if not loads:
        return ""
    names = sorted({_short(load["program"]).rsplit("/", 1)[-1] for load in loads})
    late = sorted({_short(load["program"]).rsplit("/", 1)[-1] for load in loads if load["at_run_time"]})
    text = f"Loaded by {len(names)} {_plural(len(names), 'program')}: " + ", ".join(names[:_WHERE])
    text += f" and {len(names) - _WHERE} more" if len(names) > _WHERE else ""
    text += f"; by name at run time: {', '.join(late[:_WHERE])}" if late else ""
    return f'<span class="aside">{_e(text)}.</span>'


def _users(data):
    """Section 'Who uses the cryptography', or "" when no file was linked dynamically."""
    providers, idle, missing, own = [], [], {}, []
    for item in data["inputs"]:
        for f in item["files"]:
            linking = f.get("linking")
            if not linking or f.get("duplicate_of"):
                continue
            if linking["used_by"]:
                providers.append(f)
            elif not linking["program"] and any(a in sig.ALGORITHMS for a in linking["offers"]):
                idle.append(f)
            for use in linking["uses"]:
                if use["library"] is None:
                    missing.setdefault(use["name"], {}).setdefault(use["api"], []).append(f["path"])
            if not linking["used_by"] and _own(f):
                own.append(f)
    if not (providers or idle or missing or own):
        return ""
    rows = []
    for f in sorted(providers, key=lambda f: (min(_api_order(u["api"]) for u in f["linking"]["used_by"]),
                                              _short(f["path"]))):
        linking, by_api = f["linking"], {}
        for user in linking["used_by"]:
            by_api.setdefault(user["api"], []).append(user["file"])
        cells = [(_api(api), _where(by_api[api])) for api in sorted(by_api, key=_api_order)]
        unused = [a for a in linking["offers"] if a in sig.ALGORITHMS and a not in by_api]
        if unused:
            cells.append(('<span class="more">Not imported directly</span>', _apis(unused)))
        inside = _own(f)
        aside = f'<span class="aside">Also inside: {_e(", ".join(inside))}.</span>' if inside else ""
        rows.append(_library_rows(f'<code title="{_e(f["path"])}">{_path(f["path"])}</code>'
                                  + _loaded(linking) + aside, cells))
    for f in sorted(idle, key=lambda f: _short(f["path"])):
        offers = [a for a in f["linking"]["offers"] if a in sig.ALGORITHMS]
        rows.append(_library_rows(f'<code title="{_e(f["path"])}">{_path(f["path"])}</code><span class="aside">'
                                  'A program or script that builds its file name may still open it.</span>',
                                  [('<span class="more">Nothing in the image imports from it</span>',
                                    _apis(offers))]))
    for name, by_api in sorted(missing.items()):
        label = (f'<code>{_e(name)}</code><span class="aside">Not part of this scan.</span>' if name else
                 '<span class="more">No linked library of the scan exports these functions.</span>')
        rows.append(_library_rows(label, [(_api(api), _where(by_api[api])) for api in sorted(by_api, key=_api_order)]))
    out = ['<p class="lede">Read from the import tables of the programs and libraries: which file takes which '
           'algorithm from which library. An import shows that a program means to call a function, not that the call '
           'runs. A library opened by name at run time is shown when the program carries its file name.</p>']
    if rows:
        out.append(_table([("Algorithm or API, by library", 40), ("Imported by", 60)], rows))
    if own:
        out.append('<h3>Their own cryptography</h3><p class="lede">Quantum-vulnerable and weak algorithms that these '
                   'files carry in their own code. Updating a shared library does not change them; they need a new '
                   'build of their own.</p>')
        own_rows = []
        for f in sorted(own, key=lambda f: _short(f["path"])):
            static = '<span class="aside">Statically linked.</span>' if f["linking"].get("static") else ""
            own_rows.append(f'<tr><td><code title="{_e(f["path"])}">{_path(f["path"])}</code>{static}</td>'
                            f'<td>{_apis(_own(f))}</td></tr>')
        out.append(_table([("File", 40), ("Algorithms in its own code", 60)], own_rows))
    return "\n".join(out)


def _library_rows(library, cells):
    """Table rows for one library: a heading row that names it, then one row per algorithm or API, so a page can
    break between them."""
    return (f'<tr class="group"><td colspan="2">{library}</td></tr>'
            + "".join(f"<tr><td>{api}</td><td>{users}</td></tr>" for api, users in cells))


def _evidence(finding):
    rows = []
    for e in finding["evidence"]:
        where = ", ".join(f"0x{o:x}" for o in e["offsets"])
        count = f" ×{e['count']}" if e["count"] > 1 else ""
        rows.append(f"<li><b>{_e(finding['algorithm'])}</b>: {_e(e['label'])} ({_e(e['kind'])}, "
                    f"{_e(e['confidence'])}{_e(count)}{', at ' + _e(where) if where else ''})</li>")
    return "".join(rows)


def _files(data):
    out = []
    for item in data["inputs"]:
        if len(data["inputs"]) > 1:
            out.append(f"<h3><code>{_e(item['path'])}</code></h3>")
        files = sorted(item["files"], key=lambda f: (
            min((sig.RISK_ORDER.index(x["risk"]) for x in f["findings"]), default=len(sig.RISK_ORDER)),
            _short(f["path"])))
        if not files:
            out.append('<p class="lede">No cryptography found.</p>')
            continue
        rows = []
        for f in files:
            algorithms = "".join(_alg(x["algorithm"], x["risk"]) for x in f["findings"])
            algorithms += "".join(f'<span class="aside">{_e(x["algorithm"])}: used for {_e(x["context"])}</span>'
                                  for x in f["findings"] if x.get("context"))
            evidence = f'<ul class="ev">{"".join(_evidence(x) for x in f["findings"])}</ul>' if f["findings"] else ""
            libs = "".join(f'<span class="aside">{_e(name)}: {_e(found)}</span>' for name, found in f["libraries"].items())
            libs += _imports(f)
            duplicate = (f'<span class="aside">same content as <code>{_path(f["duplicate_of"])}</code></span>'
                         if f.get("duplicate_of") else "")
            rows.append(f'<tr><td><code title="{_e(f["path"])}">{_path(f["path"])}</code>{duplicate}</td>'
                        f'<td>{_e(f["recognised_as"] or f["file_type"])}{libs}</td><td>{algorithms}{evidence}</td></tr>')
        out.append(_table([("File", 28), ("Recognised as", 20), ("Algorithms and evidence", 52)], rows))
    return "\n".join(out)


def _imports(f):
    """'Imports from libmbedcrypto.so.16: RSA, ECC (generic), public-key API' for each library a file uses."""
    by_library = {}
    for use in (f.get("linking") or {}).get("uses", []):
        by_library.setdefault(use["name"] or "a library outside the scan", set()).add(use["api"])
    return "".join(f'<span class="aside">Imports from {_e(name)}: {_e(", ".join(sorted(apis, key=_api_order)))}'
                   "</span>" for name, apis in by_library.items())


def _inputs(data):
    out = []
    for item in data["inputs"]:
        kind = " · ".join(x for x in (item["firmware"], item["file_type"]) if x)
        facts = [("Input", f'<code>{_e(item["path"]).replace("/", "/<wbr>")}</code>')]
        if item["error"]:
            facts.append(("Error", f'<span class="error">{_e(item["error"])}</span>'))
        facts += [("Type", _e(kind)),
                  ("Size", _e(_size(item["size"])) if item["size"] is not None else ""),
                  ("Items", f'{item["items"]:,} <span class="more">({item["items_with_crypto"]} with crypto)</span>'),
                  ("SHA-256", f'<span class="hash">{_e(item["sha256"] or "")}</span>')]
        if item["notes"]:
            facts.append(_notes_fact(item["notes"]))
        out.append('<dl class="facts">' + "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>")
    return "\n".join(out)


def _method(data, linked=False):
    users = ("<p>Who uses what is read from the import tables of the programs and libraries. An import shows that a "
             "program means to call a function, not that the call runs or with which key. Not seen there: libraries "
             "opened under a name the program builds at run time, scripts, and the kernel's own crypto.</p>"
             if linked else "")
    return ("<p>pqscan reads the bytes of each file: names, constant tables, instruction-built constants, keys "
            "and certificates. Presence is not use: a linked algorithm may never run, and configuration can narrow "
            "what a program offers. Confidence: high = a distinctive table, key or name; medium = a strong hint"
            + ("; low-confidence mentions are left out of this report." if data["min_confidence"] != "low" else
               "; low = a mention, such as a name in a text file.") + "</p>" + users)


def _part(number, title, body):
    return (f'<section class="part"><h2><span class="num">{number}</span>{_e(title)}</h2>{body}</section>')


def to_html(data):
    """`data`: the dict report.to_json() returns. Returns one self-contained HTML page."""
    algos = _algorithms(data)
    _, sentence = _verdict(data, algos)
    names = ", ".join(_short(i["path"]).replace("\\", "/").rsplit("/", 1)[-1] for i in data["inputs"][:3])
    more = f" and {len(data['inputs']) - 3} more" if len(data["inputs"]) > 3 else ""
    tool = data["tool"]
    rulebook = data["summary"].get("policy")
    found = (_risk_tables(algos) + _key_table(data)) or '<p class="lede">No cryptography found.</p>'
    parts = [("What was found, by risk", found)]
    users = _users(data)
    if users:
        parts.append(("Who uses the cryptography", users))
    if rulebook:
        parts.append((rulebook["name"], _policy(data)))
    parts += [("Files", _files(data)),
              (_plural(len(data["inputs"]), "Input"), _inputs(data)),
              ("How to read this report", f'<div class="method">{_method(data, bool(users))}</div>')]
    meta = [("Document", "Cryptography report"), ("Generated", _date(data["generated"])),
            ("Findings", f"{data['min_confidence']} confidence and above"), ("Tool", f"{tool['name']} {tool['version']}")]
    image = (_plural(len(data["inputs"]), "Image"), names + more)
    return "\n".join([
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; '
        'font-src data:">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Cryptography report: {_e(names + more)}</title>",
        f"<style>{_font_face()}{_CSS}</style></head><body><div class=\"sheet\">",
        _masthead(tool),
        '<main class="doc">',
        '<dl class="meta">' + "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in meta)
        + f'<div class="image"><dt>{_e(image[0])}</dt><dd>{_e(image[1])}</dd></div></dl>',
        f"<h1>{_e(sentence)}</h1>",
        _abstract(data, algos),
        *(_part(n, title, body) for n, (title, body) in enumerate(parts, 1)),
        f'<p class="sign"><b>{_e(tool["name"])}</b> {_e(tool["version"])} · Opsilux · github.com/opsilux/pqscan</p>',
        "</main></div></body></html>",
    ])


# ---------------------------------------------------------------- the comparison of two versions (pqscan diff)

_DIFF_CSS = """
.chg{margin:0;padding:0;list-style:none}.chg li{margin:0 0 4px;overflow-wrap:anywhere}
.chg .alg{margin:0}.sg{display:inline-block;width:1.3em;font-family:var(--mono);color:var(--muted)}
"""
_CHANGE = {"stopped": "stopped importing it", "started": "started importing it", "gone": "file removed",
           "new": "new file"}
_FILE_STATUS = {"new": "new file", "gone": "removed", "renamed": "renamed", "changed": "changed"}


def _version(side):
    """'OpenWrt 23.05.5' from the firmware description, otherwise the file or folder name."""
    if side["firmware"]:
        return side["firmware"][0].split(" (")[0]
    return _short(side["path"]).replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _file(key):
    return f'<code title="{_e(key)}">{_path(key)}</code>' if key else '<span class="more">the input file itself</span>'


def _li(sign, body):
    return f'<li><span class="sg">{sign}</span>{body}</li>'


def _diff_verdict(data):
    r = data["readiness"]
    better = ([f"post-quantum {_join(r['post_quantum_added'])} added"] if r["post_quantum_added"] else []) + (
        [f"quantum-vulnerable {_join(r['vulnerable_removed'])} removed"] if r["vulnerable_removed"] else []) + (
        [f"no file imports {_join(r['vulnerable_no_longer_imported'])} any more"]
        if r["vulnerable_no_longer_imported"] else [])
    worse = ([f"post-quantum {_join(r['post_quantum_removed'])} removed"] if r["post_quantum_removed"] else []) + (
        [f"quantum-vulnerable {_join(r['vulnerable_added'])} added"] if r["vulnerable_added"] else []) + (
        [f"{_join(r['vulnerable_newly_imported'])} imported for the first time"] if r["vulnerable_newly_imported"] else [])
    if r["verdict"] == "progress":
        return f"The post-quantum migration moved forward: {'; '.join(better)}."
    if r["verdict"] == "regression":
        return f"The post-quantum picture got worse: {'; '.join(worse)}."
    if r["verdict"] == "mixed":
        return f"Mixed: {'; '.join(better)}, but {'; '.join(worse)}."
    return "No change in the post-quantum picture between the two versions."


def _diff_abstract(data):
    r, old, new = data["readiness"], data["old"], data["new"]
    before, after = r["items_using_vulnerable_crypto"]["old"], r["items_using_vulnerable_crypto"]["new"]
    text = (f"pqscan compared {old['items']:,} {_plural(old['items'], 'item')} of {_version(old)} with "
            f"{new['items']:,} {_plural(new['items'], 'item')} of {_version(new)}. Items using quantum-vulnerable "
            f"cryptography: {before:,} before, {after:,} after.")
    if r["vulnerable_remaining"]:
        text += f" Still quantum-vulnerable: {_join(r['vulnerable_remaining'])}."
    weak = [i["algorithm"] for i in data["imports"] if i["status"] == "gone" and i["risk"] == sig.CLASSICALLY_WEAK]
    if weak:
        text += f" Weak algorithms no file imports any more: {_join(weak)}."
    return f'<p class="abstract">{_e(text)}</p>'


def _by_risk(rows, render, columns):
    """One table per risk group, worst first; `rows` carry a "risk" key."""
    out = []
    for risk, css, title, explanation in _RISKS:
        group = [row for row in rows if row["risk"] == risk]
        if group:
            out.append(f'<h3>{_marker(css)}{_e(title)}</h3><p class="lede">{_e(explanation)}</p>')
            out.append(_table(columns, [render(row) for row in group]))
    return "\n".join(out)


def _diff_algorithms(data):
    def render(a):
        if a["status"] == "kept":
            change = "in both"
            lines = ([_li("−", f'<code>{_e(x)}</code>') for x in a["evidence_removed"]]
                     + [_li("+", f'<code>{_e(x)}</code>') for x in a["evidence_added"]])
            moved = len(a["new_files"]) - len(a["old_files"])
            same = ("no change in its names, protocols or keys" if not moved else
                    f'{abs(moved)} {_plural(abs(moved), "file")} {"more" if moved > 0 else "fewer"}; '
                    "the same names, protocols and keys")
            where = f'<ul class="chg">{"".join(lines)}</ul>' if lines else f'<span class="more">{same}</span>'
        else:
            change = "added" if a["status"] == "new" else "removed"
            where = _where(a["new_files"] if a["status"] == "new" else a["old_files"])
        return (f'<tr><td>{_alg(a["name"], a["risk"])}</td><td class="num">{len(a["old_files"])}</td>'
                f'<td class="num">{len(a["new_files"])}</td><td>{change}</td><td>{where}</td></tr>')
    if not data["algorithms"]:
        return '<p class="lede">No cryptography found in either version.</p>'
    return _by_risk(data["algorithms"], render, [("Algorithm", 24), (">Before", 9), (">After", 9), ("Change", 12),
                                                 ("Where, or what changed", 46)])


def _diff_imports(data):
    left = {a["name"]: len(a["new_files"]) for a in data["algorithms"]}

    def render(i):
        lines = []
        if i["status"] == "gone":
            n = left.get(i["algorithm"], 0)
            lines.append(_li("", "<b>No file imports it any more</b>" + (
                f'<span class="more">; still in the code of {n} {_plural(n, "file")}</span>' if n else "")))
        for c in i["changes"]:
            sign = "−" if c["change"] in ("stopped", "gone") else "+" if c["change"] in ("started", "new") else "~"
            lines.append(_li(sign, f'{_file(c["file"])}<span class="aside">{_e(_CHANGE.get(c["change"], c["change"]))}'
                                   "</span>"))
        body = f'<ul class="chg">{"".join(lines)}</ul>' if lines else '<span class="more">the same files</span>'
        return (f'<tr><td>{_alg(i["algorithm"], i["risk"])}</td><td class="num">{len(i["old_files"])}</td>'
                f'<td class="num">{len(i["new_files"])}</td><td>{body}</td></tr>')
    return _by_risk(data["imports"], render, [("Algorithm", 24), (">Before", 9), (">After", 9), ("What changed", 58)])


def _diff_files(data):
    rows = []
    for f in data["files"]:
        old, new = f["old"], f["new"]
        if f["status"] == "renamed":
            name = f'{_file(new["path"])}<span class="aside">was {_path(old["path"])}</span>'
        else:
            item = new or old
            name = _file(item["path"])
            labels = (old or {}).get("recognised_as"), (new or {}).get("recognised_as")
            if old and new and labels[0] != labels[1]:
                name += f'<span class="aside">{_e(labels[0] or "?")} → {_e(labels[1] or "?")}</span>'
            elif item["recognised_as"]:
                name += f'<span class="aside">{_e(item["recognised_as"])}</span>'
        lines = ([_li("+", _alg(a, sig.ALGORITHMS[a].risk)) for a in f["algorithms_added"]]
                 + [_li("−", _alg(a, sig.ALGORITHMS[a].risk)) for a in f["algorithms_removed"]]
                 + [_li("+" if e["change"] == "+" else "−", f'{_e(e["algorithm"])}: <code>{_e(e["evidence"])}</code>')
                    for e in f["evidence"]]
                 + [_li("~", f'{_e(lib["name"])}: {_e(lib["old"] or "none")} → {_e(lib["new"] or "none")}')
                    for lib in f["libraries"]])
        body = f'<ul class="chg">{"".join(lines)}</ul>' if lines else '<span class="more">cryptography unchanged</span>'
        rows.append(f'<tr><td>{_e(_FILE_STATUS[f["status"]])}</td><td>{name}</td><td>{body}</td></tr>')
    kept = data["unchanged_files_with_crypto"]
    lede = f'<p class="lede">{kept:,} more {_plural(kept, "file")} with cryptography did not change.</p>'
    if not rows:
        return lede
    return _table([("Change", 12), ("File", 40), ("What changed", 48)], rows) + lede


def _diff_libraries(data):
    return _table([("Library", 24), ("Before", 38), ("After", 38)], [
        f'<tr><td>{_e(lib["name"])}</td><td>{_e(", ".join(lib["only_old"]) or "none")}</td>'
        f'<td>{_e(", ".join(lib["only_new"]) or "none")}</td></tr>' for lib in data["libraries"]])


def _diff_inputs(data):
    out = []
    for tag, side in (("Before", data["old"]), ("After", data["new"])):
        facts = [("Version", _e(tag)), ("Input", f'<code>{_e(side["path"]).replace("/", "/<wbr>")}</code>')]
        facts += [("Firmware", _e(fw)) for fw in side["firmware"][:3]]
        facts.append(("Items", f'{side["items"]:,} <span class="more">({side["items_with_crypto"]} with crypto)</span>'))
        if side["notes"]:
            facts.append(_notes_fact(side["notes"]))
        out.append('<dl class="facts">' + "".join(f"<dt>{_e(k)}</dt><dd>{v}</dd>" for k, v in facts) + "</dl>")
    return "\n".join(out)


def _diff_method(data):
    floor = ("; low-confidence mentions are left out." if data["min_confidence"] != "low" else ".")
    return ("<p>Files are matched by their path inside the image. Container offsets, which move between releases, are "
            "ignored, and files renamed together with their version, or a kernel repacked into another container, are "
            "paired too. Algorithms are compared by the names, protocols, OIDs and keys that identify them; constant "
            "tables only by algorithm, because they shift with compiler settings. Parts of an image that could not be "
            "unpacked show up as removed or added files; the versions compared lists any such notes.</p>"
            "<p>Who imports an algorithm is read from the import tables of the programs and libraries; libraries are "
            "compared without their version numbers. An import shows that a program means to call a function, not that "
            "the call runs. The verdict counts as progress a post-quantum algorithm added, a quantum-vulnerable one "
            "removed, or one that no file imports any more; the opposites count as regression.</p>"
            f"<p>Findings are counted at {_e(data['min_confidence'])} confidence and above{floor}</p>")


def diff_to_html(data):
    """`data`: the dict diff.to_json() returns. Returns one self-contained HTML page, set like to_html()."""
    tool, old, new = data["tool"], _version(data["old"]), _version(data["new"])
    parts = [("Algorithms, before and after", _diff_algorithms(data))]
    if data["imports"]:
        parts.append(("Who imports it", _diff_imports(data)))
    parts.append(("Files changed, added, removed or renamed", _diff_files(data)))
    if data["libraries"]:
        parts.append(("Libraries", _diff_libraries(data)))
    parts += [("Versions compared", _diff_inputs(data)),
              ("How to read this comparison", f'<div class="method">{_diff_method(data)}</div>')]
    meta = [("Document", "Comparison report"), ("Generated", _date(data["generated"])),
            ("Findings", f"{data['min_confidence']} confidence and above"), ("Tool", f"{tool['name']} {tool['version']}")]
    return "\n".join([
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; '
        'font-src data:">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Comparison report: {_e(old)} → {_e(new)}</title>",
        f"<style>{_font_face()}{_CSS}{_DIFF_CSS}</style></head><body><div class=\"sheet\">",
        _masthead(tool),
        '<main class="doc">',
        '<dl class="meta">' + "".join(f"<div><dt>{_e(k)}</dt><dd>{_e(v)}</dd></div>" for k, v in meta)
        + f'<div class="image"><dt>Before</dt><dd>{_e(old)}</dd></div>'
        + f'<div class="image"><dt>After</dt><dd>{_e(new)}</dd></div></dl>',
        f"<h1>{_e(_diff_verdict(data))}</h1>",
        _diff_abstract(data),
        *(_part(n, title, body) for n, (title, body) in enumerate(parts, 1)),
        f'<p class="sign"><b>{_e(tool["name"])}</b> {_e(tool["version"])} · Opsilux · github.com/opsilux/pqscan</p>',
        "</main></div></body></html>",
    ])
