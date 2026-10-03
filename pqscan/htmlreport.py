"""A self-contained HTML report for people who do not read JSON: the verdict first, then what to replace and where.

Built from report.to_json(). Every string that comes from a scanned file is escaped, and the page carries a
Content-Security-Policy that allows no scripts and no external resources, so a hostile firmware image cannot
turn the report into an attack on whoever opens it.
"""

import html
import re

from . import diff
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

_CSS = """
:root{--bg:#fff;--fg:#1d2330;--muted:#5d6675;--line:#e3e6eb;--card:#f6f7f9;
--qv:#b42318;--qv-bg:#fdecea;--weak:#b54708;--weak-bg:#fef3e6;--review:#6b5e00;--review-bg:#fbf6d9;
--ok:#067647;--ok-bg:#e7f6ee;--pq:#175cd3;--pq-bg:#e8f0fd;--info:#475467;--info-bg:#eef0f3}
@media (prefers-color-scheme:dark){:root{--bg:#12151b;--fg:#e6e8ec;--muted:#9aa3b2;--line:#2a2f3a;--card:#1a1e26;
--qv:#ff8a7a;--qv-bg:#3a1714;--weak:#ffb46b;--weak-bg:#3a2510;--review:#e8d36a;--review-bg:#332e0f;
--ok:#6fd3a0;--ok-bg:#0f2e1f;--pq:#8ab4ff;--pq-bg:#13254a;--info:#b4bccb;--info-bg:#232833}}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
main{max-width:1100px;margin:0 auto;padding:32px 16px 48px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 8px}h3{font-size:16px;margin:20px 0 6px}
p{margin:6px 0}.muted{color:var(--muted)}code,.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px}
.verdict{margin:20px 0;padding:16px 18px;border-radius:10px;background:var(--card);border-left:5px solid var(--qv);font-size:17px}
.verdict.good{border-left-color:var(--ok)}.verdict.mixed{border-left-color:var(--pq)}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:12px;margin:16px 0}
.card{background:var(--card);border-radius:10px;padding:12px 14px}
.card b{display:block;font-size:24px;line-height:1.2}.card span{color:var(--muted);font-size:13px}
table{width:100%;border-collapse:collapse;margin:8px 0}
th,td{text-align:left;vertical-align:top;padding:7px 8px;border-bottom:1px solid var(--line)}
th{font-size:13px;color:var(--muted);font-weight:600}
td.num{text-align:right;white-space:nowrap}
.wrap{overflow-x:auto}
.badge{display:inline-block;padding:1px 8px;margin:1px 2px 1px 0;border-radius:999px;font-size:12.5px;white-space:nowrap}
.qv{color:var(--qv);background:var(--qv-bg)}.weak{color:var(--weak);background:var(--weak-bg)}
.review{color:var(--review);background:var(--review-bg)}.ok{color:var(--ok);background:var(--ok-bg)}
.pq{color:var(--pq);background:var(--pq-bg)}.info{color:var(--info);background:var(--info-bg)}
details summary{cursor:pointer;color:var(--muted);font-size:13px}
details ul{margin:6px 0 0;padding-left:18px;font-size:13px}
footer{margin-top:40px;padding-top:12px;border-top:1px solid var(--line);color:var(--muted);font-size:13px}
@media print{details{display:block}details>summary{display:none}.verdict,.card{break-inside:avoid}}
"""


def _e(value):
    return html.escape("" if value is None else str(value), quote=True)


def _short(path):
    """'squashfs@0x29d928/usr/sbin/dropbear' -> '/usr/sbin/dropbear'; region names alone stay as they are."""
    shown = re.sub(r"[a-z0-9_]+@0x[0-9a-f]+", "", path or "")
    return shown if shown.strip("/!") else (path or "")


def _size(n):
    for unit in ("bytes", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:,} {unit}" if unit == "bytes" else f"{n:,.1f} {unit}"
        n /= 1024


def _plural(n, noun):
    return noun if n == 1 else noun + "s"


def _badge(name, risk):
    css = "pq" if name in diff.POST_QUANTUM else _RISK_CLASS.get(risk, "info")
    return f'<span class="badge {css}">{_e(name)}</span>'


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
        return "mixed", (f"The post-quantum migration has started ({', '.join(post_quantum)}), but {vulnerable:,} of "
                         f"{items:,} items still use quantum-vulnerable cryptography.")
    if post_quantum:
        return "good", f"Post-quantum cryptography found ({', '.join(post_quantum)}) and no quantum-vulnerable algorithm."
    if vulnerable:
        return "bad", (f"{vulnerable:,} of {items:,} items use quantum-vulnerable cryptography. No post-quantum "
                       f"algorithm was found at {floor} confidence or higher.")
    return "good", f"No quantum-vulnerable cryptography found at {floor} confidence or higher."


def _where(files):
    unique = sorted(set(files), key=_short)
    shown = ", ".join(f'<code title="{_e(p)}">{_e(_short(p))}</code>' for p in unique[:_WHERE])
    return shown + (f' <span class="muted">and {len(unique) - _WHERE} more</span>' if len(unique) > _WHERE else "")


def _cards(data, algos):
    s = data["summary"]
    weak = sorted(n for n, a in algos.items() if a["risk"] == sig.CLASSICALLY_WEAK and not a["signing"])
    post_quantum = sorted(n for n in algos if n in diff.POST_QUANTUM)
    cards = [
        (f"{s['items']:,}", f"items scanned in {s['inputs']} {_plural(s['inputs'], 'input')}"),
        (f"{s['items_using_quantum_vulnerable_crypto']:,}", "items use quantum-vulnerable crypto"),
        (str(len(weak)), _plural(len(weak), "classically weak algorithm") + (f": {', '.join(weak)}" if weak else "")),
        (str(len(post_quantum)), _plural(len(post_quantum), "post-quantum algorithm")
         + (f": {', '.join(post_quantum)}" if post_quantum else "")),
    ]
    return '<div class="cards">' + "".join(f"<div class=\"card\"><b>{_e(big)}</b><span>{_e(small)}</span></div>"
                                          for big, small in cards) + "</div>"


def _risk_tables(algos):
    out = []
    for risk, css, title, explanation in _RISKS:
        rows = sorted((n, a) for n, a in algos.items() if a["risk"] == risk and not a["signing"])
        if not rows:
            continue
        out.append(f'<h3><span class="badge {css}">{_e(title)}</span></h3><p class="muted">{_e(explanation)}</p>')
        out.append('<div class="wrap"><table><tr><th>Algorithm</th><th>Items</th><th>Where</th>'
                   '<th>Recommendation</th></tr>')
        for name, a in rows:
            out.append(f"<tr><td>{_badge(name, risk)}</td><td class=\"num\">{len(set(a['files']))}</td>"
                       f"<td>{_where(a['files'])}</td><td>{_e(a['note'])}</td></tr>")
        out.append("</table></div>")
    signing = sorted((n, a) for n, a in algos.items() if a["signing"])
    if signing:
        out.append("<h3>How the files are signed</h3>")
        out.append('<div class="wrap"><table><tr><th>Signature</th><th>Items</th><th>Where</th></tr>')
        for name, a in signing:
            out.append(f"<tr><td>{_badge(name, a['risk'])}</td><td class=\"num\">{len(set(a['files']))}</td>"
                       f"<td>{_where(a['files'])}</td></tr>")
        out.append("</table></div>")
    return "\n".join(out)


def _policy(data):
    rulebook = data["summary"].get("policy")
    if not rulebook:
        return ""
    out = [f"<h2>{_e(rulebook['name'])}</h2>"]
    if not rulebook["groups"]:
        out.append('<p class="muted">No algorithm the rulebook covers was found.</p>')
    else:
        out.append('<div class="wrap"><table><tr><th>Status</th><th>Algorithm</th><th>Items</th><th>Note</th></tr>')
        for group in rulebook["groups"]:
            css = _POLICY_CLASS.get(group["status"], "info")
            for a in group["algorithms"]:
                out.append(f'<tr><td><span class="badge {css}">{_e(group["status"])}</span></td>'
                           f"<td>{_e(a['algorithm'])}</td><td class=\"num\">{a['items']}</td><td>{_e(a['note'])}</td></tr>")
        out.append("</table></div>")
    return "\n".join(out)


def _evidence(finding):
    rows = []
    for e in finding["evidence"]:
        where = ", ".join(f"0x{o:x}" for o in e["offsets"])
        count = f" ×{e['count']}" if e["count"] > 1 else ""
        rows.append(f"<li>{_e(finding['algorithm'])}: {_e(e['label'])} <span class=\"muted\">({_e(e['kind'])}, "
                    f"{_e(e['confidence'])}{_e(count)}{', at ' + _e(where) if where else ''})</span></li>")
    return "".join(rows)


def _files(data):
    out = ["<h2>Files</h2>"]
    for item in data["inputs"]:
        if len(data["inputs"]) > 1:
            out.append(f"<h3><code>{_e(item['path'])}</code></h3>")
        files = sorted(item["files"], key=lambda f: (
            min((sig.RISK_ORDER.index(x["risk"]) for x in f["findings"]), default=len(sig.RISK_ORDER)),
            _short(f["path"])))
        if not files:
            out.append('<p class="muted">No cryptography found.</p>')
            continue
        out.append('<div class="wrap"><table><tr><th>File</th><th>Recognised as</th><th>Algorithms</th></tr>')
        for f in files:
            badges = "".join(_badge(x["algorithm"], x["risk"]) for x in f["findings"])
            badges += "".join(f'<br><span class="muted">{_e(x["algorithm"])}: used for {_e(x["context"])}</span>'
                              for x in f["findings"] if x.get("context"))
            libs = "".join(f'<br><span class="muted">{_e(name)}: {_e(found)}</span>'
                           for name, found in f["libraries"].items())
            known = _e(f["recognised_as"] or f["file_type"]) + libs
            evidence = (f"<details><summary>evidence</summary><ul>{''.join(_evidence(x) for x in f['findings'])}"
                        f"</ul></details>") if f["findings"] else ""
            duplicate = (f'<br><span class="muted">same content as <code>{_e(_short(f["duplicate_of"]))}</code></span>'
                         if f.get("duplicate_of") else "")
            out.append(f"<tr><td><code title=\"{_e(f['path'])}\">{_e(_short(f['path']))}</code>{duplicate}</td>"
                       f"<td>{known}</td><td>{badges}{evidence}</td></tr>")
        out.append("</table></div>")
    return "\n".join(out)


def _inputs(data):
    out = ["<h2>Inputs</h2>", '<div class="wrap"><table><tr><th>Input</th><th>Type</th><th>Size</th>'
           "<th>Items</th><th>SHA-256</th></tr>"]
    for item in data["inputs"]:
        kind = " · ".join(x for x in (item["firmware"], item["file_type"]) if x)
        size = _size(item["size"]) if item["size"] is not None else ""
        error = f'<br><span class="badge qv">{_e(item["error"])}</span>' if item["error"] else ""
        notes = (f"<details><summary>{len(item['notes'])} note(s)</summary><ul>"
                 + "".join(f"<li>{_e(n)}</li>" for n in item["notes"]) + "</ul></details>") if item["notes"] else ""
        out.append(f"<tr><td><code>{_e(item['path'])}</code>{error}{notes}</td><td>{_e(kind)}</td>"
                   f"<td class=\"num\">{_e(size)}</td><td class=\"num\">{item['items']:,}"
                   f" <span class=\"muted\">({item['items_with_crypto']} with crypto)</span></td>"
                   f"<td class=\"mono\">{_e(item['sha256'] or '')}</td></tr>")
    out.append("</table></div>")
    return "\n".join(out)


def to_html(data):
    """`data`: the dict report.to_json() returns. Returns one self-contained HTML page."""
    algos = _algorithms(data)
    mood, sentence = _verdict(data, algos)
    names = ", ".join(_short(i["path"]).replace("\\", "/").rsplit("/", 1)[-1] for i in data["inputs"][:3])
    more = f" and {len(data['inputs']) - 3} more" if len(data["inputs"]) > 3 else ""
    tool = data["tool"]
    return "\n".join([
        "<!doctype html>",
        '<html lang="en"><head><meta charset="utf-8">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
        '<meta name="viewport" content="width=device-width,initial-scale=1">',
        f"<title>Cryptography report: {_e(names + more)}</title>",
        f"<style>{_CSS}</style></head><body><main>",
        "<h1>Cryptography report</h1>",
        f'<p class="muted">{_e(names + more)} · generated {_e(data["generated"])} · {_e(tool["name"])} '
        f'{_e(tool["version"])} · findings at {_e(data["min_confidence"])} confidence or higher</p>',
        f'<div class="verdict {mood}">{_e(sentence)}</div>',
        _cards(data, algos),
        "<h2>What was found, by risk</h2>",
        _risk_tables(algos) or '<p class="muted">No cryptography found.</p>',
        _policy(data),
        _files(data),
        _inputs(data),
        "<footer><p>pqscan reads the bytes of each file: names, constant tables, instruction-built constants, keys "
        "and certificates. Presence is not use: a linked algorithm may never run, and configuration can narrow "
        "what a program offers. Confidence: high = a distinctive table, key or name; medium = a strong hint"
        + ("; low-confidence mentions are left out of this report." if data["min_confidence"] != "low" else
           "; low = a mention, such as a name in a text file.") + "</p></footer>",
        "</main></body></html>",
    ])
