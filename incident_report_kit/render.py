"""Render the view model to Markdown or a self-contained HTML page."""
from __future__ import annotations

import html

PRIO_COLOR = {"P1": "#d7263d", "P2": "#f46036", "P3": "#e2b33c", "P4": "#2e86ab"}


def _md_cell(s) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


def markdown(m: dict) -> str:
    o = [f"# Incident report {m['id']}: {m['title']}", "",
         f"| Priority | Impact | Urgency | Type | Status | Handler |", "|---|---|---|---|---|---|",
         f"| **{m['priority']}** ({m['sla']}) | {m['impact']} | {m['urgency']} | {m['type']} | {m['status'] or 'open'} | {m['handler'] or '-'} |", ""]
    if m["summary"]:
        o += ["## Executive summary", "", m["summary"], ""]
    mt = m["metrics"]
    o += ["## Key metrics", "", "| Time to detect | Time to contain | Time to resolve | Dwell time |", "|---|---|---|---|",
          f"| {mt['time_to_detect']} | {mt['time_to_contain']} | {mt['time_to_resolve']} | {mt['dwell_time']} |", ""]
    if m["assets"]:
        o += ["## Affected assets", ""] + [f"- {_md_cell(a)}" for a in m["assets"]] + [""]
    o += ["## Timeline (UTC)", "", "| Time | Offset | Event | Source |", "|---|---|---|---|"]
    for e in m["timeline"]:
        flag = f" **[{e['milestone']}]**" if e.get("milestone") else ""
        o.append(f"| {e['_t']:%Y-%m-%d %H:%M} | {e['offset']} | {_md_cell(e['event'])}{flag} | {_md_cell(e.get('source', ''))} |")
    o.append("")
    if m["techniques"]:
        o += ["## MITRE ATT&CK", "", "Kill chain: " + " → ".join(m["tactics_seen"]), "",
              "| Tactic | Technique | Evidence |", "|---|---|---|"]
        o += [f"| {t['tactic']} | [{t['id']}]({t['url']}) {t['name']} | {_md_cell(t['evidence'])} |" for t in m["techniques"]]
        o.append("")
    if m["iocs"]:
        o += ["## Indicators of compromise", "", "| Type | Value (defanged) | Note |", "|---|---|---|"]
        o += [f"| {i['type']} | `{i['defanged']}` | {_md_cell(i['note'])} |" for i in m["iocs"]]
        o.append("")
    if m["root_cause"]:
        o += ["## Root cause", "", m["root_cause"], ""]
    o += ["## Response playbook (NIST SP 800-61)", ""]
    for phase, acts in m["playbook"].items():
        o.append(f"**{phase}**")
        o += [f"- [{'x' if a['done'] else ' '}] {a['action']}" for a in acts]
        o.append("")
    if m["lessons"]:
        o += ["## Lessons learned", ""] + [f"- {x}" for x in m["lessons"]] + [""]
    o.append(f"_Generated {m['generated']} with incident-report-kit. TLP:AMBER unless stated otherwise._")
    return "\n".join(o) + "\n"


CSS = """
body{font:15px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;color:#1f2933;max-width:980px;margin:32px auto;padding:0 20px}
h1{font-size:26px;margin-bottom:4px}h2{font-size:18px;border-bottom:2px solid #e4e7eb;padding-bottom:4px;margin-top:32px}
.badge{display:inline-block;color:#fff;border-radius:6px;padding:2px 10px;font-weight:700}
.meta{color:#616e7c}.cards{display:flex;gap:12px;flex-wrap:wrap}.card{flex:1;min-width:150px;border:1px solid #e4e7eb;border-radius:8px;padding:10px 14px}
.card b{display:block;font-size:20px}table{border-collapse:collapse;width:100%;font-size:14px}
th,td{border-bottom:1px solid #e4e7eb;text-align:left;padding:6px 8px;vertical-align:top}th{background:#f5f7fa}
code{background:#f5f7fa;padding:1px 4px;border-radius:4px}.ms{background:#fff3c4;border-radius:4px;padding:0 4px;font-size:12px}
.chain span{display:inline-block;background:#eef2ff;border:1px solid #c7d2fe;border-radius:14px;padding:2px 10px;margin:2px}
li.done{color:#616e7c;text-decoration:line-through}footer{margin-top:40px;color:#9aa5b1;font-size:12px}
@media print{body{margin:0}}
"""


def html_page(m: dict) -> str:
    e = html.escape
    p = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>{e(m['id'])} {e(m['title'])}</title><style>{CSS}</style></head><body>",
         f"<h1>{e(m['title'])}</h1><p class='meta'>Incident {e(m['id'])} &middot; {e(m['type'])} &middot; status {e(m['status'] or 'open')}"
         f" &middot; handler {e(m['handler'] or '-')}</p>",
         f"<p><span class='badge' style='background:{PRIO_COLOR[m['priority']]}'>{m['priority']}</span> "
         f"impact <b>{e(m['impact'])}</b> &times; urgency <b>{e(m['urgency'])}</b> &middot; {e(m['sla'])}</p>"]
    if m["summary"]:
        p.append(f"<h2>Executive summary</h2><p>{e(m['summary'])}</p>")
    p.append("<h2>Key metrics</h2><div class='cards'>" + "".join(
        f"<div class='card'>{label}<b>{e(m['metrics'][k])}</b></div>" for label, k in
        (("Time to detect", "time_to_detect"), ("Time to contain", "time_to_contain"),
         ("Time to resolve", "time_to_resolve"), ("Dwell time", "dwell_time"))) + "</div>")
    if m["assets"]:
        p.append("<h2>Affected assets</h2><ul>" + "".join(f"<li>{e(str(a))}</li>" for a in m["assets"]) + "</ul>")
    p.append("<h2>Timeline (UTC)</h2><table><tr><th>Time</th><th>Offset</th><th>Event</th><th>Source</th></tr>")
    for ev in m["timeline"]:
        ms = f" <span class='ms'>{e(ev['milestone'])}</span>" if ev.get("milestone") else ""
        p.append(f"<tr><td>{ev['_t']:%Y-%m-%d %H:%M}</td><td>{e(ev['offset'])}</td><td>{e(ev['event'])}{ms}</td><td>{e(ev.get('source', ''))}</td></tr>")
    p.append("</table>")
    if m["techniques"]:
        p.append("<h2>MITRE ATT&amp;CK</h2><p class='chain'>" + " &rarr; ".join(f"<span>{e(t)}</span>" for t in m["tactics_seen"]) + "</p>")
        p.append("<table><tr><th>Tactic</th><th>Technique</th><th>Evidence</th></tr>" + "".join(
            f"<tr><td>{e(t['tactic'])}</td><td><a href='{e(t['url'])}'>{e(t['id'])}</a> {e(t['name'])}</td><td>{e(t['evidence'])}</td></tr>"
            for t in m["techniques"]) + "</table>")
    if m["iocs"]:
        p.append("<h2>Indicators of compromise</h2><table><tr><th>Type</th><th>Value (defanged)</th><th>Note</th></tr>" + "".join(
            f"<tr><td>{e(i['type'])}</td><td><code>{e(i['defanged'])}</code></td><td>{e(i['note'])}</td></tr>" for i in m["iocs"]) + "</table>")
    if m["root_cause"]:
        p.append(f"<h2>Root cause</h2><p>{e(m['root_cause'])}</p>")
    p.append("<h2>Response playbook (NIST SP 800-61)</h2>")
    for phase, acts in m["playbook"].items():
        p.append(f"<h3>{e(phase)}</h3><ul>" + "".join(
            f"<li class='{'done' if a['done'] else ''}'>{'&#9745;' if a['done'] else '&#9744;'} {e(a['action'])}</li>" for a in acts) + "</ul>")
    if m["lessons"]:
        p.append("<h2>Lessons learned</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in m["lessons"]) + "</ul>")
    p.append(f"<footer>Generated {e(m['generated'])} with incident-report-kit &middot; TLP:AMBER unless stated otherwise</footer></body></html>")
    return "\n".join(p)
