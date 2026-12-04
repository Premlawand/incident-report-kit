"""Validate an incident JSON and derive everything a report needs."""
from __future__ import annotations

import re
from datetime import datetime

from .knowledge import GENERIC_PLAYBOOK, LEVELS, PLAYBOOKS, PRIORITY, PRIORITY_SLA, TACTIC_ORDER, TECHNIQUES

REQUIRED = ("id", "title", "type", "impact", "urgency", "timeline")
MILESTONES = ("start", "detected", "contained", "resolved")


class IncidentError(ValueError):
    pass


def _dt(s: str) -> datetime:
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).replace(tzinfo=None)
    except (ValueError, AttributeError):
        raise IncidentError(f"bad timestamp '{s}' (use ISO 8601, e.g. 2026-11-20T02:10:00Z)") from None


def _dur(a: datetime | None, b: datetime | None) -> str:
    if not a or not b:
        return "n/a"
    mins = int((b - a).total_seconds() // 60)
    if mins < 0:
        return "n/a"
    d, rem = divmod(mins, 1440)
    h, m = divmod(rem, 60)
    return " ".join(p for p in (f"{d}d" if d else "", f"{h}h" if h else "", f"{m}m" if m or not (d or h) else "") if p)


def defang(v: str) -> str:
    v = re.sub(r"^http", "hxxp", v, flags=re.I)
    return v.replace(".", "[.]") if re.search(r"[a-z0-9]\.[a-z0-9]", v, re.I) and not re.fullmatch(r"[a-f0-9]{32,64}", v, re.I) else v


def validate(inc: dict) -> list[str]:
    errs = [f"missing field '{k}'" for k in REQUIRED if k not in inc]
    for k in ("impact", "urgency"):
        if k in inc and str(inc[k]).lower() not in LEVELS:
            errs.append(f"{k} must be one of {', '.join(LEVELS)}")
    for i, ev in enumerate(inc.get("timeline", [])):
        if "time" not in ev or "event" not in ev:
            errs.append(f"timeline[{i}] needs 'time' and 'event'")
        else:
            try:
                _dt(ev["time"])
            except IncidentError as e:
                errs.append(f"timeline[{i}]: {e}")
        if ev.get("milestone") and ev["milestone"] not in MILESTONES:
            errs.append(f"timeline[{i}]: milestone must be one of {', '.join(MILESTONES)}")
    for t in inc.get("mitre", []):
        tid = t if isinstance(t, str) else t.get("id", "")
        if not re.fullmatch(r"T\d{4}(\.\d{3})?", tid):
            errs.append(f"bad ATT&CK id '{tid}'")
    return errs


def build(inc: dict) -> dict:
    """Return a view model with derived fields (priority, metrics, ATT&CK chain, playbook)."""
    errs = validate(inc)
    if errs:
        raise IncidentError("; ".join(errs))
    impact, urgency = inc["impact"].lower(), inc["urgency"].lower()
    priority = PRIORITY.get((impact, urgency), "P4")

    timeline = sorted(({**e, "_t": _dt(e["time"])} for e in inc["timeline"]), key=lambda e: e["_t"])
    ms = {m: next((e["_t"] for e in timeline if e.get("milestone") == m), None) for m in MILESTONES}
    ms["start"] = ms["start"] or timeline[0]["_t"]
    t0 = ms["start"]
    for e in timeline:
        e["offset"] = "T+" + _dur(t0, e["_t"])

    techniques = []
    for t in inc.get("mitre", []):
        tid = t if isinstance(t, str) else t["id"]
        note = "" if isinstance(t, str) else t.get("evidence", "")
        tactic, name = TECHNIQUES.get(tid, TECHNIQUES.get(tid.split(".")[0], ("Unknown", "")))
        techniques.append({"id": tid, "tactic": tactic, "name": name or "(not in local lookup)", "evidence": note,
                           "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"})
    techniques.sort(key=lambda t: TACTIC_ORDER.index(t["tactic"]) if t["tactic"] in TACTIC_ORDER else 99)

    iocs = []
    for i in inc.get("iocs", []):
        iocs.append({"type": i.get("type", "?"), "value": i["value"], "defanged": defang(i["value"]),
                     "note": i.get("note", "")})

    playbook = PLAYBOOKS.get(inc["type"].lower(), GENERIC_PLAYBOOK)
    done = {a.lower() for a in inc.get("actions_done", [])}
    pb = {phase: [{"action": a, "done": a.lower() in done} for a in acts] for phase, acts in playbook.items()}

    return {
        **{k: inc.get(k, "") for k in ("id", "title", "type", "status", "summary", "root_cause", "reporter", "handler")},
        "impact": impact, "urgency": urgency, "priority": priority, "sla": PRIORITY_SLA[priority],
        "assets": inc.get("assets", []), "timeline": timeline, "iocs": iocs, "techniques": techniques,
        "tactics_seen": [t for t in TACTIC_ORDER if any(x["tactic"] == t for x in techniques)],
        "metrics": {"time_to_detect": _dur(ms["start"], ms["detected"]),
                    "time_to_contain": _dur(ms["detected"], ms["contained"]),
                    "time_to_resolve": _dur(ms["detected"], ms["resolved"]),
                    "dwell_time": _dur(ms["start"], ms["contained"])},
        "playbook": pb, "lessons": inc.get("lessons_learned", []),
        "generated": datetime.now().strftime("%Y-%m-%d %H:%M"),
    }
