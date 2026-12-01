"""
Ask NetLens: an offline helper that answers questions from NetLens's own
knowledge (assistant.knowledge) and from the live session (alerts, devices,
security score).

It is deliberately NOT a language model. No network call, no API key, no cost,
and it cannot invent facts: an answer is either a stored explanation, or built
from numbers NetLens measured, or an honest "I don't know that - here is what I
can answer". It matches by intent first (questions about *your* data), then by
glossary keyword.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

from assistant.knowledge import GLOSSARY, SUGGESTIONS_DEFAULT

Block = Dict[str, Any]


def _p(text: str) -> Block:
    return {"t": "p", "text": text}


def _ul(items: List[str]) -> Block:
    return {"t": "ul", "items": items}


def _h(text: str) -> Block:
    return {"t": "h", "text": text}


def _link(text: str, href: str) -> Block:
    return {"t": "link", "text": text, "href": href}


def _norm(q: str) -> str:
    return re.sub(r"\s+", " ", (q or "").lower().replace("’", "'")).strip()


def _has(q: str, *patterns: str) -> bool:
    return any(re.search(p, q) for p in patterns)


def _kw_hit(q: str, kw: str) -> bool:
    return re.search(r"\b" + re.escape(kw) + r"(?:s|es|ing|ed|ion)?\b", q) is not None


# ------------------------------------------------------------------ helpers


def _device_name(ip: str, snap: dict) -> str:
    meta = snap.get("meta") or {}
    if ip in (meta.get("self_ips") or []) or ip.endswith(".137.1"):
        return "This laptop"
    host = next((h for h in snap.get("hosts", []) if h["ip"] == ip), None)
    if host:
        if host.get("randomized_mac"):
            return "Phone / modern device"
        vendor = host.get("vendor") or ""
        if vendor and "Unknown" not in vendor:
            return f"{vendor} device"
    return "Device"


def _pick_alert(snap: dict, alert_id: Optional[int]) -> Optional[dict]:
    alerts = snap.get("alerts") or []
    if alert_id is not None:
        found = next((a for a in alerts if a.get("id") == alert_id), None)
        if found:
            return found
    return alerts[0] if alerts else None


def _no_session(snap: dict) -> Optional[Dict[str, Any]]:
    if snap.get("mode") in (None, "idle"):
        return {
            "blocks": [_p("Nothing is running yet, so there is no live data to talk about. Choose a source with the Source button: Simulation needs no hardware and can stage an attack for you to study."),],
            "suggestions": ["What is Simulation?", "What is a baseline?", "How does it work?"], "topic": "no-session",
        }
    return None


# ------------------------------------------------------------- live answers


def _about_alert(snap: dict, alert_id: Optional[int]) -> Dict[str, Any]:
    alert = _pick_alert(snap, alert_id)
    if not alert:
        return {"blocks": [_p("No alert has fired in this session, so there is nothing to explain yet. That is a normal state: NetLens only speaks up when a device departs from its own baseline."),
                           _p("To see one, switch to Simulation and stage a scenario from the Demo guide.")],
                "suggestions": ["What is a baseline?", "What is a port scan?"], "topic": "no-alert"}
    x = alert.get("explain") or {}
    who = _device_name(alert["host"], snap)
    blocks: List[Block] = [_h(f"{x.get('verdict_label', 'Alert')}: {x.get('headline', alert.get('message', ''))}")]
    total = len(snap.get("alerts") or [])
    if total > 1 and alert_id is None:
        blocks.append(_p(f"This is the most recent of {total} alerts; the others are on the Alerts page."))
    blocks.append(_p(f"{who} ({alert['host']}): {x.get('what', alert.get('message', ''))}"))
    if x.get("flags"):
        blocks.append(_p("Red flags the evidence shows:")); blocks.append(_ul(x["flags"]))
    if x.get("why"):
        blocks.append(_p("How NetLens decided:")); blocks.append(_ul(x["why"]))
    if x.get("actions"):
        a = x["actions"][0]
        blocks.append(_p(f"If {a['when'][0].lower() + a['when'][1:]}: {a['do']}"))
    blocks.append(_p("NetLens shows evidence, not intent - it cannot see what you were doing on the device."))
    return {"blocks": blocks, "suggestions": ["Is this dangerous?", "What should I do?", "What is a baseline?"], "topic": "alert"}


def _verdict(snap: dict, alert_id: Optional[int]) -> Dict[str, Any]:
    alerts = snap.get("alerts") or []
    if not alerts:
        return {"blocks": [_p("Nothing has been flagged in this session. That means no device left its learned normal - it does not prove the network is secure, only that NetLens saw nothing unusual.")],
                "suggestions": ["How does it work?", "What can NetLens not see?"], "topic": "verdict"}
    alert = _pick_alert(snap, alert_id)
    x = alert.get("explain") or {}
    counts: Dict[str, int] = {}
    for a in alerts:
        v = (a.get("explain") or {}).get("verdict", "check")
        counts[v] = counts.get(v, 0) + 1
    blocks: List[Block] = []
    v = x.get("verdict")
    if v == "act":
        blocks.append(_p("This one deserves action now. " + x.get("headline", "")))
    elif v == "normal":
        blocks.append(_p("Probably not. " + x.get("headline", "") + ". The evidence fits something ordinary."))
    else:
        blocks.append(_p("Not clearly either way - worth a quick check. " + x.get("headline", "")))
    if x.get("flags"):
        blocks.append(_ul(x["flags"]))
    blocks.append(_p(f"Across all {len(alerts)} alert(s): {counts.get('act', 0)} urgent, {counts.get('check', 0)} worth checking, {counts.get('normal', 0)} probably normal."))
    blocks.append(_p("'Probably normal' is a judgement from the evidence (where the data went, which direction, how often) - NetLens cannot know your intent, so use the 'what to do' steps if it does not match what you were doing."))
    return {"blocks": blocks, "suggestions": ["Why was I flagged?", "What should I do?"], "topic": "verdict"}


def _what_to_do(snap: dict, alert_id: Optional[int]) -> Dict[str, Any]:
    alert = _pick_alert(snap, alert_id)
    if not alert or not (alert.get("explain") or {}).get("actions"):
        return {"blocks": [_p("There is no alert to act on right now. If you want a general habit: keep devices updated, use HTTPS, and check the Security score page for anything NetLens graded down.")],
                "suggestions": ["Why is my security score low?", "How do I raise my score?"], "topic": "todo"}
    x = alert["explain"]
    blocks: List[Block] = [_h(f"What to do about: {x['headline']}")]
    blocks.append(_ul([f"{a['when']}: {a['do']}" for a in x["actions"]]))
    return {"blocks": blocks, "suggestions": ["Is this dangerous?", "Why was I flagged?"], "topic": "todo"}


def _score(snap: dict, sec: dict, improve: bool = False, low_question: bool = False) -> Dict[str, Any]:
    devices = [d for d in (sec or {}).get("devices", []) if d.get("assessed")]
    if not devices:
        return {"blocks": [_p("No device has been observed long enough to grade yet (it needs about 30 packets). Let it run a little longer.")],
                "suggestions": ["How is the score calculated?"], "topic": "score"}
    blocks: List[Block] = []
    for d in sorted(devices, key=lambda d: d["score"]):
        name = _device_name(d["ip"], snap)
        lost = 100 - d["score"]
        blocks.append(_h(f"{name} ({d['ip']}): {d['grade']}, {d['score']}/100"))
        if not d["deductions"]:
            blocks.append(_p("Nothing was deducted - no weak encryption, no unencrypted data, no suspicious behaviour observed."))
            continue
        if improve:
            blocks.append(_p(f"To raise it, in order of impact (the score only records what was observed this session):"))
            blocks.append(_ul([f"+{x['points']} - {x['title']}: {x['advice']}" for x in sorted(d["deductions"], key=lambda x: -x["points"])]))
        else:
            blocks.append(_p(f"It lost {lost} point(s) from 100:"))
            blocks.append(_ul([f"-{x['points']}  {x['title']}: {x['detail']}" for x in d["deductions"]]))
            if d.get("good"):
                blocks.append(_p("What it did well: " + " ".join(d["good"])))
    blocks.append(_p("Every deduction is something NetLens actually observed. It is not a vulnerability scan, and a score describes this session, not the device forever."))
    blocks.append(_link("Open the Security score page", "#/security"))
    if low_question and min(d["score"] for d in devices) >= 90:
        blocks.insert(0, _p("Good news first: nothing is scoring low right now - every graded device is an A."))
    return {"blocks": blocks, "suggestions": ["How do I raise my score?", "What is the 3DES warning?", "Why was I flagged?"], "topic": "score"}


def _devices(snap: dict) -> Dict[str, Any]:
    hosts = snap.get("hosts") or []
    if not hosts:
        return {"blocks": [_p("No devices have been seen yet. Connect a phone to the hotspot and open an app, or start a Simulation.")], "suggestions": ["How does it work?"], "topic": "devices"}
    rows = []
    for h in hosts:
        base = h.get("baseline") or {}
        state = "baseline learned" if base.get("ready") else "still learning its normal"
        top = (h.get("top_sites") or [[None]])[0][0] if h.get("top_sites") else None
        rows.append(f"{_device_name(h['ip'], snap)} - {h['ip']} - {h['packets']} packets, {state}" + (f", most used: {top}" if top else ""))
    return {"blocks": [_p(f"{len(hosts)} device(s) seen on the network so far:"), _ul(rows), _link("Open the Devices page", "#/devices")],
            "suggestions": ["What is a baseline?", "Why is my security score low?"], "topic": "devices"}


# ------------------------------------------------------------------ glossary


def _glossary(q: str) -> Optional[Dict[str, Any]]:
    best, best_score = None, 0
    for key, entry in GLOSSARY.items():
        score = 0
        for kw in entry["keywords"]:
            if _kw_hit(q, kw):
                score += 3 if " " in kw else 1
        if score > best_score:
            best, best_score = key, score
    if not best:
        return None
    e = GLOSSARY[best]
    blocks: List[Block] = [_h(e["title"]), _p(e["short"])]
    if e.get("more"):
        blocks.append(_p(e["more"]))
    if e.get("where"):
        blocks.append(_link("Show me in NetLens", e["where"]))
    return {"blocks": blocks, "suggestions": e.get("related", SUGGESTIONS_DEFAULT), "topic": best}


def _unknown() -> Dict[str, Any]:
    topics = ", ".join(e["title"] for e in list(GLOSSARY.values())[:10])
    return {
        "blocks": [
            _p("I don't have an answer for that - I'm not a general chatbot. I answer from what NetLens knows and from your live session, and I would rather say so than guess."),
            _p("Things I can help with: why an alert fired, whether it is dangerous, what to do, why a device's security score is what it is, who is on your network, and concepts such as " + topics + "."),
        ],
        "suggestions": SUGGESTIONS_DEFAULT, "topic": "unknown",
    }


# --------------------------------------------------------------------- entry


def answer(question: str, snap: dict, sec: Optional[dict] = None, alert_id: Optional[int] = None) -> Dict[str, Any]:
    """Return {"blocks": [...], "suggestions": [...], "topic": str, "source": "offline"}."""
    q = _norm(question)
    sec = sec or {}
    result: Optional[Dict[str, Any]] = None

    if not q:
        result = {"blocks": [_p("Ask me about an alert, a device, your security score, or a concept like baselines, ports or ARP.")],
                  "suggestions": SUGGESTIONS_DEFAULT, "topic": "empty"}
    elif _has(q, r"^(hi|hello|hey|yo)\b", r"^thanks?\b", r"^thank you"):
        result = {"blocks": [_p("Hi! Ask me why something was flagged, whether it is dangerous, what to do, or what a term means.")],
                  "suggestions": SUGGESTIONS_DEFAULT, "topic": "greeting"}
    elif _has(q, r"\b(score|grade|rating|rated)\b") and _has(q, r"how (is|are|do you|does).*(calculat|work|decid|comput|made)", r"scale|bands"):
        result = _glossary(q)
    elif _has(q, r"\b(score|grade|rating|rated)\b"):
        result = _no_session(snap) or _score(snap, sec, improve=_has(q, r"\b(raise|improve|increase|better|fix|boost|higher|up)\b", r"how (do|can) i"))
    elif _has(q, r"\b(raise|improve|increase|boost)\b.*\b(score|grade)\b"):
        result = _no_session(snap) or _score(snap, sec, improve=True)
    elif _has(q, r"what should i do", r"what do i do", r"next step", r"how (do|can|should) i (fix|handle|respond|stop)", r"\bfix (it|this)\b", r"what (now|next)"):
        result = _no_session(snap) or _what_to_do(snap, alert_id)
    elif _has(q, r"\b(safe|danger|dangerous|worry|worried|serious|hacked|hack|attack|attacked|malware|virus|compromised|threat|bad|harmless|normal|okay|ok)\b") and _has(q, r"\b(is|am|are|should|does|do|was|this|it|my|that)\b") and not _has(q, r"what is (a|an) "):
        result = _no_session(snap) or _verdict(snap, alert_id)
    elif _has(q, r"why (was|did|is|am|were)\b.*(flag|alert|warn|error|red|high|raised|fire|trigger)", r"what happened", r"(the|this|that|latest|last|my) (alert|error|warning)", r"explain (this|the|that|my)", r"why.*(alert|flagged)", r"chess"):
        result = _no_session(snap) or _about_alert(snap, alert_id)
    elif _has(q, r"\b(who|which|what) (is|are|devices?).*(network|connected|hotspot|on my)", r"\bmy devices\b", r"\b(list|show) (the )?devices\b", r"who'?s (on|connected)"):
        result = _no_session(snap) or _devices(snap)
    if result is None:
        result = _glossary(q)
    if result is None:
        result = _unknown()
    result["source"] = "offline"
    return result
