"""
Turn one alert into a plain-language incident explanation.

An Alert on its own is a rule name and some numbers. A home user needs to know
what happened, why NetLens flagged it, whether it is probably harmless, and what
to do. This module builds that from the alert's own evidence (the numbers, who
the device was talking to during the window, which direction the bytes flowed).

It is deliberately rule-based, like the detectors: no ML, no network calls, every
sentence traceable to a number in the evidence. It never claims to know intent -
the verdict is one of:

    normal  - the evidence fits something ordinary (a game, a video, an update)
    check   - could be ordinary, could not; here is how to tell
    act     - the pattern is what an attack looks like; act first, then verify
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

# (key, what-it-is phrase, label substrings matched case-insensitively)
CATEGORIES: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("game", "an online game", ("chess", "lichess", "steam", "roblox", "epic games", "xbox", "playstation", "riot", "discord", "minecraft")),
    ("video", "video streaming", ("youtube", "netflix", "twitch", "hotstar", "vimeo", "disney", "prime video")),
    ("music", "music streaming", ("spotify", "soundcloud")),
    ("social", "a social app", ("instagram", "facebook", "meta", "tiktok", "snapchat", "whatsapp", "twitter", "reddit")),
    ("call", "a video call", ("zoom", "teams", "webex", "meet")),
    ("sync", "a system update or cloud sync", ("apple", "icloud", "microsoft", "azure", "windows", "dropbox", "onedrive", "google drive")),
    ("cdn", "a big provider that hosts many apps", ("akamai", "cloudflare", "amazon", "aws", "google")),
]

# What an app of this kind typically does on the wire - used for the "why it looks like this" line.
CATEGORY_NOTES = {
    "game": "Game sites send a burst of page assets (images, scripts, piece sets) when you open them, then keep a steady live connection open for moves, chat and ads. Opening one after a quiet spell is a classic reason for a short jump.",
    "video": "Video apps download in large chunks well ahead of what you are watching, so the data arrives in bursts far above an idle phone's normal.",
    "music": "Music apps pre-download songs in the background, which looks like a burst compared with idle.",
    "social": "Feeds pre-load photos and short videos as you scroll, which can spike usage for a few seconds.",
    "call": "A video call sends and receives continuously; starting one is a sharp jump from idle.",
    "sync": "Updates and cloud sync move large files, often automatically while charging or on Wi-Fi, so they can start without you doing anything.",
    "cdn": "These providers serve a huge share of the internet, so this alone does not say which app was responsible.",
}


def categorise(label: str) -> Optional[Tuple[str, str]]:
    low = (label or "").lower()
    if not low or low == "unknown":
        return None
    for key, phrase, needles in CATEGORIES:
        if any(n in low for n in needles):
            return key, phrase
    return None


def _fmt_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.1f} GB"


def _destinations(ev: Dict[str, Any]) -> List[Dict[str, Any]]:
    total = sum(b for _, b in ev.get("destinations", [])) or 0
    out = []
    for label, b in ev.get("destinations", []):
        cat = categorise(label)
        out.append({
            "label": label, "bytes": b,
            "pct": round(b * 100 / total, 1) if total else 0.0,
            "kind": cat[1] if cat else None, "key": cat[0] if cat else None,
        })
    return out


def _bandwidth(a: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    ev = a.get("evidence", {})
    win = float(ev.get("window_seconds") or a.get("window_seconds") or 4.0)
    used, base = float(ev.get("bytes", 0)), float(ev.get("baseline_bytes", 0))
    ratio = float(ev.get("multiplier_observed", 0))
    mult = float(ev.get("multiplier_threshold", 3))
    rate_kb = used / win / 1000
    floor_kb = float(params.get("hog_min_observed_per_s", 40000)) / 1000
    dests = _destinations(ev)
    up, down = float(ev.get("bytes_up", 0)), float(ev.get("bytes_down", 0))
    up_pct = up * 100 / (up + down) if (up + down) else 0.0
    repeats = int(a.get("repeats", 0))
    top = dests[0] if dests else None

    flags: List[str] = []
    if up_pct >= 70 and up >= 200_000:
        flags.append(f"{up_pct:.0f}% of the data was going OUT ({_fmt_bytes(up)}). Normal browsing and games are mostly download; heavy upload means something is sending your data somewhere.")
    if top and not top["kind"] and top["pct"] >= 50:
        flags.append(f"Most of it ({top['pct']:.0f}%) went to {top['label']}, which NetLens can't connect to an app you'd recognise.")
    if repeats >= 3:
        flags.append(f"It kept happening: {repeats} more alert windows followed, so this is sustained, not a one-off burst.")

    # Only a specific, recognised app that carries most of the traffic earns "probably normal".
    # A big provider (Google, Apple, Cloudflare...) hosts thousands of apps, so naming it
    # does not say what the device was doing.
    lead = next((d for d in dests if d["kind"] and d["key"] != "cdn" and d["pct"] >= 50), None)
    if flags:
        verdict = "check"
    elif lead:
        verdict = "normal"
    else:
        verdict = "check"

    who = a.get("host", "the device")
    spread = ", ".join(f"{d['label']} {d['pct']:.0f}%" for d in dests[:3])
    if lead and verdict == "normal":
        headline = f"Probably normal: this looks like {lead['kind']} ({lead['label']})"
    elif lead:
        headline = f"Heavy use that looks like {lead['kind']} ({lead['label']}), but a red flag showed up"
    elif flags and up_pct >= 70 and top:
        target = "an unrecognised server" if top["label"] == "Unknown" else top["label"]
        headline = f"Large upload to {target} ({_fmt_bytes(up)} out) - worth checking"
    elif dests:
        headline = f"Heavy use, but NetLens can't tell which app caused it ({spread})"
    else:
        headline = "A device used far more data than usual, and NetLens can't tell which app"

    what = (f"{who} moved {_fmt_bytes(used)} in {win:g} seconds (about {rate_kb:.0f} KB/s). "
            f"Its learned normal for the same period is {_fmt_bytes(base)}, so this is {ratio:g}x normal.")
    if dests:
        shown = ", ".join(f"{d['label']} ({d['pct']:.0f}%)" for d in dests[:3])
        what += f" Most of the traffic went to: {shown}."
    if up + down:
        what += f" Direction: {100 - up_pct:.0f}% downloaded, {up_pct:.0f}% uploaded."

    why = [
        f"NetLens learned that {who} normally moves about {_fmt_bytes(base)} per {win:g}-second window.",
        f"This window it moved {_fmt_bytes(used)}: {used:,.0f} / {base:,.0f} = {ratio:g}x normal.",
        f"The rule fires above {mult:g}x normal - {ratio:g}x is over that line.",
        f"A second check stops quiet devices tripping the rule: it must also move at least {floor_kb:g} KB/s. {rate_kb:.0f} KB/s clears it.",
    ]

    likely = []
    if lead:
        likely.append({"title": f"Most likely: {lead['kind']}", "text": CATEGORY_NOTES.get(lead["key"], "")})
    elif top and top["key"] == "cdn":
        likely.append({"title": "What the destinations tell you", "text": CATEGORY_NOTES["cdn"] + " Check which app was open on the device when this happened."})
    likely.append({"title": "Also possible", "text": "A large app update, photo or video backup, or a download you started and forgot about."})
    likely.append({"title": "Less likely, but why NetLens flags it", "text": "Malware or a misbehaving app sending data out, or a device being used by someone you did not expect."})

    actions = [
        {"when": "You were using the device for this (a game, a video, a call)", "do": "Nothing. This is ordinary. If it keeps raising alerts for the same thing, it's a sign your normal has shifted - NetLens will adapt as it learns."},
        {"when": "You were not using it", "do": "Check which app is using data: Settings > Mobile data / Battery usage on a phone, Task Manager > Network on a PC. Close or uninstall anything you don't recognise."},
        {"when": "The destination is a name you don't know", "do": "Search the name (for example 'what is <name>'). If it's an advertising, analytics or cloud-backup company that an app of yours uses, it's usually fine; if you can't tell, remove the newest app you installed."},
        {"when": "It's heavy upload you didn't start", "do": "Treat it seriously: disconnect the device from Wi-Fi, run a malware scan, and change passwords for accounts used on it."},
    ]

    concept = {
        "term": "Baseline",
        "text": (f"A baseline is what NetLens has learned is 'usual' for one device. It is an exponentially weighted moving average: each new window counts for "
                 f"{float(params.get('alpha', 0.2)) * 100:.0f}% and everything before it for the rest, so the baseline follows a device's habits slowly. "
                 "An alert means 'unusual for this device', not 'bad'. That is also why the same traffic can be normal for a gaming PC and suspicious for a smart bulb."),
    }
    return dict(verdict=verdict, headline=headline, what=what, why=why, likely=likely, flags=flags,
                actions=actions, concept=concept, destinations=dests)


def _scan(a: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    ev = a.get("evidence", {})
    win = float(ev.get("window_seconds") or a.get("window_seconds") or 4.0)
    ports, hosts = int(ev.get("distinct_ports", 0)), int(ev.get("distinct_hosts", 0))
    base, thr = float(ev.get("baseline_ports", 0)), float(ev.get("threshold", 15))
    local = int(ev.get("targets_local", 0))
    who = a.get("host", "the device")
    sample = ev.get("sample_ports") or []

    flags: List[str] = []
    if local:
        flags.append(f"{local} of the targets were devices on YOUR network, so something inside your Wi-Fi is probing its neighbours.")
    if hosts == 1 and ports >= 40:
        flags.append(f"{ports} ports on a single machine is the pattern of a port scanner, not an app.")
    verdict = "act" if local else "check"
    headline = ("A device on your network is probing other devices' ports" if local
                else "A device tried an unusual number of different ports")
    what = (f"{who} opened connections to {ports} different ports across {hosts} host(s) in {win:g} seconds. "
            f"Its normal is about {max(1, round(base))}.")
    if sample:
        what += f" Ports tried included: {', '.join(str(p) for p in sample[:8])}."
    why = [
        f"NetLens counted only connection-opening packets (TCP SYN, or UDP to a service port) so replies don't count.",
        f"{who} tried {ports} distinct destination ports this window; its learned normal is {base:.1f}.",
        f"The rule fires at the larger of {int(params.get('scan_min_ports', 15))} ports or {float(params.get('scan_multiplier', 3)):g}x normal = {thr:.0f}. {ports} is over it.",
    ]
    likely = [
        {"title": "Most likely", "text": "A port scan - someone (or some program) is checking which doors are open, usually before attacking a service."},
        {"title": "Also possible", "text": "Network tools you ran yourself (Nmap, a printer or device finder), some games and peer-to-peer apps that try many ports, a security scanner built into antivirus."},
    ]
    actions = [
        {"when": "You ran a scanner or network tool", "do": "Nothing - this is NetLens working. Stop the tool to clear it."},
        {"when": "You did not", "do": "Find the device (Devices page shows its address and vendor). Disconnect it from Wi-Fi, then check it for malware and unknown apps."},
        {"when": "Targets are on your own network", "do": "Change the Wi-Fi password and the router admin password, and make sure router firmware is up to date, in case someone has joined."},
    ]
    concept = {"term": "Port", "text": "A port is a numbered 'door' on a device; each service (web, mail, file sharing) listens on one. Scanners knock on many doors quickly to learn which are open. Normal apps use a handful of ports, so trying 15+ in seconds is unusual."}
    return dict(verdict=verdict, headline=headline, what=what, why=why, likely=likely, flags=flags,
                actions=actions, concept=concept, destinations=[])


def _arp(a: Dict[str, Any], params: Dict[str, Any]) -> Dict[str, Any]:
    ev = a.get("evidence", {})
    ip, old, new = ev.get("ip", a.get("host")), ev.get("old_mac", "?"), ev.get("new_mac", "?")
    what = f"The address {ip} first belonged to the device with hardware address {old}. Now a different device, {new}, is also claiming it."
    why = [
        "NetLens remembers which hardware (MAC) address owns each IP address on your network.",
        f"{ip} was bound to {old}; a message arrived claiming {ip} is at {new}.",
        "Two devices should never both own one address - that is how a man-in-the-middle attack redirects your traffic through the attacker.",
    ]
    likely = [
        {"title": "Most likely (if unexpected)", "text": "ARP spoofing: another device is pretending to be this address so traffic flows through it."},
        {"title": "Also possible", "text": "You replaced a network adapter or router, a device restarted and took a new address, or two devices were given the same IP by mistake."},
    ]
    actions = [
        {"when": "You just swapped hardware or restarted the router", "do": "Probably harmless - the old binding went stale. Restart NetLens to relearn."},
        {"when": "Nothing changed", "do": "Disconnect unknown devices. Compare the new hardware address against your router's device list; remove anything you don't own."},
        {"when": "Either way", "do": "Avoid logging into important accounts on this network until it's resolved; make sure sites show HTTPS."},
    ]
    concept = {"term": "ARP", "text": "ARP is how devices on one network find each other: 'who has 192.168.1.1?' - 'I do, at this hardware address'. It has no built-in authentication, so any device can lie. NetLens watches for the lie."}
    return dict(verdict="act", headline="Another device is impersonating an address on your network", what=what, why=why,
                likely=likely, flags=[], actions=actions, concept=concept, destinations=[])


def explain_alert(alert: Dict[str, Any], params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Build the explanation for one alert record (as produced by Engine._emit)."""
    params = params or {}
    rule = alert.get("rule")
    try:
        if rule == "bandwidth_hog":
            out = _bandwidth(alert, params)
        elif rule == "port_scan":
            out = _scan(alert, params)
        elif rule == "arp_spoof":
            out = _arp(alert, params)
        else:
            out = dict(verdict="check", headline="Unusual activity", what=alert.get("message", ""), why=[], likely=[],
                       flags=[], actions=[], concept=None, destinations=[])
    except Exception as exc:  # an explanation must never break the alert feed
        out = dict(verdict="check", headline="Unusual activity", what=alert.get("message", ""), why=[], likely=[],
                   flags=[], actions=[], concept=None, destinations=[], error=str(exc))
    out["verdict_label"] = {"normal": "Probably normal", "check": "Worth checking", "act": "Act now"}[out["verdict"]]
    return out


def explain_finding(finding: Dict[str, Any]) -> Dict[str, str]:
    """
    Plain-language account of one Encryption & Proof finding: what it is, why it
    matters, what to do. Findings come from the cleartext TLS handshake or from
    traffic that carried no encryption at all - NetLens never decrypts anything.
    """
    title = finding.get("title", "")
    if title.startswith("Unencrypted"):
        kind = title.replace("Unencrypted ", "").replace(" traffic", "")
        sensitive = kind not in ("HTTP",)
        return {
            "kind": "not locked",
            "means": f"This device sent {kind} data with no encryption at all - like a postcard instead of a sealed letter. Anyone on the same Wi-Fi who is listening can read it.",
            "matters": ("This protocol commonly carries passwords or commands, so it is a real risk." if sensitive else
                        "Plain web pages can show what you browse and any form you fill in. A brief routine check (captive portal, certificate lookup) is harmless; a long session or a login over HTTP is not."),
            "todo": "Use the https:// version of the site or the encrypted version of the service (SFTP/SSH instead of FTP/Telnet). Never type a password on an http:// page.",
        }
    if title.startswith("Server negotiated"):
        return {
            "kind": "weak lock in use",
            "means": "The device and the server actually agreed to use an outdated or broken way of locking the connection. This is the serious kind of weak-encryption finding, because it was really used, not just listed.",
            "matters": "Attackers have known ways to break these older methods, so someone on the network could potentially read or alter that connection.",
            "todo": "Stop using that service from this device until the vendor fixes it, and update the device or app. If it can't be updated, keep it off your main Wi-Fi.",
        }
    if title.startswith("Weak TLS client"):
        severe = "grade F" in title
        return {
            "kind": "old lock offered" if not severe else "very old lock",
            "means": ("The device is willing to use TLS 1.1 or older, which is deprecated and breakable." if severe else
                      "At the start of the connection the device listed an outdated lock option (such as 3DES) among its choices. The server picks the strongest option both support, so it was almost certainly not used."),
            "matters": ("A device that still speaks TLS 1.1 or older can be talked into weak encryption by an attacker." if severe else
                        "Low risk: it is only a listed option, and many phones keep it for compatibility with old servers. NetLens notes it (5 points off the security score) but it is not an emergency."),
            "todo": ("Update the device's firmware, or replace it. Until then, put it on a guest network." if severe else
                     "Install the latest OS update; newer versions usually drop the old option. No other action needed."),
        }
    return {"kind": "note", "means": finding.get("detail", ""), "matters": "", "todo": ""}
