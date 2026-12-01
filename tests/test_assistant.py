"""Ask NetLens: the offline helper answers from stored knowledge and the live session, and admits what it doesn't know."""

import json
import threading
import urllib.request

from assistant.answer import answer
from assistant.knowledge import GLOSSARY, SUGGESTIONS_DEFAULT
from detection.explain_alert import explain_alert
from engine.engine import Engine
from sim.scenario import Simulator


def text(res):
    out = []
    for b in res["blocks"]:
        out.append(b.get("text", "") + " ".join(b.get("items", [])))
    return " ".join(out)


def snap_with(alerts=(), mode="sim", hosts=()):
    alerts = [{**a, "explain": explain_alert(a)} for a in alerts]
    return {"mode": mode, "alerts": alerts, "hosts": list(hosts), "meta": {"self_ips": ["192.168.137.1"]}}


HOG = {"id": 1, "rule": "bandwidth_hog", "host": "192.168.137.20", "repeats": 0, "window_seconds": 4.0,
       "evidence": {"bytes": 1_700_000, "bytes_up": 40_000, "bytes_down": 1_660_000, "baseline_bytes": 50_000.0,
                    "multiplier_observed": 34.0, "multiplier_threshold": 3.0, "destinations": [["Chess.com", 1_600_000]],
                    "window_seconds": 4.0}}


def test_concepts_are_answered_without_any_session():
    for q, expect in [("What is a baseline?", "moving average"), ("what is ARP spoofing", "hardware address"),
                      ("explain port scan", "numbered doors"), ("Does it read my messages?", "never decrypts"),
                      ("what is the 3DES warning", "offered"), ("how does the ledger work", "SHA-256")]:
        res = answer(q, snap_with(mode="idle"))
        assert expect in text(res), (q, res["topic"])
        assert res["source"] == "offline" and res["suggestions"]


def test_every_suggestion_resolves_to_a_real_answer():
    snap = snap_with([HOG])
    for entry in GLOSSARY.values():
        for s in entry.get("related", []):
            assert answer(s, snap, {})["topic"] != "unknown", s
    for s in SUGGESTIONS_DEFAULT:
        assert answer(s, snap, {})["topic"] != "unknown", s


def test_alert_questions_use_the_live_explanation():
    res = answer("why was I flagged?", snap_with([HOG]))
    assert res["topic"] == "alert" and "Chess.com" in text(res) and "34x normal" in text(res)
    verdict = answer("is this dangerous?", snap_with([HOG]))
    assert verdict["topic"] == "verdict" and "Probably not" in text(verdict)
    todo = answer("what should I do?", snap_with([HOG]))
    assert todo["topic"] == "todo" and "Nothing" in text(todo)


def test_questions_about_alerts_with_none_present_are_honest():
    res = answer("why was I flagged", snap_with([]))
    assert res["topic"] == "no-alert" and "nothing to explain" in text(res)
    assert answer("is this safe", snap_with([]))["topic"] == "verdict"


def test_idle_session_is_explained_not_faked():
    assert answer("why is my score low", snap_with(mode="idle"))["topic"] == "no-session"


def test_security_score_questions_list_real_deductions():
    sec = {"devices": [{"ip": "192.168.137.86", "assessed": True, "score": 85, "grade": "B", "good": ["x"],
                        "deductions": [{"points": 5, "title": "Lists an outdated encryption option (not used)",
                                        "detail": "Offered an outdated cipher suite.", "advice": "Update iOS."}]}]}
    snap = snap_with(hosts=[{"ip": "192.168.137.86", "randomized_mac": True, "vendor": "", "packets": 100}])
    why = answer("why is my security score low?", snap, sec)
    assert why["topic"] == "score" and "Phone / modern device" in text(why) and "-5" in text(why)
    better = answer("how do I raise my score?", snap, sec)
    assert "+5" in text(better) and "Update iOS" in text(better)
    how = answer("how is the score calculated?", snap, sec)
    assert how["topic"] == "scoring"


def test_the_encryption_feature_is_explained():
    snap = snap_with(mode="idle")
    page = answer("what is the encryption feature?", snap)
    assert page["topic"] == "encryption_page"
    assert "locked" in text(page) and "never decrypts anything" in text(page) or "only reads the first two steps" in text(page)
    assert "only reads the first two steps" in text(page)
    grades = answer("what do the grades A to F mean?", snap)
    assert grades["topic"] == "grades" and "TLS 1.3" in text(grades) and "TLS 1.1" in text(grades)


def test_unknown_questions_admit_it_instead_of_guessing():
    res = answer("who won the cricket world cup", snap_with())
    assert res["topic"] == "unknown" and "don't have an answer" in text(res)
    assert answer("", snap_with())["topic"] == "empty"
    assert answer("hello", snap_with())["topic"] == "greeting"


def test_ask_endpoint(tmp_path):
    from web.server import App, serve

    eng = Engine(db_path=tmp_path / "a.db", window_seconds=4.0, time_source="wall", key_path=tmp_path / "k")
    httpd, port = serve(App(eng, Simulator(seed=1)), "127.0.0.1", 0)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{port}/api/ask", data=json.dumps({"question": "what is a baseline?"}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            body = json.loads(r.read())
        assert body["topic"] == "baseline" and body["source"] == "offline" and body["blocks"]
    finally:
        httpd.shutdown(); httpd.server_close(); eng.shutdown()
