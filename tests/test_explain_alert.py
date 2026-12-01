"""The incident explainer: every alert gets a verdict, a plain-language account and actions."""

from detection.explain_alert import categorise, explain_alert
from sim import frames as F
from sim.scenario import GATEWAY, LAPTOP2, PHONE, SITES, Simulator
from tests.test_engine_e2e import WINDOW, engine, feed, warm_up  # noqa: F401  (fixture re-use)


def _hog(destinations, up=20_000, down=1_800_000, repeats=0):
    return {
        "rule": "bandwidth_hog", "host": "192.168.137.20", "repeats": repeats, "window_seconds": 4.0,
        "evidence": {
            "bytes": up + down, "baseline_bytes": 30_000.0, "multiplier_threshold": 3.0,
            "multiplier_observed": round((up + down) / 30_000, 2), "share_of_window_total_pct": 80.0,
            "window_seconds": 4.0, "destinations": destinations, "bytes_up": up, "bytes_down": down,
        },
    }


def test_chess_com_burst_is_probably_normal_and_says_why():
    x = explain_alert(_hog([["Chess.com", 1_700_000], ["Cloudflare", 100_000]]))
    assert x["verdict"] == "normal"
    assert "online game" in x["headline"] and "Chess.com" in x["headline"]
    assert "x normal" in x["what"] and "Chess.com" in x["what"]
    assert any("40 KB/s" in w for w in x["why"])
    assert x["actions"] and x["concept"]["term"] == "Baseline"


def test_a_big_provider_alone_is_not_probably_normal():
    # The case from a real iPhone session: Google 57%, Apple 41% - the app is not identifiable.
    x = explain_alert(_hog([["Google", 220_000], ["Apple", 160_000], ["firebaseio.com", 8_000]], up=100_000, down=290_000))
    assert x["verdict"] == "check"
    assert "can't tell which app" in x["headline"] and len(x["headline"]) < 110


def test_heavy_upload_to_unknown_destination_is_flagged_for_checking():
    x = explain_alert(_hog([["Unknown", 1_500_000]], up=1_500_000, down=50_000))
    assert x["verdict"] == "check"
    assert any("going OUT" in f for f in x["flags"])
    assert any("can't connect" in f for f in x["flags"])


def test_sustained_burst_is_called_out_even_for_a_known_app():
    x = explain_alert(_hog([["YouTube", 1_800_000]], repeats=5))
    assert x["verdict"] == "check"
    assert any("sustained" in f for f in x["flags"])


def test_scan_of_local_devices_says_act_and_internet_scan_says_check():
    base = {"rule": "port_scan", "host": "192.168.137.30",
            "evidence": {"distinct_ports": 60, "distinct_hosts": 1, "baseline_ports": 2.0, "threshold": 15,
                         "window_seconds": 4.0, "sample_ports": [21, 22, 23], "targets_local": 1}}
    assert explain_alert(base)["verdict"] == "act"
    base["evidence"]["targets_local"] = 0
    assert explain_alert(base)["verdict"] == "check"


def test_arp_spoof_and_unknown_rules_never_raise():
    arp = explain_alert({"rule": "arp_spoof", "host": "10.0.0.1", "evidence": {"ip": "10.0.0.1", "old_mac": "aa", "new_mac": "bb"}})
    assert arp["verdict"] == "act" and "impersonating" in arp["headline"]
    assert explain_alert({"rule": "mystery", "host": "x", "message": "m"})["verdict"] == "check"
    assert explain_alert({"rule": "bandwidth_hog", "host": "x"})["verdict_label"]  # missing evidence is survivable


def test_categorise():
    assert categorise("Chess.com")[0] == "game"
    assert categorise("Unknown") is None and categorise("") is None


def test_engine_records_destinations_direction_and_local_targets(engine):  # noqa: F811
    sim = Simulator(seed=1)
    t = warm_up(engine, sim)
    scan = [
        (t + i * 0.03, F.tcp_frame(LAPTOP2.mac, GATEWAY.mac, LAPTOP2.ip, GATEWAY.ip, 40001, 100 + i, 1, 0, F.TCP_SYN))
        for i in range(60)
    ]
    ip = SITES[1][1]
    hog = [
        (t + 0.2 + i * 0.002, F.tcp_frame(GATEWAY.mac, PHONE.mac, ip, PHONE.ip, 443, 41000, i, 1, F.TCP_ACK, b"x" * 1400))
        for i in range(1300)
    ]
    feed(engine, scan + hog)
    engine.tick(t + WINDOW)
    snap = engine.snapshot()
    by_rule = {a["rule"]: a for a in snap["alerts"]}
    hog_alert, scan_alert = by_rule["bandwidth_hog"], by_rule["port_scan"]
    assert hog_alert["evidence"]["destinations"], "who the device talked to must be in the evidence"
    assert hog_alert["evidence"]["bytes_down"] > hog_alert["evidence"]["bytes_up"]
    assert hog_alert["explain"]["what"] and hog_alert["explain"]["actions"]
    assert scan_alert["evidence"]["targets_local"] == 1
    assert scan_alert["explain"]["verdict"] == "act"


# ---- the data-leak scenario and the encryption-finding explanations ----


def test_data_leak_scenario_is_flagged_as_worth_checking_with_red_flags(engine):  # noqa: F811
    sim = Simulator(seed=1)
    t = warm_up(engine, sim)
    feed(engine, [(t + off, raw) for off, raw in sim._leak_frames(seconds=3.0)])
    engine.tick(t + WINDOW)
    hog = next(a for a in engine.snapshot()["alerts"] if a["rule"] == "bandwidth_hog")
    x = hog["explain"]
    assert x["verdict"] == "check"
    assert any("going OUT" in f for f in x["flags"]) and any("recognise" in f for f in x["flags"])
    assert x["headline"].startswith("Large upload to an unrecognised server")
    assert hog["evidence"]["bytes_up"] > 10 * hog["evidence"]["bytes_down"]


def test_guided_demo_covers_every_alert_type_and_stays_short():
    from sim.scenario import SCENARIOS

    sim = Simulator(seed=1)
    sim.trigger("guided")
    steps = sim.status()["guided"]
    assert [s["scenario"] for s in steps] == ["smart_bulb", "bandwidth_hog", "data_leak", "port_scan", "arp_spoof"]
    assert steps[-1]["at"] <= 40 and all(s["scenario"] in SCENARIOS for s in steps)
    gaps = [b["at"] - a["at"] for a, b in zip(steps[1:], steps[2:])]
    assert min(gaps) >= 8  # the two heavy-use steps are far enough apart that the 12 s alert cooldown cannot merge them: see next line
    assert steps[2]["at"] - steps[1]["at"] >= 13


def test_every_encryption_finding_is_explained_in_plain_language():
    from detection.explain_alert import explain_finding

    for title in ("Unencrypted HTTP traffic", "Unencrypted FTP traffic", "Server negotiated TLS 1.0 with RSA_RC4_128_SHA",
                  "Weak TLS client (TLS 1.2, grade C)", "Weak TLS client (TLS 1.0, grade F)"):
        x = explain_finding({"title": title, "detail": "d"})
        assert x["means"] and x["matters"] and x["todo"] and x["kind"], title
    low = explain_finding({"title": "Weak TLS client (TLS 1.2, grade C)"})
    assert "not an emergency" in low["matters"]          # an offered-only 3DES must not read as an emergency
    assert "password" in explain_finding({"title": "Unencrypted FTP traffic"})["matters"]
    assert explain_finding({"title": "something else", "detail": "x"})["means"] == "x"
