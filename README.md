# NetLens

Adaptive packet analysis and anomaly detection. NetLens captures live traffic from a
phone connected to your laptop's Wi-Fi hotspot, decodes every protocol header **by hand**,
groups packets into conversations, learns what *normal* looks like for each device, and
raises evidence-backed alerts when behaviour departs from it - then seals those alerts in a
tamper-evident cryptographic ledger.

It works from **metadata only** (addresses, ports, sizes, timing, cleartext handshake fields).
It never decrypts or stores message content.

## Run it

```
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

run_netlens.bat            # double-click: asks for Administrator, starts the dashboard
# or, from an Administrator PowerShell:
python app.py              # opens http://localhost:8765
```

The browser opens the **landing page** (`/`): a scroll-driven tour that animates a packet from raw bytes to a verdict, with the measured results and an honest comparison with Wireshark. **Open dashboard** (`/dashboard`) starts the app, whose **setup wizard** offers three sources - nothing is captured or simulated until you choose:

| Source | What it is |
|---|---|
| **Live capture** | Your own phone's real traffic through the Windows Mobile Hotspot. The wizard checks Administrator rights, Npcap and the hotspot adapter, and tells you exactly what to fix. Every live session is recorded to `captures/*.pcap`. |
| **Simulation** | Clearly-labelled synthetic traffic (no hardware needed) that can stage a port scan, ARP spoof and bandwidth spike on demand. It sends raw bytes through the *real* decoder, rules and ledger. |
| **Replay** | Replays a saved `.pcap`/`.pcapng` - the safety net if the demo room's network fails. |

**Scripted demo (~40 s, for presenting):** in Simulation, Demo guide > *Run the scripted demo* shows every alert type in order - an old smart bulb (weak TLS + plain HTTP), a video spike (*probably normal*), a quiet upload to an unknown server (*worth checking*), a port scan and an ARP spoof (*act now*) - ending with three devices graded A, D and F.

Shortcuts: `python app.py --live [--iface "Local Area Connection* 3"]`, `--sim`, `--pcap file.pcap`, `--list-interfaces`.
Terminal-only mode (same engine): `python main.py --iface "<adapter>"`.

### Running without `run_netlens.bat`
Open **PowerShell as Administrator** (live capture needs it; Simulation and Replay do not), then:

```
cd C:\NetLens
venv\Scripts\activate
python app.py                      # landing page at http://localhost:8765, app at /dashboard
python app.py --live               # start capturing the hotspot immediately
python app.py --sim                # simulation, no hardware needed
```

The landing page is `/`; the app itself is `/dashboard`. If the old page keeps appearing, an earlier NetLens is still holding the port - stop it with `Get-Process python | Stop-Process -Force` (Administrator PowerShell) and start again. NetLens also prints a warning if it had to move to another port.

### Live demo setup (your phone)
1. Windows **Settings → Network & internet → Mobile hotspot → On**; join it from your phone.
2. Start NetLens as Administrator (`run_netlens.bat`), choose **Live capture**, pick the adapter that has `192.168.137.1`.
3. Use apps on the phone. Devices, sites, baselines and alerts appear live. The **Demo Playbook** page is a self-ticking script for presenting.

> Only capture and scan **your own devices** on **your own network**. Staged scans are for testing NetLens against your own laptop.

## What's in the dashboard

| Page | Shows |
|---|---|
| Overview | Live network map (devices → this laptop → organisations), KPIs, throughput with alert markers, detection status |
| Live Feed | One line per packet, decoded by hand; click a row to open it in the Packet Lab |
| Conversations | Flows merged by 5-tuple, named by site (DNS/SNI) and organisation (offline IP table), with encryption posture |
| Devices & Baselines | Per-device learned baseline vs live traffic vs alert threshold; idle-chatter beacon timeline; ARP table |
| Alerts | The three rules in plain English; each alert as rule / host / observed / baseline / threshold, sealed in the ledger |
| Packet Lab | Hex dump coloured by layer; click a field to highlight its bytes; checksums verified |
| Crypto & Integrity | Passive TLS handshake audit (versions, cipher grades, JA3), plaintext findings, and the HMAC-sealed hash-chain ledger with a tamper demo |
| Pipeline | The 8-stage data path with live counters and the real last packet at each stage |
| Demo Playbook | Do / you'll see / say, ticking itself off as NetLens detects each result |
| Security score | An A-F grade per device with every deduction explained and what to do about it; prints as a one-page report for an IT admin |
| Tuning lab | Replays one labelled recording under different detector settings and scores every alert right or wrong: before/after study, one-setting sweeps, held-out check |

Toggle **Help text** in the header to hide/show the plain-language explanations, and use the moon/sun button for the **dark theme** (remembered, shared with the landing page; printed reports always stay light).

## Evidence it works: the Tuning Lab

A detector is only useful if it catches real problems without crying wolf, so the thresholds are *measured*, not guessed. The Tuning Lab replays **one** recording in which every event has a known right answer (7 attacks and 5 harmless-but-unusual events such as a printer-discovery burst or a software update) under different settings, and marks each alert caught / repeat / false.

| | Alerts | False alarms | Attacks caught |
|---|---|---|---|
| Untuned first attempt | 75 | 52 | 7 / 7 |
| Shipped settings (after 6 measured changes) | 8 | 0 | 7 / 7 |
| **Held-out** traffic (5 unseen variations), shipped settings | 40 | 1 | 34 / 35 |
| **Held-out** traffic, untuned | 388 | 269 | 35 / 35 |

- Each tuning step has a measured effect (for example counting only connection attempts removed 26 false alarms by no longer mistaking a DNS server for a scanner).
- "Don't learn from alerts" has a measured trade-off: it keeps a sustained attack flagged for every window (67% to 100%) at the cost of extra repeat alerts, which the 12 s suppression then removes.
- One-setting sweeps show the shipped values sit on a flat plateau (heavy-use multiplier 2.5x to 4x, minimum volume 20 to 100 KB/s), not on an edge. The 40 KB/s volume floor was moved there *because* the lab showed 15 KB/s sat just below the plateau.
- Honest limits: the benchmark is synthetic and says so; it measures trade-offs reproducibly, it does not claim accuracy on every real network. A real recording can be scored the same way by placing a `name.labels.json` file next to it.

## Security score

Each device starts at 100 and loses points only for problems NetLens actually observed - and only in proportion to the evidence:

| Observed | Cost |
|---|---|
| TLS 1.1 or older offered | -40 |
| Actually negotiated a broken cipher / old TLS | -15 |
| Lists an outdated cipher among its options (e.g. 3DES on many phones) - *offered, never used* | -5 |
| Sustained plain HTTP, or any FTP / Telnet / other cleartext | -20 (+5 each extra protocol, cap 10) |
| A brief plain-HTTP request to an unrecognised destination (< 20 packets) | -10 |
| Routine plain-HTTP checks (captive portal, OCSP / certificate lookups) | 0 |
| Port scan | -25 |
| ARP impersonation | -35 (victim -10) |
| Heavy data use **with a red flag** (mostly upload, unrecognised destination, or sustained), per alert, cap 20 | -10 |
| Ordinary heavy use (a game, a video, an update) | 0 - noted as "not counted" |

Grades: A >= 90, B >= 75, C >= 60, D >= 40, F below. There is no hidden weighting: the report prints the table of deductions, each finding comes with what to do, and the limits are stated (it grades only what a passive observer can see; it is not a vulnerability scan). The score and the alert explainer agree: an alert judged "probably normal" does not cost points.

## Explaining alerts, and Student mode

Every alert carries a plain-language **incident explanation** (`detection/explain_alert.py`, rule-based - no ML): a verdict (*probably normal* / *worth checking* / *act now*), what happened with the real numbers and destinations, red flags, what to do for each situation, and how the decision was made. A big provider (Google, Apple, Cloudflare) is never enough on its own to say "probably normal": only a specific recognised app carrying most of the traffic is.

The header's **Student** switch adds teaching on top of the normal screens: step-by-step reasoning and the arithmetic open by default, a concept box per alert (baseline / port / ARP), every "what to do" branch shown, a "try it yourself" link into Simulation, and **Ask NetLens** - an offline helper that answers questions about your alerts, devices and security score and explains terms. It is not a language model: no AI service, no network call, no cost, and it says "I don't know" instead of guessing.

## Architecture

```
capture/      raw frames off the interface (scapy/Npcap), pcap recorder + replay
decoder/      Ethernet, IPv4, TCP, UDP, ARP, DNS, TLS-hello parsed by hand with struct;  explain.py = field-by-field annotation
storage/      SQLite schema + flow tracker + terminal display
enrichment/   offline IP->organisation, DNS/SNI->site, MAC->vendor
baseline/     per-host EWMA of bytes, packets, distinct ports
detection/    bandwidth_hog, port_scan, arp_spoof (explicit thresholds - no ML)
crypto/       tls.py (handshake audit, JA3)   ledger.py (SHA-256 chain + HMAC-SHA256 seal)
engine/       the pipeline as one object, shared by the CLI and the dashboard
sim/          byte-level frame builder + scenario simulator
web/          stdlib-only HTTP server + static single-page dashboard (no CDN, works offline)
```

Data path: `capture -> decode -> flow tracker -> SQLite -> baseline -> detection -> signed ledger -> UI`.

### Detection rules (SRS REQ-25 to REQ-30)
- **bandwidth_hog** - window bytes > 3x the host's own baseline, baseline meaningful (> 1 KB/s) and the host moved at least 40 KB/s (all of these were chosen with the Tuning Lab, see below).
- **port_scan** - distinct destination ports in connection-opening packets >= max(15, 3x baseline). Only SYNs / UDP-to-service-port packets count, so a DNS server answering many clients is *not* a scanner.
- **arp_spoof** - one IP seen with a second MAC; the original binding stays trusted so a sustained spoof keeps firing.
- No alert until a host has 3 learned windows; a window that alerts is *not* learned from; identical alerts inside 12 s are counted, not repeated.

### Cryptography
- **Passive TLS audit** - parses the cleartext ClientHello/ServerHello: version, offered/negotiated cipher, forward secrecy, ALPN, SNI, JA3 fingerprint; grades A-F (RC4, 3DES, export, NULL, TLS <= 1.1 flagged). Nothing is decrypted.
- **Evidence ledger** - `hash[i] = SHA-256(hash[i-1] || alert)`, each signed with `HMAC-SHA256(key)`; the key lives in `storage/.ledger_key`, separate from the database. Edits, deletions, reordering and tail-truncation are detected and located. This gives integrity, not secrecy.

## Honest limits
- A TLS hello split across TCP segments is not reassembled; QUIC and encrypted DNS (DoH / Private Relay) hide names - those flows fall back to organisation-level labels.
- The IP-range and MAC-vendor tables are small, hand-curated, and offline by design.
- ARP spoofing can't be staged safely against a real phone; it is demonstrated in Simulation (and fires live if a second device really claims the gateway IP).
- Thresholds (3x, 15 ports, 40 KB/s) were chosen from measurements on a labelled synthetic benchmark (Tuning Lab); they are defaults, not universal truths.

## Tests
```
python -m pytest        # ~145 tests, ~30 s
```
Covers the decoder, flow tracker, storage, baseline, all three rules, TLS parsing, the ledger (including forged-hash and truncation attacks), the end-to-end engine in deterministic packet time, pcap record/replay, and the web API.

## Team
- Person A: capture/ and decoder/
- Person B: baseline/ and detection/
- Person C: storage/ and the terminal/web interface
- `shared/packet_record.py` is the shared contract - change it only by agreement.
