"""
What the Ask-NetLens helper knows, written once and checked by tests.

Every entry is plain data: a title, the words people use for it, a short answer,
an optional longer one, and where to look in the app. The helper is NOT a
language model - it matches the question against these entries and against the
live session, and says so when it has no answer. That keeps it offline, free,
instant, and incapable of inventing facts about your network.
"""

from __future__ import annotations

from typing import Dict, List

# id -> entry.  keywords are matched against the lower-cased question; a keyword
# with a space is a phrase and counts double.
GLOSSARY: Dict[str, dict] = {
    "netlens": {
        "title": "What NetLens is",
        "keywords": ["what is netlens", "what does netlens", "netlens do", "this project", "this app", "purpose", "use case", "why netlens"],
        "short": "NetLens watches the traffic of devices on your Wi-Fi hotspot, learns what is normal for each one, and tells you in plain language when something is not - without installing anything on those devices and without reading what you send.",
        "more": "It works from metadata only (who talked to whom, how much, when, and the unencrypted handshake fields). Every alert shows its evidence and is sealed in a tamper-evident log.",
        "where": "#/pipeline",
        "related": ["How does it work?", "What is a baseline?", "Does it read my messages?"],
    },
    "privacy": {
        "title": "Does NetLens read my messages?",
        "keywords": ["read my message", "not see", "cannot see", "can not see", "limits", "limitations", "private", "privacy", "see my passwords", "see what i type", "content", "spy", "decrypt", "see my chats", "metadata"],
        "short": "No. It never decrypts anything and never stores message content. It sees only metadata: addresses, ports, packet sizes, timing, and the cleartext parts of connection set-up (like which site a connection is for).",
        "more": "Encrypted traffic (HTTPS, most apps) stays unreadable. The only content NetLens can see is traffic that is not encrypted at all, and it reports that as a finding rather than storing it.",
        "where": "#/crypto",
        "related": ["What is HTTPS?", "What is cleartext?"],
    },
    "how": {
        "title": "How NetLens works",
        "keywords": ["how does it work", "how does netlens work", "pipeline", "how it works", "stages", "data path", "architecture"],
        "short": "Packets are captured, decoded by hand (Ethernet, IP, TCP/UDP, DNS, TLS), grouped into conversations, counted into 4-second windows per device, compared with that device's learned baseline, and any departure becomes an alert sealed in the ledger.",
        "where": "#/pipeline",
        "related": ["What is a baseline?", "What is a window?", "What is the ledger?"],
    },
    "baseline": {
        "title": "Baseline",
        "keywords": ["baseline", "ewma", "normal", "learn", "learned", "learning", "moving average", "what is usual"],
        "short": "A baseline is what NetLens has learned is usual for one device: its typical bytes, packets and distinct ports per window. It is a moving average, so each new window counts 20% and history counts 80%.",
        "more": "A device needs 3 windows before its baseline counts (until then NetLens says it is still learning). A window that raised an alert is not learned from, so an attack cannot teach NetLens that it is normal.",
        "where": "#/devices",
        "related": ["Why was I flagged?", "What is a window?", "What is a false alarm?"],
    },
    "window": {
        "title": "Window",
        "keywords": ["window", "interval", "4 second", "four second"],
        "short": "A window is a slice of time (4 seconds by default) in which NetLens totals each device's traffic. Every rule compares one window with the device's baseline.",
        "related": ["What is a baseline?", "What is bandwidth?"],
    },
    "bandwidth": {
        "title": "Heavy data use (bandwidth_hog)",
        "keywords": ["bandwidth", "heavy data", "data use", "hog", "excess packet", "packet flow", "too much data", "download", "spike", "burst", "3x", "three times"],
        "short": "This rule fires when a device moves more than 3x its own normal amount of data in one window AND at least 40 KB/s. Both conditions are needed: a quiet device doing something small should not count, and a busy device doing its usual thing should not either.",
        "more": "A game opening, a video starting or an app update all look like this. That is why the alert comes with a verdict and destinations rather than an accusation.",
        "where": "#/alerts",
        "related": ["Why was I flagged?", "Is this dangerous?", "What is a false alarm?"],
    },
    "portscan": {
        "title": "Port scan",
        "keywords": ["port scan", "scanning", "scanner", "nmap", "probing", "probe"],
        "short": "A port scan is one device knocking on many numbered doors (ports) of another to find which are open - usually the first step of an attack. NetLens flags a device that opens connections to 15+ different ports (and 3x its normal) in one window.",
        "more": "Only connection-opening packets count, so a server replying to many clients is not mistaken for a scanner (a mistake the Tuning Lab measured and removed).",
        "where": "#/alerts",
        "related": ["What is a port?", "Is this dangerous?"],
    },
    "port": {
        "title": "Port",
        "keywords": ["what is a port", "port number", "ports", "port 443", "port 80"],
        "short": "A port is a numbered door on a device. Each service listens on one: 443 is secure web (HTTPS), 80 is plain web (HTTP), 53 is DNS. An address finds the device; the port finds the service.",
        "related": ["What is a port scan?", "What is HTTPS?"],
    },
    "arp": {
        "title": "ARP and ARP spoofing",
        "keywords": ["arp", "spoof", "spoofing", "impersonat", "man in the middle", "mitm", "gateway", "poison"],
        "short": "ARP is how devices on one network find each other: 'who has 192.168.1.1?' - 'I do, at this hardware address'. It has no authentication, so a device can lie. ARP spoofing is lying about owning someone else's address (often the router's) so their traffic flows through the liar.",
        "more": "NetLens remembers who owns each address and alerts when a second hardware address claims one. A swapped network card looks identical, so it shows old and new addresses as evidence.",
        "where": "#/alerts",
        "related": ["What is a MAC address?", "Is this dangerous?"],
    },
    "mac": {
        "title": "MAC address",
        "keywords": ["mac address", "mac", "hardware address", "randomised", "randomized", "private address", "vendor"],
        "short": "A MAC address is a device's hardware address on the local network (6 pairs like aa:bb:cc:...). The first half identifies the maker. Modern phones use a random one per network ('private address') so they cannot be tracked between networks - NetLens labels these 'Phone / modern device'.",
        "related": ["What is an IP address?", "What is ARP?"],
    },
    "ip": {
        "title": "IP address",
        "keywords": ["ip address", "what is ip", "192.168", "private ip", "local ip", "public ip"],
        "short": "An IP address is a device's logical address. 192.168.x.x / 10.x.x.x are private (only meaningful inside your network); everything else is on the internet. Your hotspot gives phones 192.168.137.x and the laptop 192.168.137.1.",
        "related": ["What is a MAC address?", "What is DNS?"],
    },
    "dns": {
        "title": "DNS",
        "keywords": ["dns", "domain name", "lookup", "doh", "private relay", "name resolution"],
        "short": "DNS is the internet's phone book: it turns 'chess.com' into an IP address. NetLens reads DNS answers to label traffic with site names. Encrypted DNS (DoH, iCloud Private Relay) hides those names, so such traffic falls back to the organisation that owns the address.",
        "related": ["What is an SNI?", "Why is a destination 'Unknown'?"],
    },
    "unknown_dest": {
        "title": "Why is a destination 'Unknown'?",
        "keywords": ["unknown", "unrecognised", "cant identify", "can't identify", "no name", "org table"],
        "short": "NetLens identifies destinations offline from a small hand-built table of well-known organisations plus the names it saw in DNS or TLS. Anything outside both is 'Unknown'. That does not mean bad - it means NetLens cannot name it. Searching the IP or domain name usually settles it.",
        "related": ["What is DNS?", "Is this dangerous?"],
    },
    "tls": {
        "title": "TLS / HTTPS",
        "keywords": ["tls", "https", "ssl", "encrypt", "encryption", "lock icon", "secure connection", "handshake", "client hello"],
        "short": "TLS is the encryption behind HTTPS. Before encrypting, the two sides exchange a short cleartext handshake (their TLS version and supported ciphers). NetLens reads only that handshake to grade the connection - it never sees the encrypted data afterwards.",
        "where": "#/crypto",
        "related": ["What is a cipher?", "What is JA3?", "What is cleartext?"],
    },
    "encryption_page": {
        "title": "The Encryption & Proof page",
        "keywords": ["encryption feature", "encryption page", "encryption and proof", "crypto page", "crypto feature", "encryption part", "what does the encryption", "encryption section"],
        "short": "It answers two questions. (1) Is the traffic on my network locked (encrypted) or readable? NetLens judges this from the plain-text start of each secure connection - it never decrypts anything. (2) Can I trust the alerts? Each alert is sealed in a chain that shows if anyone edited it later.",
        "more": "The connection lifecycle: the device says hello and lists the locks it supports (readable), the server picks one (readable), they agree on secret keys (hidden), then all data is locked. NetLens only reads the first two steps, which is enough to grade the lock A to F without seeing any content.",
        "where": "#/crypto",
        "related": ["What do the grades A to F mean?", "What is the ledger?", "Does it read my messages?"],
    },
    "grades": {
        "title": "TLS grades A to F",
        "keywords": ["tls grade", "grades a to f", "grade a to f", "what do the grades", "grade c", "grade f", "grade b", "grade a"],
        "short": "A = TLS 1.3 (modern, best). B = TLS 1.2 (good). C = the device lists an outdated lock option among its choices but did not use it (low risk; many phones do this). F = TLS 1.1 or older (deprecated and breakable). The grade describes the lock, not the website's content.",
        "where": "#/crypto",
        "related": ["What is the 3DES warning?", "Why is my security score low?"],
    },
    "cipher": {
        "title": "Cipher suite (and the 3DES warning)",
        "keywords": ["cipher", "3des", "sweet32", "rc4", "broken encryption", "weak encryption", "outdated encryption", "offered"],
        "short": "A cipher suite is a recipe for encrypting a connection. A device's opening message lists the recipes it supports. Many phones still list an old one (3DES) for compatibility, but the server picks the strongest shared one, so it is almost never actually used.",
        "more": "NetLens separates 'offered' (small deduction, low priority) from 'actually negotiated' (a real problem). In your security score, the first costs 5 points.",
        "where": "#/crypto",
        "related": ["Why is my security score low?", "What is TLS?"],
    },
    "ja3": {
        "title": "JA3 fingerprint",
        "keywords": ["ja3", "fingerprint"],
        "short": "JA3 is a hash of how a program starts a TLS connection (versions, ciphers, extensions). Different apps and libraries have different fingerprints, so it can recognise software without reading any content.",
        "where": "#/crypto",
        "related": ["What is TLS?"],
    },
    "sni": {
        "title": "SNI",
        "keywords": ["sni", "server name"],
        "short": "SNI (Server Name Indication) is the site name a device sends in the clear at the start of an HTTPS connection, so one server can host many sites. NetLens reads it to label conversations.",
        "related": ["What is DNS?", "What is TLS?"],
    },
    "cleartext": {
        "title": "Cleartext / unencrypted traffic",
        "keywords": ["cleartext", "unencrypted", "plain http", "http without", "plaintext", "not encrypted", "http traffic"],
        "short": "Cleartext traffic is sent without encryption, so anyone on the path can read it. Plain HTTP, FTP and Telnet are examples. A short routine check (captive portal, certificate lookup) is harmless; a sustained plain-HTTP session or any FTP/Telnet is worth fixing.",
        "where": "#/crypto",
        "related": ["Why is my security score low?", "What is HTTPS?"],
    },
    "ledger": {
        "title": "The tamper-evident ledger",
        "keywords": ["ledger", "fake", "faked", "forge", "forged", "hash chain", "hmac", "sealed", "tamper", "signature", "evidence log", "blockchain", "seal"],
        "short": "Each alert is sealed into a chain: every entry's fingerprint is SHA-256 of the previous fingerprint plus the alert, then signed with a secret key. Edit, delete or reorder an entry and verification fails and shows where. It proves the log was not changed afterwards; it does not hide it.",
        "where": "#/crypto",
        "related": ["Can alerts be faked?"],
    },
    "falsealarm": {
        "title": "False alarms and tuning",
        "keywords": ["false alarm", "false positive", "crying wolf", "tuning", "threshold", "accuracy", "how accurate", "tuning lab", "sensitiv"],
        "short": "A false alarm is an alert on harmless behaviour. NetLens's settings were measured, not guessed: the Tuning Lab replays labelled traffic and counts right and wrong alerts. Untuned: 52 false alarms; shipped settings: 0, all 7 attacks still caught. On unseen variations: 34/35 attacks caught with 1 false alarm.",
        "more": "The benchmark is synthetic and says so; it shows trade-offs reproducibly, not accuracy on every network.",
        "where": "#/tuning",
        "related": ["Why was I flagged?", "What is a baseline?"],
    },
    "scoring": {
        "title": "How the security score works",
        "keywords": ["how is the score", "how score", "scoring", "points", "deduction", "grade scale", "a to f"],
        "short": "Every device starts at 100 and loses points only for problems NetLens actually observed - nothing hidden. A (90+), B (75+), C (60+), D (40+), F below. The table of deductions is on the Security score page.",
        "where": "#/security",
        "related": ["Why is my security score low?", "How do I raise my score?"],
    },
    "hotspot": {
        "title": "Hotspot and live capture",
        "keywords": ["hotspot", "npcap", "administrator", "admin rights", "live capture", "interface", "adapter", "wireshark"],
        "short": "Live capture sees your phone's traffic because the phone routes through your laptop's Mobile Hotspot. It needs Administrator rights (to read the network adapter) and the Npcap driver. Simulation and Replay need neither.",
        "where": "#/demo",
        "related": ["What are Simulation and Replay?"],
    },
    "modes": {
        "title": "Simulation, Replay and Live",
        "keywords": ["simulation", "replay", "pcap", "demo mode", "source", "sim mode"],
        "short": "Live captures your real hotspot traffic. Simulation generates clearly-labelled synthetic traffic and can stage a port scan, ARP spoof or traffic spike on demand - it goes through the real decoder and rules. Replay plays back a saved .pcap file.",
        "where": "#/demo",
        "related": ["How does it work?"],
    },
    "student": {
        "title": "Student mode",
        "keywords": ["student mode", "student", "learning mode", "this mode", "ask netlens"],
        "short": "Student mode adds teaching on top of the normal screens: alerts open with the step-by-step reasoning and the arithmetic, a concept box explains the idea behind each alert, every 'what to do' branch is shown, there is a 'try it yourself' link to stage it in Simulation, and this helper.",
        "related": ["How does it work?", "What is a baseline?"],
    },
}

SUGGESTIONS_DEFAULT: List[str] = [
    "Why was I flagged?",
    "Is this dangerous?",
    "Why is my security score low?",
    "What is a baseline?",
    "What should I do?",
]
