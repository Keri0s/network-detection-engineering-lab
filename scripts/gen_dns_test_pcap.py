"""Write a synthetic PCAP of DNS queries to unit-test the DNS behaviour rules.

No network access, no third-party packages: packets are built byte by byte and
written straight to a pcap file. Each test case uses its own source IP so that
Suricata's per-source threshold (track by_src, count 3) is isolated per case.

Usage:
    python scripts/gen_dns_test_pcap.py            # writes pcaps/synthetic_dns_rule_tests.pcap
    python scripts/gen_dns_test_pcap.py --list     # prints the test plan only

The expected results are printed as CSV (case,src,expect_sid,reason) and also
written to logs/tshark/synthetic_dns_rule_tests_expected.csv.
"""
import argparse
import csv
import random
import string
import struct
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PCAP = REPO / "pcaps" / "synthetic_dns_rule_tests.pcap"
EXPECTED = REPO / "logs" / "tshark" / "synthetic_dns_rule_tests_expected.csv"

RESOLVER = "10.10.20.10"          # lab internal resolver (inside HOME_NET 10.10.20.0/24)
QTYPE = {"A": 1, "TXT": 16}
B32 = string.ascii_uppercase + "234567"
B64URL = string.ascii_letters + string.digits + "-_"
rng = random.Random(20261221)     # fixed seed -> reproducible capture


def mixed(n, alphabet=B64URL):
    """Random label of length n that contains at least one upper and one lower letter."""
    while True:
        s = "".join(rng.choice(alphabet) for _ in range(n))
        if any(c.isupper() for c in s) and any(c.islower() for c in s):
            return s


def b32(n):
    while True:
        s = "".join(rng.choice(B32) for _ in range(n))
        if any(c.isalpha() for c in s):
            return s


def lower_alnum(n):
    return "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(n))


# (case id, expected sid or None, reason, qtype, repeats, label factory, parent domain)
CASES = [
    # --- 9000103: mixed-case label >= 32, bsize > 36 -----------------------------------
    ("R1-P1", 9000103, "mixed-case label of exactly 32 under x.io (37 bytes, bsize boundary)", "A", 3, lambda: mixed(32), "x.io"),
    ("R1-P2", 9000103, "63-char Base64url label with - and _", "A", 3, lambda: mixed(63), "exfil-test.example"),
    ("R1-N1", None, "mixed-case label of 31 (one below threshold)", "A", 3, lambda: mixed(31), "exfil-test.example"),
    ("R1-N2", None, "40-char lowercase+digit label (CDN/telemetry shape)", "A", 3, lambda: lower_alnum(40), "exfil-test.example"),
    ("R1-N3", None, "40-char mixed-case label containing + (not valid in R1 charset)", "A", 3, lambda: mixed(20) + "+" + mixed(19), "exfil-test.example"),
    ("R1-N4", None, "valid mixed-case 40 but only 2 queries in 300 s (threshold count 3)", "A", 2, lambda: mixed(40), "exfil-test.example"),
    # --- 9000104: uppercase Base32 label >= 24, bsize > 28 -----------------------------
    ("R2-P1", 9000104, "Base32 label of exactly 24 under x.io (29 bytes, bsize boundary)", "A", 3, lambda: b32(24), "x.io"),
    ("R2-P2", 9000104, "56-char uppercase Base32 label", "TXT", 3, lambda: b32(56), "exfil-test.example"),
    ("R2-N1", None, "Base32 label of 23 (one below threshold)", "A", 3, lambda: b32(23), "exfil-test.example"),
    ("R2-N2", None, "30-char uppercase label containing 0, 1, 8 (not Base32)", "A", 3, lambda: b32(27) + "018", "exfil-test.example"),
    ("R2-N3", None, "24-char label of digits 2-7 only (no letter)", "A", 3, lambda: "".join(rng.choice("234567") for _ in range(24)), "exfil-test.example"),
    ("R2-N4", None, "30-char lowercase Base32 (known evasion, documented in Known)", "A", 3, lambda: b32(30).lower(), "exfil-test.example"),
    # --- DNS 0x20: resolver upstream queries must be ignored (source excludes $DNS_SERVERS)
    ("R1-N5", None, "resolver 10.10.20.10 upstream query, 40-char CDN label with 0x20 case randomization", "A", 3, lambda: dns0x20(lower_alnum(40)), "cdn-test.example"),
    ("R1-P3", 9000103, "control: same 0x20-style label sent by a client (shows the source exclusion is what suppresses R1-N5)", "A", 3, lambda: dns0x20(lower_alnum(40)), "cdn-test.example"),
    ("R2-N5", None, "resolver 10.10.20.10 upstream query, 30-char uppercase Base32-shaped label", "A", 3, lambda: b32(30), "cdn-test.example"),
]

# Cases whose packets are sent by the internal resolver to an external authoritative server.
UPSTREAM = {"R1-N5": ("10.10.20.10", "198.51.100.53"), "R2-N5": ("10.10.20.10", "198.51.100.53")}


def dns0x20(name):
    """Randomize letter case the way a recursive resolver does for DNS 0x20 (anti-spoofing)."""
    while True:
        s = "".join(c.upper() if c.isalpha() and rng.random() < 0.5 else c for c in name)
        if any(c.isupper() for c in s) and any(c.islower() for c in s):
            return s


def ip_bytes(ip):
    return bytes(int(x) for x in ip.split("."))


def checksum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def dns_query(txid, name, qtype):
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)   # RD set, 1 question
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.split(".")) + b"\0"
    return header + qname + struct.pack("!HH", QTYPE[qtype], 1)


def frame(src, dst, sport, payload, ip_id):
    udp_len = 8 + len(payload)
    udp = struct.pack("!HHHH", sport, 53, udp_len, 0) + payload   # UDP checksum 0 = not used (IPv4)
    total = 20 + udp_len
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total, ip_id, 0, 64, 17, 0, ip_bytes(src), ip_bytes(dst))
    ip_hdr = ip_hdr[:10] + struct.pack("!H", checksum(ip_hdr)) + ip_hdr[12:]
    eth = bytes.fromhex("005056010001") + bytes.fromhex("0050560a0a00") + b"\x08\x00"
    return eth + ip_hdr + udp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    args = ap.parse_args()

    plan, packets = [], []
    t0 = 1797000000.0                  # fixed epoch -> reproducible timestamps
    for i, (cid, sid, reason, qtype, reps, label_fn, parent) in enumerate(CASES):
        src, dst = UPSTREAM.get(cid, (f"10.10.20.{150 + i}", RESOLVER))
        plan.append({"case": cid, "src": src, "expect_sid": sid or "", "reason": reason})
        for r in range(reps):
            name = f"{label_fn()}.{parent}"
            ts = t0 + i * 400 + r * 5      # cases 400 s apart, queries 5 s apart (< 300 s window)
            payload = dns_query(0x1000 + i * 16 + r, name, qtype)
            packets.append((ts, frame(src, dst, 40000 + i * 16 + r, payload, 100 + i * 16 + r)))

    EXPECTED.parent.mkdir(parents=True, exist_ok=True)
    with EXPECTED.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=["case", "src", "expect_sid", "reason"])
        w.writeheader()
        w.writerows(plan)
    for p in plan:
        print(f"{p['case']},{p['src']},{p['expect_sid'] or '-'},{p['reason']}")
    if args.list:
        return

    with PCAP.open("wb") as fh:
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))   # pcap, Ethernet
        for ts, data in packets:
            sec, usec = int(ts), int(round((ts - int(ts)) * 1e6))
            fh.write(struct.pack("<IIII", sec, usec, len(data), len(data)) + data)
    print(f"[+] wrote {len(packets)} packets -> {PCAP.relative_to(REPO)}")


if __name__ == "__main__":
    main()
