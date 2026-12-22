# Network Detection Engineering Lab

Offline network detection engineering lab: blind PCAP investigations with **Zeek**, **Suricata** and **Wireshark / `tshark`** in network-isolated Docker containers (`network_mode: "none"`), custom detections tested against a clean baseline, SIEM correlation on **Wazuh 5.0**, and incident reports.

> For education and defensive research only. All captures are synthetic and lab-generated; no live malware is included in this repository.

## Objectives

- Triage blind network captures (`.pcap`) using `tshark`/Wireshark and Zeek structured logs (`conn.log`, `http.log`, `dns.log`, `ssl.log`, `x509.log`).
- Author high-signal **Custom Suricata Rules** targeting protocol behaviors and artifacts (Pyramid of Pain) with **0 False Positives** against clean baseline traffic.
- Ship Suricata alerts and Zeek DNS logs into **Wazuh 5.0** (Sigma-based rules, correlation monitors), verified end to end by replaying the captures through a real agent.
- Produce SOC incident investigation reports aligned with **SANS PICERL** and **MITRE ATT&CK**.

## Results

| Check | Result |
| :--- | :--- |
| Custom Suricata rules (`suricata/rules/local.rules`) | 9 rules (IOC + behavior); **0 alerts on `baseline_clean.pcap`**; every lab alert points to the infected host. Regression: `scripts/regression.ps1` |
| DNS rules on public data (CIC-Bell-DNS-EXF-2021) | Lab hex rule: **0 of 28,719** exfil queries (tool uses Base64-style labels). Two new rules designed from this data; see the limits below |
| Synthetic rule unit test | **15/15** boundary and DNS 0x20 cases pass (`scripts/check-synthetic-dns.ps1`, exits 1 on failure) |
| Wazuh 5.0 replay (`wazuh/`) | Baseline → 0 findings, 0 correlation alerts; Case 01 and Case 02 → expected findings, each correlation monitor active for the infected host |
| Reports (`reports/`) | [INC-2026-041](reports/INC-2026-041-delivery-c2.md) delivery + TLS C2; [INC-2026-042](reports/INC-2026-042-dns-exfil.md) DNS exfiltration |

## Directory Structure

```text
network-detection-engineering-lab/
├── compose.yaml                 # Isolated offline Zeek, Suricata, and tshark services
├── docker/tshark/Dockerfile     # Minimal Alpine tshark + jq image
├── docs/architecture.md         # NSM pipeline diagram & methodology notes
├── logs/                        # Per-case Zeek, Suricata, and tshark outputs (git-ignored)
├── pcaps/                       # Lab captures (Cases 01-02 + clean baseline) and SHA256SUMS;
│                                # public datasets are downloaded separately (git-ignored)
├── reports/                     # SOC investigation reports (PICERL & defanged IOCs)
├── scripts/                     # nsm.ps1 (offline container runs), regression and DNS rule tests,
│                                # offline DNS name-feature analysis for truncated captures
├── suricata/
│   └── rules/local.rules        # Custom Suricata detection rules (tested results in comments)
└── wazuh/                       # Wazuh 5.0 content: agent config, Sigma rules, detector,
                                 # correlation monitors, lab scripts (see wazuh/README.md)
```

## Prerequisites

- **Docker Desktop** (Linux containers) with Docker Compose v2+
- *(Optional on host)* **Wireshark / `tshark`** for interactive GUI inspection (`winget install WiresharkFoundation.Wireshark`), or use the built-in `tshark` Docker service.

## Network Scope

- **Monitored Subnet (`HOME_NET`)**: `10.10.20.0/24`
- **Internal DNS Resolver (`DNS_SERVERS`)**: `10.10.20.10` — DNS rules exclude it as a source; pass `-DnsServers` to `scripts/nsm.ps1` for other networks
- **Default Gateway**: `10.10.20.1`

## Datasets

Cases 01–02 and the baseline are **synthetic, hand-built lab** captures.

**Public data (done):** CIC-Bell-DNS-EXF-2021, DNS rules only. Its PCAPs keep only 96 bytes per packet, so Suricata can parse query names of **at most 36 characters**:

- The lab hex rule (`9000101`) matched **0 of 28,719** exfil queries, measured offline on the visible part of each name. The tool encodes data as Base64-style labels.
- Rules `9000103` / `9000104` were **designed on this same data** (in-sample). Their 99.9 % hit rate and 0 matches on 22,105 benign queries are **offline name-feature measurements**, not Suricata runs. `9000103` needs names of ≥ 37 characters, so a Suricata run on these files cannot test it at all.
- Rule logic (length/`bsize` boundaries, character sets, threshold, DNS 0x20 from the resolver) is checked on a generated full-packet capture: 15/15 pass.

**Not yet tested:** Suricata true positives on real, untruncated attack traffic; HTTP/TLS rules on public data (CIC-IDS2017, malware-traffic-analysis.net). Details, licences and SHA-256 hashes: [docs/datasets.md](docs/datasets.md), [pcaps/SHA256SUMS](pcaps/SHA256SUMS).

## Blind Investigation Cases

> Want to try the cases yourself? Start from the PCAPs and Zeek/Suricata, and read `reports/` only after writing your own findings.

| Ticket | Capture File | Description |
| :--- | :--- | :--- |
| `INC-2026-041` | `pcaps/case01_delivery_c2.pcap` | Suspected staged delivery and persistent outbound C2 channel (HTTP/TLS) |
| `INC-2026-042` | `pcaps/case02_dns_exfil.pcap` | Suspected covert data exfiltration over DNS |
| `Baseline FP Check` | `pcaps/baseline_clean.pcap` | Clean corporate baseline traffic for `0 False Positive` rule validation |

## Quick-Start Offline Analysis

Using the PowerShell helper (`scripts/nsm.ps1`):

```powershell
# 1. Inspect capture metadata via containerized capinfos
.\scripts\nsm.ps1 -Tool capinfos -Pcap case01_delivery_c2.pcap

# 2. Run Zeek offline
.\scripts\nsm.ps1 -Tool zeek -Pcap case01_delivery_c2.pcap

# 3. Run tshark queries
.\scripts\nsm.ps1 -Tool tshark -Pcap case01_delivery_c2.pcap -ExtraArgs "-q", "-z", "conv,ip"

# 4. Run Suricata with custom rules (single-threaded for repeatable threshold results)
.\scripts\nsm.ps1 -Tool suricata -Pcap case01_delivery_c2.pcap -ExtraArgs "--runmode","single"

# 5. Tests (both exit 1 on failure)
.\scripts\regression.ps1                                     # expected alerts per capture
python scripts\gen_dns_test_pcap.py; .\scripts\check-synthetic-dns.ps1   # DNS rule unit test
```

Tool versions are pinned by image digest in `compose.yaml`: Zeek 9.0.2, Suricata 8.0.8 (the rules need Suricata 8.0 or later).

Or using `docker compose` directly:

```powershell
docker compose --profile nsm run --rm zeek sh -c "mkdir -p /logs/zeek/case01_delivery_c2 && cd /logs/zeek/case01_delivery_c2 && zeek -C -r /pcaps/case01_delivery_c2.pcap local"
docker compose --profile nsm run --rm suricata --set "vars.address-groups.HOME_NET=[10.10.20.0/24]" --set "vars.address-groups.DNS_SERVERS=[10.10.20.10]" --set "app-layer.protocols.tls.ja3-fingerprints=yes" --set "app-layer.protocols.tls.ja4-fingerprints=yes" -S /rules/local.rules -k none -l /logs/suricata/case01_delivery_c2 -r /pcaps/case01_delivery_c2.pcap
```
