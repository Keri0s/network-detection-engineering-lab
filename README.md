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
| Custom Suricata rules (`suricata/rules/local.rules`) | 7 rules (IOC + behavior); **0 alerts on `baseline_clean.pcap`**; every alert points to the infected host |
| Wazuh 5.0 replay (`wazuh/`) | Baseline → 0 findings, 0 correlation alerts; Case 01 and Case 02 → expected findings, each correlation monitor active for the infected host |
| Reports (`reports/`) | [INC-2026-041](reports/INC-2026-041-delivery-c2.md) delivery + TLS C2; [INC-2026-042](reports/INC-2026-042-dns-exfil.md) DNS exfiltration |

## Directory Structure

```text
network-detection-engineering-lab/
├── compose.yaml                 # Isolated offline Zeek, Suricata, and tshark services
├── docker/tshark/Dockerfile     # Minimal Alpine tshark + jq image
├── docs/architecture.md         # NSM pipeline diagram & methodology notes
├── logs/                        # Per-case Zeek, Suricata, and tshark outputs (git-ignored)
├── pcaps/                       # Blind PCAPs & clean baseline (git-ignored)
├── reports/                     # SOC investigation reports (PICERL & defanged IOCs)
├── scripts/nsm.ps1              # PowerShell helper for offline container runs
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
- **Internal DNS Resolver**: `10.10.20.10`
- **Default Gateway**: `10.10.20.1`

## Datasets

Cases 01–02 and the baseline are **synthetic, hand-built lab** captures. All detection results in this repository were measured on these captures only. **Planned next step:** re-test the detections on public datasets (malware-traffic-analysis.net, CIC-Bell-DNS-EXF-2021, CIC-IDS2017).ffic-analysis.net, CIC-Bell-DNS-EXF-2021, CIC-IDS2017). Sources, licences, safety rules and SHA-256 hashes: [docs/datasets.md](docs/datasets.md), [pcaps/SHA256SUMS](pcaps/SHA256SUMS).

## Blind Investigation Cases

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

# 4. Run Suricata with custom rules
.\scripts\nsm.ps1 -Tool suricata -Pcap case01_delivery_c2.pcap
```

Or using `docker compose` directly:

```powershell
docker compose --profile nsm run --rm zeek sh -c "mkdir -p /logs/zeek/case01_delivery_c2 && cd /logs/zeek/case01_delivery_c2 && zeek -C -r /pcaps/case01_delivery_c2.pcap local"
docker compose --profile nsm run --rm suricata --set "vars.address-groups.HOME_NET=[10.10.20.0/24]" --set "app-layer.protocols.tls.ja3-fingerprints=yes" --set "app-layer.protocols.tls.ja4-fingerprints=yes" -S /rules/local.rules -k none -l /logs/suricata/case01_delivery_c2 -r /pcaps/case01_delivery_c2.pcap
```
