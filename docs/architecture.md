# NSM Offline Architecture

This lab runs all packet inspection and intrusion detection in ephemeral, network-isolated Docker containers (`network_mode: "none"`), mounting raw packet captures read-only (`./pcaps:/pcaps:ro`).

## Pipeline Overview

```mermaid
flowchart LR
    PCAP["pcaps/*.pcap (read-only)"] --> TSHARK["tshark / capinfos (Alpine Container)"]
    PCAP --> ZEEK["Zeek Offline Engine"]
    PCAP --> SURI["Suricata IDS + local.rules"]

    TSHARK --> TRIAGE["Packet Forensics & Payload Inspection"]
    ZEEK --> ZLOGS["logs/zeek/ (conn, http, dns, ssl, x509)"]
    SURI --> EVE["logs/suricata/eve.json"]

    EVE --> WAZUH["Wazuh 5.0 (wazuh/): findings + correlation monitors"]
    ZLOGS --> WAZUH
    TRIAGE --> REPORT["reports/ SOC Case Reports (PICERL)"]
    ZLOGS --> REPORT
    EVE --> REPORT
```

## Methodology Alignment

- **SANS PICERL**: Preparation (offline isolated NSM stack), Identification (Zeek metadata + `tshark` deep dive), Containment / Eradication / Recovery recommendations, and Lessons Learned (custom Suricata rules verified at `0` False Positives).
- **Pyramid of Pain**: Custom Suricata signatures prioritize protocol artifacts (HTTP user agent, custom header, URI), TLS certificate and SNI artifacts, and DNS structural patterns over volatile single-IP indicators. JA3/JA4 fingerprints are used during investigation and in the reports; no rule matches on them yet.
- **MITRE ATT&CK**: Findings and detection rules map to relevant techniques (e.g., `T1071`, `T1105`, `T1048`, `T1573`).
