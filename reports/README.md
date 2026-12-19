# Incident Reports

Investigation reports for the blind captures, written to the SANS PICERL structure (aligned with
NIST SP 800-61) with MITRE ATT&CK mapping and defanged indicators.

| Report | Incident | Affected host | Severity |
| :--- | :--- | :--- | :--- |
| [INC-2026-041](INC-2026-041-delivery-c2.md) | PowerShell stager delivery and TLS C2 beaconing | `10.10.20.34` | High |
| [INC-2026-042](INC-2026-042-dns-exfil.md) | Data exfiltration over DNS TXT queries | `10.10.20.47` | High |

Each report contains: executive summary, UTC timeline, technical analysis, IOCs with Pyramid of
Pain tier, ATT&CK mapping, **tested** detection coverage (Suricata and Wazuh 5.0), PICERL response
steps, lessons learned and limitations.
