# INC-2026-041 — PowerShell Stager Delivery and TLS C2 Beaconing

| Field | Value |
| :--- | :--- |
| Incident ID | INC-2026-041 |
| Classification | Malware delivery + command and control (confirmed) |
| Severity | **High** — active C2 channel from a Finance workstation |
| Status | Analysis complete; containment and eradication recommended (lab) |
| Affected asset | `10.10.20.34` (`00:50:56:10:20:34`), self-reported as `WKSTN-FIN-04`, user `CORP\j.miller` |
| Evidence | `case01_delivery_c2.pcap` — SHA-256 `a6545f73f236ad7658d404517f2574cd2b5971c22a5fb024fdf6feaeed839478` |
| Analyst / date | Kerios — 2026-12-18 |
| Method | Offline, network-isolated containers: Zeek 9.0.2, Suricata 8.0.8, TShark 4.2.5; SIEM check on Wazuh 5.0.0 |

> All indicators are defanged (`hxxp`, `[.]`). The capture is synthetic lab traffic; IP addresses are
> RFC 5737 documentation ranges. All times are UTC on 2026-12-09.

---

## 1. Executive summary

Workstation `10.10.20.34` used Windows PowerShell to download a 525-byte script from
`hxxp://cdn-pkg-update[.]xyz:8080`, then registered with the same server using a fake Internet
Explorer 6 / Windows XP user agent and a custom `X-Beacon-Id` header. The server answered with a
new C2 host (`sync-edge-metrics[.]net`) and a 45-second beacon interval. Over the next ~10 minutes
the host opened **14 TLS sessions** to `203[.]0[.]113[.]88:443` at a mean interval of **44.9 s**.
The C2 server presented a **self-signed certificate** whose CN does not match the SNI. One session
(the 9th) carried about twice the usual data, consistent with a tasking exchange.

No other internal host contacted this infrastructure in the three available captures. Endpoint
evidence was not available, so execution of the script on the host is **inferred**, not observed.

**Recommended now:** isolate `10.10.20.34`, block the two server IPs and both domains at the egress,
reset the credentials of `CORP\j.miller`, and reimage the workstation after endpoint triage.

---

## 2. Timeline

| Time (UTC) | Event | Source |
| :--- | :--- | :--- |
| 00:01:35.000 | DNS query `cdn-pkg-update[.]xyz` via internal resolver `10.10.20.10` | EVE `dns` |
| 00:01:35.088 | `GET /static/v2/patch-manifest.ps1` to `198[.]51[.]100[.]42:8080`, UA `WindowsPowerShell/5.1.19041.3031` → `200`, 525 bytes, file name `upd_agent.ps1` | EVE `http`, Zeek `files.log` |
| 00:01:39.241 | `POST /api/v1/telemetry/register`, UA `MSIE 6.0; Windows NT 5.1; SV1`, header `X-Beacon-Id: 7f3a9c12`, Base64 JSON body with host, user and OS | EVE `http`, TShark |
| 00:01:39.267 | Response: `{"status":"enrolled","c2_host":"sync-edge-metrics[.]net","interval_sec":45,"jitter_sec":2}` (defanged) | TShark |
| 00:01:41.789 | DNS query `sync-edge-metrics[.]net` | EVE `dns` |
| 00:01:41.881 | TLS session 1 to `203[.]0[.]113[.]88:443` (SNI `sync-edge-metrics[.]net`) | Zeek `conn.log`, `ssl.log` |
| 00:07:40.425 | TLS session 9: 1290 / 1460 bytes (others: 629–661 / 1055–1087) | Zeek `conn.log` |
| 00:11:25.334 | TLS session 14 (last in capture) | Zeek `conn.log` |

---

## 3. Technical analysis

### 3.1 Delivery (HTTP, port 8080)
- The request uses the **default Windows PowerShell user agent** and fetches a `.ps1` file from an
  external host on a non-standard port. The script is a Base64-wrapped stager (lab simulation);
  it was decoded statically only and never executed.
- File hashes (Zeek `files.log`):

| File | Size | MD5 | SHA-256 |
| :--- | :--- | :--- | :--- |
| `upd_agent.ps1` (URI `patch-manifest.ps1`) | 525 B | `b531e16e65ed5b9c1cd57b1885b77b4c` | `cb9d256ac3cd2f122be195c541a9ad786f832f2e2114cca2eb0ac73b74236909` |

### 3.2 Registration (HTTP, port 8080)
- **User-agent contradiction**: the same host sent a PowerShell 5.1 UA four seconds earlier, then
  claimed to be IE 6 on Windows XP. The implant hard-codes this UA.
- **Custom header** `X-Beacon-Id: 7f3a9c12`: absent from all baseline traffic (baseline uses only
  `Accept`, `Connection`, `Host`, `User-Agent`, `Content-Length`, `Content-Type`).
- **Body** (Base64 JSON, decoded statically):
  `{"host":"WKSTN-FIN-04","user":"CORP\\j.miller","os":"Windows 11 Enterprise","build":"sim-implant-2.4"}`.
  This is attacker-controlled data. Confirm the host name and user with DHCP, AD or EDR records
  before acting on them.
- The response hands over the C2 host and beacon settings (45 s, jitter 2 s).

### 3.3 TLS C2 channel (port 443)
| Artifact | Value | Why it matters |
| :--- | :--- | :--- |
| Certificate | `subject == issuer` = `C=XX, O=SelfSignedOps, CN=relay-node-09.local`; Zeek `validation_status = self signed certificate` | Self-signed cert on an Internet host |
| SNI vs CN | SNI `sync-edge-metrics[.]net` ≠ CN `relay-node-09.local`; Zeek `sni_matches_cert = F` (only these 14 sessions) | Certificate not issued for the name requested |
| JA3 | `bd9c3adc163ab9928a864c241f1b7226` | Client TLS stack differs from every baseline client (all 24 baseline sessions share one JA3) |
| JA4 | `t12d040200_e4b63e3f2854_f4125e9158f5` | More stable than JA3 (sorted ciphers/extensions) |
| Timing | 14 sessions, interval 43.2–46.9 s, mean 44.9 s | Matches the configured 45 s ± 2 s |
| Volume | Session 9: 1290 / 1460 B vs typical 629–661 / 1055–1087 B | Likely tasking or result upload |

Port 443 does not mean benign. Every C2 finding above comes from TLS metadata, without decryption.

### 3.4 Scoping
Retro-hunt with the IOC rules (sid 9000003–9000005) across all three captures: only `10.10.20.34`
contacted the delivery or C2 infrastructure. `baseline_clean.pcap` produced 0 alerts.

---

## 4. Indicators of compromise

| Type | Indicator (defanged) | Pyramid of Pain tier |
| :--- | :--- | :--- |
| Domain | `cdn-pkg-update[.]xyz` | Domain names |
| Domain | `sync-edge-metrics[.]net` | Domain names |
| IPv4 | `198[.]51[.]100[.]42` (TCP 8080, delivery) | IP addresses |
| IPv4 | `203[.]0[.]113[.]88` (TCP 443, C2) | IP addresses |
| URL | `hxxp://cdn-pkg-update[.]xyz:8080/static/v2/patch-manifest.ps1` | Network artifacts |
| URL | `hxxp://cdn-pkg-update[.]xyz:8080/api/v1/telemetry/register` | Network artifacts |
| SHA-256 | `cb9d256ac3cd2f122be195c541a9ad786f832f2e2114cca2eb0ac73b74236909` | Hash values |
| User agent | `Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1; SV1)` from a Windows 11 host | Network artifacts |
| HTTP header | `X-Beacon-Id` | Network artifacts / Tools |
| Certificate | `CN=relay-node-09.local, O=SelfSignedOps, C=XX` (self-signed) | Network artifacts |
| JA3 / JA4 | `bd9c3adc163ab9928a864c241f1b7226` / `t12d040200_e4b63e3f2854_f4125e9158f5` | Tools |
| Behavior | TLS beacon every ~45 s to a self-signed, SNI-mismatched server | TTPs |

---

## 5. MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Command and Control | T1105 Ingress Tool Transfer | `.ps1` downloaded over HTTP 8080 |
| Execution | T1059.001 PowerShell (**inferred**) | PowerShell UA on the download; no endpoint telemetry |
| Command and Control | T1071.001 Web Protocols | HTTP registration, HTTPS beacons |
| Command and Control | T1132.001 Standard Encoding | Base64 registration body and stager |
| Command and Control | T1573.002 Asymmetric Cryptography | TLS C2 channel |
| Resource Development | T1587.003 Digital Certificates | Attacker-generated self-signed certificate |

---

## 6. Detection coverage (tested)

### 6.1 Suricata (`suricata/rules/local.rules`, Suricata 8.0.8, `--runmode single`)
| SID | Type | Logic | baseline | case01 |
| :--- | :--- | :--- | :--- | :--- |
| 9000001 | Behavior | PowerShell UA **and** `.ps1` URI to external host | 0 | 1 |
| 9000002 | Behavior | IE6/WinXP UA **and** `X-Beacon-Id:` header | 0 | 1 |
| 9000003 | IOC | `http.host` = delivery domain (`dotprefix` + `endswith`) | 0 | 2 |
| 9000004 | IOC | `tls.sni` = C2 domain, `threshold limit 1/300 s` | 0 | 2 (14 sessions) |
| 9000005 | IOC | Cert subject and issuer = `relay-node-09.local`, server → client | 0 | 2 (14 sessions) |

### 6.2 Wazuh 5.0.0 (replay through a real agent, `wazuh/`)
- Findings: **high × 6** (IOC rules, standard "Malware or trojan detected"), **medium × 2**
  (SOC-LAB behavior rule), informational × 2 (standard "uncategorized", accepted duplicate).
- Correlation monitor "multi-stage activity from one host" (≥ 2 distinct Case 01 SIDs in 15 min):
  **ACTIVE for `10.10.20.34`**.
- Baseline replay: 0 findings, 0 monitor alerts.

### 6.3 Not covered by Suricata (handled elsewhere)
- Generic self-signed detection (`subject == issuer`) and SNI/CN mismatch: Zeek `ssl.log`
  (`validation_status`, `sni_matches_cert`).
- Beacon periodicity: Zeek `conn.log` interval analysis; not automated in this lab.

---

## 7. Response (SANS PICERL)

### Preparation
- Offline NSM stack in Docker with `network_mode: "none"`, captures mounted read-only; payloads
  decoded statically only.
- Clean baseline capture kept for false-positive testing of every rule.

### Identification
- Zeek metadata first (`http.log`, `ssl.log`, `x509.log`, `conn.log`), then packet-level
  confirmation in TShark, then Suricata EVE for SNI / certificate / JA3 / JA4 in one record.
- Scope confirmed with IOC retro-hunt: one host.

### Containment
1. **Isolate `10.10.20.34`**: EDR network isolation or quarantine VLAN / switch-port shutdown.
   Isolation stops the C2 even if the attacker rotates infrastructure.
2. **Block the infrastructure for every host**, not only the infected one, so other implants cannot
   reach it. Example Cisco IOS extended ACL on the inside interface (pattern; follow the
   read-first / change-window / rollback steps in the `cisco-ios-patterns` skill):
   Device syntax needs the raw addresses (RFC 5737 lab ranges), so they are not defanged here:
   ```text
   ip access-list extended INCIDENT-041-EGRESS
    10 deny ip any host 198.51.100.42 log
    20 deny ip any host 203.0.113.88 log
    30 permit ip 10.10.20.0 0.0.0.255 any
   !
   interface GigabitEthernet0/1
    ip access-group INCIDENT-041-EGRESS in
   ```
   Verify with `show ip access-lists INCIDENT-041-EGRESS` hit counters, not by removing the ACL.
3. **Sinkhole both domains** on resolver `10.10.20.10` (DNS RPZ) and block them by domain/SNI on the
   proxy or NGFW. IP blocks alone are the easiest layer to evade.

### Eradication
- Endpoint triage before reimage: PowerShell logs (4104 script block), scheduled tasks, Run keys,
  services, files named `upd_agent.ps1` or matching the SHA-256 above.
- Reimage `10.10.20.34`. Reset the password and revoke sessions/tokens of `CORP\j.miller`.

### Recovery
- Return the host to the network after reimage. Keep IOC rules 9000003–9000005 enabled
  (`review_after 2027-01-17`) and watch for re-contact.
- Confirm containment: ACL hit counters and RPZ logs show no new attempts from any host.

### Lessons learned
1. **Egress filtering**: a workstation reached an Internet host on TCP 8080. Allow Internet web
   traffic only through the proxy on 80/443.
2. **TLS metadata is enough**: self-signed certificate, SNI/CN mismatch and an unknown JA4 exposed
   the C2 without decryption. Add Zeek `validation_status` / `sni_matches_cert` to the SIEM.
3. **Classtype drives SIEM severity**: in Wazuh 5.0 the standard Suricata rules set the finding level
   from the classtype text, not from Suricata priority. Rule metadata must be chosen with the SIEM in mind.
4. **Correlate stages in the SIEM**: the three stages used three TCP flows, which Suricata `flowbits`
   cannot link. The Wazuh monitor links them by host.

---

## 8. Limitations
- Synthetic lab capture; no endpoint, proxy or authentication logs. Host and user identity come from
  the implant's own registration message.
- The script content was decoded statically only; its on-host behavior is not observed.
- Behavioral rules were tested against one small baseline. Re-test on public datasets before
  production use (see `docs/datasets.md`).

## Appendix — Reproduction
```powershell
.\scripts\nsm.ps1 -Tool zeek -Pcap case01_delivery_c2.pcap
.\scripts\nsm.ps1 -Tool suricata -Pcap case01_delivery_c2.pcap -ExtraArgs "--runmode","single"
.\scripts\nsm.ps1 -Tool tshark -Pcap case01_delivery_c2.pcap -ExtraArgs "-Y","http.request","-T","fields","-e","http.request.method","-e","http.request.uri","-e","http.user_agent"
```
