# INC-2026-042 — Data Exfiltration over DNS TXT Queries

| Field | Value |
| :--- | :--- |
| Incident ID | INC-2026-042 |
| Classification | Data exfiltration (confirmed, complete) |
| Severity | **High** — HR/Finance/DevOps records and internal tokens left the network |
| Status | Analysis complete; containment, credential rotation and notification recommended (lab) |
| Affected asset | `10.10.20.47` (`00:50:56:10:20:47`) |
| Evidence | `case02_dns_exfil.pcap` — SHA-256 `e30997ebe58b00f1e4a2d46dd233d432e0a83c1a46ee39d4f337981244464bf3` |
| Analyst / date | Kerios — 2026-12-18 |
| Method | Offline, network-isolated containers: Zeek 9.0.2, Suricata 8.0.8, TShark 4.2.5; SIEM check on Wazuh 5.0.0 |

> All indicators are defanged (`[.]`). The capture is synthetic lab traffic. All times are UTC on
> 2026-12-09. Exfiltrated secrets are redacted in this report.

---

## 1. Executive summary

Workstation `10.10.20.47` encoded **151 bytes** of internal data as hexadecimal and sent it inside
the names of **9 DNS `TXT` queries** under `metrics-relay-cdn[.]info`, through the internal resolver
`10.10.20.10`. The session lasted about **19 seconds**. The attacker's name server acknowledged
every piece (`ready`, `ok:00` … `ok:06`, `done`), so the transfer is **confirmed complete**.

The data was a CSV with 3 employee records (Finance, HR, DevOps) and their internal tokens. Treat
those tokens as compromised. No other host queried this domain in the three available captures.
How the host was compromised is **not visible** in this capture.

**Recommended now:** sinkhole the domain on the resolver, isolate `10.10.20.47`, rotate the three
exposed tokens and notify the data owners.

---

## 2. Timeline

| Time (UTC) | Event | Resolver answer (TXT, TTL 0) |
| :--- | :--- | :--- |
| 01:00:35.000 | `init.sess47.metrics-relay-cdn[.]info` (session open) | `ready` |
| 01:00:37.194 | Fragment `00` | `ok:00` |
| 01:00:39.203 | Fragment `01` | `ok:01` |
| 01:00:41.765 | Fragment `02` — **Suricata behavior alert (3rd match)** | `ok:02` |
| 01:00:44.136 | Fragment `03` | `ok:03` |
| 01:00:46.718 | Fragment `04` | `ok:04` |
| 01:00:49.189 | Fragment `05` | `ok:05` |
| 01:00:51.400 | Fragment `06` (last data) | `ok:06` |
| 01:00:53.967 | `fin.sess47.metrics-relay-cdn[.]info` (session close) | `done` at 01:00:53.975 |

Fragments were 2.0–2.6 s apart. **Each fragment left the network when its query was sent**, so
blocking after fragment `06` would not have prevented any loss.

---

## 3. Technical analysis

### 3.1 Protocol behavior
- **Query structure**: `<seq>.<hex label>[.<hex label>].sess47.metrics-relay-cdn[.]info`.
  Fragments `00`–`05` carry two 24-character hex labels (82-character names); fragment `06` carries
  one 14-character label. All labels stay below the 63-character limit of RFC 1035.
- **Record type**: `TXT` for all 9 queries; the attacker server answers with short acknowledgements.
- **DNS answer TTL = 0** on all 9 answers (prevents caching, so every query reaches the attacker).
  All 80 answers in the baseline have TTL 300.
- **Path**: host → internal resolver `10.10.20.10:53` → recursion → attacker authoritative server.
  The infected host never talks to an external DNS server directly.

### 3.2 Distinguishing exfil from legitimate traffic
| Group | Record type | Longest label | Characters | Queries under one parent |
| :--- | :--- | :--- | :--- | :--- |
| Legitimate TXT (`_dmarc`, `_domainkey`, `_acme-challenge`, SPF) | TXT | ≤ 15 | `a-z0-9-_` | 1–6 |
| Hex-looking CDN names (`akamaiedge`, `cloudfront`) | A | 12–14 | hex / alphanumeric | 2 |
| **Exfil fragments** | **TXT** | **24** | **pure hex, even length** | **9** |

Record type `TXT` excludes the CDN names; a long pure-hex label excludes the legitimate TXT names.
The combination does not depend on the attacker's domain.

### 3.3 Data reconstructed (static decode, redacted)
- 7 fragments → 302 hex characters → **151 bytes**, 5 lines:
  - CSV header `EMP_ID,DEPT,INTERNAL_TOKEN`
  - `E1042,FINANCE,LAB_TOK_8a4c****`
  - `E1088,HR,LAB_TOK_3b7e****`
  - `E1105,DEVOPS,LAB_TOK_6f1a****`
  - Lab flag line (value withheld here: reconstruct it yourself from `pcaps/case02_dns_exfil.pcap`)

### 3.4 Scoping
- Retro-hunt with IOC rule 9000102 across all three captures: only `10.10.20.47`.
- Zeek `dns.log`: no other host sends more than 2 unique TXT names under any one parent domain.

---

## 4. Indicators of compromise

| Type | Indicator (defanged) | Pyramid of Pain tier |
| :--- | :--- | :--- |
| Domain | `metrics-relay-cdn[.]info` | Domain names |
| Session label | `sess47` | Network artifacts (session-specific) |
| Query pattern | `<NN>.<hex>{16+}…` TXT queries, `init.` / `fin.` markers | Tools |
| DNS answer | TTL 0 with `ready` / `ok:NN` / `done` TXT data | Network artifacts |
| Behavior | Many unique TXT names under one parent domain from one host in seconds | TTPs |

---

## 5. MITRE ATT&CK mapping

| Tactic | Technique | Evidence |
| :--- | :--- | :--- |
| Exfiltration | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | Data in DNS query names |
| Command and Control | T1071.004 DNS | Acknowledgements returned in TXT answers |
| Command and Control | T1132.001 Standard Encoding | Hex encoding of the CSV |
| Exfiltration | T1030 Data Transfer Size Limits | Data split into 7 fixed-size fragments |

---

## 6. Detection coverage (tested)

### 6.1 Suricata (`suricata/rules/local.rules`, Suricata 8.0.8, `--runmode single`)
| SID | Type | Logic | baseline | case02 |
| :--- | :--- | :--- | :--- | :--- |
| 9000101 | Behavior | `dns.rrtype:TXT` + `bsize:>20` + even-length pure-hex label ≥ 16 + `threshold both 3/300 s`; classtype `attempted-recon` | 0 | 1 (fragment `02`) |
| 9000102 | IOC | `dns.query` ends with `.metrics-relay-cdn[.]info` (`dotprefix`) | 0 | 9 |

### 6.2 Wazuh 5.0.0 (replay through a real agent, `wazuh/`)
- Findings: **high × 9** (IOC, standard "Malware or trojan detected"), **medium × 1** (behavior,
  standard "Attempted information leak or exfiltration").
- Correlation monitor on Zeek `dns.log` (≥ 4 unique TXT names per host + parent domain in 5 min):
  **ACTIVE for `10.10.20.47` / `metrics-relay-cdn[.]info`**. This monitor also covers sessions too
  small to reach Suricata's `threshold` of 3.
- Baseline replay: 0 findings, 0 monitor alerts.

### 6.3 Known gaps
- Base32 or Base64url encoding evades the hex pattern (rule 9000101 targets the tool, not the technique).
- Fragment `06` (14 hex characters) is below the 16-character threshold by design.
- DNS answer TTL is not expressible in a Suricata rule; it is available in Zeek `dns.log` (`TTLs`).
- The Wazuh 5.0 Suricata decoder does not map EVE DNS v3 queries; DNS analytics in the SIEM come from Zeek.

---

## 7. Response (SANS PICERL)

### Preparation
- Offline NSM stack in Docker with `network_mode: "none"`; hex data decoded statically.
- Clean baseline including legitimate TXT lookups and hex-looking CDN names, used for FP testing.

### Identification
- Frequency analysis by record type in Zeek `dns.log` (`qtype_name`), not by total query count,
  which is dominated by clean `A` lookups.
- Reconstruction of all 7 fragments in sequence order; completeness confirmed by the server's
  `ok:00`–`ok:06` and `done` answers.

### Containment
1. **Sinkhole `metrics-relay-cdn[.]info` on resolver `10.10.20.10`** (DNS RPZ, NXDOMAIN or a sinkhole
   address). This is the only point that stops the channel, because the host sends its queries to
   the internal resolver.
2. **Isolate `10.10.20.47`** with EDR or at the switch port. A router ACL such as
   `deny ip host 10.10.20.47 any` does **not** stop this channel: host and resolver share the
   `10.10.20.0/24` segment, so the queries never cross the router.
3. **Restrict resolver egress**: only `10.10.20.10` may send DNS to the Internet; block direct
   UDP/TCP 53 and DoH/DoT from workstations.

### Eradication
- Endpoint triage of `10.10.20.47` to find the initial access and the tool; then reimage.
- **Rotate the three exposed tokens** and review their use since 2026-12-09 01:00 UTC.

### Recovery
- Return the host after reimage. Keep rules 9000101 / 9000102 and the Zeek DNS monitor enabled;
  rule 9000102 has `review_after 2027-01-17`.
- Confirm containment through RPZ hit logs: no further queries for the domain from any host.

### Lessons learned
1. **Detection was faster than any human response**: the session lasted 19 s and the Wazuh
   detectors run every 2 minutes. Exfil over DNS needs **prevention at the resolver** (RPZ, DNS
   analytics with blocking), not only alerting.
2. **Know the real egress point**: the resolver, not the workstation, talks to the Internet.
3. **0 FP on a small baseline is necessary, not sufficient**: validate rule 9000101 and the monitor
   threshold on public DNS-exfiltration datasets (CIC-Bell-DNS-EXF-2021, see `docs/datasets.md`).
4. **Tool format compatibility matters**: Suricata 8 writes DNS v3 by default and the Wazuh 5.0
   decoder does not read it; the SIEM DNS view was built on Zeek instead.

---

## 8. Limitations
- Synthetic lab capture; no endpoint data. Initial access and the exfiltration tool are unknown.
- Host identity limited to IP and MAC address.
- Thresholds (3 Suricata matches, 4 unique names in the monitor) were tuned on lab traffic only.

## Appendix — Reproduction
```powershell
.\scripts\nsm.ps1 -Tool zeek -Pcap case02_dns_exfil.pcap
.\scripts\nsm.ps1 -Tool suricata -Pcap case02_dns_exfil.pcap -ExtraArgs "--runmode","single"
.\scripts\nsm.ps1 -Tool tshark -Pcap case02_dns_exfil.pcap -ExtraArgs "-Y","dns.qry.type == 16 && dns.flags.response == 0","-T","fields","-e","frame.time_epoch","-e","ip.src","-e","dns.qry.name"
```
