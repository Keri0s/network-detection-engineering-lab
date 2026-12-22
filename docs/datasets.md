# Datasets

## 1. Lab-generated captures (Cases 01–02 and baseline)

`pcaps/baseline_clean.pcap`, `pcaps/case01_delivery_c2.pcap` and `pcaps/case02_dns_exfil.pcap` are **synthetic, lab-generated** captures of a fictional `10.10.20.0/24` network. They contain no real malware or personal data. Their signal is much cleaner than real traffic (same 8 hosts in every file, uniform background flows), so detections tuned on them must be re-checked on the real datasets below.

The three lab captures are committed (about 500 KB in total) so every lab result can be reproduced. Public datasets are not committed. Verify the files with:

```powershell
Get-FileHash pcaps\*.pcap -Algorithm SHA256   # compare with pcaps/SHA256SUMS
```

## 2. Real-world validation datasets

| Validates | Dataset | Size (approx.) | Licence / terms |
| :--- | :--- | :--- | :--- |
| Case 01 (HTTP/TLS delivery and C2) | [malware-traffic-analysis.net — 2025-01-22 "Download from Fake Software Site"](https://www.malware-traffic-analysis.net/2025/01/22/index.html) | 20.5 MB zip | Free for training and research, use at your own risk (see the site's [about page](https://www.malware-traffic-analysis.net/about.html)). Do not re-host the files. |
| Case 02 (DNS exfiltration) — **name features only** (96-byte snaplen, see finding below) | [CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html) — start with the **light attack** captures | ~21 MB attack + benign DNS | Redistribution allowed **with citation** (Mahdavifar et al., ICCNS 2021). |
| 0 FP baseline (real benign traffic) | CIC-Bell-DNS-EXF-2021 **benign** captures (for DNS rules) and [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) **Monday** (benign-only day, for HTTP/TLS rules) | Monday pcap is several GB | Citation required (Sharafaldin et al., ICISSP 2018). |

Not chosen: CTU-13 (its public pcaps are truncated to headers, so DNS names, HTTP and TLS fields that the rules match on are missing).

> **Check the snapshot length before using any capture:** `.\scripts\nsm.ps1 -Tool capinfos -Pcap <file>.pcap`
> (look at *Packet size limit*). A small snaplen means Suricata and Zeek drop the packets as truncated.

### Finding: CIC-Bell-DNS-EXF-2021 PCAPs are truncated (2026-12-21)

- All 7 light-day PCAPs (6 attack files + `benign.pcap`) have a **96-byte snapshot length**.
- Effect on Suricata 8.0.8: almost every DNS packet to the exfil server is decoded as a truncated
  packet (`ipv4.trunc_pkt` 7,091 / `ipv6.trunc_pkt` 4,934 on `light_text`) and never parsed as DNS
  (8 DNS transactions parsed, against 2,489 queries seen by tshark). **0 alerts on these files is a
  measurement artifact, not a detection result** — on both the attack and the benign side.
- **Longest name Suricata can parse here: 36 characters** (96 − 14 Ethernet − 20 IPv4 − 8 UDP −
  12 DNS header = 42 bytes for name + terminator + QTYPE/QCLASS). Verified: of 22,302 benign DNS
  requests Suricata parsed, the longest name is 36 characters. Any rule that needs a longer name
  (for example `bsize:>36`) **cannot fire on this dataset**, whatever its logic.
- Usable for: **name-feature analysis only** (about the first 42 characters of each query name,
  parsed from the raw UDP bytes by `scripts/dns-label-profile.ps1`). Not usable for: Suricata or
  Zeek rule runs, record type (QTYPE is cut off), parent-domain grouping (the end of the name is cut off).
- Network: victim `192.168.20.38`, exfil DNS server `192.168.20.72` (inside the LAN), benign
  resolver `8.8.8.8` → run with `-HomeNet "192.168.20.0/24"`.
- Feature results (`scripts/measure-dns-conditions.ps1`, queries from the victim):

  | Condition on the longest visible label | Attack (6 files, 28,719 queries to `.72`) | Benign (22,105 queries; 8 names cut by the snaplen) |
  | :--- | :--- | :--- |
  | Rule 9000101 label test (even-length pure hex ≥ 16) | **0 (0 %)** — the tool encodes data as Base64-like labels | 0 (0 %) |
  | Length ≥ 28 and mixed upper/lower case | 28,696 (99.9 %); misses only the Base32 `init` queries | 0 (0 %) |
  | Length 16–41, lowercase letters and digits only | 0 (0 %) | 1,718 (7.8 %) |

  Attack label lengths are **lower bounds** (cut at the snaplen); the 28-character minimum comes
  from the truncation, not from the tool.
- Rules written from this analysis: **9000103** (mixed-case label ≥ 32) and **9000104** (uppercase
  Base32 label ≥ 24).
  - **In-sample:** both rules were designed on these same files, so the attack hit rate above is not
    an independent evaluation. A held-out dataset is still needed.
  - **Benign evidence = the offline feature analysis** (0 of 22,105). The Suricata run on the benign
    capture (0 alerts) proves nothing for `9000103` (needs ≥ 37-character names, none parsable) and
    very little for `9000104` (only 202 parsed names are ≥ 29 characters).
  - Attack-side true positives could not be run in Suricata (truncation).

## 2b. Synthetic rule unit test (full packets)

Because the public attack PCAPs are truncated, the rule mechanics are checked on a generated capture
(no network, no third-party tools):

```powershell
python scripts\gen_dns_test_pcap.py      # writes pcaps/synthetic_dns_rule_tests.pcap (git-ignored)
.\scripts\check-synthetic-dns.ps1         # runs Suricata and compares with the expected result per case
```

15 cases, one source IP each: length and `bsize` boundaries (31/32, 23/24 characters; 37 and 29-byte
names), invalid characters (`+`, `0/1/8`), digit-only labels, lowercase Base32 (known evasion), the
`threshold count 3` limit, and **DNS 0x20**: case-randomized upstream queries sent by the resolver
(`DNS_SERVERS`) must not fire, while the same label from a client must. Result on 2026-12-21:
**15/15 pass**; the script exits 1 on any failure. This also confirms that Suricata's
`dns.query` buffer keeps the original letter case. It tests rule logic only, not how a real tunneling
tool behaves.

## 3. Safety rules for third-party captures

- MTA archives are password-protected and **may contain live malware** inside the traffic. Download them only into `datasets/` (git-ignored). The password scheme is on the MTA about page.
- Extract **only the `.pcap`**, and only into this project. Never run `tshark --export-objects`, NetworkMiner or Zeek file extraction to the host filesystem; if you need carved files, write them inside a `network_mode: none` container and hash them there.
- Antivirus may flag or quarantine the pcap. Do not disable antivirus; re-download or work inside the container.
- All analysis runs through `scripts/nsm.ps1` / `docker compose --profile nsm` (offline containers, pcaps mounted read-only).
- Real benign datasets contain real users' traffic. Never publish raw captures or unredacted extracts from them.

## 4. Layout

```text
datasets/                       # downloads (git-ignored)
├── mta-2025-01-22/             # *.pcap.zip as downloaded
├── cic-bell-dns-exf-2021/
└── cic-ids2017/
pcaps/
├── real_mta_2025-01-22.pcap    # extracted pcap (git-ignored)
├── real_dns_exf_light_*.pcap
├── real_benign_dns_*.pcap
└── real_benign_monday_slice.pcap
```

Keep the big CIC-IDS2017 Monday capture in `datasets/` and copy only a slice into `pcaps/`, for example the first hour:

```powershell
$in  = "${PWD}\datasets\cic-ids2017"   # contains Monday-WorkingHours.pcap
$out = "${PWD}\pcaps"
# 1. Find the capture start/end time
docker run --rm --network none -v "${in}:/in:ro" soc-lab-tshark:alpine capinfos -a -e /in/Monday-WorkingHours.pcap
# 2. Copy one hour into pcaps/ (replace the times with values from step 1)
docker run --rm --network none -v "${in}:/in:ro" -v "${out}:/out" soc-lab-tshark:alpine `
  editcap -A "2017-07-03 09:00:00" -B "2017-07-03 10:00:00" /in/Monday-WorkingHours.pcap /out/real_benign_monday_slice.pcap
```

(The `compose.yaml` services mount `./pcaps` read-only, so slicing uses a one-off container with a writable output mount. The times above are placeholders: use the values `capinfos` prints.)

Record the SHA-256 of every real capture you use in `pcaps/SHA256SUMS` so results can be reproduced.

## 5. What to report

For each real dataset, record before/after numbers the same way as for the lab cases: true positives (rule fired on the known-bad flows), false positives on the real benign captures, and what you changed in the rule between runs. Answers for the MTA exercise are on its page; investigate first and check the answers only after writing your own findings.
