# Datasets

## 1. Lab-generated captures (Cases 01–02 and baseline)

`pcaps/baseline_clean.pcap`, `pcaps/case01_delivery_c2.pcap` and `pcaps/case02_dns_exfil.pcap` are **synthetic, lab-generated** captures of a fictional `10.10.20.0/24` network. They contain no real malware or personal data. Their signal is much cleaner than real traffic (same 8 hosts in every file, uniform background flows), so detections tuned on them must be re-checked on the real datasets below.

The files are not committed (`*.pcap` is git-ignored). Verify your copies with:

```powershell
Get-FileHash pcaps\*.pcap -Algorithm SHA256   # compare with pcaps/SHA256SUMS
```

## 2. Real-world validation datasets

| Validates | Dataset | Size (approx.) | Licence / terms |
| :--- | :--- | :--- | :--- |
| Case 01 (HTTP/TLS delivery and C2) | [malware-traffic-analysis.net — 2025-01-22 "Download from Fake Software Site"](https://www.malware-traffic-analysis.net/2025/01/22/index.html) | 20.5 MB zip | Free for training and research, use at your own risk (see the site's [about page](https://www.malware-traffic-analysis.net/about.html)). Do not re-host the files. |
| Case 02 (DNS exfiltration) | [CIC-Bell-DNS-EXF-2021](https://www.unb.ca/cic/datasets/dns-exf-2021.html) — start with the **light attack** captures | ~21 MB attack + benign DNS | Redistribution allowed **with citation** (Mahdavifar et al., ICCNS 2021). |
| 0 FP baseline (real benign traffic) | CIC-Bell-DNS-EXF-2021 **benign** captures (for DNS rules) and [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) **Monday** (benign-only day, for HTTP/TLS rules) | Monday pcap is several GB | Citation required (Sharafaldin et al., ICISSP 2018). |

Not chosen: CTU-13 (its public pcaps are truncated to headers, so DNS names, HTTP and TLS fields that the rules match on are missing).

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
