# Wazuh 5.0 — Suricata EVE + Zeek DNS ingestion & SOC-LAB detection content

> **Status (2026-12-18): verified end to end on Wazuh 5.0.0** (indexer + manager + agent).
> Phase 1 checked field mapping and rule behavior with Log test; Phase 2 replayed the three
> captures through a real agent: **baseline → 0 findings, 0 monitor alerts; Case 01 and Case 02 →
> the expected findings, and each correlation monitor ACTIVE for the infected host** (section 5).

## 1. Pipeline

```text
suricata/rules/local.rules ─► Suricata (offline) ─► logs/suricata/<pcap>/eve.json ──┐
Zeek (offline, LogAscii::use_json=T) ─────────────► logs/zeek/json/<pcap>/dns.log ──┤ replay (append lines)
                                                                                     ▼
                                    logs/suricata/replay/eve.json, logs/zeek/replay/dns.log (read-only mounts)
                                                                                     │
Wazuh agent (localfile json) ─► Manager: normalization engine (WCS) ─► wazuh-events-v5-security
                                                                                     │
   Detectors (scheduled): standard "suricata" rules + custom "soc-lab-suricata" ─► wazuh-findings-v5-security
                                                                                     │
   Alerting bucket-level monitors (monitors/*.json) ─► multi-event correlation alerts
```

## 2. Files

| File | Purpose | State |
| :--- | :--- | :--- |
| `agent/ossec-localfile-suricata.xml` | Agent `<localfile>` blocks: Suricata `eve.json` + Zeek `dns.log` (JSON) | Ready |
| `rules/case01-behavior.yml` | Raise Case 01 behavior alerts (sid 9000001–9000002) from standard **informational** to **medium** | **Enabled** |
| `rules/case01-ioc.yml` | Case 01 IOC (sid 9000003–9000005) at high | Disabled: standard rule already gives **high** |
| `rules/case02-ioc.yml` | Case 02 IOC (sid 9000102) at high | Disabled: standard rule already gives **high** |
| `rules/case02-behavior.yml` | Case 02 behavior (sid 9000101) at medium | Disabled: superseded by the classtype fix (section 6) |
| `detectors/soc-lab-suricata.json` | Detector for the custom rules (space Custom, source `wazuh-events-v5-security`, every 2 min) | Verified |
| `monitors/case01-multistage-same-host.json` | ≥ 2 distinct Case 01 SIDs from one internal host in 15 min (findings index) | Verified |
| `monitors/case02-dns-unique-txt-subdomains.json` | ≥ 4 unique TXT names under one parent domain from one host in 5 min (**Zeek** events) | Verified |

### Resulting finding per SID (Log test, 2026-12-18)

| SID | Suricata classtype | Standard finding | SOC-LAB finding | Net |
| :--- | :--- | :--- | :--- | :--- |
| 9000001, 9000002 | `policy-violation` | informational "uncategorized" | **medium** (case01-behavior) | medium (+1 informational, accepted) |
| 9000003, 9000004, 9000005 | `trojan-activity` | **high** "Malware or trojan detected" | — | high |
| 9000101 | `attempted-recon` (rev 4) | **medium** "Attempted information leak or exfiltration" | — | medium |
| 9000102 | `trojan-activity` | **high** "Malware or trojan detected" | — | high |

### Why
- **Severity**: Wazuh 5.0 standard Suricata rules set the finding level from the **classtype text**
  (`message` = `alert.category`), not from Suricata priority. Choosing a classtype is therefore also
  choosing the SIEM level; a custom rule is only needed where no standard category fits.
- **Correlation**: 5.0 rules evaluate one event at a time and 5.0 ships no correlation rules →
  multi-event logic lives in Alerting monitors.
- **sid 9000005 is excluded from monitor 1**: server-to-client rule, its `source.ip` is the C2 server.
- **Monitor 2 groups by (source.ip, parent domain)** via a painless script, because the Zeek decoder
  sets no registered-domain field. Grouping by host only would cause an FP: in the baseline,
  `10.10.20.15` sends 4 unique TXT names, but spread over 3 parent domains (max 2 per domain).

## 3. Offline logic check (Suricata EVE / Zeek JSON — not on Wazuh)

| Data | Monitor 1 (distinct Case 01 SIDs per source) | Monitor 2 (max unique TXT names per source + parent, Zeek) |
| :--- | :--- | :--- |
| `baseline_clean` | no alerts → no trigger | 2 (`10.10.20.15` / `corp.local`) → no trigger |
| `case01_delivery_c2` | `10.10.20.34`: 4 → **trigger** | 2 → no trigger |
| `case02_dns_exfil` | no alerts → no trigger | `10.10.20.47` / `metrics-relay-cdn[.]info`: 9 → **trigger** |

## 4. Deploy & replay (outline)
1. Stack: official `wazuh/wazuh-docker` tag `v5.0.0` in `stack/wazuh-docker` (git-ignored), with the
   local override (localhost-only ports, `restart: "no"`, `mem_limit`, 1 GB indexer heap).
   Start only what a phase needs, e.g. `docker compose up -d wazuh.indexer`.
2. Enable standard integrations **`suricata`** and **`zeek`** (both ship `enabled: false`).
   Done on this lab via `PUT /_plugins/_content_manager/integrations/<id>` with the document's
   `enabled: true`.
3. Custom integration **`soc-lab-suricata`** (category `security`) in Draft → rules from `rules/*.yml`
   (`scripts/yaml2body.py` + `POST /_plugins/_content_manager/rules`) → promote to Test → Log test →
   promote to Custom.
4. Zeek JSON for the feed:
   `docker compose --profile nsm run --rm zeek sh -c "cd /logs/zeek/json/<pcap> && zeek -C -r /pcaps/<pcap>.pcap local LogAscii::use_json=T"`
5. Wazuh 5.0 agent container with `logs/suricata/replay` and `logs/zeek/replay` mounted read-only;
   add `agent/ossec-localfile-suricata.xml` to its `ossec.conf`.
6. Replay one capture at a time **after** the agent is running (LF endings, UTF-8 without BOM):
   ```powershell
   $src = 'logs\suricata\case02_dns_exfil\eve.json'; $dst = 'logs\suricata\replay\eve.json'
   New-Item -ItemType Directory (Split-Path $dst) -Force | Out-Null
   [IO.File]::AppendAllText((Resolve-Path .).Path + "\$dst", ((Get-Content $src) -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
   ```
   Same pattern for `logs\zeek\json\<pcap>\dns.log` → `logs\zeek\replay\dns.log`.
7. Detector for `soc-lab-suricata` (space Custom, source `wazuh-events-v5-security`), then the
   monitors via `POST _plugins/_alerting/monitors`.

## 5. Verification checklist

Method: one real log line per case → `POST /_plugins/_content_manager/logtest/normalization`
(standard space) → `.../logtest/detection` (standard space with the standard integration, or test
space with `soc-lab-suricata`). Script: `scripts/logtest-sids.ps1`.

| # | Check | Result |
| :--- | :--- | :--- |
| ✅ V1 | WCS field for `signature_id` | `rule.id`, **string**. Also `rule.name` = signature, `rule.category` / `message` = classtype text, `event.severity`, `event.kind` = `alert`, `source.ip` / `destination.ip` |
| ✅ V2 | Integration name | `suricata` / `zeek` — only **after enabling**; disabled → `wazuh-core` / `unclassified` |
| ✅ V3 | Category / indices | Both `security` → `wazuh-events-v5-security`, `wazuh-findings-v5-security`; standard detector every 2 min |
| ✅ V4 | DNS fields | Suricata decoder does **not** map EVE DNS v3 queries → **resolved with Zeek**: `dns.question.name` = full query, `dns.question.type` = `TXT`, `source.ip` set (Log test on a Case 02 exfil line) |
| ✅ V5 | Timestamps | Indexed findings: `@timestamp` = processing time (e.g. `2026-12-18T18:06:51Z`), `event.start` = original capture time (`2026-12-09T01:00:53Z`) → replayed logs fall inside the monitors' relative windows |
| ✅ V6 | Level per SID | See "Resulting finding per SID" (section 2) |
| ✅ V6b | SOC-LAB rules (test space) | Only `case01-behavior` evaluated and matches 9000001/2 at medium; disabled rules not evaluated |
| ✅ V7 | Baseline replay | 402 Suricata + 80 Zeek events indexed → **0 findings, 0 monitor alerts** |
| ✅ V8 | Case replay | See table below |

**Phase 2 results** (`scripts/replay.ps1` then `scripts/check-results.ps1`, cumulative):

| Replay | Findings (level × count) | Monitor alerts |
| :--- | :--- | :--- |
| `baseline_clean` | none | none |
| `+ case01_delivery_c2` | high × 6 (9000003/4/5, 2 each), medium × 2 (9000001/2), informational × 2 (9000001/2) — all `10.10.20.34`, except 9000005 whose source is the C2 `203.0.113.88` | Monitor 1 **ACTIVE**, bucket `10.10.20.34` |
| `+ case02_dns_exfil` | + high × 9 (9000102), + medium × 1 (9000101) — all `10.10.20.47` | Monitor 2 **ACTIVE**, bucket `10.10.20.47` / `metrics-relay-cdn[.]info` |

**Memory measured** (Phase 2): indexer **2.33 GiB** / 3 GiB (1.5 GB heap), manager **0.73 GiB** / 1 GiB,
agent **0.04 GiB**. With a 1 GB heap the indexer tripped its **parent circuit breaker** (HTTP 429)
as soon as events, detectors and monitors ran together; the manager re-delivered the buffered
events after the indexer restart. Windows free RAM dropped to ~1 GB during Phase 2.

## 6. Decisions taken after Phase 1

| Problem | Options | Chosen | Why |
| :--- | :--- | :--- | :--- |
| Suricata DNS v3 not decoded (V4) | Suricata EVE DNS `version: 2`; custom decoder; Zeek `dns.log` | **Zeek `dns.log` (JSON)** via the standard `zeek` integration | Right tool for DNS metadata (also carries `TTLs`); standard decoder, no deprecated setting (Suricata docs: DNS v2 removed in Suricata 9), no custom decoder to maintain; matches the 7A design that assigned "small sessions / unique subdomains" to Zeek + SIEM |
| Duplicate findings on behavior alerts | Keep custom rules; change classtype at the source; disable standard "uncategorized" rule | **Classtype fix where a standard category fits** (9000101 → `attempted-recon`); **custom rule only where none fits** (9000001/2) | Fixes the cause instead of adding SIEM rules; detection logic and Suricata results unchanged (baseline 0, case02 1); disabling the standard "uncategorized" rule would hide every other uncategorized Suricata alert |
| Remaining duplicate on 9000001/2 | Accept; reclassify as `command-and-control` (high) | **Accept** one extra informational finding | No standard category gives `medium` for these; raising them to `high` would break the IOC-vs-behavior split |
| Phase 2 | Now / later | **Ran with ≥ 5 GB free**; done | Measured ≈ 3.1 GiB for the three containers; still left Windows at ~1 GB free → stop the stack after each session |

## 7. Lab helpers
- `scripts/wz.ps1 -Action status|api|stop` — status + memory, API calls to `127.0.0.1:9200`
  (password read from the git-ignored credentials file at run time), stop the stack.
- `scripts/logtest-sids.ps1` — Log test for all SOC-LAB SIDs.
- `scripts/yaml2body.py` — YAML rule → Content Manager API body.
- `scripts/mint-agent-token.ps1` — one-use, 1-hour enrollment token written to the git-ignored
  `stack/lab-agent/.env` (never printed). Agent compose: `stack/lab-agent/docker-compose.yml`
  (joins the `single-node_default` network, read-only log mounts, `mem_limit: 512m`).
- `scripts/replay.ps1 -Pcap <name>` — append one capture's EVE + Zeek DNS lines to the replay files.
- `scripts/check-results.ps1` — events per integration, findings per rule / SID / source, levels,
  timestamps, active monitor alerts.

Session order: `docker compose up -d wazuh.indexer wazuh.manager` (single-node) → agent
`docker compose up -d` (lab-agent) → replay → check → stop agent, then `wz.ps1 -Action stop`.

## 8. Known limits
- Rule string matching in 5.0 is **case-sensitive**; `re` takes no flags.
- No `threshold` / `ignore` in 5.0 rules — alert flood control stays in Suricata (`threshold`).
- Monitor 2 is a heuristic (≥ 4 unique TXT names per host + parent domain / 5 min); tune on real
  traffic. The parent-domain script takes the last two labels, so it groups multi-part public
  suffixes (e.g. `co.uk`) too broadly.
- Detectors run on a schedule (minutes): detection, not prevention. The 19-second exfil session in
  Case 02 needs prevention at the resolver (DNS RPZ / sinkhole).

## References
- Wazuh 5.0.0 release notes — documentation.wazuh.com/current/release-notes/release-5-0-0.html
- Rules (Sigma format) — documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Detection workflow (spaces, Log test, detector, correlation monitor) — documentation.wazuh.com/current/user-manual/data-analysis/detection-workflow.html
- Network IDS integration (Suricata) — documentation.wazuh.com/current/proof-of-concept-guide/integrate-network-ids-suricata.html
- Migrating rules 4.x → 5.x — github.com/wazuh/wazuh/blob/main/docs/guide/migration/rules-4x-to-5x.md
- Suricata 8.0 EVE DNS logging (version 2 removal in Suricata 9) — docs.suricata.io/en/suricata-8.0.0/output/eve/eve-json-format.html
