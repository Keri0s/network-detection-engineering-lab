# Lộ trình Học Mạng từ Cơ bản đến Nâng cao & Thực chiến SOC NSM

Chương trình tích hợp **Nền tảng Mạng chuẩn CCNA-core** với **Phòng thủ SOC / PCAP Forensics / Cisco IOS & NGFW**, đối chứng theo chuẩn **IETF RFC, NIST, Zeek/Suricata, Cisco, Palo Alto và Fortinet**, áp dụng trực tiếp trên bộ dữ liệu PCAP của dự án `network-detection-engineering-lab`.

---

## 1. Bảng Theo dõi Tiến trình (Master Progress Checklist)

> AI và học viên cập nhật dấu `[x]` sau khi hoàn thành từng bước **Mastery Gate** *(Core Theory → Live Packet Proof → Applied Practice → Exit Check)*.

| Module | Chủ đề Chính | Theory | Packet Proof | Practice | Exit Check | Trạng thái |
| :--- | :--- | :---: | :---: | :---: | :---: | :--- |
| **Pre-Lab** | Dựng lab Docker NSM offline + Điều tra mù Case 01 (`INC-2026-041`) | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 01** | OSI/TCP-IP, Encapsulation & Layer 2 Switching (MAC, ARP, VLAN) | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 02** | Layer 3 IPv4, Subnetting/CIDR, Wildcard Mask, DHCP, Routing, NAT, IPv6 cơ bản | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 03** | Layer 4 TCP/UDP, Ports, 5-Tuple & Stateful Inspection | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 04** | Layer 7 DNS Deep Dive + **Thực chiến Pha 2 (Case 02 Blind PCAP)** | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 05** | Layer 7 HTTP, TLS/PKI, JA3/JA4 & East-West Protocols (`SMB/RDP/SSH/Kerberos`) | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 06** | Cisco IOS ACL (`in`/`out`), Proxy/VPN, OSPF/BGP & Cross-Map Palo Alto / Fortinet | `[x]` | `[x]` | `[x]` | `[x]` | Hoàn thành |
| **Module 07** | **SOC Capstone**: Suricata Rules (`0 FP`), Wazuh `eve.json` & PICERL Report | `[x]` | `[x]` | `[x]` | `[ ]` | Chờ Exit Check |
| **Module 08** | *(Mở rộng — CCNA sâu)* STP, EtherChannel, OSPF Multi-Area, HSRP, Wireless | `[ ]` | `[ ]` | `[ ]` | `[ ]` | Tùy chọn |

---

## 2. Sơ đồ Tiến trình Học tập

```mermaid
flowchart TD
    M1["Module 01: OSI/TCP-IP & L2 Switching (MAC, ARP, VLAN)"] --> M2["Module 02: L3 IPv4, Subnetting, Wildcard, DHCP, Routing & NAT"]
    M2 --> M3["Module 03: L4 TCP/UDP, Ports, 5-Tuple & Stateful Firewall"]
    M3 --> M4["Module 04: L7 DNS Deep Dive + Case 02 Blind PCAP"]
    M4 --> M5["Module 05: L7 HTTP, TLS/PKI & East-West (SMB/RDP/SSH/Kerberos)"]
    M5 --> M6["Module 06: Cisco IOS ACL, Proxy/VPN, OSPF/BGP & Palo Alto / Fortinet"]
    M6 --> M7["Module 07: SOC Capstone — Suricata 0 FP, Wazuh & PICERL Report"]
    M7 -. "Mở rộng CCNA" .-> M8["Module 08: STP, EtherChannel, OSPF Multi-Area, HSRP & 802.11"]
```

---

## 3. Tài liệu Đối chứng Uy tín (3 Tầng Chuẩn hóa)

| Tầng | Nguồn Chuẩn | Phạm vi Đối chứng Chính |
| :--- | :--- | :--- |
| **Tầng 1 — Chuẩn Giao thức & Quy trình (Vendor-Neutral)** | **IETF RFCs** (`RFC 826` ARP, `RFC 791` IPv4, `RFC 1918`, `RFC 5737`, `RFC 2131` DHCP, `RFC 9293` TCP, `RFC 1035` DNS, `RFC 9110` HTTP, `RFC 8446` TLS 1.3)<br>**SANS PICERL** & **NIST SP 800-61 Rev. 3** / **SP 800-94**<br>**MITRE ATT&CK** & **Pyramid of Pain** | Định nghĩa giao thức chuẩn quốc tế, quy trình ứng cứu sự cố (IR), phân loại IDPS và ngôn ngữ mô tả hành vi TTPs. |
| **Tầng 2 — Chuẩn Công cụ NSM (Open-Source Docs)** | **Zeek Official Docs**, **Suricata (OISF) Docs**, **Wireshark Display Filter Reference** | Tra cứu cấu trúc log (`conn_state`), bộ lọc gói tin, cú pháp Suricata sticky buffers & tối ưu rule `0 FP`. |
| **Tầng 3 — Hãng Doanh nghiệp (Vendor Cross-Reference)** | **Cisco** *(CCNA, IOS-XE, Talos + 2 skill `cisco-ios-patterns`, `sccfm-cli`)*<br>**Palo Alto Networks** *(PAN-OS Architecture & **Unit 42** Threat Research)*<br>**Fortinet** *(FortiOS / FortiGate NSE Concepts)* | **Cisco**: trục thực hành chính cho Switching/Routing/ACL.<br>**Palo Alto / Unit 42**: tư duy NGFW (*App-ID/User-ID/SSL Decryption*) & mẫu báo cáo PCAP.<br>**Fortinet**: ánh xạ khái niệm sang FortiGate (*Firewall Policy, Zone, VIP/NAT, IPS Sensor*). |

---

## 4. Checklist Chi tiết Từng Module

### Module 01 — Mô hình OSI/TCP-IP, Đóng gói & Layer 2 Switching
* **Chuẩn đối chứng**: `RFC 826` (ARP), IEEE `802.3` (Ethernet), IEEE `802.1Q` (VLAN), Cisco Switching Fundamentals.
* **Checklist thành phần**:
  - [x] Phân biệt mô hình **OSI 7 tầng** vs **TCP/IP 4 tầng** & cơ chế **Encapsulation / Decapsulation** (`Data → Segment → Packet → Frame → Bits`).
  - [x] Giải phẫu **Ethernet II Frame** và địa chỉ **MAC** (OUI, Unicast vs Broadcast `ff:ff:ff:ff:ff:ff`).
  - [x] Cơ chế học MAC (*CAM / MAC Address Table*) và chuyển tiếp của **Switch** (*Flood / Forward / Filter*).
  - [x] Hiểu sâu **ARP** (*Request/Reply*, ARP Cache) và nguyên tắc vàng: **IP giữ nguyên đầu-cuối, MAC đổi từng chặng (hop-by-hop qua Default Gateway)**.
  - [x] Hiểu **Broadcast Domain**, **VLAN** & **802.1Q Trunking** + góc nhìn SOC (*ARP Spoofing/MITM*, phân vùng chống Lateral Movement).
  - [x] *Live Packet Proof*: Tự soi Ethernet Header trong `baseline_clean.pcap` so sánh Destination MAC khi gửi tới `10.10.20.10` vs IP ngoài (`00:50:56:01:00:01`).
  - [x] *Exit Check*: Pass bộ câu hỏi kiểm tra Module 01.

### Module 02 — Layer 3: IPv4, Subnetting, Wildcard Mask, DHCP, Routing & NAT
* **Chuẩn đối chứng**: `RFC 791` (IPv4), `RFC 1918`, `RFC 5737`, `RFC 2131` (DHCP), `RFC 792` (ICMP), `RFC 8200` (IPv6 cơ bản), skill `cisco-ios-patterns`.
* **Checklist thành phần**:
  - [x] Giải phẫu **IPv4 Header** (`IHL`, `Total Length`, `Flags/Fragmentation`, `TTL`, `Protocol`, `Checksum`).
  - [x] Phân loại dải IP: Private (RFC 1918), Loopback, APIPA, TEST-NET (RFC 5737), Public IP & khái niệm **IPv6 cơ bản** (`128-bit`, Link-Local `fe80::/10`).
  - [x] Thuần thục **Subnetting & CIDR**: đổi nhị phân ↔ thập phân, tính Network ID, Broadcast, Usable Hosts, chia mạng con VLSM.
  - [x] Thuần thục **Wildcard Mask** (đảo bit Subnet Mask: `0.0.0.0` cho 1 host, `0.0.0.255` cho `/24`, tính nhanh cho `/25`–`/30`).
  - [x] Cơ chế **DHCP (`DORA`)** & bài toán SOC truy vết `IP động ↔ MAC ↔ Hostname` (kèm nhận diện *Rogue DHCP / DHCP Starvation*).
  - [x] Hiểu **Routing Table**, Default Route (`0.0.0.0/0`), *Longest Prefix Match*, **NAT / PAT** và **ICMP** (`Echo`, `TTL Exceeded`, `Unreachable`).
  - [x] *Live Packet Proof & Cisco IOS*: Soi `TTL` (Windows vs Linux) & ICMP trên `baseline_clean.pcap`; làm quen lệnh read-only `show ip interface brief`, `show ip route`, `show arp`.
  - [x] *Exit Check*: Pass bài tập tính nhanh Subnet/Wildcard & Quiz Module 02.

### Module 03 — Layer 4: TCP, UDP, Ports, 5-Tuple & Stateful Inspection
* **Chuẩn đối chứng**: `RFC 9293` (TCP), `RFC 768` (UDP), Zeek `conn_state` Docs.
* **Checklist thành phần**:
  - [x] Phân biệt bản chất **TCP** vs **UDP** và khi nào dùng giao thức nào.
  - [x] Phân loại cổng: *Well-Known (`0–1023`)*, *Registered (`1024–49151`)*, *Ephemeral (`49152–65535`)* — luôn phân biệt chuẩn **Source Port vs Destination Port**.
  - [x] Giải phẫu **TCP Header**: `Seq`, `Ack`, `Window Size`, và 6 cờ (`SYN`, `ACK`, `FIN`, `RST`, `PSH`, `URG`).
  - [x] Nắm chắc vòng đời TCP: **3-Way Handshake**, cơ chế đếm byte `Seq + Len = Ack`, **4-Way Teardown (`FIN`)** vs ngắt đột ngột (`RST`).
  - [x] Khái niệm **5-Tuple** và **Stateful vs Stateless Firewall** (bảng *State Table* cho phép gói trả lời quay về).
  - [x] *Live Packet Proof*: Theo dõi trọn 1 phiên TCP trong Wireshark + đối chiếu `conn_state` (`SF`, `S0`, `REJ`, `RSTO`) trong Zeek `conn.log` + nhận diện Port Scan / SYN Flood.
  - [x] *Exit Check*: Pass Quiz Module 03.

### Module 04 — Layer 7 (Phần 1): DNS Deep Dive & Thực chiến Case 02
* **Chuẩn đối chứng**: `RFC 1035` (DNS), MITRE ATT&CK (`T1048`, `T1071.004`), Palo Alto Unit 42 DNS Tunneling patterns.
* **Checklist thành phần**:
  - [x] Kiến trúc phân cấp DNS & luồng phân giải đầy đủ (*Stub → Recursive `10.10.20.10` → Root → TLD → Authoritative*).
  - [x] Giải phẫu gói DNS (`UDP/53` vs `TCP/53`, `TXID`, `Flags`, `Questions`, `Answers`, `TTL`, `RCODE`: `NOERROR`/`NXDOMAIN`/`SERVFAIL`).
  - [x] Nắm rõ bản ghi `A`, `AAAA`, `CNAME`, `PTR`, `MX`, `NS`, `SRV`, và **`TXT`** (`SPF`, `DKIM`, `DMARC`).
  - [x] Hiểu giới hạn nhãn `63` ký tự / FQDN `253` ký tự và cơ chế **DNS Tunneling / Exfiltration**.
  - [x] *Thực chiến Pha 2 (Hiện trường mù)*: Tự điều tra `pcaps/case02_dns_exfil.pcap` (tìm máy nhiễm, tên miền/hành vi bất thường, **tái tạo toàn bộ dữ liệu + `FLAG{...}`**, chốt IOC defang & MITRE ATT&CK).
  - [x] *Exit Check*: Pass Review Case 02 & Quiz Module 04.

### Module 05 — Layer 7 (Phần 2): HTTP, TLS/PKI & East-West Enterprise Protocols
* **Chuẩn đối chứng**: `RFC 9110` (HTTP), `RFC 8446` (TLS 1.3), `RFC 5280` (X.509 PKI), Zeek/Suricata Protocol Docs.
* **Checklist thành phần**:
  - [x] Ghép trọn **End-to-End HTTPS Lifecycle**: `ARP → DNS → TCP 3-Way Handshake → TLS Handshake → HTTP`.
  - [x] Nắm chắc **HTTP**: Request Line (`Method`, `URI`), `Host` vs `URI`, `User-Agent`, Custom Headers, `Content-Length`, Status Codes.
  - [x] Nắm sâu **TLS 1.2/1.3 & PKI**: Symmetric vs Asymmetric, `Client Hello (SNI/JA3/JA4)`, `Server Hello`, `Certificate (Subject/Issuer/SAN)`, Self-signed & SNI Mismatch.
  - [x] Tổng quan **East-West Traffic (Lateral Movement)** trong doanh nghiệp: `SMB (445)`, `RDP (3389)`, `SSH (22)`, `WinRM (5985/5986)`, `Kerberos (88)`, `LDAP (389/636)` & dấu hiệu bất thường trên PCAP/Zeek.
  - [x] *Live Packet Proof*: Đối chiếu lại toàn bộ chuỗi L2–L7 của Case 01 ở mức bản chất hoàn chỉnh.
  - [x] *Exit Check*: Pass Quiz Module 05.

### Module 06 — Kiến trúc Phòng thủ Mạng: Cisco IOS ACL, Proxy/VPN, Routing & Multi-Vendor NGFW
* **Chuẩn đối chứng**: Skills `cisco-ios-patterns` & `sccfm-cli`, Palo Alto PAN-OS Docs, Fortinet FortiOS/NSE Docs, NIST SP 800-94.
* **Checklist thành phần**:
  - [x] Phân biệt rạch ròi: **Switch (L2)**, **Router (L3)**, **Stateless ACL**, **Stateful Firewall (L4)**, **NGFW (L7)**, **IDS/IPS (Suricata)**, **NSM (Zeek)**, và thiết kế **DMZ / Segmentation**.
  - [x] **Cisco IOS / IOS-XE ACL** *(theo skill `cisco-ios-patterns`)*: Standard vs Extended ACL, top-down first-match, **Implicit Deny Any**, quy tắc vị trí đặt ACL, xác định chiều **`in` vs `out`**, quy trình *read-first / change-window / rollback*.
  - [x] **HTTP Proxy (`X-Forwarded-For`)**, **VPN (IPsec vs SSL/TLS)** và tổng quan **Dynamic Routing (`Static` vs `OSPF` vs `BGP`)**.
  - [x] **Multi-Vendor Cross-Mapping**: Ánh xạ cùng một nguyên lý phòng thủ giữa **Cisco (IOS ACL / SCCFM)** ↔ **Palo Alto (Zone Policy, App-ID, SSL Decryption)** ↔ **Fortinet (FortiGate Interface Policy, VIP/NAT, IPS Sensor)**.
  - [x] *Applied Practice*: Tự soạn mẫu **Cisco IOS Extended ACL + Change-Window Verification Checklist** để cô lập (Containment) cho Case 01 & Case 02.
  - [x] *Exit Check*: Pass Review ACL & Quiz Module 06.

### Module 07 — SOC Detection Engineering Capstone (Suricata `0 FP`, Wazuh & PICERL)
* **Chuẩn đối chứng**: Suricata (OISF) Rule Docs, SANS PICERL, NIST SP 800-61 Rev. 3, Pyramid of Pain, Unit 42 Report Style.
* **Checklist thành phần**:
  - [x] Nắm cú pháp & tối ưu **Suricata Rules** (Header, `flow`, sticky buffers `http.*` / `tls.*` / `ja3.hash` / `dns.query`, `pcre`, `threshold`, `flowbits`).
  - [x] Tự viết bộ Custom Rules trong `suricata/rules/local.rules` bắt trọn hành vi Case 01 & Case 02 theo **Pyramid of Pain**.
  - [x] Kiểm chứng **100% True Positive** trên Case 01/02 và **`0 False Positive`** trên `pcaps/baseline_clean.pcap`.
  - [x] Viết cấu hình mẫu đẩy `eve.json` vào **Wazuh SIEM** trong `wazuh/` *(Wazuh 5.0.0, kiểm chứng end-to-end: baseline 0 finding, 2 monitor tương quan bắn đúng máy nhiễm)*.
  - [x] Hoàn thiện **Báo cáo Điều tra PCAP chuẩn SANS PICERL / Unit 42** (defang toàn bộ IOC) trong `reports/`.
  - [x] Kiểm tra sạch **Git Hygiene** (`AGENTS.md`, `*.pcap`, `logs/*` đã được ignore) sẵn sàng push GitHub cho CV.

### Module 08 — *(Track Mở rộng — CCNA / Network Engineering chuyên sâu)*
* *(Thực hiện sau khi hoàn thành Module 01–07 và chốt repo CV)*
  - [ ] Spanning Tree Protocol (**STP / RSTP**) & chống vòng lặp L2.
  - [ ] **EtherChannel** (LACP / PAgP) & Redundancy (**HSRP / VRRP**).
  - [ ] **OSPF** chuyên sâu (Area, DR/BDR, LSA, Metric) & **BGP** nền tảng.
  - [ ] **IPv6** định tuyến & **Wireless (`802.11` / WPA3-Enterprise / 802.1X)**.
