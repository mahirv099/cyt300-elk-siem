# FW01 - pfSense CE 2.9 (router, firewall, NTP, DNS, Suricata IDS, syslog-ng)

Phase 1 **Ingestion** sources on FW01: firewall log (filterlog) and Suricata EVE. FW01 is also the NAT path that
lets ELK01 reach AlienVault OTX (Phase 4 **Enrichment**).

## 1. VM hardware (VMware Workstation)
| NIC | VMware network | pfSense if | Zone | Address |
|---|---|---|---|---|
| 1 | VMnet8 (NAT) | WAN `em0` | Internet egress | DHCP from VMware NAT |
| 2 | VMnet2 (host-only, DHCP off) | OPT1 `em1` renamed **EXT** | Untrusted / attacker | 203.0.113.1/24 |
| 3 | VMnet3 (host-only, DHCP off) | LAN `em2` | Clinic LAN, `clinic.lab` | 10.10.10.1/24 |
| 4 | VMnet4 (host-only, DHCP off) | OPT2 `em3` renamed **SOC** | SIEM + analyst | 10.10.99.1/24 |

1 vCPU, 1.5 GB RAM, 16 GB disk. The host PC has an adapter **only on VMnet4** (10.10.99.100) so the analyst can reach
Kibana; the host is not on EXT or LAN. VMnet2 has no host adapter, so the attacker segment is isolated.

## 2. Aliases (Firewall > Aliases)
| Alias | Type | Value |
|---|---|---|
| `SRV01` | Host | 10.10.10.30 |
| `ELK01` | Host | 10.10.99.10 |
| `DC01` | Host | 10.10.10.10 |
| `WEB_SSH` | Port | 22, 80, 443 |
| `BEATS` | Port | 5044 |
| `ANALYST` | Host | 10.10.99.100 |

## 3. Firewall rules (first match wins, per interface; everything not listed = default deny)
| # | If | Action | Proto | Source | Destination | Port | Log | Why |
|---|---|---|---|---|---|---|---|---|
| E1 | EXT | Pass | TCP | EXT net | `SRV01` | `WEB_SSH` | ✔ | Clinic portal + SSH exposed "to the Internet" (attack surface for T1046/T1110/T1190) |
| E2 | EXT | Block | any | EXT net | any | any | ✔ | Nothing else from outside; logged for the Firewall dashboard |
| L1 | LAN | Pass | TCP | LAN net | `ELK01` | `BEATS` | | Winlogbeat/Filebeat -> Logstash (TLS) |
| L2 | LAN | Pass | TCP/UDP | LAN net | LAN address | 53, 123 | | DNS (DC01 forwards to FW01) + NTP |
| L3 | LAN | Pass | TCP | LAN net | any (not RFC1918) | 80, 443 | | OS updates via NAT |
| L4 | LAN | Block | any | LAN net | SOC net | any | ✔ | LAN cannot reach Kibana/ES - protects the SIEM from a compromised clinic host |
| L5 | LAN | Block | any | LAN net | any | any | ✔ | Default deny |
| S1 | SOC | Pass | TCP | `ELK01` | any (not RFC1918) | 443 | | **OTX API pull (Enrichment)** + Docker image pulls |
| S2 | SOC | Pass | TCP/UDP | SOC net | SOC address | 53, 123 | | DNS + NTP |
| S3 | SOC | Pass | TCP | `ANALYST` | SOC address | 443 | | pfSense web GUI (management only from analyst PC) |
| S4 | SOC | Pass | TCP | `ANALYST` | LAN net | 22, 3389 | | Admin access to lab hosts |
| S5 | SOC | Block | any | SOC net | any | any | ✔ | Default deny |

FW01 itself sends logs to ELK01 (self-originated traffic, no rule needed): filterlog **5514/udp**, Suricata EVE **5140/tcp**.

Anti-lockout stays on LAN until S3 is tested, then is disabled (System > Advanced > Admin Access).

## 4. Services
- **NTP** (Services > NTP): listen on LAN + SOC; upstream `ca.pool.ntp.org`. All VMs sync to FW01 (DC01 is PDC for domain members). Correlation depends on clocks within 1 s (ELK-27).
- **DNS Resolver** (Services > DNS Resolver): LAN + SOC; domain override `clinic.lab` -> 10.10.10.10 (DC01) so ELK01 resolves domain hosts.
- **Remote syslog** (Status > System Logs > Settings): enable, format **RFC 5424**, source address SOC, server `10.10.99.10:5514`, contents **Firewall events** only (ELK-47).

## 5. Suricata package (IDS, ELK-43 / ELK-44)
System > Package Manager > Available > `suricata`. Then Services > Suricata:

**Global settings:** Install **ETOpen** rules; update interval 12 h; "Live rule swap" on; Remove blocked hosts: n/a (IDS only).

**Interfaces:** add **EXT** and **LAN** (not SOC - the SIEM segment's own traffic would add noise).
| Setting | Value |
|---|---|
| Blocking mode | **Off** (IDS / legacy mode - IPS is out of scope, it would block our own tests) |
| Detect-engine profile | Low (fits 1.5 GB) |
| Pattern matcher | Auto (Hyperscan if available) |
| HOME_NET (Pass list/Home net) | `10.10.10.0/24, 10.10.99.0/24` |
| EXTERNAL_NET | `!$HOME_NET` |
| **EVE JSON Log** | **On**, output type **FILE** |
| EVE logged info | alert, http, dns, tls, ssh, anomaly, flow (flow only on EXT) |
| EVE: log packet payload / packet | Off (size) |
| Community ID | On if offered by the package version (needed for de-dup across EXT+LAN, ELK-55) |

**ET Open categories enabled** (only what the scenario needs, to keep FW01 memory under 85%):
`emerging-scan`, `emerging-exploit`, `emerging-web_server`, `emerging-web_specific_apps`, `emerging-sql`,
`emerging-attack_response`, `emerging-dns`, `emerging-policy`, `emerging-malware`, `emerging-trojan`,
`emerging-shellcode`, `emerging-worm`, `emerging-compromised`, `emerging-ciarmy`, `emerging-dshield`.

Test after enabling (from KALI01): `curl http://203.0.113.1/ -A "BlackSun"` or `nmap -sS 203.0.113.1` -> alert visible in Services > Suricata > Alerts.

## 6. syslog-ng package - Suricata EVE to Logstash over TCP (ELK-46)
Plain pfSense syslog cuts messages at ~1 KB, and large EVE alerts (with http/tls metadata) get truncated. syslog-ng reads
`eve.json` directly and sends each JSON line unchanged over TCP 5140 (the method used by the pfelk project).

System > Package Manager > `syslog-ng`. Services > Syslog-ng > General: Interfaces = SOC, default protocol TCP.
Services > Syslog-ng > Advanced - add three objects:

| Name | Type | Parameters |
|---|---|---|
| `s_suricata` | Source | `{ wildcard-file(base-dir("/var/log/suricata/") filename-pattern("eve.json") recursive(yes) follow-freq(1) flags(no-parse)); };` |
| `d_logstash` | Destination | `{ network("10.10.99.10" port(5140) transport("tcp") template("$MSG\n") disk-buffer(mem-buf-size(10000) disk-buf-size(50000000) reliable(no))); };` |
| `l_suricata` | Log | `{ source(s_suricata); destination(d_logstash); };` |

`template("$MSG\n")` sends one raw JSON object per line, which matches the Logstash `json_lines` codec on port 5140
(`elk01/logstash/pipeline/02-suricata-in.conf`). Verify on ELK01: `sudo tcpdump -A -i any port 5140 | head`.
