# Clinic SIEM: Security Dashboard on the ELK Stack

A security monitoring system (SIEM) for a small healthcare clinic, built on free software. It collects logs from the firewall, IDS, Linux and Windows servers, puts them in one format, checks them against live threat intelligence, and raises alerts an analyst can act on.

The clinic is fictional. The lab, the attacks and the results are real.

## Results

| Measure | Result |
|---|---|
| Average time to detect the three baseline attacks | **48.5 s**, down from 228 s by manual search (79% faster) |
| Detection rules | 9 of 9 fired in testing, each mapped to MITRE ATT&CK |
| False positives in a 30-minute benign run | 0 |
| Log sources | 5: pfSense, Suricata, Linux/Apache, Windows domain controller, AlienVault OTX |
| Dashboards | 3: SOC Overview, Authentication, Network and IDS |
| Security review of the SIEM itself | 12 findings: 11 fixed, 1 accepted |
| Software and hardware bought | $0 |

## Architecture

The lab runs in VMware Workstation on one PC. A pfSense firewall separates three zones, and everything not explicitly allowed is blocked and logged.

```mermaid
flowchart LR
  subgraph EXT["EXT: simulated internet"]
    KALI["KALI01<br/>attacker"]
  end
  subgraph LAN["LAN: clinic network"]
    SRV["SRV01<br/>Ubuntu, Apache, patient portal"]
    DC["DC01<br/>Windows Server 2025, Active Directory"]
  end
  subgraph SOC["SOC: monitoring network"]
    LS["Logstash"] --> ES["Elasticsearch"] --> KB["Kibana<br/>rules and dashboards"]
  end
  FW["FW01<br/>pfSense and Suricata"]
  OTX["AlienVault OTX"]
  KALI -->|"web and SSH only"| FW
  FW --> SRV
  SRV -->|"Filebeat, mutual TLS"| LS
  DC -->|"Winlogbeat, mutual TLS"| LS
  FW -->|"firewall and IDS logs"| LS
  OTX -->|"hourly indicators"| ES
```

![Final lab architecture](docs/images/architecture.png)

## How it works

1. **Collect.** Filebeat, Winlogbeat with Sysmon, pfSense syslog and Suricata events are sent to Logstash.
2. **Normalize.** Elasticsearch ingest pipelines map the sources to the Elastic Common Schema, so one search finds an attacker across all of them.
3. **Correlate.** Detection rules run every minute. Two of them link separate events into one attack.
4. **Enrich.** DNS lookups and connections are compared with OTX indicators. Matching alerts carry the threat details.
5. **Show.** Three Kibana dashboards, where each panel answers an analyst's question.

![SOC Overview dashboard](docs/images/dashboard-soc-overview.png)

## Detection rules

| Rule | Detects | ATT&CK | Severity |
|---|---|---|---|
| UC-01 | Port scan | T1046 | Medium |
| UC-02 | SSH brute force | T1110.001 | High |
| UC-03 | Scan, then brute force, then a successful login | T1046, T1110.001, T1078 | Critical |
| UC-04 | SQL injection on the patient portal | T1190 | High |
| UC-06 | New account added to an admin group | T1136.002, T1098.007 | High |
| UC-07 | Kerberoasting | T1558.003 | High |
| UC-08 | Encoded PowerShell | T1059.001, T1027.010 | Medium |
| UC-10 | sudo used by a non-admin account | T1548.003 | High |
| UC-11 | Traffic to a known malicious domain or IP | T1071.004 | High |

## Test results

Time to detect is the alert time minus the attack start time, except DT-03, which counts from the successful login.

| Test | Attack | Rule | Time to detect |
|---|---|---|---|
| DT-01 | Port scan | UC-01 | 68.2 s |
| DT-02 | SSH brute force | UC-02 | 49.5 s |
| DT-03 | Scan, brute force and login | UC-03 | 32.0 s |
| DT-04 | SQL injection | UC-04 | 27.8 s |
| DT-05 | sudo by a standard user | UC-10 | 82.5 s |
| DT-06 | DNS lookup of a listed domain | UC-11 | 58.7 s |
| DT-07 | 30 minutes of normal activity | none | No alerts |
| DT-08 | DNS lookup of the WannaCry kill-switch domain | UC-11 | 41.5 s |
| DT-09 | New account made Domain Admin | UC-06 | 18.4 s |
| DT-10 | Kerberoasting | UC-07 | 21.1 s |
| DT-11 | Encoded PowerShell | UC-08 | 23.9 s |

![A WannaCry lookup flagged with its AlienVault OTX details](docs/images/alert-otx-enrichment.png)

DT-08 is safe to run: the domain has been controlled by researchers since 2017, and the test only looks up its name.

## Hardening

- Mutual TLS between the log shippers and Logstash
- Three access roles in Kibana, with named users instead of the built-in admin
- 30-day log retention
- Internet access from the SIEM limited to HTTPS
- External scan repeated after the fixes: no unexpected open ports

## Problems worth reading about

- **Suricata sent nothing for five weeks.** The forwarding package was configured but never enabled. Once it was, 12,820 stored events arrived and matched the firewall's own counts.
- **Windows logs looked healthy but were not parsed.** There were no errors, yet a planted test command could not be found. Winlogbeat was not passing its pipeline name to Logstash. I fixed the routing and reprocessed 3,180 events with no failures.
- **The threat feed looped on empty pages.** It stored 5,129 junk records. Two settings fixed the paging, and the feed then ran for more than 24 hours without a bad record.

## Limits

- This is a lab with one Elasticsearch node, not a production deployment.
- Attacks came from scripts I ran myself, so real detection times would vary.
- Suricata cannot see traffic that stays inside the LAN. Sysmon and Windows logs cover part of that gap.

## Files

| Path | What it is |
|---|---|
| `detection-rules/` | The nine rules as code, and the loader for the WannaCry test indicator |
| `dashboards/` | Scripts that build the three Kibana dashboards |
| `hardening/` | Access roles, log retention and replica settings |
| `windows/` | Domain controller telemetry: audit policy, PowerShell logging, Sysmon, and Winlogbeat log shipping (mutual TLS) |
| `attacks/` | Timed attack script used for the baseline and the tests |
| `elk01/` | The deployable Elastic Stack — Docker Compose, Logstash pipelines, Filebeat/OTX enrichment, TLS setup and least-privilege roles |
| `fw01/` | pfSense firewall and IDS setup — interfaces, rules, Suricata, syslog |
| `docs/` | [Build-and-deploy guide](docs/build-and-deploy.md), [step-by-step runbook](docs/build-runbook.md), and images |

The whole stack is deployable from `elk01/` — see [docs/build-and-deploy.md](docs/build-and-deploy.md) for the full build. Secrets (`.env`, TLS certs) are git-ignored and never committed.

## About

Group capstone project, Fall 2026. Grade: A+. I was team leader and did the design, build, detection rules, testing and documentation. How I ran it as project manager — the plan, schedule and team coordination — is in [PROJECT-MANAGEMENT.md](PROJECT-MANAGEMENT.md).

**Mahir Vahora** · [github.com/mahirv099](https://github.com/mahirv099)

The attack scripts are for isolated labs only. Do not run them against systems you do not own.
