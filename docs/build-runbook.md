# M3 lab build — tonight's runbook (28 Sep 2026)

**Goal before 7:59 PM:** a working network core and SIEM core, with a screenshot of each step.
**Order:** VMnets → FW01 → Suricata → ELK01 → first event in Kibana.
Windows VMs (DC01, WS01) and SRV01 move to Sprint 3. Say that openly in the deck.

Budget: about 4–5 hours. Take each 📸 screenshot as you reach it, name it as shown, and put all of them in one folder.

---

## 0. Before you start (15 min)
- Downloads (start these first, they take the longest):
  - pfSense CE 2.9 installer ISO (netgate.com → pfSense CE → "Download"; free Netgate account, AMD64, ISO)
  - Ubuntu Server 24.04 LTS ISO
- VMware Workstation Pro (free) installed. At least 90 GB free disk.

## 1. Virtual networks — ELK-21 (15 min)
VMware → Edit → **Virtual Network Editor** → *Change Settings* (admin):

| Network | Type | Subnet | DHCP | Connect host adapter |
|---|---|---|---|---|
| VMnet2 | Host-only | 203.0.113.0 / 255.255.255.0 | **Off** | **Off** |
| VMnet3 | Host-only | 10.10.10.0 / 255.255.255.0 | **Off** | **Off** |
| VMnet4 | Host-only | 10.10.99.0 / 255.255.255.0 | **Off** | **On** |
| VMnet8 | NAT | (leave default) | On | On |

Then set the host's VMnet4 adapter to static **10.10.99.100/24**, no gateway (Windows: `ncpa.cpl` → VMware Network Adapter VMnet4 → IPv4).

📸 `01-vmnet-editor.png` — the Virtual Network Editor showing all four networks.

## 2. FW01 pfSense — ELK-22 (60–75 min)
**VM:** New VM → Custom → pfSense ISO → OS "FreeBSD 14 64-bit" → 1 vCPU, **1.5 GB**, 16 GB disk.
**NICs, in this order:** NIC1 VMnet8 · NIC2 VMnet2 · NIC3 VMnet3 · NIC4 VMnet4.

**Install:** accept defaults (ZFS or UFS both fine) → reboot → remove ISO.

**Console menu → 1) Assign interfaces:**
- VLANs? `n`
- WAN = `em0`, LAN = `em2`, Optional 1 = `em1`, Optional 2 = `em3`

**Console → 2) Set interface IP:**
- LAN (em2): `10.10.10.1/24`, no DHCP server, no upstream gateway
- OPT1 (em1): `203.0.113.1/24`
- OPT2 (em3): `10.10.99.1/24`, no DHCP server (the host is static .100). Answer "revert to HTTP" = n.

📸 `02-fw01-console.png` — the console showing all 4 interfaces with IPs.

**Let the host reach the GUI.** The anti-lockout rule only covers LAN, and the host sits on SOC. Open the console, choose **8) Shell**, and run:
`easyrule pass opt2 tcp 10.10.99.100 10.10.99.1 443`
(This becomes rule S3 later.)

**Web GUI** from the host: `https://10.10.99.1` (admin / pfsense).

1. Setup wizard: hostname `FW01`, domain `clinic.lab`, DNS 1.1.1.1, timezone America/Toronto, change the admin password.
2. **Interfaces:** rename OPT1 → `EXT`, OPT2 → `SOC`, and tick *Enable* on both.
3. **Firewall → Aliases:** create the 6 aliases from `fw01/README.md` §2.
4. **Firewall → Rules:** create E1–E2, L1–L5, S1–S5 from `fw01/README.md` §3, with *Log* ticked where shown.
5. **Services → NTP:** interfaces LAN + SOC; server `ca.pool.ntp.org`.
6. **Services → DNS Resolver:** interfaces LAN, SOC, localhost; Domain Override `clinic.lab` → 10.10.10.10.
7. **Status → System Logs → Settings → Remote logging:** RFC 5424 · source SOC · server `10.10.99.10:5514` · *Firewall Events* only.

📸 `03-fw01-interfaces.png` (Status → Interfaces) · `04-fw01-rules-ext.png` · `05-fw01-rules-lan.png` · `06-fw01-rules-soc.png` · `07-fw01-remote-syslog.png`

Take a VM snapshot called `fw01-base`.

## 3. Suricata on FW01 — ELK-43 / ELK-44 (30–40 min)
1. **System → Package Manager → Available:** install `suricata` and `syslog-ng`.
2. **Services → Suricata → Global Settings:** tick *Install ETOpen*, update interval 12 hours → Save → **Updates** tab → *Update*.
3. **Interfaces → Add:** EXT, then LAN. Use the settings table in `fw01/README.md` §5 (blocking **off**, EVE JSON **on**, output **FILE**).
4. **EXT Categories:** tick only the 15 categories listed in §5 → Save. Repeat for LAN.
5. Start both interfaces (the green ▶ icon).
6. **Services → Syslog-ng:** General tab = interface SOC, protocol TCP. Advanced tab = add the 3 objects from §6.

📸 `08-suricata-interfaces.png` (both interfaces running) · `09-suricata-eve-settings.png` · `10-suricata-categories.png` · `11-syslog-ng-advanced.png` · `12-fw01-dashboard-memory.png` (the memory value matters, target below 85%)

## 4. ELK01 — ELK-31 / ELK-32 (60–90 min)
**VM:** Ubuntu Server 24.04 · 2 vCPU · **6 GB** · 80 GB thin · NIC **VMnet4**.
- Installer network: manual IPv4 `10.10.99.10/24`, gateway `10.10.99.1`, DNS `10.10.99.1`, search `clinic.lab`
- Hostname `elk01`, tick *Install OpenSSH server*

From the host: `ssh <user>@10.10.99.10`. Copy the repo over, either with `git clone` or by scp-ing the `clinic-siem-elk` folder. Then run **docs/build-and-deploy.md → "ELK01 build"** steps 1–7 exactly.

What you should see:
- `docker compose logs setup` ends with `[setup] complete`
- `_cluster/health` → `"status" : "green"` (or yellow). Yellow is normal on one node if replicas > 0.
- `ss -lntu` shows 5044, 5140, 5514, 5601, 9200 on 10.10.99.10

📸 `13-elk01-compose-ps.png` (all containers *healthy/running*) · `14-elk01-cluster-health.png` · `15-elk01-ports.png` · `16-kibana-login-https.png` (padlock visible) · `17-kibana-home.png`

## 5. First data through the pipeline (20 min) — the money shot
1. From KALI01, if it's built (otherwise skip to step 2): `nmap -sS -p 1-1000 203.0.113.1`
2. Or, with no Kali: in the pfSense GUI go to **Diagnostics → Ping → 10.10.99.10**. Blocked or logged firewall events will flow either way.
3. In Kibana: **Stack Management → Data Views → Create** `logs-*`, timestamp `@timestamp`.
4. In **Discover**, filter `data_stream.dataset : "pfsense.firewall"` and then `data_stream.dataset : "suricata.eve"`.

📸 `18-discover-pfsense.png` · `19-discover-suricata.png` (an alert with `rule.name`, `source.ip`) · `20-index-management-datastreams.png`

If nothing arrives, check `docker compose logs logstash | tail -50` and run `sudo tcpdump -ni any port 5514 or port 5140` on ELK01.

## 6. OTX key — ELK-89 (10 min, can be done any time)
Sign up at otx.alienvault.com → *Settings* → copy your OTX Key → paste it into `elk01/.env` as `OTX_API_KEY` → `docker compose up -d filebeat-otx`.
Check with `docker compose logs filebeat-otx | grep -i otx`. After the first poll, Discover on `filebeat-*` with `threat.indicator.type : *` shows indicators.

📸 `21-otx-pulses.png` (the OTX page, **with the key hidden**) · `22-discover-otx-indicators.png`

---

## What to tell me when you're done (or at 5 PM, whichever comes first)
Send the screenshots and tell me which steps worked. I'll drop them into the deck and report. Anything not finished gets described as "configured in repo, deployment in Sprint 3". We don't claim it as running.
