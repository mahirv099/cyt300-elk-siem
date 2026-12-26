# Clinic SIEM — ELK Security Dashboard

Infrastructure-as-code for our SIEM lab: a segmented clinic network (pfSense, Windows AD, Ubuntu) monitored by a
self-built Elastic Stack 9.4.7 pipeline with **AlienVault OTX enrichment**.

The project is organised around the four core SIEM functions:

| Phase | SIEM function | Component | Config in this repo |
|---|---|---|---|
| 1 | **Ingestion** | Winlogbeat + Sysmon (DC01, WS01), Filebeat (SRV01), pfSense filterlog, Suricata EVE via syslog-ng | `fw01/README.md`, `elk01/logstash/pipeline/0*-in.conf` |
| 2 | **Normalization** | Logstash pipeline-to-pipeline -> Elastic Common Schema | `elk01/logstash/config/pipelines.yml`, `elk01/logstash/pipeline/*.conf` |
| 3 | **Correlation** | Elasticsearch data streams + Kibana detection engine (EQL sequence rules) | `elk01/docker-compose.yml` (es01) - rules added in M5-M7 |
| 4 | **Enrichment** (core idea) | AlienVault OTX indicators (Filebeat threatintel module) + indicator-match rules, ATT&CK tags, asset criticality | `elk01/filebeat/`, `elk01/logstash/pipeline/40-suricata.conf` |
| 5 | Output | Kibana SOC dashboards, threat-intel hits panel | exported NDJSON (M6-M7) |

## Layout
```
elk01/
  docker-compose.yml        es01, kibana, logstash, filebeat-otx + one-shot setup (TLS CA/certs, users)
  .env.example              copy to .env; passwords, Kibana keys, OTX key
  setup/                    setup.sh, instances.yml (cert SANs), roles/*.json (least privilege)
  logstash/config/          logstash.yml, pipelines.yml
  logstash/pipeline/        00-02 inputs, 10-40 per-source ECS pipelines, 90 output
  filebeat/                 filebeat.yml, modules.d/threatintel.yml (OTX)
fw01/README.md              interfaces, aliases, rule table, NTP/DNS, Suricata, syslog-ng
docs/M3-lab-build-runbook.md  step-by-step build with verification commands
```

## ELK01 build (Ubuntu 24.04, 6 GB RAM, 2 vCPU, 80 GB disk, NIC on VMnet4 10.10.99.10/24, gw/DNS 10.10.99.1)
```bash
# 1. Docker Engine + compose plugin
sudo apt update && sudo apt install -y ca-certificates curl git openssl
sudo install -m 0755 -d /etc/apt/keyrings
sudo curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
echo "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu $(. /etc/os-release && echo $VERSION_CODENAME) stable" | sudo tee /etc/apt/sources.list.d/docker.list
sudo apt update && sudo apt install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin
sudo usermod -aG docker $USER && newgrp docker

# 2. Kernel setting Elasticsearch requires
echo "vm.max_map_count=262144" | sudo tee /etc/sysctl.d/99-elasticsearch.conf && sudo sysctl --system

# 3. Get the repo and set secrets
git clone <repo-url> && cd clinic-siem-elk/elk01
cp .env.example .env
for k in KIBANA_ENCRYPTION_KEY KIBANA_SECURITY_KEY KIBANA_REPORTING_KEY; do sed -i "s/^$k=.*/$k=$(openssl rand -hex 32)/" .env; done
nano .env                     # set the 4 passwords and OTX_API_KEY

# 4. Start the core first (fits memory better), then the rest
docker compose up -d setup es01 kibana
docker compose logs -f setup  # wait for "[setup] complete"

# 5. Logstash key must be PKCS#8 (only if setup printed the openssl NOTE)
sudo openssl pkcs8 -topk8 -nocrypt -in certs/logstash/logstash.key -out certs/logstash/logstash.pkcs8.key
sudo chown 1000:0 certs/logstash/logstash.pkcs8.key

# 6. Start ingestion + enrichment
docker compose up -d logstash filebeat-otx

# 7. Verify
docker compose ps
curl --cacert certs/ca/ca.crt -u elastic https://10.10.99.10:9200/_cluster/health?pretty   # green or yellow (single node)
ss -lntu | grep -E '5044|5140|5514|5601|9200'
# Kibana: https://10.10.99.10:5601 from the analyst PC (accept the CA or import certs/ca/ca.crt)
```

## Security notes
- Ports bind to 10.10.99.10 only; LAN hosts can reach 5044 only (FW01 rule L1/L4).
- TLS on ES HTTP + transport, Kibana HTTPS, Logstash Beats input; one CA from `elasticsearch-certutil`.
- Services never use `elastic`: `logstash_internal` and `filebeat_internal` have write-only roles.
- `.env` and `certs/` are git-ignored. The OTX key lives only in `.env`.
- Basic licence (free): security, detection engine, EQL, indicator-match rules are included.
