#!/usr/bin/env bash
# Clinic SIEM - one-shot setup for ELK01: certificates, built-in passwords, least-privilege roles/users.
# Runs inside the "setup" container (Elasticsearch image, as root). Safe to re-run.
set -euo pipefail
cd /usr/share/elasticsearch

for v in ELASTIC_PASSWORD KIBANA_PASSWORD LOGSTASH_PASSWORD FILEBEAT_PASSWORD; do
  if [ -z "${!v:-}" ]; then echo "ERROR: set $v in .env"; exit 1; fi
done

C=config/certs
# 1. Certificate authority
if [ ! -f "$C/ca/ca.crt" ]; then
  echo "[setup] creating CA"
  bin/elasticsearch-certutil ca --silent --pem -out "$C/ca.zip"
  unzip -o -q "$C/ca.zip" -d "$C"
fi

# 2. Node / service certificates (es01, kibana, logstash) signed by the CA
if [ ! -f "$C/es01/es01.crt" ]; then
  echo "[setup] creating certificates"
  bin/elasticsearch-certutil cert --silent --pem -out "$C/certs.zip" \
    --in /setup/instances.yml --ca-cert "$C/ca/ca.crt" --ca-key "$C/ca/ca.key"
  unzip -o -q "$C/certs.zip" -d "$C"
fi

# 3. Logstash's Beats input needs a PKCS#8 key
if [ ! -f "$C/logstash/logstash.pkcs8.key" ]; then
  if command -v openssl >/dev/null 2>&1; then
    openssl pkcs8 -topk8 -nocrypt -in "$C/logstash/logstash.key" -out "$C/logstash/logstash.pkcs8.key"
  else
    echo "[setup] NOTE: openssl not in image - run the PKCS#8 step on the ELK01 host (README step 6)"
  fi
fi

# 4. Permissions: ES/Kibana run as uid 1000 gid 0; Logstash as uid 1000
chown -R root:0 "$C"
find "$C" -type d -exec chmod 750 {} \;
find "$C" -type f -exec chmod 640 {} \;
chmod 755 "$C" "$C/ca"; chmod 644 "$C/ca/ca.crt"; chmod 600 "$C/ca/ca.key"
chown -R 1000:0 "$C/logstash"

# 5. Wait for Elasticsearch, then set passwords, roles and users
echo "[setup] waiting for Elasticsearch..."
until curl -s --cacert "$C/ca/ca.crt" https://es01:9200 | grep -q "missing authentication credentials"; do sleep 10; done

ES=https://es01:9200
api() { curl -s --cacert "$C/ca/ca.crt" -u "elastic:${ELASTIC_PASSWORD}" -H "Content-Type: application/json" "$@"; echo; }

until api -X POST "$ES/_security/user/kibana_system/_password" -d "{\"password\":\"${KIBANA_PASSWORD}\"}" | grep -q "^{}"; do sleep 5; done
echo "[setup] kibana_system password set"

for r in logstash_writer filebeat_writer; do   # soc_analyst role: RBAC (M4)
  api -X PUT "$ES/_security/role/$r" -d @"/setup/roles/$r.json"
done

api -X PUT "$ES/_security/user/logstash_internal" \
  -d "{\"password\":\"${LOGSTASH_PASSWORD}\",\"roles\":[\"logstash_writer\"],\"full_name\":\"Logstash writer (Phase 2)\"}"
api -X PUT "$ES/_security/user/filebeat_internal" \
  -d "{\"password\":\"${FILEBEAT_PASSWORD}\",\"roles\":[\"filebeat_writer\"],\"full_name\":\"Filebeat OTX writer (Phase 4)\"}"

echo "[setup] complete"
