#!/usr/bin/env python3
"""Clinic SIEM - O7 hardening, ELK-34: 0 replicas on the single-node cluster (yellow -> green).

Before: every index asks for 1 replica, which a one-node cluster can never place, so the cluster stays yellow
        (29 Nov: 15 unassigned replica shards).
After:  new backing indices of logs-*-clinic (logs@custom component template) and of the OTX stream
        (filebeat-9.4.7 index template) are created with 0 replicas, and every index that has an unassigned
        replica is set to 0. Kibana's own .lists/.items templates are not edited.

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-); python3 hardening/replicas-zero.py; unset EP
Both templates and the shard list are backed up to ~/replicas-backup-<UTC time>.json first. Safe to re-run.
"""
import base64, datetime, json, os, ssl, sys, urllib.error, urllib.request

ES = "https://10.10.99.10:9200"
CTX = ssl._create_unverified_context()
AUTH = "Basic " + base64.b64encode(("elastic:" + os.environ["EP"]).encode()).decode()
FB_TEMPLATE = "filebeat-9.4.7"
# Keys a PUT accepts; GET also returns read-only ones (created_date_millis, modified_date_millis).
CT_KEYS = ("template", "version", "_meta", "deprecated")
IT_KEYS = ("index_patterns", "template", "composed_of", "priority", "version", "_meta", "data_stream",
           "allow_auto_create", "ignore_missing_component_templates", "deprecated")


def es(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ES + path, data=data, method=method,
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:400]}


def must(step, code, r):
    ok = code in (200, 201)
    print("  %-58s %s" % (step, "OK" if ok else "FAILED HTTP %s %s" % (code, r.get("error", r))))
    if not ok:
        sys.exit(1)


def zero_replicas(tmpl):
    tmpl.setdefault("template", {}).setdefault("settings", {}).setdefault("index", {})["number_of_replicas"] = "0"
    return tmpl


def unassigned_replicas():
    code, shards = es("GET", "/_cat/shards?format=json&h=index,prirep,state")
    if code != 200:
        return []
    return sorted({s["index"] for s in shards if s.get("prirep") == "r" and s.get("state") == "UNASSIGNED"})


# ---- 1. Backup -------------------------------------------------------------------------------------------
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
backup = {"component_logs_custom": es("GET", "/_component_template/logs@custom"),
          "index_template_filebeat": es("GET", "/_index_template/" + FB_TEMPLATE),
          "shards_before": es("GET", "/_cat/shards?format=json&h=index,prirep,state")}
bfile = os.path.expanduser("~/replicas-backup-%s.json" % stamp)
with open(bfile, "w") as f:
    json.dump(backup, f, indent=1)
os.chmod(bfile, 0o600)
print("=== 1. Backup written: %s ===" % bfile)

# ---- 2. New clinic log indices: logs@custom component template (merged, keeps the ILM policy) -------------
print("\n=== 2. New indices: component template logs@custom ===")
code, cur = backup["component_logs_custom"]
if code != 200 or not cur.get("component_templates"):
    print("  logs@custom not found (ilm-retention.py creates it): stopping")
    sys.exit(1)
ct = {k: v for k, v in cur["component_templates"][0]["component_template"].items() if k in CT_KEYS}
zero_replicas(ct)
ct.setdefault("_meta", {})["clinic_replicas"] = "ELK-34: index.number_of_replicas = 0 (single node)"
must("PUT _component_template/logs@custom", *es("PUT", "/_component_template/logs@custom", ct))

# ---- 3. New OTX indices: Filebeat's index template (everything else kept as is) -------------------------
print("\n=== 3. New indices: index template %s ===" % FB_TEMPLATE)
code, cur = backup["index_template_filebeat"]
if code == 200 and cur.get("index_templates"):
    it = {k: v for k, v in cur["index_templates"][0]["index_template"].items() if k in IT_KEYS}
    zero_replicas(it)
    must("PUT _index_template/" + FB_TEMPLATE, *es("PUT", "/_index_template/" + FB_TEMPLATE, it))
else:
    print("  %s not found: skipped" % FB_TEMPLATE)

# ---- 4. Existing indices with an unassigned replica ------------------------------------------------------
print("\n=== 4. Existing indices ===")
idx = unassigned_replicas()
print("  indices with an unassigned replica: %d" % len(idx))
if idx:
    must("PUT <%d indices>/_settings number_of_replicas 0" % len(idx),
         *es("PUT", "/%s/_settings" % ",".join(idx), {"index": {"number_of_replicas": 0}}))

# ---- 5. Check ----------------------------------------------------------------------------------------
print("\n=== 5. Check ===")
es("GET", "/_cluster/health?wait_for_status=green&timeout=60s")
code, h = es("GET", "/_cluster/health?filter_path=status,active_primary_shards,unassigned_shards")
print("  cluster: status=%s, primaries=%s, unassigned=%s" % (h.get("status"), h.get("active_primary_shards"),
                                                            h.get("unassigned_shards")))
left = unassigned_replicas()
if left:
    print("  still unassigned: %s" % ", ".join(left))
for name in ("logs-linux-clinic", FB_TEMPLATE):
    code, r = es("POST", "/_index_template/_simulate_index/" + name)
    s = r.get("template", {}).get("settings", {}).get("index", {}) if code == 200 else {}
    print("  next index of %-20s replicas=%s ilm=%s" % (name, s.get("number_of_replicas", "?"),
                                                        s.get("lifecycle", {}).get("name", "?")))
