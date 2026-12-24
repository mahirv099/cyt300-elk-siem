#!/usr/bin/env python3
"""Clinic SIEM - O7 hardening, finding F3: data retention (ILM).

Before: the built-in 'logs' policy and Filebeat's 'filebeat' policy only roll over (hot phase) and never delete.
After:  logs-*-clinic use 'clinic-logs-30d' (rollover every 7 days or 10 GB per shard, delete 30 days after rollover);
        the 'filebeat' policy (OTX indicators) gets the same delete phase. Elastic's managed 'logs' policy is not edited.

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-); python3 hardening/ilm-retention.py; unset EP
Backups of everything it changes go to ~/ilm-backup-<UTC time>.json first. Safe to re-run.
"""
import base64, datetime, json, os, ssl, sys, urllib.error, urllib.request

ES = "https://10.10.99.10:9200"
CTX = ssl._create_unverified_context()
AUTH = "Basic " + base64.b64encode(("elastic:" + os.environ["EP"]).encode()).decode()
POLICY = "clinic-logs-30d"
DELETE_AFTER = "30d"
STREAMS = "logs-*-clinic"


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


# ---- 1. Backup -------------------------------------------------------------------------------------------
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
backup = {}
for name, path in (("ilm_logs", "/_ilm/policy/logs"), ("ilm_filebeat", "/_ilm/policy/filebeat"),
                   ("ilm_clinic", "/_ilm/policy/" + POLICY), ("component_logs_custom", "/_component_template/logs@custom"),
                   ("stream_settings", "/%s/_settings/index.lifecycle*" % STREAMS)):
    backup[name] = es("GET", path)
bfile = os.path.expanduser("~/ilm-backup-%s.json" % stamp)
with open(bfile, "w") as f:
    json.dump(backup, f, indent=1)
os.chmod(bfile, 0o600)
print("=== 1. Backup written: %s ===" % bfile)

# ---- 2. Policy for the clinic log data streams ---------------------------------------------------------
print("\n=== 2. Lifecycle policy %s ===" % POLICY)
policy = {"policy": {"_meta": {"description": "CLINIC O7/F3: rollover 7 d or 10 GB per shard, delete 30 d after rollover"},
                     "phases": {"hot": {"min_age": "0ms", "actions": {"rollover": {"max_age": "7d",
                                                                                   "max_primary_shard_size": "10gb"}}},
                                "delete": {"min_age": DELETE_AFTER, "actions": {"delete": {}}}}}}
must("PUT _ilm/policy/" + POLICY, *es("PUT", "/_ilm/policy/" + POLICY, policy))

# ---- 3. Future backing indices: logs@custom component template (merged, not replaced) --------------------
print("\n=== 3. New indices: component template logs@custom ===")
code, cur = backup["component_logs_custom"]
tmpl = {"template": {}}
if code == 200 and cur.get("component_templates"):
    tmpl = cur["component_templates"][0]["component_template"]
    print("  existing logs@custom found: merging (backup above)")
else:
    print("  no logs@custom component template yet: creating it")
settings = tmpl.setdefault("template", {}).setdefault("settings", {})
settings.setdefault("index", {}).setdefault("lifecycle", {})["name"] = POLICY
tmpl.setdefault("_meta", {})["clinic"] = "O7/F3 retention: index.lifecycle.name = %s" % POLICY
must("PUT _component_template/logs@custom", *es("PUT", "/_component_template/logs@custom", tmpl))

# ---- 4. Existing backing indices of the clinic streams -------------------------------------------------
print("\n=== 4. Existing indices of %s ===" % STREAMS)
must("PUT %s/_settings index.lifecycle.name" % STREAMS,
     *es("PUT", "/%s/_settings" % STREAMS, {"index": {"lifecycle": {"name": POLICY}}}))

# ---- 5. OTX indicators: add the delete phase to the 'filebeat' policy ------------------------------------
print("\n=== 5. OTX indicators: 'filebeat' policy ===")
code, fb = backup["ilm_filebeat"]
if code == 200 and "filebeat" in fb:
    fbp = {"policy": {k: v for k, v in fb["filebeat"]["policy"].items() if k in ("phases", "_meta")}}
    fbp["policy"]["phases"]["delete"] = {"min_age": DELETE_AFTER, "actions": {"delete": {}}}
    must("PUT _ilm/policy/filebeat (+ delete %s)" % DELETE_AFTER, *es("PUT", "/_ilm/policy/filebeat", fbp))
else:
    print("  'filebeat' policy not found: skipped")

# ---- 6. Check ----------------------------------------------------------------------------------------
print("\n=== 6. Check ===")
for p in (POLICY, "filebeat"):
    code, r = es("GET", "/_ilm/policy/" + p)
    if code == 200:
        ph = r[p]["policy"]["phases"]
        print("  policy %-16s %s" % (p, ", ".join("%s(%s: %s)" % (k, v.get("min_age"), "+".join(v.get("actions", {})))
                                                   for k, v in ph.items())))
code, r = es("GET", "/_data_stream/" + STREAMS)
for d in r.get("data_streams", []):
    print("  stream %-34s ilm=%s" % (d["name"], d.get("ilm_policy")))
code, r = es("GET", "/%s/_ilm/explain?filter_path=indices.*.policy,indices.*.phase,indices.*.step" % STREAMS)
pols = sorted({v.get("policy") for v in r.get("indices", {}).values()})
print("  backing indices: %d, managed by %s" % (len(r.get("indices", {})), pols))
code, r = es("GET", "/filebeat-*/_ilm/explain?filter_path=indices.*.policy")
print("  filebeat backing indices managed by %s" % sorted({v.get("policy") for v in r.get("indices", {}).values()}))
