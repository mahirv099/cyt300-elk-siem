#!/usr/bin/env python3
"""Clinic SIEM - O7 hardening, finding F1: three RBAC roles and named users (Kibana 9.4.7 feature ids).

Roles (Kibana role API, so Elasticsearch and Kibana privileges are set together):
  clinic_soc_analyst        read logs, dashboards and rules; triage alerts (status); cases, timelines, notes
  clinic_detection_engineer analyst + create/tune rules, dashboards, data views, saved objects; no security/cluster admin
  clinic_siem_admin         everything (cluster all, all indices, all Kibana) under a named account; 'elastic' = break-glass
Users: soc.analyst, det.engineer, siem.admin (passwords typed at hidden prompts; never printed or stored).
Then every user is tested with real requests (has_privileges, read rules, create + delete a disabled test rule).

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-); python3 hardening/rbac-setup.py; unset EP
Safe to re-run: roles are replaced; for an existing user, press Enter at the prompt to keep the password.
"""
import base64, getpass, json, os, ssl, sys, urllib.error, urllib.request

ES = "https://10.10.99.10:9200"
KB = "https://10.10.99.10:5601"
CTX = ssl._create_unverified_context()
ALERTS = [".alerts-security.alerts-default", ".internal.alerts-security.alerts-default-*"]
LISTS = [".lists-default*", ".items-default*"]
SOURCES = ["logs-*", "filebeat-*"]

ANALYST_KB = {"siemV5": ["read"], "securitySolutionRulesV4": ["read"], "securitySolutionAlertsV1": ["all"],
              "securitySolutionCasesV3": ["all"], "securitySolutionTimeline": ["all"], "securitySolutionNotes": ["all"],
              "discover_v2": ["read"], "dashboard_v2": ["read"], "visualize_v2": ["read"]}
ENGINEER_KB = dict(ANALYST_KB, **{"siemV5": ["all"], "securitySolutionRulesV4": ["all"], "discover_v2": ["all"],
                                   "dashboard_v2": ["all"], "visualize_v2": ["all"], "savedObjectsManagement": ["all"],
                                   "indexPatterns": ["all"], "actions": ["read"], "maintenanceWindow": ["read"],
                                   "dev_tools": ["read"]})
ROLES = {
    "clinic_soc_analyst": {
        "description": "CLINIC SOC analyst: read logs/dashboards/rules, triage alerts, cases",
        "elasticsearch": {"cluster": [], "indices": [
            {"names": SOURCES, "privileges": ["read", "view_index_metadata"]},
            {"names": ALERTS, "privileges": ["read", "write", "maintenance", "view_index_metadata"]},
            {"names": LISTS, "privileges": ["read", "view_index_metadata"]}]},
        "kibana": [{"base": [], "feature": ANALYST_KB, "spaces": ["default"]}]},
    "clinic_detection_engineer": {
        "description": "CLINIC detection engineer: analyst + rules, dashboards, data views; no security or cluster admin",
        "elasticsearch": {"cluster": ["monitor"], "indices": [
            {"names": SOURCES, "privileges": ["read", "view_index_metadata"]},
            {"names": ALERTS, "privileges": ["read", "write", "maintenance", "view_index_metadata"]},
            {"names": LISTS, "privileges": ["all"]}]},
        "kibana": [{"base": [], "feature": ENGINEER_KB, "spaces": ["default"]}]},
    "clinic_siem_admin": {
        "description": "CLINIC SIEM administrator (named account; 'elastic' kept for break-glass only)",
        "elasticsearch": {"cluster": ["all"], "indices": [{"names": ["*"], "privileges": ["all"], "allow_restricted_indices": False}]},
        "kibana": [{"base": ["all"], "feature": {}, "spaces": ["*"]}]},
}
USERS = [("soc.analyst", "SOC Analyst (test account)", "clinic_soc_analyst"),
         ("det.engineer", "Detection Engineer (test account)", "clinic_detection_engineer"),
         ("siem.admin", "SIEM Administrator (test account)", "clinic_siem_admin")]


def auth(user, pw):
    return "Basic " + base64.b64encode(("%s:%s" % (user, pw)).encode()).decode()


ELASTIC = auth("elastic", os.environ["EP"])


def call(base, method, path, body=None, who=ELASTIC):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(base + path, data=data, method=method,
                                 headers={"Authorization": who, "Content-Type": "application/json", "kbn-xsrf": "true",
                                          "elastic-api-version": "2023-10-31"})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else {})
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:300]}


def ask_password(user, exists):
    while True:
        p1 = getpass.getpass("  Password for %s%s: " % (user, " (Enter = keep current)" if exists else ""))
        if exists and p1 == "":
            return None
        if len(p1) < 12:
            print("    at least 12 characters, try again"); continue
        if getpass.getpass("  Repeat password for %s: " % user) != p1:
            print("    passwords differ, try again"); continue
        return p1


print("=== 1. Roles (Kibana role API) ===")
for name, r in ROLES.items():
    body = {"description": r["description"], "elasticsearch": r["elasticsearch"], "kibana": r["kibana"]}
    code, res = call(KB, "PUT", "/api/security/role/" + name, body)
    print("  %-28s %s" % (name, "OK" if code in (200, 204) else "FAILED HTTP %s %s" % (code, res.get("error", res))))
    if code not in (200, 204):
        sys.exit(1)

print("\n=== 2. Users (hidden password prompts) ===")
creds = {}
for user, full, role in USERS:
    code, _ = call(ES, "GET", "/_security/user/" + user)
    exists = code == 200
    pw = ask_password(user, exists)
    body = {"roles": [role], "full_name": full, "enabled": True, "metadata": {"clinic": "O7/F1"}}
    if pw:
        body["password"] = pw
    code, res = call(ES, "PUT", "/_security/user/" + user, body)
    print("  %-14s role=%-26s %s" % (user, role, "OK" if code == 200 else "FAILED HTTP %s %s" % (code, res.get("error", res))))
    if code != 200:
        sys.exit(1)
    creds[user] = pw

print("\n=== 3. Tests as each user ===")
TEST_RULE = {"rule_id": "clinic-rbac-test", "name": "RBAC test (created and deleted by rbac-setup.py)",
             "description": "Temporary rule for the RBAC test", "type": "query", "language": "kuery", "index": ["logs-*"],
             "query": 'event.dataset : "clinic-none"', "severity": "low", "risk_score": 1, "enabled": False,
             "interval": "5m", "from": "now-6m"}
print("  %-13s %-15s %-10s %-12s %-10s %-11s" % ("user", "manage_security", "read logs", "write alerts", "read rules",
                                                  "create rule"))
for user, _, _ in USERS:
    pw = creds.get(user)
    if pw is None:
        pw = getpass.getpass("  (test) current password for %s: " % user)
    who = auth(user, pw)
    code, hp = call(ES, "POST", "/_security/user/_has_privileges", {
        "cluster": ["manage_security"],
        "index": [{"names": ["logs-*"], "privileges": ["read"]},
                  {"names": [".alerts-security.alerts-default"], "privileges": ["write"]}]}, who)
    if code != 200:
        print("  %-13s login/has_privileges FAILED HTTP %s %s" % (user, code, hp.get("error", hp))); continue
    sec = hp["cluster"]["manage_security"]
    rl = hp["index"]["logs-*"]["read"]
    wa = hp["index"][".alerts-security.alerts-default"]["write"]
    c_find, _ = call(KB, "GET", "/api/detection_engine/rules/_find?per_page=1", None, who)
    c_new, _ = call(KB, "POST", "/api/detection_engine/rules", TEST_RULE, who)
    if c_new == 200:
        call(KB, "DELETE", "/api/detection_engine/rules?rule_id=clinic-rbac-test", None, who)
    print("  %-13s %-15s %-10s %-12s %-10s %-11s" % (user, sec, rl, wa, "HTTP %s" % c_find,
                                                      "HTTP %s" % c_new + (" (deleted)" if c_new == 200 else "")))
creds.clear()
print("\nExpected: analyst  False True True 200 403 | engineer False True True 200 200 | admin True True True 200 200")
