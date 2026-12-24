#!/usr/bin/env python3
"""Clinic SIEM - core detection rules, created or updated through the Kibana API.

Rules: UC-01 port scan, UC-02 SSH brute force, UC-03 EQL scan -> brute force -> login,
UC-04 web attack on the portal, UC-10 sudo by a non-admin account, UC-11 OTX indicator match.
Every rule runs every minute; look-back 30 s longer than the interval (EQL: 30 min for the sequence).
Field names come from the stored documents checked on 16 Nov (ECS via logs@custom, D47).

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-); python3 detection-rules/clinic-rules.py; unset EP
Safe to re-run: an existing rule (same rule_id) is replaced, not duplicated.
22 Nov: UC-10 now requires user.name (PAM "authentication failure" lines from the admin have none and alerted).
23 Nov: Windows rules UC-06 (EQL 4720 -> admin group add, by SID), UC-07 (RC4 service ticket), UC-08 (encoded
PowerShell, Sysmon 1); field names from probe events on DC01.
"""
import base64, json, os, ssl, time, urllib.error, urllib.request

ES = "https://10.10.99.10:9200"
KB = "https://10.10.99.10:5601"
CTX = ssl._create_unverified_context()
AUTH = "Basic " + base64.b64encode(("elastic:" + os.environ["EP"]).encode()).decode()


def call(url, body=None, method=None, kbn=False):
    headers = {"Authorization": AUTH, "Content-Type": "application/json"}
    if kbn:
        headers.update({"kbn-xsrf": "true", "elastic-api-version": "2023-10-31"})
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers=headers, method=method or ("POST" if data else "GET"))
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:400]}


def attack(tactic_id, tactic, technique_id, technique, sub_id=None, sub=None):
    t = {"id": technique_id, "name": technique,
         "reference": "https://attack.mitre.org/techniques/%s/" % technique_id}
    if sub_id:
        t["subtechnique"] = [{"id": sub_id, "name": sub,
                              "reference": "https://attack.mitre.org/techniques/%s/" % sub_id.replace(".", "/")}]
    return {"framework": "MITRE ATT&CK",
            "tactic": {"id": tactic_id, "name": tactic, "reference": "https://attack.mitre.org/tactics/%s/" % tactic_id},
            "technique": [t]}


COMMON = {"enabled": True, "interval": "1m", "from": "now-90s", "author": ["Clinic SIEM"],
          "license": "Lab use", "max_signals": 100, "language": "kuery"}

FW = ["logs-pfsense.firewall-*"]
LINUX = ["logs-linux*"]
WIN_SEC = ["logs-windows.security-*"]
WIN_SYSMON = ["logs-windows.sysmon-*"]

RULES = [
    dict(COMMON,
         rule_id="clinic-uc01-port-scan", type="threshold", name="UC-01 Port scan against the clinic network",
         description="One source sends blocked TCP connection attempts to many different ports within 90 seconds "
                     "(firewall default-deny). Typical of nmap-style reconnaissance before an attack.",
         index=FW, severity="medium", risk_score=47,
         query='event.dataset : "pfsense.firewall" and event.action : "block" and network.transport : "tcp"',
         threshold={"field": ["source.ip"], "value": 25, "cardinality": [{"field": "destination.port", "value": 15}]},
         tags=["CLINIC", "UC-01", "Discovery", "Firewall"],
         threat=[attack("TA0007", "Discovery", "T1046", "Network Service Discovery")],
         note="## Investigation guide (UC-01)\n1. Note `source.ip` and the zone (`observer.ingress.interface.alias`).\n"
              "2. Discover: `source.ip : <ip> and event.action : block` to see the port range and duration.\n"
              "3. Check for allowed traffic from the same source (`event.action : pass`) and Suricata alerts.\n"
              "4. External source: block at the firewall if it persists. Internal source: treat the host as compromised."),
    dict(COMMON,
         rule_id="clinic-uc02-ssh-brute-force", type="threshold", name="UC-02 SSH brute force against SRV01",
         description="Ten or more failed SSH logins from one source within 90 seconds on the Linux portal server.",
         index=LINUX, severity="high", risk_score=73,
         query='event.dataset : "system.auth" and event.category : "authentication" and event.outcome : "failure"',
         threshold={"field": ["source.ip"], "value": 10},
         tags=["CLINIC", "UC-02", "Credential Access", "Linux"],
         threat=[attack("TA0006", "Credential Access", "T1110", "Brute Force", "T1110.001", "Password Guessing")],
         note="## Investigation guide (UC-02)\n1. Note `source.ip` and the targeted `user.name` values.\n"
              "2. Discover: `event.dataset : system.auth and source.ip : <ip>`; look for any `event.outcome : success` (see UC-03).\n"
              "3. If a login succeeded: disable the account, check its sessions and sudo use (UC-10).\n"
              "4. Block the source at FW01 if it is external."),
    dict(COMMON,
         rule_id="clinic-uc03-scan-brute-login", type="eql", name="UC-03 Scan, then brute force, then successful login (sequence)",
         description="EQL sequence from one source within 30 minutes: blocked TCP probes at the firewall, then a failed "
                     "SSH login, then a successful SSH login. Correlates three data sources into one attack story.",
         index=FW + LINUX, severity="critical", risk_score=99, language="eql", **{"from": "now-30m"},
         query='sequence by source.ip with maxspan=30m\n'
               '  [network where event.dataset == "pfsense.firewall" and event.action == "block" and network.transport == "tcp"]\n'
               '  [authentication where event.dataset == "system.auth" and event.outcome == "failure"]\n'
               '  [authentication where event.dataset == "system.auth" and event.outcome == "success"]',
         tags=["CLINIC", "UC-03", "Correlation", "EQL"],
         threat=[attack("TA0007", "Discovery", "T1046", "Network Service Discovery"),
                 attack("TA0006", "Credential Access", "T1110", "Brute Force", "T1110.001", "Password Guessing"),
                 attack("TA0001", "Initial Access", "T1078", "Valid Accounts")],
         note="## Investigation guide (UC-03)\nA scan, failed logins and a successful login from the same source: treat "
              "the account as compromised.\n1. Open the three building-block events.\n2. Disable the account, end its sessions, "
              "reset its password.\n3. Check what the session did (sudo: UC-10; Apache and auditd logs).\n4. Block the source at FW01."),
    dict(COMMON,
         rule_id="clinic-uc04-web-attack", type="threshold", name="UC-04 Web attack on the patient portal",
         description="Ten or more suspicious requests to the portal from one source within 90 seconds: server errors (5xx), "
                     "SQL keywords in the query string or a known attack-tool user agent (sqlmap).",
         index=LINUX, severity="high", risk_score=73,
         query='event.dataset : "apache.access" and (http.response.status_code >= 500 or user_agent.original : *sqlmap* '
               'or url.query : (*UNION* or *union* or *SELECT* or *select* or *SLEEP* or *sleep* or *ORDER*BY* or *order*by*))',
         threshold={"field": ["source.ip"], "value": 10},
         tags=["CLINIC", "UC-04", "Initial Access", "Web"],
         threat=[attack("TA0001", "Initial Access", "T1190", "Exploit Public-Facing Application")],
         note="## Investigation guide (UC-04)\n1. Discover: `event.dataset : apache.access and source.ip : <ip>`; "
              "look at `url.query`, `http.response.status_code`, `user_agent.original`.\n2. Any 200 responses to SQL payloads "
              "mean data may have been read: check the database and plan PHIPA notification.\n3. Block the source; fix the "
              "vulnerable parameter (DVWA runs on security level low by design)."),
    dict(COMMON,
         rule_id="clinic-uc10-sudo-non-admin", type="query", name="UC-10 sudo used by a non-admin account on SRV01",
         description="sudo activity (command, session or failed attempt) by an account other than the server admin "
                     "(ubuntu) or root. On the portal server only the admin should ever use sudo. Only sudo lines that "
                     "name the user count (PAM lines without user.name caused false positives on the admin, 22 Nov).",
         index=LINUX, severity="high", risk_score=73,
         query='event.dataset : "system.auth" and process.name : "sudo" and user.name : * '
               'and not user.name : ("ubuntu" or "root")',
         tags=["CLINIC", "UC-10", "Privilege Escalation", "Linux"],
         threat=[attack("TA0004", "Privilege Escalation", "T1548", "Abuse Elevation Control Mechanism", "T1548.003", "Sudo and Sudo Caching")],
         note="## Investigation guide (UC-10)\n1. Note `user.name` and the `message` (command or failed attempt).\n"
              "2. Check how that account logged in (UC-02/UC-03 alerts for the same host).\n3. Disable the account and review "
              "`/etc/sudoers` and `/etc/sudoers.d/`."),
    dict(COMMON,
         rule_id="clinic-uc11-otx-indicator-match", type="threat_match", name="UC-11 Traffic to an AlienVault OTX indicator",
         description="A DNS lookup (Suricata) or a firewall-logged connection matches a domain or IPv4 indicator from the "
                     "AlienVault OTX feed. The alert carries the indicator details in threat.enrichments (enrichment, D13/D14).",
         index=["logs-suricata.eve-*"] + FW, severity="high", risk_score=73,
         query='(event.dataset : "suricata.eve" and suricata.eve.event_type : "dns") or event.dataset : "pfsense.firewall"',
         threat_index=["filebeat-*"],
         threat_query='event.dataset : "threatintel.otx" and threat.indicator.type : ("domain-name" or "ipv4-addr")',
         threat_language="kuery",
         threat_indicator_path="threat.indicator",
         threat_mapping=[
             {"entries": [{"field": "dns.rrname", "type": "mapping", "value": "threat.indicator.url.domain"}]},
             {"entries": [{"field": "destination.ip", "type": "mapping", "value": "threat.indicator.ip"}]},
         ],
         tags=["CLINIC", "UC-11", "Command and Control", "Threat Intel", "OTX"],
         threat=[attack("TA0011", "Command and Control", "T1071", "Application Layer Protocol", "T1071.004", "DNS")],
         note="## Investigation guide (UC-11)\n1. Open `threat.enrichments`: indicator, OTX pulse, first/last seen.\n"
              "2. Find the internal host (`source.ip`) and what it did around that time (Sysmon process and network events on Windows).\n"
              "3. Block the domain or IP at FW01 and look for the same indicator on other hosts."),
    # ---- Windows rules (DC01), field names from the probe events stored on 23 Nov 06:36Z ----
    dict(COMMON,
         rule_id="clinic-uc06-new-admin-account", type="eql", name="UC-06 New account added to an admin group (sequence)",
         description="EQL sequence on DC01 within 30 minutes: a user account is created (4720), then the same account "
                     "(matched by SID) is added to Domain Admins, Administrators, Enterprise Admins or Schema Admins "
                     "(4728/4732/4756). Typical persistence after a domain compromise.",
         index=WIN_SEC, severity="high", risk_score=73, language="eql", **{"from": "now-30m"},
         query='sequence with maxspan=30m\n'
               '  [any where event.code == "4720"] by winlog.event_data.TargetSid\n'
               '  [any where event.code in ("4728", "4732", "4756") and group.name : ("Domain Admins", "Administrators", '
               '"Enterprise Admins", "Schema Admins")] by winlog.event_data.MemberSid',
         tags=["CLINIC", "UC-06", "Persistence", "Windows"],
         threat=[attack("TA0003", "Persistence", "T1136", "Create Account", "T1136.002", "Domain Account"),
                 attack("TA0003", "Persistence", "T1098", "Account Manipulation", "T1098.007",
                        "Additional Local or Domain Groups")],
         note="## Investigation guide (UC-06)\n1. Note the new account (`user.target.name`), the group (`group.name`) and "
              "who did it (`user.name`).\n2. Check whether the change was approved (change ticket).\n3. If not: remove the "
              "account from the group, disable it, and review the actor's other activity on DC01."),
    dict(COMMON,
         rule_id="clinic-uc07-kerberoasting-rc4", type="query", name="UC-07 Kerberoasting: RC4 service ticket requested",
         description="A Kerberos service ticket (4769) issued with RC4 encryption (0x17) for a user service account. "
                     "The domain otherwise uses AES, so an RC4 ticket for an SPN account is the Kerberoasting pattern: "
                     "the ticket can be cracked offline to recover the service account's password.",
         index=WIN_SEC, severity="high", risk_score=73,
         query='event.code : "4769" and winlog.event_data.TicketEncryptionType : "0x17" and winlog.event_data.Status : "0x0" '
               'and not winlog.event_data.ServiceName : ("krbtgt" or *$)',
         tags=["CLINIC", "UC-07", "Credential Access", "Windows"],
         threat=[attack("TA0006", "Credential Access", "T1558", "Steal or Forge Kerberos Tickets", "T1558.003", "Kerberoasting")],
         note="## Investigation guide (UC-07)\n1. Note the requesting account (`user.name`), the host (`source.ip`) and the "
              "service account (`winlog.event_data.ServiceName`).\n2. Look for more 4769 requests from the same account "
              "(many SPNs in a short time = roasting).\n3. Reset the service account's password to a long random one and "
              "allow AES only (msDS-SupportedEncryptionTypes)."),
    dict(COMMON,
         rule_id="clinic-uc08-encoded-powershell", type="eql", name="UC-08 Encoded PowerShell command",
         description="PowerShell started with an encoded command (-EncodedCommand, -enc, -e), seen in Sysmon process "
                     "creation (event 1). Attackers encode commands to hide them from casual review.",
         index=WIN_SYSMON, severity="medium", risk_score=47, language="eql",
         query='any where event.code == "1" and process.name : ("powershell.exe", "pwsh.exe") and '
               'process.command_line : ("* -e *", "* -ec *", "* -en*")',
         tags=["CLINIC", "UC-08", "Execution", "Windows"],
         threat=[attack("TA0002", "Execution", "T1059", "Command and Scripting Interpreter", "T1059.001", "PowerShell"),
                 attack("TA0005", "Defense Evasion", "T1027", "Obfuscated Files or Information", "T1027.010", "Command Obfuscation")],
         note="## Investigation guide (UC-08)\n1. Decode the base64 in `process.command_line` (UTF-16LE).\n2. Check the parent "
              "process and the user.\n3. Look for the decoded script in PowerShell 4104 events and for network or file "
              "activity from the same process (Sysmon 3, 11)."),
]


def precheck():
    print("=== OTX indicator fields used by UC-11 ===")
    for itype, field in (("domain-name", "threat.indicator.url.domain"), ("ipv4-addr", "threat.indicator.ip")):
        q = {"query": {"bool": {"filter": [{"term": {"event.dataset": "threatintel.otx"}},
                                          {"term": {"threat.indicator.type": itype}}, {"exists": {"field": field}}]}}}
        _, r = call(ES + "/filebeat-*/_count", q)
        print("  %-12s with %-28s %s" % (itype, field, r.get("count", r)))
    _, r = call(ES + "/filebeat-*/_search", {"size": 3, "sort": [{"@timestamp": "desc"}], "_source": False,
                                            "fields": ["threat.indicator.url.domain"],
                                            "query": {"bool": {"filter": [{"term": {"event.dataset": "threatintel.otx"}},
                                                                          {"exists": {"field": "threat.indicator.url.domain"}}]}}})
    print("  newest domain indicators (for the UC-11 test):",
          [h["fields"]["threat.indicator.url.domain"][0] for h in r.get("hits", {}).get("hits", [])])


def upsert(rule):
    code, _ = call(KB + "/api/detection_engine/rules?rule_id=" + rule["rule_id"], kbn=True)
    if code == 200:
        code, r = call(KB + "/api/detection_engine/rules", rule, method="PUT", kbn=True)
        verb = "updated"
    else:
        code, r = call(KB + "/api/detection_engine/rules", rule, method="POST", kbn=True)
        verb = "created"
    ok = code == 200
    print("  %-36s %-8s %s" % (rule["rule_id"], verb if ok else "FAILED", "" if ok else r.get("error", r)))
    return ok


def status():
    _, r = call(KB + "/api/detection_engine/rules/_find?per_page=50&filter=alert.attributes.tags:CLINIC", kbn=True)
    for d in sorted(r.get("data", []), key=lambda x: x["rule_id"]):
        last = (d.get("execution_summary") or {}).get("last_execution") or {}
        print("  %-36s enabled=%-5s last run: %-17s %s" % (d["rule_id"], d["enabled"], last.get("status", "not yet"),
                                                       (last.get("message") or "")[:110]))


if __name__ == "__main__":
    precheck()
    print("\n=== Create or update the rules ===")
    results = [upsert(r) for r in RULES]
    print("  %d of %d rules in place" % (sum(results), len(results)))
    print("\nWaiting 100 s for the first runs...")
    time.sleep(100)
    print("\n=== Rule status ===")
    status()
