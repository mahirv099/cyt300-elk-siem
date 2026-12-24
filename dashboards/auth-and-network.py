#!/usr/bin/env python3
"""Clinic SIEM - O5 dashboards 2 and 3: Authentication and Network and IDS.

Built the same way as the SOC Overview (soc-overview.py, D73): Kibana Vega-Lite panels, each holding its own
Elasticsearch query, plus a Markdown header. Every panel title is the analyst question the panel answers (O5).
Both dashboards open on the last 14 days (so the 22-23 Nov test run is on screen); panels follow the time picker.
Alert panels exclude sequence building-block alerts, as the Alerts page and the SOC Overview do.

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-)
    python3 dashboards/auth-and-network.py --check   # run every panel's query (last 14 days), import nothing
    python3 dashboards/auth-and-network.py           # same check, then import both dashboards
    unset EP
Safe to re-run: the objects have fixed ids and are overwritten.
"""
import base64, copy, json, os, ssl, sys, urllib.error, urllib.request, uuid

ES = "https://10.10.99.10:9200"
KB = "https://10.10.99.10:5601"
CTX = ssl._create_unverified_context()
AUTH = "Basic " + base64.b64encode(("elastic:" + os.environ["EP"]).encode()).decode()
ALERTS = ".alerts-security.alerts-default"
VL = "https://vega.github.io/schema/vega-lite/v5.json"
DAYS = 14

# Colours: categorical slots 1-2 (validated pair) and the status colours used by the SOC Overview.
BLUE, ORANGE, AQUA, GREY = "#2a78d6", "#f47230", "#00b894", "#8a8984"
CRITICAL = "#d03b3b"
SEARCH_META = json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
NOT_BB = {"bool": {"must_not": {"exists": {"field": "kibana.alert.building_block_type"}}}}


# ---- Filters -----------------------------------------------------------------------------------------------
def term(field, value):
    return {"term": {field: value}}


def all_of(*f):
    return {"bool": {"filter": list(f)}}


def any_of(*f):
    return {"bool": {"should": list(f), "minimum_should_match": 1}}


def rules(*prefixes):
    return any_of(*[{"prefix": {"kibana.alert.rule.name": p}} for p in prefixes])


WIN_SEC = term("data_stream.dataset", "windows.security")
SSH_AUTH = [term("event.dataset", "system.auth"), term("event.category", "authentication")]
SSH_FAIL = all_of(*SSH_AUTH, term("event.outcome", "failure"))
SSH_OK = all_of(*SSH_AUTH, term("event.outcome", "success"))
# Windows logons by people only: machine accounts (name ends in $) and built-in service logons are left out.
PEOPLE = {"bool": {"must_not": [{"wildcard": {"user.name": "*$"}},
                                {"terms": {"user.name": ["SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE",
                                                         "ANONYMOUS LOGON", "-"]}},
                                {"prefix": {"user.name": "DWM-"}}, {"prefix": {"user.name": "UMFD-"}}]}}
WIN_FAIL = all_of(WIN_SEC, term("event.code", "4625"))
WIN_OK = all_of(WIN_SEC, term("event.code", "4624"), PEOPLE)
FAILED = any_of(SSH_FAIL, WIN_FAIL)
SUCCEEDED = any_of(SSH_OK, WIN_OK)
SUDO = all_of(term("event.dataset", "system.auth"), term("process.name", "sudo"), {"exists": {"field": "user.name"}})
KERBEROS = all_of(WIN_SEC, term("event.code", "4769"), term("winlog.event_data.Status", "0x0"),
                  {"bool": {"must_not": [term("winlog.event_data.ServiceName", "krbtgt"),
                                         {"wildcard": {"winlog.event_data.ServiceName": "*$"}}]}})
ACCOUNT_CODES = {
    "4720": "Account created (4720)", "4722": "Account enabled (4722)", "4725": "Account disabled (4725)",
    "4726": "Account deleted (4726)", "4738": "Account changed (4738)", "4723": "Password changed (4723)",
    "4724": "Password reset (4724)", "4728": "Added to global group (4728)", "4732": "Added to local group (4732)",
    "4756": "Added to universal group (4756)", "4729": "Removed from global group (4729)",
    "4733": "Removed from local group (4733)", "4757": "Removed from universal group (4757)"}
ACCOUNT_CHANGES = all_of(WIN_SEC, {"terms": {"event.code": list(ACCOUNT_CODES)}})
ENCRYPTION = {"0x12": "AES-256 (0x12)", "0x11": "AES-128 (0x11)", "0x17": "RC4 (0x17)", "0x18": "RC4 (0x18)",
              "0x1": "DES (0x1)", "0x3": "DES (0x3)"}
ENCRYPTION_COLOURS = {v: (CRITICAL if v.startswith(("RC4", "DES")) else BLUE) for v in ENCRYPTION.values()}
AUTH_ALERTS = rules("UC-02", "UC-03", "UC-06", "UC-07", "UC-10")

FW = term("event.dataset", "pfsense.firewall")
BLOCK = all_of(FW, term("event.action", "block"))
IDS_ALERT = all_of(term("event.dataset", "suricata.eve"), term("event.kind", "alert"))
DNS = all_of(term("event.dataset", "suricata.eve"), term("suricata.eve.event_type", "dns"))
# Clinic side only: KALI01 (EXT) retries its own NTP-pool lookups thousands of times, which would bury the clinic's.
CLINIC = {"term": {"source.ip": "10.10.0.0/16"}}
DNS_CLINIC = all_of(DNS, CLINIC)
BLOCK_TCP = all_of(BLOCK, term("network.transport", "tcp"))
NET_ALERTS = rules("UC-01", "UC-03", "UC-04", "UC-11")
# Firewall zone: the interface alias (EXT, LAN, ...) when present, else the interface name.
ZONE = ("if (doc.containsKey('observer.ingress.interface.alias') && doc['observer.ingress.interface.alias'].size() > 0) "
        "{ return doc['observer.ingress.interface.alias'].value; } "
        "if (doc.containsKey('observer.ingress.interface.name') && doc['observer.ingress.interface.name'].size() > 0) "
        "{ return doc['observer.ingress.interface.name'].value; } return 'unknown';")


# ---- Panel builders ----------------------------------------------------------------------------------------
def agg_body(index, aggs, filt=None):
    """Return (body, path prefix). Filters go in a filter agg: Kibana adds the time picker as the query."""
    parts = ([NOT_BB] if index == ALERTS else []) + ([filt] if filt else [])
    if not parts:
        return {"size": 0, "aggs": aggs}, "aggregations."
    f = parts[0] if len(parts) == 1 else all_of(*parts)
    return {"size": 0, "aggs": {"f": {"filter": f, "aggs": aggs}}}, "aggregations.f."


def es_url(index, body):
    return {"index": index, "body": body, "%context%": True, "%timefield%": "@timestamp"}


def title(text):
    return {"text": text, "anchor": "start", "fontSize": 13}


def tile(text, index, filt):
    body, pre = agg_body(index, {"n": {"filters": {"keyed": False, "filters": {"n": filt}}}})
    return {
        "$schema": VL, "title": title(text),
        "data": {"url": es_url(index, body), "format": {"property": pre + "n.buckets"}},
        "mark": {"type": "text", "fontSize": 38, "fontWeight": "bold", "align": "left", "dx": -60},
        "encoding": {"text": {"field": "doc_count", "type": "quantitative", "format": ","},
                     "tooltip": [{"field": "doc_count", "type": "quantitative", "title": text, "format": ","}]},
    }


def hbar(text, index, field, size, xtitle, filt=None, labels=None, colours=None):
    body, pre = agg_body(index, {"t": {"terms": {"field": field, "size": size}}}, filt)
    transform = [{"calculate": "'' + datum.key", "as": "k"}]
    if labels:
        transform += [{"lookup": "k", "from": {"data": {"values": [{"k": k, "name": v} for k, v in labels.items()]},
                                               "key": "k", "fields": ["name"]}},
                      {"calculate": "datum.name ? datum.name : datum.k", "as": "label"}]
    else:
        transform += [{"calculate": "datum.k", "as": "label"}]
    bar = {"type": "bar", "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True}
    enc = {
        "y": {"field": "label", "type": "nominal", "sort": None, "title": None, "axis": {"labelLimit": 320}},
        "x": {"field": "doc_count", "type": "quantitative", "title": xtitle, "axis": {"tickMinStep": 1}},
        "tooltip": [{"field": "label", "title": text}, {"field": "doc_count", "title": xtitle, "format": ","}],
    }
    if colours:
        enc["color"] = {"field": "label", "type": "nominal", "legend": None,
                        "scale": {"domain": list(colours), "range": list(colours.values())}}
    else:
        bar["color"] = BLUE
    return {
        "$schema": VL, "title": title(text),
        "data": {"url": es_url(index, body), "format": {"property": pre + "t.buckets"}},
        "transform": transform,
        "layer": [{"mark": bar},
                  {"mark": {"type": "text", "align": "left", "dx": 4},
                   "encoding": {"text": {"field": "doc_count", "format": ","}}}],
        "encoding": enc,
    }


def hbar_ports(text, index, filt, size, xtitle):
    """Sources ranked by how many different destination ports they tried (scan breadth, as UC-01 measures)."""
    body, pre = agg_body(index, {"t": {"terms": {"field": "source.ip", "size": size, "order": {"p": "desc"}},
                                       "aggs": {"p": {"cardinality": {"field": "destination.port"}}}}}, filt)
    return {
        "$schema": VL, "title": title(text),
        "data": {"url": es_url(index, body), "format": {"property": pre + "t.buckets"}},
        "transform": [{"calculate": "'' + datum.key", "as": "label"}, {"calculate": "datum.p.value", "as": "ports"}],
        "layer": [{"mark": {"type": "bar", "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True,
                            "color": BLUE}},
                  {"mark": {"type": "text", "align": "left", "dx": 4},
                   "encoding": {"text": {"field": "ports", "format": ","}}}],
        "encoding": {
            "y": {"field": "label", "type": "nominal", "sort": None, "title": None, "axis": {"labelLimit": 320}},
            "x": {"field": "ports", "type": "quantitative", "title": xtitle, "axis": {"tickMinStep": 1}},
            "tooltip": [{"field": "label", "title": "Source"}, {"field": "ports", "title": xtitle, "format": ","},
                        {"field": "doc_count", "title": "Blocked attempts", "format": ","}],
        },
    }


def stacked_time(text, index, filt, split, ytitle, domain=None, colours=(BLUE, ORANGE, AQUA)):
    """Hourly bars, stacked by the sub-aggregation 'split' (filters or terms)."""
    body, pre = agg_body(index, {"t": {"date_histogram": {"field": "@timestamp", "fixed_interval": "1h",
                                                         "min_doc_count": 1}, "aggs": {"s": split}}}, filt)
    scale = {"range": list(colours)}
    if domain:
        scale["domain"] = domain
    return {
        "$schema": VL, "title": title(text),
        "data": {"url": es_url(index, body), "format": {"property": pre + "t.buckets"}},
        "transform": [{"flatten": ["s.buckets"], "as": ["sb"]},
                      {"calculate": "datum.sb.key", "as": "series"},
                      {"calculate": "datum.sb.doc_count", "as": "n"},
                      {"filter": "datum.n > 0"},
                      {"calculate": "toDate(datum.key)", "as": "time"}],
        "mark": {"type": "bar", "tooltip": True, "stroke": "#ffffff", "strokeWidth": 1,
                 "cornerRadiusTopLeft": 2, "cornerRadiusTopRight": 2},
        "encoding": {
            "x": {"field": "time", "type": "temporal", "timeUnit": "yearmonthdatehours", "title": None,
                  "axis": {"format": "%b %d %H:%M", "labelOverlap": "greedy", "tickCount": 8}},
            "y": {"field": "n", "type": "quantitative", "stack": True, "title": ytitle, "axis": {"tickMinStep": 1}},
            "color": {"field": "series", "type": "nominal", "title": None, "scale": scale,
                      "legend": {"orient": "top", "direction": "horizontal"}},
            "tooltip": [{"field": "time", "type": "temporal", "title": "Hour from", "format": "%b %d %H:%M"},
                        {"field": "series", "title": "Series"}, {"field": "n", "title": ytitle, "format": ","}],
        },
    }


# ---- Dashboard 2: Authentication ------------------------------------------------------------------
AUTH_HEADER = (
    "**Clinic SIEM - Authentication.** Who is trying to log in, who got in, and which accounts changed, on SRV01 "
    "(SSH and sudo) and DC01 (Windows logons, Kerberos tickets, account and group changes). Windows machine accounts "
    "(names ending in $) and built-in service logons are left out. Related rules: UC-02, UC-03, UC-06, UC-07, UC-10. "
    "[SOC Overview](/app/dashboards#/view/clinic-soc-overview) · "
    "[Network and IDS](/app/dashboards#/view/clinic-network-ids) · [Alerts](/app/security/alerts)")
AUTH_PANELS = {
    "clinic-auth-kpi-failed": ("Failed logins", tile("Failed logins (SSH + Windows)", "logs-*", FAILED)),
    "clinic-auth-kpi-success": ("Successful logins", tile("Successful logins by people", "logs-*", SUCCEEDED)),
    "clinic-auth-kpi-changes": ("Account changes", tile("Account and group changes (DC01)", "logs-*",
                                                        ACCOUNT_CHANGES)),
    "clinic-auth-kpi-alerts": ("Authentication alerts", tile("Authentication alerts", ALERTS, AUTH_ALERTS)),
    "clinic-auth-failed-over-time": ("Failed logins over time", stacked_time(
        "Is someone guessing passwords? Failed logins per hour, by system", "logs-*", FAILED,
        {"filters": {"keyed": False, "filters": {"SRV01 SSH": SSH_FAIL, "DC01 Windows": WIN_FAIL}}},
        "Failed logins", domain=["SRV01 SSH", "DC01 Windows"])),
    "clinic-auth-failed-sources": ("Failed login sources", hbar(
        "Where do the failed logins come from? (source.ip)", "logs-*", "source.ip", 8, "Failed logins", FAILED)),
    "clinic-auth-failed-users": ("Targeted accounts", hbar(
        "Which accounts are being guessed?", "logs-*", "user.name", 10, "Failed logins", FAILED)),
    "clinic-auth-success-users": ("Successful logins by account", hbar(
        "Who got in? Successful logins by account", "logs-*", "user.name", 10, "Logins", SUCCEEDED)),
    "clinic-auth-sudo": ("sudo by account", hbar(
        "Who used sudo on SRV01? (anyone but ubuntu or root = UC-10 alert)", "logs-*", "user.name", 8, "sudo events", SUDO)),
    "clinic-auth-kerberos": ("Kerberos tickets by encryption", hbar(
        "Are service tickets weak? Kerberos tickets by encryption (RC4 = Kerberoasting risk)", "logs-*",
        "winlog.event_data.TicketEncryptionType", 6, "Tickets", KERBEROS, ENCRYPTION, ENCRYPTION_COLOURS)),
    "clinic-auth-account-changes": ("Account and group changes", hbar(
        "What changed in Active Directory? Account and group changes", "logs-*", "event.code", 13, "Events",
        ACCOUNT_CHANGES, ACCOUNT_CODES)),
    "clinic-auth-alerts-by-rule": ("Authentication alerts by rule", hbar(
        "Which authentication rules fired?", ALERTS, "kibana.alert.rule.name", 10, "Alerts", AUTH_ALERTS)),
}
AUTH_LAYOUT = [
    ("clinic-auth-header", 0, 0, 48, 4),
    ("clinic-auth-kpi-failed", 0, 4, 12, 7), ("clinic-auth-kpi-success", 12, 4, 12, 7),
    ("clinic-auth-kpi-changes", 24, 4, 12, 7), ("clinic-auth-kpi-alerts", 36, 4, 12, 7),
    ("clinic-auth-failed-over-time", 0, 11, 32, 14), ("clinic-auth-failed-sources", 32, 11, 16, 14),
    ("clinic-auth-failed-users", 0, 25, 16, 14), ("clinic-auth-success-users", 16, 25, 16, 14),
    ("clinic-auth-sudo", 32, 25, 16, 14),
    ("clinic-auth-kerberos", 0, 39, 16, 13), ("clinic-auth-account-changes", 16, 39, 16, 13),
    ("clinic-auth-alerts-by-rule", 32, 39, 16, 13),
]

# ---- Dashboard 3: Network and IDS -----------------------------------------------------------------
NET_HEADER = (
    "**Clinic SIEM - Network and IDS.** What FW01's firewall blocks, what Suricata flags on the EXT and LAN "
    "interfaces, and which domain names clinic hosts look up (10.10.0.0/16 only; Suricata logs each DNS query and "
    "answer as separate events). The scan panel counts blocked TCP attempts only. Related rules: UC-01, UC-03, UC-04, UC-11. "
    "[SOC Overview](/app/dashboards#/view/clinic-soc-overview) · "
    "[Authentication](/app/dashboards#/view/clinic-authentication) · [Alerts](/app/security/alerts)")
NET_PANELS = {
    "clinic-net-kpi-blocks": ("Firewall blocks", tile("Firewall blocks (FW01)", "logs-*", BLOCK)),
    "clinic-net-kpi-ids": ("IDS alerts", tile("IDS alerts (Suricata)", "logs-*", IDS_ALERT)),
    "clinic-net-kpi-dns": ("DNS events", tile("DNS events from clinic hosts", "logs-*", DNS_CLINIC)),
    "clinic-net-kpi-alerts": ("Network alerts", tile("Network alerts", ALERTS, NET_ALERTS)),
    "clinic-net-blocks-over-time": ("Firewall blocks over time", stacked_time(
        "When is the firewall blocking, and on which zone? Blocks per hour", "logs-*", BLOCK,
        {"terms": {"script": {"source": ZONE, "lang": "painless"}, "size": 4}}, "Blocks",
        domain=["EXT", "LAN", "SOC", "WAN"], colours=(BLUE, ORANGE, AQUA, GREY))),
    "clinic-net-blocked-sources": ("Blocked sources", hbar(
        "Who is being blocked? (source.ip)", "logs-*", "source.ip", 8, "Blocks", BLOCK)),
    "clinic-net-blocked-ports": ("Scan breadth per source", hbar_ports(
        "Who is scanning? Different TCP ports tried per source (blocked)", "logs-*", BLOCK_TCP, 8,
        "Different ports")),
    "clinic-net-ids-signatures": ("IDS signatures", hbar(
        "What did the IDS flag? Suricata alerts by signature", "logs-*", "rule.name", 10, "Alerts", IDS_ALERT)),
    "clinic-net-dns-names": ("Top DNS names", hbar(
        "Which domain names do clinic hosts look up? (Suricata DNS)", "logs-*", "dns.rrname", 10, "DNS events",
        DNS_CLINIC)),
    "clinic-net-alerts-by-rule": ("Network alerts by rule", hbar(
        "Which network rules fired?", ALERTS, "kibana.alert.rule.name", 10, "Alerts", NET_ALERTS)),
}
NET_LAYOUT = [
    ("clinic-net-header", 0, 0, 48, 4),
    ("clinic-net-kpi-blocks", 0, 4, 12, 7), ("clinic-net-kpi-ids", 12, 4, 12, 7),
    ("clinic-net-kpi-dns", 24, 4, 12, 7), ("clinic-net-kpi-alerts", 36, 4, 12, 7),
    ("clinic-net-blocks-over-time", 0, 11, 32, 14), ("clinic-net-blocked-sources", 32, 11, 16, 14),
    ("clinic-net-blocked-ports", 0, 25, 16, 14), ("clinic-net-ids-signatures", 16, 25, 32, 14),
    ("clinic-net-dns-names", 0, 39, 24, 13), ("clinic-net-alerts-by-rule", 24, 39, 24, 13),
]

DASHBOARDS = [
    ("clinic-authentication", "CLINIC Authentication", "Clinic SIEM: logins, sudo, Kerberos and AD changes",
     "Authentication", AUTH_HEADER, AUTH_PANELS, AUTH_LAYOUT),
    ("clinic-network-ids", "CLINIC Network and IDS", "Clinic SIEM: firewall blocks, Suricata alerts, DNS",
     "Network", NET_HEADER, NET_PANELS, NET_LAYOUT),
]


# ---- Saved objects -----------------------------------------------------------------------------------------
def vis(oid, vtitle, desc, vis_state):
    return {"id": oid, "type": "visualization", "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
            "references": [],
            "attributes": {"title": vtitle, "description": desc, "uiStateJSON": "{}", "version": 1,
                           "visState": json.dumps(vis_state), "kibanaSavedObjectMeta": {"searchSourceJSON": SEARCH_META}}}


def build_objects():
    objs = []
    for dash_id, dtitle, ddesc, short, header, specs, layout in DASHBOARDS:
        desc = "CLINIC %s dashboard panel" % short
        hid = layout[0][0]
        objs.append(vis(hid, "%s header" % short, desc,
                        {"title": "%s header" % short, "type": "markdown", "aggs": [],
                         "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": header}}))
        for oid, (ptitle, spec) in specs.items():
            t = "%s - %s" % (short, ptitle)
            objs.append(vis(oid, t, desc, {"title": t, "type": "vega", "aggs": [],
                                           "params": {"spec": json.dumps(spec, indent=2)}}))
        panels, refs = [], []
        for i, (oid, x, y, w, h) in enumerate(layout, 1):
            p = "p%d" % i
            panels.append({"version": "8.8.0", "type": "visualization", "panelIndex": p, "panelRefName": "panel_" + p,
                           "gridData": {"x": x, "y": y, "w": w, "h": h, "i": p}, "embeddableConfig": {"enhancements": {}}})
            refs.append({"name": p + ":panel_" + p, "type": "visualization", "id": oid})
        objs.append({"id": dash_id, "type": "dashboard", "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.7.0",
                     "references": refs,
                     "attributes": {"title": dtitle, "version": 1, "description": ddesc,
                                    "panelsJSON": json.dumps(panels),
                                    "optionsJSON": json.dumps({"useMargins": True, "syncColors": False,
                                                               "syncCursor": True, "syncTooltips": False,
                                                               "hidePanelTitles": True}),
                                    "timeRestore": True, "timeFrom": "now-%dd" % DAYS, "timeTo": "now",
                                    "refreshInterval": {"pause": False, "value": 60000},
                                    "kibanaSavedObjectMeta": {"searchSourceJSON": SEARCH_META}}})
    return objs


def es_post(path, body):
    req = urllib.request.Request(ES + path, data=json.dumps(body).encode(), method="POST",
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:300]}


def summarize(rows):
    if rows and isinstance(rows[0].get("s"), dict):
        tot = {}
        for b in rows:
            for sb in b["s"]["buckets"]:
                tot[sb["key"]] = tot.get(sb["key"], 0) + sb["doc_count"]
        return "%d hours; " % len(rows) + ", ".join("%s=%s" % kv for kv in tot.items())
    if rows and isinstance(rows[0].get("p"), dict):
        return ", ".join("%s=%s ports" % (b.get("key"), b["p"].get("value")) for b in rows[:6])
    return ", ".join("%s=%s" % (b.get("key_as_string", b.get("key")), b.get("doc_count")) for b in rows[:6])


def check():
    """Run each panel's query as Kibana would (time range = last DAYS days) and summarise what comes back."""
    bad = 0
    for dash_id, dtitle, _, _, _, specs, _ in DASHBOARDS:
        print("=== %s: panel queries (last %d days) ===" % (dtitle, DAYS))
        for oid, (ptitle, spec) in specs.items():
            u = spec["data"]["url"]
            body = copy.deepcopy(u["body"])
            body["query"] = {"range": {"@timestamp": {"gte": "now-%dd" % DAYS, "lte": "now"}}}
            code, r = es_post("/%s/_search" % u["index"], body)
            if code != 200:
                bad += 1
                print("  %-32s HTTP %s %s" % (ptitle, code, r.get("error", r)))
                continue
            node = r
            for part in spec["data"]["format"]["property"].split("."):
                node = node.get(part, {}) if isinstance(node, dict) else {}
            rows = node if isinstance(node, list) else []
            print("  %-32s %2d rows  %s" % (ptitle, len(rows), summarize(rows)[:150]))
    return bad


def kibana_import(objs):
    ndjson = "\n".join(json.dumps(o) for o in objs) + "\n"
    boundary = "----clinic" + uuid.uuid4().hex
    body = ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"o5-dashboards.ndjson\"\r\n"
            "Content-Type: application/ndjson\r\n\r\n%s\r\n--%s--\r\n" % (boundary, ndjson, boundary)).encode()
    req = urllib.request.Request(KB + "/api/saved_objects/_import?overwrite=true", data=body, method="POST",
                                 headers={"Authorization": AUTH, "kbn-xsrf": "true",
                                          "Content-Type": "multipart/form-data; boundary=" + boundary})
    try:
        with urllib.request.urlopen(req, context=CTX) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:600]}


if __name__ == "__main__":
    bad = check()
    if "--check" in sys.argv:
        sys.exit(1 if bad else 0)
    if bad:
        print("\n%d panel queries failed: not importing. Fix them first." % bad)
        sys.exit(1)
    objs = build_objects()
    print("\n=== Import %d saved objects into Kibana ===" % len(objs))
    code, r = kibana_import(objs)
    print("  HTTP %s  success=%s  successCount=%s" % (code, r.get("success"), r.get("successCount")))
    for e in r.get("errors", []) or ([r] if "error" in r else []):
        print("  ERROR", json.dumps(e)[:400])
    for dash_id, dtitle, *_ in DASHBOARDS:
        print("Open %-24s %s/app/dashboards#/view/%s" % (dtitle + ":", KB, dash_id))
