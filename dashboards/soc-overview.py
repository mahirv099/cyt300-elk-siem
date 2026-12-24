#!/usr/bin/env python3
"""Clinic SIEM - SOC Overview dashboard (ELK-68/69, FT-09), imported into Kibana as saved objects.

Panels are Kibana Vega-Lite visualizations (each holds its own Elasticsearch query, so no data view is needed)
plus one Markdown header. All panels follow the dashboard's time picker except the OTX tile (whole indicator store).

Run on ELK01 from ~/clinic-siem-elk/elk01:
    export EP=$(grep '^ELASTIC_PASSWORD=' .env | cut -d= -f2-); python3 dashboards/soc-overview.py; unset EP
    python3 dashboards/soc-overview.py --check   # only run every panel's query against Elasticsearch, import nothing
Safe to re-run: the objects have fixed ids and are overwritten.
Alert panels exclude sequence building-block alerts, as the Kibana Alerts page does.
"""
import base64, copy, json, os, ssl, sys, urllib.error, urllib.request, uuid

ES = "https://10.10.99.10:9200"
KB = "https://10.10.99.10:5601"
CTX = ssl._create_unverified_context()
AUTH = "Basic " + base64.b64encode(("elastic:" + os.environ["EP"]).encode()).decode()
DASH_ID = "clinic-soc-overview"
ALERTS = ".alerts-security.alerts-default"
VL = "https://vega.github.io/schema/vega-lite/v5.json"

# Status palette (fixed): severity is a state, not a series. Low is neutral grey (no rule is low).
SEV_DOMAIN = ["low", "medium", "high", "critical"]
SEV_RANGE = ["#8a8984", "#fab219", "#ec835a", "#d03b3b"]
BLUE = "#2a78d6"   # single-series bars (categorical slot 1)
SEARCH_META = json.dumps({"query": {"query": "", "language": "kuery"}, "filter": []})
# Sequence rules (UC-03, UC-06) also store each matched step as a "building block" alert; the Alerts page hides them,
# so every alert panel excludes them too (23 Nov: without this UC-06 counted 6 instead of 2).
NOT_BB = {"bool": {"must_not": {"exists": {"field": "kibana.alert.building_block_type"}}}}


def agg_body(index, aggs):
    """Return (body, path prefix). Alert queries are wrapped in a filter agg that drops building blocks."""
    if index == ALERTS:
        return {"size": 0, "aggs": {"f": {"filter": NOT_BB, "aggs": aggs}}}, "aggregations.f."
    return {"size": 0, "aggs": aggs}, "aggregations."

# The five log sources (O1), as Elasticsearch filters
SOURCES = {
    "Firewall (FW01)": {"term": {"event.dataset": "pfsense.firewall"}},
    "IDS (Suricata)": {"term": {"event.dataset": "suricata.eve"}},
    "Linux server (SRV01)": {"bool": {"should": [{"prefix": {"event.dataset": "system."}},
                                                 {"term": {"event.dataset": "auditd.log"}}]}},
    "Web portal (Apache)": {"prefix": {"event.dataset": "apache."}},
    "Windows DC (DC01)": {"prefix": {"data_stream.dataset": "windows"}},
}
LAG = ("doc['event.ingested'].value.toInstant().toEpochMilli() - "
       "doc['@timestamp'].value.toInstant().toEpochMilli()")


def es_url(index, body, context=True):
    u = {"index": index, "body": body}
    if context:
        u.update({"%context%": True, "%timefield%": "@timestamp"})
    return u


def tile(title, index, filt, context=True, query=None):
    body, pre = agg_body(index, {"n": {"filters": {"keyed": False, "filters": {"n": filt}}}})
    if query:
        body["query"] = query
    return {
        "$schema": VL, "title": {"text": title, "anchor": "start", "fontSize": 13},
        "data": {"url": es_url(index, body, context), "format": {"property": pre + "n.buckets"}},
        "mark": {"type": "text", "fontSize": 38, "fontWeight": "bold", "align": "left", "dx": -60},
        "encoding": {"text": {"field": "doc_count", "type": "quantitative", "format": ","},
                     "tooltip": [{"field": "doc_count", "type": "quantitative", "title": title, "format": ","}]},
    }


def hbar(title, index, field, size, xtitle):
    body, pre = agg_body(index, {"t": {"terms": {"field": field, "size": size}}})
    return {
        "$schema": VL, "title": {"text": title, "anchor": "start", "fontSize": 13},
        "data": {"url": es_url(index, body), "format": {"property": pre + "t.buckets"}},
        "layer": [
            {"mark": {"type": "bar", "color": BLUE, "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True}},
            {"mark": {"type": "text", "align": "left", "dx": 4}, "encoding": {"text": {"field": "doc_count"}}},
        ],
        "encoding": {
            "y": {"field": "key", "type": "nominal", "sort": None, "title": None,
                  "axis": {"labelLimit": 320}},
            "x": {"field": "doc_count", "type": "quantitative", "title": xtitle, "axis": {"tickMinStep": 1}},
            "tooltip": [{"field": "key", "title": title}, {"field": "doc_count", "title": xtitle}],
        },
    }


SPECS = {}

SPECS["clinic-soc-kpi-open"] = ("Open alerts", tile(
    "Open alerts", ALERTS, {"term": {"kibana.alert.workflow_status": "open"}}))
SPECS["clinic-soc-kpi-highcrit"] = ("High and critical alerts", tile(
    "High and critical alerts", ALERTS, {"terms": {"kibana.alert.severity": ["high", "critical"]}}))
SPECS["clinic-soc-kpi-events"] = ("Events stored", tile(
    "Events stored (5 sources)", "logs-*", {"match_all": {}}))
SPECS["clinic-soc-kpi-otx"] = ("OTX indicators", tile(
    "OTX indicators in store", "filebeat-*", {"match_all": {}}, context=False,
    query={"term": {"event.dataset": "threatintel.otx"}}))

SPECS["clinic-soc-alerts-over-time"] = ("Alerts over time by severity", {
    "$schema": VL, "title": {"text": "Alerts over time, by severity (30-minute bars)", "anchor": "start", "fontSize": 13},
    "data": {"url": es_url(ALERTS, agg_body(ALERTS, {"t": {
        "date_histogram": {"field": "@timestamp", "fixed_interval": "30m", "min_doc_count": 1},
        "aggs": {"s": {"terms": {"field": "kibana.alert.severity", "size": 4}}}}})[0]),
        "format": {"property": "aggregations.f.t.buckets"}},
    "transform": [{"flatten": ["s.buckets"], "as": ["sb"]},
                  {"calculate": "datum.sb.key", "as": "severity"},
                  {"calculate": "datum.sb.doc_count", "as": "alerts"},
                  {"calculate": "toDate(datum.key)", "as": "time"}],
    "mark": {"type": "bar", "tooltip": True, "stroke": "#ffffff", "strokeWidth": 1, "cornerRadiusTopLeft": 2,
             "cornerRadiusTopRight": 2},
    "encoding": {
        "x": {"field": "time", "type": "temporal", "timeUnit": {"unit": "yearmonthdatehoursminutes", "step": 30},
              "title": None, "axis": {"format": "%H:%M", "labelOverlap": "greedy", "tickCount": 12}},
        "y": {"field": "alerts", "type": "quantitative", "stack": True, "title": "Alerts", "axis": {"tickMinStep": 1}},
        "color": {"field": "severity", "type": "nominal", "title": "Severity",
                  "scale": {"domain": SEV_DOMAIN, "range": SEV_RANGE}},
        "order": {"field": "severity", "sort": "descending"},
        "tooltip": [{"field": "time", "type": "temporal", "title": "From", "format": "%b %d %H:%M"},
                    {"field": "severity", "title": "Severity"}, {"field": "alerts", "title": "Alerts"}],
    },
})

SPECS["clinic-soc-alerts-by-severity"] = ("Alerts by severity", {
    "$schema": VL, "title": {"text": "Alerts by severity", "anchor": "start", "fontSize": 13},
    "data": {"url": es_url(ALERTS, agg_body(ALERTS, {"t": {"terms": {"field": "kibana.alert.severity", "size": 4}}})[0]),
             "format": {"property": "aggregations.f.t.buckets"}},
    "layer": [
        {"mark": {"type": "bar", "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True}},
        {"mark": {"type": "text", "align": "left", "dx": 4}, "encoding": {"text": {"field": "doc_count"}}},
    ],
    "encoding": {
        "y": {"field": "key", "type": "nominal", "sort": ["critical", "high", "medium", "low"], "title": None},
        "x": {"field": "doc_count", "type": "quantitative", "title": "Alerts", "axis": {"tickMinStep": 1}},
        "color": {"field": "key", "type": "nominal", "legend": None, "scale": {"domain": SEV_DOMAIN, "range": SEV_RANGE}},
        "tooltip": [{"field": "key", "title": "Severity"}, {"field": "doc_count", "title": "Alerts"}],
    },
})

SPECS["clinic-soc-alerts-by-rule"] = ("Alerts by rule", hbar(
    "Alerts by rule (every rule that fired)", ALERTS, "kibana.alert.rule.name", 20, "Alerts"))
SPECS["clinic-soc-top-sources"] = ("Top alert sources", hbar(
    "Top alert sources (source.ip)", ALERTS, "source.ip", 8, "Alerts"))
SPECS["clinic-soc-alerts-by-host"] = ("Alerts by host", hbar(
    "Alerts by host", ALERTS, "host.name", 8, "Alerts"))

_src_body = {"size": 0, "aggs": {"src": {"filters": {"keyed": False, "filters": SOURCES}, "aggs": {
    "last": {"max": {"field": "@timestamp"}},
    "ing": {"filter": {"exists": {"field": "event.ingested"}}, "aggs": {"lag": {"avg": {"script": {"source": LAG}}}}}}}}}

SPECS["clinic-soc-events-per-source"] = ("Events per source", {
    "$schema": VL, "title": {"text": "Pipeline health: events per source", "anchor": "start", "fontSize": 13},
    "data": {"url": es_url("logs-*", _src_body), "format": {"property": "aggregations.src.buckets"}},
    "transform": [{"calculate": "toDate(datum.last.value)", "as": "last_event"}],
    "layer": [
        {"mark": {"type": "bar", "color": BLUE, "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True}},
        {"mark": {"type": "text", "align": "left", "dx": 4}, "encoding": {"text": {"field": "doc_count", "format": ","}}},
    ],
    "encoding": {
        "y": {"field": "key", "type": "nominal", "title": None, "sort": list(SOURCES)},
        "x": {"field": "doc_count", "type": "quantitative", "title": "Events",
              "axis": {"tickCount": 5, "labelExpr": "format(datum.value, ',')"}},
        "tooltip": [{"field": "key", "title": "Source"}, {"field": "doc_count", "title": "Events", "format": ","},
                    {"field": "last_event", "type": "temporal", "title": "Last event", "format": "%b %d %H:%M:%S"}],
    },
})

SPECS["clinic-soc-ingest-delay"] = ("Ingest delay per source", {
    "$schema": VL, "title": {"text": "Pipeline health: average ingest delay per source (s, target < 60)", "anchor": "start",
                             "fontSize": 13},
    "data": {"url": es_url("logs-*", _src_body), "format": {"property": "aggregations.src.buckets"}},
    "transform": [{"filter": "datum.ing.lag.value != null"},
                  {"calculate": "datum.ing.lag.value / 1000", "as": "delay_s"},
                  {"calculate": "toDate(datum.last.value)", "as": "last_event"}],
    "layer": [
        {"mark": {"type": "bar", "color": BLUE, "cornerRadiusEnd": 4, "height": {"band": 0.7}, "tooltip": True}},
        {"mark": {"type": "text", "align": "left", "dx": 4}, "encoding": {"text": {"field": "delay_s", "format": ".1f"}}},
        {"data": {"values": [{"target": 60}]}, "mark": {"type": "rule", "strokeDash": [4, 4], "color": "#52514e"},
         "encoding": {"x": {"field": "target", "type": "quantitative"}, "y": None, "tooltip": None}},
        {"data": {"values": [{"target": 60, "label": "target 60 s"}]},
         "mark": {"type": "text", "align": "right", "dx": -4, "baseline": "top", "y": 2, "color": "#52514e"},
         "encoding": {"x": {"field": "target", "type": "quantitative"}, "text": {"field": "label"}, "y": None, "tooltip": None}},
    ],
    "encoding": {
        "y": {"field": "key", "type": "nominal", "title": None, "sort": list(SOURCES)},
        "x": {"field": "delay_s", "type": "quantitative", "title": "Seconds from event to storage",
              "axis": {"values": [0, 10, 20, 30, 40, 50, 60]}},
        "tooltip": [{"field": "key", "title": "Source"}, {"field": "delay_s", "title": "Average delay (s)", "format": ".2f"},
                    {"field": "last_event", "type": "temporal", "title": "Last event", "format": "%b %d %H:%M:%S"}],
    },
})

HEADER = ("**Clinic SIEM - Clinic SOC Overview.** Alerts from the 9 detection rules (UC-01 to UC-04, UC-06 to UC-08, "
          "UC-10, UC-11), pipeline health for the 5 log sources and the AlienVault OTX feed. "
          "Triage alerts in [Security > Alerts](/app/security/alerts). Panels follow the time picker; "
          "the OTX tile counts the whole indicator store.")

# Layout on Kibana's 48-column grid: (id, x, y, w, h)
LAYOUT = [
    ("clinic-soc-header", 0, 0, 48, 4),
    ("clinic-soc-kpi-open", 0, 4, 12, 7), ("clinic-soc-kpi-highcrit", 12, 4, 12, 7),
    ("clinic-soc-kpi-events", 24, 4, 12, 7), ("clinic-soc-kpi-otx", 36, 4, 12, 7),
    ("clinic-soc-alerts-over-time", 0, 11, 32, 13), ("clinic-soc-alerts-by-severity", 32, 11, 16, 13),
    ("clinic-soc-alerts-by-rule", 0, 24, 24, 15), ("clinic-soc-top-sources", 24, 24, 12, 15),
    ("clinic-soc-alerts-by-host", 36, 24, 12, 15),
    ("clinic-soc-events-per-source", 0, 39, 24, 12), ("clinic-soc-ingest-delay", 24, 39, 24, 12),
]


def vis(oid, title, vis_state):
    return {"id": oid, "type": "visualization", "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.5.0",
            "references": [],
            "attributes": {"title": title, "description": "CLINIC SOC Overview panel", "uiStateJSON": "{}", "version": 1,
                           "visState": json.dumps(vis_state), "kibanaSavedObjectMeta": {"searchSourceJSON": SEARCH_META}}}


def build_objects():
    objs = [vis("clinic-soc-header", "SOC Overview header",
                {"title": "SOC Overview header", "type": "markdown", "aggs": [],
                 "params": {"fontSize": 12, "openLinksInNewTab": False, "markdown": HEADER}})]
    for oid, (title, spec) in SPECS.items():
        objs.append(vis(oid, "SOC - " + title, {"title": "SOC - " + title, "type": "vega", "aggs": [],
                                                 "params": {"spec": json.dumps(spec, indent=2)}}))
    panels, refs = [], []
    for i, (oid, x, y, w, h) in enumerate(LAYOUT, 1):
        p = "p%d" % i
        panels.append({"version": "8.8.0", "type": "visualization", "panelIndex": p, "panelRefName": "panel_" + p,
                       "gridData": {"x": x, "y": y, "w": w, "h": h, "i": p}, "embeddableConfig": {"enhancements": {}}})
        refs.append({"name": p + ":panel_" + p, "type": "visualization", "id": oid})
    objs.append({"id": DASH_ID, "type": "dashboard", "coreMigrationVersion": "8.8.0", "typeMigrationVersion": "8.7.0",
                 "references": refs,
                 "attributes": {"title": "CLINIC SOC Overview", "version": 1,
                                "description": "Clinic SIEM: alerts from the 9 detection rules, pipeline health, OTX feed",
                                "panelsJSON": json.dumps(panels),
                                "optionsJSON": json.dumps({"useMargins": True, "syncColors": False, "syncCursor": True,
                                                           "syncTooltips": False, "hidePanelTitles": True}),
                                "timeRestore": True, "timeFrom": "now-24h", "timeTo": "now",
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


def check():
    """Run each panel's query as Kibana would (time range = last 24 h) and summarise what comes back."""
    print("=== Panel queries against Elasticsearch (last 24 h) ===")
    for oid, (title, spec) in SPECS.items():
        u = spec["data"]["url"]
        body = copy.deepcopy(u["body"])
        if u.get("%context%"):
            body["query"] = {"range": {"@timestamp": {"gte": "now-24h", "lte": "now"}}}
        code, r = es_post("/%s/_search" % u["index"], body)
        if code != 200:
            print("  %-34s HTTP %s %s" % (title, code, r.get("error", r)))
            continue
        node = r
        for part in spec["data"]["format"]["property"].split("."):
            node = node.get(part, {}) if isinstance(node, dict) else {}
        rows = node if isinstance(node, list) else []
        if "delay" in title:
            summary = ", ".join("%s=%.1fs" % (b["key"], (b["ing"]["lag"]["value"] or 0) / 1000) for b in rows)
        else:
            summary = ", ".join("%s=%s" % (b.get("key_as_string", b.get("key")), b.get("doc_count")) for b in rows[:6])
        print("  %-34s %d rows  %s" % (title, len(rows), summary[:150]))


def kibana_import(objs):
    ndjson = "\n".join(json.dumps(o) for o in objs) + "\n"
    boundary = "----clinic" + uuid.uuid4().hex
    body = ("--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"soc-overview.ndjson\"\r\n"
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
    check()
    if "--check" in sys.argv:
        sys.exit(0)
    objs = build_objects()
    print("\n=== Import %d saved objects into Kibana ===" % len(objs))
    code, r = kibana_import(objs)
    print("  HTTP %s  success=%s  successCount=%s" % (code, r.get("success"), r.get("successCount")))
    for e in r.get("errors", []) or ([r] if "error" in r else []):
        print("  ERROR", json.dumps(e)[:400])
    print("\nOpen: %s/app/dashboards#/view/%s" % (KB, DASH_ID))
