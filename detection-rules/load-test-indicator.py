#!/usr/bin/env python3
"""Clinic SIEM - DT-08: one-off load of a known, sinkholed OTX indicator.

The hourly OTX feed (Filebeat threatintel module) only pulls indicators from pulses modified in its pull
window, so the 2017 WannaCry kill-switch domain is not in the indicator store. This script asks the OTX API
which pulses list it and writes the indicator into the feed's data stream with the same threat.indicator.*
fields the feed uses (plus the pulse names and link), so UC-11 can match it.
It talks only to Elasticsearch and the OTX API; it never contacts the domain itself.

Run on ELK01 from ~/clinic-siem-elk/elk01 (reads ELASTIC_PASSWORD and OTX_API_KEY from .env, never prints them):
    python3 detection-rules/load-test-indicator.py            # dry run: look up OTX, show what would be written
    python3 detection-rules/load-test-indicator.py --write    # write (skips an indicator that is already in the store)
Undo: _delete_by_query on filebeat-* with tags:"clinic-dt08-one-off".
"""
import base64, datetime, json, re, ssl, sys, urllib.error, urllib.request

ES = "https://10.10.99.10:9200"
DATA_STREAM = "filebeat-9.4.7"
TAG = "clinic-dt08-one-off"
INDICATORS = [("hostname", "www.iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com"),
              ("domain", "iuqerfsodp9ifjaposdfjhgosurijfaewrwergwea.com")]
ES_CTX = ssl._create_unverified_context()


def env(name):
    try:
        with open(".env") as f:
            for line in f:
                if line.startswith(name + "="):
                    return line.rstrip("\r\n").split("=", 1)[1]
    except FileNotFoundError:
        pass
    sys.exit("%s not found in ./.env (run from ~/clinic-siem-elk/elk01)" % name)


AUTH = "Basic " + base64.b64encode(("elastic:" + env("ELASTIC_PASSWORD")).encode()).decode()
OTX_KEY = env("OTX_API_KEY")


def es(path, body=None, method=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(ES + path, data=data, method=method or ("POST" if data else "GET"),
                                 headers={"Authorization": AUTH, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ES_CTX) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, {"error": e.read().decode()[:400]}


def otx(kind, name):
    req = urllib.request.Request("https://otx.alienvault.com/api/v1/indicators/%s/%s/general" % (kind, name),
                                 headers={"X-OTX-API-KEY": OTX_KEY, "User-Agent": "clinic-dt08"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)


def in_store(name):
    q = {"query": {"bool": {"filter": [{"term": {"event.dataset": "threatintel.otx"}},
                                       {"term": {"threat.indicator.url.domain": name}}]}}}
    _, r = es("/filebeat-*/_count", q)
    return r.get("count", r)


def build(kind, name, info, now):
    pinfo = info.get("pulse_info", {})
    pulses = pinfo.get("pulses", [])
    wanna = [p for p in pulses if re.search(r"wann?a|wana", p.get("name", ""), re.I)]
    if not wanna:
        return None, pulses
    names = [p["name"].strip() for p in wanna[:3]]
    doc = {
        "@timestamp": now,
        "message": "DT-08 one-off load: OTX %s indicator fetched from the OTX API on %s; "
                   "not pulled by the hourly feed." % (kind, now[:10]),
        "event": {"kind": "enrichment", "category": "threat", "type": "indicator", "module": "threatintel",
                  "dataset": "threatintel.otx", "created": now, "ingested": now},
        "fileset": {"name": "otx"},
        "service": {"type": "threatintel"},
        "input": {"type": "otx-api-one-off"},
        "ecs": {"version": "1.12.0"},
        "tags": ["threatintel-otx", TAG],
        "threat": {
            "feed": {"name": "AlienVault OTX (API one-off load, DT-08)"},
            "indicator": {
                "type": "domain-name",
                "url": {"domain": name},
                "provider": "AlienVault OTX",
                "description": "OTX %s indicator listed in %s pulses, including: %s"
                               % (kind, pinfo.get("count", len(pulses)), "; ".join(names)),
                "reference": "https://otx.alienvault.com/pulse/%s" % wanna[0]["id"],
            },
        },
    }
    return doc, wanna


def main():
    write = "--write" in sys.argv
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    code, ds = es("/_data_stream/" + DATA_STREAM)
    if code != 200 or not ds.get("data_streams"):
        sys.exit("Data stream %s not found: %s" % (DATA_STREAM, ds))
    print("Data stream %s, write index %s" % (DATA_STREAM, ds["data_streams"][0]["indices"][-1]["index_name"]))

    docs = []
    for kind, name in INDICATORS:
        print("\n=== %s (OTX type %s) ===" % (name, kind))
        info = otx(kind, name)
        doc, pulses = build(kind, name, info, now)
        print("  OTX pulses listing it: %s" % info.get("pulse_info", {}).get("count"))
        if doc is None:
            print("  No WannaCry-named pulse in OTX's list; NOT loading. First pulses:",
                  [p.get("name") for p in pulses[:3]])
            continue
        for p in pulses[:3]:
            print("  WannaCry pulse %s  modified %s  %s" % (p["id"], p.get("modified", "")[:10], p["name"].strip()[:60]))
        have = in_store(name)
        print("  Already in the indicator store: %s" % have)
        if have != 0:
            print("  Skipping (already there, or the count failed).")
            continue
        docs.append(doc)

    print("\nDocuments to write: %d" % len(docs))
    for d in docs:
        print(json.dumps(d["threat"], indent=2))
    if not write:
        print("\nDry run only, nothing written. Run again with --write to load them.")
        return

    print("\n=== Write ===")
    for d in docs:
        code, r = es("/%s/_doc?refresh=wait_for" % DATA_STREAM, d)
        print("  %-52s HTTP %s %s" % (d["threat"]["indicator"]["url"]["domain"], code, r.get("result", r)))
    print("\n=== Check ===")
    for _, name in INDICATORS:
        print("  %-52s in store: %s" % (name, in_store(name)))


if __name__ == "__main__":
    main()
