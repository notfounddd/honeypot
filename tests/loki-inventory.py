"""Integration check / Проверка инвентаря: python tests/loki-inventory.py /path/to/loki."""
import argparse
import json
from pathlib import Path
import runpy
import socket
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
PROVISION = runpy.run_path(str(ROOT / "deploy/monitoring/provision.py"))
QUERY = PROVISION["_inventory_query"]()
SOURCE_GRAPH = next(p for p in PROVISION["_dashboard"]()["panels"] if p["id"] == 5)["targets"][0]["expr"]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def verify(base):
    client = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    for _ in range(90):
        try:
            if client.open(base + "/ready", timeout=1).read().strip() == b"ready":
                break
        except OSError:
            pass
        time.sleep(0.5)
    else:
        raise RuntimeError("Disposable Loki did not become ready")

    now = time.time()
    streams = []
    audit = []
    def add(sensor, ip, age, action="inventory"):
        stamp = now - age
        proto = "http" if action == "request" else "inventory"
        row = dict(sensor_id=sensor, dest_ip=ip, inventory_ts=stamp, honeypot="same-name",
                   host_os="linux", services="HTTP:1002", network_name="LAN", protocol=proto, action=action)
        streams.append({"stream": {"job":"honeypot","honeypot_event":"1","protocol":proto,
                        "action":action,"sensor_id":sensor,"sensor_host":"same-hostname"},
                        "values":[[str(int(stamp * 1e9)), json.dumps(row)]]})
        if action == "request":
            audit.append(row)
    ip = "192.0.2.12"
    add("a", ip, 50)
    add("a", ip, 45, "request")
    add("b", ip, 48)
    add("a", "", 25, "inventory_reset")
    add("a", "192.0.2.13", 20)
    add("empty", ip, 55)
    add("empty", "", 22, "inventory_reset")
    add("legacy", ip, 42)
    def event(sensor, source, age, proto="http", legacy=False):
        stamp = now - age
        action = "request" if proto == "http" else "inventory"
        row = dict(sensor_id=sensor, source_ip=source, protocol=proto, action=action)
        labels = {"job":"honeypot-lab" if legacy else "honeypot",
                  "honeypot_lab" if legacy else "honeypot_event":"1",
                  "protocol":proto,"action":action,"sensor_host":"same-hostname"}
        if not legacy:
            labels["sensor_id"] = sensor
        streams.append({"stream":labels,"values":[[str(int(stamp*1e9)),json.dumps(row)]]})
    event("a", "198.51.100.1", 33)
    event("a", "198.51.100.1", 32)
    event("b", "198.51.100.1", 31)
    event("b", "198.51.100.2", 30)
    event("a", "", 29)
    event("a", "198.51.100.3", 28, proto="inventory")
    event("legacy", "198.51.100.2", 27, legacy=True)
    body = json.dumps({"streams":streams}).encode()
    client.open(urllib.request.Request(base + "/loki/api/v1/push", body,
                                       headers={"Content-Type":"application/json"}),timeout=10).read()
    def query(expr, kind="query"):
        options={"query":expr}
        if kind=="query_range":
            options.update(start=str(int((now-60)*1e9)),end=str(int(now*1e9)))
        url=base+"/loki/api/v1/"+kind+"?"+urllib.parse.urlencode(options)
        try:
            return json.load(client.open(url,timeout=10))["data"]["result"]
        except urllib.error.HTTPError as error:
            raise RuntimeError(error.read().decode()) from error
    rows = {(r["metric"]["inv_sensor"],r["metric"]["inv_ip"]) for r in query(QUERY)}
    expected={("a","192.0.2.13"),("b",ip),("legacy",ip)}
    assert rows == expected, (rows,expected)
    history = query('{job="honeypot",protocol="http"}',"query_range")
    assert all(row in [json.loads(v) for stream in history for _,v in stream["values"]] for row in audit)
    def source_counts(sensor):
        expr = SOURCE_GRAPH.replace("${sensor:regex}",sensor).replace("$__interval","1m")
        return {r["metric"]["source_ip"]: int(float(r["value"][1])) for r in query(expr)}
    assert source_counts(".*") == {"198.51.100.1":3,"198.51.100.2":2}, source_counts(".*")
    assert source_counts("a") == {"198.51.100.1":2}, source_counts("a")
    assert source_counts("b") == {"198.51.100.1":1,"198.51.100.2":1}, source_counts("b")
    print("OK: source IP graph counts current and legacy events by sensor, skips blank sources and inventory")
    print("OK: deleted, replaced, empty and legacy sensors; overlapping IP/hostname; interaction retained")


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("loki",type=Path)
    binary=parser.parse_args().loki.resolve()
    with tempfile.TemporaryDirectory() as d:
        path=Path(d)
        http,grpc=free_port(),free_port()
        while grpc == http:
            grpc=free_port()
        cfg=(ROOT/"deploy/monitoring/loki.yaml").read_text().replace("/var/lib/loki",d+"/data")
        cfg=cfg.replace("http_listen_port: 3100",f"http_listen_port: {http}\n  grpc_listen_port: {grpc}")
        cfg += "\nanalytics:\n  reporting_enabled: false\n"
        (path/"loki.yaml").write_text(cfg)
        with (path/"loki.log").open("w") as log:
            proc=subprocess.Popen([str(binary),"-config.file="+str(path/"loki.yaml")],cwd=d,stdout=log,stderr=log)
            try:
                verify(f"http://127.0.0.1:{http}")
            finally:
                proc.terminate()
                try: proc.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    proc.kill(); proc.wait()


if __name__ == "__main__":
    main()
