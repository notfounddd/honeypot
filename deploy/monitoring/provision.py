"""Provision Grafana files for Honeypot.

Run ``python3 provision.py [output-directory]`` to generate files.
Only the Python standard library is required.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path


DATASOURCE_UID = "qeeqbox-loki"
DASHBOARD_UID = "honeypot"
ALERT_UID = "honeypot-activity"
# Keep historical streams visible after upgrading the collector.
STREAM_SELECTOR = ('{job=~"honeypot|honeypot-lab"} '
                   '| (honeypot_event="1" or honeypot_lab="1") | json | __error__=""')


def _dashboard(uid=DATASOURCE_UID) -> dict:
    datasource = {"type": "loki", "uid": uid}
    selector = STREAM_SELECTOR
    panels = [
        {
            "id": 1,
            "type": "timeseries",
            "title": "События по времени",
            "datasource": datasource,
            "gridPos": {"x": 0, "y": 0, "w": 16, "h": 9},
            "targets": [{"refId": "A", "expr": f"sum by (protocol, action) (count_over_time({selector} [$__interval]))", "legendFormat": "{{protocol}} · {{action}}"}],
        },
        {
            "id": 2,
            "type": "bargauge",
            "title": "Топ-10 адресов источника",
            "datasource": datasource,
            "gridPos": {"x": 16, "y": 0, "w": 8, "h": 9},
            "fieldConfig": {"defaults": {"displayName": "${__field.labels.source_ip}", "min": 0, "decimals": 0}, "overrides": []},
            "options": {"orientation": "horizontal", "displayMode": "basic", "showUnfilled": False, "reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""}},
            "targets": [{"refId": "A", "expr": f"topk(10, sum by (source_ip) (count_over_time({selector} | source_ip!=\"\" [$__range])))", "queryType": "instant"}],
        },
        {
            "id": 3,
            "type": "timeseries",
            "title": "Попытки входа",
            "datasource": datasource,
            "gridPos": {"x": 0, "y": 9, "w": 12, "h": 8},
            "targets": [{"refId": "A", "expr": f"sum by (honeypot, protocol, status) (count_over_time({selector} | action=\"login\" [$__interval]))", "legendFormat": "{{honeypot}} · {{protocol}} · {{status}}"}],
        },
        {
            "id": 4,
            "type": "logs",
            "title": "События взаимодействия",
            "datasource": datasource,
            "gridPos": {"x": 12, "y": 9, "w": 12, "h": 8},
            "options": {"showTime": True, "sortOrder": "Descending", "wrapLogMessage": True, "enableLogDetails": True},
            "targets": [{"refId": "A", "expr": selector}],
        },
    ]
    return {"uid": DASHBOARD_UID, "title": "Honeypot", "schemaVersion": 39, "version": 1, "refresh": "15s", "time": {"from": "now-6h", "to": "now"}, "panels": panels}


def _rule(uid=DATASOURCE_UID) -> dict:
    expr = ('topk(100, sum by (sensor_host, honeypot, dest_ip, dest_port, source_ip, source_hostname, protocol, action, login, status) '
            f'(count_over_time({STREAM_SELECTOR} [1m])))')
    return {
        "apiVersion": 1,
        "groups": [
            {
                "orgId": 1,
                "name": "honeypot-activity",
                "folder": "Honeypots",
                "interval": "10s",
                "rules": [
                    {
                        "uid": ALERT_UID,
                        "title": "Honeypot inbound activity",
                        "condition": "C",
                        "data": [
                            {"refId": "A", "datasourceUid": uid, "relativeTimeRange": {"from": 120, "to": 0}, "model": {"datasource": {"type": "loki", "uid": uid}, "editorMode": "code", "expr": expr, "instant": True, "queryType": "instant", "refId": "A"}},
                            {"refId": "B", "datasourceUid": "__expr__", "relativeTimeRange": {"from": 0, "to": 0}, "model": {"type": "reduce", "expression": "A", "reducer": "last", "refId": "B", "datasource": {"type": "__expr__", "uid": "__expr__"}}},
                            {"refId": "C", "datasourceUid": "__expr__", "relativeTimeRange": {"from": 0, "to": 0}, "model": {"type": "threshold", "expression": "B", "refId": "C", "conditions": [{"type": "query", "evaluator": {"type": "gt", "params": [0]}, "operator": {"type": "and"}, "query": {"params": ["B"]}, "reducer": {"type": "last", "params": []}}], "datasource": {"type": "__expr__", "uid": "__expr__"}}},
                        ],
                        "for": "0s",
                        "noDataState": "OK",
                        "execErrState": "Error",
                        "annotations": {"summary": "{{ $labels.source_ip }} → {{ $labels.honeypot }} ({{ $labels.protocol }}, {{ $labels.action }})",
                                        "description": "{{ if $labels.sensor_host }}Sensor: {{ $labels.sensor_host }}. {{ end }}Decoy {{ $labels.dest_ip }}{{ if $labels.dest_port }}:{{ $labels.dest_port }}{{ end }}.{{ if $labels.source_hostname }} Source hostname (PTR): {{ $labels.source_hostname }}.{{ end }}{{ if $labels.login }} Login: {{ $labels.login }}.{{ end }} Status: {{ $labels.status }}.",
                                        "__dashboardUid__": DASHBOARD_UID, "__panelId__": "4"},
                        "labels": {"severity": "info"},
                        "isPaused": False,
                    }
                ],
            }
        ],
    }


def write_provisioning(output: Path, uid=DATASOURCE_UID) -> list[Path]:
    """Write Grafana provisioning for the chosen Loki datasource UID."""
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,40}", uid):
        raise ValueError("Invalid Grafana data source UID")
    output.mkdir(parents=True, exist_ok=True)
    files = {
        "dashboard.json": _dashboard(uid),
        "dashboards.yaml": {"apiVersion": 1, "providers": [{"name": "honeypot", "folder": "Honeypots", "type": "file", "disableDeletion": True, "editable": True, "options": {"path": "/var/lib/grafana/dashboards/honeypot"}}]},
        "datasource.yaml": {"apiVersion": 1, "datasources": [{"name": "Honeypot Loki", "type": "loki", "uid": uid, "access": "proxy", "url": "http://127.0.0.1:3100", "editable": False}]},
        "alert-rules.yaml": _rule(uid),
    }
    written = []
    for name, value in files.items():
        path = output / name
        path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        written.append(path)
    return written


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", nargs="?", type=Path, default=Path("generated"))
    parser.add_argument("--datasource-uid", default=DATASOURCE_UID)
    args = parser.parse_args()
    for generated in write_provisioning(args.output, args.datasource_uid):
        print(generated)
