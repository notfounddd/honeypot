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
# Keep historical interaction streams visible after upgrading the collector.
STREAM_SELECTOR = ('{job=~"honeypot|honeypot-lab"} '
                   '| (honeypot_event="1" or honeypot_lab="1") | protocol!="inventory" '
                   '| json | __error__=""')


def _inventory_query() -> str:
    # Each heartbeat carries its timestamp. Pick the latest metadata for each
    # sensor/address, including when a hostname or service changes.
    # Keep the 2m fallback for failed/old sensors. Only the restarted sensor is reset.
    stream = 'job="honeypot", honeypot_event="1", protocol="inventory"'
    heartbeats = (
        '{' + stream + ', action!="inventory_reset"} '
        '| json inv_sensor="sensor_id", inv_ip="dest_ip", inv_name="honeypot", '
        'inv_os="host_os", inv_services="services", inv_network="network_name", inv_ts="inventory_ts" '
        '| unwrap inv_ts | __error__="" [2m]'
    )
    metadata = "sensor_host, inv_sensor, inv_ip, inv_name, inv_os, inv_services, inv_network"
    rows = (f"topk by (inv_sensor, inv_ip) (1, "
            f"max by ({metadata}) (max_over_time({heartbeats})))")
    reset = ('max by (inv_sensor) (max_over_time({' + stream + ', action="inventory_reset"} '
             '| json inv_sensor="sensor_id", inv_ts="inventory_ts" '
             '| unwrap inv_ts | __error__="" [2m]))')
    # No marker on an older sensor? Its ordinary heartbeat remains visible.
    return f"({rows}) unless on (inv_sensor, inv_ip) (({rows}) < on (inv_sensor) group_left() ({reset}))"


def _dashboard(uid=DATASOURCE_UID) -> dict:
    datasource = {"type": "loki", "uid": uid}
    # All matches legacy rows that have no sensor_id stream label.
    def scoped(expr):
        return expr.replace("{job=", '{sensor_id=~"${sensor:regex}", job=')
    selector = scoped(STREAM_SELECTOR)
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
            "type": "stat",
            "title": "Количество событий",
            "datasource": datasource,
            "gridPos": {"x": 16, "y": 0, "w": 8, "h": 9},
            "fieldConfig": {"defaults": {"decimals": 0}, "overrides": []},
            "options": {"reduceOptions": {"values": False, "calcs": ["lastNotNull"], "fields": ""}, "colorMode": "none", "graphMode": "none"},
            "targets": [{"refId": "A", "expr": f"sum(count_over_time({selector} [$__range])) or vector(0)", "queryType": "instant", "instant": True}],
        },
        {
            "id": 3,
            "type": "table",
            "title": "Активные honeypot",
            "datasource": datasource,
            "gridPos": {"x": 0, "y": 18, "w": 24, "h": 8},
            "targets": [{"refId": "A", "expr": scoped(_inventory_query()), "queryType": "instant", "instant": True}],
            "transformations": [
                {"id": "labelsToFields", "options": {"mode": "columns"}},
                {"id": "organize", "options": {
                    "excludeByName": {"Time": True, "Value": True, "inv_sensor": False},
                    "indexByName": {"inv_name": 0, "inv_ip": 1, "inv_network": 2, "inv_os": 3, "inv_services": 4, "sensor_host": 5, "inv_sensor": 6},
                    "renameByName": {"inv_name": "Имя", "inv_ip": "IP-адрес", "inv_os": "ОС",
                                     "inv_services": "Сервисы", "inv_network": "Сеть", "sensor_host": "Датчик", "inv_sensor": "Sensor ID"},
                }},
            ],
        },
        {
            "id": 4,
            "type": "logs",
            "title": "События взаимодействия",
            "datasource": datasource,
            "gridPos": {"x": 0, "y": 26, "w": 24, "h": 14},
            "options": {"showTime": True, "sortOrder": "Descending", "wrapLogMessage": True, "enableLogDetails": True},
            "targets": [{"refId": "A", "expr": selector}],
        },
        {
            "id": 5,
            "type": "timeseries",
            "title": "События по IP источника",
            "description": "Количество событий за интервал для каждого IP-адреса источника (Source IP).",
            "datasource": datasource,
            "gridPos": {"x": 0, "y": 9, "w": 24, "h": 9},
            "fieldConfig": {"defaults": {"decimals": 0, "min": 0}, "overrides": []},
            "options": {"legend": {"displayMode": "table", "placement": "right", "showLegend": True},
                        "tooltip": {"mode": "multi", "sort": "desc"}},
            "targets": [{"refId": "A", "expr": f'sum by (source_ip) (count_over_time({selector} | source_ip!="" [$__interval]))',
                         "legendFormat": "{{source_ip}}", "queryType": "range"}],
        },
    ]
    sensor_variable = {
        "name": "sensor", "label": "Датчик / Sensor", "type": "query", "datasource": datasource,
        "query": {"type": 1, "label": "sensor_id", "stream": '{job="honeypot"}',
                  "refId": "HoneypotSensorVariable"},
        "includeAll": True, "allValue": ".*", "multi": True, "refresh": 1,
        "current": {"text": "All", "value": "$__all"}, "options": [],
    }
    return {"templating": {"list": [sensor_variable]}, "uid": DASHBOARD_UID, "title": "Honeypot", "schemaVersion": 39, "version": 1, "refresh": "15s", "time": {"from": "now-6h", "to": "now"}, "panels": panels}


def _rule(uid=DATASOURCE_UID) -> dict:
    expr = ('topk(100, sum by (sensor_id, sensor_host, honeypot, dest_ip, dest_port, source_ip, source_hostname, protocol, action, login, status) '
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
