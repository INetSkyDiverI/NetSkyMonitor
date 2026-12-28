#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
build() {
    cc -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -Werror -Iinclude -Isrc -pthread "$@"
}
build tests/detection.c src/scanner.c src/traffic.c -o "$work/network"
"$work/network"
build -DTEST_SSH tests/log_detection.c src/logger.c src/util.c src/geo_stub.c -o "$work/ssh"
build tests/log_detection.c src/logger.c src/util.c src/geo_stub.c -o "$work/web"
"$work/ssh" "$work/events"
"$work/web" "$work/events"
PYTHONPATH=dashboard python3 - "$work/events" <<'PY'
import sys
from data_loader import load_events, normalize_attack
import app
events = load_events(sys.argv[1])
assert [normalize_attack(e) for e in events] == [
    "ssh_spray", "sensitive_file_probe", "backup_file_probe"
], events
assert "192.0.2.1 " in events[0]["evidence"]
assert events[1]["packets"] == 3
assert events[2]["http_path"] == "/backup.sql"
assert [e["risk"].lower() for e in events] == ["medium", "medium", "high"]
app.JSONL_PATH = sys.argv[1]
client = app.app.test_client()
for kind in ["ssh_spray", "backup_file_probe", "lateral_sweep", "outbound_anomaly"]:
    assert kind in client.get("/dashboard").text
assert "192.0.2.1 " in client.get("/ip/MULTI").text
assert "HTTP 206" in client.get("/ip/192.0.2.1").text
response = client.get("/api/attackers?attack=ssh_spray")
assert [item["ip"] for item in response.json["items"]] == ["MULTI"]
print("SSH, Apache, JSONL, dashboard OK")
PY
