#!/bin/sh
# Launcher of the installed package: program in /usr/lib, data in /var/lib.
APP=/usr/lib/netskymonitor
DATA=/var/lib/netskymonitor

case "${1:-}" in -h|--help) exec "$APP/netskymonitor" --help ;; esac
[ "$(id -u)" -eq 0 ] || exec sudo "$0" "$@"

umask 027
mkdir -p "$DATA"
ln -sfn "$APP/dashboard" "$DATA/dashboard"

# GeoLite2 databases are not redistributable: use the ones installed by the user.
if [ -z "${NETSKY_GEOIP_DIR:-}" ]; then
    for dir in /var/lib/GeoIP /usr/share/GeoIP "$DATA"; do
        NETSKY_GEOIP_DIR=$dir
        [ -f "$dir/GeoLite2-City.mmdb" ] && break
    done
fi
export NETSKY_GEOIP_DIR
export NETSKY_MITIGATION="$DATA/mitigation.json"

cd "$DATA" || exit 1
exec "$APP/netskymonitor" --mmdb "$NETSKY_GEOIP_DIR/GeoLite2-City.mmdb" --out "$DATA/netskymonitor_events.jsonl" "$@"
