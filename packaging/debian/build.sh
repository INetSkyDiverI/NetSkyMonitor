#!/bin/sh
# Build the .deb on Debian 12: packaging/debian/build.sh [output-dir]
# Needs: build-essential libpcap-dev libncurses-dev libmaxminddb-dev
set -eu
cd "$(dirname "$0")/../.."
out=${1:-dist}
version=$(cat VERSION)
arch=$(dpkg --print-architecture)
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
chmod 0755 "$root"
make clean >/dev/null
make
sh packaging/common/install.sh "$root"
mkdir -p "$root/DEBIAN" "$out"
cat > "$root/DEBIAN/control" <<CONTROL
Package: netskymonitor
Version: $version
Architecture: $arch
Maintainer: NetSkyDiver <256845479+INetSkyDiverI@users.noreply.github.com>
Section: net
Priority: optional
Depends: libc6, libpcap0.8, libncursesw6, libtinfo6, libmaxminddb0, mmdb-bin, python3, python3-flask, nftables, iproute2
Recommends: geoipupdate
Homepage: https://github.com/INetSkyDiverI/NetSkyMonitor
Description: network security monitor with terminal UI and web dashboard
 Detects port scans, brute force, floods and web probes, shows them on a
 live map and can block sources for a limited time with nftables.
CONTROL
dpkg-deb --root-owner-group --build "$root" "$out/netskymonitor_${version}_debian12_${arch}.deb"
