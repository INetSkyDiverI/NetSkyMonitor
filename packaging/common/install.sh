#!/bin/sh
# Copy an already built tree into a package root: install.sh DESTDIR
set -eu
dest=$1
cd "$(dirname "$0")/../.."
install -D -m 0755 netskymonitor "$dest/usr/lib/netskymonitor/netskymonitor"
install -D -m 0644 VERSION "$dest/usr/lib/netskymonitor/VERSION"
find dashboard -type f ! -path '*/__pycache__/*' ! -name '*.bak' ! -name mitigation.json | while read -r file; do
    install -D -m 0644 "$file" "$dest/usr/lib/netskymonitor/$file"
done
install -D -m 0644 include/classifier_rules.apache.json "$dest/usr/lib/netskymonitor/include/classifier_rules.apache.json"
install -D -m 0755 packaging/common/netskymonitor.sh "$dest/usr/bin/netskymonitor"
for doc in README.md CHANGELOG.md LICENSE; do
    install -D -m 0644 "$doc" "$dest/usr/share/doc/netskymonitor/$doc"
done
