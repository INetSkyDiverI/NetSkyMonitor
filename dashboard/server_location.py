"""Automatic position of this server, used as the arrival point of local destinations.

The server sits behind NAT, so its public address is asked to api.ipify.org
(nothing else is sent) and located with the local GeoLite2 database.
Set NETSKY_AUTO_LOCATION=0 to disable the request.
"""
import ipaddress
import os
import re
import subprocess
import threading
import time
from pathlib import Path
from urllib.request import urlopen

DATABASE = Path(os.environ.get("NETSKY_GEOIP_DIR", Path(__file__).resolve().parent.parent)) / "GeoLite2-City.mmdb"
_lock = threading.Lock()
_site = None
_ip = ""


def public_ip():
    return _ip

_next_try = 0.0


def _field(ip, *path):
    result = subprocess.run(["mmdblookup", "--file", str(DATABASE), "--ip", ip, *path],
                            capture_output=True, text=True, timeout=5)
    match = re.search(r'^\s*(?:"(.*)"|(\S+))\s+<', result.stdout, re.M)
    return (match[1] if match[1] is not None else match[2]) if match else ""


def _detect():
    global _site, _next_try, _ip
    try:
        with urlopen("https://api.ipify.org", timeout=4) as response:
            ip = str(ipaddress.ip_address(response.read(64).decode().strip()))
        _ip = ip
        lat = float(_field(ip, "location", "latitude"))
        lon = float(_field(ip, "location", "longitude"))
        names = (_field(ip, "city", "names", "en"), _field(ip, "country", "names", "en"))
        _site = dict(lat=lat, lon=lon, label=", ".join(filter(None, names)),
                     method="Server rilevato via GeoIP",
                     radius=int(_field(ip, "location", "accuracy_radius") or 0))
        _next_try = time.monotonic() + 3600
    except (OSError, ValueError, subprocess.SubprocessError):
        _next_try = time.monotonic() + 60  # keep the last known position


def get():
    """Return the cached position (or None); refresh it at most once an hour."""
    global _next_try
    if os.environ.get("NETSKY_AUTO_LOCATION") == "0":
        return None
    with _lock:
        due = time.monotonic() >= _next_try
        if due:
            _next_try = time.monotonic() + 60
    if due:
        worker = threading.Thread(target=_detect, daemon=True)
        worker.start()
        if _site is None:
            worker.join(5)
    return _site
