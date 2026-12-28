"""Observed endpoints and optional operator-defined locations, without remote requests."""
import ipaddress
import json
import os
import re
from functools import lru_cache

import server_location


@lru_cache(maxsize=1)
def sites():
    """Example NETSKY_SITES='{"10.0.0.1":[45.46,9.19,"Milano"]}'."""
    try:
        values = json.loads(os.environ.get("NETSKY_SITES", "{}"))
        result = {}
        for ip, value in values.items():
            lat, lon, name = value
            lat, lon = float(lat), float(lon)
            if -90 <= lat <= 90 and -180 <= lon <= 180:
                result[str(ipaddress.ip_address(ip))] = dict(lat=lat, lon=lon, label=str(name), method="Sede configurata")
        return result
    except (AttributeError, TypeError, ValueError):
        return {}


def destination_ip(event):
    ip = event.get("destination_ip")
    if not ip:
        match = re.fullmatch(r"\d+ porte (?:distinte|uniche) verso ([0-9.]+)", event.get("evidence") or "")
        if match:
            ip = match[1]
    try:
        addr = ipaddress.ip_address(ip)
        return str(addr) if not addr.is_unspecified and not addr.is_multicast else ""
    except ValueError:
        return ""


def location(event, target=False):
    ip = destination_ip(event) if target else event.get("ip")
    if ip in sites():
        return dict(ip=ip, **sites()[ip])
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if target and addr.is_private:
        site = server_location.get()
        return dict(ip=ip, **site) if site else None
    if not addr.is_global or addr.is_multicast:
        return None
    prefix = "destination_" if target else ""
    try:
        lat = float(event.get(prefix + "latitude"))
        lon = float(event.get(prefix + "longitude"))
        radius = int(event.get(prefix + "radius_km" if target else "accuracy_radius_km") or 0)
    except (TypeError, ValueError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180) or (lat == 0 and lon == 0):
        return None
    label = ", ".join(str(event.get(prefix + k)) for k in ("city","country") if event.get(prefix + k))
    return dict(ip=ip, lat=lat, lon=lon, label=label, method="GeoIP", radius=radius)


def describe_target(event):
    ip = destination_ip(event)
    if not ip:
        return "Più destinazioni" if event.get("scan_type") == "LATERAL_SWEEP" else "Non registrata"
    result = location(event, True)
    if not result:
        return ip + (" · posizione sconosciuta" if ipaddress.ip_address(ip).is_global else " · rete locale o riservata")
    parts = [ip, result["label"], result["method"]]
    if result.get("radius"):
        parts.append(f"raggio stimato {result['radius']} km")
    return " · ".join(filter(None, parts))
