"""Data for the map alerts: new detections and the details of a source IP."""
import ipaddress
import os
import re
import subprocess
from functools import lru_cache
from pathlib import Path

ASN_DATABASE = Path(os.environ.get("NETSKY_GEOIP_DIR", Path(__file__).resolve().parent.parent)) / "GeoLite2-ASN.mmdb"


@lru_cache(maxsize=512)
def provider(ip):
    """Network operator of a public address, from the local GeoLite2 ASN database."""
    try:
        if not ipaddress.ip_address(ip).is_global:
            return ""
        out = subprocess.run(["mmdblookup", "--file", str(ASN_DATABASE), "--ip", ip],
                             capture_output=True, text=True, timeout=5).stdout
    except (ValueError, OSError, subprocess.SubprocessError):
        return ""
    number = re.search(r'"autonomous_system_number":\s*\n\s*(\d+)', out)
    name = re.search(r'"autonomous_system_organization":\s*\n\s*"(.*)" <', out)
    return " · ".join(filter(None, [name and name[1], number and "AS" + number[1]]))
