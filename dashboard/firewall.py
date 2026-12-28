"""Temporary or permanent blocks in a dedicated nftables table (inet netsky).

Only that table is touched: `nft delete table inet netsky` removes every block.
Local addresses, this server and current SSH clients are never blocked.
"""
import ipaddress
import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

import server_location

NFT = shutil.which("nft") or "/usr/sbin/nft"
SETTINGS = Path(os.environ.get("NETSKY_MITIGATION", Path(__file__).with_name("mitigation.json")))
_lock = threading.Lock()


def can_apply():
    return hasattr(os, "geteuid") and os.geteuid() == 0 and os.path.exists(NFT)


def _ssh_clients():
    try:
        out = subprocess.run(["ss", "-tnH", "state", "established", "sport", "=", ":22"],
                             capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError):
        return set()
    peers = (line.split()[-1].rsplit(":", 1)[0].strip("[]") for line in out.splitlines() if line.split())
    return {peer.replace("::ffff:", "") for peer in peers}


def protected(ip):
    """Why this address must not be blocked, or an empty string."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return "Non è un indirizzo IP singolo"
    if not address.is_global or address.is_multicast:
        return "È un indirizzo della rete locale o riservato"
    if str(address) == server_location.public_ip():
        return "È l'indirizzo pubblico di questo server"
    if str(address) in _ssh_clients():
        return "Da questo indirizzo è aperta una connessione SSH"
    return ""


def _run(script):
    result = subprocess.run([NFT, "-f", "-"], input=script, capture_output=True, text=True, timeout=10)
    if result.returncode:
        raise OSError(result.stderr.strip().splitlines()[0] if result.stderr else "nft non riuscito")


def _setup():
    lines = ["add table inet netsky"]
    for name, family in (("blocked4", "ipv4_addr"), ("blocked6", "ipv6_addr")):
        lines.append(f"add set inet netsky {name} {{ type {family}; flags timeout; }}")
    lines += ["add chain inet netsky input { type filter hook input priority -10; policy accept; }",
              "flush chain inet netsky input",
              "add rule inet netsky input ip saddr @blocked4 counter drop",
              "add rule inet netsky input ip6 saddr @blocked6 counter drop"]
    return "\n".join(lines) + "\n"


def _set_name(address):
    return f"blocked{address.version}"


def block(ip, seconds=None):
    """Drop traffic from ip for the given time (None: until removed or reboot)."""
    reason = protected(ip)
    if reason:
        raise ValueError(reason)
    address = ipaddress.ip_address(ip)
    element = f"element inet netsky {_set_name(address)}"
    timeout = f" timeout {int(seconds)}s" if seconds else ""
    with _lock:
        # add + delete + add replaces an existing entry and its expiry in one transaction
        _run(_setup() + f"add {element} {{ {address} }}\ndelete {element} {{ {address} }}\n"
             f"add {element} {{ {address}{timeout} }}\n")


def unblock(ip):
    address = ipaddress.ip_address(ip)
    element = f"element inet netsky {_set_name(address)}"
    with _lock:
        _run(_setup() + f"add {element} {{ {address} }}\ndelete {element} {{ {address} }}\n")


def blocked():
    """{ip: seconds left, or None when permanent}."""
    if not can_apply():
        return {}
    result = subprocess.run([NFT, "-j", "list", "table", "inet", "netsky"],
                            capture_output=True, text=True, timeout=10)
    if result.returncode:
        return {}
    found = {}
    for item in json.loads(result.stdout).get("nftables", []):
        for element in item.get("set", {}).get("elem", []):
            if isinstance(element, dict):
                entry = element["elem"]
                found[entry["val"]] = entry.get("expires")
            else:
                found[element] = None
    return found


def settings():
    try:
        data = json.loads(SETTINGS.read_text())
        return dict(auto=data.get("auto") is True, minutes=int(data.get("minutes", 60)))
    except (OSError, ValueError, TypeError, AttributeError):
        return dict(auto=False, minutes=60)


def save_settings(auto, minutes):
    handle, temporary = tempfile.mkstemp(dir=SETTINGS.parent)
    with os.fdopen(handle, "w") as out:
        json.dump(dict(auto=bool(auto), minutes=int(minutes)), out)
    os.replace(temporary, SETTINGS)
