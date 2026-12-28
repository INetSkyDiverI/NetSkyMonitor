import json
from collections import defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def parse_time(ts: Optional[str]) -> datetime:
    """Parse ISO timestamp and return timezone-aware datetime in UTC.
    Falls back to datetime.min UTC on failure.
    """
    if not ts:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return datetime.min.replace(tzinfo=timezone.utc)


def normalize_attack(event: Dict[str, Any]) -> str:
    s = (event.get("scan_type") or "").lower()

    if s in {"lateral_sweep", "outbound_anomaly", "ssh_spray", "sensitive_file_probe", "backup_file_probe"}:
        return s

    # SSH compromise / bruteforce success (Accepted after many fails)
    if "ssh_bruteforce_success" in s or "ssh_compromise" in s or ("ssh" in s and "compromise" in s):
        return "ssh_compromise"

    if "ssh" in s and ("brute" in s or "failed password" in s or "invalid user" in s):
        return "ssh_bruteforce"
    # Web app attacks (classifier labels)
    if s in {"sqli_attempt","xss_attempt","ssrf_attempt","sensitive_file_probe","backup_file_probe","wp_xmlrpc_probe","wp_author_enum"}:
        return "web_attack"

    # NOTE: these are heuristics; you can refine as you see real values.
    if "shell" in s or "login" in s:
        return "web_shell_login"
    if ("http" in s and "flood" in s) or "http_ddos_path" in s or "http_spike" in s:
        return "http_flood"
    if "ddos" in s:
        return "ddos"
    if "scan" in s or "syn" in s or "nmap" in s or "sweep" in s:
        return "nmap_scan"

    return "unknown"


def detect_http_flood(
    ip_events: List[Dict[str, Any]],
    *,
    min_reqs: int = 10,
    min_rps: float = 1.0,
    max_distinct_paths: int = 2,
) -> Optional[Dict[str, Any]]:
    """Detect HTTP Flood behavior for a single attacker IP.

    Returns a dict with metadata if a flood is detected, otherwise None.

    Heuristics (robust defaults):
    - Enough HTTP-like events (min_reqs), with an optional *dynamic* lowering
      when the observed packet rate (PPS) is high.
    - High request rate (min_rps)
    - Few distinct http_path values
    - Dominant target path (>=80%)
    """
    if not ip_events:
        return None

    http_events: List[Dict[str, Any]] = []
    for e in ip_events:
        st = (e.get("scan_type") or "").lower()
        if e.get("http_path") or ("http" in st):
            http_events.append(e)

    total = len(http_events)

    # Collect paths
    paths = [e.get("http_path") for e in http_events if e.get("http_path")]
    if not paths:
        return None

    # Path frequency
    freq: Dict[str, int] = {}
    for p in paths:
        freq[p] = freq.get(p, 0) + 1
    target_path = max(freq, key=freq.get)
    target_hits = freq[target_path]
    distinct_paths = len(freq)

    # Too many different paths is more like scanning/crawling.
    if distinct_paths > max_distinct_paths:
        return None

    # Timing window from timestamps
    times: List[datetime] = []
    for e in http_events:
        t = parse_time(e.get("end_time") or e.get("start_time"))
        if t != datetime.min.replace(tzinfo=timezone.utc):
            times.append(t)

    if len(times) < 2:
        return None

    duration_s = max(1.0, (max(times) - min(times)).total_seconds())
    rps = total / duration_s

    # --- Dynamic thresholding (auto-scale confirmation based on intensity) ---
    # The dashboard "🔥 confirmed" state can otherwise feel sluggish when the
    # flood is strong but short-lived. Here we compute a rough PPS from the
    # event packet counters (if present) and lower the required number of
    # events accordingly.
    packets_total = 0
    for e in http_events:
        try:
            packets_total += int(e.get("packets") or 0)
        except Exception:
            continue
    pps = (packets_total / duration_s) if packets_total > 0 else 0.0

    effective_min_reqs = int(min_reqs)
    if pps >= 300:
        effective_min_reqs = min(effective_min_reqs, 2)
    elif pps >= 150:
        effective_min_reqs = min(effective_min_reqs, 4)
    elif pps >= 80:
        effective_min_reqs = min(effective_min_reqs, 6)

    if total < effective_min_reqs:
        return None

    score = 0
    if total >= effective_min_reqs:
        score += 2
    if rps >= min_rps:
        score += 2
    if distinct_paths <= max_distinct_paths:
        score += 2
    if target_hits / max(1, len(paths)) >= 0.8:
        score += 2

    if score < 6:
        return None

    return {
        "target_path": target_path,
        "target_hits": target_hits,
        "distinct_paths": distinct_paths,
        "total_requests": total,
        "duration_s": round(duration_s, 2),
        "req_per_sec": round(rps, 3),
        "packets_total": packets_total,
        "packets_per_sec": round(pps, 3),
        "min_reqs": effective_min_reqs,
        "score": score,
    }


def calculate_risk(event: Dict[str, Any], rip: int) -> str:
    base = (event.get("risk") or "Low").capitalize()

    # SSH compromise is always critical.
    if normalize_attack(event) == "ssh_compromise":
        return "Critical"

    # Promote to Critical for the most dangerous patterns.
    if normalize_attack(event) == "web_shell_login":
        return "Critical"
    if base == "High" and rip >= 20 and not event.get("evidence"):
        return "Critical"

    if base not in {"Low", "Medium", "High", "Critical"}:
        base = "Low"

    return base


def classify_layer(event: Dict[str, Any], flood_info: Optional[Dict[str, Any]] = None) -> str:
    """Classify attack by layer.

    - L7: application layer (HTTP/login/web)
    - L3L4: volumetric/transport layer (TCP/UDP/ICMP), often with packet counters
    - UNK: not determinable
    """
    st = (event.get("scan_type") or "").lower()

    has_http = bool(event.get("http_path")) or ("http" in st)
    has_packets = event.get("packets") not in (None, "", 0, "0")

    # Confirmed HTTP flood => L7
    if flood_info:
        return "L7"

    # App layer patterns
    if has_http or ("web shell" in st) or ("login" in st) or ("ssh" in st):
        return "L7"

    # Transport/volumetric patterns
    if has_packets or ("udp" in st) or ("syn" in st) or ("icmp" in st):
        return "L3L4"

    # DDOS suspected raw: infer based on packet visibility
    if "ddos" in st and "suspected" in st:
        return "L3L4" if has_packets else "L7"

    return "UNK"


def load_events(jsonl_path: str) -> List[Dict[str, Any]]:
    events: List[Dict[str, Any]] = []
    try:
        with open(jsonl_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError:
                    # Can happen if the file is being appended while we read.
                    continue
    except FileNotFoundError:
        return []
    return events


def aggregate_by_ip(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    agg: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for e in events:
        ip = e.get("ip")
        if not ip:
            continue
        agg[ip].append(e)

    result: List[Dict[str, Any]] = []
    for ip, evs in agg.items():
        rip = len(evs)
        last_event = max(
            evs,
            key=lambda x: x.get("_time") or parse_time(x.get("end_time") or x.get("start_time")),
        )

        flood_info = detect_http_flood(evs)

        # Mark SSH compromise if ANY event indicates a successful brute force / compromise.
        has_ssh_compromise = any(normalize_attack(e) == "ssh_compromise" for e in evs)

        if flood_info:
            attack_type = "http_flood"
            risk = "Critical"
        elif has_ssh_compromise:
            attack_type = "ssh_compromise"
            risk = "Critical"
        else:
            attack_type = normalize_attack(last_event)
            risk = calculate_risk(last_event, rip)

        layer = "L7" if has_ssh_compromise and not flood_info else classify_layer(last_event, flood_info=flood_info)

        result.append(
            {
                "ip": ip,
                "hostname": last_event.get("hostname", "-") or "-",
                "attack_type": attack_type,
                "risk": risk,
                "layer": layer,
                "rip": rip,
                "events": evs,
                "ssh_compromised": has_ssh_compromise,
                "last_seen": last_event.get("end_time") or last_event.get("start_time") or "",
                "http_flood": flood_info,
                # Keep geo internally (used by map), but details page won't show.
                "lat": last_event.get("latitude"),
                "lon": last_event.get("longitude"),
                "country": last_event.get("country"),
                "city": last_event.get("city"),
            }
        )

    result.sort(key=lambda x: (x.get("rip", 0)), reverse=True)
    return result


def aggregate_http_ddos(
    attackers: List[Dict[str, Any]],
    *,
    min_ips: int = 3,
    min_total_reqs: int = 30,
) -> List[Dict[str, Any]]:
    """Correlate confirmed HTTP Floods by target_path (L7 DDoS-ish behavior).

    Returns rows with:
      - target_path
      - ip_count
      - total_reqs
      - max_rps
      - ips (sample)
    """
    by_path: Dict[str, Dict[str, Any]] = defaultdict(
        lambda: {"ips": set(), "total_reqs": 0, "max_rps": 0.0}
    )

    for a in attackers:
        flood = a.get("http_flood")
        if not flood:
            continue
        path = flood.get("target_path")
        if not path:
            continue

        rec = by_path[path]
        rec["ips"].add(a["ip"])
        rec["total_reqs"] += int(flood.get("total_requests") or a.get("rip") or 0)
        try:
            rec["max_rps"] = max(rec["max_rps"], float(flood.get("req_per_sec") or 0.0))
        except Exception:
            pass

    results: List[Dict[str, Any]] = []
    for path, rec in by_path.items():
        ips = sorted(list(rec["ips"]))
        ip_count = len(ips)
        if ip_count >= min_ips and int(rec["total_reqs"]) >= min_total_reqs:
            results.append(
                {
                    "target_path": path,
                    "ip_count": ip_count,
                    "total_reqs": int(rec["total_reqs"]),
                    "max_rps": round(float(rec["max_rps"]), 2),
                    "ips": ips[:20],
                }
            )

    results.sort(key=lambda x: (x["ip_count"], x["total_reqs"]), reverse=True)
    return results
