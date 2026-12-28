#!/usr/bin/env python3
"""Ingest multiple sources into a unified JSONL feed.

Currently supports:
  - Apache JSON access log produced by the recommended LogFormat (see README)

The ingester tails the source files, normalizes each record to a common event
schema and appends it to the unified feed.

This script is intentionally dependency-light and logrotate-friendly.
"""

from __future__ import annotations

import sys
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

# Ensure imports work whether this script is invoked from the project root
# (recommended) or via an absolute path (common with systemd).
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from core.unified_model import (
    parse_apache_ts,
    redacted_query,
    safe_int,
    safe_float,
    signature_hash,
    stable_event_id,
    to_jsonl,
)


# --------------------
# Env/config
# --------------------

UNIFIED_FEED = os.getenv("NETSKYMONITOR_UNIFIED_FEED") or os.getenv("NETSKYMONITOR_EVENTS_FEED") or "/var/lib/netskymonitor/feeds/events_unified.jsonl"
APACHE_LOG = os.getenv("NETSKYMONITOR_APACHE_SECURITY_LOG") or "/var/log/apache2/access_security.jsonl"
STATE_DIR = os.getenv("NETSKYMONITOR_INGEST_STATE_DIR") or "/var/lib/netskymonitor/state"
RULES_PATH = os.getenv("NETSKYMONITOR_APACHE_CLASSIFIER_RULES") or os.getenv("NETSKYMONITOR_CLASSIFIER_RULES") or str(Path(__file__).resolve().parents[1] / "include" / "classifier_rules.apache.json")
POLL_S = float(os.getenv("NETSKYMONITOR_INGEST_POLL_SECONDS") or "0.5")
DEDUP_SIZE = int(os.getenv("NETSKYMONITOR_INGEST_DEDUP_SIZE") or "10000")
KEEP_BENIGN = (os.getenv("NETSKYMONITOR_INGEST_KEEP_BENIGN") or "0").strip() in {"1", "true", "TRUE", "yes", "YES"}


def _ensure_parent(path: str) -> None:
    Path(path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)


# --------------------
# Dedup (LRU, in-memory)
# --------------------


class LruSet:
    def __init__(self, max_size: int):
        self.max_size = max(1, int(max_size))
        self._order: list[str] = []
        self._set: set[str] = set()

    def add(self, k: str) -> None:
        if not k:
            return
        if k in self._set:
            return
        self._set.add(k)
        self._order.append(k)
        if len(self._order) > self.max_size:
            old = self._order.pop(0)
            self._set.discard(old)

    def __contains__(self, k: str) -> bool:
        return k in self._set


# --------------------
# State (offset + inode)
# --------------------


@dataclass
class TailState:
    inode: Optional[int] = None
    position: int = 0


def state_path_for(source_id: str) -> str:
    return str(Path(STATE_DIR) / f"ingest_{source_id}.json")


def load_state(source_id: str) -> TailState:
    p = Path(state_path_for(source_id))
    if not p.exists():
        return TailState()
    try:
        obj = json.loads(p.read_text(encoding="utf-8"))
        return TailState(inode=obj.get("inode"), position=int(obj.get("position") or 0))
    except Exception:
        return TailState()


def save_state(source_id: str, st: TailState) -> None:
    Path(STATE_DIR).mkdir(parents=True, exist_ok=True)
    p = Path(state_path_for(source_id))
    p.write_text(json.dumps({"inode": st.inode, "position": st.position}), encoding="utf-8")


# --------------------
# Classifier
# --------------------


def load_rules() -> Dict[str, Any]:
    try:
        return json.loads(Path(RULES_PATH).read_text(encoding="utf-8"))
    except Exception as e:
        raise SystemExit(f"Failed to load classifier rules from {RULES_PATH}: {e}")


def _re_match(pattern: Optional[str], text: str) -> bool:
    if not pattern:
        return False
    try:
        import re

        return re.search(pattern, text or "") is not None
    except Exception:
        return False


def classify_apache(evt: Dict[str, Any], rules_doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Apply ordered rules; return dict with attack/category/risk/labels or None."""
    method = (evt.get("method") or "").upper()
    path = evt.get("uri") or ""
    query = evt.get("query") or ""
    ua = evt.get("ua") or ""
    status = safe_int(evt.get("status"), 0)
    pq = f"{path}?{query}" if query else path

    for rule in rules_doc.get("rules") or []:
        when = rule.get("when") or {}
        if when.get("method_in") and method not in set([m.upper() for m in when.get("method_in")]):
            continue
        if when.get("status_in") and status not in set([int(s) for s in when.get("status_in")]):
            continue
        if when.get("path_regex") and not _re_match(when.get("path_regex"), path):
            continue
        if when.get("ua_regex") and not _re_match(when.get("ua_regex"), ua):
            continue
        if when.get("query_regex") and not _re_match(when.get("query_regex"), query):
            continue
        if when.get("path_or_query_regex") and not _re_match(when.get("path_or_query_regex"), pq):
            continue
        return rule.get("set")
    return None


# --------------------
# Normalizer
# --------------------


def normalize_apache_line(obj: Dict[str, Any], rules_doc: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Convert one Apache JSON record to a normalized event."""
    ts = parse_apache_ts(str(obj.get("ts") or ""))
    if ts is None:
        return None

    src_ip = str(obj.get("src_ip") or "").strip()
    if not src_ip:
        return None

    classification = classify_apache(obj, rules_doc)
    if not classification:
        if (rules_doc.get("drop_benign") is True) and (not KEEP_BENIGN):
            return None
        classification = {
            "attack": "benign_http",
            "category": "other",
            "risk": "LOW",
            "labels": ["benign"],
        }

    method = (obj.get("method") or "").upper() or None
    uri = str(obj.get("uri") or "").strip()
    query = str(obj.get("query") or "").strip()
    status = safe_int(obj.get("status"), 0)

    # safe fields
    query_red = redacted_query(query)
    sig_src = f"{classification.get('attack','')}|{method}|{uri}|{status}|{classification.get('risk','')}"
    sig = signature_hash(sig_src)

    ev = {
        "id": stable_event_id("apache", ts, src_ip, method, uri, status, classification.get("attack")),
        "ts_start": ts,
        "ts_end": None,
        "attack": classification.get("attack"),
        "category": classification.get("category"),
        "risk": classification.get("risk"),
        "confidence": 0.6,
        "source": "apache_access",
        "src": {
            "ip": src_ip,
            "hostname": "",
            "country": "",
            "city": "",
            "geo": {"lat": 0.0, "lon": 0.0},
        },
        "dst": {
            "hostname": str(obj.get("host") or "").strip(),
            "ip": None,
            "port": None,
            "service": "http",
        },
        "dims": {
            "signature": str(obj.get("proto") or "").strip() or "HTTP",
            "http_method": method,
            "http_path": uri,
            "http_query": query_red,
            "status_code": status,
            "ua": str(obj.get("ua") or "").strip(),
            "referer": str(obj.get("referer") or "").strip(),
        },
        "metrics": {
            "requests": 1,
            "bytes": safe_int(obj.get("bytes"), 0),
            "req_time_us": safe_int(obj.get("req_time_us"), 0),
        },
        "ioc": {
            "signature": sig,
        },
        "raw": {
            "original": obj,
        },
        "ingested_at": time.time(),
        "labels": list(classification.get("labels") or []),
    }
    return ev


# --------------------
# Tail
# --------------------


def _stat_file(path: str) -> Optional[Tuple[int, int]]:
    try:
        st = os.stat(path)
        return (st.st_ino, st.st_size)
    except FileNotFoundError:
        return None
    except Exception:
        return None


def tail_apache_forever() -> None:
    rules_doc = load_rules()
    dedup = LruSet(DEDUP_SIZE)
    st = load_state("apache")

    _ensure_parent(UNIFIED_FEED)
    Path(STATE_DIR).mkdir(parents=True, exist_ok=True)

    while True:
        stat = _stat_file(APACHE_LOG)
        if not stat:
            time.sleep(POLL_S)
            continue

        inode, size = stat
        rotated = (st.inode is not None and inode != st.inode) or (st.position > size)
        if rotated:
            st = TailState(inode=inode, position=0)

        # Open per loop: handles logrotate rename/create cleanly
        try:
            with open(APACHE_LOG, "r", encoding="utf-8", errors="replace") as f:
                f.seek(st.position)
                wrote_any = False
                while True:
                    line = f.readline()
                    if not line:
                        break
                    st.position = f.tell()
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                    except Exception:
                        continue
                    ev = normalize_apache_line(obj, rules_doc)
                    if not ev:
                        continue
                    if ev["id"] in dedup:
                        continue
                    dedup.add(ev["id"])
                    with open(UNIFIED_FEED, "a", encoding="utf-8") as out:
                        out.write(to_jsonl(ev) + "\n")
                    wrote_any = True

                st.inode = inode
                save_state("apache", st)
                if not wrote_any:
                    time.sleep(POLL_S)
        except Exception:
            time.sleep(POLL_S)


def main() -> None:
    print("NetSkyMonitor Unified Ingest")
    print(f"  Apache source : {APACHE_LOG}")
    print(f"  Unified feed  : {UNIFIED_FEED}")
    print(f"  State dir     : {STATE_DIR}")
    print(f"  Rules         : {RULES_PATH}")
    tail_apache_forever()


if __name__ == "__main__":
    main()
