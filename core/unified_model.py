#!/usr/bin/env python3
"""Unified event model + helpers.

This module defines a lightweight *normalized* event schema used to unify
multiple sources (collector detections, Apache access logs, etc.) into a single
JSONL feed.

The dashboard can read both legacy events and these normalized events.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple


def _sha1(s: str) -> str:
    return hashlib.sha1(s.encode("utf-8", errors="replace")).hexdigest()


def parse_apache_ts(ts: str) -> Optional[float]:
    """Parse Apache JSON timestamp: YYYY-MM-DDTHH:MM:SS+0100 -> epoch seconds."""
    if not ts:
        return None
    try:
        dt = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S%z")
        return dt.timestamp()
    except Exception:
        return None


def safe_float(x: Any, default: float = 0.0) -> float:
    try:
        return float(x)
    except Exception:
        return default


def safe_int(x: Any, default: int = 0) -> int:
    try:
        return int(x)
    except Exception:
        return default


def stable_event_id(*parts: Any) -> str:
    joined = "|".join([str(p) for p in parts if p is not None])
    return "evt_" + _sha1(joined)[:20]


def redacted_query(q: str, limit: int = 160) -> str:
    """Return a redacted/truncated query string for safe storage."""
    if not q:
        return ""
    s = q
    # Redact long tokens / base64-ish blobs
    s = re.sub(r"[A-Za-z0-9+/=_-]{32,}", "<redacted>", s)
    # Redact long numbers
    s = re.sub(r"\d{8,}", "<redacted>", s)
    if len(s) > limit:
        s = s[:limit] + "…"
    return s


def signature_hash(s: str) -> str:
    """Hash a string into a stable signature identifier."""
    if not s:
        return ""
    return "sig_" + _sha1(s)[:16]


def to_jsonl(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
