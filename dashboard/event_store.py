"""Delete events from the JSONL log, keeping a recovery copy."""
import json
import os
import threading
from datetime import datetime

_lock = threading.Lock()


def _keep(line, ips):
    try:
        return str(json.loads(line).get("ip")) not in ips
    except (ValueError, AttributeError):
        return True  # leave unreadable lines untouched


def delete(path, ips=None):
    """Remove the events of the given source IPs, or every event if ips is None.

    The file is rewritten in place: the collector appends to the same open file,
    so it must not be replaced. Returns (removed_count, backup_name).
    """
    with _lock, open(path, "r+b") as log:
        original = log.read()
        lines = original.splitlines(keepends=True)
        kept = [] if ips is None else [line for line in lines if _keep(line, ips)]
        removed = len(lines) - len(kept)
        if not removed:
            return 0, ""
        stamp = datetime.now().strftime("%Y%m%d-%H%M%S-%f")
        backup = f"{os.path.splitext(path)[0]}.deleted-{stamp}.jsonl"
        with open(backup, "xb") as copy:
            copy.write(original)
        owner = os.fstat(log.fileno())
        try:
            os.chown(backup, owner.st_uid, owner.st_gid)
        except (AttributeError, PermissionError):
            pass
        appended = log.read()  # events written while we were filtering
        log.seek(0)
        log.write(b"".join(kept) + appended)
        log.truncate()
    return removed, os.path.basename(backup)
