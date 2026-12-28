"""Reuse the local dashboard only when it serves this build."""
import os
from pathlib import Path
import re
import select
import signal
import sys
from http.client import HTTPConnection

ROOT = Path(__file__).resolve().parent.parent


def current_version(port):
    conn = HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        conn.request("GET", "/dashboard")
        response = conn.getresponse()
        match = re.search(rb'class="brand-version">v([0-9.]+)<', response.read(32768))
        return match[1].decode() if match else None
    finally:
        conn.close()


def stop_previous(port):
    # Only replace the same user's local NetSkyMonitor on this exact port.
    address = f"0100007F:{port:04X}"
    sockets = set()
    for line in Path("/proc/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[1] == address and fields[3] == '0A' and int(fields[7]) == os.geteuid():
            sockets.add('socket:[' + fields[9] + ']')
    for proc in Path('/proc').glob('[0-9]*'):
        try:
            if proc.stat().st_uid != os.geteuid():
                continue
            with os.fdopen(os.pidfd_open(int(proc.name)), 'rb', buffering=0) as handle:
                args = (proc/"cmdline").read_bytes().split(bytes([0]))
                if len(args) < 2 or not Path(os.fsdecode(args[0])).name.startswith('python'):
                    continue
                if not (proc/'cwd'/os.fsdecode(args[1])).samefile(ROOT/'dashboard/app.py'):
                    continue
                if not any(os.readlink(fd) in sockets for fd in (proc/'fd').iterdir()):
                    continue
                signal.pidfd_send_signal(handle.fileno(), signal.SIGTERM)
                if not select.select([handle], [], [], 3)[0]:
                    raise SystemExit('La dashboard precedente non si è arrestata in tempo.')
                return
        except (FileNotFoundError, ProcessLookupError, PermissionError):
            continue
    raise SystemExit('Porta occupata: impossibile verificare il proprietario della dashboard.')


def main():
    port = int(os.environ.get('NETSKY_DASH_PORT', '5001'))
    host = os.environ.get('NETSKY_DASH_HOST', '127.0.0.1')
    os.environ['NETSKY_DASH_HOST'] = host
    if host == '127.0.0.1':
        try:
            version = current_version(port)
        except ConnectionRefusedError:
            pass
        else:
            if not version:
                raise SystemExit('Porta occupata da una pagina non riconosciuta.')
            if version == (ROOT/'VERSION').read_text().strip():
                return
            stop_previous(port)
    os.chdir(ROOT)
    os.execl(sys.executable, sys.executable, 'dashboard/app.py')


if __name__ == '__main__':
    main()
