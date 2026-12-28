import csv
import heapq
from locations import location, destination_ip, describe_target
import hashlib
import json
import ipaddress
import io
import math
import os
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from urllib.parse import urlencode
from flask import Flask, Response, jsonify, redirect, render_template, request, session, url_for

from data_loader import normalize_attack, aggregate_by_ip, aggregate_http_ddos, load_events, parse_time

# --- Config ---
DEFAULT_JSONL_PATH = os.path.join(os.path.dirname(__file__), "..", "netskymonitor_events.jsonl")

# Dashboard/UI version (read from ../VERSION if present)
def _read_version() -> str:
    try:
        here = os.path.dirname(__file__)
        vpath = os.path.join(here, '..', 'VERSION')
        with open(vpath, 'r', encoding='utf-8') as f:
            v = f.read().strip()
            return v or 'dev'
    except Exception:
        return 'dev'

DASHBOARD_VERSION = _read_version()
JSONL_PATH = os.environ.get("NETSKY_JSONL", DEFAULT_JSONL_PATH)

ATTACK_LABELS = {
    "nmap_scan": "Scansione porte",
    "ssh_spray": "SSH distribuito",
    "sensitive_file_probe": "File sensibili",
    "backup_file_probe": "Backup web",
    "lateral_sweep": "Possibile movimento laterale",
    "outbound_anomaly": "Traffico in uscita anomalo",
    "ddos": "DDoS",
    "http_flood": "HTTP Flood",
    "web_attack": "Web Attacks",
    "web_shell_login": "Web Shell / Login",
    "ssh_bruteforce": "SSH Brute Force",
    "ssh_compromise": "SSH Compromised",
    "unknown": "Sconosciuto",
}

# Shared, fixed palette for every rendering of a detection family.
ATTACK_COLORS = dict(zip(ATTACK_LABELS, [
    "#54d9ff", "#c79cff", "#ffd16c", "#e4a86d", "#8ba6ff", "#5ee4ae",
    "#ff6582", "#fc985b", "#f08bc9", "#d27afd", "#a9e465", "#ff719f", "#a8bbce"
]))

RISK_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def risk_ok(risk: Optional[str], min_risk: Optional[str]) -> bool:
    r = (risk or "low").lower()
    m = (min_risk or "low").lower()
    return RISK_RANK.get(r, 1) >= RISK_RANK.get(m, 1)


def parse_ts(ts: Optional[str]) -> datetime:
    if not ts:
        return datetime.min.replace(tzinfo=timezone.utc)
    try:
        parsed = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.min.replace(tzinfo=timezone.utc)


app = Flask(__name__)
def _compute_server_status() -> str:
    """Return 'ALERT' if recent Critical/High activity is present, else 'NORMAL'."""
    try:
        attackers = get_attackers_cached()
        now = datetime.now(timezone.utc)
        for a in attackers:
            risk = (a.get("risk") or "").strip().lower()
            last_seen = parse_ts(a.get("last_seen"))
            if (now - last_seen).total_seconds() > 300:  # 5 minutes
                continue
            if risk in ("critical", "high"):
                return "ALERT"
    except Exception:
        return "UNKNOWN"
    return "NORMAL"


import server_location
import event_store
import alerts
import firewall
import mitigation


def _local_request(action):
    """Changes are accepted only from this machine's own pages (no cross-site posts)."""
    host = request.host.rsplit(":", 1)[0].strip("[]")
    return (request.remote_addr in ("127.0.0.1", "::1") and host in ("127.0.0.1", "localhost", "::1")
            and request.headers.get("X-NSM-Action") == action)


def _detections():
    return [(a["ip"], (e.get("risk") or a["risk"]).lower(), e["_time"].timestamp())
            for a in get_attackers_cached() for e in a["events"]]


@app.before_request
def _start_automatic_mode():
    if not app.testing:
        mitigation.start(firewall, _detections)


@app.route("/api/mitigation", methods=["GET", "POST"])
def api_mitigation():
    if request.method == "GET":
        ip = request.args.get("ip", "")
        active = firewall.blocked()
        return jsonify(can_apply=firewall.can_apply(), protected=firewall.protected(ip),
                       blocked=ip in active, seconds=active.get(ip), **firewall.settings())
    if not _local_request("mitigation"):
        return jsonify(error="Richiesta non consentita"), 403
    if not firewall.can_apply():
        return jsonify(error="Avvia la dashboard con sudo per modificare il firewall"), 409
    body = request.get_json(silent=True) or {}
    action, ip, minutes = body.get("action"), str(body.get("ip", "")), body.get("minutes", 60)
    if action in ("block", "auto") and minutes not in mitigation.DURATIONS:
        return jsonify(error="Durata non valida"), 400
    try:
        if action == "block":
            firewall.block(ip, minutes * 60)
        elif action == "unblock":
            firewall.unblock(ip)
        elif action == "auto":
            firewall.save_settings(body.get("auto") is True, minutes)
        else:
            return jsonify(error="Azione non valida"), 400
    except (ValueError, OSError) as error:
        return jsonify(error=str(error)), 400
    return jsonify(ok=True)


def _source_info(attacker, event):
    """Everything known about one detection and its source address."""
    ip = attacker["ip"]
    source = location(event)
    try:
        local = not ipaddress.ip_address(ip).is_global
    except ValueError:
        local = False
    kind = event.get("_kind") or normalize_attack(event)
    times = [e["_time"] for e in attacker["events"]]
    place = source["label"] if source else ("Rete locale" if local else "Posizione sconosciuta")
    return dict(
        ip=ip, local=local, place=place, attack=kind, attack_label=ATTACK_LABELS.get(kind, kind),
        risk=(event.get("risk") or attacker["risk"]).capitalize(),
        hostname=event.get("hostname") or "", provider=alerts.provider(ip),
        lat=source and source["lat"], lon=source and source["lon"], radius=source and source.get("radius"),
        explanation=mitigation.EXPLANATIONS.get(kind, "Rilevamento non classificato."),
        check=GUIDANCE.get(kind, ("", ""))[1],
        destination=describe_target(event), evidence=event.get("evidence") or "",
        packets=event.get("packets") or 0, ports=event.get("ports_unique") or 0,
        http_path=event.get("http_path") or "", ssh_user=event.get("ssh_user") or "",
        ssh_failures=event.get("ssh_failures") or 0, count=attacker.get("rip", len(times)),
        first_seen=min(times).isoformat(), last_seen=event["_time"].isoformat())


@app.route("/api/alerts")
def api_alerts():
    """Detections newer than ?after=<epoch>; without it, only the current position."""
    attackers = get_attackers_cached()
    newest = max((e["_time"] for a in attackers for e in a["events"]), default=None)
    latest = newest.timestamp() if newest else 0.0
    try:
        after = float(request.args["after"])
    except (KeyError, ValueError):
        return jsonify(latest=latest, events=[])
    fresh = {}
    for attacker in attackers:
        for event in attacker["events"]:
            if event["_time"].timestamp() > after:
                key = (attacker["ip"], event["_kind"])
                if key not in fresh or event["_time"] > fresh[key][1]["_time"]:
                    fresh[key] = (attacker, event)
    newest_first = sorted(fresh.values(), key=lambda pair: pair[1]["_time"], reverse=True)[:10]
    return jsonify(latest=latest, events=[_source_info(a, e) for a, e in newest_first])


@app.route("/api/ip/<ip>/info")
def api_ip_info(ip):
    for attacker in get_attackers_cached():
        if attacker["ip"] == ip:
            return jsonify(_source_info(attacker, max(attacker["events"], key=lambda e: e["_time"])))
    return jsonify(error="IP non presente nel registro"), 404


@app.route("/api/events/delete", methods=["POST"])
def api_delete_events():
    """Delete events. Local browser only; the custom header blocks cross-site posts."""
    host = request.host.rsplit(":", 1)[0].strip("[]")
    if (request.remote_addr not in ("127.0.0.1", "::1") or host not in ("127.0.0.1", "localhost", "::1")
            or request.headers.get("X-NSM-Action") != "delete-events"):
        return jsonify(error="Richiesta non consentita"), 403
    body = request.get_json(silent=True) or {}
    ips = body.get("ips")
    if body.get("all") is True:
        ips = None
    elif isinstance(ips, list) and ips:
        ips = {str(ip) for ip in ips}
    else:
        return jsonify(error="Nessuna sorgente selezionata"), 400
    try:
        removed, backup = event_store.delete(JSONL_PATH, ips)
    except OSError as error:
        return jsonify(error=f"Registro non modificabile: {error.strerror}"), 500
    _CACHE.update(mtime=None, attackers=None, hash=None, hash_mtime=None)
    return jsonify(removed=removed, backup=backup)


@app.context_processor
def inject_globals():
    """Globals available in all templates."""
    try:
        server_name = os.uname().nodename
    except Exception:
        server_name = "server"
    return {
        "nsm_version": DASHBOARD_VERSION,
        "server_name": server_name,
        "server_status": _compute_server_status(),
        "server_site": server_location.get(),
    }

# Session cookie for "show splash once" behavior
app.secret_key = os.environ.get("NETSKY_SECRET_KEY", "netskymonitor-dashboard-secret")


@app.context_processor
def inject_attack_meta():
    def _qs_with(**updates):
        # Preserve multi-value args (e.g. attack=... repeated)
        args = request.args.to_dict(flat=False)
        for k, v in updates.items():
            if v is None:
                args.pop(k, None)
                continue
            if isinstance(v, list):
                args[k] = v
            else:
                args[k] = [str(v)]
        return urlencode(args, doseq=True)

    def sort_qs(field: str):
        cur_sort = _get_sort()
        cur_dir = _get_dir()
        if field == cur_sort:
            new_dir = "asc" if cur_dir == "desc" else "desc"
        else:
            new_dir = "desc"
        return _qs_with(sort=field, dir=new_dir, page=1)

    return {
        "attack_labels": ATTACK_LABELS,
        "attack_colors": ATTACK_COLORS,
        "describe_target": describe_target,
        "qs_with": _qs_with,
        "sort_qs": sort_qs,
    }


# --- Cache (mtime-based) ---
_CACHE: Dict[str, Any] = {"mtime": None, "attackers": None, "hash": None, "hash_mtime": None}


def _safe_mtime(path: str) -> Optional[float]:
    try:
        return os.path.getmtime(path)
    except OSError:
        return None


def _safe_size(path: str) -> int:
    try:
        return int(os.path.getsize(path))
    except OSError:
        return 0


def get_attackers_cached() -> List[Dict[str, Any]]:
    mtime = _safe_mtime(JSONL_PATH)
    if _CACHE["mtime"] != mtime or _CACHE["attackers"] is None:
        events = load_events(JSONL_PATH)
        for event in events:
            event["_time"] = parse_time(event.get("end_time") or event.get("start_time"))
            event["_kind"] = normalize_attack(event)
        _CACHE["attackers"] = aggregate_by_ip(events)
        _CACHE["mtime"] = mtime
    return _CACHE["attackers"]


def sha256_file_cached() -> str:
    mtime = _safe_mtime(JSONL_PATH)
    if mtime is None:
        return "missing"
    if _CACHE.get("hash") is None or _CACHE.get("hash_mtime") != mtime:
        h = hashlib.sha256()
        with open(JSONL_PATH, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        _CACHE["hash"] = h.hexdigest()
        _CACHE["hash_mtime"] = mtime
    return _CACHE["hash"]


def apply_filters(attackers: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    selected_attacks = request.args.getlist("attack")
    selected_layers = request.args.getlist("layer")
    selected_countries = request.args.getlist("country")
    only_rip5 = request.args.get("rip5") == "1"

    filtered = list(attackers)
    if selected_attacks:
        filtered = [a for a in filtered if a.get("attack_type") in selected_attacks]
    if selected_layers:
        sel = {s.upper() for s in selected_layers}
        filtered = [a for a in filtered if (a.get("layer") or "UNK").upper() in sel]
    if selected_countries:
        selc = {s.strip().lower() for s in selected_countries if s.strip()}
        filtered = [a for a in filtered if (a.get("country") or "").strip().lower() in selc]
    if only_rip5:
        filtered = [a for a in filtered if int(a.get("rip", 0)) > 5]

    return filtered

def _get_limit() -> int:
    # User preference stored in session; can be overridden by query param.
    q = request.args.get("limit")
    if q and q.isdigit() and int(q) in (10, 20, 50):
        session["per_page"] = int(q)
    return int(session.get("per_page") or 10)

def _get_page() -> int:
    p = request.args.get("page", "1")
    try:
        p = int(p)
    except Exception:
        p = 1
    return max(1, p)

def _get_sort() -> str:
    s = (request.args.get("sort") or "rip").strip()
    allowed = {"rip","ip","hostname","attack_type","layer","risk","last_seen"}
    return s if s in allowed else "rip"

def _get_dir() -> str:
    d = (request.args.get("dir") or "desc").lower()
    return "asc" if d == "asc" else "desc"

def _sort_key(a: Dict[str, Any], sort: str):
    if sort == "rip":
        return int(a.get("rip") or 0)
    if sort == "ip":
        return a.get("ip") or ""
    if sort == "hostname":
        return a.get("hostname") or ""
    if sort == "attack_type":
        return a.get("attack_type") or ""
    if sort == "layer":
        return a.get("layer") or ""
    if sort == "risk":
        return RISK_RANK.get((a.get("risk") or "low").lower(), 1)
    if sort == "last_seen":
        return parse_ts(a.get("last_seen"))
    return int(a.get("rip") or 0)

def _paginate(items: List[Dict[str, Any]], page: int, limit: int):
    total = len(items)
    total_pages = max(1, int(math.ceil(total / float(limit)))) if limit else 1
    if page > total_pages:
        page = total_pages
    start = (page - 1) * limit
    end = start + limit
    return items[start:end], page, total_pages, total




@app.route("/")
def splash():
    """Splash screen shown once per browser session."""
    if session.get("seen_splash") and "intro" not in request.args:
        return redirect(url_for("dashboard"))

    session["seen_splash"] = True

    attackers = get_attackers_cached()
    total_events = sum(int(a.get("rip", 0)) for a in attackers)
    unique_ips = len(attackers)
    file_size = _safe_size(JSONL_PATH)
    file_hash = sha256_file_cached()

    return render_template(
        "splash.html",
        seconds=4,
        total_events=total_events,
        unique_ips=unique_ips,
        file_size=file_size,
        file_hash=file_hash,
    )


# Suggested checks are advisory. Mitigation still requires explicit confirmation.
GUIDANCE = {
    "ssh_compromise": ("Verifica l’accesso SSH", "Confronta l’accesso riuscito con l’utente e l’orario previsti. Se è estraneo, revoca la sessione e sostituisci le credenziali da un dispositivo affidabile."),
    "ssh_spray": ("Controlla l’account SSH", "Confronta gli IP campione con le reti autorizzate. Cerca accessi riusciti sullo stesso account e verifica che sia attiva l’autenticazione a più fattori."),
    "ssh_bruteforce": ("Verifica i tentativi SSH", "Confronta i fallimenti con i successivi accessi riusciti. Verifica le chiavi autorizzate e limita l’accesso alle reti di amministrazione."),
    "sensitive_file_probe": ("Verifica i file sensibili", "Controlla codice HTTP, dimensione e contenuto della risposta nei log del server. Se sono stati esposti segreti, revocali e sposta i file fuori dalla directory pubblica."),
    "backup_file_probe": ("Verifica le copie di backup", "Verifica se il server ha restituito un archivio o una pagina generica. Sposta le copie fuori dalla directory pubblica e controlla gli accessi precedenti."),
    "lateral_sweep": ("Verifica le connessioni interne", "Identifica il dispositivo e confronta gli host con le attività di amministrazione pianificate. Se il traffico è inatteso, esamina gli accessi sui sistemi raggiunti."),
    "outbound_anomaly": ("Verifica il volume trasferito", "Confronta l’orario con i backup pianificati. Identifica processo, destinazione e quantità di dati trasferiti prima di limitare il traffico."),
    "http_flood": ("Controlla il percorso HTTP", "Confronta richieste al secondo, latenza ed errori con il traffico atteso. Valuta un limite temporaneo sul percorso interessato e misura l’effetto sugli utenti."),
    "ddos": ("Verifica la saturazione", "Confronta banda, perdita di pacchetti e disponibilità del servizio. Se il collegamento è saturo, coinvolgi il fornitore di rete per il filtraggio a monte."),
    "nmap_scan": ("Controlla le porte esposte", "Confronta le porte interessate con i servizi previsti e le scansioni autorizzate. Restringi l’accesso alle porte di amministrazione alle sole reti autorizzate."),
    "web_attack": ("Esamina le richieste web", "Correla il percorso richiesto con i log applicativi e gli errori. Verifica aggiornamenti e permessi del componente interessato."),
    "web_shell_login": ("Controlla l’integrità del sito", "Conserva i log e confronta i file modificati con una copia affidabile. Verifica le sessioni amministrative e gli eventuali processi inattesi."),
}
DEFAULT_GUIDANCE = ("Esamina gli eventi", "Verifica orari, sorgenti e servizi coinvolti nei log prima di intervenire.")


def overview(items):
    now = datetime.now(timezone.utc)
    def priority(item):
        return (RISK_RANK.get(item["risk"].lower(), 0), parse_ts(item.get("last_seen")))
    recent = [item for item in items if 0 <= (now - parse_ts(item.get("last_seen"))).total_seconds() <= 300]
    ranked = sorted(recent or items, key=priority, reverse=True)
    actions = []
    seen = set()
    for item in ranked:
        kind = item["attack_type"]
        if kind in seen:
            continue
        seen.add(kind)
        title, step = GUIDANCE.get(kind, DEFAULT_GUIDANCE)
        actions.append(dict(title=title, step=step, ip=item["ip"], risk=item["risk"],
                            url=url_for("ip_detail", ip=item["ip"])))
        if len(actions) == 3:
            break
    return dict(total=len(items), events=sum(a.get("rip", 0) for a in items),
                recent=len(recent), urgent=sum(priority(a)[0] >= 3 for a in recent),
                actions=actions)


@app.route("/dashboard")
def dashboard():
    attackers_all = apply_filters(get_attackers_cached())

    # Highlight "new/unseen" based on last dashboard visit in this session
    prev_seen_until = session.get("seen_until")  # ISO string
    prev_seen_dt = parse_ts(prev_seen_until) if prev_seen_until else datetime.min.replace(tzinfo=timezone.utc)

    attackers_all = [
        dict(a, _is_new=parse_ts(a.get("last_seen")) > prev_seen_dt)
        for a in attackers_all
    ]

    # Update seen marker to the newest event we have (so next refresh highlights only newer ones)
    try:
        newest = max((parse_ts(a.get("last_seen")) for a in attackers_all), default=prev_seen_dt)
        session["seen_until"] = newest.isoformat().replace("+00:00", "Z")
    except Exception:
        pass

    sort = _get_sort()
    direction = _get_dir()
    attackers_all.sort(key=lambda a: _sort_key(a, sort), reverse=(direction == "desc"))

    limit = _get_limit()
    page = _get_page()
    attackers, page, total_pages, total = _paginate(attackers_all, page, limit)

    return render_template(
        "index.html",
        summary=overview(attackers_all),
        attackers=attackers,
        selected_attacks=request.args.getlist("attack"),
        selected_layers=request.args.getlist("layer"),
        only_rip5=(request.args.get("rip5") == "1"),
        page=page,
        total_pages=total_pages,
        limit=limit,
        sort=sort,
        direction=direction,
        total_count=total,
    )


@app.route("/http-ddos")
def http_ddos():
    """Correlazione per target_path (più IP sullo stesso path)"""
    attackers = apply_filters(get_attackers_cached())
    ddos_rows = aggregate_http_ddos(attackers, min_ips=3, min_total_reqs=30)
    return render_template("http_ddos.html", ddos=ddos_rows)


@app.route("/http-ddos/target")
def http_ddos_target():
    """Dettaglio per singolo target HTTP (path)"""
    attackers = apply_filters(get_attackers_cached())
    target_path = request.args.get("path", "")

    rows: List[Dict[str, Any]] = []
    if target_path:
        for a in attackers:
            flood = a.get("http_flood")
            if not flood:
                continue
            if flood.get("target_path") != target_path:
                continue

            total_requests = flood.get("total_requests") or flood.get("total_reqs") or a.get("rip", 0)

            rows.append(
                {
                    "ip": a["ip"],
                    "hostname": a.get("hostname", "-"),
                    "risk": a.get("risk", "Low"),
                    "rip": a.get("rip", 0),
                    "rps": flood.get("req_per_sec"),
                    "score": flood.get("score"),
                    "total_requests": total_requests,
                    "detail_url": url_for("ip_detail", ip=a["ip"]),
                }
            )

    rows.sort(key=lambda r: (float(r.get("rps") or 0.0), int(r.get("rip") or 0)), reverse=True)

    tot_ips = len(rows)
    tot_req = 0
    max_rps = 0.0
    ips = []

    for r in rows:
        ips.append(r["ip"])
        try:
            tot_req += int(r.get("total_requests") or 0)
        except Exception:
            pass
        try:
            max_rps = max(max_rps, float(r.get("rps") or 0.0))
        except Exception:
            pass

    # Link per aprire la mappa filtrata sugli IP che colpiscono questo target.
    # Usiamo parametri ripetuti ip=... (doseq=True) e li passiamo pari pari a /api/markers tramite map.html.
    map_url = "/map"
    if ips:
        map_url = "/map?" + urlencode({"ip": ips}, doseq=True)

    return render_template(
        "http_ddos_target.html",
        target_path=target_path,
        rows=rows,
        tot_ips=tot_ips,
        tot_req=tot_req,
        max_rps=round(max_rps, 3),
        map_url=map_url,
    )


@app.route("/api/attackers")
def api_attackers():
    attackers_all = apply_filters(get_attackers_cached())

    prev_seen_until = session.get("seen_until")
    prev_seen_dt = parse_ts(prev_seen_until) if prev_seen_until else datetime.min.replace(tzinfo=timezone.utc)

    sort = _get_sort()
    direction = _get_dir()
    attackers_all.sort(key=lambda a: _sort_key(a, sort), reverse=(direction == "desc"))

    limit = _get_limit()
    page = _get_page()
    attackers, page, total_pages, total = _paginate(attackers_all, page, limit)

    # Update seen marker (same logic as /dashboard)
    try:
        newest = max((parse_ts(a.get("last_seen")) for a in attackers_all), default=prev_seen_dt)
        session["seen_until"] = newest.isoformat().replace("+00:00", "Z")
    except Exception:
        pass

    payload = []
    for a in attackers:
        flood = a.get("http_flood") or None
        payload.append(
            {
                "ip": a["ip"],
                "hostname": a.get("hostname", "-"),
                "attack_type": a.get("attack_type", "unknown"),
                "layer": a.get("layer", "UNK"),
                "risk": a.get("risk", "Low"),
                "rip": a.get("rip", 0),
                "last_seen": a.get("last_seen", ""),
                "is_new": (parse_ts(a.get("last_seen")) > prev_seen_dt),
                "http_flood": {
                    "target_path": flood.get("target_path"),
                    "req_per_sec": flood.get("req_per_sec"),
                    "score": flood.get("score"),
                }
                if flood
                else None,
                "detail_url": url_for("ip_detail", ip=a["ip"]),
            }
        )

    return jsonify(
        {
            "items": payload,
            "summary": overview(attackers_all),
            "origins": preview_origins(attackers_all),
            "activity": recent_activity(attackers_all),
            "server_status": _compute_server_status(),
            "page": page,
            "total_pages": total_pages,
            "total": total,
            "limit": limit,
            "sort": sort,
            "dir": direction,
        }
    )


@app.route("/ip/<ip>")
def ip_detail(ip: str):
    attackers = get_attackers_cached()
    attacker = next(a for a in attackers if a["ip"] == ip)

    attacker["events"] = sorted(
        attacker["events"],
        key=lambda e: parse_ts(e.get("end_time") or e.get("start_time")),
        reverse=True,
    )

    return render_template("ip_detail.html", attacker=attacker, guidance=GUIDANCE.get(attacker["attack_type"], DEFAULT_GUIDANCE))


@app.route("/ip/<ip>/export.csv")
def export_ip_csv(ip: str):
    attackers = get_attackers_cached()
    attacker = next(a for a in attackers if a["ip"] == ip)

    min_risk = request.args.get("min_risk", "low")

    events = sorted(
        attacker["events"],
        key=lambda e: parse_ts(e.get("end_time") or e.get("start_time")),
        reverse=True,
    )

    output = io.StringIO()
    writer = csv.writer(output)

    # Audit line
    file_hash = sha256_file_cached()
    audit_ts = datetime.now(timezone.utc).isoformat()
    writer.writerow([f"# audit_jsonl_sha256={file_hash} audit_time_utc={audit_ts} source={JSONL_PATH}"])

    writer.writerow([
        "datetime_gmt",
        "ip",
        "hostname",
        "attack_type",
        "scan_type",
        "risk",
        "packets",
        "ports_unique",
    ])

    for e in events:
        if not risk_ok(e.get("risk"), min_risk):
            continue
        writer.writerow(
            [
                e.get("end_time") or e.get("start_time") or "",
                ip,
                attacker.get("hostname", "-"),
                attacker.get("attack_type", "unknown"),
                e.get("scan_type", ""),
                e.get("risk", ""),
                e.get("packets", ""),
                e.get("ports_unique", ""),
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="events_{ip}.csv"'},
    )


@app.route("/export.csv")
def export_multi_csv():
    """Export eventi per una lista di IP (parametri ripetuti ip=...).

    Usato dalla dashboard: Export selezionati (Eventi)
    Esempio: /export.csv?ip=1.2.3.4&ip=5.6.7.8&min_risk=high
    """
    ips = [x.strip() for x in request.args.getlist("ip") if (x or "").strip()]
    if not ips:
        return Response("Missing ip parameter (repeat ip=...)", status=400, mimetype="text/plain")

    # Validate IPs early
    valid_ips: List[str] = []
    for s in ips:
        try:
            ipaddress.ip_address(s)
            valid_ips.append(s)
        except Exception:
            continue

    if not valid_ips:
        return Response("No valid IPs provided", status=400, mimetype="text/plain")

    min_risk = request.args.get("min_risk", "low")
    attackers = {a["ip"]: a for a in get_attackers_cached()}

    output = io.StringIO()
    writer = csv.writer(output)

    file_hash = sha256_file_cached()
    audit_ts = datetime.now(timezone.utc).isoformat()
    writer.writerow([f"# audit_jsonl_sha256={file_hash} audit_time_utc={audit_ts} source={JSONL_PATH}"])

    writer.writerow(
        [
            "datetime_gmt",
            "ip",
            "hostname",
            "country",
            "city",
            "scan_type",
            "risk",
            "packets",
            "ports_unique",
            "http_path",
        ]
    )

    merged_events: List[Dict[str, Any]] = []
    for ip in valid_ips:
        a = attackers.get(ip)
        if not a:
            continue
        for e in (a.get("events") or []):
            if not risk_ok(e.get("risk"), min_risk):
                continue
            merged_events.append({"_ip": ip, "_hostname": a.get("hostname", "-"), **e})

    merged_events.sort(key=lambda e: parse_ts(e.get("end_time") or e.get("start_time")), reverse=True)

    for e in merged_events:
        writer.writerow(
            [
                e.get("end_time") or e.get("start_time") or "",
                e.get("_ip") or "",
                e.get("_hostname") or "-",
                e.get("country") or "",
                e.get("city") or "",
                e.get("scan_type") or "",
                e.get("risk") or "",
                e.get("packets") or "",
                e.get("ports_unique") or "",
                e.get("http_path") or "",
            ]
        )

    fname = "events_selected.csv" if len(valid_ips) > 1 else f"events_{valid_ips[0]}.csv"
    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f'attachment; filename="{fname}"'},
    )


@app.route("/export_agg.csv")
def export_aggregated_csv():
    """Export aggregato: 1 riga per IP, rispettando i filtri correnti della dashboard."""
    attackers_all = apply_filters(get_attackers_cached())
    min_risk = request.args.get("min_risk", "low")

    attackers_all = [a for a in attackers_all if risk_ok(a.get("risk"), min_risk)]

    sort = _get_sort()
    direction = _get_dir()
    attackers_all.sort(key=lambda a: _sort_key(a, sort), reverse=(direction == "desc"))

    output = io.StringIO()
    writer = csv.writer(output)

    file_hash = sha256_file_cached()
    audit_ts = datetime.now(timezone.utc).isoformat()
    writer.writerow([f"# audit_jsonl_sha256={file_hash} audit_time_utc={audit_ts} source={JSONL_PATH}"])

    writer.writerow(
        [
            "ip",
            "hostname",
            "country",
            "city",
            "attack_type",
            "layer",
            "risk",
            "rip",
            "last_seen",
            "http_flood_target",
            "http_flood_rps",
            "http_flood_score",
        ]
    )

    for a in attackers_all:
        flood = a.get("http_flood") or {}
        writer.writerow(
            [
                a.get("ip") or "",
                a.get("hostname") or "-",
                a.get("country") or "",
                a.get("city") or "",
                a.get("attack_type") or "unknown",
                a.get("layer") or "UNK",
                a.get("risk") or "",
                int(a.get("rip") or 0),
                a.get("last_seen") or "",
                flood.get("target_path") or "",
                flood.get("req_per_sec") or "",
                flood.get("score") or "",
            ]
        )

    return Response(
        output.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": 'attachment; filename="attackers_aggregated.csv"'},
    )


# --- Mitigation API (writes actions for the root mitigator daemon) ---
# --- Mitigation API (writes actions for the root mitigator daemon) ---
ACTIONS_PATH = os.environ.get("NETSKY_ACTIONS", "/var/lib/netskymonitor/actions.jsonl")

def _append_action(rec: Dict[str, Any]) -> None:
    os.makedirs(os.path.dirname(ACTIONS_PATH), exist_ok=True)
    with open(ACTIONS_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")

def _is_valid_ip(s: str) -> bool:
    try:
        ipaddress.ip_address(s)
        return True
    except Exception:
        return False

@app.route("/api/mitigate", methods=["POST"])
def api_mitigate():
    data = request.get_json(silent=True) or {}
    ips = data.get("ips") or []
    action = (data.get("action") or "").strip().lower()
    ttl = data.get("ttl")
    reason = (data.get("reason") or "manual").strip()[:80]

    if not isinstance(ips, list):
        return jsonify({"ok": False, "error": "ips must be a list"}), 400

    allowed_actions = {"block", "rate", "whitelist", "unblock"}
    if action not in allowed_actions:
        return jsonify({"ok": False, "error": "invalid action"}), 400

    # ttl only for block/rate
    if action in ("block", "rate"):
        try:
            ttl = int(ttl) if ttl is not None else 900
        except Exception:
            ttl = 900
        ttl = max(60, min(3600, ttl))
    else:
        ttl = None

    accepted = []
    for ip in ips:
        if not isinstance(ip, str) or not _is_valid_ip(ip):
            continue
        rec = {
            "ts": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "source": "dashboard",
            "ip": ip,
            "action": action,
            "ttl": ttl,
            "reason": reason,
        }
        _append_action(rec)
        accepted.append(ip)

    return jsonify({"ok": True, "accepted": accepted, "count": len(accepted)})
@app.route("/map")
def map_view():
    # Filters are passed via querystring and re-used by /api/markers
    return render_template("map.html")


def event_points(item):
    # One observed pair per type/destination. Never transfer an endpoint to another event.
    seen = set()
    for event in item.get("events", []):
        kind = event.get("_kind") or normalize_attack(event)
        key = (kind, destination_ip(event))
        if key in seen:
            continue
        seen.add(key)
        source = location(event)
        target = location(event, True)
        if not source and not target:
            continue
        yield dict(ip=item["ip"], lat=source and source["lat"], lon=source and source["lon"],
                   target=target, destination_ip=key[1], attack=kind, risk=event.get("risk") or item["risk"],
                   last_seen=event.get("end_time") or event.get("start_time") or "")
        if len(seen) >= 16:
            break


def preview_origins(items):
    return heapq.nlargest(24, (point for item in items for point in event_points(item)),
                          key=lambda p: parse_ts(p["last_seen"]))


def recent_activity(items):
    now = datetime.now(timezone.utc)
    def event_time(event):
        return event.get("_time") or parse_time(event.get("end_time") or event.get("start_time"))
    events = (event for item in items for event in item.get("events", []))
    latest = heapq.nlargest(12, events, key=event_time)
    return [dict(ip=e["ip"], attack=e.get("_kind") or normalize_attack(e),
                 risk=e.get("risk") or "Low", seen=event_time(e).isoformat(),
                 recent=0 <= (now-event_time(e)).total_seconds() <= 300,
                 destination=describe_target(e), detail=url_for("ip_detail", ip=e["ip"]))
            for e in latest]


def valid_location(lat, lon):
    # The collector writes (0, 0) when GeoIP is unavailable.
    return -90 <= lat <= 90 and -180 <= lon <= 180 and (lat != 0 or lon != 0)


@app.route("/api/markers")
def markers():
    attackers = apply_filters(get_attackers_cached())

    mode = (request.args.get("mode") or "ip").lower().strip()

    # Filtra per IP se presenti: /api/markers?ip=1.2.3.4&ip=5.6.7.8
    selected_ips = request.args.getlist("ip")
    if not selected_ips:
        ips_csv = request.args.get("ips")
        if ips_csv:
            selected_ips = [x.strip() for x in ips_csv.split(",") if x.strip()]

    if selected_ips:
        sel = set(selected_ips)
        attackers = [a for a in attackers if a.get("ip") in sel]

    # --- Country aggregation mode (attacchi per nazione) ---
    if mode in ("country", "nation", "countries"):
        from collections import defaultdict

        groups: Dict[str, Dict[str, Any]] = {}
        for a in attackers:
            country = (a.get("country") or "").strip()
            lat = a.get("lat")
            lon = a.get("lon")
            if not country or lat is None or lon is None:
                continue
            try:
                lat_f = float(lat)
                lon_f = float(lon)
                if not valid_location(lat_f, lon_f):
                    continue
            except Exception:
                continue

            g = groups.get(country)
            if not g:
                g = {
                    "country": country,
                    "count": 0,          # unique IPs (one row per attacker)
                    "lat_sum": 0.0,
                    "lon_sum": 0.0,
                    "risk": "Low",       # max risk in country
                    "types": defaultdict(int),
                }
                groups[country] = g

            g["count"] += 1
            g["lat_sum"] += lat_f
            g["lon_sum"] += lon_f

            # max risk by rank
            r = (a.get("risk") or "Low").strip().lower()
            if RISK_RANK.get(r, 1) > RISK_RANK.get((g["risk"] or "low").lower(), 1):
                g["risk"] = (a.get("risk") or "Low")

            at = a.get("attack_type", "unknown") or "unknown"
            g["types"][at] += 1

        out = []
        for country, g in groups.items():
            cnt = int(g["count"] or 0)
            if cnt <= 0:
                continue
            # centroid as average of attacker coordinates (good enough and lightweight)
            lat_c = g["lat_sum"] / cnt
            lon_c = g["lon_sum"] / cnt

            # top attack type in that country (for tooltip)
            types = dict(g["types"])
            top_attack = max(types.keys(), key=lambda k: types.get(k, 0)) if types else "unknown"

            out.append(
                {
                    "country": country,
                    "lat": lat_c,
                    "lon": lon_c,
                    "count": cnt,
                    "risk": g.get("risk", "Low"),
                    "types": types,
                    "top_attack": top_attack,
                    "top_attack_label": ATTACK_LABELS.get(top_attack, top_attack),
                    "filter_url": url_for("dashboard") + "?" + urlencode({"country": country}),
                }
            )

        # Sort: most attacked countries first
        out.sort(key=lambda x: int(x.get("count", 0)), reverse=True)
        return jsonify(out)

    data = []
    for item in attackers:
        paths = list(event_points(item))
        if not paths:
            continue
        primary = next((point for point in paths if point["lat"] is not None), paths[0])
        data.append(dict(primary, paths=paths, rip=item.get("rip", 0), city=item.get("city") or "",
                         country=item.get("country") or "",
                         attack_label=ATTACK_LABELS.get(primary["attack"], primary["attack"]),
                         detail_url=url_for("ip_detail", ip=item["ip"])))

    return jsonify(data)



@app.route("/charts")
def charts():
    """Pagina grafici (analisi per tipo/livello/rischio + timeline)."""
    return render_template("charts.html")


def _bucket_dt(dt: datetime, minutes: int) -> datetime:
    # Bucket to N-minute boundaries (UTC)
    if minutes <= 1:
        return dt.replace(second=0, microsecond=0)
    m = (dt.minute // minutes) * minutes
    return dt.replace(minute=m, second=0, microsecond=0)


@app.route("/api/stats")
def api_stats():
    """Statistiche per grafici (JSON).

    Rispetta gli stessi filtri della dashboard (attack/layer/rip5).
    """
    attackers = apply_filters(get_attackers_cached())

    # Time window
    try:
        hours = float(request.args.get("hours", "6"))
    except Exception:
        hours = 6.0
    hours = max(0.25, min(72.0, hours))

    now = datetime.now(timezone.utc)
    since = now.timestamp() - (hours * 3600.0)

    # Collect stats within the selected time window.
    # IMPORTANT: count UNIQUE IPs that had at least one event in-window,
    # otherwise charts will only ever grow as the JSONL grows.
    counts_type: Dict[str, int] = {}
    counts_risk: Dict[str, int] = {}
    counts_layer: Dict[str, int] = {}
    counts_country: Dict[str, int] = {}

    # Timeline buckets (5 minutes)
    live = hours <= 0.25
    bucket_min = 1 if hours <= 1 else 5 if hours <= 6 else 15 if hours <= 24 else 60
    timeline: Dict[str, Dict[str, int]] = {}  # bucket_iso -> {attack_type: count}

    def _bucket(t):
        t = t.astimezone(timezone.utc)   # the log is in local time, the buckets in UTC
        if live:  # 10-second steps for the real-time view
            return t.replace(second=t.second - t.second % 10, microsecond=0)
        return _bucket_dt(t, bucket_min)

    # For known legend ordering
    known_types = list(ATTACK_LABELS)
    known_risks = ["Critical", "High", "Medium", "Low"]
    known_layers = ["L7", "L3L4", "UNK"]

    from data_loader import normalize_attack, classify_layer
    trends = {key: {} for key in ("risk", "layer", "country")}
    for a in attackers:
        at = a.get("attack_type", "unknown") or "unknown"
        rl = a.get("risk", "Low") or "Low"
        ly = a.get("layer", "UNK") or "UNK"

        # Only count this attacker (unique IP) if it has >=1 event in the window.
        had_recent_event = False

        for e in a.get("events") or []:
            t = parse_time(e.get("end_time") or e.get("start_time"))
            if t == datetime.min.replace(tzinfo=timezone.utc):
                continue
            if not since <= t.timestamp() <= now.timestamp():
                continue

            had_recent_event = True


            # Use the same normalization as loader does
            ev_type = normalize_attack(e)


            bucket = _bucket(t).isoformat().replace("+00:00", "Z")
            for key, label in (("risk", (e.get("risk") or "Low").capitalize()),
                               ("layer", classify_layer(e)), ("country", e.get("country") or a.get("country") or "Sconosciuto")):
                group = trends[key].setdefault(bucket, {})
                group[label] = group.get(label, 0) + 1
            if bucket not in timeline:
                timeline[bucket] = {}
            timeline[bucket][ev_type] = timeline[bucket].get(ev_type, 0) + 1

        if had_recent_event:
            counts_type[at] = counts_type.get(at, 0) + 1
            counts_risk[rl] = counts_risk.get(rl, 0) + 1
            counts_layer[ly] = counts_layer.get(ly, 0) + 1
            ctry = (a.get("country") or "Unknown")
            counts_country[ctry] = counts_country.get(ctry, 0) + 1

    # Fill missing keys for stable chart legends
    def _with_known(d: Dict[str, int], known: List[str]):
        out = {k: int(d.get(k, 0)) for k in known}
        # include any unknown extra keys (forward compatible)
        for k, v in d.items():
            if k not in out:
                out[k] = int(v)
        return out

    counts_type = _with_known(counts_type, known_types)
    counts_risk = _with_known(counts_risk, known_risks)
    counts_layer = _with_known(counts_layer, known_layers)

    # Sort timeline buckets
    from datetime import timedelta
    cursor = _bucket(datetime.fromtimestamp(since, timezone.utc))
    buckets_sorted = []
    while cursor <= now:
        buckets_sorted.append(cursor.isoformat().replace("+00:00", "Z"))
        cursor += timedelta(seconds=10) if live else timedelta(minutes=bucket_min)

    return jsonify(
        {
            "hours": hours,
            "bucket_minutes": bucket_min,
            "live": live,
            "counts": {
                "by_type": counts_type,
                "by_risk": counts_risk,
                "by_layer": counts_layer,
                "by_country": counts_country,
            },
            "timeline": {
                "buckets": buckets_sorted,
                "series": timeline,
                "trends": trends,
            },
        }
    )


if __name__ == "__main__":
    import os
    # Use NETSKY_DASH_PORT if set, otherwise default to 5001 to avoid common conflicts.
    port = int(os.environ.get("NETSKY_DASH_PORT", "5001"))
    host = os.environ.get("NETSKY_DASH_HOST", "0.0.0.0")
    debug = os.environ.get("NETSKY_DASH_DEBUG", "0") in ("1", "true", "True", "yes", "YES")
    print(f"[NetSkyMonitor Dashboard] Avvio su http://{host}:{port}")
    app.run(host=host, port=port, debug=debug)
