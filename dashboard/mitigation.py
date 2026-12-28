"""Explanations shown with each detection, the block API and the automatic mode."""
import threading
import time

EXPLANATIONS = {
    "nmap_scan": "Qualcuno sta provando molte porte del server per scoprire quali servizi sono aperti. Di per sé non è un'intrusione, ma di solito è la ricognizione che precede un attacco.",
    "ssh_spray": "Più indirizzi stanno provando la password dello stesso account SSH, pochi tentativi ciascuno per non farsi notare.",
    "ssh_bruteforce": "Questo indirizzo sta provando ripetutamente nomi utente e password sul servizio SSH per entrare nel server.",
    "ssh_compromise": "Dopo diversi tentativi falliti c'è stato un accesso SSH riuscito. L'account potrebbe essere stato violato: è l'avviso più grave.",
    "sensitive_file_probe": "Sono stati richiesti al sito file riservati (configurazioni, credenziali, cartelle .git) che non dovrebbero essere pubblici.",
    "backup_file_probe": "Sono state cercate copie di backup o archivi lasciati nella cartella del sito.",
    "lateral_sweep": "Un dispositivo sta contattando molti computer della rete su porte di amministrazione, come farebbe un programma che cerca di propagarsi.",
    "outbound_anomaly": "C'è traffico in uscita insolito: un programma sul dispositivo potrebbe comunicare con l'esterno senza che tu lo sappia.",
    "ddos": "Arriva una quantità anomala di traffico che può rallentare o bloccare i servizi del server.",
    "http_flood": "Lo stesso indirizzo invia al sito moltissime richieste in poco tempo, per esaurire le risorse del server web.",
    "web_attack": "Sono arrivate richieste al sito costruite per sfruttare una falla dell'applicazione web.",
    "web_shell_login": "Sono stati tentati accessi a pagine di login o a web shell, programmi che permettono di comandare il server dal sito.",
}
DURATIONS = (15, 60, 1440)
_started = False
_start_lock = threading.Lock()


def auto_block(firewall, detections, done, minutes, since):
    """Block the sources of new High/Critical detections once per duration."""
    for ip, risk, when in detections:
        if when <= since or risk not in ("high", "critical") or done.get(ip, 0) > time.monotonic():
            continue
        try:
            firewall.block(ip, minutes * 60)
        except (ValueError, OSError):
            continue
        done[ip] = time.monotonic() + minutes * 60


def start(firewall, detections, interval=5):
    """Run the automatic mode in the background (once per process)."""
    global _started
    with _start_lock:
        if _started:
            return
        _started = True

    def loop():
        done, since = {}, None
        while True:
            current = firewall.settings()
            if not current["auto"] or not firewall.can_apply():
                since = None
            elif since is None:
                since = time.time()      # never block for events already in the log
            else:
                try:
                    auto_block(firewall, detections(), done, current["minutes"], since)
                except Exception as error:      # keep watching
                    print("Blocco automatico:", error)
            time.sleep(interval)

    threading.Thread(target=loop, daemon=True).start()
