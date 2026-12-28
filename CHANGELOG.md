## 2.10.0 - 2026-12-28

- Pacchetti per Debian 12, Arch Linux e Slackware 15.0.
- Percorso dei database GeoLite2 configurabile con NETSKY_GEOIP_DIR.

## 2.9.0 - 2026-12-28

- Mappa: a ogni nuova scansione o attacco zoom sulla provenienza e finestra di avviso; il pulsante Info (e il clic su un punto) mostra i dettagli dell'IP.
- Dettagli IP: spiegazione dell'evento, poi le misure (blocco a tempo, automatico da attivare, comandi manuali) applicate in una tabella nftables dedicata.
- Analisi: i grafici ora contano gli eventi registrati in ora locale.

## 2.8.0 - 2026-12-28

- Animazione degli attacchi: scia continua con testa luminosa al posto dei trattini.

## 2.7.0 - 2026-12-28

- Schermata iniziale essenziale: mappa a tutto schermo, titolo in alto e barra di caricamento in basso.
- Badge dei tipi di attacco con un'icona dedicata, anche nei filtri della mappa.
- Mappa: entrando e uscendo dallo schermo intero resta centrata e si adatta alla nuova dimensione.

## 2.6.0 - 2026-12-28

- Mappa: le destinazioni locali o senza posizione sono disegnate sulla posizione del server (rilevata automaticamente dall'IP pubblico, modificabile a mano), così le linee animate compaiono anche con attacchi alla rete locale.
- Analisi: vista in tempo reale (ultimi 15 minuti, passi di 10 secondi, aggiornamento ogni 2 secondi).
- Mappa a tutto schermo: occupa l'intero schermo senza bande vuote, centrata sui punti; pannello apribile con «Controlli».
- Modalità Nazione: ogni paese coinvolto è colorato in modo distinto, con legenda (confini Natural Earth inclusi, offline).
- Linee animate e punti di provenienza colorati per livello di rischio.
- Panoramica: eliminazione degli eventi delle sorgenti selezionate o pulizia completa, con conferma e copia di recupero.

## 2.5.0 - 2026-12-28

- Barra di navigazione, badge e colori coerenti tra mappa, filtri e grafici.
- IP di destinazione osservato nelle scansioni, stime GeoIP locali e dettaglio degli eventi.
- Registro in tempo reale con orari, rischio, sorgente e destinazione.
- Logo leggibile nella barra superiore e nella schermata iniziale, pulsante centrato, orari in formato italiano.

## 2.4.1 - 2026-12-28

- Avvio web e tasto F9: verifica della versione sul server locale e sostituzione della dashboard precedente dello stesso progetto.

## 2.4.0 - 2026-12-28

- Dashboard con mappa animata offline, azioni consigliate e grafici temporali a linee.
- Nuovi rilevamenti di rete e web, correlazione SSH e conteggio delle porte distinte.
- Terminale aggiornato, modalità senza interfaccia e servizio systemd facoltativo.

## 2.3.0 - 2026-12-28

- Dashboard: ricerca nella pagina per IP e hostname, conteggio delle selezioni nascoste e deselezione rapida.
- Aggiornamenti live sospesi nelle schede nascoste e riuso delle righe invariate.
- Filtri con ordinamento persistente e conferme accessibili da tastiera.


## 2.2.2 - 2026-05-09

- Dashboard splash: rimossa l'immagine iniziale e sostituita con il titolo autore "REALIZZATO DA NetSkyDiver Armando Grossi anno 2026" su due righe.

## 2.2.1 - 2026-02-17

- Fix (Dashboard): added missing CSV export endpoints used by the UI: `/export.csv` and `/export_agg.csv`.
- Improvement: `/ip/<ip>/export.csv` now downloads with a clearer filename.

## 2.2.0 - 2026-02-17

- Dashboard: added *Attacks by Nation* aggregation mode on `/map`.
- Dashboard: added *Top Countries* chart on `/charts`.
- Backend: added `country=` filtering support (derived from GeoLite2 lookups).
- UI/UX: minor styling and map tooltips refinements.

## 2.1.1 - 2026-05-09

- fix: cattura pacchetti corretta anche su interfacce `DLT_LINUX_SLL`, `DLT_LINUX_SLL2`, `DLT_RAW`, `DLT_LOOP` e `DLT_NULL`, non solo Ethernet
- fix: monitoraggio traffico privato abilitato di default per evitare il falso negativo piu' comune in LAN/VPN/VM/Docker
- feat: nuova opzione `--iface IFNAME` per forzare la scheda di cattura invece di usare sempre la default route
- fix: messaggi di errore `libpcap` piu' espliciti quando l'apertura della cattura fallisce

## 2.1.0 - 2026-02-17
- Dashboard web: header logo più grande con versione sotto; stato server a destra.
- Dashboard web: context globals per versione/stato.
# Changelog

## 2.0.9
- TUI: removed unused variable in risk selector popup to make builds -Werror clean.
- Maintenance: version file synchronized.

## 2.0.8
- Dashboard: added NetSkyMonitor logo in a sticky top bar (applies to all dashboard pages).
- Assets: updated dashboard logo image (`dashboard/static/img/netskymonitorlogo.png`).

## 2.0.7
- TUI: unified popup style for F2/F3/F4/F7 to match F5 (single-column, UP/DOWN navigation, consistent colors).
- TUI: simplified menus for readability and consistent keyboard/mouse controls.


## 2.0.6
- Fix: compilation error in TUI F5 popup (wrong event mask constants). Now uses `EVT_MASK_BRUTE_WEB_LOGIN` and `EVT_MASK_SSH_BRUTEFORCE` consistently.
- Fix: removed unused-parameter warning in `popup_attack_type()`.


## 2.0.4
- TUI: redesigned F5 Attack Type popup (single-column, aligned counts, no wrapping, highlighted selection, improved mouse hitbox).
- Version bump.


## 2.0.3
- Fixed build/link: `*_stub.c` files are no longer compiled together with the real implementations.
  This resolves linker errors like "multiple definition of capture_start/geo_init/ui_run".


## 2.0.2
- Added detections: distributed HTTP flood per-path (HTTP_DDOS_PATH), global HTTP baseline spike (HTTP_SPIKE), SSH password spraying (SSH_SPRAY).
- Expanded Apache classifier rules: SQLi, XSS, SSRF, sensitive/backup file probes, WordPress probes (xmlrpc, author enum).
- TUI: professional F5 attack-type filter (multi-select + live counters) and new WEB_ATTACK category.
- Build: optional dependencies (pcap, maxminddb, ncurses) now auto-detected; stubs are used if missing.
- Fixed: event-type mapping for new detections (filters categorize correctly).

## 2.0.1
- Clean build: suppress unused-function warning in UI (terminal too small overlay helper).
- Version bump only; no behavioral changes.
## [1.5.0] - 2026-02-07

- Dashboard: paginazione 10/20/50 con preferenza per utente (sessione), ordinamento colonne, evidenziazione righe nuove/non viste.
- Dashboard: pulsanti mitigazione (block/rate/whitelist/unblock) via /api/mitigate (queue jsonl).
- Splash: logo NetSkyMonitor al posto di earth.gif; pulsante Mappa testuale.
- TUI: fix robusto resize/minimize (Terminator/VTE) evitando relayout su terminale 0x0.


## [1.4.2] - 2026-01-27

- Home: layout semplificato in verticale (rimossi Geo snapshot e Event strip LIVE).
- Map: fullscreen reale (rimosso menu superiore) + solo pulsante Dashboard.
- Rimosse pagine e API: /rules, /aggressive (ora 404).
- Analytics vNext: meno grafici, più insight (Executive Summary, Correlation, Behavior, Suggested Actions).
- Alert globali: visual + audio + notifiche desktop (con cooldown e toggle).


## [1.3.1] - 2026-01-26

- Dashboard: tema unico ufficiale (rimosso selettore temi).
- Dashboard: SSE ottimizzato (batch + debounce) con alert sonori/notifiche.
- Dashboard: reader JSONL resiliente a logrotate/truncate.
- Dashboard: health-check all'avvio (porta libera, JSONL valido).

## [1.2.0] - 2026-01-25
### Changed
- Disattivata l'auto-rimozione basata su TTL/timeout (nftables/ipset): i block set generati dalla Dashboard sono ora **persistenti** e richiedono rimozione manuale.
- Dashboard: barra azioni bulk semplificata (rimosso selettore TTL, indicazione "Persistente").

### Fixed
- Dashboard: lettura eventi JSON/JSONL più robusta (evita HTTP 500 in caso di permessi/IO su file eventi).
- Dashboard: ripristinata stabilità della sezione "IP aggressivi" (endpoint non va in errore quando il file eventi è momentaneamente non accessibile).
- TUI: migliorata stabilità su minimize/restore (Terminator) con gestione segnali + resize safety.
- Mappa: vista fullscreen più evidente.

## [1.1.1] - 2026-01-24
### Added
- Dashboard: selezione IP + azioni bulk (triage, mitigazione preview, block preview)
- TTL nei preview script (senza TTL / 1h / 24h) con auto-rimozione via timeout nft/ipset
- Pagina `/rules` per registro regole/preview e watchlist tag
- Integrazione Dashboard ↔ Mappa (zoom marker e highlight riga)
- Colonna eventi ultime 24h

### Fixed
- Fix JS bloccante in Dashboard che impediva il caricamento della tabella IP

## [1.1.0] - 2026-01-?? 
### Added
- Dashboard Web iniziale + mappa
