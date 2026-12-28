<div align="center">

<img src="dashboard/static/img/netskymonitor-wordmark.png" alt="NetSkyMonitor" width="520">

### Vedi chi sta bussando al tuo server, mentre succede.

[![CI](https://github.com/INetSkyDiverI/NetSkyMonitor/actions/workflows/ci.yml/badge.svg)](https://github.com/INetSkyDiverI/NetSkyMonitor/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/INetSkyDiverI/NetSkyMonitor?color=52dbee)](https://github.com/INetSkyDiverI/NetSkyMonitor/releases/latest)
![Debian 12](https://img.shields.io/badge/Debian-12-a81d33?logo=debian&logoColor=white)
![Arch Linux](https://img.shields.io/badge/Arch-Linux-1793d1?logo=archlinux&logoColor=white)
![Slackware 15](https://img.shields.io/badge/Slackware-15.0-333333?logo=slackware&logoColor=white)
[![MIT](https://img.shields.io/badge/licenza-MIT-green)](LICENSE)

<img src="docs/screenshots/mappa-animata.gif" alt="Mappa degli attacchi in tempo reale" width="873">

</div>

Monitor di sicurezza di rete per Linux: un raccoglitore in **C** (libpcap) con interfaccia nel terminale e una **dashboard web** con mappa animata, avvisi, analisi e blocco temporaneo degli indirizzi.

> Le immagini di questa pagina usano **dati inventati** (indirizzi riservati alla documentazione).

## Cosa fa

| | |
|---|---|
| 🛰️ **Rileva** | scansioni di porte, forza bruta e password spraying su SSH, HTTP flood e DDoS, web shell, ricerca di file sensibili e backup, movimento laterale |
| 🗺️ **Mostra** | mappa a tutto schermo con scie animate colorate per livello di rischio, vista per nazione, zoom automatico sulla sorgente di un nuovo attacco |
| 🔎 **Spiega** | per ogni IP: cosa sta succedendo, cosa fare, provenienza, operatore di rete, storico |
| 🛡️ **Blocca** | a tempo (15 min, 1 ora, 24 ore) o in automatico, in una tabella `nftables` dedicata |
| 📈 **Analizza** | grafici in tempo reale (passi di 10 secondi) e storico fino a 72 ore |

## Schermate

| Panoramica | Avviso con dettagli IP |
|---|---|
| ![Panoramica](docs/screenshots/panoramica.png) | ![Avviso](docs/screenshots/avviso.png) |
| **Nazioni** | **Analisi in tempo reale** |
| ![Nazioni](docs/screenshots/nazioni.png) | ![Analisi](docs/screenshots/analisi.png) |
| **Registro degli IP** | **Schermata iniziale** |
| ![Registro](docs/screenshots/registro.png) | ![Splash](docs/screenshots/splash.png) |

## Nel terminale

Senza browser, anche via SSH: ultimi IP, registro degli eventi in diretta e filtri con i tasti funzione.

![Interfaccia nel terminale](docs/screenshots/terminale.png)

| Filtro attacchi (F5) | Filtro rischio (F4) | Utilità (F2) |
|---|---|---|
| ![Filtro attacchi](docs/screenshots/terminale-attacchi.png) | ![Filtro rischio](docs/screenshots/terminale-rischio.png) | ![Utilità](docs/screenshots/terminale-utilita.png) |

## Installazione

I pacchetti sono nella pagina [**Releases**](https://github.com/INetSkyDiverI/NetSkyMonitor/releases/latest).

### Debian 12

```bash
sudo apt install ./netskymonitor_2.10.0_debian12_amd64.deb
```

### Arch Linux

```bash
sudo pacman -U netskymonitor-2.10.0-1-x86_64.pkg.tar.zst
```

Oppure compilalo tu con [`packaging/arch/PKGBUILD`](packaging/arch/PKGBUILD) e `makepkg -si`.

### Slackware 15.0

Servono prima `libmaxminddb` (da SlackBuilds.org) e Flask (`pip3 install flask`).

```bash
sudo installpkg netskymonitor-2.10.0-x86_64-1_NSD.txz
```

Lo SlackBuild è in [`packaging/slackware`](packaging/slackware).

### Da sorgente

```bash
./scripts/install_deps.sh
make
sudo ./netskymonitor --web
```

## Avvio

```bash
sudo netskymonitor --web      # terminale + dashboard su http://127.0.0.1:5001
```

Con il pacchetto installato il registro è in `/var/lib/netskymonitor/`.

### Geolocalizzazione (database GeoLite2)

I database MaxMind **non sono inclusi**, per licenza. Crea un account gratuito su MaxMind, scarica `GeoLite2-City.mmdb` e `GeoLite2-ASN.mmdb` (anche con `geoipupdate`) e mettili in `/var/lib/GeoIP/`, `/usr/share/GeoIP/` oppure, da sorgente, nella cartella del progetto. Senza database il monitor funziona, ma la mappa non ha le posizioni.

## Com'è fatto

```mermaid
flowchart LR
  A[Rete · libpcap] --> C[Raccoglitore in C]
  B[Log SSH e Apache] --> C
  C --> T[Interfaccia nel terminale]
  C --> J[(Registro JSONL)]
  J --> D[Dashboard Flask]
  D --> M[Mappa · avvisi · grafici]
  D -->|su richiesta| N[nftables]
```

## Da sapere prima di usarlo

- La dashboard **non ha autenticazione**: ascolta solo su `127.0.0.1`. Non esporla in rete.
- Il blocco richiede root. Non blocca mai indirizzi locali, il server stesso o i client SSH collegati. `sudo nft delete table inet netsky` rimuove tutti i blocchi.
- Il **blocco automatico è spento** finché non lo attivi. Gli indirizzi di una scansione possono essere falsificati.
- Per trovare la posizione del server la dashboard chiede il proprio IP pubblico a `api.ipify.org`. Si disattiva con `NETSKY_AUTO_LOCATION=0`.
- Usalo solo su reti e sistemi che sei autorizzato a monitorare.

## Sviluppo

```bash
sh tests/detection.sh     # prove dei rilevamenti
```

Vedi [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) e [CHANGELOG](CHANGELOG.md).

## Licenza e crediti

[MIT](LICENSE) © 2026 NetSkyDiver (Armando Grossi).

Include [Leaflet](https://leafletjs.com) (BSD-2), [Chart.js](https://www.chartjs.org) (MIT) e cartografia [Natural Earth](https://www.naturalearthdata.com) (pubblico dominio; confini tramite world-atlas, ISC).
