#!/usr/bin/env sh
set -eu

say() { printf "%s\n" "$*"; }

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || return 1
}

install_linux() {
  if [ ! -f /etc/os-release ]; then
    say "Impossibile rilevare la distro (manca /etc/os-release). Installa manualmente: libpcap, ncursesw, libmaxminddb, gcc/clang, make."
    exit 1
  fi

  . /etc/os-release
  ID_LC="$(echo "${ID:-}" | tr '[:upper:]' '[:lower:]')"
  IDLIKE_LC="$(echo "${ID_LIKE:-}" | tr '[:upper:]' '[:lower:]')"

  say "Rilevato OS: ${PRETTY_NAME:-$ID_LC}"

  # Arch
  if echo "$ID_LC $IDLIKE_LC" | grep -q "arch"; then
    say ">> Installo dipendenze via pacman..."
    sudo pacman -S --needed --noconfirm base-devel gcc make libpcap ncurses libmaxminddb python python-pip
    return 0
  fi

  # Debian/Ubuntu
  if echo "$ID_LC $IDLIKE_LC" | grep -Eq "debian|ubuntu"; then
    say ">> Installo dipendenze via apt..."
    sudo apt update
    sudo apt install -y build-essential libncursesw5-dev libpcap-dev libmaxminddb-dev python3 python3-venv python3-pip
    return 0
  fi

  # Fedora/RHEL/CentOS
  if echo "$ID_LC $IDLIKE_LC" | grep -Eq "rhel|fedora|centos|rocky|almalinux"; then
    say ">> Installo dipendenze via dnf/yum..."
    if need_cmd dnf; then
      sudo dnf install -y gcc make ncurses-devel libpcap-devel libmaxminddb-devel python3 python3-pip
    else
      sudo yum install -y gcc make ncurses-devel libpcap-devel libmaxminddb-devel python3 python3-pip
    fi
    return 0
  fi

  # openSUSE/SUSE
  if echo "$ID_LC $IDLIKE_LC" | grep -Eq "suse|opensuse"; then
    say ">> Installo dipendenze via zypper..."
    sudo zypper install -y gcc make ncurses-devel libpcap-devel libmaxminddb-devel python3 python3-pip
    return 0
  fi

  # Slackware (no standard non-interactive installer)
  if echo "$ID_LC $IDLIKE_LC" | grep -Eq "slackware"; then
    cat <<'EOT'
Slackware rilevato.

Dipendenze richieste:
- gcc, make (serie d/)
- ncurses (serie l/)
- libpcap
- libmaxminddb
- python3 + pip (solo per dashboard)

Installa via slackpkg (se disponibile) oppure tramite SlackBuilds (SBo) per i pacchetti mancanti.
EOT
    return 0
  fi

  say "Distro non riconosciuta: installa manualmente: libpcap, ncursesw, libmaxminddb, gcc/clang, make, python3 (opzionale)."
  exit 1
}

main() {
  if [ "$(uname -s 2>/dev/null || echo '')" != "Linux" ]; then
    say "Questo script supporta solo Linux. Su altri OS installa manualmente: libpcap, ncursesw, libmaxminddb, toolchain C."
    exit 1
  fi
  install_linux
  say "OK. Ora puoi compilare con: make"
}
main "$@"
