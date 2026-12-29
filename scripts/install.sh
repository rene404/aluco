#!/usr/bin/env bash
# Aluco auf einem frischen Server einrichten (Raspberry Pi 5 oder anderes 64-Bit-Linux).
# Fasst die Schritte aus docs/stage-0.md zusammen und kann gefahrlos erneut laufen:
# vorhandene Werte in .env bleiben, AdGuard wird nur beim ersten Mal eingerichtet.
#
#   scripts/install.sh            AdGuard Home, NetAlertX, Aluco und Dashboard
#   scripts/install.sh --https    zusätzlich Caddy (HTTPS, docs/https.md)
#
# Ohne Rückfragen (z. B. CI): ALUCO_ADGUARD_PASSWORD und ALUCO_DASHBOARD_PASSWORD setzen,
# optional ALUCO_LANGUAGE (de/en) und TZ.
set -euo pipefail
cd "$(dirname "$0")/.."

HTTPS=0
for arg in "$@"; do
  case "$arg" in
    --https) HTTPS=1 ;;
    -h | --help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install: unbekannte Option $arg" >&2; exit 2 ;;
  esac
done

die() { echo "install: FEHLER: $*" >&2; exit 1; }
warn() { echo "  ! $*" >&2; }
ok() { echo "  ✓ $*"; }
step() { echo; echo "$*"; }
as_root() { if [[ $EUID -eq 0 ]]; then "$@"; else sudo "$@"; fi; }

# Werte in .env lesen/setzen – über Python, damit Sonderzeichen in Passwörtern sicher sind.
env_get() { python3 - "$1" <<'PY'
import sys, pathlib
val = ""
for line in pathlib.Path(".env").read_text().splitlines():
    if line.startswith(sys.argv[1] + "="):
        val = line.split("=", 1)[1]
print(val)
PY
}
env_set() { KEY="$1" VALUE="$2" python3 - <<'PY'
import os, pathlib
p, key, value = pathlib.Path(".env"), os.environ["KEY"], os.environ["VALUE"]
lines, done = p.read_text().splitlines(), False
for i, line in enumerate(lines):
    if line.startswith(key + "="):
        lines[i], done = f"{key}={value}", True
if not done:
    lines.append(f"{key}={value}")
p.write_text("\n".join(lines) + "\n")
PY
}
ask_password() { # ask_password <Beschreibung> → Passwort auf stdout
  local pw pw2
  [[ -t 0 ]] || die "$1 fehlt und es gibt kein Terminal für die Abfrage"
  while :; do
    read -rsp "  $1 (mindestens 12 Zeichen): " pw; echo >&2
    [[ ${#pw} -ge 12 ]] || { warn "zu kurz"; continue; }
    read -rsp "  Wiederholen: " pw2; echo >&2
    [[ "$pw" == "$pw2" ]] && break
    warn "stimmt nicht überein"
  done
  printf '%s' "$pw"
}
wait_for() { # wait_for <Sekunden> <Befehl …>
  local limit=$1 start=$SECONDS; shift
  until "$@" >/dev/null 2>&1; do
    (( SECONDS - start > limit )) && return 1
    sleep 2
  done
}
dc() { if [[ $HTTPS == 1 ]]; then docker compose --profile https "$@"; else docker compose "$@"; fi; }

# --- 1. Voraussetzungen -------------------------------------------------------
step "1/6 Voraussetzungen prüfen …"
[[ "$(uname -s)" == Linux ]] || die "nur für Linux-Server (lokal auf dem Mac: compose.local.yaml, siehe CONTRIBUTING.md)"
arch=$(uname -m)
case "$arch" in
  aarch64 | arm64 | x86_64) ok "Architektur $arch" ;;
  *) die "Architektur $arch wird nicht unterstützt – 64-Bit-System nötig (Raspberry Pi OS Lite 64-bit)" ;;
esac
for cmd in curl python3 git; do command -v "$cmd" >/dev/null || die "$cmd fehlt (sudo apt install $cmd)"; done
command -v docker >/dev/null || die "Docker fehlt – siehe docs/raspberry-pi.md"
docker compose version >/dev/null 2>&1 || die "Docker-Compose-Plugin fehlt (sudo apt install docker-compose-plugin)"
docker info >/dev/null 2>&1 || die "kein Zugriff auf Docker – Benutzer in die Gruppe docker aufnehmen (sudo usermod -aG docker \$USER) und neu anmelden"
ok "Docker $(docker version -f '{{.Server.Version}}'), $(docker compose version --short | sed 's/^/Compose /')"

mem_mb=$(awk '/MemTotal/ {print int($2/1024)}' /proc/meminfo)
if (( mem_mb < 1800 )); then warn "nur ${mem_mb} MB RAM – mindestens 2 GB empfohlen"; else ok "RAM ${mem_mb} MB"; fi
free_gb=$(df -Pk . | awk 'NR==2 {print int($4/1024/1024)}')
if (( free_gb < 10 )); then warn "nur ${free_gb} GB frei – mindestens 10 GB empfohlen"; else ok "Speicher frei ${free_gb} GB"; fi
root_dev=$(findmnt -no SOURCE / 2>/dev/null || true)
[[ "$root_dev" == *mmcblk* ]] && warn "System läuft von der SD-Karte – für Dauerbetrieb von SSD/NVMe booten (docs/raspberry-pi.md)"

if grep -qx aluco-adguardhome <<<"$(docker ps --format '{{.Names}}')"; then
  ok "AdGuard läuft bereits"
elif command -v ss >/dev/null && [[ -n "$(ss -Hlnu 'sport = :53')" ]]; then
  die "Port 53 ist belegt ($(ss -Hlnup 'sport = :53' | awk '{print $4 ($6 ? " " $6 : "")}' | head -1)) – auf Ubuntu: DNSStubListener=no in /etc/systemd/resolved.conf, siehe docs/stage-0.md"
else
  ok "Port 53 frei"
fi

# --- 2. Einstellungen -----------------------------------------------------------
step "2/6 Einstellungen (.env) …"
if [[ ! -f .env ]]; then
  cp .env.example .env
  ok ".env aus Vorlage angelegt"
else
  ok ".env vorhanden – bestehende Werte bleiben"
fi
chmod 600 .env

if [[ "$(env_get TZ)" == UTC ]]; then
  tz=${TZ:-$(timedatectl show -p Timezone --value 2>/dev/null || cat /etc/timezone 2>/dev/null || echo UTC)}
  env_set TZ "$tz"; ok "Zeitzone $tz"
fi
if [[ -n "${ALUCO_LANGUAGE:-}" ]]; then
  [[ "$ALUCO_LANGUAGE" =~ ^(de|en)$ ]] || die "ALUCO_LANGUAGE muss de oder en sein"
  env_set ALUCO_LANGUAGE "$ALUCO_LANGUAGE"
fi
if (( mem_mb < 3000 )); then
  # Kleiner Pi: NetAlertX braucht real ~200 MB, 1 GB Grenze ist großzügig.
  [[ "$(env_get NETALERTX_MEM_LIMIT)" == 1024m ]] && env_set NETALERTX_MEM_LIMIT 512m && ok "NetAlertX-Grenze 512 MB (wenig RAM)"
fi

data_dir=$(env_get ALUCO_DATA_DIR); data_dir=${data_dir:-./data}
mkdir -p "$data_dir"
if [[ ! -d "$data_dir/aluco" || "$(stat -c %u "$data_dir/aluco")" != 10001 ]]; then
  as_root mkdir -p "$data_dir/aluco"
  as_root chown 10001:10001 "$data_dir/aluco"
fi
ok "Datenablage $data_dir (Aluco läuft als Benutzer 10001)"

# --- 3. AdGuard Home + NetAlertX --------------------------------------------------
step "3/6 AdGuard Home und NetAlertX starten …"
docker compose pull --quiet adguardhome netalertx
docker compose up -d adguardhome netalertx
wait_for 90 bash -c 'curl -fsS -o /dev/null http://127.0.0.1:3000/install.html || curl -fsS -o /dev/null http://127.0.0.1:80/login.html' \
  || die "AdGuard antwortet nicht – docker compose logs adguardhome"
ok "AdGuard läuft"

adguard_pw=$(env_get ADGUARD_PASSWORD)
if [[ -z "$adguard_pw" ]]; then
  adguard_pw=${ALUCO_ADGUARD_PASSWORD:-}
  [[ -n "$adguard_pw" ]] || adguard_pw=$(ask_password "Neues AdGuard-Passwort")
fi
ALUCO_ADGUARD_PASSWORD="$adguard_pw" ALUCO_RETENTION_DAYS="$(env_get ALUCO_RETENTION_DAYS)" \
  scripts/adguard-setup.sh | sed 's/^/    /'
env_set ADGUARD_PASSWORD "$adguard_pw"
ok "AdGuard eingerichtet (Login admin)"

# Als NetAlertX-Benutzer lesen: root hat im Container keine Capabilities (cap_drop: ALL)
# und darf die Datenbank von Benutzer 20211 nicht öffnen.
nax_token() {
  docker exec -u 20211:20211 aluco-netalertx sqlite3 /data/db/app.db \
    "select setValue from Settings where setKey='API_TOKEN'" 2>/dev/null | tr -d "'\"\r\n"
}
nax_has_token() { [[ -n "$(nax_token)" ]]; }
if ! wait_for 180 nax_has_token; then
  docker exec -u 20211:20211 aluco-netalertx sqlite3 /data/db/app.db "select count(*) from Settings" >&2 || true
  die "NetAlertX liefert keinen API-Token – docker compose logs netalertx"
fi
token=$(env_get NETALERTX_API_TOKEN)
if [[ -z "$token" ]]; then
  token=$(nax_token)
  env_set NETALERTX_API_TOKEN "$token"
  ok "NetAlertX-Token übernommen"
else
  ok "NetAlertX-Token vorhanden"
fi
# NetAlertX erzeugt bei jedem Start einen neuen Token, solange keiner in app.conf steht –
# nach einem Neustart, Update oder einer Rücksicherung bekäme Aluco dann 403. Deshalb festschreiben.
[[ "$token" =~ ^[A-Za-z0-9_-]{8,}$ ]] || die "NetAlertX-Token in .env hat ein unerwartetes Format"
docker exec -i -u 20211:20211 aluco-netalertx python3 - "$token" <<'PY'
import pathlib, re, sys
conf = pathlib.Path("/data/config/app.conf")
line = f"API_TOKEN='{sys.argv[1]}'"
text = conf.read_text()
if re.search(r"(?m)^API_TOKEN=", text):
    text = re.sub(r"(?m)^API_TOKEN=.*$", line, text)
else:
    text = text.rstrip("\n") + "\n" + line + "\n"
conf.write_text(text)
PY
nax_token_is() { [[ "$(nax_token)" == "$1" ]]; }
if wait_for 90 nax_token_is "$token"; then
  ok "NetAlertX-Token festgeschrieben (übersteht Neustarts)"
else
  warn "NetAlertX hat den Token noch nicht übernommen – nach docker compose restart netalertx prüfen"
fi

# --- 4. Dashboard-Passwort --------------------------------------------------------
step "4/6 Dashboard …"
if [[ -z "$(env_get ALUCO_DASHBOARD_PASSWORD)" ]]; then
  web_pw=${ALUCO_DASHBOARD_PASSWORD:-}
  [[ -n "$web_pw" ]] || web_pw=$(ask_password "Neues Dashboard-Passwort")
  [[ ${#web_pw} -ge 12 ]] || die "Dashboard-Passwort zu kurz (mindestens 12 Zeichen)"
  env_set ALUCO_DASHBOARD_PASSWORD "$web_pw"
  ok "Dashboard-Passwort gesetzt"
else
  ok "Dashboard-Passwort vorhanden"
fi
if [[ $HTTPS == 1 ]]; then
  ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  [[ "$(env_get ALUCO_HTTPS_SITES)" == https://localhost:8443 && -n "$ip" ]] \
    && env_set ALUCO_HTTPS_SITES "https://$ip:8443"
  env_set ALUCO_WEB_HOST 127.0.0.1
  env_set ALUCO_WEB_TRUST_PROXY true
  env_set ALUCO_WEB_SECURE_COOKIES true
  as_root mkdir -p "$data_dir/caddy/data" "$data_dir/caddy/config"
  as_root chown -R 10001:10001 "$data_dir/caddy"
  ok "HTTPS über Caddy: $(env_get ALUCO_HTTPS_SITES)"
fi

# --- 5. Aluco bauen und starten ---------------------------------------------------
step "5/6 Aluco bauen und starten (dauert auf dem Pi einige Minuten) …"
docker compose build --quiet aluco
dc up -d --remove-orphans
port=$(env_get ALUCO_WEB_PORT); port=${port:-8088}
wait_for 90 curl -fsS "http://127.0.0.1:$port/healthz" || die "Dashboard antwortet nicht – docker compose logs aluco-web"
ok "Dashboard gesund"
dc ps --format 'table {{.Name}}\t{{.Status}}' | sed 's/^/    /'

# --- 6. Start beim Booten ---------------------------------------------------------
step "6/6 Start beim Booten …"
# Die Container haben restart: unless-stopped – dafür muss Docker selbst beim Booten starten.
if command -v systemctl >/dev/null && [[ -d /run/systemd/system ]]; then
  if [[ "$(systemctl is-enabled docker 2>/dev/null)" != enabled ]]; then
    as_root systemctl enable docker >/dev/null 2>&1 && ok "Docker startet beim Booten"
  else
    ok "Docker startet beim Booten"
  fi
else
  warn "kein systemd – Start von Docker beim Booten selbst einrichten"
fi

ip=$(hostname -I 2>/dev/null | awk '{print $1}'); ip=${ip:-<server>}
cat <<EOF

Fertig. Aluco lernt im ersten Lauf alle vorhandenen Geräte (ohne Alarm).

  Dashboard   $( [[ $HTTPS == 1 ]] && echo "$(env_get ALUCO_HTTPS_SITES)  (Zertifikat: docs/https.md)" || echo "http://$ip:$port/" )
  AdGuard     http://$ip/          (Login admin)
  NetAlertX   http://$ip:20211/

Noch von Hand (docs/stage-0.md):
  1. NetAlertX → Settings: SCAN_SUBNETS auf das eigene Netz setzen, Passwort aktivieren.
  2. Router: feste IP für diesen Server ($ip), dann DNS-Server im DHCP auf $ip stellen.
  3. Im Dashboard Firmengeräte als "company" markieren, Server und Router schützen.
  4. Optional: ntfy (NTFY_URL), KI (docs/ai.md), HTTPS (--https), Laptop-Agent (docs/laptop-agent.md).
EOF
