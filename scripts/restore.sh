#!/usr/bin/env bash
# Aluco aus einer Sicherung wiederherstellen – auch auf einem neuen Server (neue SSD, neuer Pi).
#   scripts/restore.sh backups/aluco-20261119-033000.tar.gz
#   scripts/restore.sh --yes <Sicherung>      ohne Rückfrage
# Stoppt die Dienste, verschiebt den aktuellen Datenordner nach data.vor-restore-<Zeit>,
# entpackt die Sicherung, setzt die Rechte und startet wieder.
set -euo pipefail

cd "$(dirname "$0")/.."
YES=0
[[ "${1:-}" == --yes ]] && { YES=1; shift; }
ARCHIVE="${1:-}"
[[ -f "$ARCHIVE" ]] || { echo "Aufruf: $0 [--yes] <Sicherung.tar.gz>" >&2; exit 1; }
# shellcheck source=scripts/lib.sh
source scripts/lib.sh
DATA_DIR=$(data_dir)

# Archiv vorab prüfen: nur relative Pfade unter data/ bzw. .env, keine Ausbrüche.
# Liste erst vollständig lesen: "tar | grep -q" bricht mit pipefail beim ersten Treffer ab
# (SIGPIPE) und würde einen Treffer als "nicht gefunden" werten.
listing=$(tar -tzf "$ARCHIVE") || { echo "restore: Archiv nicht lesbar" >&2; exit 1; }
if grep -Eq '(^/|(^|/)\.\.(/|$))' <<<"$listing"; then
  echo "restore: Archiv enthält unsichere Pfade – abgebrochen" >&2
  exit 1
fi
grep -q "aluco/backup-snapshot.db" <<<"$listing" \
  || echo "restore: Hinweis – keine Aluco-Datenbank im Archiv" >&2

if [[ $YES != 1 ]]; then
  read -r -p "Aktuelle Daten werden ersetzt (Kopie bleibt erhalten). Fortfahren? [j/N] " answer
  [[ "$answer" =~ ^[jJyY]$ ]] || { echo "Abgebrochen."; exit 0; }
fi

docker image inspect aluco:local >/dev/null 2>&1 || docker compose build --quiet aluco
docker compose --profile https stop
STAMP=$(date +%Y%m%d-%H%M%S)
if [[ -d "$DATA_DIR" ]]; then
  # Als root im Container: der Ordner enthält Dateien anderer Benutzer.
  as_root_in_container "$(dirname "$DATA_DIR")" \
    mv "$(abspath "$DATA_DIR")" "$(abspath "$DATA_DIR.vor-restore-$STAMP")"
  echo "Bisherige Daten: $DATA_DIR.vor-restore-$STAMP"
fi
[[ -f .env ]] && cp -p .env ".env.vor-restore-$STAMP"

# Entpacken als root im Container: Eigentümer der Dateien bleiben erhalten
# (AdGuard root, NetAlertX 20211, Aluco/Caddy 10001); .env gehört danach wieder dem Aufrufer.
# shellcheck disable=SC2016 # $1/$2 expandiert die Shell im Container
as_root_in_container "$DATA_DIR" sh -c '
  tar -xzpf - --same-owner
  [ -f "$1/aluco/backup-snapshot.db" ] && mv "$1/aluco/backup-snapshot.db" "$1/aluco/aluco.db"
  for f in .env compose.override.yaml; do [ -f "$f" ] && chown "$2" "$f"; done
  true
' restore "$(abspath "$DATA_DIR")" "$(id -u):$(id -g)" <"$ARCHIVE"

# Mit HTTPS gesichert (Caddy-Daten im Archiv) → mit HTTPS starten.
profiles=()
[[ -d "$DATA_DIR/caddy" ]] && profiles=(--profile https)
docker compose "${profiles[@]}" up -d
echo "Wiederhergestellt aus $ARCHIVE."
