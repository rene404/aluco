#!/usr/bin/env bash
# Aluco aus einer Sicherung wiederherstellen – auch auf einem neuen Server (neue SSD, neuer Pi).
#   scripts/restore.sh backups/aluco-20261119-033000.tar.gz
#   scripts/restore.sh --yes <Sicherung>      ohne Rückfrage
# Entpackt und prüft die Sicherung neben dem Datenordner, während die Dienste noch laufen. Erst
# danach: Dienste stoppen, aktuellen Datenordner nach <Ordner>.vor-restore-<Zeit> umbenennen,
# geprüften Ordner an seine Stelle setzen, starten.
set -euo pipefail

scripts=$(cd "$(dirname "$0")" && pwd)
cd "$scripts/.."
YES=0
[[ "${1:-}" == --yes ]] && { YES=1; shift; }
ARCHIVE="${1:-}"
[[ -f "$ARCHIVE" ]] || { echo "Aufruf: $0 [--yes] <Sicherung.tar.gz>" >&2; exit 1; }
# shellcheck source=scripts/lib.sh
source "$scripts/lib.sh"
umask 077
STAMP=$(date +%Y%m%d-%H%M%S)-$$
STAGE=".aluco-restore-$STAMP"
NEW_ENV=".env.neu-$STAMP"
staged=0
phase=vorher

# Bei einem Abbruch: zuerst sagen, wo die Daten sind und wie es weitergeht, dann aufräumen. Erfolg
# heißt nur, dass das Skript bis zum Ende kam ($? kann nach einem Signal 0 sein).
finish() {
  set +e
  trap '' INT TERM HUP
  case $phase in
    fertig) ;;
    vorher)
      echo "restore: abgebrochen. Nichts geändert, die Dienste wurden nicht gestoppt." >&2 ;;
    gestoppt)
      echo "restore: abgebrochen, die Dienste sind ganz oder teilweise gestoppt (auch DNS)." >&2
      if [[ -e "$target" && ($had_data == 0 || -d "$OLD") ]]; then
        [[ ! -d "$OLD" ]] || echo "  Bisherige Daten: $OLD" >&2
        echo "  In $target liegen die Daten aus der Sicherung, die Einstellungen (.env) sind" >&2
        echo "  vielleicht noch die alten: am besten erneut zurückspielen." >&2
      elif [[ -d "$OLD" ]]; then
        echo "  Bisherige Daten: $OLD – erst zurück nach $target umbenennen (sudo mv)." >&2
      else
        echo "  Die bisherigen Daten liegen unverändert an ihrem Platz." >&2
      fi
      echo "  Starten: docker compose up -d (mit HTTPS: docker compose --profile https up -d)" >&2 ;;
    ersetzt)
      echo "restore: Die Daten sind zurückgespielt, aber nicht alle Dienste gestartet." >&2
      echo "  Zustand: docker compose ps, Logs: docker compose logs, erneut: docker compose up -d" >&2
      echo "  Bisherige Daten: $kept" >&2 ;;
  esac
  rm -f -- "$NEW_ENV"
  if [[ $staged == 1 ]] && ! undisturbed as_root_in_dir "$PARENT" rm -rf -- "$STAGE"; then
    echo "restore: Bitte löschen, enthält Zugangsdaten: sudo rm -r '$PARENT/$STAGE'" >&2
  fi
}
trap finish EXIT
exit_on_signals
lock_installation
# Compose liest sie beim Stoppen, und sie wird danach kopiert: nicht erst dann daran scheitern.
if [[ -e .env && ! -r .env ]]; then
  echo "restore: .env ist für diesen Benutzer nicht lesbar" >&2
  exit 1
fi

# --- 1. Prüfen, solange alles läuft ---------------------------------------------
# Archiv ganz lesen (auch die Prüfsumme am Ende). Liefert den Namen des Datenordners darin: Bei
# einem absoluten Pfad fehlt dort der führende Schrägstrich, bei "../" dieser Teil.
info=$(python3 - "$ARCHIVE" <<'PY'
import sys, tarfile, zlib
suffix = "/aluco/backup-snapshot.db"
found, files = [], set()
try:
    with tarfile.open(sys.argv[1], "r:gz") as tar:
        for m in tar:
            if m.name.startswith("/") or ".." in m.name.split("/"):
                sys.exit("restore: Archiv enthält unsichere Pfade")
            if m.isfile() and m.name in (".env", "compose.override.yaml"):
                files.add(m.name)
            if m.isfile() and m.name.endswith(suffix):
                found.append(m.name[: -len(suffix)])
        while tar.fileobj.read(1 << 20):
            pass
except (tarfile.TarError, OSError, EOFError, zlib.error) as e:
    sys.exit(f"restore: Archiv nicht lesbar oder unvollständig: {e}")
if len(found) != 1:
    sys.exit("restore: keine Aluco-Datenbank im Archiv" if not found
             else "restore: mehrere Aluco-Datenbanken im Archiv")
print(int(".env" in files), int("compose.override.yaml" in files), found[0])
PY
)
read -r has_env has_override prefix <<<"$info"

# Nach dem Zurückspielen gilt die .env aus dem Archiv, also auch ihr Datenordner.
if [[ $has_env == 1 ]]; then
  tar -xzOf "$ARCHIVE" .env >"$NEW_ENV"
  DATA_DIR=$(data_dir "$NEW_ENV" ".env in der Sicherung")
else
  DATA_DIR=$(data_dir .env)
fi
target=$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$DATA_DIR")
PARENT=$(dirname "$target")
NAME=$(basename "$target")
OLD="$target.vor-restore-$STAMP"
kept="keine (der Ordner $DATA_DIR war nicht vorhanden)"

if [[ $YES != 1 ]]; then
  echo "Datenordner: $target"
  read -r -p "Aktuelle Daten werden ersetzt (Kopie bleibt erhalten). Fortfahren? [j/N] " answer
  [[ "$answer" =~ ^[jJyY]$ ]] || { phase=fertig; echo "Abgebrochen."; exit 0; }
fi

docker image inspect aluco:local >/dev/null 2>&1 || docker compose build --quiet aluco
# Fehlt der Ordner darüber und darf der Benutzer ihn nicht anlegen, legt Docker ihn an (als root).
(umask 022; mkdir -p "$PARENT" 2>/dev/null) || true

# Entpacken als root im Container: Eigentümer der Dateien bleiben erhalten
# (AdGuard root, NetAlertX 20211, Aluco/Caddy 10001).
echo "Sicherung entpacken und prüfen …"
staged=1
# shellcheck disable=SC2016 # $1 … expandiert die Shell im Container
as_root_in_dir "$PARENT" sh -c '
  set -e
  if mountpoint -q "$3" 2>/dev/null; then
    echo "restore: Der Datenordner ist selbst ein eingehängtes Laufwerk und lässt sich nicht" \
      "umbenennen. Einen Unterordner davon als ALUCO_DATA_DIR verwenden." >&2
    exit 1
  fi
  mkdir "$1"
  tar -xzpf - --same-owner -C "$1" -- "$2"
  # Ein Link würde chown auf etwas außerhalb lenken.
  for p in "$1/$2" "$1/$2/aluco" "$1/$2/aluco/backup-snapshot.db"; do
    if [ -L "$p" ]; then echo "restore: Archiv enthält einen Link statt der Daten: $p" >&2; exit 1; fi
  done
  test -f "$1/$2/aluco/backup-snapshot.db"
  cd "$1/$2/aluco"
  # -wal/-shm gehören zur alten Datei (Sicherungen mit Schrägstrich am Ende von ALUCO_DATA_DIR)
  rm -f aluco.db aluco.db-wal aluco.db-shm
  mv backup-snapshot.db aluco.db
  # Sicherungen bei gestopptem Aluco enthalten die Datenbank als root: dem Besitzer des Ordners
  # geben, sonst kann Aluco (10001) nicht hineinschreiben.
  owner=$(stat -c %u:%g .)
  [ "${owner%%:*}" != 0 ] || owner=10001:10001
  chown "$owner" . aluco.db
  python -c "
import sqlite3
try:
    db = sqlite3.connect(\"file:aluco.db?immutable=1\", uri=True)
    ok = db.execute(\"PRAGMA quick_check\").fetchone()[0] == \"ok\"
    ok = ok and db.execute(\"SELECT COUNT(*) FROM sqlite_master\").fetchone()[0] > 0
except sqlite3.DatabaseError:
    ok = False
raise SystemExit(not ok)
" || { echo "restore: Die Aluco-Datenbank im Archiv ist beschädigt oder leer" >&2; exit 1; }
' restore "$STAGE" "$prefix" "$NAME" <"$ARCHIVE"

# Mit den Einstellungen aus der Sicherung müssen die Dienste starten können. Sind die bisherigen
# fehlerhaft, lassen sie sich damit nicht einmal stoppen: dann auch dafür die neuen nehmen.
stop_env=()
if [[ -f "$NEW_ENV" ]]; then
  docker compose --env-file "$NEW_ENV" config --quiet \
    || { echo "restore: Die Einstellungen (.env) in der Sicherung sind fehlerhaft" >&2; exit 1; }
  docker compose config --quiet 2>/dev/null || stop_env=(--env-file "$NEW_ENV")
fi

# --- 2. Umschalten ----------------------------------------------------------------
had_data=0
[[ ! -e "$target" ]] || had_data=1
phase=gestoppt
docker compose ${stop_env[@]+"${stop_env[@]}"} --profile https stop
# Nur Umbenennungen im selben Ordner. Scheitert die zweite, macht der Container die erste rückgängig.
# shellcheck disable=SC2016
as_root_in_dir "$PARENT" sh -c '
  set -e
  if [ -e "$3" ]; then mv -T -- "$3" "$4"; fi
  mv -T -- "$1/$2" "$3" || { [ ! -e "$4" ] || mv -T -- "$4" "$3"; exit 1; }
  test -f "$3/aluco/aluco.db"
' restore "$STAGE" "$prefix" "$NAME" "$(basename "$OLD")"
[[ ! -d "$OLD" ]] || { kept=$OLD; echo "Bisherige Daten: $OLD"; }
if [[ -f "$NEW_ENV" ]]; then
  [[ ! -f .env ]] || { before=$(data_dir .env || true); cp -p .env ".env.vor-restore-$STAMP"; }
  mv -- "$NEW_ENV" .env
  if [[ -d "${before:-}" && ! "$before" -ef "$DATA_DIR" ]]; then
    echo "Hinweis: Der Datenordner ist jetzt $DATA_DIR (aus der Sicherung). $before bleibt unverändert." >&2
  fi
fi
if [[ $has_override == 1 ]]; then
  [[ ! -f compose.override.yaml ]] || cp -p compose.override.yaml "compose.override.yaml.vor-restore-$STAMP"
  # shellcheck disable=SC2094 # gelesen wird das Archiv, nicht die Datei
  tar -xzOf "$ARCHIVE" compose.override.yaml >compose.override.yaml
fi
phase=ersetzt

# Mit HTTPS gesichert (Caddy-Daten im Archiv) → mit HTTPS starten.
profiles=()
[[ -d "$DATA_DIR/caddy" ]] && profiles=(--profile https)
docker compose ${profiles[@]+"${profiles[@]}"} up -d
echo "Wiederhergestellt aus $ARCHIVE."
if [[ -n "${ALUCO_DATA_DIR:-}" ]]; then
  echo "Hinweis: ALUCO_DATA_DIR kommt aus der Umgebung. Auch bei späteren docker-compose-Aufrufen" \
    "setzen oder in .env eintragen, sonst startet Aluco mit einem anderen Ordner." >&2
fi
phase=fertig
