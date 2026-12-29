#!/usr/bin/env bash
# Aluco sichern – im laufenden Betrieb, ohne DNS-Ausfall.
#   scripts/backup.sh [ZIELORDNER]          (Standard: ./backups)
# Inhalt: Konfiguration und Daten aller Dienste (data/), .env, Compose-Overrides.
# Die Aluco-Datenbank wird per SQLite-Online-Backup konsistent kopiert.
# ACHTUNG: Das Archiv enthält Passwörter, Tokens und den privaten Schlüssel der
# HTTPS-Zertifizierungsstelle – nur verschlüsselt außer Haus lagern.
# Täglich per cron, z. B.:  30 3 * * *  cd /opt/aluco && scripts/backup.sh >/dev/null
set -euo pipefail

cd "$(dirname "$0")/.."
# shellcheck source=scripts/lib.sh
source scripts/lib.sh
DATA_DIR=$(data_dir .env)
TARGET="${1:-./backups}"
KEEP="${ALUCO_BACKUP_KEEP:-7}"
STAMP=$(date +%Y%m%d-%H%M%S)
ARCHIVE="$TARGET/aluco-$STAMP.tar.gz"

[[ -d "$DATA_DIR" ]] || { echo "backup: Datenordner $DATA_DIR fehlt" >&2; exit 1; }
[[ "$KEEP" =~ ^[0-9]+$ && "$KEEP" -ge 1 ]] || { echo "backup: ALUCO_BACKUP_KEEP ungültig" >&2; exit 1; }
mkdir -p "$TARGET"
umask 077

docker image inspect aluco:local >/dev/null 2>&1 \
  || { echo "backup: Image aluco:local fehlt – docker compose build aluco" >&2; exit 1; }

# 1) Aluco-Datenbank konsistent kopieren (läuft der Dienst, über ihn; sonst direkt).
#    Bewusst ohne Aluco-Kommando: funktioniert mit jeder Version des Images
#    (wichtig vor einem Update, wenn dort noch die alte Version läuft).
SNAPSHOT_PY='
import os, sqlite3, pathlib, sys
db = pathlib.Path(sys.argv[1])
target = db.with_name("backup-snapshot.db")
target.unlink(missing_ok=True)
src, dst = sqlite3.connect(db), sqlite3.connect(target)
src.backup(dst)
dst.close()
src.close()
# Als root (Dienst läuft nicht): Eigentümer der Datenbank übernehmen, sonst darf Aluco nach dem
# Zurückspielen nicht hineinschreiben.
if os.getuid() == 0:
    os.chown(target, db.stat().st_uid, db.stat().st_gid)
'
SNAPSHOT="$DATA_DIR/aluco/backup-snapshot.db"
snapshot_made=0
cleanup() {
  rm -f -- "$ARCHIVE.part" # nach einem Abbruch; enthält Zugangsdaten
  [[ $snapshot_made == 0 ]] || as_root_in_container "$DATA_DIR" rm -f "$(abspath "$SNAPSHOT")"
}
trap cleanup EXIT
if as_root_in_container "$DATA_DIR" test -f "$(abspath "$DATA_DIR/aluco/aluco.db")"; then
  snapshot_made=1
  if docker compose ps --status running --services 2>/dev/null | grep -qx aluco; then
    docker compose exec -T aluco python -c "$SNAPSHOT_PY" /data/aluco.db
  else
    as_root_in_container "$DATA_DIR" python -c "$SNAPSHOT_PY" "$(abspath "$DATA_DIR/aluco/aluco.db")"
  fi
fi

# 2) Archiv: live genutzte SQLite-Dateien von Aluco auslassen (stattdessen der Snapshot),
#    Zwischenspeicher der Bedrohungslisten und der neu registrierten Domains ebenfalls: Sie
#    werden neu geladen, und tar bräche ab, wenn sich dort beim Packen eine Datei ändert.
#    Gepackt wird als root im Container (Dateien gehören verschiedenen Benutzern),
#    das Archiv selbst gehört dem aufrufenden Benutzer.
files=("$DATA_DIR")
for f in .env compose.override.yaml; do [[ -f "$f" ]] && files+=("$f"); done
as_root_in_container "$DATA_DIR" tar -czf - \
  --exclude="$DATA_DIR/aluco/aluco.db" \
  --exclude="$DATA_DIR/aluco/aluco.db-wal" \
  --exclude="$DATA_DIR/aluco/aluco.db-shm" \
  --exclude="$DATA_DIR/aluco/threatintel" \
  --exclude="$DATA_DIR/aluco/nrd" \
  "${files[@]}" >"$ARCHIVE.part"
mv "$ARCHIVE.part" "$ARCHIVE"
chmod 600 "$ARCHIVE"

# 3) Nur die letzten KEEP Sicherungen behalten (Zeitstempel im Namen → alphabetisch = zeitlich).
shopt -s nullglob
all=("$TARGET"/aluco-*.tar.gz)
if (( ${#all[@]} > KEEP )); then
  for f in "${all[@]:0:${#all[@]}-KEEP}"; do rm -f -- "$f"; done
fi

size=$(du -h "$ARCHIVE" | cut -f1)
echo "Sicherung: $ARCHIVE ($size), behalten: $KEEP"
