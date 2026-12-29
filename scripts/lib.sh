# shellcheck shell=bash
# Gemeinsame Hilfen für die Betriebsskripte (wird mit "source" geladen, nicht ausführen).

# Datenordner wie Docker Compose: Umgebung vor .env vor Standard ./data. Ohne Schrägstrich am
# Ende, sonst passen die Ausnahmen beim Sichern nicht und das Verschieben scheitert.
#   data_dir [Datei]     (Standard: .env)
data_dir() {
  local dir=${ALUCO_DATA_DIR:-} file=${1:-.env}
  if [[ -z "$dir" && -e "$file" ]]; then
    dir=$(sed -n 's/^ALUCO_DATA_DIR=//p' "$file" | tail -1)
  fi
  dir=${dir:-./data}
  while [[ "$dir" == ?*/ ]]; do dir=${dir%/}; done
  # Anderes (Anführungszeichen, ~, Kommentar) versteht Compose anders als diese Skripte.
  if [[ ("$dir" != /?* && "$dir" != ./?* && "$dir" != ../?*) || "$dir" == *" #"* || "$dir" == *$'\r' ]]; then
    echo "ALUCO_DATA_DIR muss mit / oder ./ beginnen, ohne Anführungszeichen und Kommentar: $dir" >&2
    return 1
  fi
  echo "$dir"
}

# Absoluter Pfad (auch für noch nicht vorhandene Ordner).
abspath() { python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"; }

# Befehl als root in einem kurzlebigen Container aus dem Aluco-Image (ohne Netz).
# Nötig, weil die Daten verschiedenen Benutzern gehören (AdGuard root, NetAlertX 20211,
# Aluco/Caddy 10001) und ein normaler Benutzer mit Docker-Rechten sie nicht lesen darf.
# Repo und Datenordner liegen im Container unter denselben absoluten Pfaden wie auf dem Host.
# --init: Strg+C beendet auch den Befehl im Container.
#   as_root_in_container <Datenordner> <Befehl …>     (stdin/stdout werden durchgereicht)
as_root_in_container() {
  local data repo
  data=$(abspath "$1"); repo=$(pwd -P); shift
  mkdir -p "$data"
  local mounts=(-v "$repo:$repo")
  [[ "$data" == "$repo" ]] || mounts+=(-v "$data:$data")
  docker run --rm -i --init --user 0:0 --network none "${mounts[@]}" -w "$repo" \
    --entrypoint "$1" aluco:local "${@:2}"
}

# Wie oben, aber nur mit einem Ordner, der im Container das Arbeitsverzeichnis ist. Der Befehl
# nutzt Pfade relativ dazu; so geht es auch mit "/" (Datenordner direkt darunter).
#   as_root_in_dir <Ordner> <Befehl …>
as_root_in_dir() {
  local dir=$1; shift
  docker run --rm -i --init --user 0:0 --network none -v "$dir:/ordner" -w /ordner \
    --entrypoint "$1" aluco:local "${@:2}"
}
