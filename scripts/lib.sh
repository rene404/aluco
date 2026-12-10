# shellcheck shell=bash
# Gemeinsame Hilfen für die Betriebsskripte (wird mit "source" geladen, nicht ausführen).

# Datenordner wie Docker Compose: Umgebung vor .env vor Standard ./data.
data_dir() {
  local dir=${ALUCO_DATA_DIR:-}
  if [[ -z "$dir" && -f .env ]]; then
    dir=$(sed -n 's/^ALUCO_DATA_DIR=//p' .env | tail -1)
  fi
  echo "${dir:-./data}"
}

# Absoluter Pfad (auch für noch nicht vorhandene Ordner).
abspath() { python3 -c 'import os, sys; print(os.path.abspath(sys.argv[1]))' "$1"; }

# Befehl als root in einem kurzlebigen Container aus dem Aluco-Image (ohne Netz).
# Nötig, weil die Daten verschiedenen Benutzern gehören (AdGuard root, NetAlertX 20211,
# Aluco/Caddy 10001) und ein normaler Benutzer mit Docker-Rechten sie nicht lesen darf.
# Repo und Datenordner liegen im Container unter denselben absoluten Pfaden wie auf dem Host.
#   as_root_in_container <Datenordner> <Befehl …>     (stdin/stdout werden durchgereicht)
as_root_in_container() {
  local data repo
  data=$(abspath "$1"); repo=$(pwd -P); shift
  mkdir -p "$data"
  local mounts=(-v "$repo:$repo")
  [[ "$data" == "$repo" ]] || mounts+=(-v "$data:$data")
  docker run --rm -i --user 0:0 --network none "${mounts[@]}" -w "$repo" \
    --entrypoint "$1" aluco:local "${@:2}"
}
