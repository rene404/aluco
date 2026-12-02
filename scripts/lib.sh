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
