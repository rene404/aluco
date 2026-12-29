# shellcheck shell=bash
# Gemeinsame Hilfen für die Betriebsskripte (wird mit "source" geladen, nicht ausführen).

# Datenordner wie Docker Compose: Umgebung vor .env vor Standard ./data. Ohne Schrägstrich am
# Ende, sonst passen die Ausnahmen beim Sichern nicht und das Verschieben scheitert.
#   data_dir <Datei> [Name für Meldungen]
data_dir() {
  local dir=${ALUCO_DATA_DIR:-} from="der Umgebung" unclear=0
  if [[ -z "$dir" && -e "$1" ]]; then
    # Sonst gälte still ./data, obwohl der Ordner woanders liegt.
    [[ -r "$1" ]] || { echo "${2:-$1} ist für diesen Benutzer nicht lesbar" >&2; return 1; }
    from=${2:-$1}
    dir=$(sed -n 's/^[[:space:]]*\(export[[:space:]]\{1,\}\)\{0,1\}ALUCO_DATA_DIR[[:space:]]*[=:][[:space:]]*//p' "$1" | tail -1)
    dir=${dir%"${dir##*[![:space:]]}"} # Leerzeichen am Ende zählen auch für Compose nicht
    [[ "$dir" != *[[:space:]]"#"* && "$dir" != *"$"* ]] || unclear=1
  fi
  dir=${dir:-./data}
  while [[ "$dir" == ?*/ ]]; do dir=${dir%/}; done
  # Anderes (Anführungszeichen, ~, $, Kommentar) versteht Compose anders als diese Skripte.
  if [[ $unclear == 1 || ("$dir" != /?* && "$dir" != ./?* && "$dir" != ../?*) ]]; then
    echo "ALUCO_DATA_DIR (aus $from) muss mit /, ./ oder ../ beginnen, ohne Anführungszeichen," \
      "\$ und Kommentar: $dir" >&2
    return 1
  fi
  echo "$dir"
}

# Abbruch durch Strg+C, TERM oder HUP (SSH-Verbindung weg) als Fehler beenden. Ohne das kann $? im
# EXIT-Trap 0 sein, wenn das Signal zwischen zwei Befehlen kommt.
exit_on_signals() {
  trap 'exit 130' INT
  trap 'exit 143' TERM
  trap 'exit 129' HUP
}

# Aufräumen in einer eigenen Prozessgruppe, damit ein weiteres Strg+C es nicht abbricht: docker
# reagiert auch dann auf das Signal, wenn das Skript es ignoriert.
undisturbed() {
  set -m
  "$@" </dev/null &
  set +m
  wait $!
}

# Nur eine Sicherung oder Wiederherstellung je Installation; auf eine laufende bis zu 10 Minuten
# warten. Gesperrt wird der Repo-Ordner selbst, bis das Skript endet (auch bei einem Absturz).
lock_installation() {
  exec 9<.
  python3 - <<'PY'
import fcntl, sys, time
end = time.monotonic() + 600
waiting = False
while True:
    try:
        fcntl.flock(9, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except BlockingIOError:
        if time.monotonic() > end:
            sys.exit("Eine andere Sicherung oder Wiederherstellung läuft noch – abgebrochen.")
        if not waiting:
            print("Eine andere Sicherung oder Wiederherstellung läuft, warte …", file=sys.stderr)
            waiting = True
        time.sleep(1)
    except OSError:
        break  # Dateisystem ohne Sperren (z. B. manche Netzlaufwerke)
PY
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
