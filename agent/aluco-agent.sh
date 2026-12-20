#!/bin/bash
# Aluco Laptop-Agent (macOS): feste, nur lesende osquery-Abfragen → Bericht an Aluco.
# Läuft per launchd alle 10 Minuten als root (nötig für Ports aller Prozesse).
# Konfiguration: /usr/local/etc/aluco-agent.conf (nur root lesbar)
#   ALUCO_URL=http://192.0.2.2:8088
#   ALUCO_TOKEN=…            (aus: aluco agent add <Gerät>)
#   ALUCO_TRAFFIC=1          (optional, #113: Verbindungen und Datenmenge erheben –
#                             ohne diese Zeile fragt der Agent beides gar nicht erst ab)
set -euo pipefail

CONF="${ALUCO_AGENT_CONF:-/usr/local/etc/aluco-agent.conf}"
[[ -r "$CONF" ]] || { echo "aluco-agent: $CONF fehlt" >&2; exit 2; }

# Konfiguration lesen, ohne sie auszuführen (kein "source").
ALUCO_URL=$(sed -n 's/^ALUCO_URL=//p' "$CONF" | head -1)
ALUCO_TOKEN=$(sed -n 's/^ALUCO_TOKEN=//p' "$CONF" | head -1)
ALUCO_CACERT=$(sed -n 's/^ALUCO_CACERT=//p' "$CONF" | head -1)  # optional, für HTTPS mit eigener CA
ALUCO_TRAFFIC=$(sed -n 's/^ALUCO_TRAFFIC=//p' "$CONF" | head -1)
url_re='^https?://[][A-Za-z0-9.:_-]+$'  # "]" zuerst in der Klasse = wörtlich
[[ "$ALUCO_URL" =~ $url_re ]] || { echo "aluco-agent: ALUCO_URL ungültig" >&2; exit 2; }
[[ "$ALUCO_TOKEN" =~ ^[A-Za-z0-9_-]{20,100}$ ]] || { echo "aluco-agent: ALUCO_TOKEN ungültig" >&2; exit 2; }

OSQ=""
for candidate in "${ALUCO_OSQUERY:-/nonexistent}" /usr/local/bin/osqueryi /opt/osquery/lib/osquery.app/Contents/MacOS/osqueryd; do
  [[ -x "$candidate" ]] && OSQ="$candidate" && break
done
[[ -n "$OSQ" ]] || { echo "aluco-agent: osquery nicht gefunden" >&2; exit 2; }

q() {  # Abfrage → JSON-Liste; bei Fehler (Tabelle fehlt) leere Liste
  local out
  if [[ "$OSQ" == *osqueryd ]]; then
    out=$("$OSQ" -S --json "$1" 2>/dev/null) || out='[]'
  else
    out=$("$OSQ" --json "$1" 2>/dev/null) || out='[]'
  fi
  [[ -n "$out" ]] && printf '%s' "$out" || printf '[]'
}

traffic() {  # nettop: Bytes ein/aus je Prozess seit Prozessstart → JSON-Liste
  # Zeile "name.pid,bytes_in,bytes_out," – der Name kann Kommas/Punkte enthalten, darum von rechts.
  if ! command -v nettop >/dev/null; then printf '[]'; return; fi
  LC_ALL=C nettop -P -L 1 -x -J bytes_in,bytes_out 2>/dev/null | LC_ALL=C awk -F, '
    function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[[:cntrl:]]/, "", s); return s }
    NR == 1 { next }
    NF >= 4 {
      bin = $(NF-2); bout = $(NF-1)
      if (bin !~ /^[0-9]+$/ || bout !~ /^[0-9]+$/ || bin + bout == 0 || n >= 2000) next
      proc = $1; for (i = 2; i <= NF-3; i++) proc = proc "," $i
      dot = 0; for (i = length(proc); i > 0; i--) if (substr(proc, i, 1) == ".") { dot = i; break }
      if (dot == 0) next
      pid = substr(proc, dot+1); name = substr(proc, 1, dot-1)
      if (pid !~ /^[0-9]+$/ || name == "") next
      printf "%s{\"name\":\"%s\",\"pid\":\"%s\",\"bytes_in\":\"%s\",\"bytes_out\":\"%s\"}", (n++ ? "," : "["), esc(name), pid, bin, bout
    }
    END { if (n) printf "]"; else printf "[]" }' || printf '[]'
}

tmp=$(mktemp "${TMPDIR:-/tmp}/aluco-agent.XXXXXX")
chmod 600 "$tmp"
trap 'rm -f "$tmp"' EXIT

{
  printf '{"agent_version":"4"'
  printf ',"system":%s' "$(q "SELECT hostname, computer_name, hardware_model FROM system_info;")"
  printf ',"os":%s' "$(q "SELECT name, version FROM os_version;")"
  printf ',"listening_ports":%s' "$(q "SELECT DISTINCT lp.port, lp.protocol, lp.address, lp.pid, p.name, p.path FROM listening_ports lp LEFT JOIN processes p USING (pid) WHERE lp.port != 0;")"
  printf ',"autostart":%s' "$(q "SELECT label, path, program, program_arguments FROM launchd WHERE (run_at_load = '1' OR keep_alive = '1') AND path NOT LIKE '/System/%';")"
  printf ',"logged_in_users":%s' "$(q "SELECT user, type, host FROM logged_in_users;")"
  printf ',"firewall":%s' "$(q "SELECT global_state FROM alf;")"
  printf ',"filevault":%s' "$(q "SELECT de.encrypted FROM mounts m JOIN disk_encryption de ON de.name = m.device WHERE m.path = '/System/Volumes/Data';")"
  printf ',"gatekeeper":%s' "$(q "SELECT assessments_enabled FROM gatekeeper;")"
  printf ',"sip":%s' "$(q "SELECT enabled FROM sip_config WHERE config_flag = 'sip';")"
  # #75/#113 – nur mit lokaler Freigabe (ALUCO_TRAFFIC=1) erheben; Aluco speichert beides
  # zusätzlich nur mit ALUCO_AGENT_TRAFFIC=true.
  if [[ "$ALUCO_TRAFFIC" == "1" ]]; then
    printf ',"connections":%s' "$(q "SELECT DISTINCT p.name, s.protocol, s.remote_address, s.remote_port FROM process_open_sockets s LEFT JOIN processes p USING (pid) WHERE s.family IN (2, 10) AND s.remote_port != 0 AND s.remote_address NOT IN ('', '127.0.0.1', '::1') AND s.local_port NOT IN (SELECT port FROM listening_ports) LIMIT 2000;")"
    printf ',"traffic":%s' "$(traffic)"
  fi
  printf '}'
} > "$tmp"

tls_opts=()
if [[ -n "$ALUCO_CACERT" ]]; then
  [[ -r "$ALUCO_CACERT" ]] || { echo "aluco-agent: $ALUCO_CACERT fehlt" >&2; exit 2; }
  tls_opts=(--cacert "$ALUCO_CACERT")
fi

# Token über stdin an curl – nie auf der Kommandozeile (sonst in "ps" sichtbar).
curl -fsS --max-time 30 -X POST ${tls_opts[@]+"${tls_opts[@]}"} \
  -H 'Content-Type: application/json' \
  --data-binary @"$tmp" \
  -K - "$ALUCO_URL/api/agent/report" <<<"header = \"Authorization: Bearer $ALUCO_TOKEN\""
echo
