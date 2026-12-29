#!/usr/bin/env bash
# Aluco aktualisieren: sichern → neuen Stand holen → Images ziehen/bauen → neu starten → prüfen.
#   scripts/update.sh            neuester Release-Stand von main
#   scripts/update.sh v0.2.0     bestimmte Version (Tag)
# Bei Problemen zurück (Reihenfolge wichtig, siehe docs/operations.md):
#   Geräte freigeben, dann
#   git checkout <vorheriger Tag> && docker compose build aluco
#   scripts/restore.sh backups/<Sicherung von vor dem Update>
set -euo pipefail

cd "$(dirname "$0")/.."
TARGET="${1:-main}"
[[ "$TARGET" =~ ^(main|v[0-9]+\.[0-9]+\.[0-9]+)$ ]] || { echo "Ziel: main oder vX.Y.Z" >&2; exit 1; }
[[ -z "$(git status --porcelain --untracked-files=no)" ]] \
  || { echo "update: lokale Änderungen im Repo – erst klären (git status)" >&2; exit 1; }

# Bricht ein späterer Schritt ab: sagen, in welchem Zustand das System ist.
hint=""
trap '[[ $? == 0 || -z "$hint" ]] || echo "update: abgebrochen. $hint" >&2' EXIT

before=$(git describe --tags --always)
profiles=()
grep -qx caddy <<<"$(docker compose --profile https ps --services --status running 2>/dev/null)" \
  && profiles=(--profile https)

echo "1/5 Sicherung …"
code=0
scripts/backup.sh || code=$?
# 3: keine Datenbank im Datenordner. Meist ist es der falsche Ordner; nur wer weiß, dass Aluco noch
# nie lief, soll ohne Sicherung weitermachen können.
if [[ $code == 3 && "${ALUCO_UPDATE_WITHOUT_BACKUP:-}" == 1 ]]; then
  echo "    Weiter ohne Sicherung (ALUCO_UPDATE_WITHOUT_BACKUP=1)."
elif [[ $code == 3 ]]; then
  echo "update: abgebrochen, nichts geändert. Nur wenn Aluco hier noch nie lief:" \
    "ALUCO_UPDATE_WITHOUT_BACKUP=1 scripts/update.sh $TARGET" >&2
  exit 3
elif [[ $code != 0 ]]; then
  exit "$code"
fi

echo "2/5 Neuen Stand holen ($TARGET) …"
git fetch --tags --quiet origin
if [[ "$TARGET" == main ]]; then
  git checkout --quiet main
  git merge --ff-only --quiet origin/main
else
  git checkout --quiet "$TARGET"
fi
after=$(git describe --tags --always)
echo "    $before → $after"
if [[ "$before" == "$after" ]]; then
  echo "    Bereits aktuell."
fi

echo "3/5 Images aktualisieren …"
hint="Die bisherige Version läuft weiter, das Repo steht aber schon auf $after. \
Ursache beheben (Meldung oben), dann erneut: scripts/update.sh $TARGET"
# Ohne aluco und aluco-web: Ihr Image gibt es nur lokal. aluco-web hat keinen eigenen
# build-Eintrag, darum würde --ignore-buildable es trotzdem laden wollen.
services=$(docker compose "${profiles[@]}" config --services)
pull=()
for s in $services; do [[ "$s" == aluco || "$s" == aluco-web ]] || pull+=("$s"); done
if (( ${#pull[@]} )); then
  docker compose "${profiles[@]}" pull --quiet --ignore-buildable "${pull[@]}"
fi
docker compose build --quiet aluco

echo "4/5 Neu starten …"
hint="Vielleicht laufen nicht alle Dienste. Zustand: docker compose ps, Logs: docker compose logs"
docker compose "${profiles[@]}" up -d --remove-orphans
hint=""

echo "5/5 Prüfen …"
for _ in $(seq 1 30); do
  state=$(docker inspect -f '{{.State.Health.Status}}' aluco-web 2>/dev/null || echo unbekannt)
  [[ "$state" == healthy ]] && break
  sleep 2
done
docker compose "${profiles[@]}" ps --format 'table {{.Name}}\t{{.Status}}'
if [[ "${state:-}" != healthy ]]; then
  echo "update: Dashboard nicht gesund ($state) – Logs: docker compose logs aluco-web" >&2
  exit 1
fi
docker image prune -f >/dev/null
echo "Fertig: $after"
