#!/usr/bin/env bash
# Prüft, ob alle festgelegten Images (Dockerfile, Compose) für jede Zielplattform existieren.
# Schützt davor, dass ein Update (z. B. Dependabot) ein Image ohne arm64 (Raspberry Pi) einzieht.
#   scripts/check-platforms.sh                       prüft linux/amd64 und linux/arm64
#   PLATFORMS="linux/arm64" scripts/check-platforms.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PLATFORMS=${PLATFORMS:-"linux/amd64 linux/arm64"}

images=$(grep -hoE '[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}' \
  Dockerfile compose*.yaml ci/*.yaml | sort -u)
[[ -n "$images" ]] || { echo "FEHLER: keine festgelegten Images gefunden" >&2; exit 1; }

failed=0
for image in $images; do
  manifest=$(docker buildx imagetools inspect --raw "$image")
  for platform in $PLATFORMS; do
    os=${platform%%/*} arch=${platform#*/}
    if jq -e --arg os "$os" --arg arch "$arch" \
      '.manifests // [] | any(.platform.os == $os and .platform.architecture == $arch)' \
      <<<"$manifest" >/dev/null; then
      echo "  ✓ $platform  ${image%@*}"
    else
      echo "  ✗ $platform  ${image%@*} – fehlt (Digest muss auf eine Multi-Plattform-Liste zeigen)" >&2
      failed=1
    fi
  done
done
exit "$failed"
