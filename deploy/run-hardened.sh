#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
COMPOSE=(docker compose -f "$ROOT_DIR/deploy/compose.yaml")
POLICY="$ROOT_DIR/deploy/apply-docker-egress-policy.sh"
CONTAINER_ID=""

if [[ "$#" -eq 0 ]]; then
  echo "Usage: $0 --authorized [global options] <module> <target> [module options...]" >&2
  exit 2
fi
command -v docker >/dev/null 2>&1 || { echo "Docker is required." >&2; exit 1; }
command -v sudo >/dev/null 2>&1 || { echo "sudo is required to install the container egress policy." >&2; exit 1; }

export PUID="${PUID:-$(id -u)}"
export PGID="${PGID:-$(id -g)}"
if [[ ! "$PUID" =~ ^[0-9]+$ || ! "$PGID" =~ ^[0-9]+$ ]] || (( 10#$PUID == 0 )); then
  echo "PUID and PGID must be numeric, and PUID must identify a non-root user." >&2
  exit 2
fi
mkdir -p "$ROOT_DIR/reports"
cleanup() {
  if [[ -n "$CONTAINER_ID" ]]; then
    sudo bash "$POLICY" --remove "$CONTAINER_ID" || true
  fi
  "${COMPOSE[@]}" down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

"${COMPOSE[@]}" up -d --build
CONTAINER_ID="$("${COMPOSE[@]}" ps -q osint-recon)"
if [[ -z "$CONTAINER_ID" ]]; then
  echo "Could not determine the running container ID." >&2
  exit 1
fi

# Install the filter before invoking the toolkit inside the container.
sudo bash "$POLICY" "$CONTAINER_ID"
"${COMPOSE[@]}" exec -T osint-recon python /app/osint_recon.py "$@"
