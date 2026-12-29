#!/usr/bin/env bash
# Apply/remove an IPv4 egress allowlist for one Docker container via DOCKER-USER.
# Requires Docker's iptables backend and root privileges. Does not change host OUTPUT.
set -euo pipefail

CHAIN="PURPLE_TEAM_OSINT_EGRESS"
ALLOW_TCP_PORTS="${ALLOW_TCP_PORTS:-80,443}"
REMOVE=0

if [[ "${1:-}" == "--remove" ]]; then
  REMOVE=1
  shift
fi
CONTAINER="${1:-}"
if [[ -z "$CONTAINER" ]]; then
  echo "Usage: sudo $0 [--remove] <container-id-or-name>" >&2
  exit 2
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Run this script with sudo/root; it changes Docker's DOCKER-USER chain only." >&2
  exit 1
fi
for command in docker iptables; do
  command -v "$command" >/dev/null 2>&1 || {
    echo "Required command not found: $command" >&2
    exit 1
  }
done

if ! iptables -w -nL DOCKER-USER >/dev/null 2>&1; then
  echo "DOCKER-USER chain not found. Enable Docker's iptables firewall management; this script does not support the nftables-only Docker backend." >&2
  exit 1
fi

mapfile -t CONTAINER_IPS < <(
  docker inspect -f '{{range .NetworkSettings.Networks}}{{if .IPAddress}}{{.IPAddress}}{{"\n"}}{{end}}{{end}}' "$CONTAINER" |
    sed '/^[[:space:]]*$/d'
)
if [[ "${#CONTAINER_IPS[@]}" -ne 1 || ! "${CONTAINER_IPS[0]}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  echo "Expected exactly one IPv4 address for the container; got: ${CONTAINER_IPS[*]:-none}" >&2
  exit 1
fi
CONTAINER_IP="${CONTAINER_IPS[0]}"
# Docker's Go template prints "invalid IP" for a nil net.IP unless guarded.
IPV6_ADDRESS="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{if .GlobalIPv6Address}}{{.GlobalIPv6Address}}{{end}}{{end}}' "$CONTAINER")"
# Docker may stringify an unset net.IP as the literal sentinel "invalid IP".
if [[ -n "$IPV6_ADDRESS" && "$IPV6_ADDRESS" != "invalid IP" ]]; then
  echo "Container has an IPv6 address ($IPV6_ADDRESS); disable IPv6 on its Docker network before applying this IPv4-only policy." >&2
  exit 1
fi

if [[ "$REMOVE" -eq 1 ]]; then
  iptables -w -D DOCKER-USER -s "$CONTAINER_IP/32" -j "$CHAIN" 2>/dev/null || true
  iptables -w -D INPUT -i br+ -s "$CONTAINER_IP/32" -j DROP 2>/dev/null || true
  if ! iptables -w -S DOCKER-USER | grep -Fq -- "-j $CHAIN"; then
    iptables -w -F "$CHAIN" 2>/dev/null || true
    iptables -w -X "$CHAIN" 2>/dev/null || true
  fi
  echo "Removed egress policy for $CONTAINER_IP (if present)."
  exit 0
fi

if [[ ! "$ALLOW_TCP_PORTS" =~ ^[0-9]+(,[0-9]+){0,14}$ ]]; then
  echo "ALLOW_TCP_PORTS must be a comma-separated list of 1–15 TCP ports." >&2
  exit 2
fi
IFS=',' read -r -a PORTS <<< "$ALLOW_TCP_PORTS"
for port in "${PORTS[@]}"; do
  if (( port < 1 || port > 65535 )); then
    echo "Invalid TCP port: $port" >&2
    exit 2
  fi
done

iptables -w -N "$CHAIN" 2>/dev/null || true
iptables -w -F "$CHAIN"
# Deny special-use, private, loopback, link-local, multicast and documentation ranges.
for cidr in \
  0.0.0.0/8 \
  10.0.0.0/8 \
  100.64.0.0/10 \
  127.0.0.0/8 \
  169.254.0.0/16 \
  172.16.0.0/12 \
  192.0.0.0/24 \
  192.0.2.0/24 \
  192.88.99.0/24 \
  192.168.0.0/16 \
  198.18.0.0/15 \
  198.51.100.0/24 \
  203.0.113.0/24 \
  224.0.0.0/4 \
  240.0.0.0/4; do
  iptables -w -A "$CHAIN" -d "$cidr" -j DROP
done

iptables -w -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# Permit public DNS and explicitly approved web ports only.
iptables -w -A "$CHAIN" -p udp --dport 53 -j ACCEPT
iptables -w -A "$CHAIN" -p tcp --dport 53 -j ACCEPT
iptables -w -A "$CHAIN" -p tcp -m multiport --dports "$ALLOW_TCP_PORTS" -j ACCEPT
iptables -w -A "$CHAIN" -j DROP

iptables -w -C DOCKER-USER -s "$CONTAINER_IP/32" -j "$CHAIN" 2>/dev/null ||
  iptables -w -I DOCKER-USER 1 -s "$CONTAINER_IP/32" -j "$CHAIN"
iptables -w -C INPUT -i br+ -s "$CONTAINER_IP/32" -j DROP 2>/dev/null ||
  iptables -w -I INPUT 1 -i br+ -s "$CONTAINER_IP/32" -j DROP

echo "Applied egress policy to $CONTAINER_IP."
echo "Allowed: public DNS (TCP/UDP 53) and TCP ports $ALLOW_TCP_PORTS."
echo "All other forwarded egress is dropped. Remove with: sudo $0 --remove $CONTAINER"
