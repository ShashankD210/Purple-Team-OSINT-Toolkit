# Restricted Docker runtime and egress policy

This optional deployment profile adds a container boundary without changing the host's general OUTPUT policy.

## What it enforces

- Runs as the invoking host user's UID/GID (non-root; defaults to 10001 when not set), with a read-only root filesystem.
- Drops all Linux capabilities, enables no-new-privileges, and applies PID/memory limits.
- Does not publish container ports.
- Disables IPv6 on the Compose network.
- Installs a per-container IPv4 rule in Docker's `DOCKER-USER` chain before running the toolkit.
- Allows established traffic, DNS (TCP/UDP 53), and TCP 80/443 to public IPv4 destinations.
- Drops traffic to private, loopback, link-local, carrier-grade NAT, documentation, benchmarking, multicast, and reserved IPv4 ranges, then drops all other forwarded egress. A source-specific `INPUT` rule also blocks connections from the container to services listening on the Docker host.

The policy applies only to the container's source IPv4 address. It filters forwarded traffic in `DOCKER-USER` and blocks that container's traffic to host services in `INPUT` on Docker bridge interfaces. It does not change the host's general `OUTPUT` chain or other containers. The policy script requires Docker's iptables firewall backend and the `DOCKER-USER` chain; it deliberately fails closed if that chain is unavailable or if the container has IPv6 enabled.

## Run

From the repository root, with Docker Compose v2 and sudo access:

```bash
bash deploy/run-hardened.sh --authorized -o /reports/report.json --html /reports/report.html full example.com
```

The wrapper builds and starts an idle container, installs the firewall rules, and only then invokes the toolkit. It removes the rules and stops the container on exit. Reports are written to the local `reports/` directory.

Optional API credentials can be exported before running the wrapper. Compose passes through `HIBP_API_KEY`, `GITHUB_TOKEN`, `SHODAN_API_KEY`, `CENSYS_API_ID`, and `CENSYS_API_SECRET`; credentials are not copied into the image.

## Limits and operator choices

- Default TCP egress is limited to 80 and 443. DNS is allowed over TCP/UDP 53. Other outbound ports are blocked.
- The active `portscan` module needs additional destination ports. If that activity is explicitly authorized, set `ALLOW_TCP_PORTS` to a comma-separated allowlist of up to 15 TCP ports before invoking the wrapper, for example `ALLOW_TCP_PORTS=80,443,8443 bash deploy/run-hardened.sh ...`. Do not broaden this list without a rules-of-engagement requirement.
- The filter is IPv4-only and the Compose network explicitly disables IPv6. If Docker reports an IPv6 address for the container, the script refuses to install the policy.
- Docker's embedded DNS may proxy resolver traffic through the host. Confirm name resolution in your Docker version and host firewall configuration before production use.
- This is a host firewall integration, not a replacement for cloud security groups, VPC egress controls, DNS policy, or monitoring. Test it on a dedicated assessment host first.
- Docker's `DOCKER-USER` chain must be available (Docker's iptables firewall management enabled). Docker installations using a pure nftables backend require an equivalent nftables policy and are not modified automatically.
- The wrapper needs sudo for firewall changes. Review the script before granting it privileges. Avoid running multiple instances simultaneously because they share a named firewall chain.

## Remove a stale rule manually

If the wrapper is interrupted before its cleanup trap runs, identify the container and remove its rule:

```bash
docker ps --filter name=purple-team-osint-recon
sudo bash ./deploy/apply-docker-egress-policy.sh --remove <container-id>
docker compose -f deploy/compose.yaml down
```
