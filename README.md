# Kernelis

Kernelis is the server agent of [Axioryn](https://axioryn.com), the AI security on-call for Linux servers.
It runs on each server you monitor, reads what is happening there, and sends it to your Axioryn
server. It is open source so you can read exactly what runs on your machines before you install it.

- **Read-only.** It never restarts, reconfigures or patches your apps, and takes no commands: there is no shell and no command channel.
- **No inbound ports.** Its local ports listen on `127.0.0.1` only (19100 and 18429). It only sends, over HTTPS.
- **Secrets are masked on the host**, before a log line leaves the server ([collectors/masking.py](collectors/masking.py)). Masking covers known key and password patterns; a secret an app writes in an unusual format can slip through, so `--no-logs` turns log samples off.
- **Bounded.** All of its services share one systemd slice: at most 15% of RAM (256 MB to 3 GB) and a
  quarter of the CPUs, enforced by the kernel. If it runs out, the agent slows down, not your apps.
- **Signed updates.** Servers upgrade themselves only to a release signed with the release key
  ([sign-release.sh](sign-release.sh)), so a compromised Axioryn server cannot push code to them.
  The key's fingerprint is pinned in install.sh; see [Verify before you install](#verify-before-you-install).
- **Leaves your own monitoring alone.** Its units and ports have their own names. If your own
  node_exporter, Prometheus or vmagent is running, the installer says so and does not touch it.

## What it installs

| Component | What it does |
|---|---|
| node_exporter (`kernelis-node-exporter`, `127.0.0.1:19100`) | CPU, memory, disk, network, plus the collectors' text files |
| vmagent (`kernelis-vmagent`, `127.0.0.1:18429`) | Scrapes the local exporters and pushes to Axioryn. While Axioryn is unreachable it buffers on disk (about 1 GB, only with 22 GB or more free), otherwise in memory |
| collectors (Python 3.7 or newer, standard library only) | The checks below, every minute, every 6 hours or daily |
| Trivy client (optional) | Vulnerabilities in app dependencies and container images; the database stays on the Axioryn server |
| Traffic counters (off by default, `--app-traffic`) | Two nftables tables named `kernelis_traffic` that count each Docker container's internet traffic apart from the calls between containers. They only count: nothing is blocked, changed or logged. Needs the `nft` command, which the installer does not install; `--no-app-traffic` and `--uninstall` remove the tables |

Third-party binaries are pinned by version and sha256 in [install.sh](install.sh). All units are named
`kernelis-*` and run in `kernelis.slice`. New installs use `/opt/kernelis`, `/etc/kernelis`,
`/var/lib/kernelis` and the system user `kernelis`.

## What it collects

| Collector | Every | What |
|---|---|---|
| [git_version.py](collectors/git_version.py) | minute | Commit, branch and tag of the apps' git checkouts, and when they changed. Never the remote URL |
| [ssh_login.py](collectors/ssh_login.py) | minute | SSH logins and failures, new source addresses, sudo use |
| [host_security.py](collectors/host_security.py), [firewall.py](collectors/firewall.py) | minute | Listening ports and whether the firewall exposes them, plainly suspicious processes (miners, reverse shells, programs in /tmp), changes to SSH keys, sudoers, cron and systemd files (hashes only) |
| [connections.py](collectors/connections.py), [connwatch.py](collectors/connwatch.py) | minute / every 2 s | Which program connects to which address and port, and the DNS names of the public addresses it calls, read from DNS answers. Names of addresses the server did not connect to are never sent. Each container's own network addresses are read from `/proc`, only to tell which container is at the other end of a connection. Off with `--no-containers` or `--no-security` |
| [processes.py](collectors/processes.py) | minute | The top 10 process groups by CPU, memory and disk I/O, merged by program name; and restarts of the agent's own services |
| [docker_containers.py](collectors/docker_containers.py) | minute | Container state, health, restarts, exit code / OOM, CPU, memory, network. GET requests to the local Docker API only; no labels other than the Compose / Coolify project and service |
| [app_traffic.py](collectors/app_traffic.py) | minute | Only with `--app-traffic`: bytes each Docker container exchanged with the internet and with the proxy in front of it. Reads counters, never packets |
| [http_access.py](collectors/http_access.py) | minute | Request counts, latency and status per app from the proxy's access log (nginx, Apache, Traefik, Caddy, HAProxy, Envoy). Query strings, bodies, User-Agent and Referer are never kept; ids in paths are replaced |
| [app_logs.py](collectors/app_logs.py) | minute | Error lines of every app (journald, Docker, open log files), counted by fingerprint; a few masked samples are sent |
| [local_backup.py](collectors/local_backup.py) | minute | Age and size of the newest local backup file |
| [chain_rpc.py](collectors/chain_rpc.py) | minute | Substrate nodes: heights, peers, sync, missed slots. Read-only RPC on `127.0.0.1:9944` |
| [vulns.py](collectors/vulns.py) | 6 hours | Pending security updates from the system package manager, OS support end, reboot needed |
| [app_vulns.py](collectors/app_vulns.py) | day | App dependencies, running programs and container images, through the Trivy client |

## Install

See every change first, without root. `--plan` lists the files, units, user, local ports and
outbound endpoints it would create, checks for conflicts, and changes nothing. `--preview-data` runs
the collectors once and prints what would be sent, and sends nothing:

```bash
curl -fsSL https://<your Axioryn domain>/install.sh | bash -s -- --plan
curl -fsSL https://<your Axioryn domain>/install.sh | bash -s -- --preview-data
```

In Axioryn, an organisation admin finds the ingest token in Settings. On the server:

```bash
curl -fsSL https://<your Axioryn domain>/install.sh | sudo bash -s -- --token <ingest token>
```

Or from a checkout of this repository:

```bash
sudo bash install.sh --url https://<your Axioryn domain> --token <ingest token>
```

Run it again to upgrade (settings are kept). Before changing anything it checks the OS, memory,
disk, connectivity and its ports, and stops with nothing changed if a port is taken by something
else. `--uninstall` removes only what the installer created (it keeps a manifest) and prints what it
removed and what it kept. `--no-logs`, `--no-ssh`, `--no-containers`, `--no-http`, `--no-trivy` and
`--no-auto-update` turn those parts off; `--profile minimal` turns off all but host metrics, packages and
the security checks. `--plan` shows what a set of options would change. All
options are listed at the top of [install.sh](install.sh). It needs root, systemd, curl and Python 3.7 or newer at `/usr/bin/python3`.

On an installed server: `sudo kernelis-update` upgrades now, `sudo kernelis-preview` shows what is
sent, `journalctl -u kernelis-update` shows the upgrade history.

Measure what it costs on your own hardware (CPU, memory, disk I/O and bytes sent by `kernelis.slice`):

```bash
sudo bash bench.sh 60
```

Debug the collectors locally:

```bash
sudo /usr/bin/python3 /opt/kernelis/farsight/run.py -c /etc/kernelis/farsight.json --only host_security --print
```

## Names you will see

Metrics are `axioryn_*`, units are `kernelis-*`, and files live in `/opt/kernelis`, `/etc/kernelis`
and `/var/lib/kernelis`. Servers installed under the agent's earlier name are moved there on their
next upgrade (settings, token and buffered data are kept); if a move is not possible the agent keeps
running where it is and reports `axioryn_agent_legacy_layout 1`. "titan" in comments is the Axioryn
server.

## Verify before you install

The release key's fingerprint is:

```
SHA256:On9HNSBJyP4n4JWH7c8mjP4BFP7rumi910CfPH+8pCw
```

1. Check the key in this repository against it:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/xerosumio/kernelis/main/collectors/release.pub -o release.pub
   awk '{print $3, $4}' release.pub | ssh-keygen -lf -
   # 256 SHA256:On9HNSBJyP4n4JWH7c8mjP4BFP7rumi910CfPH+8pCw no comment (ED25519)
   ```
2. Download the release list, its signature and install.sh from your Axioryn server, and check the signature (OpenSSH 8.1+):
   ```bash
   for f in kernelis-release.txt kernelis-release.txt.sig install.sh; do curl -fsSLO https://<your Axioryn domain>/farsight/$f; done
   ssh-keygen -Y verify -f release.pub -I kernelis-release -n kernelis-agent -s kernelis-release.txt.sig < kernelis-release.txt
   ```
3. Check install.sh against the signed list. The two hashes must be equal:
   ```bash
   grep ' install.sh$' kernelis-release.txt; sha256sum install.sh
   ```
4. Read it, then install. `--require-signed` stops with nothing changed if any collector downloaded from the server does not match the signed list:
   ```bash
   sudo bash install.sh --url https://<your Axioryn domain> --token <ingest token> --require-signed
   ```

Use `/farsight/install.sh`: the copy at `/install.sh` has your server's address filled in, so its hash differs.

A `release.pub` downloaded from the server is only kept if it matches the pinned fingerprint, and
`kernelis-update` checks it again before every upgrade.

## Releases

`collectors/kernelis-release.txt` lists the sha256 of `install.sh` and of every file it installs, and
`kernelis-release.txt.sig` signs it (`ssh-keygen -Y`, identity `kernelis-release`, namespace `kernelis-agent`). Check that the files in a
checkout are the signed release:

```bash
bash sign-release.sh --check
```

## Tests

```bash
python3 -m pytest tests
```

## Security

Please report vulnerabilities privately, see [SECURITY.md](SECURITY.md).

## License

[Apache License 2.0](LICENSE).
