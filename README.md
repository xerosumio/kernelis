# Kernelis

Kernelis is the server agent of [Axioryn](https://axioryn.com), the AI security on-call for Linux servers.
It runs on each server you monitor, reads what is happening there, and sends it to your Axioryn
server. It is open source so you can read exactly what runs on your machines before you install it.

- **Read-only.** It never restarts, reconfigures or patches anything on the server.
- **No inbound ports.** Everything it runs listens on `127.0.0.1` only. It only sends, over HTTPS.
- **Secrets are masked on the host**, before a log line leaves the server ([collectors/masking.py](collectors/masking.py)).
- **Bounded.** All of its services share one systemd slice: at most 15% of RAM (256 MB to 3 GB) and a
  quarter of the CPUs, enforced by the kernel. If it runs out, the agent slows down, not your apps.
- **Signed updates.** Servers upgrade themselves only to a release signed with the release key
  ([sign-release.sh](sign-release.sh)), so a compromised Axioryn server cannot push code to them.

## What it installs

| Component | What it does |
|---|---|
| node_exporter (`127.0.0.1:9100`) | CPU, memory, disk, network, plus the collectors' text files |
| vmagent (`127.0.0.1:8429`) | Scrapes the local exporters and pushes to Axioryn. While Axioryn is unreachable it buffers on disk (about 1 GB, only with 22 GB or more free), otherwise in memory |
| collectors (Python 3, standard library only) | The checks below, every minute, every 6 hours or daily |
| Trivy client (optional) | Vulnerabilities in app dependencies and container images; the database stays on the Axioryn server |
| Beyla (off by default, `--api`) | API statistics through eBPF, for apps with no proxy in front |

Third-party binaries are pinned by version and sha256 in [install.sh](install.sh).

## What it collects

| Collector | Every | What |
|---|---|---|
| [git_version.py](collectors/git_version.py) | minute | Commit, branch and tag of the apps' git checkouts, and when they changed. Never the remote URL |
| [ssh_login.py](collectors/ssh_login.py) | minute | SSH logins and failures, new source addresses, sudo use |
| [host_security.py](collectors/host_security.py), [firewall.py](collectors/firewall.py) | minute | Listening ports and whether the firewall exposes them, plainly suspicious processes (miners, reverse shells, programs in /tmp), changes to SSH keys, sudoers, cron and systemd files (hashes only) |
| [processes.py](collectors/processes.py) | minute | The top 10 process groups by CPU, memory and disk I/O, merged by program name; and restarts of the agent's own services |
| [docker_containers.py](collectors/docker_containers.py) | minute | Container state, health, restarts, exit code / OOM, CPU, memory, network. GET requests to the local Docker API only; no labels other than the Compose / Coolify project and service |
| [http_access.py](collectors/http_access.py) | minute | Request counts, latency and status per app from the proxy's access log (nginx, Apache, Traefik, Caddy, HAProxy, Envoy). Query strings, bodies, User-Agent and Referer are never kept; ids in paths are replaced |
| [app_logs.py](collectors/app_logs.py) | minute | Error lines of every app (journald, Docker, open log files), counted by fingerprint; a few masked samples are sent |
| [local_backup.py](collectors/local_backup.py) | minute | Age and size of the newest local backup file |
| [chain_rpc.py](collectors/chain_rpc.py) | minute | Substrate nodes: heights, peers, sync, missed slots. Read-only RPC on `127.0.0.1:9944` |
| [vulns.py](collectors/vulns.py) | 6 hours | Pending security updates from the system package manager, OS support end, reboot needed |
| [app_vulns.py](collectors/app_vulns.py) | day | App dependencies, running programs and container images, through the Trivy client |

## Install

In Axioryn, an organisation admin finds the ingest token in Settings. On the server:

```bash
curl -fsSL https://<your Axioryn domain>/install.sh | sudo bash -s -- --token <ingest token>
```

Or from a checkout of this repository:

```bash
sudo bash install.sh --url https://<your Axioryn domain> --token <ingest token>
```

Run it again to upgrade (settings are kept); `--uninstall` removes everything it installed. All options
are listed at the top of [install.sh](install.sh). It needs root, systemd, curl and python3.

Debug the collectors locally:

```bash
sudo /usr/bin/python3 /opt/huluwa/farsight/run.py -c /etc/huluwa/farsight.json --only host_security --print
```

## Names you will see

Kernelis started inside an internal project, and its wire format kept the old names: metrics are
`huluwa_*`, files live in `/opt/huluwa`, `/etc/huluwa` and `/var/lib/huluwa`, systemd units are
`huluwa-*`. "titan" in comments is the Axioryn server. Renaming them would break every installed agent,
so they stay.

## Releases

`collectors/release.txt` lists the sha256 of `install.sh` and of every file it installs, and
`release.txt.sig` signs it (`ssh-keygen -Y`, namespace `huluwa-agent`). Check that the files in a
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
