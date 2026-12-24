# CLAUDE.md: GhostGate

Guide for AI coding agents (and humans) working on this repository. Organization rules:
https://github.com/H0m3Lab/.github/blob/main/STANDARDS.md
App design rules (data, login, jobs, data safety, AI, UI, deploy):
https://github.com/H0m3Lab/.github/blob/main/APP-BLUEPRINT.md

## Purpose

A Tor gateway for a home network: a SOCKS5 proxy that chosen computers may use, with an HTTPS dashboard to watch and
set it. If Tor is down, connections through it fail; they never go out directly. The
proxy is not network enforcement: only programs set up to use it go through Tor. The optional gateway container covers a
whole computer.

## Architecture

- Container `ghostgate` (`Dockerfile`, `entrypoint.sh`): runs Tor. The start-up script copies only known lines from the
  dashboard's settings file and always adds its own closing rules.
- Container `ghostgate-web` (`web/Dockerfile`, `web/app.py`): the dashboard. It talks to Tor through a control socket
  on a shared RAM volume, and to Tor's proxy over an internal network.
- Saved settings (`settings.json`) are the truth. `app.py` applies them, reads Tor back, and puts them back if Tor
  differs.
- Container `ghostgate-gateway` (`gateway/`, optional, own compose file): own address on a macvlan network, own Tor, own
  nftables rules, never forwards. It writes `status.json` to a RAM volume that the dashboard reads.
- Container `ghostgate-watch` (`watch/`, optional, own compose file): reads one rule counter from the router and writes `status.json`
  to a RAM volume for the dashboard. It has no way to change the router and must never say OK without a valid reading.
- `web/static/GhostGate-Device.ps1`: switches one Windows computer to the gateway and back.
- `web/static/GhostGate-Chrome.ps1`: the Windows launcher, downloaded from the dashboard with the server filled in.

## Stack

- Language / runtime: Python 3 standard library only, bash, plain JavaScript, Windows PowerShell 5.1
- Storage: JSON files in the config folder
- Packaging: Docker, Compose example in `docker-compose.example.yml`

## Repository layout

```
Dockerfile, entrypoint.sh, gg   the Tor container and its helper command
watch/                          the optional leak watch
web/                            the dashboard: app.py, static files, VERSION
update.sh, rollback.sh          update and go back, on the server
verify.sh, tools/               checks run after an update or rollback
tests/                          unit, HTTP, stack and Windows tests
```

## Commands

| Task | Command |
|---|---|
| Unit tests (no Tor needed) | `python -m unittest discover -s tests -p unit_test.py` |
| Leak watch tests (needs openssl) | `python -m unittest discover -s tests -p watch_test.py` |
| HTTP tests (test instance only) | `python3 tests/http_test.py <host:port> <test-passphrase>` |
| Stack tests (disposable instance only) | `tests/stack_test.sh <config-dir> <backup-dir> <lan-host> <test-passphrase>` |
| Gateway tests (disposable server only) | `tests/gateway/run.sh`, `tests/gateway/faults.sh` |
| Build and start | `docker compose up -d --build`, or `./update.sh` |

On Windows the file permission tests are skipped: run the unit tests on Linux before a release. CI runs lint, unit
tests, Docker builds and a secret scan; it never starts Tor.

## Configuration

Settings are environment variables, see `.env.example` and `docker-compose.example.yml`. After the first start the
dashboard's saved settings count, not the `.env` values for them.

## Conventions

- No outside Python packages and no outside files in the page.
- `fixed_policy()` in `web/app.py` and in `entrypoint.sh` must stay the same.
- The Chrome flags in `web/app.py` and in the launcher must stay the same (a unit test checks it).
- The gateway must keep both locks: no forwarding AND the firewall. `faults.sh` proves each one alone holds.
- Put server text on the page as text, never as HTML.

## Data safety (do not break)

- A damaged settings file is moved aside, never deleted or overwritten. Recovery is the owner's choice.
- Never say "nothing was changed" without checking the files and asking Tor.
- Settings have a format version (`SCHEMA`). A newer one is refused, not guessed.

## Security

- Never hardcode credentials or private values (real IPs, host names, domains, keys, names). Use
  placeholders like `example.com` / `192.0.2.10` in code, tests, and docs.
- The proxy is open to private networks from the settings only. The dashboard is HTTPS only, limited by address and
  Host name, with one passphrase that is set on the server.
- `sessions.json` holds hashes only and must never get into backups, exports or rollback copies.
- No request log, and never ask Tor for destinations.

## Releases

Semantic versioning. The version is in `web/VERSION`, `Dockerfile`, `gateway/Dockerfile`, `watch/Dockerfile`, `.env.example` and the
`docker-compose.*example.yml` files.
