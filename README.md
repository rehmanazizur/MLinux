# MLinux

A web-driven control plane for managing a fleet of **Linux machines across
different distributions**. Connect over SSH, discover each host's distro and
package manager, scan for updates and known vulnerabilities, plan upgrades that
minimise downtime, execute them with live streaming output, and search &
install applications with default or advanced options.

```
        ┌──────────────┐      SSH (key / password, sudo)      ┌────────────┐
        │  Browser UI  │◄──►  FastAPI  ──────────────────────►│ Ubuntu     │
        │  (dashboard) │      control    asyncssh              │ Rocky/RHEL │
        └──────────────┘      plane      ───────────────────►  │ openSUSE   │
                                                                │ Arch/Alpine│
                                                                └────────────┘
```

## Features

| Capability | Details |
|---|---|
| **Multi-distro** | Auto-detects `apt` (Debian/Ubuntu), `dnf`/`yum` (RHEL/Fedora/Rocky/Alma/Amazon), `zypper` (openSUSE/SLES), `pacman` (Arch), `apk` (Alpine). |
| **Connectivity** | SSH key **or** password auth per host, optional `sudo` privilege escalation with password. |
| **Update scan** | Lists available package updates per host and flags the security ones. |
| **Vulnerabilities** | Correlates CVEs / security advisories from the distro's own security metadata (dnf `updateinfo`, apt security origin, zypper patches, `arch-audit`). |
| **Health / log diagnostics** | Scans each host's logs (journald, dmesg, syslog) plus systemd state and disk usage, and classifies anything that threatens stability — failed services, kernel/driver faults, out-of-memory kills, filesystem I/O errors, full disks, crashes — into ranked findings with a per-host risk level and fleet summary. |
| **Minimal-downtime planning** | Orders hosts into phases: canaries first, rolling batches that never take a whole replica *group* down at once, or security-first / all-at-once. Estimates per-phase downtime and total wallclock. |
| **Execution** | Runs updates/upgrades as background jobs with **live output streaming** over WebSocket, optional reboot handling, and automatic re-scan afterwards. |
| **App search & install** | Search a host's repositories (names **and** descriptions); install with a **default** one-click path or **advanced** options (pin version, enable repo, skip recommends, reinstall, allow downgrade, dry-run, extra flags). |
| **Upload & install your own packages** | Upload a `.deb`/`.rpm`/`.apk`/`.pkg.tar.*`; MLinux **security-scans** it (format validation, `.deb` maintainer-script heuristics, ClamAV if present), shows findings, and requires a **disclaimer acknowledgement** before install. Accepted packages are copied over SFTP and installed on the selected hosts. |
| **Scheduled maintenance windows** | Cron-based **auto-upgrades** (UTC) targeting all hosts / a group / a selection, with the same strategy + reboot controls. A background scheduler fires jobs when due; "Run now" for on-demand. |
| **Rollback** | A **restore point** (pre-upgrade package versions) is captured automatically before every real upgrade; one click downgrades those packages back (`apt --allow-downgrades`, `dnf downgrade`, `zypper --oldpackage`, `pacman -U` from cache, `apk` pin). |
| **SSH self-test** | One-click connectivity check per host (and on the add-host form before saving): latency, distro facts, and whether `sudo` works. |
| **Interactive terminal** | Open a live in-browser **SSH shell** to any host (a real PTY over WebSocket) — plus **Run script** (ad-hoc shell script on selected hosts, streamed) and **Reboot** actions. |
| **Per-host actions menu** | Each host has an **Actions** menu: scan, test, SSH, run script, reboot, edit, and **remove**. |

## Install (lightweight)

One isolated venv, wheels only, a single launcher on your PATH — no admin, quick.

**Linux / macOS**
```bash
./install.sh              # install + `mlinux` launcher
./install.sh --service    # also run as a systemd user service (auto-start)
./install.sh --uninstall
```

**Windows (PowerShell)**
```powershell
powershell -ExecutionPolicy Bypass -File install.ps1            # install + `mlinux` launcher
powershell -ExecutionPolicy Bypass -File install.ps1 -Service   # also auto-start at logon
powershell -ExecutionPolicy Bypass -File install.ps1 -Uninstall
```

Or with pipx (any OS): `pipx install .`  ·  Or a plain venv: `pip install .`

## Quick start

```bash
# Import your machines from an inventory...
mlinux --import inventory.example.yaml
# ...or just start and add hosts from the UI
mlinux
```
(If you didn't run an installer: `pip install -r requirements.txt` then
`python -m mlinux`.)

Then open <http://127.0.0.1:8760> and click **+ Add host** to connect a machine.

## Scheduling & rollback

* **Schedules** tab → *New schedule*. Cron is `min hour day-of-month month
  day-of-week` in **UTC**. Examples: `0 2 * * 0` (Sundays 02:00), `30 3 * * *`
  (daily 03:30), `0 */6 * * *` (every 6h). Target all hosts, a group, or the
  hosts you selected in Fleet. Use *Dry run* to log without changing anything,
  or *Run now* to fire immediately.
* **Rollback** tab lists restore points captured before each real upgrade. Click
  *Roll back* to downgrade those packages to their pre-upgrade versions.
  Note: rollback depends on the old package still being available (distro repo
  or local cache) — `dnf`/`pacman` are the most reliable; keep package caches.

### Typical workflow

1. **Fleet** → *Scan all* to discover distros, updates and CVEs.
2. **Vulnerabilities** → review CVEs across the fleet, sorted by severity.
3. **Plan & Upgrade** → choose a strategy (rolling / security-first), *Build
   plan*, review phases & estimated downtime, then *Dry run* or *Execute*.
4. **Apps** → pick a host, search (e.g. `nginx`), and install with default or
   advanced options.
5. **Jobs** → tail live output of any scan / upgrade / install.

## Configuration

Environment variables (all optional):

| Var | Default | Meaning |
|---|---|---|
| `MLINUX_HOST` / `MLINUX_PORT` | `127.0.0.1` / `8760` | Web bind address |
| `MLINUX_DATA_DIR` | `~/.mlinux` | SQLite DB + state |
| `MLINUX_SSH_TIMEOUT` | `20` | SSH connect timeout (s) |
| `MLINUX_SCAN_CONCURRENCY` | `8` | Hosts scanned in parallel |

## How minimal-downtime planning works

Each host may declare a `group` (replica set), a `role`, and a `canary` flag.
The planner:

1. **Prioritises** hosts — by CVE severity (`security_first`) or by security /
   update count.
2. Puts **canaries** in the opening phase so a bad patch is caught before it
   reaches the fleet.
3. Packs the rest into **rolling batches** where no more than
   `max_group_parallel` members of the same `group` are updated together —
   keeping the service available.
4. Estimates per-host apply time and **service downtime** (reboot vs. service
   restart) and sums phase durations into a total wallclock estimate.

Hosts without a `group` carry no availability constraint and can update freely.

## Security notes

* Host credentials are stored in the local SQLite DB (`~/.mlinux`). Protect that
  directory; prefer key auth and `NOPASSWD` sudo scoped to package operations.
* `known_hosts` verification is set to trust-on-first-use for ease of setup —
  tighten `ssh_client.py` for production (pin host keys).
* Bind to `127.0.0.1` (default) or put the dashboard behind an authenticating
  reverse proxy before exposing it.

## Architecture

```
mlinux/
  api.py         FastAPI: REST + WebSocket + serves the SPA
  jobs.py        Background job manager, executor, live streaming
  scanner.py     Connect → detect → list updates → correlate CVEs
  planner.py     Minimal-downtime phase planner
  health.py      Log collection + instability classification
  scheduler.py   Cron matcher + maintenance-window auto-upgrade loop
  packages.py    Package-manager adapters (apt/dnf/zypper/pacman/apk)
  pkgscan.py     Offline security scanner for uploaded package files
  distro.py      /etc/os-release detection → package manager
  ssh_client.py  asyncssh transport + interactive PTY shell
  apps.py        Live application search
  inventory.py   YAML inventory import
  db.py          SQLite persistence
  models.py      Pydantic domain models
web/             Single-page dashboard (vanilla JS, no build step)
```

## Supported

Targets must use one of the five supported package managers: `apt`, `dnf`/`yum`,
`zypper`, `pacman`, or `apk`. Connectivity is over SSH (key or password) with
optional `sudo` escalation.
