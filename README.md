# Aerie

**A personal Security Operations Center (SOC) for your own Linux computer and home network.**

Aerie collects what your network sensors already see (Suricata, Zeek, login
and system logs), runs its own detection rules on top, and shows everything in
a native desktop app: a live feed, alerts, a world map, charts, the devices on
your network and the health of the computer itself.

It is built around one rule: **Aerie watches everything and touches nothing.**
It never scans, blocks or changes a device unless you have personally cleared
that device, it never opens a network port, and it runs without root.

> Status: under active development, built in phases (see [docs/ROADMAP.md](docs/ROADMAP.md)).
> Phases 1–3c are done. Next: learning each device's normal behaviour (3d).

---

## Contents

- [What it does](#what-it-does)
- [Design principles](#design-principles)
- [Requirements](#requirements)
- [Install](#install)
- [Quick start](#quick-start)
- [The desktop app](#the-desktop-app)
- [Command line (`soc`)](#command-line-soc)
- [Detection rules](#detection-rules)
- [Protected devices and the hands-off rule](#protected-devices-and-the-hands-off-rule)
- [Medical device safety watch and forensic cases](#medical-device-safety-watch-and-forensic-cases)
- [Device names](#device-names)
- [Router view (read-only)](#router-view-read-only)
- [Data and storage](#data-and-storage)
- [Configuration](#configuration)
- [Running at boot](#running-at-boot)
- [Raspberry Pi and other architectures](#raspberry-pi-and-other-architectures)
- [Project layout](#project-layout)
- [Development and tests](#development-and-tests)
- [Security and privacy](#security-and-privacy)
- [Roadmap](#roadmap)

---

## What it does

| | |
|---|---|
| **Collects** | Suricata `eve.json` alerts and flows, Zeek logs (conn, dns, http, ssl, notice, dhcp), `auth.log` / syslog or journald, fail2ban |
| **Detects** | SSH brute force, password spraying, a login right after failures, port scans, host sweeps, new listening ports, traffic to new countries, DNS tunnelling signs, IOC matches, router impersonation, rogue DHCP, attacks on medical devices. Each rule is tagged with its MITRE ATT&CK technique |
| **Shows** | A native desktop app with feed, alerts, map, charts, network and host panels, plus desktop notifications |
| **Names** | Every device and address, learned passively (DHCP names, mDNS, hardware vendor, TLS/DNS names), plus your own labels |
| **Protects** | Devices you mark as protected: never touched, never recorded, and an alarm if one goes offline |
| **Keeps evidence** | Forensic cases that survive data pruning and can be exported |
| **Stores sensibly** | Full detail for 14 days, daily summaries for a year, with a size cap and low-disk safeguards |

## Design principles

- **Hands off by default.** Aerie may only act on a device you have cleared by
  IP *and* exact hardware address. Network gear (router, extender) can never be
  cleared. Every action path goes through one gatekeeper (`guard.py`).
- **Passive only.** Naming, presence checks and inventory use traffic that is
  already passing by. Aerie sends nothing to a device to learn about it.
- **No network port.** The desktop app reads the local database directly.
  Nothing listens for connections.
- **No root.** The collector runs as your normal user through the `adm` and
  `systemd-journal` groups. Anything that needs root is explained and printed
  for you to run yourself, never run by Aerie.
- **Local only.** No cloud services and no lookups at runtime. GeoIP uses a
  local database file if you provide one.
- **Light and portable.** Pure Python on stock Debian packages. It runs on
  amd64, arm64 and armhf, from a laptop down to a Raspberry Pi.

## Requirements

- A Debian-based Linux: Debian 12+, Ubuntu 22.04+, Kali, Parrot Security OS,
  Raspberry Pi OS (Bookworm or later), or similar.
- Python 3.11 or newer (needed for `tomllib`).
- systemd (for running the collector at boot).
- At least one sensor. Aerie analyses logs, it does not capture packets itself:
  - [Suricata](https://suricata.io/) (`sudo apt install suricata`) — IDS alerts and flows
  - [Zeek](https://zeek.org/) — connection, DNS, TLS, HTTP and DHCP logs (used for device naming)
  - Login logs (`/var/log/auth.log` or journald) are read automatically; fail2ban is optional.

**Python packages** (all from the Debian repos, never `pip`):

| Package | Needed for |
|---|---|
| `python3-pyqt6` `python3-pyqt6.qtcharts` `python3-pyqt6.qtsvg` | the desktop app |
| `python3-pyte` | the optional terminal panel |
| `python3-maxminddb` | map and country rules (optional, with a GeoLite2 `.mmdb` file) |
| `python3-pynetgear` | router view, Netgear routers only (optional) |
| `ieee-data` | hardware vendor names from MAC addresses (optional) |

The collector itself (`soc run`) needs only the Python standard library, so a
headless sensor box doesn't need the GUI packages.

## Install

```sh
# 1. Dependencies (Debian repos)
sudo apt install python3 python3-pyqt6 python3-pyqt6.qtcharts python3-pyqt6.qtsvg \
                 python3-pyte python3-maxminddb ieee-data

# 2. Get Aerie (anywhere you like; it works from any folder)
git clone https://github.com/CaptainMurdock777/Aerie.git
cd Aerie

# 3. Check what's missing, then install for your user (no root)
scripts/soc setup --check
scripts/soc setup
```

`soc setup`:

1. Checks your Python version, the packages above, whether Suricata, Zeek and
   the login log are present and readable, your group membership, and
   lingering.
2. Writes the collector's systemd **user** service, pointing at wherever you
   cloned Aerie, then enables and starts it.
3. Adds Aerie to your desktop's app menu.

It never runs `sudo`. If something needs root, it prints the command, usually
one of these:

```sh
sudo usermod -aG adm,systemd-journal $USER   # read system logs (log out and back in after)
sudo loginctl enable-linger $USER            # start the collector at boot, before you log in
```

Options: `--check` (report only), `--no-start`, `--no-menu`, `--remove`.

To put `soc` on your PATH: `ln -s "$PWD/scripts/soc" ~/.local/bin/soc`

## Quick start

```sh
soc status          # collector, sources, rules, protected devices
soc tail -f         # live event feed
soc alerts          # open alerts
soc gui             # the desktop app (or System → Aerie in the app menu)
```

## The desktop app

A native Linux program (PyQt6) with its own window. It reads the same store
the collector writes and **opens no network port**. The collector runs on its
own; closing the app stops nothing.

**Panels.** Show and hide them from the left rail, resize them with the
splitters, and the layout is remembered.

| Panel | Shows |
|---|---|
| **Feed** | Every event as it arrives, filterable |
| **Alerts** | Open alerts by severity. Double-click for details and ack / resolve / reopen |
| **Map** | Where traffic goes. Local only: country outlines from `~/.local/share/aerie/world.geojson` (Natural Earth 110m, public domain), points need GeoLite2-City |
| **Charts** | Events per minute, protocols, top sources and top ports (last 15 min) |
| **Network** | Each device, the peers and ports it talks to, and connection counts |
| **Host** | This computer: load, CPU, memory, disk and top processes |

**Everywhere:**
- Click any address to **pivot** to every alert and event involving it.
- Right-click a device → *Name …* to label it.
- The top bar shows the protected device, the collector, events per minute and
  open alerts. Click the collector pill for **Status**: start / stop / restart,
  sources and storage. The **names** pill switches between names and raw IPs.
- The left rail also opens the **router** view and the **forensic cases** folder.
- **Desktop notifications** for new alerts at or above `[app] notify_severity`
  (default: high), and when a protected device goes offline.

**Terminal panel (F12).** A real shell on a PTY, drawn by Aerie. It follows
your Konsole profile if you have one (font, cursor, scrollback, copy-on-select,
Ctrl+Shift+C/V/T/W/F/K, Shift+←/→, Ctrl+± zoom, Shift+PgUp/PgDn) and Konsole's
defaults otherwise. It is **off by default** (`[app] terminal = true` turns it
on). Opening and closing it are written to the audit log; keystrokes are not.

## Command line (`soc`)

```
soc setup [--check|--remove]   install for this user (no root)
soc run [-v]                   the collector (normally run by systemd)
soc gui [--install]            open the desktop app / add it to the app menu
soc status                     collector, sources, rules, protected devices, host

soc tail [-f] [-s source] [--severity high] [--ip x] [-g text]
soc alerts [--all]             open alerts (or all)
soc alert <id>                 one alert with its evidence
soc ack|resolve|reopen <id…>
soc pivot <ip>                 every alert and event for one address

soc names [--all]              what each address is (devices; --all adds internet names)
soc name <ip> <name…>          your own name for a device (no name = remove)

soc protect add --ip <ip> --mac <mac>    mark a device as protected
soc protect segment <cidr>               protect a whole network segment
soc protect phrase | status

soc handsoff list              what Aerie may touch (default: nothing)
soc handsoff allow|revoke <ip> clear a device for scans/actions, or take it back
soc handsoff gear <ip>         mark network gear (never clearable)
soc handsoff trust-router      accept the router's current hardware address

soc case list | show <id> | note <id> <text> | export <id> | close <id>
soc router show | connect | forget
soc storage                    what Aerie keeps and how much disk is left
```

Every command takes `-c path/to/config.toml` to use another config.

## Detection rules

Severities: `info` < `warning` < `high` < `critical` < `protected`.
Similar alerts are merged within `[alerts] dedupe_window` (1 hour).

| Rule | Detects | MITRE ATT&CK |
|---|---|---|
| `ssh_bruteforce` | Many failed SSH logins from one source (10 in 5 min) | T1110.001 |
| `password_spray` | One source trying many user names | T1110.003 |
| `login_after_fail` | A successful login after repeated failures | T1078 |
| `port_scan` | One source hitting many ports | T1046 |
| `host_sweep` | One source touching many hosts | T1018 |
| `suricata` | Suricata IDS alerts (noisy decoder/stream classes filtered, `ET INFO` downgraded) | per signature |
| `zeek_notice` | Zeek notices (scans, password guessing, …) | T1046 / T1018 / T1110 |
| `new_listen_port` | A new listening port on this computer | — |
| `new_country` | Traffic to a country not seen in the learning period | T1071 |
| `rare_destination` | Traffic to a rarely seen network (off by default) | T1071 |
| `dns_long` | Very long DNS labels or names (tunnelling, DGA) | T1071.004 |
| `dns_volume` | Bursts of queries to one domain | T1071.004 |
| `ioc` | Domains or IPs from your IOC lists | T1071 |
| `fail2ban` | fail2ban bans, with the source's last 24 h of activity | T1110 |
| `gateway_change` | The router's hardware address changed (ARP spoofing / impersonation) | T1557.002 |
| `rogue_dhcp` | A second DHCP server on the network | T1557.003 |
| `lan_probe` | A device probing the LAN | T1046 |
| `medical_threat` | Signatures of attacks on medical devices | — |
| `medical_seen` | Medical device traffic seen on the network | — |

IOC lists are plain text files, one entry per line:
`~/.config/aerie/ioc/domains.txt` and `~/.config/aerie/ioc/ips.txt`.
Every rule can be tuned or turned off under `[rules.<name>]` in the config.

## Protected devices and the hands-off rule

**Protected devices** are things that must never be disturbed, such as a
medical device.

```sh
soc protect add --ip 192.168.1.50 --mac aa:bb:cc:dd:ee:ff
soc protect segment 192.168.1.48/29
```

- Events touching a protected device are dropped at the store. Only up/down
  changes are kept.
- Presence is checked passively only: its traffic seen by Zeek/Suricata, or a
  complete entry in this computer's ARP table. **No packet is ever sent to it.**
- If it goes offline, Aerie raises a `protected` alert (above `critical`) and a
  desktop notification.
- Scans and actions against it, or against any range or hostname that could
  include it, are refused in `guard.py`.
- No code path removes a protected entry. To remove one, edit
  `~/.config/aerie/protected.json` by hand.

**The hands-off rule** covers everything else. Aerie may scan or act only on a
device you have cleared (`soc handsoff allow <ip>`). The device is matched by IP
*and* its current hardware address, so if a different device takes over that IP,
the clearance stops applying. Routers and extenders can never be cleared. The
default list is empty.

## Medical device safety watch and forensic cases

If something on the network could endanger a medical device (router
impersonation, a second DHCP server, LAN probing, or known medical-device attack
signatures), Aerie raises an alert **and opens a forensic case** with the
evidence. It never responds on its own.

```sh
soc case                 # list cases
soc case show <id>       # evidence and timeline
soc case note <id> text  # add your own note
soc case export <id>     # write the case to ~/.local/share/aerie/cases/
```

Cases are kept outside normal pruning until you delete them.

Aerie only sees this computer's own traffic and LAN broadcasts, not everything
other devices do. For full coverage, run the sensors on a mirror/SPAN port or
on the router itself.

## Device names

Names are learned passively. Aerie never sends anything to a device to name it.

- **Local devices** (keyed by MAC, so names follow a device when DHCP gives it
  a new address): the name it announces when asking for an address (Zeek
  `dhcp.log`), mDNS `.local` names, the maker from its MAC (IEEE list,
  `ieee-data`), and names from the router's own device list if connected.
  Phones often use a *private* (randomized) MAC and are shown as such. The
  default gateway is labelled the router.
- **Internet addresses:** the TLS server name or DNS name last seen for them
  (one address can serve many sites), plus well-known DNS and time servers.
- **Your own name** (right-click → *Name …*, or `soc name`) always wins and is
  written to the audit log.
- Protected devices are never named or recorded.

## Router view (read-only)

`soc router connect` (or the router button in the app) asks for the router's
admin password once. After that, Aerie reads the router's own list of connected
devices every 5 minutes. Nothing is routed through this computer.

- **Netgear routers only for now** (needs `python3-pynetgear`). Other brands
  fail to log in with a message saying so.
- **Read-only is enforced in code:** `router.py` holds the complete list of
  requests Aerie may send. Anything else is refused before it leaves the machine.
- The password is only sent to the router you connected to: same IP *and* same
  hardware address. On another network, or if something impersonates the
  router, it is not sent.
- It is saved in `~/.config/aerie/router.json` (mode 0600, readable only by
  you). `soc router forget` deletes it.
- Most home routers only offer plain HTTP for this, so the login is only as
  private as your network.

## Data and storage

| Path | Holds |
|---|---|
| `~/.config/aerie/config.toml` | settings (optional; defaults are built in) |
| `~/.config/aerie/ioc/` | your IOC lists |
| `~/.config/aerie/protected.json`, `clearance.json` | protected and cleared devices |
| `~/.local/share/aerie/events.db` | the event store (SQLite, WAL) |
| `~/.local/share/aerie/cases/` | exported forensic cases |
| `~/.local/state/aerie/` | collector status |

All paths follow the XDG standard and respect `$XDG_CONFIG_HOME`,
`$XDG_DATA_HOME` and `$XDG_STATE_HOME`.

### Storage rules

| Kept | For |
|---|---|
| every event, in full | 14 days |
| daily traffic and DNS totals per device | 1 year |
| alerts | 1 year |
| forensic cases, audit log | until you delete them |

- Suricata's copy of connections, DNS, TLS and HTTP is not stored while Zeek
  records the same thing (the rules still see it). If Zeek stops, Suricata's copy
  is stored again.
- **5 GB cap:** past it, the oldest full events go first (never the last day),
  then the oldest totals, then the oldest alerts. Cases are never removed.
- **Disk:** alert below 10 GB free. Below 2 GB, full events are also cut to 3 days.
- `soc storage` shows what Aerie holds, plus the size of Suricata's and Zeek's own
  logs. Aerie never changes those.

## Configuration

Everything has a default. Create `~/.config/aerie/config.toml` only for what you
want to change. [`packaging/config.example.toml`](packaging/config.example.toml)
is a starting point; every key is in [`src/aerie/config.py`](src/aerie/config.py).

```toml
[sources]
suricata_eve = "/var/log/suricata/eve.json"
# zeek_dir   = "/opt/zeek/logs/current"   # found automatically if unset
auth_log     = "/var/log/auth.log"        # journald is used if this file doesn't exist

[network]
# default: every private range (10/8, 172.16/12, 192.168/16, 100.64/10, IPv6 ULA, link-local)
# local_nets = ["192.168.1.0/24"]

[store]
retention_days = 14
max_gb = 5

[app]
terminal = false          # the shell panel
notify_severity = 3       # 3 = high, 0 = never

[rules.ssh_bruteforce]
threshold = 10
window = 300
```

**Zeek's log folder** is found automatically: `/opt/zeek/logs/current`,
`/usr/local/zeek/logs/current`, `/var/spool/zeek`, `/var/log/zeek/current` or
`/var/log/zeek`, whichever exists first.

**GeoIP (optional):** put GeoLite2 `.mmdb` files in `/var/lib/GeoIP/` (or set
`[geoip]`) and install `python3-maxminddb`. No lookups are made over the internet.

## Running at boot

- **Aerie's collector** runs as a systemd *user* service with no root.
  `soc setup` installs it. It needs lingering (`sudo loginctl enable-linger $USER`)
  to start before you log in.
  Logs: `journalctl --user -u aerie-ingest`.
- **Zeek** (if installed with zeekctl under `/opt/zeek`):
  [`packaging/systemd/zeek.service`](packaging/systemd/zeek.service) and
  [`zeek-cron`](packaging/systemd/zeek-cron) are a ready-made system unit and
  cron job. Set your capture interface in `/opt/zeek/etc/node.cfg` first.
  These need root to install.
- **System-wide service (alternative):** [`packaging/debian/aerie-ingest.service`](packaging/debian/aerie-ingest.service)
  is a hardened unit for a dedicated `aerie` user with code in `/opt/aerie`, for a
  future `.deb`.

## Raspberry Pi and other architectures

Aerie is pure Python with no compiled code, and every dependency is a Debian
package built for all architectures. The same checkout runs on amd64, arm64
(Raspberry Pi 4/5 with 64-bit Raspberry Pi OS) and armhf.

On a Pi:

- Use 64-bit Raspberry Pi OS (Bookworm or later). A Pi 4 with 4 GB or more is
  comfortable.
- Suricata is in the Raspberry Pi OS repos. Zeek packages for arm64 are available
  from the [Zeek project](https://zeek.org/get-zeek/) (openSUSE build service).
- For a headless sensor, run only the collector (`soc setup --no-menu`) and use
  the CLI over SSH. The GUI packages aren't needed.
- Consider lowering `[store] max_gb` on small SD cards.

## Project layout

```
src/aerie/
  daemon.py        the collector: tails sources, runs rules, stores, prunes
  parsers/         suricata, zeek, syslog / auth / journald, fail2ban
  rules/           detection engine (engine.py) and medical safety watch (safety.py)
  store.py         SQLite event store
  storage.py       retention tiers, daily totals, size cap, disk watch
  guard.py         protected devices and the hands-off rule (every action goes through it)
  cases.py         forensic cases
  names.py         passive device and address naming
  router.py        read-only router view
  protected.py     passive presence watch
  enrich.py        GeoIP, IOC lists, local networks
  hoststate.py     this computer's CPU, memory, processes, ports
  service.py       read/act API shared by the CLI, the desktop app and (Phase 5) MCP
  setup.py         `soc setup`
  cli.py           the `soc` command
  gui/             desktop app (PyQt6): panels, charts, map, dialogs, terminal
tests/             unit tests and fixtures
docs/ROADMAP.md    phases and design decisions
packaging/         systemd units, example config
scripts/soc        run the CLI from the source tree
```

## Development and tests

```sh
python3 -m unittest discover -t . -s tests
```

GUI tests are skipped automatically when PyQt6 isn't installed. Test data uses
documentation addresses (`192.0.2.x`, `198.51.100.x`, `203.0.113.x`) and made-up
MAC addresses only.

Contributions should keep the principles above: standard library first, Debian
packages only, no network listeners, no root, and nothing tied to one machine,
architecture or network.

## Security and privacy

- Aerie's data stays on your computer. Nothing is sent anywhere.
- The desktop app has no network listener. The future AI/MCP interface (Phase 5)
  will use stdio for local clients, with per-client tokens and an audit trail.
- Every change you make (labels, clearances, acks, router connect/forget,
  terminal open/close) is written to the audit log.
- Aerie never changes firewall, router, DNS/DHCP or system settings.

## Roadmap

| Phase | What | State |
|---|---|---|
| 1 | Ingest, event store, rules engine, CLI | done |
| 2 / 2b | Native desktop app | done |
| 3a | Hands-off rule, medical safety watch, forensic cases | done |
| 3b | Router view, read-only | done |
| 3c | Storage rules | done |
| 3d | Learn each device's normal, flag the unusual | next |
| 3 | Network inventory, device controls, adverse-activity warnings | |
| 4 | Tool integrations: nmap diffing, lynis, rkhunter/chkrootkit, whois | |
| 5 | MCP for approved AI, confirm-mode active response, agentic-attack detection, honeypots | |

Details and design decisions: [docs/ROADMAP.md](docs/ROADMAP.md).
