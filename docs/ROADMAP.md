# Aerie roadmap

Build in phases. Finish each one, show it working, then stop and wait.

| Phase | What | State |
|---|---|---|
| 1 | Ingest, event store, rules engine, CLI. Suricata, Zeek and auth sources live | done |
| 2 | Live dashboard: feed, charts, map, alert pivot, embedded terminal | done (browser UI, retired by 2b) |
| **2b** | **Native desktop app** replaces the browser dashboard | done |
| **3a** | **Hands-off rule, medical safety watch, forensic cases** | done |
| **3b** | **Router view, read-only** (Netgear for now) | done |
| **3c** | **Storage rules**: duplicates skipped, daily totals, retention tiers, size cap, low-disk alert | done |
| **3p** | **Portable install**: `soc setup`, no machine-specific paths, any architecture (amd64, arm64, armhf) | done |
| 3d | Learn each device's normal from the daily totals (needs ~2 weeks of them), flag the unusual | next |
| 3 | Network inventory, device controls, adverse-activity warnings | after 3d |
| 4 | Tool integrations: nmap diffing, lynis, rkhunter/chkrootkit, whois | |
| 5a | MCP read tools for approved AI | |
| 5b | Active response in CONFIRM mode | |
| 5c | Automation / agentic-attack detection | |
| 5d | MCP action tools (each off until enabled) | |
| 5e | Deception layer (honeypots), original code | |

## Changes to the original spec (decided 2026-12-09)

- **Native app, no browser (2b).** Aerie's UI is a stand-alone PyQt6 program
  with its own window and an entry in the desktop's app menu. It reads the same
  service layer (`src/aerie/service.py`) the collector writes to. The FastAPI
  dashboard, its `aerie-web` user service, token login and port 8787 are
  removed. Nothing listens on a network port for the UI.
- **Terminal.** Follows the Konsole profile when there is one (font, cursor,
  scrollback, shortcuts), recoloured to the Aerie palette; Konsole's defaults
  otherwise. Wayland
  does not allow embedding a real Konsole window, so Aerie draws its own
  terminal on a real PTY (Debian `python3-pyte`). Still off by default
  behind `[app] terminal`, sessions audit-logged (open/close, never keystrokes).
- **Remote viewing.** The original spec allowed the dashboard over Tailscale.
  A native window is local only. Remote access returns, if wanted, through
  the Phase 5a MCP/REST surface (localhost or Tailscale, token).
- **MCP for approved AI (5a/5d).** Already in the spec. Addition: "approved"
  means an allow-list of named AI clients, each with its own token, so the
  audit log records which AI called what, and any one can be revoked.
  Local clients on this machine use stdio (no port at all). A Tailscale-bound
  endpoint is only opened if a remote AI client needs it.
- **Host-sweep noise.** "Host sweep" alerts for this laptop's own :443
  browsing are reworked in Phase 3 under "device scanning the LAN".

## Medical device safety (decided 2026-12-10)

- **Hands off by default.** A medical device on the network (for example a
  pacemaker monitor) does not need to be identified for this to protect it. Aerie may scan or act only on a device the user has
  personally cleared, matched by IP and exact hardware address. Network gear
  (router, extender) can never be cleared. Enforced in `guard.py`; every future
  action path must call `check_scan` / `check_action`.
- **Watch and record.** `rules/safety.py` looks for router impersonation, a
  second DHCP server, LAN probing and medical-device attack signatures.
  `cases.py` keeps the evidence, outside normal pruning. It never responds.

## Storage (decided 2026-12-11)

- **Keep detail short, summaries long.** Full events 14 days; daily totals per
  device (traffic per peer and port, DNS per name) and alerts 1 year; cases and
  the audit log until the user deletes them. `storage.py`.
- **No double storage.** Suricata's flow/DNS/TLS/HTTP copies are not stored
  while Zeek is producing the same kind; the rules still see them.
- **Cap and disk.** 5 GB cap on Aerie's data, oldest full events first, cases
  never. Alert under 10 GB free disk; under 2 GB, full events cut to 3 days.
- **Not Aerie's to change.** Suricata's own logs (`/var/log/suricata`, rotated
  by logrotate) are shown in `soc storage` but never touched: changing them is
  a system change, explained to the user first.
- **"Only store the abnormal"** becomes: after 14 days only the daily totals of
  normal traffic remain, while alerts and cases keep the abnormal in full.
  Learning what is normal per device is Phase 3d, built on those totals.
## Router (decided 2026-12-10)

- Control the router from Aerie without routing traffic through it, at no cost.
  Step 1 (`router.py`) is read-only, enforced by a fixed list of requests.
- Step 2, not built: block/unblock one cleared device, user click + confirm +
  undo, through `guard.check_action`. Never network gear (router, extender).
  Not on any router that needs remote management open to the internet for it.
- Other router brands can be added behind the same read-only list of requests.

## Portable install (decided 2026-12-22)

- **Any machine, any architecture.** Aerie is pure Python on Debian packages
  that exist for amd64, arm64 and armhf, so the same checkout runs on a laptop
  or a Raspberry Pi. Nothing names a host, user, home folder, interface or
  address; the tests use documentation addresses only.
- **`soc setup`** checks what is installed and readable, writes the collector's
  systemd user unit pointing at wherever the project folder is, and adds the app
  menu entry. It prints any command that needs root; it never runs one.
- **Zeek's log folder is found**, not assumed (`/opt/zeek`, `/usr/local/zeek`,
  `/var/spool/zeek`, `/var/log/zeek`).
