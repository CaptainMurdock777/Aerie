# Aerie — project instructions

## Target environment
- Any Debian-based Linux: Parrot Security OS, Kali, Debian 12+, Ubuntu 22.04+, Raspberry Pi OS. Python 3.11+, standard library first, minimal dependencies.
- Any CPU architecture (amd64, arm64, armhf). Pure Python only: no compiled extensions, no arch-specific binaries or paths. Every dependency must be a Debian `python3-*` package that exists on all architectures.
- Not tied to any machine. No hostnames, user names, home paths, interface names, real IPs or MAC addresses in code, config, docs or tests. Paths come from XDG, config or detection (`config.find_zeek_dir`, `setup.ROOT`). Tests use documentation addresses (192.0.2.x, 198.51.100.x, 203.0.113.x, 100.64.x) and made-up MACs.
- XDG base directories: config `~/.config/aerie`, data `~/.local/share/aerie`, state/logs `~/.local/state/aerie`. Respect `$XDG_*` overrides.
- Dependency isolation: prefer Debian `python3-*` packages; otherwise a project venv. Never use system-wide pip or `--break-system-packages` (PEP 668).
- Strict privilege boundaries: run as an unprivileged user; root-only actions go through narrowly scoped helpers/polkit, never broad sudo.
- Keep it light enough for a Raspberry Pi 4 (4 GB) or an older dual-core laptop. If a feature would strain that, propose a lighter version.

## Model & delegation policy
- **verifier** (haiku, low effort): delegate verbose terminal work — test runs, linters, builds, dpkg-deb checks, broad searches. Use its summary; do not pull raw logs into the main context.
- **implementer** (sonnet, medium effort): delegate routine feature coding once the design is clear.
- **architect** (opus, high effort): delegate architecture, privilege/polkit design, packaging decisions, and bugs that survive a first fix attempt.
- Handle small, quick edits directly.

## Standing rules
- Explain any sudo, firewall, router, DNS/DHCP, or network config change BEFORE making it. Never change system settings unilaterally.
- Code in `src/`, tests in `tests/`, scripts in `scripts/`, packaging in `packaging/`.
- Build in phases (docs/ROADMAP.md). Finish one, show it working, wait for the owner's OK, then push to GitHub.
