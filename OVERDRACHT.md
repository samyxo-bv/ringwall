# Ringwall: Handover

## Current Status (2026-12-01)

- **Repository:** `https://github.com/samyxo-bv/ringwall` (public, Apache-2.0).
- **Latest Release:** **`v0.2.0`** (`main` @ `6ba19f2`, published with verified ISO, tarball, Ed25519 manifest, and `SHA256SUMS.txt`); **`v0.2.1`** prepared on `feat/trixie-iso-and-qemu-fix` (ready to tag immediately after PR #5 merges).
- **December 2026 Maintenance & `v0.2.1` Release Prep:**
  - PR #4 (merged at `f74ad54`, approved `AKKOORD` by `claude-code/claude-opus-5-5`): updated `golang.org/x/sys` `v0.43.0` → `v0.50.0` (`go 1.26.0`), upgraded all 5 GitHub Actions to Node 24 40-char commit SHA pins (`checkout@v7.0.1`, `setup-go@v7.1.0`, `upload-artifact@v7.0.2`, `download-artifact@v8.0.2`, `action-gh-release@v3.0.5`), and fixed retired/404 uncensored AI model IDs (`huihui_ai/qwen2.5-coder-abliterate:{7b,3b}`, Venice `deepseek-v4-1-flash-uncensored`, OpenRouter `cognitivecomputations/dolphin-mistral-24b-venice-edition` and `nousresearch/hermes-4-405b`).
  - Upgraded immutable ISO base in `iso/build-iso.sh` from Debian 12 (Bookworm, `oldstable`/LTS) to **Debian 13 (Trixie, `stable`)** (`trixie`, `trixie-updates`, `trixie-security`), enforced fail-closed GPG Release verification (`--force-check-gpg --keyring=/usr/share/keyrings/debian-archive-keyring.gpg` + `debian-archive-keyring` in CI & release workflows), and removed the deprecated Linux <6.9 `integrity` LSM token (`lsm=lockdown,yama,apparmor,bpf`).
  - Eliminated foreground `SIGSTOP` timing flake in `iso/test-qemu.sh` step 7 (`os.link` in background with `(stopped)` → `kill -CONT` loop and atomic `os.write`), tightened `BLK_ERRNO: 1` / `NEW_HL_BLOCKED: 1` checks with line-anchored regexes, and asserted `lockdown` + `bpf` in `LSM_ACTIVE`.
  - Verified live Ed25519 signature of `ringwall-v0.2.0-ab-manifest.json` against `packaging/ringwall-release.pub` and confirmed `RINGWALL_AB_SIGNING_KEY` secret health and GitHub Pages (`200 OK`).
- **Independent Security Reviews:**
  - `v0.1.0` (PR #1): approved `AKKOORD` by Claude Opus 5.5 across 5 adversarial rounds.
  - `v0.2.0` (PR #2): approved `AKKOORD` (0 P0, 0 P1) by `claude-code/claude-opus-5-5` across 5 adversarial rounds on exact HEAD `6659198` (merged at `6ba19f2`).
- **What `v0.2.0` Ships:**
  1. **Fail-Closed Synchronous eBPF LSM (`ebpf/ringwall.bpf.c`, `internal/sensor/`):** `lsm/file_open` (per-CPU scratch BEFORE `bpf_ringbuf_reserve`, fail-closed `-EPERM` even under floods, pinned secret inodes, zero-exemption SSH default `lsm_allowed_ssh_exes: []`, `task->ptrace != 0` revocation), `lsm/mmap_file` (`-EPERM` on non-root / `mode & 0022` `PROT_EXEC` mappings), `lsm/ptrace_access_check`, and `lsm/bprm_check_security` (`O_PATH|O_NOFOLLOW` + `S_IFREG` + `FS_IOC_GETVERSION` `i_generation` + live protected-inode refresh).
  2. **Deterministic CVE, CISA KEV, Stale-Library & Drift Scanner (`internal/scanner/`):** pure-Go dpkg/apk inventory, deleted `.so` `/proc/*/maps` detection, baseline sysctl/0600 drift audit, opt-in HTTPS OSV.dev + CISA KEV (with pagination/truncation detection), and airgapped offline JSON bundle support.
  3. **Self-Healing Auto-Patcher, TTL-Bounded Zero-Day Virtual Patcher & Signed Ed25519 A/B Updater (`internal/patcher/`, `internal/guardian/virtual_patch.go`, `internal/daemon/selfheal.go`):** security-only `apt-get --only-upgrade` (zero shell), protected stale-service restarts, live `(dev, ino)` anti-lockout virtual patch validation + runtime `vpExeGuard` in `policy.Engine` + `0600` JSON persistence outside `policy_dirs` + fail-closed `Reconcile` + `RefreshAndSync()`, and Ed25519-signed A/B slot staging with `/proc/cmdline` `ringwall.slot=A|B` boot-confirmed promotion/rollback.
  4. **CI & Documentation:** `govulncheck@v1.10.0` (0 CVEs, Go 1.27), 40-char SHA-pinned GitHub Actions, live Ubuntu host LSM proofs (`ssh -F`, rogue `SSH_AUTH_SOCK` `ssh-add`, `ext4` `FS_IOC_GETVERSION`, `bprm`, opt-in positive control + `LD_PRELOAD` + `PTRACE_TRACEME`), 16 live QEMU ISO assertions, and full `docs/` reference documentation.

- **`RW-CORE-006` kmod symlink bypass fix (issue #6, branch `bugfix/6-ebpf-kmod-symlink-match`):** `comm_in` on exec events now also matches basenames of the invoked `Path` and `argv[0]`; the rule gates `kmod` on `insert|load` via `cmdline_regex` so `kmod static-nodes`/`list` stay allowed. Regression tests in `internal/policy/engine_test.go`.

## Key Architecture Decisions

- **Strict privilege separation:** `/run/ringwall/api.token`, `/var/log/ringwall/audit.jsonl`, `/var/lib/ringwall/virtual-patches.json`, and `/var/lib/ringwall/ab-state.json` are `0600 root:root`.
- **Zero-exemption SSH private-key default:** `sensor.lsm_allowed_ssh_exes: []` and zero `exclude_exe_paths` on `RW-AGENT-001` by default (defeats `ssh -F` and rogue `SSH_AUTH_SOCK` `ssh-add`); hosts opt in explicitly if required.
- **Deterministic kernel wall first, AI second:** eBPF LSM (`-EPERM`) + YAML/virtual policy engine + `pidfd`/`cgroup.freeze` execute first; uncensored AI Guardian explains/escalates or proposes declarative virtual patches (never raw C/shell, always anti-lockout validated).
- **CI runner isolation:** Public repo uses GitHub-hosted `ubuntu-latest` with 40-char SHA-pinned GitHub Actions only.
- **Release signing configured:** Official Ed25519 release public key published at `packaging/ringwall-release.pub` (`fMqvPrZoBiWpJMGF1dBoEwH5Iyf44dviQVmbatPL5vQ=`), GitHub Actions secret `RINGWALL_AB_SIGNING_KEY` configured on `samyxo-bv/ringwall` for automatic signing of `v0.2.1`+ releases, and live `v0.2.0` release manifest (`ringwall-v0.2.0-ab-manifest.json`) signed and verified.
