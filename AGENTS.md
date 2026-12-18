# AGENTS.md

Engineering guide and review invariants for `ZWRT-G100S-17N3` — dual-board community firmware based on **iStoreOS 25.12.6** and **Linux 7.3.8** for ZTE ZX279133 + MT7993 Wi-Fi 7 ONUs with a pure-Rust `zte-core` userspace stack.

## Repository Overview

| Board | Flash / Single UBI | Board Name | `compat_version` |
| --- | --- | --- | --- |
| **G100S-17N3** | 512 MiB NAND / 464 MiB UBI (`0x1d000000`) | `zte,g100s-17n3` | `2.0` |
| **G100P-17N3** | 256 MiB NAND / 213 MiB UBI (`0x0d500000`) | `zte,g100p-17n3-256m` | `1.0` |

Both targets share one Linux 7.3.8 kernel build and differ in DTS, boot/partition layout, and target profile. Never cross-flash or mix board layouts.

## Key Directories

- `target/linux/zte/` — ZX279133 platform DTS, `base-files` (`etc/init.d`, `etc/hotplug.d`, `etc/uci-defaults`), and `patches-7.3/` kernel patch series.
- `package/kernel/mt76/` — MT7993 Wi-Fi 7 driver and hardware WOE offload patches.
- `package/zte/zte-rs/` — Offline-locked pure-Rust workspace (`zte-core-bin`, `zte-pon-core`, `zte-pon-omci`, `zte-pon-mgr`, `zte-npu-ctl`, `zte-ota`, `zwrt-olt`, `zte-sys`, etc.).
- `package/zte/zte-pon-tools/` — Frozen `zte_pon_shm.h` ABI header and C PON / EPON OAM reference tools.
- `package/zte/luci-theme-zwrt/`, `package/zte/luci-app-zte-*/` — Light-mode, plain-Chinese LuCI 25.12 theme and management views.
- `configs/` — Board defconfigs (`g100s-17n3-istoreos-25.12.defconfig`, `g100p-17n3-256m-istoreos-25.12.defconfig`).
- `tools/g100s-17n3/` — Build preparation, release staging, and offline host verification tooling.
- `tests/` — Host-runnable offline test suites (`accel`, `dataplane`, `fault-injection`, `home`, `ksmbd`, `ota`, `pon`, `release`, `ui`, `wifi7`, `woe`).

## Test & Verification Commands

Run offline host gates before submitting changes:

```sh
# Full offline host verification suite (Python unittests, C harnesses, Node LuCI tests, sh -n, git diff --check)
python3 -B tools/g100s-17n3/run-host-tests.py

# Targeted subsystem checks
python3 -B tests/accel/test_lowlat_bundle.py -v
python3 -B tests/dataplane/test_fttr_isolate.py -v
python3 -B tests/pon/verify.py

# Pure-Rust workspace unit tests (offline, locked, zero network; run on Rust toolchain host)
cargo test --manifest-path package/zte/zte-rs/Cargo.toml --workspace --offline --locked

# Whitespace & patch hygiene
git diff --check
```

## Code Review Rules

Every change and automated review MUST enforce the following hard invariants:

1. **Never modify the single UBI partition layout**: Do not change DTS MTD partition offsets/sizes or board `compat_version` (`2.0` for `zte,g100s-17n3`, `1.0` for `zte,g100p-17n3-256m`).
2. **Preserve fixed-rail CPU OPP cap and DDR carveout**: Keep the CPU frequency ceiling at `1200 MHz` (never enable `1300 MHz` or `1400 MHz` OPPs on fixed-rail hardware) and preserve the `idm_reserved=3M` DDR reserved-memory carveout.
3. **Use clean, permanent naming**: Keep stable unversioned paths (`ota/latest.json` and `ota/latest.json.sig`); never add version-stamped filenames (such as `*210*` or `*v2*`) and never leak internal patch numbers, PR/issue jargon, or temporary milestone labels into public UI strings, documentation, or user-facing logs.
4. **Enforce sole ZWRT theme and plain-Chinese light-mode LuCI UI invariants**: Ship `luci-theme-zwrt` as the sole built-in LuCI theme (never reintroduce `luci-theme-argon`, `luci-theme-bootstrap`, `luci-theme-design`, or `luci-app-argon-config`), keep all LuCI views in plain Chinese with the light-mode visual system, never emit `<header>` tags inside LuCI view markup/DOM, and never reintroduce `quickstart` or `samba4`/`unishare`.
5. **Zero new resident daemons, frozen SHM ABI, and zero secrets**: Do not add new always-on background daemons (`zwrt-olt` and `ksmbd` must stay disabled by default and start on demand only); keep `struct zte_pon_shm` v4 strictly frozen at `3,224` bytes; do not add unvendored external Rust crates; never commit private keys, signing secrets, credentials, or device backups to the repository or build artifacts.
6. **Zero-fuzz kernel/mt76 patches and CN 160 MHz DFS safety**: Every patch under `target/linux/zte/patches-7.3/` and `package/kernel/mt76/` must apply cleanly with `patch -p1 -f -F 0` (0 fuzz, 0 offset, no trailing whitespace on added lines), and `background_radar` must remain disabled by default under CN 160 MHz (`EHT160`) to avoid 5 GHz AP startup failures on non-DFS primary channels.
