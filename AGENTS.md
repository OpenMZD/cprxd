> **Shared OpenMZD Charter:** Read [OpenMZD/docs/AGENTS.md](https://github.com/OpenMZD/docs/blob/main/AGENTS.md) (`../openmzd-docs/AGENTS.md` locally) for cross-repo rules (fail-loud, event-driven state machines, 100% Rust tooling + standard crates, lockstep `greenlight` ABI, clean-room GPL-3.0, team/cold-review/bench workflow).

# `cprxd`: Repo Invariants (`AGENTS.md`)

## 1. Head-Unit Independence & Clean-Room Boundary

- **Strict clean-room GPL-3.0-or-later** (`SPDX-License-Identifier: GPL-3.0-or-later`): never read, reference, or copy proprietary or non-GPL CarPlay stacks or OEM blobs.
- **Zero Mazda dependencies:** `cprxd` is a standalone Wireless CarPlay receiver for any Linux board. Never couple to Mazda VIP SPI, `mzdd`, `greenlight`, or `/run/mzd/*`. All `cprxd` sockets live under `$CPRX_RUN_DIR` (default `/run/cprxd/{control,hid,gps}.sock`), with the external H.264 sink configured via `--vpu-sock`.
- **Absorb iOS quirks; leave policy to the host:** Normalize HAP/iAP2/RTSP/AirPlay framing and iOS version quirks below `/run/cprxd/*`. Report normalized observations (session/mode/call/route/alt-audio, `RadioPriority`, phone metadata/time with validity and freshness) without writing radio sysfs or encoding head-unit UX policy. Keep internal timers on `CLOCK_MONOTONIC`. Back wire claims with golden fixtures (`fixtures/`) and document quirks in `docs/WIRE_SPEC.md` and `docs/IPC_V1.md`.

## 2. Fail-Loud Build, Runtime & ABI Invariants

- **Mandatory ARMv7 features:** ARMv7 Linux builds must fail at compile time if compiled without **both** `--features bluez-dbus,arm-neon` (always build release/bench ARMv7 binaries via `cargo xtask build-armhf`).
- **ARMv7 ABI invariants:** `GLIBC <= 2.34`, `0 libatomic`, zero panicking `Instant::now() - Duration` cold-boot subtractions, zero X11/desktop deps, and a `< 3.0 MiB` soft bloat guardrail (never code-golf).
- **Zero silent dispatch drops:** Outbound command/HID/IPC/event dispatch APIs must carry `#[must_use]`; runtime errors emit structured bounded `LIFE`/`ERR` + flight-recorder diagnostics.

## 3. Event-Driven Protocol Lifecycle & Strict 1:1 Identity

- Drive state transitions strictly from protocol/lifecycle events (`Iap2Link` sequence/ACK, authenticated HAP `Pair-Verify` `controller_id`, HAP-encrypted `POST /command disableBluetooth` `deviceID`, explicit `pipe(2)`/socket teardown wakeups, and concrete teardown completion).
- Enforce strict 1:1 `controller_id <-> bt_mac` store bijection with explicit provenance (never overwrite conflicts without cryptographic/protocol proof; bind `SessionState.bt_mac` solely to the active session's verified peer).
- Guard async callbacks and teardown notifications with monotonic `session_id` / epoch counters, and log every suppressed or rejected inbound wire frame with a causal `LIFE` diagnostic.

## 4. Mandatory Verification Gate

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```
