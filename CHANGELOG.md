# Changelog

All notable changes to `cprxd` are documented in this file.

## [0.4.4] - 2026-12-28

### Changed
- **Unified connection policy & single-file pairing store (`cprx-hap`, `cprx-iap2`, `cprxd`):** Consolidated reconnect suppression, pairing-window, call-hijack deferral, and radio-coexistence policy under a single-lock `ConnectionPolicy` / `BtTransportPolicy`, and unified pairing keys and Bluetooth peer state into an atomic `0600` `O_NOFOLLOW` `PairingStore` with SHA-256 disk-change fingerprinting and read-only deferral.
- **Modular workspace architecture & zero-exemption structural CI gate:** Decomposed all 7 workspace crates into focused domain modules with typed state machines (`RtspSessionPhase`, `AdapterPairingState`, `PagingPause`, `SimActivePeer`), owning session sub-controllers, consolidated `SessionTimers` and synchronous `HidPulseQueue` resets, unified local/CI ARMv7 build & layer tooling (`scripts/build-armhf.sh`, `scripts/check-ci-local.sh`), and permanent zero-exemption structural complexity enforcement (`scripts/check-structure.sh`).
- **Pinned sidecar service hook (`scripts/cprxd-hook.env`):** Updated the immutable service-hook pin and SHA-256 for reproducible ARMv7 layer builds.

### Fixed
- **Multi-phone policy & shutdown hardening (`cprx-iap2`, `cprx-hid`, `cprxd`):** Guaranteed final `RadioPriority(false)` flushing on shutdown, guarded `SessionTimers` and `HidPulseQueue` against stale-generation races, preserved active pairing windows across user disconnect and incidental peer signals, isolated multi-phone `DisconnectSession` / `ForgetDevice` state even on read-only storage, deferred screen worker allocations and cadence tracking until post-`accept()`, and eliminated an `active_rfcomm` release assertion race in `cprx-iap2` tests.

## [0.4.3] - 2026-12-27

### Fixed
- **Calm empty-AP mDNS startup (`cprx-rtsp/mdns`):** Suppress unsolicited `[150, 500]` ms and `400 ms` boosted multicast bursts on interface bring-up before any peer activity (avoiding 2.4 GHz RF contention during cold-boot Bluetooth paging), while preserving the initial interface-up announcement, steady maintenance browse, and immediate fast-discovery engagement on explicit triggers, Netlink `NUD_REACHABLE` neighbors, or incoming relevant peer mDNS queries (`on_peer_query`).
- **Direct-RFCOMM cold-boot handshake timeout (`cprx-iap2/bluez`):** Align `DIRECT_RFCOMM_BOOT_TIMEOUT` (`4,500 ms -> 6,200 ms`) with the standard `5,120 ms` BR/EDR HCI `Page_Timeout` plus L2CAP/RFCOMM handshake completion margin, eliminating premature mid-handshake teardown on late-answering page-scan peers while preserving fast kernel `EHOSTDOWN` rejection and `<= 50 ms` suppression aborts.
- **Unacked-aware RTCP TimeSync cadence and `SO_RCVTIMEO` handling (`cprx-rtsp/timesync`):** Back off outbound `0xD2` TimeSync probes to `250 ms` at `1` unacknowledged probe and `500 ms` at `>= 2` unacknowledged probes (resetting immediately on every valid `0xD3` reply), preventing `AC_VO` power-save queue buildup during client off-channel scans while keeping `25 ms` `SO_RCVTIMEO` steady during healthy in-flight RTT (`0` healthy-path `setsockopt` churn) and relaxing once to `50 ms` when genuinely unacked.

## [0.4.2] - 2026-12-23

### Changed
- **Standalone `--sim` location parity (`cprxd`):** Shared production `LocationForwarder` directly with `cprxd --sim` for 1:1 NMEA validation, `$GN -> $GP` normalization, selective `LocationMask` filtering, `<= 2 Hz` per-kind rate limiting, and `LOCATION_TX_ACTIVE` / `LOCATION_TX_ERR` diagnostics across both `SendLocation` and `gps.sock`.
- **Idiomatic IPC deserialization & soft size guardrail (`cprxd`):** Restored idiomatic `#[derive(Deserialize)]` on `CarPlayHidAction` and `ContinuityCommand` and raised the soft ARMv7 stripped-ELF bloat guardrail to `3.0 MiB`.

## [0.4.1] - 2026-12-22

### Added
- **Prebuilt host simulator releases:** Published stripped `cprxd-sim-linux-x86_64` and `cprxd-sim-macos-arm64` host simulator binaries alongside unified `SHA256SUMS` in GitHub Releases, plus extended `--sim` route-guidance trigger flags.

### Fixed
- **Fail-loud logging and ABI verification:** Routed microphone/control invite errors to `ERR` counters, added rate limiting to IPC/GPS error paths, verified ARMv7 NEON EABI attributes in `verify-armhf-abi.sh`, and updated `serde` off yanked `1.0.229`.

## [0.4.0] - 2026-12-22

### Added
- **Standalone `--sim` mock daemon (`cprxd`):** Added self-contained `cprxd --sim`, `--sim-script`, and `--sim-auto-attach` host simulation mode with production `control.sock` and `hid.sock` wire parity.
- **Pre-output active-call deferral (`cprx-iap2`, `cprxd`):** Added additive `set_audio_output_ready` IPC command and Bluetooth iAP2 `0x4154`/`0x4155` multi-call deferral so active calls are not hijacked before speaker output is ready.
- **Pure-Rust telephony AEC (`cprx-media`):** Added clean-room 16 kHz two-path PBFDAF acoustic echo cancellation (`--telephony-aec`) with a lock-free 32-bit reference ring.

## [0.3.0] - 2026-12-22

### Added
- **Complete `IPC_V1` schemas & turn-by-turn route guidance (`cprx-iap2`, `cprxd`):** Expanded `docs/IPC_V1.md` wire schemas with fixture drift tests, iAP2 `0x5200..0x5203` route guidance decoding, 48 kHz AltPrompt Opus audio, and frame-1 60 fps wireless QoS/TimeSync improvements.
