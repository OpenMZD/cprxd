# Changelog

All notable changes to `cprxd` are documented in this file.

## [0.4.9] - 2026-12-31

### Added
- **Monotonic `session_id` on `ContinuityEvent::SessionState` & provenance-typed peer identity (`cprxd`, `cprx-rtsp`, `docs/IPC_V1.md`):** Require monotonic `session_id: u64` (`0` for idle pre-session attach replay, monotonic `>= 1` per live/ended session) and tighten `controller_id <-> bt_mac` provenance and multi-phone switching.
- **Lockstep entertainment mute sync (`ContinuityCommand::SetMediaMuted { muted: bool }`, `#14`, PR #17):** Smooth 20 ms software mute ramp strictly on the `Media` lane while keeping `AltPrompt`/`Voice` untouched, plus concise `SET_MEDIA_MUTED` and `CARPLAY_AUDIO_DUCK` / `CARPLAY_AUDIO_UNDUCK` lifecycle logging.
- **Reverse `POST /command` reply decoding (`cprx-rtsp`, `#15`, PR #18):** Decode and log HTTP status, CSeq match, and bplist `status`/`params` on reverse Event TCP commands (`REVERSE_CMD_REPLY` / `REVERSE_CMD_ERR`) instead of silently discarding replies.
- **Pure-Rust `xtask` build & layer packaging (`crates/xtask`, PR #10):** Replaced all shell scripts with lean compiler-checked Rust `cargo xtask build-armhf` and `thiserror` error types (PR #11).

### Fixed
- **`MainAudio` stuck on Accessory after `audio_output_ready: false -> true` & Reverse Camera `screen=borrow:acc` HTTP 400 (`cprx-rtsp`, `#15`, PR #18):** Fixed per-`transferType` `changeModes` encoding (`unborrowConstraint` on `Borrow`, bare `Untake`/`Unborrow`), switched unready `MainAudio` holding to refcount-safe `Borrow`/`Unborrow` (tracking `borrow_depth` from atomic `GET /info` snapshots and restoring clamped host `Take` constraints on ready), and verified 5/5 on live hardware.
- **Pre-Nav ~60-100 ms music bleed (`cprx-media`, `cprxd`, `#14`, PR #17):** Added unified `DmaTailTracker` inside `NavSplitController` gating rising `AltAudioState(true)` behind pre-split ramp and ALSA DMA drain while keeping short 20-60 ms `AltPrompt` chimes intact, and unified audio control/mixer locking under `Mutex<AudioControlState>`.
- **Cold-ALSA `AltPrompt` underruns (`cprx-media`, `#8`, PR #12):** Pre-prime cold ALSA DMA ring with silence before starting `AltPrompt` playback.
- **iAP2 route guidance unknown-state & empty-clear guards (`cprx-iap2`, PR #13):** Guard unknown `raw_state >= 7` transitions without emitting spurious `NotSet`, preserve explicit empty `0x000D` clears, and log transition wire telemetry (`ROUTE_GUIDANCE_RX`).

## [0.4.8] - 2026-12-30

### Added
- **CarPlay `MainAudio` withholding driven by `SetAudioOutputReady` (`cprx-rtsp`, `cprxd`, `docs/IPC_V1.md`):** Withhold CarPlay `MainAudio` cleanly whenever `audio_output_ready == false` (`--start-audio-output-unready` or `ContinuityCommand::SetAudioOutputReady { ready: false }`) without disrupting screen projection or rejecting `SETUP` audio streams:
  - `GET /info` (`InitialMainAudioPolicy::AccessoryNever`) advertises `MainAudio` (`resourceID=2`) with Accessory `Take`, `transferPriority=500` (`UserInitiated`), `takeConstraint=1000` (`Never`), `borrowConstraint=1000` (`Never`), and `initialPermanentEntity=2` (Accessory) while leaving `MainScreen` untouched, backed by an atomic `/info` cache snapshot (`AccessoryInfoState`) invalidated on `audio_output_ready` transitions.
  - Serialized `ActiveSessionControl` mode coordination proactively sends reverse `POST /command changeModes` (`MainAudio Take Never/Never`) on `RECORD` (`SESSION_CONNECTED`) when unready, proactively emits `Untake(Anytime/Anytime)` at `RECORD` if `GET /info` advertised `AccessoryNever` before `audio_output_ready` flipped `true`, emits `Untake(Anytime/Anytime)` on mid-session `false -> true` without hijacking idle audio, and emits `Take(Never/Never)` plus local Accessory (`2/2`) mode updates (gated strictly on successful Reverse Event queueing) on `true -> false`.
  - Inbound `changeModes` requesting `MainAudio` stays held at Accessory (`2/2`, `status=0`) while applying other resources, inbound `modesChanged` asserting Controller `MainAudio` entity or `permanentEntity` triggers a bounded per-episode reactive `Take(Never)` guard (max `3` attempts, `>= 250 ms` cooldown, reset on ready toggle or new session), host `ContinuityCommand::ChangeModes` touching `main_audio` clamps to Accessory `Never/Never` while unready, and simulator (`--sim`) mode semantics stay in sync.

### Changed
- **Pinned sidecar service hook (`scripts/cprxd-hook.env`):** Updated the immutable service-hook commit pin (`1a8f5c2b059be2b67a460bc9fed448fa71b2c4e9984c59d7afc6e7d43aaf3483`) with verified SHA-256 digest (`1fd2dc32d064b31fc7adeffb442e87f337abcea285fd6a410853737548703b82`) for reproducible ARMv7 layer builds.

## [0.4.7] - 2026-12-30

### Changed
- **Unified single-owner Bluetooth transport lifecycle state machine (`cprx-iap2`):** Consolidated 6 separate BlueZ transport mutexes and worker-local bootstrap flags into one leaf-lock `BtTransportState` + `PeerLinkMap` with lock-synchronized `ActiveRfcommGuard` and gen-keyed `PageInFlightGuard` mirrors, monotonic per-peer `acl_epoch` guards (evicting idle entries before active or tainted peers at capacity), and `Device1.PropertiesChanged(Connected=false)` handling.
- **Atomic immutable release publication & ARMv7 CI build caching (`.github/workflows/release.yml`, `.github/workflows/ci.yml`):** Restored single-call atomic GitHub Release publication compatible with GitHub Immutable Releases (publishing ARMv7, Linux x86_64, macOS ARM64 binaries, standalone `cprxd-sim-macos-arm64.sha256`, and unified `SHA256SUMS` together with a 60-minute `macos-latest` build timeout) and added Docker Buildx layer and Cargo target/registry caching for ARMv7 CI runs.
- **Pinned sidecar service hook (`scripts/cprxd-hook.env`):** Updated the immutable service-hook commit pin (`765409d24da9f086d4981e53a34d534aed321b83b5c6a2a26a17e234cf21e70b`) with verified SHA-256 digest (`1fd2dc32d064b31fc7adeffb442e87f337abcea285fd6a410853737548703b82`) for reproducible ARMv7 layer builds.

### Fixed
- **Stale-ACL `ECONNREFUSED` first-pair recovery (`cprx-iap2`):** Synchronously tear down stale BR/EDR ACLs (`DisconnectMode::ForceAcl`) when an unpaired post-`0x5703` RFCOMM hold expires by `Timeout` without Wi-Fi CarPlay arriving (deferring Retry #2 by `500 ms` while preserving early `PeerEof` and `Cancelled` exits), track post-`0x5703` credential taint cleared on `Connected=false` or confirmed disconnect, and trigger bounded `ForceAcl` self-heal on `ConnectionRefused` against an open ACL when paging is not paused (threshold `1` when tainted, `2` otherwise, hard-capped at `1` disconnect per paging cycle).
- **In-flight BR/EDR page cancellation & calm pairing transitions (`cprx-iap2`):** Raised `ConnectProfile` D-Bus timeout to `6,500 ms` (above standard `5,120 ms` `Page_Timeout` plus handshake margin), calmed `InProgress` backoff to `2 s -> 3 s -> attempt++ (>= 3 s)`, widened `PAIRING_EXIT_SETTLE_DELAY` to `1,500 ms`, guarded aborted page workers via `page_abort_epoch` and explicit pairing policy gates (preserving post-pairing event-triggered pages for newly bonded peers), and actively cancelled in-flight or recent outbound pages on `on_pairing_started()`, targeted or unqualified `request_disconnect()`, and atomic `reset_for_cleared_pairings()` via `DisconnectMode::CancelPendingPage` (`MGMT_OP_DISCONNECT` plus D-Bus `Device1.Disconnect()` with an independent `1,500 ms` call/poll budget).

## [0.4.6] - 2026-12-30

### Changed
- **Decoupled macOS host simulator release publication (`.github/workflows/release.yml`, `README.md`, `docs/IPC_V1.md`):** Decoupled core ARMv7 and Linux x86_64 release publication (`SHA256SUMS`) from GitHub hosted `macos-latest` runner availability while keeping `build-sim-macos` fail-loud in parallel and attaching `cprxd-sim-macos-arm64` + `cprxd-sim-macos-arm64.sha256` fail-closed via `attach-sim-macos`.
- **Specification, CLI & clean-room documentation refresh (`README.md`, `AGENTS.md`, `docs/IPC_V1.md`, `docs/WIRE_SPEC.md`):** Synchronized CLI flags (`--homekit`, `--bt-cache`, `--gps-sock`, `--start-audio-output-unready`, `--telephony-aec`/`--no-telephony-aec`, `--mfi-cert-cache`), scoped `ForgetDevice` lifecycle semantics, IPv4-or-IPv6 mDNS readiness and conditional `A`/`AAAA` publication, runtime AirPlay identity (`CarPlay` / `1.0` / `320.20`), `AltAudio` default codec bitmask (`0x40008800`), unified `PairingStore` JSON v1 persistence, and direct kernel ALSA PCM / current TimeSync cadence details across all docs.
- **Pinned sidecar service hook (`scripts/cprxd-hook.env`):** Updated the immutable service-hook commit pin (`23fe2bb3edff822ef31ab491aed53cfcfbe0962cd075fb5198dd0101d7924ac0`) with verified SHA-256 digest for reproducible ARMv7 layer builds.

### Fixed
- **Purge buffered Media audio on speech/call preemption (`cprx-media`, `cprxd`, `#7`):** Immediately purge buffered `Media` PCM, resampler carry, and drift state on the `false -> true` speech/call preemption edge (`set_modes_preemption(true)` or `on_stream_opened(Voice)`), drop trailing pre-`TEARDOWN` `Media` packets while preempted, arm a click-free 2 ms de-click fade-out when ALSA cannot be dropped, and execute an immediate ALSA `drop_and_prepare()` when `AltPrompt` is empty (preserving early post-preemption `Voice` arrivals and pre-existing `Voice` tails while clearing unconsumed drop flags in `mix_period()`).
- **IPv4 mDNS multicast socket rebind on interface address change (`cprx-rtsp`):** Rebind `sock_v4` whenever an interface's IPv4 address changes even if `if_index` is unchanged (matching `sock_v6` `v6_changed` semantics), dropping stale sockets before rebinding so Linux triggers a fresh multicast membership join and handling IPv4 flush and transient bind retries cleanly.
- **First-time unpaired Bluetooth RFCOMM hold & post-creds handoff policy (`cprx-iap2`, `cprxd`):** Keep unpaired iAP2 RFCOMM channels passively open with balanced radio coexistence (up to `30 s`, matching `POST_CREDS_PAUSE_UNPAIRED`) while iOS presents first-time CarPlay consent modals, resolving paired vs unpaired close/ACL-detach policy at `WifiCredentialsSent`, immediately cancelling mismatch holds on `TargetMismatch` so non-target peers never pin global `active_rfcomm`, and cancelling the hold within `<= 50 ms` on Wi-Fi arrival (`mdns_ctrl_found` / authenticated `pair_verify_ok`) or control preemption while keeping already-HAP-paired fast-close reconnects unchanged.

## [0.4.5] - 2026-12-29

### Changed
- **Bounded mid-drag touch & rotary-knob HID pacing (`cprx-rtsp`, `cprx-hid`, `cprxd`):** Added a 5-tier Reverse Event priority queue (`hid_other > hid_knob > hid_touch > control > iap2`) with 1-in-flight defaults for coalesceable mid-drag touch moves (`CPRX_TOUCH_DRAG_INFLIGHT`, clamped `1..=6`) and dedicated rotary knob turns (`EVENT_KNOB_ROTARY_MAX_INFLIGHT = 1`), lossless `[-127, +127]` signed wheel coalescing with overflow splitting and opposite-turn zero cancellation, strict spin-before-button and touch-edge FIFO unlock (including synthetic touch/knob pulses and `AcBack`), pre-enqueue `HidWorker` burst touch coalescing, and zero-allocation `hidSendReport` `bplist00` encoding.
- **Wireless radio keepalive, Screen TCP ACK tuning & RTSP/mDNS defaults (`cprx-media`, `cprx-rtsp`, `cprxd`):** Added interactive wireless peer awake keepalive via `80 ms` input TimeSync boosts and `120 ms` active-screen cadence (`CPRX_TIMESYNC_SCREEN_MS`, relaxing to `500 ms` when Accessory owns the screen or while unacked probes back off); switched Screen TCP to a one-shot trailing `TCP_QUICKACK` flush (`1` then `0`) to avoid 40 ms delayed-ACK stalls while restoring 1:2 bulk video ACK decimation; defaulted `CPRX_EV_AC_VO` to `false` (`AC_BE 0x00`) while unconditionally preserving `SO_PRIORITY=6` (`AC_VO`) on accepted RTSP control sockets; ordered `_carplay-ctrl` addresses IPv4-first with a `75 ms` Happy-Eyeballs stagger; and eliminated IPv4-only mDNS poll spinning (`100 ms` `poll(2)` timeout and `1 s` periodic interface refresh instead of `25 ms` / `50 ms`).
- **Pinned sidecar service hook (`scripts/cprxd-hook.env`):** Updated the immutable service-hook pin and verified SHA-256 digest for reproducible ARMv7 layer builds.

### Fixed
- **Bounded Bluetooth pager auth-failure backoff (`cprx-iap2`, `cprxd`):** Prevented infinite outbound paging storms against mismatched-LinkKey phones by tracking active/recent outbound page attempts in `BtPagerState` and ignoring self-induced `Connected=true` / `ServicesResolved=true` echoes within `SELF_CONNECTED_ECHO_WINDOW` (`5 s`), resetting pre-pairing page tracking on explicit pairing-start edges (`BtPagerState::on_pairing_started`, `BluezControl::on_pairing_started`, and `AdapterPairingTracker` `Discoverable` edges), clearing echo tracking immediately on worker spawn failure, classifying BlueZ `ConnectProfile` D-Bus errors with both `err.name()` and `err.message()`, and mapping Linux `EACCES` / `EPERM` / `EBADE` (`HCI_ERROR_PIN_OR_KEY_MISSING`) / `EKEYREJECTED` and BlueZ `Invalid exchange` / `Permission denied` / `Cannot allocate memory` errors to bounded backoff (`15-30 s` / `10-30 s`, max 6 attempts).
- **Multi-phone `ForgetDevice` session preservation (`cprx-hap`, `cprxd`):** Preserved an unrelated peer's active CarPlay session, mDNS announcements, `_carplay-ctrl` peers, and radio priority when `ForgetDevice` removes a different paired controller, while retaining fail-closed teardown when forgetting the active peer or the last remaining controller.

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
