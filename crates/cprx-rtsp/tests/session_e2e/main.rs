// SPDX-License-Identifier: GPL-3.0-or-later
//! End-to-end loopback TCP/UDP integration tests of the full AirPlay CarPlay RTSP lifecycle:
//! HAP Pair-Verify M1..M4 -> HAP-encrypted `GET /info` -> Initial `SETUP` (`eventPort` +
//! `timingPort`) -> Stream `SETUP` -> `RECORD` -> Reverse Event TCP stop-and-wait `hidSendReport`
//! -> `POST /command` (`changeModes`, hot-screen `requestUI`, `duckAudio`/`unduckAudio`) ->
//! `POST /feedback` -> `TEARDOWN`.

mod full_lifecycle;
mod harness;
mod identity_and_wake;
mod ios_wire;
mod main_audio_hold;
mod suppression_and_warnings;
