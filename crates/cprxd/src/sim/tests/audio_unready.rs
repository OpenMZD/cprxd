// SPDX-License-Identifier: GPL-3.0-or-later
//! Simulator tests for `--start-audio-output-unready`, `SetAudioOutputReady`, and manual
//! `ChangeModes` clamping while `audio_output_ready == false`.

use super::{sim_cfg, temp_sim_dir};
use crate::ipc::{
    ContinuityCommand, ControlServer, Entity, ModeChangeRequest, ModeTransferType,
    ResourceConstraint, ResourceTransfer,
};
use crate::sim::dsl::DEFAULT_BT_MAC;
use crate::sim::state::SimState;
use std::fs;

#[test]
fn sim_start_audio_output_unready_holds_main_audio_clamps_change_modes_and_toggles() {
    let dir = temp_sim_dir("aud");
    let mut cfg = sim_cfg(&dir);
    cfg.audio.start_audio_output_unready = true;
    let mut srv = ControlServer::bind(&cfg.control_sock).unwrap();
    let mut state = SimState::new(&cfg);

    // 1) Attaching while unready grants MainScreen to Controller and borrows MainAudio at Accessory
    //    while keeping permanent ownership at Controller (so ready=true Unborrow restores Controller).
    state.attach(&mut srv, "Test Phone".into(), DEFAULT_BT_MAC.into());
    assert_eq!(state.modes.screen.screen_owner, Entity::Controller);
    assert_eq!(state.modes.main_audio.main_audio_owner, Entity::Accessory);
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Controller
    );
    assert!(state.modes.main_audio.main_audio_borrowed);

    // 2) Manual ChangeModes requesting Controller MainAudio + Accessory Screen while unready
    //    applies Screen normally and keeps MainAudio borrowed at Accessory (perm=Controller).
    state.handle_ipc_command(
        &mut srv,
        ContinuityCommand::ChangeModes {
            request: ModeChangeRequest {
                screen: Some(ResourceTransfer {
                    transfer: ModeTransferType::Take,
                    entity: Entity::Accessory,
                    reason: None,
                    take_constraint: Some(ResourceConstraint::Anytime),
                    borrow_constraint: Some(ResourceConstraint::Anytime),
                }),
                main_audio: Some(ResourceTransfer {
                    transfer: ModeTransferType::Take,
                    entity: Entity::Controller,
                    reason: None,
                    take_constraint: Some(ResourceConstraint::Anytime),
                    borrow_constraint: Some(ResourceConstraint::Anytime),
                }),
                ..ModeChangeRequest::default()
            },
        },
    );
    assert_eq!(state.modes.screen.screen_owner, Entity::Accessory);
    assert_eq!(state.modes.main_audio.main_audio_owner, Entity::Accessory);
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Controller
    );
    assert!(state.modes.main_audio.main_audio_borrowed);

    // 3) Flipping ready=true unborrows MainAudio back to its permanent owner (Controller).
    state.handle_ipc_command(
        &mut srv,
        ContinuityCommand::SetAudioOutputReady { ready: true },
    );
    assert_eq!(state.modes.main_audio.main_audio_owner, Entity::Controller);
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Controller
    );
    assert!(!state.modes.main_audio.main_audio_borrowed);

    // 4) Flipping ready=false mid-session borrows MainAudio at Accessory (perm=Controller).
    state.handle_ipc_command(
        &mut srv,
        ContinuityCommand::SetAudioOutputReady { ready: false },
    );
    assert_eq!(state.modes.main_audio.main_audio_owner, Entity::Accessory);
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Controller
    );
    assert!(state.modes.main_audio.main_audio_borrowed);

    // 5) Explicit permanent Accessory Take (e.g. FM Radio) is NOT hijacked by ready=true Unborrow.
    state.handle_ipc_command(
        &mut srv,
        ContinuityCommand::ChangeModes {
            request: ModeChangeRequest {
                main_audio: Some(ResourceTransfer {
                    transfer: ModeTransferType::Take,
                    entity: Entity::Accessory,
                    reason: None,
                    take_constraint: Some(ResourceConstraint::Never),
                    borrow_constraint: Some(ResourceConstraint::Never),
                }),
                ..ModeChangeRequest::default()
            },
        },
    );
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Accessory
    );
    assert!(!state.modes.main_audio.main_audio_borrowed);
    state.handle_ipc_command(
        &mut srv,
        ContinuityCommand::SetAudioOutputReady { ready: true },
    );
    assert_eq!(state.modes.main_audio.main_audio_owner, Entity::Accessory);
    assert_eq!(
        state.modes.main_audio.main_audio_permanent_owner,
        Entity::Accessory
    );

    drop(srv);
    let _ = fs::remove_dir_all(&dir);
}
