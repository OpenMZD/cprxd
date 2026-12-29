// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::bt_cache::parse_mac;

#[test]
fn hci_index_and_bdaddr_endianness() {
    assert_eq!(parse_hci_index("hci0"), Some(0));
    assert_eq!(parse_hci_index("hci12"), Some(12));
    assert_eq!(parse_hci_index("eth0"), None);
    assert_eq!(parse_hci_index("hci"), None);

    let mac = parse_mac("58:E2:8F:45:90:A9").unwrap();
    let le = mac_to_bdaddr_le(mac);
    assert_eq!(le, [0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58]);
    assert_eq!(bdaddr_le_to_mac(le), mac);
}

#[test]
fn mgmt_disconnect_and_load_link_keys_wire_vectors() {
    // Exact wire vectors locking EVERY Linux `include/net/bluetooth/mgmt.h` opcode we send.
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_READ_INFO, 0, &[]),
        vec![0x04, 0x00, 0x00, 0x00, 0x00, 0x00]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_POWERED, 0, &[1]),
        vec![0x05, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_CONNECTABLE, 0, &[1]),
        vec![0x07, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_FAST_CONNECTABLE, 0, &[1]),
        vec![0x08, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_SSP, 0, &[1]),
        vec![0x0B, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_BREDR, 0, &[1]),
        vec![0x2A, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );
    assert_eq!(
        encode_mgmt_cmd(MGMT_OP_SET_SECURE_CONN, 0, &[1]),
        vec![0x2D, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01]
    );

    // Exact wire bytes for MGMT_OP_DISCONNECT (0x0014).
    let peer = parse_mac("58:E2:8F:45:90:A9").unwrap();
    let disc = encode_mgmt_cmd(MGMT_OP_DISCONNECT, 0, &encode_disconnect_params(peer));
    assert_eq!(
        disc,
        vec![
            0x14, 0x00, // opcode LE
            0x00, 0x00, // hci0 LE
            0x07, 0x00, // len=7 LE
            0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, // bdaddr LE
            0x00, // BDADDR_BREDR
        ]
    );

    let key = BluezLinkKey {
        peer_mac: peer,
        key_type: 4,
        val: [
            0x9c, 0x7d, 0x4c, 0x78, 0x6f, 0x93, 0x0e, 0xd9, 0x74, 0xeb, 0x01, 0x02, 0x03, 0x04,
            0x05, 0x06,
        ],
        pin_len: 0,
    };
    let params = encode_load_link_keys_params(&[key]);
    assert_eq!(params.len(), 3 + 25);
    assert_eq!(params[0], 0); // debug_keys = false
    assert_eq!(&params[1..3], &[0x01, 0x00]); // key_count = 1 LE
    assert_eq!(&params[3..9], &[0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58]); // bdaddr LE
    assert_eq!(params[9], BDADDR_BREDR);
    assert_eq!(params[10], 4); // key_type
    assert_eq!(params[11], 0x9c); // key val preserved forward
    assert_eq!(params[26], 0x06);
    assert_eq!(params[27], 0); // pin_len
}

#[test]
fn decode_mgmt_reply_and_read_info_and_cold_power_plan() {
    // MGMT_EV_CMD_COMPLETE for MGMT_OP_DISCONNECT (status=0)
    let cc = [
        0x01, 0x00, // MGMT_EV_CMD_COMPLETE
        0x00, 0x00, // hci0
        0x0A, 0x00, // len=10
        0x14, 0x00, // cmd_opcode=0x0014
        0x00, // status=SUCCESS
        0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00,
    ];
    assert_eq!(
        decode_mgmt_frame(&cc, 0),
        Some(MgmtReply::CmdComplete {
            cmd_opcode: MGMT_OP_DISCONNECT,
            status: MGMT_STATUS_SUCCESS,
            params: vec![0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00],
        })
    );
    assert_eq!(decode_mgmt_frame(&cc, 1), None);

    // MGMT_EV_CMD_STATUS (NOT_CONNECTED)
    let cs = [0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x14, 0x00, 0x02];
    assert_eq!(
        decode_mgmt_frame(&cs, 0),
        Some(MgmtReply::CmdStatus {
            cmd_opcode: MGMT_OP_DISCONNECT,
            status: MGMT_STATUS_NOT_CONNECTED,
        })
    );

    // Linux 6.x/7.x `disconnect_sync()` returns MGMT_STATUS_DISCONNECTED (0x0E).
    let cc_disc = [
        0x01, 0x00, 0x00, 0x00, 0x0A, 0x00, 0x14, 0x00, 0x0E, 0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58,
        0x00,
    ];
    assert_eq!(
        decode_mgmt_frame(&cc_disc, 0),
        Some(MgmtReply::CmdComplete {
            cmd_opcode: MGMT_OP_DISCONNECT,
            status: MGMT_STATUS_DISCONNECTED,
            params: vec![0xA9, 0x90, 0x45, 0x8F, 0xE2, 0x58, 0x00],
        })
    );
    assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_SUCCESS));
    assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_NOT_CONNECTED));
    assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_DISCONNECTED));
    assert!(is_mgmt_disconnect_confirmed(MGMT_STATUS_NOT_POWERED));
    assert!(!is_mgmt_disconnect_confirmed(0x03));
    assert!(!is_mgmt_disconnect_confirmed(0x08));
    assert!(!is_mgmt_disconnect_confirmed(0x0B));
    assert!(!is_mgmt_disconnect_confirmed(0x0D));
    assert!(!is_mgmt_disconnect_confirmed(MGMT_STATUS_INVALID_INDEX));
}

#[test]
fn read_info_and_cold_power_plan() {
    // Parse READ_INFO & verify cold-power plan vs already-powered no-op plan
    let mut info_bytes = vec![0u8; 280];
    let ad = parse_mac("0E:D9:C1:8D:89:37").unwrap();
    info_bytes[0..6].copy_from_slice(&mac_to_bdaddr_le(ad));
    let sup = MGMT_SETTING_POWERED
        | MGMT_SETTING_CONNECTABLE
        | MGMT_SETTING_BREDR
        | MGMT_SETTING_SSP
        | MGMT_SETTING_SECURE_CONN
        | MGMT_SETTING_FAST_CONNECTABLE;
    info_bytes[9..13].copy_from_slice(&sup.to_le_bytes());
    info_bytes[13..17].copy_from_slice(&MGMT_SETTING_BREDR.to_le_bytes());
    let info = parse_read_info_reply(&info_bytes).unwrap();
    assert_eq!(info.adapter_mac, ad);
    assert!(!info.is_powered());

    let plan = plan_cold_power_on(&info);
    assert_eq!(
        plan,
        ColdPowerPlan::PowerOn {
            enable_settings: MGMT_SETTING_SSP
                | MGMT_SETTING_SECURE_CONN
                | MGMT_SETTING_CONNECTABLE
                | MGMT_SETTING_FAST_CONNECTABLE,
        }
    );
    assert!(plan.needs_power_on());
    assert!(!plan.needs_setting(MGMT_SETTING_BREDR));
    assert!(plan.needs_setting(MGMT_SETTING_SSP));
    assert!(plan.needs_setting(MGMT_SETTING_SECURE_CONN));
    assert!(plan.needs_setting(MGMT_SETTING_CONNECTABLE));
    assert!(plan.needs_setting(MGMT_SETTING_FAST_CONNECTABLE));

    // Cold controller with CONNECTABLE already enabled skips redundant SET_CONNECTABLE.
    let already_conn = MgmtControllerInfo {
        current_settings: MGMT_SETTING_BREDR | MGMT_SETTING_CONNECTABLE,
        ..info.clone()
    };
    let plan_conn = plan_cold_power_on(&already_conn);
    assert!(!plan_conn.needs_setting(MGMT_SETTING_CONNECTABLE));
    assert!(plan_conn.needs_power_on());

    // Already powered -> complete no-op (never overwrites kernel link keys or settings).
    let powered_info = MgmtControllerInfo {
        current_settings: sup,
        ..info
    };
    assert!(powered_info.is_powered());
    let powered_plan = plan_cold_power_on(&powered_info);
    assert_eq!(powered_plan, ColdPowerPlan::AlreadyPowered);
    assert!(!powered_plan.needs_power_on());
    assert!(!powered_plan.needs_setting(MGMT_SETTING_SSP));
}

#[test]
fn classify_direct_rfcomm_errno_maps_auth_and_key_missing_errnos_to_auth_failed() {
    #[cfg(target_os = "linux")]
    const EBADE_CODE: i32 = libc::EBADE;
    #[cfg(not(target_os = "linux"))]
    const EBADE_CODE: i32 = 52;
    #[cfg(target_os = "linux")]
    const EKEYREJECTED_CODE: i32 = libc::EKEYREJECTED;
    #[cfg(not(target_os = "linux"))]
    const EKEYREJECTED_CODE: i32 = 129;

    assert_eq!(
        classify_direct_rfcomm_errno(libc::EACCES),
        DirectRfcommErrnoClass::AuthFailed
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::EPERM),
        DirectRfcommErrnoClass::AuthFailed
    );
    assert_eq!(
        classify_direct_rfcomm_errno(EBADE_CODE),
        DirectRfcommErrnoClass::AuthFailed
    );
    assert_eq!(
        classify_direct_rfcomm_errno(EKEYREJECTED_CODE),
        DirectRfcommErrnoClass::AuthFailed
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::ECONNREFUSED),
        DirectRfcommErrnoClass::ChannelRefused
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::ETIMEDOUT),
        DirectRfcommErrnoClass::TimedOut
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::EHOSTDOWN),
        DirectRfcommErrnoClass::TimedOut
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::EHOSTUNREACH),
        DirectRfcommErrnoClass::TimedOut
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::ENOMEM),
        DirectRfcommErrnoClass::Unavailable
    );
    assert_eq!(
        classify_direct_rfcomm_errno(libc::EAFNOSUPPORT),
        DirectRfcommErrnoClass::Unavailable
    );
}
