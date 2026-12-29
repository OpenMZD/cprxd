// SPDX-License-Identifier: GPL-3.0-or-later
//! Tests for `PairingStoreBtPeerCache` and continuity `ForgetDevice` / `DisconnectSession` persistence.

use super::*;
use crate::ipc::ContinuityCommand;

#[test]
fn forget_other_phone_preserves_primary_last_bt_mac_and_peer_cache_uses_atomic_writes() {
    let (dir, st, _stop) = super::super::tests::make_test_state("forget-2phone");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    {
        let mut s = st.store.lock().unwrap();
        s.upsert_controller(cid_a.into(), [0x11; 32]).unwrap();
        s.upsert_controller(cid_b.into(), [0x22; 32]).unwrap();
        s.associate_controller_mac(mac_a, cid_a).unwrap();
        s.associate_controller_mac(mac_b, cid_b).unwrap();
        s.set_rfcomm_channel(mac_a, 1).unwrap();
        s.set_rfcomm_channel(mac_b, 5).unwrap();
        s.set_last_bt_mac(mac_a).unwrap();
    }

    // Forgetting Phone B must remove only Phone B and leave Phone A's last_bt_mac intact.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_b.into()),
        controller_id: None,
    });
    let homekit_path = st.cfg.homekit_path.clone();
    #[cfg(unix)]
    let ino_after_forget = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&homekit_path).unwrap().ino()
    };

    let cache = PairingStoreBtPeerCache::new(Arc::clone(&st.store));
    assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
    assert_eq!(cache.rfcomm_channel(mac_a), Some(1));
    assert_eq!(cache.rfcomm_channel(mac_b), None);

    // MAC-scoped clear targeting Phone B leaves Phone A's last_bt_mac intact with 0 writes.
    cache.clear_last_bt_mac_if_matches(Some(mac_b));
    assert_eq!(cache.last_bt_mac().as_deref(), Some(mac_a));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&homekit_path).unwrap().ino(),
            ino_after_forget
        );
    }

    // MAC-scoped clear targeting Phone A clears it once; repeating performs 0 extra writes.
    cache.clear_last_bt_mac_if_matches(Some(mac_a));
    assert_eq!(cache.last_bt_mac(), None);
    #[cfg(unix)]
    let ino_after_a_clear = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&homekit_path).unwrap().ino()
    };
    cache.clear_last_bt_mac_if_matches(Some(mac_a));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&homekit_path).unwrap().ino(),
            ino_after_a_clear
        );
    }

    // Batch clear_rfcomm_channels wipes all peers in one atomic write; second call does 0 writes.
    cache.set_rfcomm_channel(mac_a, 2).unwrap();
    cache.set_rfcomm_channel(mac_b, 6).unwrap();
    cache.clear_rfcomm_channels();
    assert_eq!(cache.rfcomm_channel(mac_a), None);
    assert_eq!(cache.rfcomm_channel(mac_b), None);
    #[cfg(unix)]
    let ino_after_ch_clear = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&homekit_path).unwrap().ino()
    };
    cache.clear_rfcomm_channels();
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(
            std::fs::metadata(&homekit_path).unwrap().ino(),
            ino_after_ch_clear
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disconnect_session_clear_bt_last_scopes_to_target_phone_and_preserves_other_phone() {
    let (dir, st, _stop) = super::super::tests::make_test_state("disc-2phone");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    {
        let mut s = st.store.lock().unwrap();
        s.set_last_bt_mac(mac_a).unwrap();
    }
    let homekit_path = st.cfg.homekit_path.clone();
    #[cfg(unix)]
    let ino_before = {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(&homekit_path).unwrap().ino()
    };

    // DisconnectSession targeting Phone B with clear_bt_last=true must preserve Phone A.
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: true,
        bt_mac: Some(mac_b.into()),
    });
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), Some(mac_a));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&homekit_path).unwrap().ino(), ino_before);
    }

    // DisconnectSession targeting Phone A with clear_bt_last=true clears Phone A cleanly.
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: true,
        bt_mac: Some(mac_a.into()),
    });
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), None);

    // Unscoped DisconnectSession (bt_mac=None) with clear_bt_last=true clears any last_bt_mac.
    st.store.lock().unwrap().set_last_bt_mac(mac_a).unwrap();
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: true,
        bt_mac: None,
    });
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), None);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn disconnect_session_targeting_other_phone_never_fuses_active_session_identity() {
    use cprx_iap2::bluez::BtTransportPolicy;
    use std::net::IpAddr;
    use std::time::Instant;

    let (dir, st, _stop) = super::super::tests::make_test_state("disc-no-fuse");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let ip_a: IpAddr = "198.51.100.21".parse().unwrap();
    let ip_other: IpAddr = "198.51.100.22".parse().unwrap();

    // Phone A is mapped & active on Wi-Fi; Phone B is unmapped in PairingStore.
    {
        let mut s = st.store.lock().unwrap();
        s.upsert_controller(cid_a.into(), [0x11; 32]).unwrap();
        s.upsert_controller(cid_b.into(), [0x22; 32]).unwrap();
        s.associate_controller_mac(mac_a, cid_a).unwrap();
    }
    st.record_active_session_peer(cid_a, ip_a);

    // DisconnectSession targeting unmapped MAC_B while Phone A is active must NOT blend
    // CID_A / IP_A onto MAC_B's SuppressedPeer entry.
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some(mac_b.into()),
    });
    assert!(st.policy.is_peer_ip_suppressed(ip_a));
    assert!(
        !st.policy
            .on_device_connected(Some(mac_b), Instant::now(), false)
    );

    // ConnectSession(MAC_A) releases ONLY Phone A, leaving Phone B suppressed.
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_a.into()),
    });
    assert!(!st.policy.is_peer_ip_suppressed(ip_a));
    assert!(
        st.policy
            .should_allow_verified_controller(cid_a, Some(mac_a), ip_a)
            .is_ok()
    );
    assert!(
        !st.policy
            .on_device_connected(Some(mac_b), Instant::now(), false)
    );

    // Now map Phone B as well, make Phone A active again, and disconnect Phone B ->
    // ConnectSession(MAC_B) releases ONLY Phone B while keeping Phone A suppressed!
    st.store
        .lock()
        .unwrap()
        .associate_controller_mac(mac_b, cid_b)
        .unwrap();
    st.record_active_session_peer(cid_a, ip_a);
    st.handle_continuity_command(ContinuityCommand::DisconnectSession {
        clear_bt_last: false,
        bt_mac: Some(mac_b.into()),
    });
    st.handle_continuity_command(ContinuityCommand::ConnectSession {
        bt_mac: Some(mac_b.into()),
    });
    assert!(
        st.policy
            .should_allow_verified_controller(cid_b, Some(mac_b), ip_other)
            .is_ok()
    );
    assert!(st.policy.is_peer_ip_suppressed(ip_a));
    assert!(
        st.policy
            .should_allow_verified_controller(cid_a, Some(mac_a), ip_a)
            .is_err()
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn forget_device_on_readonly_store_preserves_outcome_suppression_and_cache_invalidation() {
    use cprx_iap2::bluez::BtTransportPolicy;
    use std::net::IpAddr;
    use std::os::unix::fs::PermissionsExt;
    use std::time::Instant;

    // SAFETY: `geteuid` has no preconditions and returns the current process effective UID.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let (dir, st, _stop) = super::super::tests::make_test_state("forget-ro");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let mac_c = "AA:BB:CC:DD:EE:03";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cid_b = "22222222-2222-4222-8222-222222222222";
    let cid_c = "33333333-3333-4333-8333-333333333333";
    let ip_a: IpAddr = "198.51.100.31".parse().unwrap();
    {
        let mut s = st.store.lock().unwrap();
        s.upsert_controller(cid_a.into(), [0x11; 32]).unwrap();
        s.upsert_controller(cid_b.into(), [0x22; 32]).unwrap();
        s.upsert_controller(cid_c.into(), [0x33; 32]).unwrap();
        s.associate_controller_mac(mac_a, cid_a).unwrap();
        s.associate_controller_mac(mac_b, cid_b).unwrap();
        s.associate_controller_mac(mac_c, cid_c).unwrap();
        s.set_last_bt_mac(mac_c).unwrap();
    }
    st.record_active_session_peer(cid_a, ip_a);
    let _ = st.cached_info_bplist_bytes();
    assert!(st.info.has_cached_bplist());
    *st.last_bt_peer_mac.lock().unwrap() = Some((mac_c.into(), Instant::now()));

    // Make storage read-only so save fails during ForgetDevice.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();

    // 1) Forget live Phone A by bt_mac under RO: must still clear info_cache, suppress
    //    Phone A's live IP & controller_id, and preserve Phone C's last_bt_mac / last_bt_peer_mac.
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert!(st.store.lock().unwrap().has_pending_flush());
    assert!(!st.info.has_cached_bplist());
    assert!(st.policy.is_peer_ip_suppressed(ip_a));
    assert!(
        st.policy
            .should_allow_verified_controller(cid_a, Some(mac_a), ip_a)
            .is_err()
    );
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), Some(mac_c));
    assert_eq!(
        st.last_bt_peer_mac
            .lock()
            .unwrap()
            .as_ref()
            .map(|(m, _)| m.as_str()),
        Some(mac_c)
    );

    // 2) Forget Phone B by controller_id ONLY under RO: must resolve MAC_B for BT suppression
    //    while preserving Phone C's last_bt_mac and last_bt_peer_mac!
    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: None,
        controller_id: Some(cid_b.into()),
    });
    assert!(
        !st.policy
            .on_device_connected(Some(mac_b), Instant::now(), false)
    );
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), Some(mac_c));
    assert_eq!(
        st.last_bt_peer_mac
            .lock()
            .unwrap()
            .as_ref()
            .map(|(m, _)| m.as_str()),
        Some(mac_c)
    );

    // Restore RW -> deferred flush persists both forgets cleanly.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(st.store.lock().unwrap().try_flush_pending().unwrap());
    assert_eq!(st.store.lock().unwrap().paired_count(), 1);
    assert_eq!(st.store.lock().unwrap().last_bt_mac(), Some(mac_c));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn is_peer_hap_paired_requires_both_bt_mapping_and_live_controller_key() {
    let (dir, st, _stop) = super::super::tests::make_test_state("peer-hap-paired");
    let mac_a = "AA:BB:CC:DD:EE:01";
    let mac_b = "AA:BB:CC:DD:EE:02";
    let cid_a = "11111111-1111-4111-8111-111111111111";
    let cache = PairingStoreBtPeerCache::new(Arc::clone(&st.store));

    assert!(!cache.is_peer_hap_paired(mac_a));
    assert!(!cache.is_peer_hap_paired("not-a-mac"));

    {
        let mut s = st.store.lock().unwrap();
        s.upsert_controller(cid_a.into(), [0x11; 32]).unwrap();
        // Controller exists, but BT MAC is not mapped yet -> fails closed to unpaired.
        assert!(s.controller_for_mac(mac_a).is_none());
    }
    assert!(!cache.is_peer_hap_paired(mac_a));

    {
        let mut s = st.store.lock().unwrap();
        s.associate_controller_mac(mac_a, cid_a).unwrap();
    }
    assert!(cache.is_peer_hap_paired(mac_a));
    assert!(cache.is_peer_hap_paired("aa:bb:cc:dd:ee:01"));
    assert!(!cache.is_peer_hap_paired(mac_b));

    st.handle_continuity_command(ContinuityCommand::ForgetDevice {
        bt_mac: Some(mac_a.into()),
        controller_id: None,
    });
    assert!(!cache.is_peer_hap_paired(mac_a));

    let _ = std::fs::remove_dir_all(&dir);
}
