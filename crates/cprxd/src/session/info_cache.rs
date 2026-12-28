// SPDX-License-Identifier: GPL-3.0-or-later
//! `/info` binary plist cache and validated OEM return icon loading (`--oem-icon-dir` / IPC).

use super::SharedRuntimeState;
use crate::AIRPLAY_FEATURES;
use crate::ipc::OemIconDescriptor;
use crate::oem_icons::{ValidatedOemIcon, load_oem_icon_file, load_oem_icons_from_dir_with_errors};
use crate::{cprx_err, cprx_life};
use cprx_rtsp::bplist;
use cprx_rtsp::info::{AccessoryInfoConfig, OemIconInfo, build_info_plist};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

type InfoCacheEntry = ((bool, String, String, String, u32), Arc<[u8]>);

/// Encapsulates OEM icon metadata, monotonic generation counter, and cached `/info` bplist bytes.
pub(super) struct AccessoryInfoState {
    oem_label: Mutex<String>,
    oem_icons: Mutex<Vec<ValidatedOemIcon>>,
    oem_icons_gen: AtomicU32,
    info_cache: Mutex<Option<InfoCacheEntry>>,
}

impl AccessoryInfoState {
    pub(super) fn new(default_label: String) -> Self {
        Self {
            oem_label: Mutex::new(default_label),
            oem_icons: Mutex::new(Vec::new()),
            oem_icons_gen: AtomicU32::new(0),
            info_cache: Mutex::new(None),
        }
    }

    pub(super) fn invalidate_cache(&self) {
        if let Ok(mut c) = self.info_cache.lock() {
            *c = None;
        }
    }

    pub(super) fn oem_icon_count(&self) -> usize {
        self.oem_icons.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub(super) fn oem_label_or(&self, fallback: &str) -> String {
        self.oem_label
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|_| fallback.to_string())
    }

    #[cfg(test)]
    pub(super) fn oem_icons_gen(&self) -> u32 {
        self.oem_icons_gen.load(Ordering::Acquire)
    }

    #[cfg(test)]
    pub(super) fn has_cached_bplist(&self) -> bool {
        self.info_cache.lock().map(|g| g.is_some()).unwrap_or(false)
    }
}

impl SharedRuntimeState {
    pub fn build_info_config(&self) -> AccessoryInfoConfig {
        let st = self.store.lock().unwrap_or_else(|p| p.into_inner());
        let pi_uuid = st.device_id().to_string();
        let pk_bytes = st.public_key_bytes();
        drop(st);

        let (wifi_mac, bt_mac) = self.adapter_macs_upper();
        let oem_label = self.info.oem_label_or(&self.cfg.oem_icon_label);
        let oem_icons = self
            .info
            .oem_icons
            .lock()
            .map(|g| {
                g.iter()
                    .map(|ic| OemIconInfo {
                        width_px: ic.width_px,
                        height_px: ic.height_px,
                        prerendered: ic.prerendered,
                        png_bytes: ic.png_bytes.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        AccessoryInfoConfig {
            device_id_mac: wifi_mac,
            bt_mac,
            features: AIRPLAY_FEATURES,
            status_flags: 0x04,
            model: "CarPlay".into(),
            name: self.cfg.bt_alias.clone(),
            source_version: "320.20".into(),
            protocol_version: "1.0".into(),
            pi_uuid,
            pk_bytes,
            night_mode: self.night_mode.load(Ordering::Relaxed),
            right_hand_drive: self.cfg.display.right_hand_drive,
            display_width: self.cfg.display.width,
            display_height: self.cfg.display.height,
            display_features: self.cfg.display.features,
            max_fps: self.cfg.display.max_fps,
            primary_input_device: self.cfg.display.primary_input as u8,
            hid_multitouch: self.cfg.display.hid_mt,
            oem_icon_label: oem_label,
            oem_icons,
        }
    }

    pub fn cached_info_bplist_bytes(&self) -> Arc<[u8]> {
        let night = self.night_mode.load(Ordering::Relaxed);
        let (wifi_mac, bt_mac) = self.adapter_macs_upper();
        let oem_label = self.info.oem_label_or(&self.cfg.oem_icon_label);
        let oem_gen = self.info.oem_icons_gen.load(Ordering::Acquire);
        let key = (night, wifi_mac, bt_mac, oem_label, oem_gen);

        if let Ok(g) = self.info.info_cache.lock()
            && let Some((ref cached_key, ref bytes)) = *g
            && *cached_key == key
        {
            return Arc::clone(bytes);
        }
        let encoded: Arc<[u8]> = bplist::encode(&build_info_plist(&self.build_info_config()))
            .unwrap_or_default()
            .into();
        if let Ok(mut g) = self.info.info_cache.lock() {
            *g = Some((key, Arc::clone(&encoded)));
        }
        encoded
    }

    /// Applies an IPC `SetOemIcons` command, validating every PNG path fail-closed, bumping
    /// `oem_icons_gen`, and invalidating `info_cache`.
    pub(super) fn apply_oem_icons_from_ipc(&self, label: String, icons: Vec<OemIconDescriptor>) {
        if let Ok(mut g) = self.info.oem_label.lock() {
            *g = label.clone();
        }
        let mut loaded = Vec::new();
        for desc in icons {
            match desc.path.as_deref() {
                Some(p) => match load_oem_icon_file(Path::new(p), desc.prerendered) {
                    Ok(ic) => loaded.push(ic),
                    Err(err) => {
                        cprx_err!("OEM_ICON_ERR: source=ipc path={p:?} err={err}");
                    }
                },
                None => {
                    cprx_err!("OEM_ICON_ERR: source=ipc path=None err=\"missing icon path\"");
                }
            }
        }
        if !loaded.is_empty() {
            let count = loaded.len();
            let total_bytes: usize = loaded.iter().map(|ic| ic.png_bytes.len()).sum();
            if let Ok(mut g) = self.info.oem_icons.lock() {
                *g = loaded;
            }
            self.info.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
            cprx_life!(
                "OEM_ICONS_READY",
                "source=ipc label={label:?} count={count} total_bytes={total_bytes}"
            );
        } else {
            cprx_err!("OEM_ICON_ERR: source=ipc label={label:?} err=\"no valid OEM icons loaded\"");
        }
        self.info.invalidate_cache();
        // Immediately pre-serialize the updated `/info` bplist off the RTSP hot path
        // (on the `control.sock` IPC thread) so the first `GET /info` serves in 0.0 ms!
        let _ = self.cached_info_bplist_bytes();
    }

    fn load_oem_icons_if_empty(&self) {
        let (icons, errs) = load_oem_icons_from_dir_with_errors(&self.cfg.oem_icon_dir);
        for (path, err) in errs {
            cprx_err!("OEM_ICON_ERR: source=dir path={:?} err={err}", path);
        }
        if !icons.is_empty()
            && let Ok(mut g) = self.info.oem_icons.lock()
            && g.is_empty()
        {
            let count = icons.len();
            let total_bytes: usize = icons.iter().map(|ic| ic.png_bytes.len()).sum();
            *g = icons;
            drop(g);
            self.info.oem_icons_gen.fetch_add(1, Ordering::AcqRel);
            self.info.invalidate_cache();
            let label = self.info.oem_label_or(&self.cfg.oem_icon_label);
            cprx_life!(
                "OEM_ICONS_READY",
                "source=dir label={label:?} count={count} total_bytes={total_bytes}"
            );
        }
    }

    pub fn prewarm_info_cache(self: &Arc<Self>) {
        let st = Arc::clone(self);
        if let Err(e) = thread::Builder::new()
            .name("cprx-info-warm".into())
            .spawn(move || {
                st.load_oem_icons_if_empty();
                let _ = st.cached_info_bplist_bytes();
            })
        {
            cprx_err!("spawn cprx-info-warm failed (warming synchronously): {e}");
            self.load_oem_icons_if_empty();
            let _ = self.cached_info_bplist_bytes();
        }
    }
}
