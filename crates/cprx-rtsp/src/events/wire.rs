// SPDX-License-Identifier: GPL-3.0-or-later
//! Reusable-buffer `POST /command` RTSP + `bplist00` wire encoder with a zero-allocation fast
//! path for `hidSendReport`.

use super::{OutboundCommand, OutboundPayload};
use crate::bplist::{self, Plist};
use std::io::Write;

/// Static 49-byte `bplist00` prefix shared by every `hidSendReport` dictionary:
/// - `0..8`:   `"bplist00"` magic
/// - `8..15`:  object 0 (`Dict(k=[1, 2, 3], v=[4, 5, 6])`)
/// - `15..20`: object 1 (`"type"`)
/// - `20..25`: object 2 (`"uuid"`)
/// - `25..35`: object 3 (`"hidReport"`)
/// - `35..49`: object 4 (`"hidSendReport"`)
const HID_REPORT_BPLIST_PREFIX: [u8; 49] = [
    b'b', b'p', b'l', b'i', b's', b't', b'0', b'0', // magic
    0xD3, 1, 2, 3, 4, 5, 6, // obj 0: Dict(3)
    0x54, b't', b'y', b'p', b'e', // obj 1: "type"
    0x54, b'u', b'u', b'i', b'd', // obj 2: "uuid"
    0x59, b'h', b'i', b'd', b'R', b'e', b'p', b'o', b'r', b't', // obj 3: "hidReport"
    0x5D, b'h', b'i', b'd', b'S', b'e', b'n', b'd', b'R', b'e', b'p', b'o', b'r',
    b't', // obj 4: "hidSendReport"
];

fn write_int_obj(out: &mut Vec<u8>, val: usize) {
    if val <= usize::from(u8::MAX) {
        out.push(0x10);
        out.push(val as u8);
    } else if val <= usize::from(u16::MAX) {
        out.push(0x11);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u32::MAX as usize {
        out.push(0x12);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(0x13);
        out.extend_from_slice(&(val as u64).to_be_bytes());
    }
}

fn write_length_marker(out: &mut Vec<u8>, high_nibble: u8, len: usize) {
    if len < 15 {
        out.push((high_nibble << 4) | (len as u8));
    } else {
        out.push((high_nibble << 4) | 0x0F);
        write_int_obj(out, len);
    }
}

fn min_byte_size(max_val: usize) -> u8 {
    if max_val <= usize::from(u8::MAX) {
        1
    } else if max_val <= usize::from(u16::MAX) {
        2
    } else if max_val <= u32::MAX as usize {
        4
    } else {
        8
    }
}

fn write_sized_be(out: &mut Vec<u8>, val: usize, byte_size: u8) {
    match byte_size {
        1 => out.push(val as u8),
        2 => out.extend_from_slice(&(val as u16).to_be_bytes()),
        4 => out.extend_from_slice(&(val as u32).to_be_bytes()),
        8 => out.extend_from_slice(&(val as u64).to_be_bytes()),
        _ => unreachable!(),
    }
}

/// Encodes `{ "type": "hidSendReport", "uuid": uuid, "hidReport": report }` directly into `out`
/// with zero heap allocations once `out` has capacity `>= 256`, producing output byte-for-byte
/// identical to [`bplist::encode`]. Caller guarantees `uuid.is_ascii()`.
pub(super) fn encode_hid_report_bplist_into(uuid: &str, report: &[u8], out: &mut Vec<u8>) {
    debug_assert!(uuid.is_ascii());
    out.clear();
    out.extend_from_slice(&HID_REPORT_BPLIST_PREFIX);

    // Object 5: ASCII UUID string at fixed offset 49.
    write_length_marker(out, 0x05, uuid.len());
    out.extend_from_slice(uuid.as_bytes());

    // Object 6: raw HID report bytes.
    let off6 = out.len();
    write_length_marker(out, 0x04, report.len());
    out.extend_from_slice(report);

    let offset_table_offset = out.len();
    let offset_int_size = min_byte_size(offset_table_offset);
    for off in [8usize, 15, 20, 25, 35, 49, off6] {
        write_sized_be(out, off, offset_int_size);
    }

    // 32-byte bplist00 trailer: 6 unused bytes, offset_int_size, ref_size (1), num_objects (7),
    // root_idx (0), offset_table_offset.
    out.extend_from_slice(&[0u8; 6]);
    out.push(offset_int_size);
    out.push(1);
    out.extend_from_slice(&7u64.to_be_bytes());
    out.extend_from_slice(&0u64.to_be_bytes());
    out.extend_from_slice(&(offset_table_offset as u64).to_be_bytes());
}

/// Encodes one outbound `POST /command` RTSP request into reusable `bplist_buf` and `wire_buf`.
/// Returns `false` only if generic `bplist::encode` rejects a malformed command plist.
pub(super) fn encode_outbound_command_into(
    cmd: OutboundCommand,
    cseq: u32,
    bplist_buf: &mut Vec<u8>,
    wire_buf: &mut Vec<u8>,
) -> bool {
    match cmd.payload {
        OutboundPayload::HidReport { uuid, report, len } => {
            encode_hid_report_bplist_into(&uuid, &report[..usize::from(len)], bplist_buf);
        }
        OutboundPayload::Command { cmd_type, params } => {
            // `hidSendReport` is the sole AirPlay `/command` flattened at the top level
            // (no `"params"` wrapper: `{ "type": "hidSendReport", "uuid": ..., "hidReport": ... }`).
            let body_plist = if cmd_type == "hidSendReport" {
                let mut entries = vec![("type".to_string(), Plist::String(cmd_type.into_owned()))];
                if let Plist::Dict(kv) = params {
                    entries.extend(kv);
                }
                Plist::Dict(entries)
            } else {
                Plist::dict(vec![
                    ("type", Plist::String(cmd_type.into_owned())),
                    ("params", params),
                ])
            };
            let Ok(encoded) = bplist::encode(&body_plist) else {
                return false;
            };
            bplist_buf.clear();
            bplist_buf.extend_from_slice(&encoded);
        }
    }

    wire_buf.clear();
    let _ = write!(
        wire_buf,
        "POST /command RTSP/1.0\r\nCSeq: {cseq}\r\nContent-Type: application/x-apple-binary-plist\r\n"
    );
    if !bplist_buf.is_empty() {
        let _ = write!(wire_buf, "Content-Length: {}\r\n", bplist_buf.len());
    }
    wire_buf.extend_from_slice(b"\r\n");
    wire_buf.extend_from_slice(bplist_buf);
    true
}
