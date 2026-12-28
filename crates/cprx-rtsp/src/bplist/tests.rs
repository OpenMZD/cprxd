// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;

#[test]
fn bplist00_full_type_roundtrip() {
    let doc = Plist::dict(vec![
        ("name", Plist::String("cprxd 🚗".into())),
        ("features", Plist::UInt(0x0000_C061_6817_8280)),
        ("neg", Plist::Int(-1)),
        ("vol", Plist::Real(0.25)),
        ("night", Plist::Bool(true)),
        ("day", Plist::Bool(false)),
        ("pk", Plist::Data(vec![0xAB; 32])),
        (
            "streams",
            Plist::Array(vec![Plist::dict(vec![
                ("type", Plist::UInt(110)),
                ("dataPort", Plist::UInt(50000)),
            ])]),
        ),
    ]);
    let bytes = encode(&doc).unwrap();
    assert!(bytes.starts_with(b"bplist00"));
    let decoded = decode(&bytes).unwrap();
    assert_eq!(
        decoded.get("name").and_then(Plist::as_str),
        Some("cprxd 🚗")
    );
    assert_eq!(
        decoded.get("features").and_then(Plist::as_u64),
        Some(0x0000_C061_6817_8280)
    );
    assert_eq!(decoded.get("neg").and_then(Plist::as_i64), Some(-1));
    assert_eq!(decoded.get("vol").and_then(Plist::as_f64), Some(0.25));
    assert_eq!(decoded.get("night").and_then(Plist::as_bool), Some(true));
    assert_eq!(
        decoded.get("pk").and_then(Plist::as_data),
        Some(&[0xAB; 32][..])
    );
}

#[test]
fn bplist00_rejects_dag_oom_bomb_and_overflow_lengths() {
    // Construct a 20-level binary DAG (2^20 = 1,048,576 expanded nodes in ~120 bytes!)
    let mut raw = Vec::from(&b"bplist00"[..]);
    let mut offsets = Vec::new();
    // Object 0: leaf null
    offsets.push(raw.len() as u8);
    raw.push(0x00);
    // Objects 1..=20: 2-element array [i-1, i-1]
    for i in 1..=20u8 {
        offsets.push(raw.len() as u8);
        raw.extend_from_slice(&[0xA2, i - 1, i - 1]);
    }
    let table_off = raw.len() as u64;
    raw.extend_from_slice(&offsets);
    // 32-byte trailer: offset_int_size=1, ref_size=1, num_objects=21, top=20
    raw.extend_from_slice(&[0u8; 6]);
    raw.push(1);
    raw.push(1);
    raw.extend_from_slice(&21u64.to_be_bytes());
    raw.extend_from_slice(&20u64.to_be_bytes());
    raw.extend_from_slice(&table_off.to_be_bytes());

    let err = decode(&raw).expect_err("DAG billion-laughs bomb must be rejected");
    assert!(err.0.contains("budget"));

    // Crafted data object with extended length = u32::MAX (must not panic/wrap on 32-bit)
    let mut ov = Vec::from(&b"bplist00"[..]);
    ov.extend_from_slice(&[0x4F, 0x12, 0xFF, 0xFF, 0xFF, 0xFF]); // Data, ext int 4B = u32::MAX
    let off_tbl = ov.len() as u64;
    ov.push(8); // object 0 at offset 8
    ov.extend_from_slice(&[0u8; 6]);
    ov.push(1);
    ov.push(1);
    ov.extend_from_slice(&1u64.to_be_bytes());
    ov.extend_from_slice(&0u64.to_be_bytes());
    ov.extend_from_slice(&off_tbl.to_be_bytes());
    assert!(decode(&ov).is_err());
}
