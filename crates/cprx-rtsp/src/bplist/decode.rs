// SPDX-License-Identifier: GPL-3.0-or-later
//! Apple `bplist00` binary plist decoder with bounded node/byte OOM-bomb protection.

use super::{BPLIST_MAGIC, MAX_PLIST_DEPTH, Plist, PlistError};

const MAX_PLIST_OBJECTS: usize = 4096;
const MAX_PLIST_NODES: usize = 8192;
const MAX_PLIST_DECODED_BYTES: usize = 4 * 1024 * 1024;

struct DecodeBudget {
    remaining_nodes: usize,
    remaining_bytes: usize,
}

impl DecodeBudget {
    fn take_node(&mut self) -> Result<(), PlistError> {
        self.remaining_nodes = self
            .remaining_nodes
            .checked_sub(1)
            .ok_or_else(|| PlistError("plist node budget exceeded".into()))?;
        Ok(())
    }

    fn take_bytes(&mut self, n: usize) -> Result<(), PlistError> {
        self.remaining_bytes = self
            .remaining_bytes
            .checked_sub(n)
            .ok_or_else(|| PlistError("plist decoded byte budget exceeded".into()))?;
        Ok(())
    }
}

struct DecodeCtx<'a> {
    buf: &'a [u8],
    offsets: &'a [usize],
    ref_size: usize,
}

fn copy_be_array<const N: usize>(slice: &[u8]) -> Result<[u8; N], PlistError> {
    slice
        .try_into()
        .map_err(|_| PlistError(format!("expected {N}-byte slice")))
}

fn read_be_usize(buf: &[u8], off: usize, size: usize) -> Result<usize, PlistError> {
    if size == 0 || size > 8 {
        return Err(PlistError("invalid sized integer width".into()));
    }
    let end = off
        .checked_add(size)
        .ok_or_else(|| PlistError("integer offset overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("unexpected EOF reading sized integer".into()));
    }
    let mut val = 0u64;
    for &b in &buf[off..end] {
        val = (val << 8) | u64::from(b);
    }
    usize::try_from(val).map_err(|_| PlistError("integer overflow".into()))
}

fn read_length(buf: &[u8], off: usize, low_nibble: u8) -> Result<(usize, usize), PlistError> {
    if low_nibble < 0x0F {
        return Ok((usize::from(low_nibble), off));
    }
    if off >= buf.len() {
        return Err(PlistError("truncated extended length".into()));
    }
    let int_marker = buf[off];
    if (int_marker >> 4) != 0x01 {
        return Err(PlistError("extended length is not an int".into()));
    }
    let exp = int_marker & 0x0F;
    if exp > 3 {
        return Err(PlistError("unsupported extended length width".into()));
    }
    let byte_len = 1usize << exp;
    let val_off = off
        .checked_add(1)
        .ok_or_else(|| PlistError("length offset overflow".into()))?;
    let next_off = val_off
        .checked_add(byte_len)
        .ok_or_else(|| PlistError("length end overflow".into()))?;
    let v = read_be_usize(buf, val_off, byte_len)?;
    Ok((v, next_off))
}

fn decode_int(buf: &[u8], body_off: usize, lo: u8) -> Result<Plist, PlistError> {
    if lo > 4 {
        return Err(PlistError("unsupported int width".into()));
    }
    let nbytes = 1usize << lo;
    let end = body_off
        .checked_add(nbytes)
        .ok_or_else(|| PlistError("int offset overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("truncated int".into()));
    }
    let raw = &buf[body_off..end];
    match nbytes {
        1 => Ok(Plist::UInt(u64::from(raw[0]))),
        2 => Ok(Plist::UInt(u64::from(u16::from_be_bytes(copy_be_array(
            raw,
        )?)))),
        4 => Ok(Plist::UInt(u64::from(u32::from_be_bytes(copy_be_array(
            raw,
        )?)))),
        8 => {
            let s = i64::from_be_bytes(copy_be_array(raw)?);
            if s < 0 {
                Ok(Plist::Int(s))
            } else {
                Ok(Plist::UInt(s as u64))
            }
        }
        16 => {
            // 16-byte signed integer (Apple encodes u64 > i64::MAX this way)
            let val = i128::from_be_bytes(copy_be_array(raw)?);
            if let Ok(u) = u64::try_from(val) {
                Ok(Plist::UInt(u))
            } else if let Ok(i) = i64::try_from(val) {
                Ok(Plist::Int(i))
            } else {
                Err(PlistError("128-bit int out of range".into()))
            }
        }
        _ => Err(PlistError("unsupported int width".into())),
    }
}

fn decode_real(buf: &[u8], body_off: usize, lo: u8) -> Result<Plist, PlistError> {
    if lo != 2 && lo != 3 {
        return Err(PlistError("unsupported real width".into()));
    }
    let nbytes = 1usize << lo;
    let end = body_off
        .checked_add(nbytes)
        .ok_or_else(|| PlistError("real offset overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("truncated real".into()));
    }
    let raw = &buf[body_off..end];
    match nbytes {
        4 => Ok(Plist::Real(f64::from(f32::from_be_bytes(copy_be_array(
            raw,
        )?)))),
        8 => Ok(Plist::Real(f64::from_be_bytes(copy_be_array(raw)?))),
        _ => Err(PlistError("unsupported real width".into())),
    }
}

fn decode_date(buf: &[u8], body_off: usize, lo: u8) -> Result<Plist, PlistError> {
    let end = body_off
        .checked_add(8)
        .ok_or_else(|| PlistError("date offset overflow".into()))?;
    if lo != 0x03 || end > buf.len() {
        return Err(PlistError("truncated date".into()));
    }
    Ok(Plist::Date(f64::from_be_bytes(copy_be_array(
        &buf[body_off..end],
    )?)))
}

fn decode_data(
    buf: &[u8],
    body_off: usize,
    lo: u8,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    let (len, start) = read_length(buf, body_off, lo)?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| PlistError("data length overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("truncated data".into()));
    }
    budget.take_bytes(len)?;
    Ok(Plist::Data(buf[start..end].to_vec()))
}

fn decode_ascii_string(
    buf: &[u8],
    body_off: usize,
    lo: u8,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    let (len, start) = read_length(buf, body_off, lo)?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| PlistError("ascii string length overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("truncated ascii string".into()));
    }
    budget.take_bytes(len)?;
    let s = std::str::from_utf8(&buf[start..end])
        .map_err(|_| PlistError("invalid ascii string".into()))?;
    Ok(Plist::String(s.to_string()))
}

fn decode_utf16_string(
    buf: &[u8],
    body_off: usize,
    lo: u8,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    let (units_len, start) = read_length(buf, body_off, lo)?;
    let byte_len = units_len
        .checked_mul(2)
        .ok_or_else(|| PlistError("utf16 length overflow".into()))?;
    let end = start
        .checked_add(byte_len)
        .ok_or_else(|| PlistError("utf16 end overflow".into()))?;
    if end > buf.len() {
        return Err(PlistError("truncated utf16 string".into()));
    }
    budget.take_bytes(byte_len)?;
    let mut units = Vec::with_capacity(units_len);
    for i in 0..units_len {
        units.push(u16::from_be_bytes([
            buf[start + 2 * i],
            buf[start + 2 * i + 1],
        ]));
    }
    let s = String::from_utf16(&units).map_err(|_| PlistError("invalid utf16 string".into()))?;
    Ok(Plist::String(s))
}

fn decode_array(
    ctx: &DecodeCtx<'_>,
    body_off: usize,
    lo: u8,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    let (count, start) = read_length(ctx.buf, body_off, lo)?;
    let refs_bytes = count
        .checked_mul(ctx.ref_size)
        .ok_or_else(|| PlistError("array size overflow".into()))?;
    let refs_end = start
        .checked_add(refs_bytes)
        .ok_or_else(|| PlistError("array end overflow".into()))?;
    if refs_end > ctx.buf.len() {
        return Err(PlistError("truncated array".into()));
    }
    let mut arr = Vec::with_capacity(count.min(256));
    for i in 0..count {
        let r = read_be_usize(ctx.buf, start + i * ctx.ref_size, ctx.ref_size)?;
        arr.push(decode_object(ctx, r, depth + 1, budget)?);
    }
    Ok(Plist::Array(arr))
}

fn decode_dict(
    ctx: &DecodeCtx<'_>,
    body_off: usize,
    lo: u8,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    let (count, start) = read_length(ctx.buf, body_off, lo)?;
    let half_bytes = count
        .checked_mul(ctx.ref_size)
        .ok_or_else(|| PlistError("dict size overflow".into()))?;
    let vals_start = start
        .checked_add(half_bytes)
        .ok_or_else(|| PlistError("dict size overflow".into()))?;
    let vals_end = vals_start
        .checked_add(half_bytes)
        .ok_or_else(|| PlistError("dict end overflow".into()))?;
    if vals_end > ctx.buf.len() {
        return Err(PlistError("truncated dict".into()));
    }
    let mut entries = Vec::with_capacity(count.min(256));
    for i in 0..count {
        let kr = read_be_usize(ctx.buf, start + i * ctx.ref_size, ctx.ref_size)?;
        let vr = read_be_usize(ctx.buf, vals_start + i * ctx.ref_size, ctx.ref_size)?;
        let k = match decode_object(ctx, kr, depth + 1, budget)? {
            Plist::String(s) => s,
            _ => return Err(PlistError("non-string dict key".into())),
        };
        let v = decode_object(ctx, vr, depth + 1, budget)?;
        entries.push((k, v));
    }
    Ok(Plist::Dict(entries))
}

fn decode_object(
    ctx: &DecodeCtx<'_>,
    obj_idx: usize,
    depth: usize,
    budget: &mut DecodeBudget,
) -> Result<Plist, PlistError> {
    if depth > MAX_PLIST_DEPTH {
        return Err(PlistError("plist nesting too deep".into()));
    }
    budget.take_node()?;
    let off = *ctx
        .offsets
        .get(obj_idx)
        .ok_or_else(|| PlistError("object ref out of bounds".into()))?;
    if off >= ctx.buf.len() {
        return Err(PlistError("object offset out of bounds".into()));
    }
    let marker = ctx.buf[off];
    let hi = marker >> 4;
    let lo = marker & 0x0F;
    let body_off = off
        .checked_add(1)
        .ok_or_else(|| PlistError("object offset overflow".into()))?;

    match hi {
        0x00 => match lo {
            0x00 | 0x0F => Ok(Plist::Null),
            0x08 => Ok(Plist::Bool(false)),
            0x09 => Ok(Plist::Bool(true)),
            _ => Err(PlistError(format!(
                "unknown primitive marker 0x{marker:02x}"
            ))),
        },
        0x01 => decode_int(ctx.buf, body_off, lo),
        0x02 => decode_real(ctx.buf, body_off, lo),
        0x03 => decode_date(ctx.buf, body_off, lo),
        0x04 => decode_data(ctx.buf, body_off, lo, budget),
        0x05 => decode_ascii_string(ctx.buf, body_off, lo, budget),
        0x06 => decode_utf16_string(ctx.buf, body_off, lo, budget),
        0x08 => {
            let nbytes = usize::from(lo) + 1;
            if nbytes > 8 {
                return Err(PlistError("unsupported uid width".into()));
            }
            let v = read_be_usize(ctx.buf, body_off, nbytes)?;
            Ok(Plist::UInt(v as u64))
        }
        0x0A => decode_array(ctx, body_off, lo, depth, budget),
        0x0D => decode_dict(ctx, body_off, lo, depth, budget),
        _ => Err(PlistError(format!(
            "unsupported bplist marker 0x{marker:02x}"
        ))),
    }
}

pub fn decode(buf: &[u8]) -> Result<Plist, PlistError> {
    if buf.len() < 40 || &buf[..8] != BPLIST_MAGIC {
        return Err(PlistError("missing bplist00 magic".into()));
    }
    let tr = &buf[buf.len() - 32..];
    let offset_int_size = usize::from(tr[6]);
    let ref_size = usize::from(tr[7]);
    if !matches!(offset_int_size, 1 | 2 | 4 | 8) || !matches!(ref_size, 1 | 2 | 4 | 8) {
        return Err(PlistError("invalid trailer integer sizes".into()));
    }
    let num_objects = usize::try_from(u64::from_be_bytes(copy_be_array(&tr[8..16])?))
        .map_err(|_| PlistError("num_objects overflow".into()))?;
    let top_object = usize::try_from(u64::from_be_bytes(copy_be_array(&tr[16..24])?))
        .map_err(|_| PlistError("top_object overflow".into()))?;
    let offset_table_offset = usize::try_from(u64::from_be_bytes(copy_be_array(&tr[24..32])?))
        .map_err(|_| PlistError("offset_table_offset overflow".into()))?;

    if num_objects == 0 || num_objects > MAX_PLIST_OBJECTS || top_object >= num_objects {
        return Err(PlistError("invalid object count or top_object".into()));
    }
    let table_bytes = num_objects
        .checked_mul(offset_int_size)
        .ok_or_else(|| PlistError("offset table overflow".into()))?;
    let table_end = offset_table_offset
        .checked_add(table_bytes)
        .ok_or_else(|| PlistError("offset table end overflow".into()))?;
    if offset_table_offset < 8 || table_end > buf.len() - 32 {
        return Err(PlistError("offset table out of bounds".into()));
    }

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let o = read_be_usize(
            buf,
            offset_table_offset + i * offset_int_size,
            offset_int_size,
        )?;
        if o < 8 || o >= offset_table_offset {
            return Err(PlistError(
                "object offset points outside object region".into(),
            ));
        }
        offsets.push(o);
    }

    let ctx = DecodeCtx {
        buf,
        offsets: &offsets,
        ref_size,
    };
    let mut budget = DecodeBudget {
        remaining_nodes: MAX_PLIST_NODES,
        remaining_bytes: MAX_PLIST_DECODED_BYTES,
    };
    decode_object(&ctx, top_object, 0, &mut budget)
}
