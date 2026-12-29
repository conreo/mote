//! Canonical LEB128 varint, ZigZag, safe cell text validation, and hex helpers.
//! 100% wire-compatible with Blood MOTE/1 (`src/varint.blood`).

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    UnexpectedEof,
    VarintOverflow,
    NonCanonicalVarint,
    TrailingBytes,
    InvalidTag(u8),
    InvalidFlags(u8),
    InvalidGeometry,
    ControlCharInText,
    MalformedUtf8,
    LimitExceeded,
    DecompressFailed,
}

impl core::fmt::Display for CodecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let msg = match self {
            Self::UnexpectedEof => "unexpected eof",
            Self::VarintOverflow => "varint overflow",
            Self::NonCanonicalVarint => "non-canonical varint",
            Self::TrailingBytes => "trailing bytes",
            Self::InvalidTag(_) => "invalid tag",
            Self::InvalidFlags(_) => "invalid flags",
            Self::InvalidGeometry => "invalid geometry",
            Self::ControlCharInText => "control char in text",
            Self::MalformedUtf8 => "malformed utf8",
            Self::LimitExceeded => "limit exceeded",
            Self::DecompressFailed => "decompress failed",
        };
        f.write_str(msg)
    }
}

impl std::error::Error for CodecError {}

/// Encodes `value` as minimal canonical unsigned LEB128 varint.
#[inline(always)]
pub fn encode_varint(out: &mut Vec<u8>, value: u64) {
    if value < 0x80 {
        out.push(value as u8);
        return;
    }
    encode_varint_multi(out, value);
}

#[cold]
#[inline(never)]
fn encode_varint_multi(out: &mut Vec<u8>, mut value: u64) {
    let mut tmp = [0u8; 10];
    let mut len = 0usize;
    loop {
        let byte = (value & 0x7F) as u8;
        value >>= 7;
        if value == 0 {
            tmp[len] = byte;
            len += 1;
            break;
        }
        tmp[len] = byte | 0x80;
        len += 1;
    }
    out.extend_from_slice(&tmp[..len]);
}

/// Decodes a canonical minimal unsigned LEB128 varint, rejecting overlong encodings and overflow.
#[inline(always)]
pub fn decode_varint(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let first = buf[*pos];
    if first < 0x80 {
        *pos += 1;
        return Ok(first as u64);
    }
    decode_varint_multi(buf, pos)
}

#[cold]
#[inline(never)]
fn decode_varint_multi(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    let mut result: u64 = 0;
    let mut shift: u32 = 0;
    loop {
        if *pos >= buf.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let b = buf[*pos];
        *pos += 1;
        let payload = b & 0x7F;
        if shift >= 64 || (shift == 63 && payload > 1) {
            return Err(CodecError::VarintOverflow);
        }
        let is_last = (b & 0x80) == 0;
        if is_last && shift > 0 && payload == 0 {
            return Err(CodecError::NonCanonicalVarint);
        }
        result |= (payload as u64) << shift;
        if is_last {
            return Ok(result);
        }
        shift += 7;
    }
}

#[inline]
pub fn zigzag_encode(n: i64) -> u64 {
    ((n << 1) ^ (n >> 63)) as u64
}

#[inline]
pub fn zigzag_decode(u: u64) -> i64 {
    ((u >> 1) as i64) ^ -((u & 1) as i64)
}

#[inline]
pub fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, CodecError> {
    if *pos >= buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let b = buf[*pos];
    *pos += 1;
    Ok(b)
}

#[inline]
pub fn read_u16_le(buf: &[u8], pos: &mut usize) -> Result<u16, CodecError> {
    if *pos + 2 > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let v = u16::from_le_bytes([buf[*pos], buf[*pos + 1]]);
    *pos += 2;
    Ok(v)
}

#[inline]
pub fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, CodecError> {
    if *pos + 4 > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(v)
}

#[inline]
pub fn read_u64_le(buf: &[u8], pos: &mut usize) -> Result<u64, CodecError> {
    if *pos + 8 > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let mut arr = [0u8; 8];
    arr.copy_from_slice(&buf[*pos..*pos + 8]);
    *pos += 8;
    Ok(u64::from_le_bytes(arr))
}

pub fn read_bytes_vec(
    buf: &[u8],
    pos: &mut usize,
    len: usize,
    max_len: usize,
) -> Result<Vec<u8>, CodecError> {
    if len > max_len {
        return Err(CodecError::LimitExceeded);
    }
    if *pos + len > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let v = buf[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(v)
}

pub fn read_str(buf: &[u8], pos: &mut usize, max_len: usize) -> Result<String, CodecError> {
    let len = decode_varint(buf, pos)? as usize;
    if len > max_len {
        return Err(CodecError::LimitExceeded);
    }
    if *pos + len > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let s = core::str::from_utf8(&buf[*pos..*pos + len])
        .map_err(|_| CodecError::MalformedUtf8)?
        .to_owned();
    *pos += len;
    Ok(s)
}

/// Rejects C0 (< 0x20), DEL (0x7F), and C1 (U+0080..=U+009F) control scalars so peer wire text
/// can never inject terminal escape sequences.
/// Uses SWAR 8-byte ASCII fast-path and exact UTF-8 byte sequence check for C1 (`0xC2 0x80..=0x9F`).
#[inline]
pub fn validate_safe_cell_text(s: &str) -> bool {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    const LOW_MASK: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const ADD_LOW: u64 = 0x6060_6060_6060_6060;
    const ADD_ONE: u64 = 0x0101_0101_0101_0101;

    let bytes = s.as_bytes();
    let len = bytes.len();
    let mut i = 0usize;
    while i + 8 <= len {
        let w = u64::from_le_bytes([
            bytes[i],
            bytes[i + 1],
            bytes[i + 2],
            bytes[i + 3],
            bytes[i + 4],
            bytes[i + 5],
            bytes[i + 6],
            bytes[i + 7],
        ]);
        let high = w & HIGH_BITS;
        let m = w & LOW_MASK;
        let bad = high | (!(m + ADD_LOW) & HIGH_BITS) | ((m + ADD_ONE) & HIGH_BITS);
        if bad != 0 {
            break;
        }
        i += 8;
    }
    while i < len {
        let b = bytes[i];
        if b < 0x20 || b == 0x7F {
            return false;
        }
        if b == 0xC2 && i + 1 < len && bytes[i + 1] <= 0x9F {
            return false;
        }
        i += 1;
    }
    true
}

#[inline]
pub fn read_safe_cell_str(buf: &[u8], pos: &mut usize, max_len: usize) -> Result<String, CodecError> {
    let len = decode_varint(buf, pos)? as usize;
    if len > max_len {
        return Err(CodecError::LimitExceeded);
    }
    if *pos + len > buf.len() {
        return Err(CodecError::UnexpectedEof);
    }
    let slice = &buf[*pos..*pos + len];
    let s = core::str::from_utf8(slice).map_err(|_| CodecError::MalformedUtf8)?;
    if !validate_safe_cell_text(s) {
        return Err(CodecError::ControlCharInText);
    }
    *pos += len;
    Ok(s.to_owned())
}

pub fn sanitize_cell_text(s: &str) -> String {
    if validate_safe_cell_text(s) {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        let cp = c as u32;
        if cp < 0x20 || cp == 0x7F || (0x80..=0x9F).contains(&cp) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

#[inline(never)]
pub fn hex_encode_into(bytes: &[u8], out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    hex_encode_into(bytes, &mut out);
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn hex_decode_32(s: &str) -> Result<[u8; 32], CodecError> {
    let trimmed = s.trim().as_bytes();
    if trimmed.len() != 64 {
        return Err(CodecError::MalformedUtf8);
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = hex_nibble(trimmed[i * 2]).ok_or(CodecError::MalformedUtf8)?;
        let lo = hex_nibble(trimmed[i * 2 + 1]).ok_or(CodecError::MalformedUtf8)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}
