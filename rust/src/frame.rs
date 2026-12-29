//! MOTE/1 Canonical Frame Codec (Priority 0..3).
//! 100% wire-compatible with Blood MOTE/1 (`src/frame.blood`).

use unicode_width::UnicodeWidthChar;

use crate::dict::MAX_DECOMPRESSED_FRAME;
use crate::varint::{
    decode_varint, encode_varint, read_bytes_vec, read_safe_cell_str, read_u16_le, read_u32_le,
    read_u8, zigzag_decode, zigzag_encode, CodecError,
};

pub const FRAME_ACK: u8 = 0x10;
pub const FRAME_INPUT: u8 = 0x11;
pub const FRAME_SIGNAL: u8 = 0x12;
pub const FRAME_RESIZE: u8 = 0x13;
pub const FRAME_PING: u8 = 0x14;
pub const FRAME_PONG: u8 = 0x15;
pub const FRAME_CLOSE: u8 = 0x17;

pub const FRAME_STATE_DIFF: u8 = 0x20;
pub const FRAME_STATE_CHUNK: u8 = 0x21;

pub const FRAME_SCROLLBACK_REQ: u8 = 0x30;
pub const FRAME_SCROLLBACK_RESP: u8 = 0x31;

pub const FRAME_BULK_CHUNK: u8 = 0x40;

pub const STATE_FLAG_ALT_SCREEN: u8 = 0x01;
pub const STATE_FLAG_FULL_SYNC: u8 = 0x02;
pub const STATE_FLAG_CURSOR_VISIBLE: u8 = 0x04;
pub const STATE_FLAG_ALLOW_PREDICT: u8 = 0x08;
pub const ALLOWED_STATE_FLAGS: u8 = STATE_FLAG_ALT_SCREEN
    | STATE_FLAG_FULL_SYNC
    | STATE_FLAG_CURSOR_VISIBLE
    | STATE_FLAG_ALLOW_PREDICT;

pub const ALLOWED_STYLE_FLAGS: u8 = 0x0F;
pub const CHUNK_FLAG_COMPRESSED: u8 = 0x01;
pub const ALLOWED_CHUNK_FLAGS: u8 = CHUNK_FLAG_COMPRESSED;

// Canonical VT attribute bitmask matching Blood `vt.STYLE_ATTR_MASK` / `ui.tokens.ATTR_*`
pub const ATTR_BOLD: u16 = 1 << 0;
pub const ATTR_DIM: u16 = 1 << 1;
pub const ATTR_ITALIC: u16 = 1 << 2;
pub const ATTR_BLINK: u16 = 1 << 4;
pub const ATTR_REVERSE: u16 = 1 << 5;
pub const ATTR_HIDDEN: u16 = 1 << 6;
pub const ATTR_STRIKE: u16 = 1 << 7;
pub const ATTR_OVERLINE: u16 = 1 << 9;
pub const STYLE_ATTR_MASK: u16 = ATTR_BOLD
    | ATTR_DIM
    | ATTR_ITALIC
    | ATTR_BLINK
    | ATTR_REVERSE
    | ATTR_HIDDEN
    | ATTR_STRIKE
    | ATTR_OVERLINE;

pub const MIN_TERM_DIM: u64 = 1;
pub const MAX_TERM_ROWS: u64 = 512;
pub const MAX_TERM_COLS: u64 = 1024;
pub const MAX_STATE_CHUNKS: usize = 512;
pub const MAX_CHUNK_DATA: usize = 1024;
pub const MAX_INPUT_FRAME_BYTES: usize = 1024;
pub const MAX_BULK_FRAME_BYTES: usize = 960;
pub const MAX_SCROLLBACK_BATCH: usize = 256;

pub const SIG_HUP: u8 = 1;
pub const SIG_INT: u8 = 2;
pub const SIG_QUIT: u8 = 3;
pub const SIG_KILL: u8 = 9;
pub const SIG_TERM: u8 = 15;

pub const CLOSE_NORMAL: u8 = 0;
pub const CLOSE_IDLE_TIMEOUT: u8 = 1;
pub const CLOSE_PROTOCOL_ERROR: u8 = 2;
pub const CLOSE_PTY_EXIT: u8 = 3;

#[inline]
pub const fn is_valid_signal_code(code: u8) -> bool {
    matches!(code, SIG_HUP | SIG_INT | SIG_QUIT | SIG_KILL | SIG_TERM)
}

#[inline]
pub const fn clamp_term_rows(r: u64) -> u64 {
    if r < MIN_TERM_DIM {
        MIN_TERM_DIM
    } else if r > MAX_TERM_ROWS {
        MAX_TERM_ROWS
    } else {
        r
    }
}

#[inline]
pub const fn clamp_term_cols(c: u64) -> u64 {
    if c < MIN_TERM_DIM {
        MIN_TERM_DIM
    } else if c > MAX_TERM_COLS {
        MAX_TERM_COLS
    } else {
        c
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RunStyle {
    pub fg_raw: u32,
    pub bg_raw: u32,
    pub attrs: u16,
    pub underline: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunDiff {
    pub start_col: u64,
    pub end_col: u64,
    pub style: RunStyle,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RowDiff {
    pub row_idx: u64,
    pub wrapped: bool,
    pub runs: Vec<RunDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateDiff {
    pub base_gen: u64,
    pub target_gen: u64,
    pub echo_input_seq: u64,
    pub rows: u64,
    pub cols: u64,
    pub alt_screen: bool,
    pub full_sync: bool,
    pub cursor_visible: bool,
    pub allow_predict: bool,
    pub cursor_row: u64,
    pub cursor_col: u64,
    pub cursor_shape: u8,
    pub scrollback_len: u64,
    pub scroll_delta: i64,
    pub dirty_rows: Vec<RowDiff>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateChunk {
    pub transfer_id: u64,
    pub target_gen: u64,
    pub chunk_idx: u16,
    pub chunk_count: u16,
    pub compressed: bool,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    Ack {
        ack_pkt_num: u64,
        ack_state_gen: u64,
        ack_input_seq: u64,
        ack_sig_seq: u64,
        ack_resize_seq: u64,
        rtt_echo_ts_us: u64,
    },
    Input {
        input_seq: u64,
        bytes: Vec<u8>,
    },
    Signal {
        sig_seq: u64,
        sig_code: u8,
    },
    Resize {
        resize_seq: u64,
        rows: u64,
        cols: u64,
    },
    Ping {
        ts_us: u64,
    },
    Pong {
        ts_us: u64,
    },
    Close {
        reason: u8,
        exit_code: u32,
        final_state_gen: u64,
    },
    StateDiff(StateDiff),
    StateChunk(StateChunk),
    ScrollbackReq {
        req_id: u64,
        start_line: u64,
        count: u64,
    },
    ScrollbackResp {
        req_id: u64,
        start_line: u64,
        total_scrollback: u64,
        lines: Vec<String>,
    },
    BulkChunk {
        channel_id: u64,
        offset: u64,
        data: Vec<u8>,
    },
}

#[inline]
pub fn encode_run_diff(run: &RunDiff, body: &mut Vec<u8>) {
    encode_varint(body, run.start_col);
    encode_varint(body, run.end_col);
    let sflags: u8 = (if run.style.fg_raw != 0 { 1 } else { 0 })
        | (if run.style.bg_raw != 0 { 2 } else { 0 })
        | (if run.style.attrs != 0 { 4 } else { 0 })
        | (if run.style.underline != 0 { 8 } else { 0 });
    body.push(sflags);
    if sflags != 0 {
        if run.style.fg_raw != 0 {
            body.extend_from_slice(&run.style.fg_raw.to_le_bytes());
        }
        if run.style.bg_raw != 0 {
            body.extend_from_slice(&run.style.bg_raw.to_le_bytes());
        }
        if run.style.attrs != 0 {
            body.extend_from_slice(&run.style.attrs.to_le_bytes());
        }
        if run.style.underline != 0 {
            body.push(run.style.underline);
        }
    }
    encode_varint(body, run.text.len() as u64);
    body.extend_from_slice(run.text.as_bytes());
}

#[inline]
pub fn encode_row_diff_parts(row_idx: u64, wrapped: bool, runs: &[RunDiff], body: &mut Vec<u8>) {
    encode_varint(body, row_idx);
    body.push(u8::from(wrapped));
    encode_varint(body, runs.len() as u64);
    for run in runs {
        encode_run_diff(run, body);
    }
}

pub fn encode_state_diff_body(d: &StateDiff, body: &mut Vec<u8>) {
    encode_varint(body, d.base_gen);
    encode_varint(body, d.target_gen);
    encode_varint(body, d.echo_input_seq);
    encode_varint(body, d.rows);
    encode_varint(body, d.cols);
    let flags: u8 = (if d.alt_screen { STATE_FLAG_ALT_SCREEN } else { 0 })
        | (if d.full_sync { STATE_FLAG_FULL_SYNC } else { 0 })
        | (if d.cursor_visible {
            STATE_FLAG_CURSOR_VISIBLE
        } else {
            0
        })
        | (if d.allow_predict {
            STATE_FLAG_ALLOW_PREDICT
        } else {
            0
        });
    body.push(flags);
    encode_varint(body, d.cursor_row);
    encode_varint(body, d.cursor_col);
    body.push(d.cursor_shape);
    encode_varint(body, d.scrollback_len);
    encode_varint(body, zigzag_encode(d.scroll_delta));
    encode_varint(body, d.dirty_rows.len() as u64);
    for row in &d.dirty_rows {
        encode_row_diff_parts(row.row_idx, row.wrapped, &row.runs, body);
    }
}

pub fn decode_state_diff_body(buf: &[u8]) -> Result<StateDiff, CodecError> {
    let mut pos = 0usize;
    let base_gen = decode_varint(buf, &mut pos)?;
    let target_gen = decode_varint(buf, &mut pos)?;
    let echo_input_seq = decode_varint(buf, &mut pos)?;
    let rows = decode_varint(buf, &mut pos)?;
    let cols = decode_varint(buf, &mut pos)?;
    if !(MIN_TERM_DIM..=MAX_TERM_ROWS).contains(&rows)
        || !(MIN_TERM_DIM..=MAX_TERM_COLS).contains(&cols)
    {
        return Err(CodecError::InvalidGeometry);
    }
    let flags = read_u8(buf, &mut pos)?;
    if (flags & !ALLOWED_STATE_FLAGS) != 0 {
        return Err(CodecError::InvalidFlags(flags));
    }
    let full_sync = (flags & STATE_FLAG_FULL_SYNC) != 0;
    if target_gen == 0 || (!full_sync && base_gen >= target_gen) {
        return Err(CodecError::InvalidGeometry);
    }
    let cursor_row = decode_varint(buf, &mut pos)?;
    let cursor_col = decode_varint(buf, &mut pos)?;
    let cursor_shape = read_u8(buf, &mut pos)?;
    if cursor_shape > 2 {
        return Err(CodecError::InvalidFlags(cursor_shape));
    }
    if cursor_row >= rows || cursor_col > cols {
        return Err(CodecError::InvalidGeometry);
    }
    let scrollback_len = decode_varint(buf, &mut pos)?;
    let scroll_delta = zigzag_decode(decode_varint(buf, &mut pos)?);
    if scroll_delta < 0 || (scroll_delta as u64) > rows {
        return Err(CodecError::InvalidGeometry);
    }
    let num_rows = decode_varint(buf, &mut pos)?;
    if num_rows > rows {
        return Err(CodecError::LimitExceeded);
    }
    let mut dirty_rows = Vec::with_capacity(num_rows as usize);
    let mut prev_row_idx: Option<u64> = None;
    for _ in 0..num_rows {
        let row_idx = decode_varint(buf, &mut pos)?;
        if row_idx >= rows || prev_row_idx.is_some_and(|p| row_idx <= p) {
            return Err(CodecError::InvalidGeometry);
        }
        prev_row_idx = Some(row_idx);

        let wrapped_b = read_u8(buf, &mut pos)?;
        if wrapped_b > 1 {
            return Err(CodecError::InvalidFlags(wrapped_b));
        }
        let wrapped = wrapped_b == 1;
        let num_runs = decode_varint(buf, &mut pos)?;
        if num_runs > cols {
            return Err(CodecError::LimitExceeded);
        }
        let mut runs = Vec::with_capacity(num_runs as usize);
        let mut prev_end_col = 0u64;
        for _ in 0..num_runs {
            let start_col = decode_varint(buf, &mut pos)?;
            let end_col = decode_varint(buf, &mut pos)?;
            if start_col >= end_col || end_col > cols || start_col < prev_end_col {
                return Err(CodecError::InvalidGeometry);
            }
            prev_end_col = end_col;
            let sflags = read_u8(buf, &mut pos)?;
            if (sflags & !ALLOWED_STYLE_FLAGS) != 0 {
                return Err(CodecError::InvalidFlags(sflags));
            }
            let (fg_raw, bg_raw, attrs, underline) = if sflags == 0 {
                (0, 0, 0, 0)
            } else {
                let fg = if (sflags & 1) != 0 {
                    read_u32_le(buf, &mut pos)?
                } else {
                    0
                };
                let bg = if (sflags & 2) != 0 {
                    read_u32_le(buf, &mut pos)?
                } else {
                    0
                };
                let at = if (sflags & 4) != 0 {
                    read_u16_le(buf, &mut pos)?
                } else {
                    0
                };
                if (at & !STYLE_ATTR_MASK) != 0 {
                    return Err(CodecError::InvalidFlags((at & 0xFF) as u8));
                }
                let ul = if (sflags & 8) != 0 {
                    read_u8(buf, &mut pos)?
                } else {
                    0
                };
                if ul > 5 {
                    return Err(CodecError::InvalidFlags(ul));
                }
                (fg, bg, at, ul)
            };
            let text = read_safe_cell_str(buf, &mut pos, 4096)?;
            if text.is_empty() {
                return Err(CodecError::InvalidGeometry);
            }
            let run_cols = end_col - start_col;
            // Fast O(1) width check for pure printable ASCII (already verified safe by read_safe_cell_str).
            let width_sum = if text.is_ascii() {
                text.len() as u64
            } else {
                let mut w = 0u64;
                let mut after_zwj = false;
                for ch in text.chars() {
                    if ch == '\u{200D}' {
                        after_zwj = true;
                    } else {
                        if !after_zwj {
                            w += ch.width().unwrap_or(0) as u64;
                        }
                        after_zwj = false;
                    }
                }
                w
            };
            if width_sum == 0 || width_sum > run_cols {
                return Err(CodecError::InvalidGeometry);
            }
            runs.push(RunDiff {
                start_col,
                end_col,
                style: RunStyle {
                    fg_raw,
                    bg_raw,
                    attrs,
                    underline,
                },
                text,
            });
        }
        dirty_rows.push(RowDiff {
            row_idx,
            wrapped,
            runs,
        });
    }
    if pos != buf.len() {
        return Err(CodecError::TrailingBytes);
    }
    Ok(StateDiff {
        base_gen,
        target_gen,
        echo_input_seq,
        rows,
        cols,
        alt_screen: (flags & STATE_FLAG_ALT_SCREEN) != 0,
        full_sync,
        cursor_visible: (flags & STATE_FLAG_CURSOR_VISIBLE) != 0,
        allow_predict: (flags & STATE_FLAG_ALLOW_PREDICT) != 0,
        cursor_row,
        cursor_col,
        cursor_shape,
        scrollback_len,
        scroll_delta,
        dirty_rows,
    })
}

/// Encodes `f` into `out` reusing `body` scratch buffer (zero heap allocations in steady state).
#[inline(never)]
pub fn encode_frame_with_scratch(f: &Frame, out: &mut Vec<u8>, body: &mut Vec<u8>) {
    body.clear();
    let tag: u8 = match f {
        Frame::Ack {
            ack_pkt_num,
            ack_state_gen,
            ack_input_seq,
            ack_sig_seq,
            ack_resize_seq,
            rtt_echo_ts_us,
        } => {
            encode_varint(body, *ack_pkt_num);
            encode_varint(body, *ack_state_gen);
            encode_varint(body, *ack_input_seq);
            encode_varint(body, *ack_sig_seq);
            encode_varint(body, *ack_resize_seq);
            encode_varint(body, *rtt_echo_ts_us);
            FRAME_ACK
        }
        Frame::Input { input_seq, bytes } => {
            encode_varint(body, *input_seq);
            encode_varint(body, bytes.len() as u64);
            body.extend_from_slice(bytes);
            FRAME_INPUT
        }
        Frame::Signal { sig_seq, sig_code } => {
            encode_varint(body, *sig_seq);
            body.push(*sig_code);
            FRAME_SIGNAL
        }
        Frame::Resize {
            resize_seq,
            rows,
            cols,
        } => {
            encode_varint(body, *resize_seq);
            encode_varint(body, *rows);
            encode_varint(body, *cols);
            FRAME_RESIZE
        }
        Frame::Ping { ts_us } => {
            encode_varint(body, *ts_us);
            FRAME_PING
        }
        Frame::Pong { ts_us } => {
            encode_varint(body, *ts_us);
            FRAME_PONG
        }
        Frame::Close {
            reason,
            exit_code,
            final_state_gen,
        } => {
            body.push(*reason);
            encode_varint(body, *exit_code as u64);
            encode_varint(body, *final_state_gen);
            FRAME_CLOSE
        }
        Frame::StateDiff(d) => {
            encode_state_diff_body(d, body);
            FRAME_STATE_DIFF
        }
        Frame::StateChunk(ch) => {
            encode_varint(body, ch.transfer_id);
            encode_varint(body, ch.target_gen);
            body.extend_from_slice(&ch.chunk_idx.to_le_bytes());
            body.extend_from_slice(&ch.chunk_count.to_le_bytes());
            body.push(if ch.compressed {
                CHUNK_FLAG_COMPRESSED
            } else {
                0
            });
            encode_varint(body, ch.data.len() as u64);
            body.extend_from_slice(&ch.data);
            FRAME_STATE_CHUNK
        }
        Frame::ScrollbackReq {
            req_id,
            start_line,
            count,
        } => {
            encode_varint(body, *req_id);
            encode_varint(body, *start_line);
            encode_varint(body, *count);
            FRAME_SCROLLBACK_REQ
        }
        Frame::ScrollbackResp {
            req_id,
            start_line,
            total_scrollback,
            lines,
        } => {
            encode_varint(body, *req_id);
            encode_varint(body, *start_line);
            encode_varint(body, *total_scrollback);
            encode_varint(body, lines.len() as u64);
            for line in lines {
                encode_varint(body, line.len() as u64);
                body.extend_from_slice(line.as_bytes());
            }
            FRAME_SCROLLBACK_RESP
        }
        Frame::BulkChunk {
            channel_id,
            offset,
            data,
        } => {
            encode_varint(body, *channel_id);
            encode_varint(body, *offset);
            encode_varint(body, data.len() as u64);
            body.extend_from_slice(data);
            FRAME_BULK_CHUNK
        }
    };
    out.push(tag);
    encode_varint(out, body.len() as u64);
    out.extend_from_slice(body);
}

pub fn encode_frame(f: &Frame, out: &mut Vec<u8>) {
    let mut body = Vec::with_capacity(64);
    encode_frame_with_scratch(f, out, &mut body);
}

/// Decodes frames from `payload` directly into reusable `out`.
pub fn decode_frames_into(payload: &[u8], out: &mut Vec<Frame>) -> Result<(), CodecError> {
    out.clear();
    let mut pos = 0usize;
    while pos < payload.len() {
        let tag = read_u8(payload, &mut pos)?;
        let body_len = decode_varint(payload, &mut pos)? as usize;
        if body_len > MAX_DECOMPRESSED_FRAME || pos + body_len > payload.len() {
            return Err(CodecError::UnexpectedEof);
        }
        let body = &payload[pos..pos + body_len];
        pos += body_len;
        let mut bpos = 0usize;
        let frame = match tag {
            FRAME_ACK => {
                let ack_pkt_num = decode_varint(body, &mut bpos)?;
                let ack_state_gen = decode_varint(body, &mut bpos)?;
                let ack_input_seq = decode_varint(body, &mut bpos)?;
                let ack_sig_seq = decode_varint(body, &mut bpos)?;
                let ack_resize_seq = decode_varint(body, &mut bpos)?;
                let rtt_echo_ts_us = decode_varint(body, &mut bpos)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Ack {
                    ack_pkt_num,
                    ack_state_gen,
                    ack_input_seq,
                    ack_sig_seq,
                    ack_resize_seq,
                    rtt_echo_ts_us,
                }
            }
            FRAME_INPUT => {
                let input_seq = decode_varint(body, &mut bpos)?;
                if input_seq == 0 {
                    return Err(CodecError::InvalidGeometry);
                }
                let n = decode_varint(body, &mut bpos)? as usize;
                if n == 0 {
                    return Err(CodecError::InvalidGeometry);
                }
                let bytes = read_bytes_vec(body, &mut bpos, n, MAX_INPUT_FRAME_BYTES)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Input { input_seq, bytes }
            }
            FRAME_SIGNAL => {
                let sig_seq = decode_varint(body, &mut bpos)?;
                if sig_seq == 0 {
                    return Err(CodecError::InvalidGeometry);
                }
                let sig_code = read_u8(body, &mut bpos)?;
                if !is_valid_signal_code(sig_code) {
                    return Err(CodecError::InvalidFlags(sig_code));
                }
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Signal { sig_seq, sig_code }
            }
            FRAME_RESIZE => {
                let resize_seq = decode_varint(body, &mut bpos)?;
                if resize_seq == 0 {
                    return Err(CodecError::InvalidGeometry);
                }
                let rows = decode_varint(body, &mut bpos)?;
                let cols = decode_varint(body, &mut bpos)?;
                if !(MIN_TERM_DIM..=MAX_TERM_ROWS).contains(&rows)
                    || !(MIN_TERM_DIM..=MAX_TERM_COLS).contains(&cols)
                {
                    return Err(CodecError::InvalidGeometry);
                }
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Resize {
                    resize_seq,
                    rows,
                    cols,
                }
            }
            FRAME_PING => {
                let ts_us = decode_varint(body, &mut bpos)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Ping { ts_us }
            }
            FRAME_PONG => {
                let ts_us = decode_varint(body, &mut bpos)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Pong { ts_us }
            }
            FRAME_CLOSE => {
                let reason = read_u8(body, &mut bpos)?;
                let exit_code_u64 = decode_varint(body, &mut bpos)?;
                if exit_code_u64 > u32::MAX as u64 {
                    return Err(CodecError::LimitExceeded);
                }
                let final_state_gen = decode_varint(body, &mut bpos)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::Close {
                    reason,
                    exit_code: exit_code_u64 as u32,
                    final_state_gen,
                }
            }
            FRAME_STATE_DIFF => Frame::StateDiff(decode_state_diff_body(body)?),
            FRAME_STATE_CHUNK => {
                let transfer_id = decode_varint(body, &mut bpos)?;
                let target_gen = decode_varint(body, &mut bpos)?;
                let chunk_idx = read_u16_le(body, &mut bpos)?;
                let chunk_count = read_u16_le(body, &mut bpos)?;
                let cflags = read_u8(body, &mut bpos)?;
                if (cflags & !ALLOWED_CHUNK_FLAGS) != 0 {
                    return Err(CodecError::InvalidFlags(cflags));
                }
                if transfer_id == 0
                    || target_gen == 0
                    || chunk_count == 0
                    || (chunk_count as usize) > MAX_STATE_CHUNKS
                    || chunk_idx >= chunk_count
                {
                    return Err(CodecError::InvalidGeometry);
                }
                let n = decode_varint(body, &mut bpos)? as usize;
                let data = read_bytes_vec(body, &mut bpos, n, MAX_CHUNK_DATA)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::StateChunk(StateChunk {
                    transfer_id,
                    target_gen,
                    chunk_idx,
                    chunk_count,
                    compressed: (cflags & CHUNK_FLAG_COMPRESSED) != 0,
                    data,
                })
            }
            FRAME_SCROLLBACK_REQ => {
                let req_id = decode_varint(body, &mut bpos)?;
                let start_line = decode_varint(body, &mut bpos)?;
                let count = decode_varint(body, &mut bpos)?;
                if count == 0 || (count as usize) > MAX_SCROLLBACK_BATCH {
                    return Err(CodecError::LimitExceeded);
                }
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::ScrollbackReq {
                    req_id,
                    start_line,
                    count,
                }
            }
            FRAME_SCROLLBACK_RESP => {
                let req_id = decode_varint(body, &mut bpos)?;
                let start_line = decode_varint(body, &mut bpos)?;
                let total_scrollback = decode_varint(body, &mut bpos)?;
                let num_lines = decode_varint(body, &mut bpos)? as usize;
                if num_lines > MAX_SCROLLBACK_BATCH {
                    return Err(CodecError::LimitExceeded);
                }
                let mut lines = Vec::with_capacity(num_lines);
                for _ in 0..num_lines {
                    lines.push(read_safe_cell_str(body, &mut bpos, 4096)?);
                }
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::ScrollbackResp {
                    req_id,
                    start_line,
                    total_scrollback,
                    lines,
                }
            }
            FRAME_BULK_CHUNK => {
                let channel_id = decode_varint(body, &mut bpos)?;
                let offset = decode_varint(body, &mut bpos)?;
                let n = decode_varint(body, &mut bpos)? as usize;
                let data = read_bytes_vec(body, &mut bpos, n, 1024)?;
                if bpos != body.len() {
                    return Err(CodecError::TrailingBytes);
                }
                Frame::BulkChunk {
                    channel_id,
                    offset,
                    data,
                }
            }
            other => return Err(CodecError::InvalidTag(other)),
        };
        out.push(frame);
    }
    Ok(())
}

pub fn decode_frames(payload: &[u8]) -> Result<Vec<Frame>, CodecError> {
    let mut out = Vec::new();
    decode_frames_into(payload, &mut out)?;
    Ok(out)
}
