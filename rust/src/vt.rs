//! Lean, high-speed pure-Rust VT500/xterm virtual terminal emulator for server-side
//! state synchronization. Supports 16/256/truecolor SGR, attrs (`ATTR_HIDDEN` etc.),
//! alternate screen, scroll regions, row-identity scroll tracking, bounded scrollback ring,
//! UTF-8 + wide characters, and DSR/DA replies.

use std::collections::VecDeque;
use unicode_width::UnicodeWidthChar;

use crate::frame::{
    clamp_term_cols, clamp_term_rows, RunDiff, RunStyle, ATTR_BLINK, ATTR_BOLD, ATTR_DIM,
    ATTR_HIDDEN, ATTR_ITALIC, ATTR_OVERLINE, ATTR_REVERSE, ATTR_STRIKE,
};

pub const COLOR_TAG_DEFAULT: u32 = 0;
pub const COLOR_TAG_INDEXED: u32 = 1 << 24;
pub const COLOR_TAG_RGB: u32 = 2 << 24;
pub const DEFAULT_SCROLLBACK_LIMIT: usize = 10_000;

#[inline]
pub const fn pack_indexed(idx: u8) -> u32 {
    COLOR_TAG_INDEXED | (idx as u32)
}

#[inline]
pub const fn pack_rgb(r: u8, g: u8, b: u8) -> u32 {
    COLOR_TAG_RGB | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
}

/// Compact 16-byte cell representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C)]
pub struct Cell {
    pub ch: char,
    pub fg_raw: u32,
    pub bg_raw: u32,
    pub attrs: u16,
    pub underline: u8,
    pub width: u8, // 0 = continuation of wide char, 1 = normal, 2 = wide head
}

impl Default for Cell {
    #[inline]
    fn default() -> Self {
        Self {
            ch: ' ',
            fg_raw: 0,
            bg_raw: 0,
            attrs: 0,
            underline: 0,
            width: 1,
        }
    }
}

impl Cell {
    #[inline]
    pub const fn style(&self) -> RunStyle {
        RunStyle {
            fg_raw: self.fg_raw,
            bg_raw: self.bg_raw,
            attrs: self.attrs,
            underline: self.underline,
        }
    }

    #[inline]
    pub fn is_blank_default(&self) -> bool {
        self.ch == ' '
            && self.width == 1
            && self.fg_raw == 0
            && self.bg_raw == 0
            && self.attrs == 0
            && self.underline == 0
    }
}

#[inline]
fn is_safe_scalar(c: char) -> bool {
    let cp = c as u32;
    cp >= 0x20 && cp != 0x7F && !(0x80..=0x9F).contains(&cp)
}

const ROW_FLAG_COMPLEX: u8 = 1 << 0; // non_ascii, widths, or styles non-empty
const ROW_FLAG_REDACT_SLOW: u8 = 1 << 1; // non_ascii, widths non-empty, or ATTR_HIDDEN present

/// Per-row metadata stored alongside a single contiguous `ascii` slab in `Screen`.
/// Invariant: every column in `len..cols` is blank default (`' '`, width 1, default style).
/// Auxiliary vectors (`non_ascii`, `widths`, `styles`) stay empty on plain ASCII rows.
#[derive(Debug, Clone)]
struct RowMeta {
    id: u64,
    mod_gen: u64,
    wrapped: bool,
    len: u16,
    flags: u8,
    non_ascii: Vec<char>,
    widths: Vec<u8>,
    styles: Vec<RunStyle>,
}

impl RowMeta {
    #[inline]
    fn blank(id: u64) -> Self {
        Self {
            id,
            mod_gen: 0,
            wrapped: false,
            len: 0,
            flags: 0,
            non_ascii: Vec::new(),
            widths: Vec::new(),
            styles: Vec::new(),
        }
    }

    #[inline(always)]
    fn reset(&mut self, new_id: u64, mod_gen: u64) {
        self.id = new_id;
        self.mod_gen = mod_gen;
        self.wrapped = false;
        self.len = 0;
        if self.flags != 0 {
            self.flags = 0;
            self.non_ascii.clear();
            self.widths.clear();
            self.styles.clear();
        }
    }

    #[inline]
    fn clear_content(&mut self, mod_gen: u64) {
        self.mod_gen = mod_gen;
        self.len = 0;
        if self.flags != 0 {
            self.flags = 0;
            self.non_ascii.clear();
            self.widths.clear();
            self.styles.clear();
        }
    }

    #[inline]
    fn ensure_gap_blank(&mut self, ascii_row: &mut [u8], col: usize) {
        let len = self.len as usize;
        if col > len {
            ascii_row[len..col].fill(b' ');
            if !self.non_ascii.is_empty() {
                self.non_ascii[len..col].fill(' ');
            }
            if !self.widths.is_empty() {
                self.widths[len..col].fill(1);
            }
            if !self.styles.is_empty() {
                self.styles[len..col].fill(RunStyle::default());
            }
        }
    }

    #[inline(always)]
    fn write_ascii_slice(
        &mut self,
        ascii_row: &mut [u8],
        start_col: usize,
        slice: &[u8],
        style: RunStyle,
        style_is_default: bool,
        mod_gen: u64,
    ) {
        let end = start_col + slice.len();
        self.mod_gen = mod_gen;
        if style_is_default && self.flags == 0 {
            let len = self.len as usize;
            if start_col > len {
                ascii_row[len..start_col].fill(b' ');
            }
            ascii_row[start_col..end].copy_from_slice(slice);
            if end > len {
                self.len = end as u16;
            }
            return;
        }
        self.write_ascii_slice_slow(ascii_row, start_col, slice, style);
    }

    #[cold]
    #[inline(never)]
    fn write_ascii_slice_slow(
        &mut self,
        ascii_row: &mut [u8],
        start_col: usize,
        slice: &[u8],
        style: RunStyle,
    ) {
        let cols = ascii_row.len();
        let end = start_col + slice.len();
        self.ensure_gap_blank(ascii_row, start_col);
        if style != RunStyle::default() {
            if self.styles.is_empty() {
                self.styles.resize(cols, RunStyle::default());
            }
            self.flags |= ROW_FLAG_COMPLEX;
            if (style.attrs & ATTR_HIDDEN) != 0 {
                self.flags |= ROW_FLAG_REDACT_SLOW;
            }
        }
        ascii_row[start_col..end].copy_from_slice(slice);
        if !self.styles.is_empty() {
            self.styles[start_col..end].fill(style);
        }
        if !self.non_ascii.is_empty() {
            for (dst, &b) in self.non_ascii[start_col..end].iter_mut().zip(slice) {
                *dst = b as char;
            }
        }
        if !self.widths.is_empty() {
            self.widths[start_col..end].fill(1);
        }
        if end > self.len as usize {
            self.len = end as u16;
        }
    }

    fn write_char(
        &mut self,
        ascii_row: &mut [u8],
        col: usize,
        ch: char,
        eff_w: u8,
        style: RunStyle,
        mod_gen: u64,
    ) {
        let cols = ascii_row.len();
        self.mod_gen = mod_gen;
        self.ensure_gap_blank(ascii_row, col);
        if !ch.is_ascii() && self.non_ascii.is_empty() {
            self.non_ascii.resize(cols, ' ');
            for k in 0..(self.len as usize) {
                self.non_ascii[k] = ascii_row[k] as char;
            }
            self.flags |= ROW_FLAG_COMPLEX | ROW_FLAG_REDACT_SLOW;
        }
        if eff_w != 1 && self.widths.is_empty() {
            self.widths.resize(cols, 1);
            self.flags |= ROW_FLAG_COMPLEX | ROW_FLAG_REDACT_SLOW;
        }
        if style != RunStyle::default() {
            if self.styles.is_empty() {
                self.styles.resize(cols, RunStyle::default());
            }
            self.flags |= ROW_FLAG_COMPLEX;
            if (style.attrs & ATTR_HIDDEN) != 0 {
                self.flags |= ROW_FLAG_REDACT_SLOW;
            }
        }
        ascii_row[col] = if ch.is_ascii() { ch as u8 } else { b' ' };
        if !self.non_ascii.is_empty() {
            self.non_ascii[col] = ch;
        }
        if !self.widths.is_empty() {
            self.widths[col] = eff_w;
        }
        if !self.styles.is_empty() {
            self.styles[col] = style;
        }
        if eff_w == 2 && col + 1 < cols {
            ascii_row[col + 1] = b' ';
            if !self.non_ascii.is_empty() {
                self.non_ascii[col + 1] = ' ';
            }
            self.widths[col + 1] = 0;
            if !self.styles.is_empty() {
                self.styles[col + 1] = style;
            }
        }
        let end = col + eff_w as usize;
        if end > self.len as usize {
            self.len = end as u16;
        }
    }

    #[inline]
    fn erase_from(&mut self, col: usize, mod_gen: u64) {
        if col == 0 {
            self.clear_content(mod_gen);
        } else {
            self.mod_gen = mod_gen;
            if col < self.len as usize {
                self.len = col as u16;
            }
        }
    }

    #[inline]
    fn erase_to_inclusive(&mut self, ascii_row: &mut [u8], col: usize, mod_gen: u64) {
        self.mod_gen = mod_gen;
        let end = (col + 1).min(self.len as usize);
        if end == 0 {
            return;
        }
        ascii_row[..end].fill(b' ');
        if !self.non_ascii.is_empty() {
            self.non_ascii[..end].fill(' ');
        }
        if !self.widths.is_empty() {
            self.widths[..end].fill(1);
        }
        if !self.styles.is_empty() {
            self.styles[..end].fill(RunStyle::default());
        }
    }

    #[inline(always)]
    fn cell_ch(&self, ascii_row: &[u8], c: usize) -> char {
        if self.non_ascii.is_empty() {
            ascii_row[c] as char
        } else {
            self.non_ascii[c]
        }
    }

    #[inline(always)]
    fn cell_width(&self, c: usize) -> u8 {
        if self.widths.is_empty() {
            1
        } else {
            self.widths[c]
        }
    }

    #[inline(always)]
    fn cell_style(&self, c: usize) -> RunStyle {
        if self.styles.is_empty() {
            RunStyle::default()
        } else {
            self.styles[c]
        }
    }

    #[inline(always)]
    fn is_blank_default_at(&self, ascii_row: &[u8], c: usize) -> bool {
        self.cell_width(c) == 1
            && self.cell_ch(ascii_row, c) == ' '
            && self.cell_style(c) == RunStyle::default()
    }

    #[inline(always)]
    fn write_redacted_into(&self, ascii_row: &[u8], out: &mut Vec<u8>) {
        let len = self.len as usize;
        if len == 0 {
            return;
        }
        if (self.flags & ROW_FLAG_REDACT_SLOW) == 0 {
            let slice = &ascii_row[..len];
            let mut end = len;
            while end > 0 && slice[end - 1] == b' ' {
                end -= 1;
            }
            out.extend_from_slice(&slice[..end]);
            return;
        }
        self.write_redacted_slow(ascii_row, out);
    }

    #[cold]
    #[inline(never)]
    fn write_redacted_slow(&self, ascii_row: &[u8], out: &mut Vec<u8>) {
        let mut last = self.len as usize;
        while last > 0 {
            let i = last - 1;
            let w = self.cell_width(i);
            let ch = self.cell_ch(ascii_row, i);
            let hidden = !self.styles.is_empty() && (self.styles[i].attrs & ATTR_HIDDEN) != 0;
            if w > 0 && (ch != ' ' || hidden) {
                break;
            }
            last -= 1;
        }
        out.reserve(last);
        let mut tmp = [0u8; 4];
        for i in 0..last {
            if self.cell_width(i) == 0 {
                continue;
            }
            let hidden = !self.styles.is_empty() && (self.styles[i].attrs & ATTR_HIDDEN) != 0;
            if hidden {
                out.push(b' ');
            } else {
                let ch = self.cell_ch(ascii_row, i);
                if ch.is_ascii() {
                    out.push(ch as u8);
                } else {
                    out.extend_from_slice(ch.encode_utf8(&mut tmp).as_bytes());
                }
            }
        }
    }

    fn to_runs_clamped(&self, ascii_row: &[u8], max_cols: usize) -> Vec<RunDiff> {
        let limit = (self.len as usize).min(max_cols);
        if limit == 0 {
            return Vec::new();
        }
        if (self.flags & ROW_FLAG_COMPLEX) == 0 {
            let bytes = &ascii_row[..limit];
            let mut runs = Vec::with_capacity(2);
            let mut c = 0usize;
            while c < limit {
                while c < limit && bytes[c] == b' ' {
                    c += 1;
                }
                if c >= limit {
                    break;
                }
                let start = c;
                while c < limit {
                    if bytes[c] == b' ' {
                        let mut s = c;
                        while s < limit && bytes[s] == b' ' {
                            s += 1;
                        }
                        if s >= limit || (s - c) >= 4 {
                            break;
                        }
                        c = s;
                    } else {
                        c += 1;
                    }
                }
                if start < c {
                    let text = core::str::from_utf8(&bytes[start..c])
                        .unwrap_or("")
                        .to_owned();
                    runs.push(RunDiff {
                        start_col: start as u64,
                        end_col: c as u64,
                        style: RunStyle::default(),
                        text,
                    });
                }
            }
            return runs;
        }
        self.to_runs_general(ascii_row, limit)
    }

    fn to_runs_general(&self, ascii_row: &[u8], limit: usize) -> Vec<RunDiff> {
        let mut runs = Vec::new();
        let mut c = 0usize;
        while c < limit {
            if self.is_blank_default_at(ascii_row, c) || self.cell_width(c) == 0 {
                c += 1;
                continue;
            }
            let start = c;
            let style = self.cell_style(c);
            let mut text = String::new();
            while c < limit {
                let w = self.cell_width(c);
                if w == 0 {
                    c += 1;
                    continue;
                }
                if self.cell_style(c) != style {
                    break;
                }
                if self.is_blank_default_at(ascii_row, c) {
                    let mut s = c;
                    while s < limit && self.is_blank_default_at(ascii_row, s) {
                        s += 1;
                    }
                    if s >= limit || (s - c) >= 4 {
                        break;
                    }
                }
                let ch = self.cell_ch(ascii_row, c);
                text.push(if is_safe_scalar(ch) { ch } else { ' ' });
                c += (w as usize).max(1);
            }
            let end = c.min(limit);
            if !text.is_empty() && start < end {
                runs.push(RunDiff {
                    start_col: start as u64,
                    end_col: end as u64,
                    style,
                    text,
                });
            }
        }
        runs
    }
}

/// Borrowed view of a single logical VT row backed by the screen's contiguous ASCII slab.
pub struct VtRowRef<'a> {
    pub id: u64,
    pub mod_gen: u64,
    pub wrapped: bool,
    meta: &'a RowMeta,
    ascii: &'a [u8],
}

impl<'a> VtRowRef<'a> {
    #[inline]
    pub fn to_runs_clamped(&self, max_cols: usize) -> Vec<RunDiff> {
        self.meta.to_runs_clamped(self.ascii, max_cols)
    }

    #[inline]
    pub fn redacted_plain_text(&self) -> String {
        let mut out = Vec::with_capacity(self.meta.len as usize);
        self.meta.write_redacted_into(self.ascii, &mut out);
        String::from_utf8(out).unwrap_or_default()
    }
}

/// Compact flat-buffer scrollback ring: zero per-line heap allocations on eviction,
/// storing only a 4-byte `u32` end-offset per line in a contiguous UTF-8 byte buffer.
#[derive(Debug, Clone)]
struct ScrollbackRing {
    buf: Vec<u8>,
    base_off: u32,
    first_start: u32, // offset of oldest retained line relative to `base_off`
    ends: VecDeque<u32>,
    limit: usize,
}

impl ScrollbackRing {
    fn new(limit: usize) -> Self {
        Self {
            buf: Vec::new(),
            base_off: 0,
            first_start: 0,
            ends: VecDeque::new(),
            limit,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.ends.len()
    }

    fn clear(&mut self) {
        self.buf.clear();
        self.base_off = 0;
        self.first_start = 0;
        self.ends.clear();
    }

    #[cold]
    fn compact(&mut self) {
        let dead = self.first_start as usize;
        if dead > 0 && dead <= self.buf.len() {
            self.buf.drain(..dead);
            let delta = self.first_start;
            for e in &mut self.ends {
                *e -= delta;
            }
            self.first_start = 0;
            self.base_off = 0;
        } else if self.ends.is_empty() {
            self.buf.clear();
            self.first_start = 0;
            self.base_off = 0;
        }
    }

    #[inline(always)]
    fn push_row(&mut self, meta: &RowMeta, ascii_row: &[u8]) {
        if self.limit == 0 {
            return;
        }
        if self.ends.len() >= self.limit {
            if let Some(popped_end) = self.ends.pop_front() {
                self.first_start = popped_end;
            }
            let dead = self.first_start as usize;
            if (dead >= 65_536 && dead * 2 >= self.buf.len()) || self.buf.len() >= 1_000_000_000 {
                self.compact();
            }
        } else if self.buf.is_empty() {
            self.buf.reserve(4096);
            self.ends.reserve(64);
        }
        meta.write_redacted_into(ascii_row, &mut self.buf);
        self.ends.push_back(self.buf.len() as u32);
    }

    fn get_str(&self, idx: usize) -> Option<&str> {
        let &end = self.ends.get(idx)?;
        let start = if idx == 0 {
            self.first_start
        } else {
            self.ends[idx - 1]
        };
        core::str::from_utf8(&self.buf[start as usize..end as usize]).ok()
    }
}

/// SWAR scan returning the length of the leading run of printable ASCII bytes (`0x20..=0x7E`).
#[inline(always)]
fn scan_printable_ascii(bytes: &[u8]) -> usize {
    const HIGH_BITS: u64 = 0x8080_8080_8080_8080;
    const LOW_MASK: u64 = 0x7F7F_7F7F_7F7F_7F7F;
    const ADD_LOW: u64 = 0x6060_6060_6060_6060;
    const ADD_ONE: u64 = 0x0101_0101_0101_0101;

    let mut i = 0usize;
    let len = bytes.len();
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
            return i + (bad.trailing_zeros() as usize >> 3);
        }
        i += 8;
    }
    while i < len {
        if bytes[i].wrapping_sub(0x20) >= 0x5F {
            break;
        }
        i += 1;
    }
    i
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseState {
    Ground,
    Esc,
    Csi,
    Osc,
    OscEsc,
}

#[derive(Debug, Clone)]
struct Screen {
    rows: usize,
    cols: usize,
    /// Single contiguous `rows * cols` ASCII slab (1 allocation, L1-cache-resident).
    ascii_slab: Vec<u8>,
    meta: Vec<RowMeta>,
    head: usize, // ring-buffer index of logical row 0
    scrollback: ScrollbackRing,
    cursor_row: usize,
    cursor_col: usize,
    pending_wrap: bool,
    saved_cursor: (usize, usize, RunStyle),
    scroll_top: usize,
    scroll_bottom: usize,
    style: RunStyle,
}

impl Screen {
    fn new(rows: usize, cols: usize, scrollback_limit: usize, next_id: &mut u64) -> Self {
        let mut meta = Vec::with_capacity(rows);
        for _ in 0..rows {
            *next_id += 1;
            meta.push(RowMeta::blank(*next_id));
        }
        Self {
            rows,
            cols,
            ascii_slab: vec![b' '; rows * cols],
            meta,
            head: 0,
            scrollback: ScrollbackRing::new(scrollback_limit),
            cursor_row: 0,
            cursor_col: 0,
            pending_wrap: false,
            saved_cursor: (0, 0, RunStyle::default()),
            scroll_top: 0,
            scroll_bottom: rows.saturating_sub(1),
            style: RunStyle::default(),
        }
    }

    #[inline(always)]
    fn phys_row(&self, logical: usize) -> usize {
        let idx = self.head + logical;
        if idx >= self.rows {
            idx - self.rows
        } else {
            idx
        }
    }

    #[inline(always)]
    fn row_ref(&self, logical: usize) -> VtRowRef<'_> {
        let p = self.phys_row(logical);
        let m = &self.meta[p];
        let off = p * self.cols;
        VtRowRef {
            id: m.id,
            mod_gen: m.mod_gen,
            wrapped: m.wrapped,
            meta: m,
            ascii: &self.ascii_slab[off..off + self.cols],
        }
    }

    fn linearize(&mut self) {
        if self.head != 0 {
            self.meta.rotate_left(self.head);
            self.ascii_slab.rotate_left(self.head * self.cols);
            self.head = 0;
        }
    }

    #[cold]
    fn resize(&mut self, new_rows: usize, new_cols: usize, next_id: &mut u64, mod_gen: u64) {
        self.linearize();
        let old_cols = self.cols;
        if new_cols != old_cols {
            let mut new_slab = vec![b' '; self.rows * new_cols];
            let copy_w = old_cols.min(new_cols);
            for (r, m) in self.meta.iter_mut().enumerate() {
                m.mod_gen = mod_gen;
                if new_cols < m.len as usize {
                    m.len = new_cols as u16;
                }
                let src_off = r * old_cols;
                let dst_off = r * new_cols;
                new_slab[dst_off..dst_off + copy_w]
                    .copy_from_slice(&self.ascii_slab[src_off..src_off + copy_w]);
                if !m.non_ascii.is_empty() {
                    m.non_ascii.resize(new_cols, ' ');
                }
                if !m.widths.is_empty() {
                    m.widths.resize(new_cols, 1);
                }
                if !m.styles.is_empty() {
                    m.styles.resize(new_cols, RunStyle::default());
                }
            }
            self.ascii_slab = new_slab;
            self.cols = new_cols;
        } else {
            for m in &mut self.meta {
                m.mod_gen = mod_gen;
            }
        }

        while self.meta.len() < new_rows {
            *next_id += 1;
            let mut m = RowMeta::blank(*next_id);
            m.mod_gen = mod_gen;
            self.meta.push(m);
            self.ascii_slab.resize(self.meta.len() * new_cols, b' ');
        }
        while self.meta.len() > new_rows {
            if self.cursor_row + 1 < self.meta.len() {
                self.meta.pop();
                self.ascii_slab.truncate(self.meta.len() * new_cols);
            } else {
                let evicted = self.meta.remove(0);
                self.scrollback
                    .push_row(&evicted, &self.ascii_slab[..new_cols]);
                self.ascii_slab.drain(..new_cols);
                self.cursor_row = self.cursor_row.saturating_sub(1);
            }
        }
        self.rows = new_rows;
        self.scroll_top = 0;
        self.scroll_bottom = new_rows.saturating_sub(1);
        self.cursor_row = self.cursor_row.min(new_rows.saturating_sub(1));
        self.cursor_col = self.cursor_col.min(new_cols.saturating_sub(1));
        self.pending_wrap = false;
    }

    #[inline(always)]
    fn scroll_up(&mut self, count: usize, next_id: &mut u64, mod_gen: u64) {
        let top = self.scroll_top;
        let bot = self.scroll_bottom.min(self.rows.saturating_sub(1));
        if top > bot {
            return;
        }
        let region = bot - top + 1;
        let n = count.min(region);
        // O(1) ring-buffer rotation for full-screen scroll (zero shifting, zero allocation!)
        if top == 0 && bot + 1 == self.rows {
            let cols = self.cols;
            for _ in 0..n {
                let evicted_idx = self.head;
                let off = evicted_idx * cols;
                self.scrollback
                    .push_row(&self.meta[evicted_idx], &self.ascii_slab[off..off + cols]);
                *next_id += 1;
                self.meta[evicted_idx].reset(*next_id, mod_gen);
                self.head += 1;
                if self.head == self.rows {
                    self.head = 0;
                }
            }
            return;
        }
        self.scroll_up_region(top, bot, n, next_id, mod_gen);
    }

    #[cold]
    fn scroll_up_region(
        &mut self,
        top: usize,
        bot: usize,
        n: usize,
        next_id: &mut u64,
        mod_gen: u64,
    ) {
        self.linearize();
        for i in 0..n {
            *next_id += 1;
            self.meta[top + i].reset(*next_id, mod_gen);
        }
        self.meta[top..=bot].rotate_left(n);
        let c = self.cols;
        self.ascii_slab[top * c..(bot + 1) * c].rotate_left(n * c);
    }

    #[cold]
    fn scroll_down(&mut self, count: usize, next_id: &mut u64, mod_gen: u64) {
        let top = self.scroll_top;
        let bot = self.scroll_bottom.min(self.rows.saturating_sub(1));
        if top > bot {
            return;
        }
        let region = bot - top + 1;
        let n = count.min(region);
        if top == 0 && bot + 1 == self.rows {
            for _ in 0..n {
                if self.head == 0 {
                    self.head = self.rows - 1;
                } else {
                    self.head -= 1;
                }
                *next_id += 1;
                self.meta[self.head].reset(*next_id, mod_gen);
            }
            return;
        }
        self.linearize();
        for i in 0..n {
            *next_id += 1;
            self.meta[bot - i].reset(*next_id, mod_gen);
        }
        self.meta[top..=bot].rotate_right(n);
        let c = self.cols;
        self.ascii_slab[top * c..(bot + 1) * c].rotate_right(n * c);
    }

    #[inline(always)]
    fn linefeed(&mut self, next_id: &mut u64, mod_gen: u64) {
        self.pending_wrap = false;
        if self.cursor_row == self.scroll_bottom {
            self.scroll_up(1, next_id, mod_gen);
        } else if self.cursor_row + 1 < self.rows {
            self.cursor_row += 1;
        }
    }

    #[inline(always)]
    fn put_ascii_run(&mut self, mut slice: &[u8], next_id: &mut u64, mod_gen: u64) {
        while !slice.is_empty() {
            if self.pending_wrap {
                let p = self.phys_row(self.cursor_row);
                self.meta[p].wrapped = true;
                self.meta[p].mod_gen = mod_gen;
                self.cursor_col = 0;
                self.linefeed(next_id, mod_gen);
            }
            let avail = self.cols - self.cursor_col;
            let take = slice.len().min(avail);
            let p = self.phys_row(self.cursor_row);
            let off = p * self.cols;
            let style = self.style;
            let style_is_default = style == RunStyle::default();
            self.meta[p].write_ascii_slice(
                &mut self.ascii_slab[off..off + self.cols],
                self.cursor_col,
                &slice[..take],
                style,
                style_is_default,
                mod_gen,
            );
            if self.cursor_col + take >= self.cols {
                self.cursor_col = self.cols.saturating_sub(1);
                self.pending_wrap = true;
            } else {
                self.cursor_col += take;
            }
            slice = &slice[take..];
        }
    }

    fn put_char(&mut self, ch: char, next_id: &mut u64, mod_gen: u64) {
        let w = if ch.is_ascii() {
            if (ch as u32) >= 0x20 && (ch as u32) < 0x7F {
                1
            } else {
                0
            }
        } else {
            ch.width().unwrap_or(1)
        };
        if w == 0 {
            return;
        }
        if self.pending_wrap || (w == 2 && self.cursor_col + 1 >= self.cols && self.cols > 1) {
            let p = self.phys_row(self.cursor_row);
            self.meta[p].wrapped = true;
            self.meta[p].mod_gen = mod_gen;
            self.cursor_col = 0;
            self.linefeed(next_id, mod_gen);
        }
        if self.cursor_col >= self.cols {
            self.cursor_col = self.cols.saturating_sub(1);
        }
        let r = self.cursor_row;
        let c = self.cursor_col;
        let eff_w = if w == 2 && c + 1 < self.cols { 2 } else { 1 };
        let style = self.style;
        let p = self.phys_row(r);
        let off = p * self.cols;
        self.meta[p].write_char(
            &mut self.ascii_slab[off..off + self.cols],
            c,
            ch,
            eff_w as u8,
            style,
            mod_gen,
        );
        if c + eff_w >= self.cols {
            self.cursor_col = self.cols.saturating_sub(1);
            self.pending_wrap = true;
        } else {
            self.cursor_col = c + eff_w;
        }
    }
}

pub struct VirtualTerminal {
    primary: Screen,
    alt: Option<Screen>,
    alt_active: bool,
    cursor_visible: bool,
    cursor_shape: u8,
    next_row_id: u64,
    mod_counter: u64,
    state: ParseState,
    csi_params: [u16; 16],
    csi_param_len: usize,
    csi_cur: u16,
    csi_has_cur: bool,
    csi_private: bool,
    utf8_buf: [u8; 4],
    utf8_len: usize,
    utf8_need: usize,
    replies: Vec<Vec<u8>>,
}

impl VirtualTerminal {
    pub fn new(rows: u64, cols: u64) -> Self {
        let r = clamp_term_rows(rows) as usize;
        let c = clamp_term_cols(cols) as usize;
        let mut next_row_id = 0u64;
        let primary = Screen::new(r, c, DEFAULT_SCROLLBACK_LIMIT, &mut next_row_id);
        Self {
            primary,
            alt: None,
            alt_active: false,
            cursor_visible: true,
            cursor_shape: 0,
            next_row_id,
            mod_counter: 1,
            state: ParseState::Ground,
            csi_params: [0; 16],
            csi_param_len: 0,
            csi_cur: 0,
            csi_has_cur: false,
            csi_private: false,
            utf8_buf: [0; 4],
            utf8_len: 0,
            utf8_need: 0,
            replies: Vec::new(),
        }
    }

    #[inline(always)]
    fn active(&self) -> &Screen {
        if self.alt_active {
            self.alt.as_ref().unwrap_or(&self.primary)
        } else {
            &self.primary
        }
    }

    #[inline(always)]
    fn active_mut(&mut self) -> &mut Screen {
        if self.alt_active {
            self.alt.as_mut().unwrap_or(&mut self.primary)
        } else {
            &mut self.primary
        }
    }

    #[inline]
    pub fn rows(&self) -> u64 {
        self.active().rows as u64
    }

    #[inline]
    pub fn cols(&self) -> u64 {
        self.active().cols as u64
    }

    #[inline]
    pub fn is_alt_screen(&self) -> bool {
        self.alt_active
    }

    #[inline]
    pub fn cursor_visible(&self) -> bool {
        self.cursor_visible
    }

    #[inline]
    pub fn cursor_pos(&self) -> (u64, u64, u8) {
        let s = self.active();
        (s.cursor_row as u64, s.cursor_col as u64, self.cursor_shape)
    }

    #[inline]
    pub fn scrollback_len(&self) -> u64 {
        self.primary.scrollback.len() as u64
    }

    #[inline]
    pub const fn mod_gen(&self) -> u64 {
        self.mod_counter
    }

    #[inline]
    pub fn row(&self, logical_row: usize) -> Option<VtRowRef<'_>> {
        let s = self.active();
        if logical_row < s.rows {
            Some(s.row_ref(logical_row))
        } else {
            None
        }
    }

    pub fn row_text(&self, row: u64) -> String {
        self.row(row as usize)
            .map(|r| r.redacted_plain_text())
            .unwrap_or_default()
    }

    pub fn scrollback_redacted_lines(&self, start: u64, count: u64) -> Vec<String> {
        let total = self.primary.scrollback.len();
        let start = start as usize;
        if start >= total || count == 0 {
            return Vec::new();
        }
        let n = (count as usize).min(total - start).min(256);
        let mut out = Vec::with_capacity(n);
        for i in 0..n {
            out.push(
                self.primary
                    .scrollback
                    .get_str(start + i)
                    .unwrap_or("")
                    .to_owned(),
            );
        }
        out
    }

    pub fn drain_replies(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.replies)
    }

    pub fn resize(&mut self, rows: u64, cols: u64) {
        let r = clamp_term_rows(rows) as usize;
        let c = clamp_term_cols(cols) as usize;
        self.mod_counter += 1;
        let mg = self.mod_counter;
        self.primary.resize(r, c, &mut self.next_row_id, mg);
        if let Some(alt) = self.alt.as_mut() {
            alt.resize(r, c, &mut self.next_row_id, mg);
        }
    }

    pub fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.mod_counter += 1;
        let mg = self.mod_counter;
        let mut i = 0usize;
        let len = bytes.len();
        while i < len {
            if self.state == ParseState::Ground && self.utf8_need == 0 {
                let run_len = scan_printable_ascii(&bytes[i..]);
                if run_len > 0 {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.put_ascii_run(&bytes[i..i + run_len], &mut self.next_row_id, mg);
                    i += run_len;
                    if i >= len {
                        break;
                    }
                }
                // Handle CR / CRLF / LF inline without re-entering SWAR scan on '\n'
                let b = bytes[i];
                if b == b'\r' {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.cursor_col = 0;
                    s.pending_wrap = false;
                    i += 1;
                    if i < len && bytes[i] == b'\n' {
                        s.linefeed(&mut self.next_row_id, mg);
                        i += 1;
                    }
                    continue;
                }
                if b == b'\n' {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.linefeed(&mut self.next_row_id, mg);
                    i += 1;
                    continue;
                }
            }
            self.feed_byte(bytes[i], mg);
            i += 1;
        }
    }

    #[cold]
    fn feed_byte(&mut self, b: u8, mg: u64) {
        if self.utf8_need > 0 {
            if (b & 0xC0) == 0x80 {
                self.utf8_buf[self.utf8_len] = b;
                self.utf8_len += 1;
                if self.utf8_len == self.utf8_need {
                    if let Ok(s) = core::str::from_utf8(&self.utf8_buf[..self.utf8_len]) {
                        if let Some(ch) = s.chars().next() {
                            let scr = if self.alt_active {
                                self.alt.as_mut().unwrap_or(&mut self.primary)
                            } else {
                                &mut self.primary
                            };
                            scr.put_char(ch, &mut self.next_row_id, mg);
                        }
                    }
                    self.utf8_len = 0;
                    self.utf8_need = 0;
                }
                return;
            } else {
                self.utf8_len = 0;
                self.utf8_need = 0;
            }
        }

        match self.state {
            ParseState::Ground => match b {
                0x1B => self.state = ParseState::Esc,
                b'\r' => {
                    let s = self.active_mut();
                    s.cursor_col = 0;
                    s.pending_wrap = false;
                }
                b'\n' | 0x0B | 0x0C => {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.linefeed(&mut self.next_row_id, mg);
                }
                0x08 => {
                    let s = self.active_mut();
                    s.pending_wrap = false;
                    s.cursor_col = s.cursor_col.saturating_sub(1);
                }
                b'\t' => {
                    let s = self.active_mut();
                    s.pending_wrap = false;
                    let next = ((s.cursor_col / 8) + 1) * 8;
                    s.cursor_col = next.min(s.cols.saturating_sub(1));
                }
                0x20..=0x7E => {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.put_ascii_run(&[b], &mut self.next_row_id, mg);
                }
                0xC2..=0xDF => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_need = 2;
                }
                0xE0..=0xEF => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_need = 3;
                }
                0xF0..=0xF4 => {
                    self.utf8_buf[0] = b;
                    self.utf8_len = 1;
                    self.utf8_need = 4;
                }
                _ => {}
            },
            ParseState::Esc => match b {
                b'[' => {
                    self.state = ParseState::Csi;
                    self.csi_param_len = 0;
                    self.csi_cur = 0;
                    self.csi_has_cur = false;
                    self.csi_private = false;
                }
                b']' => self.state = ParseState::Osc,
                b'7' => {
                    let s = self.active_mut();
                    s.saved_cursor = (s.cursor_row, s.cursor_col, s.style);
                    self.state = ParseState::Ground;
                }
                b'8' => {
                    let s = self.active_mut();
                    let (r, c, st) = s.saved_cursor;
                    s.cursor_row = r.min(s.rows.saturating_sub(1));
                    s.cursor_col = c.min(s.cols.saturating_sub(1));
                    s.style = st;
                    s.pending_wrap = false;
                    self.state = ParseState::Ground;
                }
                b'M' => {
                    let s = if self.alt_active {
                        self.alt.as_mut().unwrap_or(&mut self.primary)
                    } else {
                        &mut self.primary
                    };
                    s.pending_wrap = false;
                    if s.cursor_row == s.scroll_top {
                        s.scroll_down(1, &mut self.next_row_id, mg);
                    } else {
                        s.cursor_row = s.cursor_row.saturating_sub(1);
                    }
                    self.state = ParseState::Ground;
                }
                b'c' => {
                    let r = self.primary.rows;
                    let c = self.primary.cols;
                    self.primary =
                        Screen::new(r, c, DEFAULT_SCROLLBACK_LIMIT, &mut self.next_row_id);
                    self.alt = None;
                    self.alt_active = false;
                    self.cursor_visible = true;
                    self.state = ParseState::Ground;
                }
                _ => self.state = ParseState::Ground,
            },
            ParseState::Csi => match b {
                b'?' if self.csi_param_len == 0 && !self.csi_has_cur => {
                    self.csi_private = true;
                }
                b'0'..=b'9' => {
                    self.csi_cur = self
                        .csi_cur
                        .saturating_mul(10)
                        .saturating_add((b - b'0') as u16);
                    self.csi_has_cur = true;
                }
                b';' | b':' => {
                    if self.csi_param_len < 16 {
                        self.csi_params[self.csi_param_len] =
                            if self.csi_has_cur { self.csi_cur } else { 0 };
                        self.csi_param_len += 1;
                    }
                    self.csi_cur = 0;
                    self.csi_has_cur = false;
                }
                0x40..=0x7E => {
                    if self.csi_has_cur && self.csi_param_len < 16 {
                        self.csi_params[self.csi_param_len] = self.csi_cur;
                        self.csi_param_len += 1;
                    }
                    self.dispatch_csi(b, mg);
                    self.state = ParseState::Ground;
                }
                0x20..=0x2F => {}
                _ => self.state = ParseState::Ground,
            },
            ParseState::Osc => match b {
                0x07 => self.state = ParseState::Ground,
                0x1B => self.state = ParseState::OscEsc,
                _ => {}
            },
            ParseState::OscEsc => {
                self.state = ParseState::Ground;
            }
        }
    }

    #[inline]
    fn csi_param(&self, idx: usize, default: usize) -> usize {
        if idx < self.csi_param_len {
            let v = self.csi_params[idx];
            if v == 0 {
                default
            } else {
                v as usize
            }
        } else {
            default
        }
    }

    #[cold]
    fn dispatch_csi(&mut self, final_b: u8, mg: u64) {
        if self.csi_private {
            let set = final_b == b'h';
            let reset = final_b == b'l';
            if set || reset {
                for idx in 0..self.csi_param_len {
                    match self.csi_params[idx] {
                        25 => self.cursor_visible = set,
                        1049 | 1047 | 47 => {
                            if set && !self.alt_active {
                                self.primary.saved_cursor = (
                                    self.primary.cursor_row,
                                    self.primary.cursor_col,
                                    self.primary.style,
                                );
                                self.alt = Some(Screen::new(
                                    self.primary.rows,
                                    self.primary.cols,
                                    0,
                                    &mut self.next_row_id,
                                ));
                                self.alt_active = true;
                            } else if reset && self.alt_active {
                                self.alt_active = false;
                                let (r, c, st) = self.primary.saved_cursor;
                                self.primary.cursor_row =
                                    r.min(self.primary.rows.saturating_sub(1));
                                self.primary.cursor_col =
                                    c.min(self.primary.cols.saturating_sub(1));
                                self.primary.style = st;
                                self.primary.pending_wrap = false;
                            }
                        }
                        _ => {}
                    }
                }
            }
            return;
        }

        match final_b {
            b'A' => {
                let n = self.csi_param(0, 1);
                let s = self.active_mut();
                s.cursor_row = s.cursor_row.saturating_sub(n);
                s.pending_wrap = false;
            }
            b'B' => {
                let n = self.csi_param(0, 1);
                let s = self.active_mut();
                s.cursor_row = (s.cursor_row + n).min(s.rows.saturating_sub(1));
                s.pending_wrap = false;
            }
            b'C' => {
                let n = self.csi_param(0, 1);
                let s = self.active_mut();
                s.cursor_col = (s.cursor_col + n).min(s.cols.saturating_sub(1));
                s.pending_wrap = false;
            }
            b'D' => {
                let n = self.csi_param(0, 1);
                let s = self.active_mut();
                s.cursor_col = s.cursor_col.saturating_sub(n);
                s.pending_wrap = false;
            }
            b'G' => {
                let col = self.csi_param(0, 1).saturating_sub(1);
                let s = self.active_mut();
                s.cursor_col = col.min(s.cols.saturating_sub(1));
                s.pending_wrap = false;
            }
            b'H' | b'f' => {
                let row = self.csi_param(0, 1).saturating_sub(1);
                let col = self.csi_param(1, 1).saturating_sub(1);
                let s = self.active_mut();
                s.cursor_row = row.min(s.rows.saturating_sub(1));
                s.cursor_col = col.min(s.cols.saturating_sub(1));
                s.pending_wrap = false;
            }
            b'J' => {
                let mode = if self.csi_param_len > 0 {
                    self.csi_params[0]
                } else {
                    0
                };
                let s = if self.alt_active {
                    self.alt.as_mut().unwrap_or(&mut self.primary)
                } else {
                    &mut self.primary
                };
                let r = s.cursor_row;
                let c = s.cursor_col;
                match mode {
                    0 => {
                        let p = s.phys_row(r);
                        s.meta[p].erase_from(c, mg);
                        for row in (r + 1)..s.rows {
                            self.next_row_id += 1;
                            let pr = s.phys_row(row);
                            s.meta[pr].reset(self.next_row_id, mg);
                        }
                    }
                    1 => {
                        for row in 0..r {
                            self.next_row_id += 1;
                            let pr = s.phys_row(row);
                            s.meta[pr].reset(self.next_row_id, mg);
                        }
                        let c_clamped = c.min(s.cols.saturating_sub(1));
                        let p = s.phys_row(r);
                        let off = p * s.cols;
                        s.meta[p].erase_to_inclusive(
                            &mut s.ascii_slab[off..off + s.cols],
                            c_clamped,
                            mg,
                        );
                    }
                    2 | 3 => {
                        for row in 0..s.rows {
                            self.next_row_id += 1;
                            let pr = s.phys_row(row);
                            s.meta[pr].reset(self.next_row_id, mg);
                        }
                        if mode == 3 {
                            s.scrollback.clear();
                        }
                    }
                    _ => {}
                }
            }
            b'K' => {
                let mode = if self.csi_param_len > 0 {
                    self.csi_params[0]
                } else {
                    0
                };
                let s = self.active_mut();
                let r = s.cursor_row;
                let c = s.cursor_col;
                let p = s.phys_row(r);
                match mode {
                    0 => s.meta[p].erase_from(c, mg),
                    1 => {
                        let c_clamped = c.min(s.cols.saturating_sub(1));
                        let off = p * s.cols;
                        s.meta[p].erase_to_inclusive(
                            &mut s.ascii_slab[off..off + s.cols],
                            c_clamped,
                            mg,
                        );
                    }
                    2 => {
                        s.meta[p].clear_content(mg);
                        s.meta[p].wrapped = false;
                    }
                    _ => {}
                }
            }
            b'S' => {
                let n = self.csi_param(0, 1);
                let s = if self.alt_active {
                    self.alt.as_mut().unwrap_or(&mut self.primary)
                } else {
                    &mut self.primary
                };
                s.scroll_up(n, &mut self.next_row_id, mg);
            }
            b'T' => {
                let n = self.csi_param(0, 1);
                let s = if self.alt_active {
                    self.alt.as_mut().unwrap_or(&mut self.primary)
                } else {
                    &mut self.primary
                };
                s.scroll_down(n, &mut self.next_row_id, mg);
            }
            b'r' => {
                let cur_rows = self.active().rows;
                let top = self.csi_param(0, 1).saturating_sub(1);
                let bot = self
                    .csi_param(1, cur_rows)
                    .saturating_sub(1)
                    .min(cur_rows.saturating_sub(1));
                let s = self.active_mut();
                if top < bot {
                    s.scroll_top = top;
                    s.scroll_bottom = bot;
                } else {
                    s.scroll_top = 0;
                    s.scroll_bottom = s.rows.saturating_sub(1);
                }
                s.cursor_row = 0;
                s.cursor_col = 0;
                s.pending_wrap = false;
            }
            b'n' => {
                if self.csi_param_len > 0 && self.csi_params[0] == 6 {
                    let s = self.active();
                    let mut reply = String::with_capacity(16);
                    reply.push_str("\x1b[");
                    crate::v03_ops::push_u64_str(&mut reply, (s.cursor_row + 1) as u64);
                    reply.push(';');
                    crate::v03_ops::push_u64_str(&mut reply, (s.cursor_col + 1) as u64);
                    reply.push('R');
                    self.replies.push(reply.into_bytes());
                }
            }
            b'm' => self.apply_sgr(),
            _ => {}
        }
    }

    #[cold]
    fn apply_sgr(&mut self) {
        let count = self.csi_param_len;
        let params = self.csi_params;
        let s = self.active_mut();
        if count == 0 {
            s.style = RunStyle::default();
            return;
        }
        let mut i = 0usize;
        while i < count {
            match params[i] {
                0 => s.style = RunStyle::default(),
                1 => s.style.attrs |= ATTR_BOLD,
                2 => s.style.attrs |= ATTR_DIM,
                3 => s.style.attrs |= ATTR_ITALIC,
                4 => s.style.underline = 1,
                5 => s.style.attrs |= ATTR_BLINK,
                7 => s.style.attrs |= ATTR_REVERSE,
                8 => s.style.attrs |= ATTR_HIDDEN,
                9 => s.style.attrs |= ATTR_STRIKE,
                22 => s.style.attrs &= !(ATTR_BOLD | ATTR_DIM),
                23 => s.style.attrs &= !ATTR_ITALIC,
                24 => s.style.underline = 0,
                25 => s.style.attrs &= !ATTR_BLINK,
                27 => s.style.attrs &= !ATTR_REVERSE,
                28 => s.style.attrs &= !ATTR_HIDDEN,
                29 => s.style.attrs &= !ATTR_STRIKE,
                30..=37 => s.style.fg_raw = pack_indexed((params[i] - 30) as u8),
                38 => {
                    if i + 2 < count && params[i + 1] == 5 {
                        s.style.fg_raw = pack_indexed(params[i + 2] as u8);
                        i += 2;
                    } else if i + 4 < count && params[i + 1] == 2 {
                        s.style.fg_raw = pack_rgb(
                            params[i + 2] as u8,
                            params[i + 3] as u8,
                            params[i + 4] as u8,
                        );
                        i += 4;
                    }
                }
                39 => s.style.fg_raw = 0,
                40..=47 => s.style.bg_raw = pack_indexed((params[i] - 40) as u8),
                48 => {
                    if i + 2 < count && params[i + 1] == 5 {
                        s.style.bg_raw = pack_indexed(params[i + 2] as u8);
                        i += 2;
                    } else if i + 4 < count && params[i + 1] == 2 {
                        s.style.bg_raw = pack_rgb(
                            params[i + 2] as u8,
                            params[i + 3] as u8,
                            params[i + 4] as u8,
                        );
                        i += 4;
                    }
                }
                49 => s.style.bg_raw = 0,
                53 => s.style.attrs |= ATTR_OVERLINE,
                55 => s.style.attrs &= !ATTR_OVERLINE,
                90..=97 => s.style.fg_raw = pack_indexed((params[i] - 90 + 8) as u8),
                100..=107 => s.style.bg_raw = pack_indexed((params[i] - 100 + 8) as u8),
                _ => {}
            }
            i += 1;
        }
    }
}
