//! MOTE/1 Viewport State-Sync Engine, 512-chunk Transfer Reassembler,
//! Fail-Closed Predictive Local Echo, and Safe Minimal ANSI Renderer.

use std::sync::{Arc, OnceLock};
use unicode_width::UnicodeWidthChar;

use crate::v03_ops::push_u64_str;

use crate::dict::MAX_DECOMPRESSED_FRAME;
use crate::frame::{
    clamp_term_cols, clamp_term_rows, encode_row_diff_parts, RowDiff, RunDiff, RunStyle,
    StateChunk, StateDiff, ATTR_BLINK, ATTR_BOLD, ATTR_DIM, ATTR_HIDDEN, ATTR_ITALIC,
    ATTR_OVERLINE, ATTR_REVERSE, ATTR_STRIKE, MAX_SCROLLBACK_BATCH, MAX_STATE_CHUNKS,
    MAX_TERM_ROWS, STATE_FLAG_ALLOW_PREDICT, STATE_FLAG_ALT_SCREEN, STATE_FLAG_CURSOR_VISIBLE,
    STATE_FLAG_FULL_SYNC,
};
use crate::varint::{encode_varint, sanitize_cell_text, zigzag_encode};
use crate::vt::{VirtualTerminal, COLOR_TAG_INDEXED, COLOR_TAG_RGB};

#[inline]
fn empty_runs() -> &'static Arc<Vec<RunDiff>> {
    static EMPTY: OnceLock<Arc<Vec<RunDiff>>> = OnceLock::new();
    EMPTY.get_or_init(|| Arc::new(Vec::new()))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ViewportRow {
    pub row_id: u64,
    pub wrapped: bool,
    pub runs: Vec<RunDiff>,
}

impl ViewportRow {
    pub fn plain_text(&self) -> String {
        if self.runs.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        let mut col = 0u64;
        for run in &self.runs {
            while col < run.start_col {
                out.push(' ');
                col += 1;
            }
            out.push_str(&run.text);
            col = run.end_col;
        }
        out
    }

    pub fn ascii_at_col(&self, target_col: u64) -> Option<u8> {
        for run in &self.runs {
            if target_col >= run.start_col && target_col < run.end_col {
                let run_cols = run.end_col - run.start_col;
                if run.text.len() as u64 == run_cols {
                    return Some(run.text.as_bytes()[(target_col - run.start_col) as usize]);
                }
                let mut cur_col = run.start_col;
                let mut after_zwj = false;
                for ch in run.text.chars() {
                    if ch == '\u{200D}' {
                        after_zwj = true;
                        continue;
                    }
                    let w = if after_zwj {
                        0u64
                    } else {
                        ch.width().unwrap_or(0) as u64
                    };
                    after_zwj = false;
                    if cur_col == target_col && w == 1 && ch.is_ascii() && (ch as u32) >= 0x20 {
                        return Some(ch as u8);
                    }
                    cur_col += w;
                    if cur_col > target_col {
                        return None;
                    }
                }
                return None;
            }
        }
        None
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ViewportState {
    pub gen: u64,
    pub rows: u64,
    pub cols: u64,
    pub alt_screen: bool,
    pub cursor_visible: bool,
    pub allow_predict: bool,
    pub cursor_row: u64,
    pub cursor_col: u64,
    pub cursor_shape: u8,
    pub scrollback_len: u64,
    pub grid: Vec<ViewportRow>,
}

impl ViewportState {
    pub fn empty(rows: u64, cols: u64) -> Self {
        let r = clamp_term_rows(rows);
        let c = clamp_term_cols(cols);
        Self {
            gen: 0,
            rows: r,
            cols: c,
            alt_screen: false,
            cursor_visible: true,
            allow_predict: false,
            cursor_row: 0,
            cursor_col: 0,
            cursor_shape: 0,
            scrollback_len: 0,
            grid: vec![ViewportRow::default(); r as usize],
        }
    }

    pub fn row_text(&self, row: u64) -> String {
        self.grid
            .get(row as usize)
            .map(ViewportRow::plain_text)
            .unwrap_or_default()
    }
}

pub fn capture_viewport(term: &VirtualTerminal, gen: u64, allow_predict: bool) -> ViewportState {
    let rows = clamp_term_rows(term.rows());
    let cols = clamp_term_cols(term.cols());
    let alt_screen = term.is_alt_screen();
    let effective_predict = allow_predict && !alt_screen;
    let (cr, cc, shape) = term.cursor_pos();
    let cursor_row = cr.min(rows - 1);
    let cursor_col = cc.min(cols);
    let mut grid = Vec::with_capacity(rows as usize);
    for r in 0..(rows as usize) {
        if let Some(vt_row) = term.row(r) {
            let runs = vt_row.to_runs_clamped(cols as usize);
            grid.push(ViewportRow {
                row_id: vt_row.id,
                wrapped: vt_row.wrapped,
                runs,
            });
        } else {
            grid.push(ViewportRow::default());
        }
    }
    ViewportState {
        gen,
        rows,
        cols,
        alt_screen,
        cursor_visible: term.cursor_visible(),
        allow_predict: effective_predict,
        cursor_row,
        cursor_col,
        cursor_shape: shape,
        scrollback_len: term.scrollback_len(),
        grid,
    }
}

fn detect_scroll_up(base: &ViewportState, target: &ViewportState) -> i64 {
    if base.rows != target.rows || base.cols != target.cols || base.alt_screen != target.alt_screen
    {
        return 0;
    }
    let rows = target.rows as usize;
    if rows < 2 || target.grid[0].row_id == 0 {
        return 0;
    }
    let first_id = target.grid[0].row_id;
    for k in 1..rows {
        if base.grid[k].row_id == first_id {
            let overlap = rows - k;
            if (0..overlap).all(|i| base.grid[k + i].row_id == target.grid[i].row_id) {
                return k as i64;
            }
        }
    }
    0
}

pub fn compute_state_diff(
    base: &ViewportState,
    target: &ViewportState,
    echo_input_seq: u64,
    force_full: bool,
) -> StateDiff {
    let full_sync = force_full
        || base.gen == 0
        || base.rows != target.rows
        || base.cols != target.cols
        || base.alt_screen != target.alt_screen;
    let mut dirty_rows = Vec::new();
    if full_sync {
        for (r, row) in target.grid.iter().enumerate() {
            if !row.runs.is_empty() || row.wrapped {
                dirty_rows.push(RowDiff {
                    row_idx: r as u64,
                    wrapped: row.wrapped,
                    runs: row.runs.clone(),
                });
            }
        }
        return StateDiff {
            base_gen: 0,
            target_gen: target.gen,
            echo_input_seq,
            rows: target.rows,
            cols: target.cols,
            alt_screen: target.alt_screen,
            full_sync: true,
            cursor_visible: target.cursor_visible,
            allow_predict: target.allow_predict,
            cursor_row: target.cursor_row,
            cursor_col: target.cursor_col,
            cursor_shape: target.cursor_shape,
            scrollback_len: target.scrollback_len,
            scroll_delta: 0,
            dirty_rows,
        };
    }

    let scroll_delta = detect_scroll_up(base, target);
    let shift = scroll_delta.max(0) as usize;
    let rows = target.rows as usize;
    for r in 0..rows {
        let trow = &target.grid[r];
        let same = if r + shift < rows {
            let brow = &base.grid[r + shift];
            brow.wrapped == trow.wrapped && brow.runs == trow.runs
        } else {
            !trow.wrapped && trow.runs.is_empty()
        };
        if !same {
            dirty_rows.push(RowDiff {
                row_idx: r as u64,
                wrapped: trow.wrapped,
                runs: trow.runs.clone(),
            });
        }
    }

    StateDiff {
        base_gen: base.gen,
        target_gen: target.gen,
        echo_input_seq,
        rows: target.rows,
        cols: target.cols,
        alt_screen: target.alt_screen,
        full_sync: false,
        cursor_visible: target.cursor_visible,
        allow_predict: target.allow_predict,
        cursor_row: target.cursor_row,
        cursor_col: target.cursor_col,
        cursor_shape: target.cursor_shape,
        scrollback_len: target.scrollback_len,
        scroll_delta,
        dirty_rows,
    }
}

/// Applies an owned `StateDiff` in-place, moving dirty row runs without cloning.
pub fn apply_state_diff_owned(state: &mut ViewportState, d: StateDiff) -> bool {
    if d.target_gen <= state.gen {
        return false;
    }
    if !d.full_sync && d.base_gen != state.gen {
        return false;
    }
    if d.full_sync
        || state.rows != d.rows
        || state.cols != d.cols
        || state.alt_screen != d.alt_screen
    {
        if state.grid.len() == d.rows as usize {
            for row in &mut state.grid {
                row.row_id = 0;
                row.wrapped = false;
                row.runs.clear();
            }
        } else {
            state.grid = vec![ViewportRow::default(); d.rows as usize];
        }
        state.rows = d.rows;
        state.cols = d.cols;
        state.alt_screen = d.alt_screen;
    } else if d.scroll_delta > 0 {
        let k = d.scroll_delta as usize;
        let rows = state.rows as usize;
        if k >= rows {
            for row in &mut state.grid {
                row.row_id = 0;
                row.wrapped = false;
                row.runs.clear();
            }
        } else {
            state.grid.rotate_left(k);
            for row in &mut state.grid[rows - k..] {
                row.row_id = 0;
                row.wrapped = false;
                row.runs.clear();
            }
        }
    }
    for row in d.dirty_rows {
        if let Some(dst) = state.grid.get_mut(row.row_idx as usize) {
            dst.row_id = 0;
            dst.wrapped = row.wrapped;
            dst.runs = row.runs;
        }
    }
    state.gen = d.target_gen;
    state.cursor_visible = d.cursor_visible;
    state.allow_predict = d.allow_predict && !d.alt_screen;
    state.cursor_row = d.cursor_row;
    state.cursor_col = d.cursor_col;
    state.cursor_shape = d.cursor_shape;
    state.scrollback_len = d.scrollback_len;
    true
}

pub fn apply_state_diff(state: &mut ViewportState, d: &StateDiff) -> bool {
    if d.target_gen <= state.gen {
        return false;
    }
    if !d.full_sync && d.base_gen != state.gen {
        return false;
    }
    if d.full_sync
        || state.rows != d.rows
        || state.cols != d.cols
        || state.alt_screen != d.alt_screen
    {
        state.grid = vec![ViewportRow::default(); d.rows as usize];
        state.rows = d.rows;
        state.cols = d.cols;
        state.alt_screen = d.alt_screen;
    } else if d.scroll_delta > 0 {
        let k = d.scroll_delta as usize;
        let rows = state.rows as usize;
        if k >= rows {
            for row in &mut state.grid {
                *row = ViewportRow::default();
            }
        } else {
            state.grid.rotate_left(k);
            for row in &mut state.grid[rows - k..] {
                *row = ViewportRow::default();
            }
        }
    }
    for row in &d.dirty_rows {
        if let Some(dst) = state.grid.get_mut(row.row_idx as usize) {
            *dst = ViewportRow {
                row_id: 0,
                wrapped: row.wrapped,
                runs: row.runs.clone(),
            };
        }
    }
    state.gen = d.target_gen;
    state.cursor_visible = d.cursor_visible;
    state.allow_predict = d.allow_predict && !d.alt_screen;
    state.cursor_row = d.cursor_row;
    state.cursor_col = d.cursor_col;
    state.cursor_shape = d.cursor_shape;
    state.scrollback_len = d.scrollback_len;
    true
}

/// Copy-on-write row snapshot used internally by `StateSyncServer` so unchanged rows
/// share their `RunDiff` vec via `Arc` and skip `to_runs()` via `(row_id, mod_gen)`.
#[derive(Clone)]
struct CompactRow {
    row_id: u64,
    mod_gen: u64,
    wrapped: bool,
    runs: Arc<Vec<RunDiff>>,
}

#[derive(Clone)]
pub struct CompactViewport {
    pub gen: u64,
    rows: u64,
    cols: u64,
    alt_screen: bool,
    grid: Vec<CompactRow>,
}

impl CompactViewport {
    fn empty(rows: u64, cols: u64) -> Self {
        let r = clamp_term_rows(rows);
        let c = clamp_term_cols(cols);
        let empty = Arc::clone(empty_runs());
        let mut grid = Vec::with_capacity(r as usize);
        for _ in 0..(r as usize) {
            grid.push(CompactRow {
                row_id: 0,
                mod_gen: 0,
                wrapped: false,
                runs: Arc::clone(&empty),
            });
        }
        Self {
            gen: 0,
            rows: r,
            cols: c,
            alt_screen: false,
            grid,
        }
    }

    fn from_viewport(vp: &ViewportState) -> Self {
        let grid = vp
            .grid
            .iter()
            .map(|r| CompactRow {
                row_id: r.row_id,
                mod_gen: u64::MAX, // never falsely matches term.mod_gen
                wrapped: r.wrapped,
                runs: if r.runs.is_empty() {
                    Arc::clone(empty_runs())
                } else {
                    Arc::new(r.runs.clone())
                },
            })
            .collect();
        Self {
            gen: vp.gen,
            rows: vp.rows,
            cols: vp.cols,
            alt_screen: vp.alt_screen,
            grid,
        }
    }

    fn to_viewport(&self) -> ViewportState {
        ViewportState {
            gen: self.gen,
            rows: self.rows,
            cols: self.cols,
            alt_screen: self.alt_screen,
            cursor_visible: true,
            allow_predict: false,
            cursor_row: 0,
            cursor_col: 0,
            cursor_shape: 0,
            scrollback_len: 0,
            grid: self
                .grid
                .iter()
                .map(|r| ViewportRow {
                    row_id: r.row_id,
                    wrapped: r.wrapped,
                    runs: (*r.runs).clone(),
                })
                .collect(),
        }
    }
}

pub struct StateSyncServer {
    pub term: VirtualTerminal,
    pub current_gen: u64,
    pub max_sent_gen: u64,
    pub acked_gen: u64,
    pub allow_predict: bool,
    acked_compact: CompactViewport,
    sent_history: Vec<CompactViewport>,
    emitted_gens: Vec<u64>,
    pub raw_bytes_fed: u64,
    pub feed_events: u64,
}

impl StateSyncServer {
    pub fn new(rows: u64, cols: u64) -> Self {
        let r = clamp_term_rows(rows);
        let c = clamp_term_cols(cols);
        Self {
            term: VirtualTerminal::new(r, c),
            current_gen: 1,
            max_sent_gen: 0,
            acked_gen: 0,
            allow_predict: false,
            acked_compact: CompactViewport::empty(r, c),
            sent_history: Vec::new(),
            emitted_gens: Vec::new(),
            raw_bytes_fed: 0,
            feed_events: 0,
        }
    }

    #[inline]
    pub fn feed(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.term.feed(bytes);
        self.raw_bytes_fed += bytes.len() as u64;
        self.feed_events += 1;
        self.current_gen += 1;
    }

    pub fn set_allow_predict(&mut self, allow: bool) {
        let effective = allow && !self.term.is_alt_screen();
        if effective != self.allow_predict {
            self.allow_predict = effective;
            self.current_gen += 1;
        }
    }

    pub fn resize(&mut self, rows: u64, cols: u64) {
        let r = clamp_term_rows(rows);
        let c = clamp_term_cols(cols);
        if r == self.term.rows() && c == self.term.cols() {
            return;
        }
        self.term.resize(r, c);
        self.current_gen += 1;
    }

    #[inline]
    pub const fn has_unsynced_changes(&self) -> bool {
        self.current_gen > self.acked_gen
    }

    /// Accepts `ack_gen` strictly only if it was actually emitted and `> acked_gen`.
    pub fn on_client_ack(&mut self, ack_gen: u64) -> bool {
        if ack_gen <= self.acked_gen || ack_gen > self.max_sent_gen {
            return false;
        }
        if !self.emitted_gens.contains(&ack_gen) {
            return false;
        }
        self.acked_gen = ack_gen;
        if let Some(pos) = self.sent_history.iter().position(|s| s.gen == ack_gen) {
            self.acked_compact = self.sent_history.swap_remove(pos);
            self.sent_history.retain(|s| s.gen > ack_gen);
        }
        self.emitted_gens.retain(|&g| g > ack_gen);
        true
    }

    /// Fast hot-path diff generator: skips unmodified rows via `(row_id, mod_gen)` and encodes
    /// canonical MOTE/1 `StateDiff` wire body directly into `body_out` without intermediate
    /// `StateDiff`/`RowDiff` allocations or run clones.
    /// Returns `(base_gen, target_gen, compact_snapshot)`.
    pub fn prepare_diff_encoded(
        &self,
        echo_input_seq: u64,
        body_out: &mut Vec<u8>,
    ) -> (u64, u64, CompactViewport) {
        let rows = clamp_term_rows(self.term.rows());
        let cols = clamp_term_cols(self.term.cols());
        let r_usize = rows as usize;
        let c_usize = cols as usize;
        let alt_screen = self.term.is_alt_screen();
        let effective_predict = self.allow_predict && !alt_screen;
        let (cr, cc, shape) = self.term.cursor_pos();
        let cursor_row = cr.min(rows - 1);
        let cursor_col = cc.min(cols);
        let target_gen = self.current_gen;

        let full_sync = self.acked_gen == 0
            || self.acked_compact.gen != self.acked_gen
            || self.acked_compact.rows != rows
            || self.acked_compact.cols != cols
            || self.acked_compact.alt_screen != alt_screen;

        let scroll_delta: i64 = if full_sync || r_usize < 2 {
            0
        } else {
            let first_id = self.term.row(0).map(|r| r.id).unwrap_or(0);
            let mut found = 0i64;
            if first_id != 0 {
                for k in 1..r_usize {
                    if self.acked_compact.grid[k].row_id == first_id {
                        let overlap = r_usize - k;
                        let mut ok = true;
                        for i in 0..overlap {
                            let tid = self.term.row(i).map(|r| r.id).unwrap_or(0);
                            if self.acked_compact.grid[k + i].row_id != tid {
                                ok = false;
                                break;
                            }
                        }
                        if ok {
                            found = k as i64;
                            break;
                        }
                    }
                }
            }
            found
        };

        let empty = empty_runs();
        let mut cur_grid = Vec::with_capacity(r_usize);
        let mut dirty_indices = [0u16; MAX_TERM_ROWS as usize];
        let mut dirty_count = 0usize;

        if full_sync {
            for r in 0..r_usize {
                if let Some(vt_row) = self.term.row(r) {
                    let runs = vt_row.to_runs_clamped(c_usize);
                    let is_empty = runs.is_empty();
                    if !is_empty || vt_row.wrapped {
                        dirty_indices[dirty_count] = r as u16;
                        dirty_count += 1;
                    }
                    cur_grid.push(CompactRow {
                        row_id: vt_row.id,
                        mod_gen: vt_row.mod_gen,
                        wrapped: vt_row.wrapped,
                        runs: if is_empty {
                            Arc::clone(empty)
                        } else {
                            Arc::new(runs)
                        },
                    });
                } else {
                    cur_grid.push(CompactRow {
                        row_id: 0,
                        mod_gen: 0,
                        wrapped: false,
                        runs: Arc::clone(empty),
                    });
                }
            }
        } else {
            let shift = scroll_delta as usize;
            for r in 0..r_usize {
                let Some(vt_row) = self.term.row(r) else {
                    cur_grid.push(CompactRow {
                        row_id: 0,
                        mod_gen: 0,
                        wrapped: false,
                        runs: Arc::clone(empty),
                    });
                    continue;
                };
                if r + shift < r_usize {
                    let brow = &self.acked_compact.grid[r + shift];
                    // O(1) dirty-row skip: same row identity & modification generation!
                    if brow.row_id == vt_row.id
                        && brow.mod_gen == vt_row.mod_gen
                        && brow.wrapped == vt_row.wrapped
                    {
                        cur_grid.push(brow.clone());
                        continue;
                    }
                    let runs = vt_row.to_runs_clamped(c_usize);
                    if brow.wrapped == vt_row.wrapped && *brow.runs == runs {
                        cur_grid.push(CompactRow {
                            row_id: vt_row.id,
                            mod_gen: vt_row.mod_gen,
                            wrapped: vt_row.wrapped,
                            runs: Arc::clone(&brow.runs),
                        });
                    } else {
                        dirty_indices[dirty_count] = r as u16;
                        dirty_count += 1;
                        let is_empty = runs.is_empty();
                        cur_grid.push(CompactRow {
                            row_id: vt_row.id,
                            mod_gen: vt_row.mod_gen,
                            wrapped: vt_row.wrapped,
                            runs: if is_empty {
                                Arc::clone(empty)
                            } else {
                                Arc::new(runs)
                            },
                        });
                    }
                } else {
                    let runs = vt_row.to_runs_clamped(c_usize);
                    let is_empty = runs.is_empty();
                    if vt_row.wrapped || !is_empty {
                        dirty_indices[dirty_count] = r as u16;
                        dirty_count += 1;
                    }
                    cur_grid.push(CompactRow {
                        row_id: vt_row.id,
                        mod_gen: vt_row.mod_gen,
                        wrapped: vt_row.wrapped,
                        runs: if is_empty {
                            Arc::clone(empty)
                        } else {
                            Arc::new(runs)
                        },
                    });
                }
            }
        }

        let base_gen = if full_sync { 0 } else { self.acked_compact.gen };
        body_out.clear();
        encode_varint(body_out, base_gen);
        encode_varint(body_out, target_gen);
        encode_varint(body_out, echo_input_seq);
        encode_varint(body_out, rows);
        encode_varint(body_out, cols);
        let flags: u8 = (if alt_screen { STATE_FLAG_ALT_SCREEN } else { 0 })
            | (if full_sync { STATE_FLAG_FULL_SYNC } else { 0 })
            | (if self.term.cursor_visible() {
                STATE_FLAG_CURSOR_VISIBLE
            } else {
                0
            })
            | (if effective_predict {
                STATE_FLAG_ALLOW_PREDICT
            } else {
                0
            });
        body_out.push(flags);
        encode_varint(body_out, cursor_row);
        encode_varint(body_out, cursor_col);
        body_out.push(shape);
        encode_varint(body_out, self.term.scrollback_len());
        encode_varint(body_out, zigzag_encode(scroll_delta));
        encode_varint(body_out, dirty_count as u64);
        for &idx in &dirty_indices[..dirty_count] {
            let r = idx as usize;
            let row = &cur_grid[r];
            encode_row_diff_parts(r as u64, row.wrapped, &row.runs, body_out);
        }

        let snap = CompactViewport {
            gen: target_gen,
            rows,
            cols,
            alt_screen,
            grid: cur_grid,
        };
        (base_gen, target_gen, snap)
    }

    pub fn prepare_diff(&self, echo_input_seq: u64) -> (StateDiff, ViewportState) {
        let cur = capture_viewport(&self.term, self.current_gen, self.allow_predict);
        let force_full = self.acked_gen == 0 || self.acked_compact.gen != self.acked_gen;
        let base_vp = self.acked_compact.to_viewport();
        let diff = compute_state_diff(&base_vp, &cur, echo_input_seq, force_full);
        (diff, cur)
    }

    pub fn mark_emitted_compact(&mut self, cur: CompactViewport) {
        if cur.gen > self.max_sent_gen {
            self.max_sent_gen = cur.gen;
        }
        if !self.emitted_gens.contains(&cur.gen) {
            if self.emitted_gens.len() >= 64 {
                self.emitted_gens.remove(0);
            }
            self.emitted_gens.push(cur.gen);
        }
        if !self.sent_history.iter().any(|s| s.gen == cur.gen) {
            if self.sent_history.len() >= 8 {
                self.sent_history.remove(0);
            }
            self.sent_history.push(cur);
        }
    }

    pub fn mark_emitted(&mut self, cur: ViewportState) {
        let compact = CompactViewport::from_viewport(&cur);
        self.mark_emitted_compact(compact);
    }

    pub fn fetch_scrollback(&self, start_line: u64, count: u64) -> Vec<String> {
        let capped = (count as usize).min(MAX_SCROLLBACK_BATCH) as u64;
        self.term.scrollback_redacted_lines(start_line, capped)
    }

    pub fn drain_vt_replies(&mut self) -> Vec<Vec<u8>> {
        self.term.drain_replies()
    }
}

/// Bounded 512-chunk transfer reassembler keyed by immutable `transfer_id`.
#[derive(Debug, Default)]
pub struct ChunkAssembler {
    pub transfer_id: u64,
    pub target_gen: u64,
    pub chunk_count: u16,
    pub compressed: bool,
    pub received_count: u16,
    received_mask: [u64; 8],
    slots: Vec<Vec<u8>>,
    pub total_bytes: usize,
}

impl ChunkAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn reset(&mut self) {
        self.transfer_id = 0;
        self.target_gen = 0;
        self.chunk_count = 0;
        self.compressed = false;
        self.received_count = 0;
        self.received_mask = [0; 8];
        self.slots.clear();
        self.total_bytes = 0;
    }

    pub fn push(
        &mut self,
        ch: &StateChunk,
        current_viewport_gen: u64,
    ) -> Option<(u64, Vec<u8>, bool)> {
        if ch.transfer_id == 0
            || ch.target_gen <= current_viewport_gen
            || ch.chunk_count == 0
            || (ch.chunk_count as usize) > MAX_STATE_CHUNKS
            || ch.chunk_idx >= ch.chunk_count
        {
            return None;
        }
        if ch.transfer_id < self.transfer_id {
            return None;
        }
        if ch.transfer_id > self.transfer_id {
            self.transfer_id = ch.transfer_id;
            self.target_gen = ch.target_gen;
            self.chunk_count = ch.chunk_count;
            self.compressed = ch.compressed;
            self.received_count = 0;
            self.received_mask = [0; 8];
            self.total_bytes = 0;
            self.slots = vec![Vec::new(); ch.chunk_count as usize];
        } else if self.target_gen != ch.target_gen
            || self.chunk_count != ch.chunk_count
            || self.compressed != ch.compressed
        {
            return None;
        }

        let idx = ch.chunk_idx as usize;
        let word = idx / 64;
        let bit = 1u64 << (idx % 64);
        if (self.received_mask[word] & bit) == 0 {
            if self.total_bytes + ch.data.len() > MAX_DECOMPRESSED_FRAME {
                self.reset();
                return None;
            }
            self.received_mask[word] |= bit;
            self.received_count += 1;
            self.total_bytes += ch.data.len();
            self.slots[idx] = ch.data.clone();
        }

        if self.received_count == self.chunk_count {
            let mut assembled = Vec::with_capacity(self.total_bytes);
            for slot in &self.slots {
                assembled.extend_from_slice(slot);
            }
            let tgen = self.target_gen;
            let comp = self.compressed;
            self.reset();
            return Some((tgen, assembled, comp));
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredictedChar {
    pub input_seq: u64,
    pub row: u64,
    pub col: u64,
    pub ch: u8,
}

#[derive(Debug, Clone)]
pub struct PredictiveEcho {
    pub enabled: bool,
    pub allow_predict: bool,
    pub threshold_rtt_us: u64,
    pub overlay_gen: u64,
    pub pending: Vec<PredictedChar>,
    pub predictions_made: u64,
    pub predictions_confirmed: u64,
    pub predictions_rolled_back: u64,
}

impl Default for PredictiveEcho {
    fn default() -> Self {
        Self::new()
    }
}

impl PredictiveEcho {
    pub fn new() -> Self {
        Self {
            enabled: false,
            allow_predict: false,
            threshold_rtt_us: 50_000,
            overlay_gen: 0,
            pending: Vec::new(),
            predictions_made: 0,
            predictions_confirmed: 0,
            predictions_rolled_back: 0,
        }
    }

    pub fn clear_pending(&mut self) {
        if !self.pending.is_empty() {
            self.pending.clear();
            self.overlay_gen += 1;
        }
    }

    pub fn update_rtt(&mut self, srtt_us: u64) {
        self.enabled = self.allow_predict && srtt_us >= self.threshold_rtt_us;
        if !self.enabled {
            self.clear_pending();
        }
    }

    pub fn set_allow_predict(&mut self, allow: bool, srtt_us: u64) {
        self.allow_predict = allow;
        self.enabled = allow && srtt_us >= self.threshold_rtt_us;
        if !self.enabled {
            self.clear_pending();
        }
    }

    pub fn on_local_input(&mut self, input_seq: u64, bytes: &[u8], viewport: &ViewportState) {
        if !self.enabled
            || !viewport.allow_predict
            || viewport.alt_screen
            || !viewport.cursor_visible
        {
            return;
        }
        let cur_row = viewport.cursor_row;
        let mut cur_col = viewport.cursor_col + self.pending.len() as u64;
        for &b in bytes {
            if (0x20..=0x7E).contains(&b) {
                if cur_row < viewport.rows && cur_col < viewport.cols {
                    self.pending.push(PredictedChar {
                        input_seq,
                        row: cur_row,
                        col: cur_col,
                        ch: b,
                    });
                    self.predictions_made += 1;
                    self.overlay_gen += 1;
                    cur_col += 1;
                }
            } else if b == 0x7F || b == 0x08 {
                if self.pending.pop().is_some() {
                    self.overlay_gen += 1;
                    cur_col = cur_col.saturating_sub(1);
                }
            } else {
                self.clear_pending();
                return;
            }
        }
    }

    pub fn on_server_state(
        &mut self,
        echo_input_seq: u64,
        viewport: &ViewportState,
        srtt_us: u64,
    ) {
        self.set_allow_predict(viewport.allow_predict && !viewport.alt_screen, srtt_us);
        if self.pending.is_empty() {
            return;
        }
        let mut remaining = Vec::new();
        let mut mismatch = false;
        let mut changed = false;
        for pred in core::mem::take(&mut self.pending) {
            if pred.row >= viewport.rows || pred.col >= viewport.cols {
                mismatch = true;
                changed = true;
                self.predictions_rolled_back += 1;
            } else if pred.input_seq <= echo_input_seq {
                changed = true;
                if viewport.grid[pred.row as usize].ascii_at_col(pred.col) == Some(pred.ch) {
                    self.predictions_confirmed += 1;
                } else {
                    mismatch = true;
                    self.predictions_rolled_back += 1;
                }
            } else {
                remaining.push(pred);
            }
        }
        if mismatch {
            self.predictions_rolled_back += remaining.len() as u64;
            self.overlay_gen += 1;
        } else {
            self.pending = remaining;
            if changed {
                self.overlay_gen += 1;
            }
        }
    }
}

#[inline(never)]
fn push_csi_rc(out: &mut String, row1: u64, col1: u64, suffix: &str) {
    out.push_str("\x1b[");
    push_u64_str(out, row1);
    out.push(';');
    push_u64_str(out, col1);
    out.push_str(suffix);
}

#[inline(never)]
fn push_sgr_color(out: &mut String, raw: u32, is_bg: bool) {
    let tag = raw & 0xFF00_0000;
    if tag == COLOR_TAG_INDEXED {
        out.push_str(if is_bg { ";48;5;" } else { ";38;5;" });
        push_u64_str(out, (raw & 0xFF) as u64);
    } else if tag == COLOR_TAG_RGB {
        out.push_str(if is_bg { ";48;2;" } else { ";38;2;" });
        push_u64_str(out, ((raw >> 16) & 0xFF) as u64);
        out.push(';');
        push_u64_str(out, ((raw >> 8) & 0xFF) as u64);
        out.push(';');
        push_u64_str(out, (raw & 0xFF) as u64);
    } else {
        out.push_str(if is_bg { ";49" } else { ";39" });
    }
}

#[inline(never)]
fn push_run_style(out: &mut String, st: RunStyle) {
    out.push_str("\x1b[0");
    if (st.attrs & ATTR_BOLD) != 0 {
        out.push_str(";1");
    }
    if (st.attrs & ATTR_DIM) != 0 {
        out.push_str(";2");
    }
    if (st.attrs & ATTR_ITALIC) != 0 {
        out.push_str(";3");
    }
    if (st.attrs & ATTR_BLINK) != 0 {
        out.push_str(";5");
    }
    if (st.attrs & ATTR_REVERSE) != 0 {
        out.push_str(";7");
    }
    if (st.attrs & ATTR_HIDDEN) != 0 {
        out.push_str(";8");
    }
    if (st.attrs & ATTR_STRIKE) != 0 {
        out.push_str(";9");
    }
    if (st.attrs & ATTR_OVERLINE) != 0 {
        out.push_str(";53");
    }
    if st.underline != 0 {
        out.push_str(";4");
    }
    if st.fg_raw != 0 {
        push_sgr_color(out, st.fg_raw, false);
    }
    if st.bg_raw != 0 {
        push_sgr_color(out, st.bg_raw, true);
    }
    out.push('m');
}

/// Safe minimal ANSI renderer: erases each row BEFORE drawing (`\x1b[2K`), suppresses `ATTR_HIDDEN`,
/// and sanitizes all wire text so no escape injection is possible.
#[inline(never)]
pub fn render_viewport_ansi(state: &ViewportState, predict: &PredictiveEcho, out: &mut String) {
    out.push_str("\x1b[?25l");
    for (r, row) in state.grid.iter().enumerate() {
        push_csi_rc(out, (r + 1) as u64, 1, "H\x1b[0m\x1b[2K");
        let mut cur_col = 0u64;
        for run in &row.runs {
            if run.start_col >= state.cols
                || run.end_col > state.cols
                || run.start_col >= run.end_col
            {
                continue;
            }
            if run.start_col > cur_col {
                push_csi_rc(out, (r + 1) as u64, run.start_col + 1, "H");
            }
            push_run_style(out, run.style);
            if (run.style.attrs & ATTR_HIDDEN) != 0 {
                for _ in 0..(run.end_col - run.start_col) {
                    out.push(' ');
                }
            } else {
                out.push_str(&sanitize_cell_text(&run.text));
            }
            cur_col = run.end_col;
        }
        out.push_str("\x1b[0m");
    }
    if !predict.pending.is_empty() && state.allow_predict && !state.alt_screen {
        out.push_str("\x1b[0;4m");
        for pred in &predict.pending {
            if pred.row < state.rows
                && pred.col < state.cols
                && (0x20..=0x7E).contains(&pred.ch)
            {
                push_csi_rc(out, pred.row + 1, pred.col + 1, "H");
                out.push(pred.ch as char);
            }
        }
        out.push_str("\x1b[0m");
    }
    if state.cursor_visible && state.rows > 0 && state.cols > 0 {
        let raw_col = if !predict.pending.is_empty() && state.allow_predict && !state.alt_screen {
            predict
                .pending
                .last()
                .map(|p| p.col + 1)
                .unwrap_or(state.cursor_col)
        } else {
            state.cursor_col
        };
        let final_row = state.cursor_row.min(state.rows - 1);
        let final_col = raw_col.min(state.cols - 1);
        push_csi_rc(out, final_row + 1, final_col + 1, "H\x1b[?25h");
    }
}

#[inline(never)]
pub fn render_scrollback_overlay_ansi(
    rows: u64,
    cols: u64,
    start_line: u64,
    total_lines: u64,
    lines: &[String],
    out: &mut String,
) {
    out.push_str("\x1b[?25l");
    let body_rows = rows.saturating_sub(1).max(1) as usize;
    for r in 0..body_rows {
        push_csi_rc(out, (r + 1) as u64, 1, "H\x1b[0m\x1b[2K");
        if let Some(line) = lines.get(r) {
            let safe = sanitize_cell_text(line);
            let mut emitted = 0u64;
            for ch in safe.chars() {
                let w = ch.width().unwrap_or(0) as u64;
                if emitted + w > cols {
                    break;
                }
                out.push(ch);
                emitted += w;
            }
        }
    }
    if rows > 1 {
        push_csi_rc(out, rows, 1, "H\x1b[2K\x1b[7m [SCROLLBACK lines ");
        push_u64_str(out, start_line);
        out.push_str("..");
        push_u64_str(out, start_line + lines.len() as u64);
        out.push_str(" / ");
        push_u64_str(out, total_lines);
        out.push_str(" — PgUp/PgDn, Esc to exit] \x1b[0m");
    }
}
