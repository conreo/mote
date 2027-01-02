//! Pure-Rust, zero-dependency ISO/IEC 18004 QR Code encoder (Versions 1–10, EC Level L,
//! Byte Mode, up to 271 UTF-8 bytes) with compact Unicode half-block terminal rendering.

const GF_POLY: u16 = 0x11D;

#[derive(Clone, Copy)]
struct VersionSpec {
    ver: u8,
    ec_per_block: usize,
    g1_blocks: usize,
    g1_data: usize,
    g2_blocks: usize,
    g2_data: usize,
    align: &'static [usize],
}

const VERSIONS: [VersionSpec; 10] = [
    VersionSpec { ver: 1,  ec_per_block: 7,  g1_blocks: 1, g1_data: 19,  g2_blocks: 0, g2_data: 0,  align: &[] },
    VersionSpec { ver: 2,  ec_per_block: 10, g1_blocks: 1, g1_data: 34,  g2_blocks: 0, g2_data: 0,  align: &[6, 18] },
    VersionSpec { ver: 3,  ec_per_block: 15, g1_blocks: 1, g1_data: 55,  g2_blocks: 0, g2_data: 0,  align: &[6, 22] },
    VersionSpec { ver: 4,  ec_per_block: 20, g1_blocks: 1, g1_data: 80,  g2_blocks: 0, g2_data: 0,  align: &[6, 26] },
    VersionSpec { ver: 5,  ec_per_block: 26, g1_blocks: 1, g1_data: 108, g2_blocks: 0, g2_data: 0,  align: &[6, 30] },
    VersionSpec { ver: 6,  ec_per_block: 18, g1_blocks: 2, g1_data: 68,  g2_blocks: 0, g2_data: 0,  align: &[6, 34] },
    VersionSpec { ver: 7,  ec_per_block: 20, g1_blocks: 2, g1_data: 78,  g2_blocks: 0, g2_data: 0,  align: &[6, 22, 38] },
    VersionSpec { ver: 8,  ec_per_block: 24, g1_blocks: 2, g1_data: 97,  g2_blocks: 0, g2_data: 0,  align: &[6, 24, 42] },
    VersionSpec { ver: 9,  ec_per_block: 30, g1_blocks: 2, g1_data: 116, g2_blocks: 0, g2_data: 0,  align: &[6, 26, 46] },
    VersionSpec { ver: 10, ec_per_block: 18, g1_blocks: 2, g1_data: 68,  g2_blocks: 2, g2_data: 69, align: &[6, 28, 50] },
];

pub struct QrCode {
    pub version: u8,
    pub size: usize,
    /// Row-major `size * size` modules (`true` = dark module).
    pub modules: Vec<bool>,
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            r ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= (GF_POLY & 0xFF) as u8;
        }
        b >>= 1;
    }
    r
}

fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; gen.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        *rem.last_mut().unwrap() = 0;
        for (r, &g) in rem.iter_mut().zip(gen.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn format_bits_ec_l(mask: u8) -> u16 {
    // EC Level L indicator = 01
    let data = ((0b01u16) << 3) | ((mask as u16) & 7);
    let mut rem = data << 10;
    for shift in (0..=4).rev() {
        if (rem & (1 << (shift + 10))) != 0 {
            rem ^= 0x537 << shift;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn version_bits(ver: u8) -> u32 {
    let data = ver as u32;
    let mut rem = data << 12;
    for shift in (0..=5).rev() {
        if (rem & (1 << (shift + 12))) != 0 {
            rem ^= 0x1F25 << shift;
        }
    }
    (data << 12) | rem
}

fn mask_bit(mask: u8, r: usize, c: usize) -> bool {
    match mask {
        0 => (r + c).is_multiple_of(2),
        1 => r.is_multiple_of(2),
        2 => c.is_multiple_of(3),
        3 => (r + c).is_multiple_of(3),
        4 => ((r / 2) + (c / 3)).is_multiple_of(2),
        5 => ((r * c) % 2) + ((r * c) % 3) == 0,
        6 => (((r * c) % 2) + ((r * c) % 3)).is_multiple_of(2),
        _ => (((r + c) % 2) + ((r * c) % 3)).is_multiple_of(2),
    }
}

fn place_finder(size: usize, modules: &mut [bool], is_func: &mut [bool], top: usize, left: usize) {
    for dr in -1isize..=7 {
        for dc in -1isize..=7 {
            let rr = top as isize + dr;
            let cc = left as isize + dc;
            if rr >= 0 && rr < size as isize && cc >= 0 && cc < size as isize {
                let idx = (rr as usize) * size + (cc as usize);
                let dist = dr.abs_diff(3).max(dc.abs_diff(3));
                modules[idx] = dist != 2 && dist != 4;
                is_func[idx] = true;
            }
        }
    }
}

fn place_alignment(size: usize, modules: &mut [bool], is_func: &mut [bool], cr: usize, cc: usize) {
    for dr in -2isize..=2 {
        for dc in -2isize..=2 {
            let rr = (cr as isize + dr) as usize;
            let cc2 = (cc as isize + dc) as usize;
            let idx = rr * size + cc2;
            let dist = dr.unsigned_abs().max(dc.unsigned_abs());
            modules[idx] = dist != 1;
            is_func[idx] = true;
        }
    }
}

fn draw_format(size: usize, modules: &mut [bool], is_func: &mut [bool], mask: u8) {
    let bits = format_bits_ec_l(mask);
    // First copy around top-left finder
    for i in 0..6 {
        let bit = ((bits >> i) & 1) != 0;
        modules[i * size + 8] = bit;
        is_func[i * size + 8] = true;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    is_func[7 * size + 8] = true;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    is_func[8 * size + 8] = true;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    is_func[8 * size + 7] = true;
    for i in 9..15 {
        let bit = ((bits >> i) & 1) != 0;
        let col = 14 - i;
        modules[8 * size + col] = bit;
        is_func[8 * size + col] = true;
    }
    // Second copy along top-right & bottom-left
    for i in 0..8 {
        let bit = ((bits >> i) & 1) != 0;
        modules[8 * size + (size - 1 - i)] = bit;
        is_func[8 * size + (size - 1 - i)] = true;
    }
    for i in 8..15 {
        let bit = ((bits >> i) & 1) != 0;
        modules[(size - 15 + i) * size + 8] = bit;
        is_func[(size - 15 + i) * size + 8] = true;
    }
    // Fixed dark module
    modules[(size - 8) * size + 8] = true;
    is_func[(size - 8) * size + 8] = true;
}

fn draw_version(size: usize, modules: &mut [bool], is_func: &mut [bool], ver: u8) {
    if ver < 7 {
        return;
    }
    let bits = version_bits(ver);
    for i in 0..18 {
        let bit = ((bits >> i) & 1) != 0;
        let a = size - 11 + (i % 3);
        let b = i / 3;
        modules[b * size + a] = bit;
        is_func[b * size + a] = true;
        modules[a * size + b] = bit;
        is_func[a * size + b] = true;
    }
}

fn penalty_score(size: usize, modules: &[bool]) -> usize {
    let mut score = 0usize;
    // Rule 1: runs of >= 5 same-color modules in rows & columns
    for r in 0..size {
        let mut run_len = 1usize;
        let mut prev = modules[r * size];
        for c in 1..size {
            let cur = modules[r * size + c];
            if cur == prev {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                prev = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }
    for c in 0..size {
        let mut run_len = 1usize;
        let mut prev = modules[c];
        for r in 1..size {
            let cur = modules[r * size + c];
            if cur == prev {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += run_len - 2;
                }
                prev = cur;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += run_len - 2;
        }
    }
    // Rule 2: 2x2 uniform blocks
    for r in 0..size - 1 {
        for c in 0..size - 1 {
            let v = modules[r * size + c];
            if v == modules[r * size + c + 1]
                && v == modules[(r + 1) * size + c]
                && v == modules[(r + 1) * size + c + 1]
            {
                score += 3;
            }
        }
    }
    // Rule 4: dark/light balance
    let dark = modules.iter().filter(|&&b| b).count();
    let total = size * size;
    let pct = (dark * 100) / total;
    score += (pct.abs_diff(50) / 5) * 10;
    score
}

impl QrCode {
    /// Encode up to 271 bytes into an ISO/IEC 18004 QR Code (EC Level L).
    #[cold]
    #[inline(never)]
    pub fn encode_bytes(payload: &[u8]) -> Result<Self, &'static str> {
        let spec = VERSIONS
            .iter()
            .find(|s| {
                let total_data = s.g1_blocks * s.g1_data + s.g2_blocks * s.g2_data;
                let hdr_bits = if s.ver <= 9 { 12 } else { 20 };
                payload.len() * 8 + hdr_bits <= total_data * 8
            })
            .ok_or("QR payload exceeds 271-byte limit")?;

        let total_data = spec.g1_blocks * spec.g1_data + spec.g2_blocks * spec.g2_data;
        let mut bits: Vec<bool> = Vec::with_capacity(total_data * 8);
        let push_bits = |bits: &mut Vec<bool>, val: u32, count: usize| {
            for i in (0..count).rev() {
                bits.push(((val >> i) & 1) != 0);
            }
        };
        // Byte mode indicator = 0100
        push_bits(&mut bits, 0b0100, 4);
        let count_bits = if spec.ver <= 9 { 8 } else { 16 };
        push_bits(&mut bits, payload.len() as u32, count_bits);
        for &b in payload {
            push_bits(&mut bits, b as u32, 8);
        }
        // Terminator (up to 4 zero bits)
        let rem_bits = (total_data * 8).saturating_sub(bits.len()).min(4);
        push_bits(&mut bits, 0, rem_bits);
        while !bits.len().is_multiple_of(8) {
            bits.push(false);
        }
        let mut data_cw = Vec::with_capacity(total_data);
        for chunk in bits.as_chunks::<8>().0 {
            let mut byte = 0u8;
            for &bit in chunk {
                byte = (byte << 1) | (bit as u8);
            }
            data_cw.push(byte);
        }
        let mut pad_toggle = false;
        while data_cw.len() < total_data {
            data_cw.push(if pad_toggle { 0x11 } else { 0xEC });
            pad_toggle = !pad_toggle;
        }

        // Split into RS blocks and interleave data + EC codewords
        let gen = rs_generator(spec.ec_per_block);
        let mut blocks_data: Vec<&[u8]> = Vec::new();
        let mut blocks_ec: Vec<Vec<u8>> = Vec::new();
        let mut off = 0usize;
        for _ in 0..spec.g1_blocks {
            let blk = &data_cw[off..off + spec.g1_data];
            blocks_data.push(blk);
            blocks_ec.push(rs_remainder(blk, &gen));
            off += spec.g1_data;
        }
        for _ in 0..spec.g2_blocks {
            let blk = &data_cw[off..off + spec.g2_data];
            blocks_data.push(blk);
            blocks_ec.push(rs_remainder(blk, &gen));
            off += spec.g2_data;
        }

        let max_data_len = spec.g1_data.max(spec.g2_data);
        let mut final_cw = Vec::with_capacity(
            total_data + (spec.g1_blocks + spec.g2_blocks) * spec.ec_per_block,
        );
        for i in 0..max_data_len {
            for blk in &blocks_data {
                if i < blk.len() {
                    final_cw.push(blk[i]);
                }
            }
        }
        for i in 0..spec.ec_per_block {
            for ec in &blocks_ec {
                final_cw.push(ec[i]);
            }
        }

        // Build matrix with function patterns
        let size = (spec.ver as usize) * 4 + 17;
        let mut base = vec![false; size * size];
        let mut is_func = vec![false; size * size];

        place_finder(size, &mut base, &mut is_func, 0, 0);
        place_finder(size, &mut base, &mut is_func, 0, size - 7);
        place_finder(size, &mut base, &mut is_func, size - 7, 0);

        for i in 0..size {
            if !is_func[6 * size + i] {
                base[6 * size + i] = i % 2 == 0;
                is_func[6 * size + i] = true;
            }
            if !is_func[i * size + 6] {
                base[i * size + 6] = i % 2 == 0;
                is_func[i * size + 6] = true;
            }
        }

        for &ar in spec.align {
            for &ac in spec.align {
                let near_tl = ar <= 8 && ac <= 8;
                let near_tr = ar <= 8 && ac >= size - 9;
                let near_bl = ar >= size - 9 && ac <= 8;
                if !near_tl && !near_tr && !near_bl {
                    place_alignment(size, &mut base, &mut is_func, ar, ac);
                }
            }
        }

        // Reserve format & version areas before zigzag data placement
        draw_format(size, &mut base, &mut is_func, 0);
        draw_version(size, &mut base, &mut is_func, spec.ver);

        // Zigzag data codeword placement (bottom-right upwards, skipping col 6)
        let mut bit_idx = 0usize;
        let total_bits = final_cw.len() * 8;
        let mut right = (size as isize) - 1;
        let mut upward = true;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            for step in 0..size {
                let r = if upward { size - 1 - step } else { step };
                for dx in 0..2 {
                    let c = (right - dx) as usize;
                    let idx = r * size + c;
                    if !is_func[idx] {
                        let dark = if bit_idx < total_bits {
                            ((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                        } else {
                            false
                        };
                        base[idx] = dark;
                        bit_idx += 1;
                    }
                }
            }
            upward = !upward;
            right -= 2;
        }

        // Pick lowest-penalty mask out of 0..8
        let mut best_modules = base.clone();
        let mut best_score = usize::MAX;
        for m in 0..8u8 {
            let mut cand = base.clone();
            for r in 0..size {
                for c in 0..size {
                    let idx = r * size + c;
                    if !is_func[idx] && mask_bit(m, r, c) {
                        cand[idx] = !cand[idx];
                    }
                }
            }
            let mut dummy_func = is_func.clone();
            draw_format(size, &mut cand, &mut dummy_func, m);
            let sc = penalty_score(size, &cand);
            if sc < best_score {
                best_score = sc;
                best_modules = cand;
            }
        }

        Ok(Self {
            version: spec.ver,
            size,
            modules: best_modules,
        })
    }

    pub fn is_dark(&self, r: usize, c: usize) -> bool {
        self.modules[r * self.size + c]
    }

    /// Render to compact Unicode half-block terminal art (`█`, `▀`, `▄`, ` `) with 2-module white quiet zone.
    /// Uses inverted light background (`█` = light/quiet, ` ` = dark) so dark terminals scan cleanly!
    #[cold]
    #[inline(never)]
    pub fn render_terminal_unicode(&self) -> String {
        let quiet = 2usize;
        let full = self.size + quiet * 2;
        let at = |r: usize, c: usize| -> bool {
            if r < quiet || c < quiet || r >= quiet + self.size || c >= quiet + self.size {
                false // white quiet zone
            } else {
                self.is_dark(r - quiet, c - quiet)
            }
        };
        let mut out = String::with_capacity((full / 2 + 2) * (full * 3 + 2));
        let mut r = 0usize;
        while r < full {
            for c in 0..full {
                let top_dark = at(r, c);
                let bot_dark = if r + 1 < full { at(r + 1, c) } else { false };
                // On dark terminals, painting white modules with solid foreground blocks yields
                // crisp dark-on-light contrast that phone cameras scan reliably.
                let ch = match (top_dark, bot_dark) {
                    (false, false) => '█',
                    (false, true) => '▀',
                    (true, false) => '▄',
                    (true, true) => ' ',
                };
                out.push(ch);
            }
            out.push('\n');
            r += 2;
        }
        out
    }
}
