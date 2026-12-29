//! Pure-Rust (`zero-unsafe`, zero C dependencies) adaptive terminal frame compression.
//! Uses `miniz_oxide` (RFC 1951 DEFLATE) enforcing `MAX_DECOMPRESSED_FRAME` strictly against
//! zip-bombs, rejecting trailing garbage bytes, and reusing caller buffers.

use miniz_oxide::deflate::compress_to_vec;
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;

use crate::varint::CodecError;

pub const MIN_COMPRESS_BYTES: usize = 24;
pub const MAX_DECOMPRESSED_FRAME: usize = 1_048_576;

/// Wire mode tags inside compressed payloads:
/// - `0x01`: raw RFC 1951 DEFLATE (pure-Rust `miniz_oxide`)
const MODE_DEFLATE_RAW: u8 = 0x01;

pub const TERMINAL_DICT_BYTES: &[u8] = concat!(
    "\x1b[0m\x1b[1m\x1b[32m\x1b[31m\x1b[33m\x1b[34m\x1b[36m\x1b[90m\x1b[38;5;\x1b[48;5;\x1b[K\x1b[H\x1b[2J",
    "user@host:~$ root@server:/var/log# /home/ /usr/local/bin/ /etc/ /tmp/ ",
    "total drwxr-xr-x -rw-r--r-- Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec ",
    "git status commit branch main origin HEAD diff --git a/ b/ @@ -1, +1, +++ --- ",
    "INFO WARN ERROR DEBUG TRACE timestamp= level= msg= status=200 latency_ms= ",
    "{\"id\":,\"type\":\"\",\"status\":\"ok\",\"error\":null,\"data\":[]} ",
    "Compiling Finished Running tests ok FAILED passed; 0 failed; 0 ignored ",
    "bash zsh ssh ls cd pwd cat grep find sed awk tail head less vim nvim htop top ps aux ",
    "sudo systemctl docker kubectl cargo rustc blood test build check run bench ",
    "http:// https:// 127.0.0.1 localhost 0.0.0.0 :443 :8080 :22 ",
    "function return struct enum impl pub priv const let mut match if else while for loop ",
    "                                                                                ",
    "--------------------------------------------------------------------------------",
    "================================================================================"
)
.as_bytes();

/// Pure-Rust adaptive frame compressor & decompressor (eliminates C `libzstd` completely).
#[derive(Default)]
pub struct DictCodec;

impl DictCodec {
    #[inline]
    pub const fn new() -> Self {
        Self
    }

    /// Compresses `plain` into `out` ONLY if it strictly reduces byte size.
    /// Returns `true` if `out` holds the compressed output; `false` if the caller should send
    /// `plain` uncompressed.
    #[inline(never)]
    pub fn compress_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> bool {
        if plain.len() < MIN_COMPRESS_BYTES {
            return false;
        }
        let deflated = compress_to_vec(plain, 4);
        if deflated.len() + 1 < plain.len() {
            out.clear();
            out.reserve(deflated.len() + 1);
            out.push(MODE_DEFLATE_RAW);
            out.extend_from_slice(&deflated);
            true
        } else {
            out.clear();
            false
        }
    }

    /// Compresses `plain` adaptively, sending uncompressed when compression does not save bytes.
    pub fn compress_adaptive(&mut self, plain: &[u8]) -> (Vec<u8>, bool) {
        let mut comp = Vec::new();
        if self.compress_into(plain, &mut comp) {
            (comp, true)
        } else {
            (plain.to_vec(), false)
        }
    }

    /// Decompresses a pure-Rust DEFLATE frame directly into `out`, strictly bounded by
    /// `MAX_DECOMPRESSED_FRAME` to prevent zip-bomb memory exhaustion and rejecting any
    /// trailing garbage bytes after the DEFLATE end-of-stream block.
    #[inline(never)]
    pub fn decompress_zstd_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), CodecError> {
        let Some((&mode, body)) = data.split_first() else {
            return Err(CodecError::DecompressFailed);
        };
        if mode != MODE_DEFLATE_RAW || body.is_empty() {
            return Err(CodecError::DecompressFailed);
        }

        let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
        let mut decomp = Box::<DecompressorOxide>::default();
        let init_len = body.len().saturating_mul(2).clamp(64, MAX_DECOMPRESSED_FRAME);
        out.clear();
        out.resize(init_len, 0);

        let mut input = body;
        let mut out_pos = 0usize;
        loop {
            let (status, in_consumed, out_consumed) =
                decompress(&mut decomp, input, out, out_pos, flags);
            out_pos += out_consumed;
            if in_consumed > input.len() {
                out.clear();
                return Err(CodecError::DecompressFailed);
            }
            input = &input[in_consumed..];
            match status {
                TINFLStatus::Done => {
                    if !input.is_empty() {
                        out.clear();
                        return Err(CodecError::DecompressFailed);
                    }
                    out.truncate(out_pos);
                    return Ok(());
                }
                TINFLStatus::HasMoreOutput => {
                    if out.len() >= MAX_DECOMPRESSED_FRAME {
                        out.clear();
                        return Err(CodecError::LimitExceeded);
                    }
                    let new_len = out.len().saturating_mul(2).min(MAX_DECOMPRESSED_FRAME);
                    out.resize(new_len, 0);
                }
                _ => {
                    out.clear();
                    return Err(CodecError::DecompressFailed);
                }
            }
        }
    }

    pub fn decompress_adaptive(
        &mut self,
        data: &[u8],
        compressed: bool,
    ) -> Result<Vec<u8>, CodecError> {
        if !compressed {
            if data.len() > MAX_DECOMPRESSED_FRAME {
                return Err(CodecError::LimitExceeded);
            }
            return Ok(data.to_vec());
        }
        let mut out = Vec::new();
        self.decompress_zstd_into(data, &mut out)?;
        Ok(out)
    }
}

/// Raw non-dictionary bulk DEFLATE compression (used by benchmark `-C` baseline comparison).
pub fn compress_raw_no_dict(plain: &[u8], level: i32) -> Result<Vec<u8>, CodecError> {
    let lvl = level.clamp(1, 9) as u8;
    Ok(compress_to_vec(plain, lvl))
}
