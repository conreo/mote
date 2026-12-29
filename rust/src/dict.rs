//! Shared MOTE/1 terminal zstd dictionary and adaptive bulk compression helpers.
//! Dictionary bytes match Blood `src/dict.blood` byte-for-byte for cross-language wire interop.

use std::sync::OnceLock;
use zstd::zstd_safe::{self, zstd_sys, CCtx, CParameter, DCtx, DDict, ResetDirective};

use crate::varint::CodecError;

pub const MIN_COMPRESS_BYTES: usize = 24;
pub const MAX_DECOMPRESSED_FRAME: usize = 1_048_576;

const DST_SIZE_TOO_SMALL: usize =
    (zstd_sys::ZSTD_ErrorCode::ZSTD_error_dstSize_tooSmall as usize).wrapping_neg();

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

static SHARED_DDICT: OnceLock<DDict<'static>> = OnceLock::new();

#[inline]
fn shared_ddict() -> &'static DDict<'static> {
    SHARED_DDICT.get_or_init(|| DDict::create(TERMINAL_DICT_BYTES))
}

/// Initializes a compact, L1/L2-cache-resident zstd CCtx tuned for small MOTE/1 terminal frames
/// (matching Blood `EncodeOptions.small()`). Uses 16 KB window / 16 KB hash+chain tables instead
/// of libzstd's default 768 KB multi-megabyte file tables.
fn create_small_dict_cctx() -> CCtx<'static> {
    let mut cctx = CCtx::create();
    let _ = cctx.set_parameter(CParameter::CompressionLevel(1));
    let _ = cctx.set_parameter(CParameter::WindowLog(14));
    let _ = cctx.set_parameter(CParameter::HashLog(11));
    let _ = cctx.set_parameter(CParameter::ContentSizeFlag(true));
    let _ = cctx.load_dictionary(TERMINAL_DICT_BYTES);
    cctx
}

/// Reusable one-shot zstd bulk compressor & decompressor with small-packet cache-resident
/// dictionary tables and global shared DDict. Zero allocations in steady state.
pub struct DictCodec {
    cctx: Option<CCtx<'static>>,
    dctx: Option<DCtx<'static>>,
}

impl DictCodec {
    #[inline]
    pub const fn new() -> Self {
        Self {
            cctx: None,
            dctx: None,
        }
    }

    /// Compresses `plain` into `out` using the shared terminal dictionary ONLY if it strictly
    /// reduces byte size. Returns `true` if `out` holds the compressed output; `false` if the
    /// caller should transmit `plain` uncompressed.
    #[inline(never)]
    pub fn compress_into(&mut self, plain: &[u8], out: &mut Vec<u8>) -> bool {
        if plain.len() < MIN_COMPRESS_BYTES {
            return false;
        }
        out.clear();
        let bound = zstd_safe::compress_bound(plain.len());
        out.reserve(bound);
        let cctx = self.cctx.get_or_insert_with(create_small_dict_cctx);
        match cctx.compress2(out, plain) {
            Ok(n) if n < plain.len() => true,
            Ok(_) => {
                out.clear();
                false
            }
            Err(_) => {
                let _ = cctx.reset(ResetDirective::SessionOnly);
                out.clear();
                false
            }
        }
    }

    /// Compresses `plain` with the shared terminal dictionary only when it strictly saves bytes.
    pub fn compress_adaptive(&mut self, plain: &[u8]) -> (Vec<u8>, bool) {
        let mut comp = Vec::new();
        if self.compress_into(plain, &mut comp) {
            (comp, true)
        } else {
            (plain.to_vec(), false)
        }
    }

    /// Decompresses a zstd-compressed payload into `out` using the reusable DCtx + shared DDict.
    /// Rejects frames exceeding `MAX_DECOMPRESSED_FRAME` (both declared and undeclared sizes).
    #[inline(never)]
    pub fn decompress_zstd_into(&mut self, data: &[u8], out: &mut Vec<u8>) -> Result<(), CodecError> {
        let dctx = self.dctx.get_or_insert_with(DCtx::create);
        let ddict = shared_ddict();
        match zstd_safe::get_frame_content_size(data) {
            Ok(Some(exact)) => {
                if exact > MAX_DECOMPRESSED_FRAME as u64 {
                    return Err(CodecError::LimitExceeded);
                }
                let cap = exact as usize;
                out.clear();
                out.reserve(cap);
                dctx.decompress_using_ddict(out, data, ddict)
                    .map_err(|_| CodecError::DecompressFailed)?;
                if out.len() > MAX_DECOMPRESSED_FRAME {
                    return Err(CodecError::LimitExceeded);
                }
                Ok(())
            }
            Ok(None) => {
                let mut cap = out
                    .capacity()
                    .max(data.len().saturating_mul(4).max(4096))
                    .min(MAX_DECOMPRESSED_FRAME);
                loop {
                    out.clear();
                    out.reserve(cap);
                    match dctx.decompress_using_ddict(out, data, ddict) {
                        Ok(_) => return Ok(()),
                        Err(code) if code == DST_SIZE_TOO_SMALL => {
                            if cap >= MAX_DECOMPRESSED_FRAME {
                                return Err(CodecError::LimitExceeded);
                            }
                            cap = cap.saturating_mul(2).min(MAX_DECOMPRESSED_FRAME);
                        }
                        Err(_) => return Err(CodecError::DecompressFailed),
                    }
                }
            }
            Err(_) => Err(CodecError::DecompressFailed),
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

impl Default for DictCodec {
    fn default() -> Self {
        Self::new()
    }
}

/// Raw non-dictionary bulk zstd compression (used by benchmark baseline comparison).
pub fn compress_raw_no_dict(plain: &[u8], level: i32) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(zstd_safe::compress_bound(plain.len()));
    let mut cctx = CCtx::create();
    let _ = cctx.set_parameter(CParameter::CompressionLevel(level));
    cctx.compress2(&mut out, plain)
        .map_err(|_| CodecError::DecompressFailed)?;
    Ok(out)
}
