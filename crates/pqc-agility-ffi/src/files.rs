//! File operations shared by the core and engine handles (Blueprint Section 9.4). The caller moves
//! the bytes and pushes each chunk in; no callback crosses the C boundary. Between calls, the state
//! of each file is held under a `file_state_id`. The handles differ only in where the keys come
//! from: imported key sets (core form) or the engine's key resolution by key label (engine form).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use pqc_agility_core::crypto_core::{CryptoCore, ResolvedFieldKeys};
use pqc_agility_core::files::{FileOpener, FileSealer, FileStreamVerifier, footer_len, prefix_len};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::core_form::{b64_field, opt_u64_any, plaintext_response};
use crate::{FfiError, FfiResult, binding_json, str_field, u32_field};

/// Most files being sealed, opened, or verified at once, per handle.
const MAX_FILES: usize = 256;

/// Largest file chunk through the C ABI (a chunk and its Base64 fit in one request).
const MAX_FFI_CHUNK: u32 = 8 * 1024 * 1024;

/// State of a file between calls.
enum FileState {
    Sealer(FileSealer<Arc<ResolvedFieldKeys>>),
    Opener(Arc<FileOpener<Arc<ResolvedFieldKeys>>>),
    Verifier(FileStreamVerifier<Arc<ResolvedFieldKeys>>),
}

/// Where a handle gets the keys for a file.
pub(crate) trait FileKeySource {
    /// The sans-I/O core that seals and opens.
    fn core(&self) -> &CryptoCore;
    /// A new identifier for a file's state.
    fn new_id(&self) -> FfiResult<String>;
    /// The keys and the `file_id` for sealing a new file.
    fn keys_for_seal(&self, req: &Value) -> FfiResult<(Arc<ResolvedFieldKeys>, String)>;
    /// Whether this handle makes the `file_id` (returned by `seal_file_start`) rather than the
    /// caller giving it.
    fn makes_file_id(&self) -> bool {
        false
    }
    /// The keys for opening or verifying the file that starts with `prefix`.
    fn keys_for_open(&self, req: &Value, prefix: &[u8]) -> FfiResult<Arc<ResolvedFieldKeys>>;
}

/// The files a handle has in progress.
#[derive(Default)]
pub(crate) struct FileTable {
    files: Mutex<HashMap<String, FileState>>,
}

fn file_not_found() -> FfiError {
    FfiError {
        reason: "file_not_found".into(),
        message: "unknown file id (finished, closed, or never started)".into(),
        correlation_id: None,
    }
}

/// An expected `file_id` (optional): another valid file fails before any chunk.
fn check_file_id(req: &Value, actual: &str) -> FfiResult<()> {
    if crate::opt_str(req, "file_id")?.is_some_and(|e| e != actual) {
        return Err(crate::CryptoError::new(
            pqc_agility_core::crypto_core::Reason::ContextMismatch,
        )
        .into());
    }
    Ok(())
}

impl FileTable {
    fn hold(&self, src: &dyn FileKeySource, state: FileState) -> FfiResult<String> {
        let id = src.new_id()?;
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        if files.len() >= MAX_FILES {
            return Err(FfiError::request(
                "too many files in progress; finish or close some",
            ));
        }
        files.insert(id.clone(), state);
        Ok(id)
    }

    /// Runs `f` on a sealer or verifier held under `id` (they change with each chunk).
    fn with<T>(&self, id: &str, f: impl FnOnce(&mut FileState) -> FfiResult<T>) -> FfiResult<T> {
        let mut files = self.files.lock().unwrap_or_else(PoisonError::into_inner);
        let state = files.get_mut(id).ok_or_else(file_not_found)?;
        f(state)
    }

    fn opener(&self, id: &str) -> FfiResult<Arc<FileOpener<Arc<ResolvedFieldKeys>>>> {
        match self
            .files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(id)
        {
            Some(FileState::Opener(o)) => Ok(o.clone()),
            _ => Err(file_not_found()),
        }
    }

    fn take(&self, id: &str) -> FfiResult<FileState> {
        self.files
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)
            .ok_or_else(file_not_found)
    }

    /// Runs a file operation; `None` if `operation` is not one.
    pub(crate) fn call(
        &self,
        src: &dyn FileKeySource,
        operation: &str,
        req: &Value,
    ) -> FfiResult<Option<Zeroizing<String>>> {
        let id = || str_field(req, "file_state_id");
        let wrong = || FfiError::request("file_state_id names another kind of file operation");
        let out = match operation {
            "file_prefix_length" => {
                let head = b64_field(req, "head_b64")?;
                json!({ "length": prefix_len(&head)? }).to_string()
            }
            "file_footer_length" => {
                let tail = b64_field(req, "tail_b64")?;
                json!({ "length": footer_len(&tail)?.to_string() }).to_string()
            }
            "seal_file_start" => {
                let chunk_size = u32_field(req, "chunk_size")?;
                if chunk_size > MAX_FFI_CHUNK {
                    return Err(FfiError::request(
                        "chunk_size is at most 8 MiB through the C ABI",
                    ));
                }
                let (keys, file_id) = src.keys_for_seal(req)?;
                let sealer = src.core().seal_file(keys, &file_id, chunk_size)?;
                let prefix = sealer.prefix()?;
                let id = self.hold(src, FileState::Sealer(sealer))?;
                let mut out = json!({ "file_state_id": id, "prefix_b64": B64.encode(prefix) });
                if src.makes_file_id()
                    && let Some(m) = out.as_object_mut()
                {
                    m.insert("file_id".into(), json!(file_id));
                }
                out.to_string()
            }
            "seal_file_chunk" => {
                let plaintext = b64_field(req, "plaintext_b64")?;
                let is_final = crate::bool_field(req, "is_final", false)?;
                let ct = self.with(id()?, |st| match st {
                    FileState::Sealer(s) => Ok(s.seal_chunk(&plaintext, is_final)?),
                    _ => Err(wrong()),
                })?;
                json!({ "ciphertext_b64": B64.encode(ct) }).to_string()
            }
            "seal_file_finish" => {
                let FileState::Sealer(sealer) = self.take(id()?)? else {
                    return Err(wrong());
                };
                let f = sealer.finish()?;
                json!({
                    "suffix_b64": B64.encode(&f.suffix),
                    "file_id": f.file_id,
                    "binding": binding_json(&f.binding),
                    "file_signature_b64": B64.encode(&f.file_signature),
                    "chunk_count": f.chunk_count.to_string(),
                    "plaintext_length": f.plaintext_length.to_string(),
                })
                .to_string()
            }
            "open_file_start" => {
                let prefix = b64_field(req, "prefix_b64")?;
                let keys = src.keys_for_open(req, &prefix)?;
                let opener = src
                    .core()
                    .open_file(keys, &prefix, &b64_field(req, "footer_b64")?)?;
                check_file_id(req, opener.file_id())?;
                let mut info = json!({
                    "file_id": opener.file_id(),
                    "binding": binding_json(opener.binding()),
                    "chunk_count": opener.chunk_count().to_string(),
                    "chunk_size": opener.chunk_size(),
                    "plaintext_length": opener.plaintext_length().to_string(),
                });
                let id = self.hold(src, FileState::Opener(Arc::new(opener)))?;
                if let Some(m) = info.as_object_mut() {
                    m.insert("file_state_id".into(), json!(id));
                }
                info.to_string()
            }
            "open_file_chunk" => {
                let opener = self.opener(id()?)?;
                let index = opt_u64_any(req, "index")?
                    .ok_or_else(|| FfiError::request("index is required"))?;
                let ct = b64_field(req, "ciphertext_b64")?;
                return Ok(Some(plaintext_response(&opener.open_chunk(index, &ct)?)));
            }
            "file_chunk_location" => {
                let opener = self.opener(id()?)?;
                let index = opt_u64_any(req, "index")?
                    .ok_or_else(|| FfiError::request("index is required"))?;
                let (offset, length) = opener.chunk_location(index)?;
                json!({ "offset": offset.to_string(), "length": length.to_string() }).to_string()
            }
            "file_chunks_for_range" => {
                let opener = self.opener(id()?)?;
                let (first, last) = opener.chunks_for_range(
                    opt_u64_any(req, "offset")?.unwrap_or(0),
                    opt_u64_any(req, "length")?
                        .ok_or_else(|| FfiError::request("length is required"))?,
                )?;
                json!({ "first": first.to_string(), "last": last.to_string() }).to_string()
            }
            "verify_file_start" => {
                let prefix = b64_field(req, "prefix_b64")?;
                let keys = src.keys_for_open(req, &prefix)?;
                let v = src.core().verify_file_stream(keys, &prefix)?;
                // The header's file_id is signed, so verify_file_finish fails if the header was
                // changed to match.
                check_file_id(req, v.file_id())?;
                let chunk_size = v.chunk_size();
                let id = self.hold(src, FileState::Verifier(v))?;
                json!({ "file_state_id": id, "chunk_size": chunk_size }).to_string()
            }
            "verify_file_chunk" => {
                let ct = b64_field(req, "ciphertext_b64")?;
                let is_final = crate::bool_field(req, "is_final", false)?;
                self.with(id()?, |st| match st {
                    FileState::Verifier(v) => Ok(v.update(&ct, is_final)?),
                    _ => Err(wrong()),
                })?;
                "{}".to_owned()
            }
            "verify_file_finish" => {
                let FileState::Verifier(v) = self.take(id()?)? else {
                    return Err(wrong());
                };
                v.finish(&b64_field(req, "footer_b64")?)?;
                json!({ "valid": true }).to_string()
            }
            "file_close" => {
                let closed = self
                    .files
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .remove(id()?)
                    .is_some();
                json!({ "closed": closed }).to_string()
            }
            _ => return Ok(None),
        };
        Ok(Some(Zeroizing::new(out)))
    }
}
