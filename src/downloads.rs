use std::path::Path;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::error::{BrowserError, Result};

/// Maximum file size served by the download proxy endpoints (20 MiB).
pub const MAX_DOWNLOAD_BYTES: u64 = 20 * 1024 * 1024;

/// Maximum allowed filename length in bytes.
pub const MAX_DOWNLOAD_FILENAME_LEN: usize = 255;

/// Metadata for a file inside a session's download directory.
/// SECURITY: Never carries file contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DownloadInfo {
    pub filename: String,
    pub size_bytes: u64,
    pub modified_at: DateTime<Utc>,
    pub in_progress: bool,
}

/// Strictly validate a single download filename.
/// Rejects empty names, `.`/`..`, path separators (`/`, `\`), NUL, control characters,
/// whitespace-only names, quotes/semicolons that could break `Content-Disposition`, and
/// names longer than [`MAX_DOWNLOAD_FILENAME_LEN`].
pub fn validate_download_filename(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > MAX_DOWNLOAD_FILENAME_LEN {
        return Err(BrowserError::InvalidArgument(
            "invalid download filename".to_string(),
        ));
    }
    if name == "." || name == ".." || name.trim().is_empty() {
        return Err(BrowserError::InvalidArgument(
            "invalid download filename".to_string(),
        ));
    }
    if name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.bytes().any(|b| b == 0 || b < 0x20 || b == 0x7f)
        || name.contains('"')
        || name.contains('\'')
        || name.contains(';')
    {
        return Err(BrowserError::InvalidArgument(
            "invalid download filename".to_string(),
        ));
    }
    Ok(())
}

/// Whether a filename looks like an in-progress Chromium download.
pub fn is_in_progress_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".crdownload") || lower.ends_with(".tmp") || lower.ends_with(".part")
}

/// List metadata for regular, non-symlink files inside `dir`.
/// Never returns file contents.
pub fn list_downloads_in_dir(dir: &Path) -> Result<Vec<DownloadInfo>> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => {
            return Err(BrowserError::Internal(format!(
                "failed to read downloads directory: {e}"
            )));
        }
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        // Refuse symlinks and non-regular files (directories, FIFOs, sockets, devices).
        if file_type.is_symlink() || !file_type.is_file() {
            continue;
        }
        let name = entry.file_name();
        let Some(filename) = name.to_str() else {
            continue;
        };
        if validate_download_filename(filename).is_err() {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let modified_at = meta
            .modified()
            .map(DateTime::<Utc>::from)
            .unwrap_or_else(|_| Utc::now());
        out.push(DownloadInfo {
            filename: filename.to_string(),
            size_bytes: meta.len(),
            modified_at,
            in_progress: is_in_progress_filename(filename),
        });
    }
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(out)
}

/// Open and read a regular, non-symlink file inside `dir`, refusing symlinks with
/// `O_NOFOLLOW` on Unix and enforcing [`MAX_DOWNLOAD_BYTES`].
pub fn read_download_file(dir: &Path, filename: &str) -> Result<Vec<u8>> {
    use std::io::Read;

    validate_download_filename(filename)?;
    let path = dir.join(filename);

    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    }

    let file = opts.open(&path).map_err(|e| {
        #[cfg(unix)]
        if e.raw_os_error() == Some(libc::ELOOP) {
            return BrowserError::Forbidden("symlinks are not allowed in downloads".to_string());
        }
        match e.kind() {
            std::io::ErrorKind::NotFound => {
                BrowserError::ElementNotFound(format!("download not found: {filename}"))
            }
            _ => BrowserError::Internal(format!("failed to open download: {e}")),
        }
    })?;

    let meta = file
        .metadata()
        .map_err(|e| BrowserError::Internal(format!("failed to stat download: {e}")))?;
    if !meta.is_file() {
        return Err(BrowserError::Forbidden(
            "download path is not a regular file".to_string(),
        ));
    }
    if meta.len() > MAX_DOWNLOAD_BYTES {
        return Err(BrowserError::PayloadTooLarge(format!(
            "download exceeds maximum allowed size ({} bytes > {} bytes)",
            meta.len(),
            MAX_DOWNLOAD_BYTES
        )));
    }

    let mut buf = Vec::with_capacity(meta.len() as usize);
    let mut limited = file.take(MAX_DOWNLOAD_BYTES + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| BrowserError::Internal(format!("failed to read download: {e}")))?;
    if buf.len() as u64 > MAX_DOWNLOAD_BYTES {
        return Err(BrowserError::PayloadTooLarge(format!(
            "download exceeds maximum allowed size ({MAX_DOWNLOAD_BYTES} bytes)"
        )));
    }
    Ok(buf)
}

/// Delete a regular, non-symlink file inside `dir`.
pub fn delete_download_file(dir: &Path, filename: &str) -> Result<bool> {
    validate_download_filename(filename)?;
    let path = dir.join(filename);
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(BrowserError::Internal(format!(
                "failed to stat download: {e}"
            )));
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(BrowserError::Forbidden(
            "symlinks and non-regular files cannot be deleted via downloads endpoint".to_string(),
        ));
    }
    std::fs::remove_file(&path)
        .map_err(|e| BrowserError::Internal(format!("failed to delete download: {e}")))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_download_filenames_strictly() {
        for ok in [
            "AuthKey_AB12CD34EF.p8",
            "report-2027.01.02.pdf",
            "file (1).txt",
            "a",
        ] {
            assert!(validate_download_filename(ok).is_ok(), "should allow {ok}");
        }
        for bad in [
            "",
            ".",
            "..",
            "../secret",
            "a/../b",
            "a/b",
            "a\\b",
            "foo..bar",
            "a\0b",
            "a\nb",
            "a\"b",
            "a;b",
            "   ",
            &"x".repeat(256),
        ] {
            assert!(
                validate_download_filename(bad).is_err(),
                "should reject {bad:?}"
            );
        }
    }

    #[test]
    fn detects_in_progress_filenames() {
        assert!(is_in_progress_filename("AuthKey.p8.crdownload"));
        assert!(is_in_progress_filename("file.TMP"));
        assert!(is_in_progress_filename("archive.part"));
        assert!(!is_in_progress_filename("AuthKey_123.p8"));
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks_on_list_read_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"TOP_SECRET").unwrap();
        std::fs::write(dir.path().join("AuthKey_1234.p8"), b"KEY_DATA").unwrap();
        std::os::unix::fs::symlink(&secret, dir.path().join("link.p8")).unwrap();

        let list = list_downloads_in_dir(dir.path()).unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].filename, "AuthKey_1234.p8");
        assert_eq!(list[0].size_bytes, 8);
        assert!(!list[0].in_progress);

        assert!(matches!(
            read_download_file(dir.path(), "link.p8"),
            Err(BrowserError::Forbidden(_))
        ));
        assert!(matches!(
            delete_download_file(dir.path(), "link.p8"),
            Err(BrowserError::Forbidden(_))
        ));
        assert!(secret.exists());

        assert_eq!(
            read_download_file(dir.path(), "AuthKey_1234.p8").unwrap(),
            b"KEY_DATA"
        );
        assert!(delete_download_file(dir.path(), "AuthKey_1234.p8").unwrap());
        assert!(!delete_download_file(dir.path(), "AuthKey_1234.p8").unwrap());
    }

    #[test]
    fn refuses_path_traversal_on_read_and_delete() {
        let dir = tempfile::tempdir().unwrap();
        for bad in ["../etc/passwd", "a/b", "a\\b", "..", "x\0y"] {
            assert!(matches!(
                read_download_file(dir.path(), bad),
                Err(BrowserError::InvalidArgument(_))
            ));
            assert!(matches!(
                delete_download_file(dir.path(), bad),
                Err(BrowserError::InvalidArgument(_))
            ));
        }
    }
}
