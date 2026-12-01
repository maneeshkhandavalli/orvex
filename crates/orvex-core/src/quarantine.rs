//! File quarantine.
//!
//! Quarantined files are moved into Orvex's data folder and their bytes are
//! XOR-encoded with a fixed key. This is not encryption: its purpose is to make
//! the stored copy non-executable and invisible to file-type sniffing, so it
//! can't be launched by accident (or re-detected by other security tools).

use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::error::{Error, Result};
use crate::model::QuarantineItem;
use crate::platform;
use crate::store::{Store, now};

const MAGIC: &[u8; 8] = b"ORVXQ1\0\0";
const KEY: &[u8] = b"orvex-quarantine-v1";

fn xor(data: &mut [u8]) {
    for (i, b) in data.iter_mut().enumerate() {
        *b ^= KEY[i % KEY.len()];
    }
}

fn stored_path(dir: &Path, id: &str) -> PathBuf {
    dir.join(format!("{id}.oqf"))
}

fn is_protected_location(path: &Path) -> bool {
    let p = path
        .to_string_lossy()
        .replace('/', "\\")
        .to_ascii_lowercase();
    let win = std::env::var("SystemRoot")
        .unwrap_or_else(|_| r"C:\Windows".into())
        .to_ascii_lowercase();
    p.starts_with(&format!("{win}\\")) && !p.starts_with(&format!("{win}\\temp\\"))
}

pub fn quarantine_file(
    dir: &Path,
    store: &Store,
    path: &Path,
    reason: &str,
) -> Result<QuarantineItem> {
    if is_protected_location(path) {
        return Err(Error::msg(
            "Orvex won't quarantine files inside the Windows folder, because removing them can stop Windows from \
             starting. Use Windows Security for a full offline scan instead.",
        ));
    }
    let meta =
        std::fs::metadata(path).map_err(|e| Error::msg(format!("Can't access the file: {e}")))?;
    if meta.is_dir() {
        return Err(Error::msg("Only individual files can be quarantined."));
    }
    let mut data =
        std::fs::read(path).map_err(|e| Error::msg(format!("Can't read the file: {e}")))?;
    let sha256 = hex::encode(Sha256::digest(&data));
    let zone = platform::read_origin(path)
        .map(|o| o.raw)
        .unwrap_or_default();

    std::fs::create_dir_all(dir)?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let dest = stored_path(dir, &id);
    xor(&mut data);
    let mut out = Vec::with_capacity(MAGIC.len() + data.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&data);
    std::fs::write(&dest, &out)?;

    if let Err(e) = std::fs::remove_file(path) {
        let _ = std::fs::remove_file(&dest);
        return Err(Error::msg(
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                "The file couldn't be removed: it is probably running or you need administrator rights. Stop the \
             program first, then try again."
                .to_string()
            } else {
                format!("The file couldn't be removed: {e}")
            },
        ));
    }

    let item = QuarantineItem {
        id,
        timestamp: now(),
        original_path: path.to_string_lossy().into_owned(),
        sha256,
        size: meta.len(),
        reason: reason.to_string(),
    };
    store.add_quarantine(&item, &zone)?;
    Ok(item)
}

/// Restore a quarantined file to its original location (or next to it if that
/// path is now taken). Returns where it was written.
pub fn restore(dir: &Path, store: &Store, id: &str) -> Result<PathBuf> {
    let (item, zone) = store
        .quarantine_item(id)?
        .ok_or_else(|| Error::msg("Quarantine entry not found"))?;
    let src = stored_path(dir, id);
    let raw = std::fs::read(&src)?;
    if raw.len() < MAGIC.len() || &raw[..MAGIC.len()] != MAGIC {
        return Err(Error::msg("Quarantine file is corrupt"));
    }
    let mut data = raw[MAGIC.len()..].to_vec();
    xor(&mut data);
    if hex::encode(Sha256::digest(&data)) != item.sha256 {
        return Err(Error::msg("Quarantine file failed its integrity check"));
    }

    let original = PathBuf::from(&item.original_path);
    let mut target = original.clone();
    if target.exists() {
        let stem = original
            .file_stem()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let ext = original
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy()))
            .unwrap_or_default();
        target = original.with_file_name(format!("{stem} (restored){ext}"));
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&target, &data)?;
    // Keep Windows' "downloaded from the internet" mark so SmartScreen still applies.
    platform::write_origin(&target, &zone);
    std::fs::remove_file(&src)?;
    store.remove_quarantine(id)?;
    Ok(target)
}

pub fn delete(dir: &Path, store: &Store, id: &str) -> Result<()> {
    let src = stored_path(dir, id);
    if src.exists() {
        std::fs::remove_file(&src)?;
    }
    store.remove_quarantine(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let base = std::env::temp_dir().join(format!("orvex-q-{}", uuid::Uuid::new_v4()));
        let qdir = base.join("q");
        std::fs::create_dir_all(&base).unwrap();
        let file = base.join("evil.exe");
        std::fs::write(&file, b"MZ fake payload").unwrap();
        let store = Store::open_in_memory().unwrap();

        let item = quarantine_file(&qdir, &store, &file, "test").unwrap();
        assert!(!file.exists());
        let stored = std::fs::read(stored_path(&qdir, &item.id)).unwrap();
        assert!(
            !stored.windows(2).any(|w| w == b"MZ"),
            "stored copy must not look like a PE"
        );
        assert_eq!(store.quarantine_items().unwrap().len(), 1);

        let restored = restore(&qdir, &store, &item.id).unwrap();
        assert_eq!(std::fs::read(&restored).unwrap(), b"MZ fake payload");
        assert!(store.quarantine_items().unwrap().is_empty());
        std::fs::remove_dir_all(base).ok();
    }

    #[cfg(windows)]
    #[test]
    fn refuses_windows_dir() {
        let store = Store::open_in_memory().unwrap();
        let r = quarantine_file(
            Path::new("x"),
            &store,
            Path::new(r"C:\Windows\System32\notepad.exe"),
            "t",
        );
        assert!(r.is_err());
    }
}
