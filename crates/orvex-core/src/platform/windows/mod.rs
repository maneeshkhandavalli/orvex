pub mod amsi;
pub mod network;
pub mod signature;
pub mod startup;

use std::os::windows::fs::MetadataExt;
use std::path::Path;

use crate::model::OriginInfo;

const FILE_ATTRIBUTE_HIDDEN: u32 = 0x2;

pub fn is_hidden(meta: &std::fs::Metadata) -> bool {
    meta.file_attributes() & FILE_ATTRIBUTE_HIDDEN != 0
}

fn zone_stream(path: &Path) -> std::path::PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(":Zone.Identifier");
    s.into()
}

/// Read the Mark-of-the-Web alternate data stream that browsers and mail
/// clients attach to downloaded files.
pub fn read_origin(path: &Path) -> Option<OriginInfo> {
    let raw = std::fs::read(zone_stream(path)).ok()?;
    let text = if raw.starts_with(&[0xFF, 0xFE]) {
        let units: Vec<u16> = raw[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(&raw).into_owned()
    };
    let mut info = OriginInfo {
        zone_id: None,
        host_url: None,
        referrer_url: None,
        raw: text.clone(),
    };
    for line in text.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim().to_string();
        match k.trim().to_ascii_lowercase().as_str() {
            "zoneid" => info.zone_id = v.parse().ok(),
            "hosturl" => info.host_url = Some(v),
            "referrerurl" => info.referrer_url = Some(v),
            _ => {}
        }
    }
    Some(info)
}

/// Re-apply a Mark-of-the-Web after restoring a file from quarantine, so
/// Windows SmartScreen still treats it as downloaded.
pub fn write_origin(path: &Path, raw: &str) {
    if !raw.is_empty() {
        let _ = std::fs::write(zone_stream(path), raw);
    }
}
