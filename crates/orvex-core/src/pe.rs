//! Minimal, allocation-light Portable Executable header parser.
//!
//! Only reads what the risk engine needs: DLL/64-bit flags, .NET presence,
//! section names + entropy, and overlay size. It never executes or maps code.

use crate::model::{PeInfo, PeSection};

fn u16_at(b: &[u8], off: usize) -> Option<u16> {
    b.get(off..off + 2)
        .map(|s| u16::from_le_bytes([s[0], s[1]]))
}

fn u32_at(b: &[u8], off: usize) -> Option<u32> {
    b.get(off..off + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

/// Quick check for the `MZ` + `PE\0\0` signatures.
pub fn is_pe(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    match u32_at(data, 0x3C) {
        Some(off) => data.get(off as usize..off as usize + 4) == Some(b"PE\0\0"),
        None => false,
    }
}

/// Shannon entropy in bits per byte (0.0 – 8.0).
pub fn entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    counts
        .iter()
        .filter(|&&c| c > 0)
        .map(|&c| {
            let p = c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Parse PE headers. `data` may be a prefix of the file; sections whose raw
/// data is not inside `data` get an entropy of 0. `file_len` is the real size.
pub fn parse(data: &[u8], file_len: u64) -> Option<PeInfo> {
    if !is_pe(data) {
        return None;
    }
    let pe = u32_at(data, 0x3C)? as usize;
    let coff = pe + 4;
    let num_sections = u16_at(data, coff + 2)? as usize;
    let timestamp = u32_at(data, coff + 4)?;
    let opt_size = u16_at(data, coff + 16)? as usize;
    let characteristics = u16_at(data, coff + 18)?;
    let opt = coff + 20;
    let magic = u16_at(data, opt)?;
    let is_64bit = magic == 0x20B;

    let (num_dirs_off, dirs_off) = if is_64bit {
        (opt + 108, opt + 112)
    } else {
        (opt + 92, opt + 96)
    };
    let num_dirs = u32_at(data, num_dirs_off).unwrap_or(0) as usize;
    let dir = |idx: usize| -> Option<(u32, u32)> {
        if idx >= num_dirs {
            return None;
        }
        Some((
            u32_at(data, dirs_off + idx * 8)?,
            u32_at(data, dirs_off + idx * 8 + 4)?,
        ))
    };
    // Index 14: CLR runtime header (managed .NET assembly).
    let is_dotnet = dir(14)
        .map(|(rva, size)| rva != 0 && size != 0)
        .unwrap_or(false);
    // Index 4: certificate table. Its "RVA" is actually a file offset.
    let cert = dir(4).filter(|(off, size)| *off != 0 && *size != 0);

    let sec_table = opt + opt_size;
    let mut sections = Vec::with_capacity(num_sections.min(96));
    let mut end_of_image: u64 = 0;
    for i in 0..num_sections.min(96) {
        let s = sec_table + i * 40;
        let Some(raw_name) = data.get(s..s + 8) else {
            break;
        };
        let name = String::from_utf8_lossy(raw_name)
            .trim_end_matches('\0')
            .to_string();
        let raw_size = u32_at(data, s + 16).unwrap_or(0);
        let raw_ptr = u32_at(data, s + 20).unwrap_or(0);
        let flags = u32_at(data, s + 36).unwrap_or(0);
        end_of_image = end_of_image.max(raw_ptr as u64 + raw_size as u64);
        let ent = data
            .get(raw_ptr as usize..(raw_ptr as usize).saturating_add(raw_size as usize))
            .map(entropy)
            .unwrap_or(0.0);
        sections.push(PeSection {
            name,
            raw_size,
            entropy: (ent * 100.0).round() / 100.0,
            executable: flags & 0x2000_0000 != 0,
            writable: flags & 0x8000_0000 != 0,
        });
    }

    if let Some((off, size)) = cert
        && off as u64 >= end_of_image
    {
        end_of_image = end_of_image.max(off as u64 + size as u64);
    }
    let overlay_size = file_len.saturating_sub(end_of_image);

    Some(PeInfo {
        is_dll: characteristics & 0x2000 != 0,
        is_64bit,
        is_dotnet,
        compile_timestamp: if timestamp == 0 {
            None
        } else {
            Some(timestamp as i64)
        },
        sections,
        overlay_size,
    })
}

/// Section names used by well-known packers and protectors.
pub const PACKER_SECTIONS: &[(&str, &str)] = &[
    ("UPX0", "UPX"),
    ("UPX1", "UPX"),
    (".aspack", "ASPack"),
    (".adata", "ASPack"),
    ("MPRESS1", "MPRESS"),
    (".MPRESS1", "MPRESS"),
    (".themida", "Themida"),
    (".winlice", "WinLicense"),
    (".vmp0", "VMProtect"),
    (".vmp1", "VMProtect"),
    (".enigma1", "Enigma Protector"),
    (".petite", "Petite"),
    ("PEC2", "PECompact"),
    (".nsp0", "NsPack"),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[0u8; 1024]), 0.0);
        let all: Vec<u8> = (0..=255u8).cycle().take(256 * 16).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn rejects_non_pe() {
        assert!(!is_pe(b"hello world"));
        assert!(parse(b"MZ but too short", 16).is_none());
    }
}
