//! Minimal Windows Shell Link (.lnk) reader, per [MS-SHLLINK].
//!
//! Extracts the target path and arguments so startup-folder shortcuts can be
//! traced to the program they launch. Pure parsing; no COM, no execution.

const HAS_LINK_TARGET_ID_LIST: u32 = 0x1;
const HAS_LINK_INFO: u32 = 0x2;
const HAS_NAME: u32 = 0x4;
const HAS_RELATIVE_PATH: u32 = 0x8;
const HAS_WORKING_DIR: u32 = 0x10;
const HAS_ARGUMENTS: u32 = 0x20;
const IS_UNICODE: u32 = 0x80;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShellLink {
    pub target: Option<String>,
    pub arguments: Option<String>,
    pub relative_path: Option<String>,
    pub working_dir: Option<String>,
}

impl ShellLink {
    /// Rebuild a command line equivalent to what the shortcut launches.
    pub fn command_line(&self) -> Option<String> {
        let target =
            self.target
                .clone()
                .or_else(|| match (&self.working_dir, &self.relative_path) {
                    (Some(w), Some(r)) => Some(format!(
                        "{}\\{}",
                        w.trim_end_matches('\\'),
                        r.trim_start_matches(".\\")
                    )),
                    _ => None,
                })?;
        Some(match &self.arguments {
            Some(a) if !a.is_empty() => format!("\"{target}\" {a}"),
            _ => format!("\"{target}\""),
        })
    }
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    b.get(o..o + 4)
        .map(|s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn cstr_ansi(b: &[u8], o: usize) -> Option<String> {
    let s = b.get(o..)?;
    let end = s.iter().position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&s[..end]).into_owned())
}

fn cstr_utf16(b: &[u8], o: usize) -> Option<String> {
    let s = b.get(o..)?;
    let units: Vec<u16> = s
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .take_while(|&u| u != 0)
        .collect();
    Some(String::from_utf16_lossy(&units))
}

pub fn parse(data: &[u8]) -> Option<ShellLink> {
    // Header: size 0x4C + LinkCLSID 00021401-0000-0000-C000-000000000046
    if u32_at(data, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(data, 0x14)?;
    let mut off = 0x4C;
    if flags & HAS_LINK_TARGET_ID_LIST != 0 {
        off += 2 + u16_at(data, off)? as usize;
    }

    let mut link = ShellLink::default();
    if flags & HAS_LINK_INFO != 0 {
        let li = off;
        let li_size = u32_at(data, li)? as usize;
        let header_size = u32_at(data, li + 4)?;
        let li_flags = u32_at(data, li + 8)?;
        if li_flags & 0x1 != 0 {
            // VolumeIDAndLocalBasePath
            let base_off = u32_at(data, li + 16)? as usize;
            let mut path = cstr_ansi(data, li + base_off);
            if header_size >= 0x24
                && let Some(uoff) = u32_at(data, li + 28)
                && uoff != 0
            {
                path = cstr_utf16(data, li + uoff as usize).or(path);
            }
            let suffix_off = u32_at(data, li + 24)? as usize;
            let suffix = cstr_ansi(data, li + suffix_off).unwrap_or_default();
            link.target = path.map(|p| {
                if suffix.is_empty() {
                    p
                } else {
                    format!("{p}{suffix}")
                }
            });
        }
        off += li_size;
    }

    let unicode = flags & IS_UNICODE != 0;
    let read_string = |off: &mut usize| -> Option<String> {
        let count = u16_at(data, *off)? as usize;
        *off += 2;
        let s = if unicode {
            let bytes = data.get(*off..*off + count * 2)?;
            *off += count * 2;
            String::from_utf16_lossy(
                &bytes
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect::<Vec<_>>(),
            )
        } else {
            let bytes = data.get(*off..*off + count)?;
            *off += count;
            String::from_utf8_lossy(bytes).into_owned()
        };
        Some(s)
    };

    if flags & HAS_NAME != 0 {
        read_string(&mut off)?;
    }
    if flags & HAS_RELATIVE_PATH != 0 {
        link.relative_path = read_string(&mut off);
    }
    if flags & HAS_WORKING_DIR != 0 {
        link.working_dir = read_string(&mut off);
    }
    if flags & HAS_ARGUMENTS != 0 {
        link.arguments = read_string(&mut off);
    }
    Some(link)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"not a link").is_none());
    }

    #[test]
    fn parses_minimal_link_with_info_and_args() {
        // Build a tiny .lnk: header + LinkInfo(local base path) + unicode arguments.
        let mut d = vec![0u8; 0x4C];
        d[0..4].copy_from_slice(&0x4Cu32.to_le_bytes());
        let flags = HAS_LINK_INFO | HAS_ARGUMENTS | IS_UNICODE;
        d[0x14..0x18].copy_from_slice(&flags.to_le_bytes());
        let base = b"C:\\Tools\\app.exe\0";
        let header = 0x1Cu32;
        let base_off = header;
        let suffix_off = base_off + base.len() as u32;
        let size = suffix_off + 1;
        let mut li = Vec::new();
        li.extend(size.to_le_bytes());
        li.extend(header.to_le_bytes());
        li.extend(1u32.to_le_bytes()); // VolumeIDAndLocalBasePath
        li.extend(0u32.to_le_bytes()); // VolumeIDOffset (unused here)
        li.extend(base_off.to_le_bytes());
        li.extend(0u32.to_le_bytes()); // CommonNetworkRelativeLinkOffset
        li.extend(suffix_off.to_le_bytes());
        li.extend(base);
        li.push(0);
        d.extend(li);
        let args: Vec<u16> = "--tray".encode_utf16().collect();
        d.extend((args.len() as u16).to_le_bytes());
        for u in args {
            d.extend(u.to_le_bytes());
        }
        let l = parse(&d).unwrap();
        assert_eq!(l.target.as_deref(), Some(r"C:\Tools\app.exe"));
        assert_eq!(l.command_line().unwrap(), r#""C:\Tools\app.exe" --tray"#);
    }
}
