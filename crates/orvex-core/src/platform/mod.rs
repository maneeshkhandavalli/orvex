//! Operating-system specific functionality behind a small, uniform facade.
//!
//! Windows is fully implemented. Other platforms compile and run with reduced
//! coverage (no signatures, persistence, or connection table yet) so the rest
//! of the engine and UI can be developed and tested anywhere.

#[cfg(windows)]
mod windows;

/// One row of the OS connection table before enrichment.
#[derive(Debug, Clone)]
pub struct RawConnection {
    pub protocol: &'static str,
    pub local_address: String,
    pub local_port: u16,
    pub remote_address: String,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
}

/// What the installed antivirus said about a buffer, via AMSI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AvVerdict {
    Detected,
    NotDetected,
    /// No AMSI provider, or the scan failed.
    Unavailable,
}

#[cfg(windows)]
mod imp {
    pub use super::windows::amsi::scan as antivirus_scan;
    pub use super::windows::network::connections;
    pub use super::windows::signature::verify as verify_signature;
    pub use super::windows::startup::{
        can_disable, collect as startup_entries, disable as disable_startup,
        restore as restore_startup,
    };
    pub use super::windows::{is_hidden, read_origin, write_origin};
}

#[cfg(not(windows))]
mod imp {
    use super::{AvVerdict, RawConnection};
    use crate::error::Result;
    use crate::model::{OriginInfo, SignatureInfo, SignatureStatus, StartupEntry, StartupSource};
    use std::path::Path;

    pub fn connections() -> Vec<RawConnection> {
        Vec::new()
    }
    pub fn antivirus_scan(_: &[u8], _: &str) -> AvVerdict {
        AvVerdict::Unavailable
    }
    pub fn verify_signature(_: &Path) -> SignatureInfo {
        SignatureInfo {
            status: SignatureStatus::NotApplicable,
            signer: None,
            code: None,
            detail: "Signature verification is not yet supported on this platform.".into(),
        }
    }
    pub fn startup_entries() -> Vec<StartupEntry> {
        Vec::new()
    }
    pub fn can_disable(_: StartupSource) -> bool {
        false
    }
    pub fn disable_startup(_: &StartupEntry, _: &Path) -> Result<String> {
        Err(crate::error::Error::msg(
            "Not supported on this platform yet",
        ))
    }
    pub fn restore_startup(_: StartupSource, _: &str, _: &str, _: &str) -> Result<()> {
        Err(crate::error::Error::msg(
            "Not supported on this platform yet",
        ))
    }
    pub fn is_hidden(_: &std::fs::Metadata) -> bool {
        false
    }
    pub fn read_origin(_: &Path) -> Option<OriginInfo> {
        None
    }
    pub fn write_origin(_: &Path, _: &str) {}
}

pub use imp::*;
